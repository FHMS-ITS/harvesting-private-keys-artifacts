package brokerpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

var readyRetryInterval = time.Second

const (
	PolicyName     = "attack-scheduled-cap"
	Vhost          = "/"
	QueuePattern   = `^attack\.scheduled(\.\d+)?$`
	MaxLengthBytes = 8589934592
	Overflow       = "reject-publish"
	ApplyTo        = "queues"

	MinPerShardCapBytes = 16 << 20

	MgmtPort = 15672
)

const (
	SigIngestPolicyName           = "sig-ingest-cap"
	SigIngestPattern              = `^sig\.ingest(\.\d+)?$`
	SigIngestMaxLengthBytes int64 = 53687091200

	SigIngestMaxBundleBytes int64 = 64 << 20
)

func PerShardCapBytes(n int) (int64, error) {
	if n < 1 {
		return 0, fmt.Errorf("shard count must be >= 1, got %d", n)
	}
	per := int64(MaxLengthBytes) / int64(n)
	if per <= MinPerShardCapBytes {
		return 0, fmt.Errorf(
			"BN_QUEUE_SHARDS=%d gives a per-shard reject cap of %d bytes, which does not exceed the %d-byte max publish batch; a full-shard batch could never land — lower N below %d (or raise the total cap)",
			n, per, MinPerShardCapBytes, int64(MaxLengthBytes)/MinPerShardCapBytes)
	}
	return per, nil
}

func MgmtEndpointFromAMQP(amqpURL string) (baseURL, user, pass string, err error) {
	u, err := url.Parse(amqpURL)
	if err != nil {
		return "", "", "", fmt.Errorf("parse AMQP URL: %w", err)
	}
	if u.Scheme != "amqp" {
		return "", "", "", fmt.Errorf("BN_AMQP_URL scheme is %q, want plaintext amqp:// (the data plane is plaintext on a trusted segment)", u.Scheme)
	}
	if u.User == nil {
		return "", "", "", fmt.Errorf("AMQP URL has no credentials; the management API requires authentication")
	}
	user = u.User.Username()
	pass, hasPass := u.User.Password()
	if user == "" || !hasPass || pass == "" {
		return "", "", "", fmt.Errorf("AMQP URL is missing a username or password")
	}
	if u.Hostname() == "" {
		return "", "", "", fmt.Errorf("AMQP URL has no host; refusing to default the management target to localhost")
	}
	return fmt.Sprintf("http://%s:%d", u.Hostname(), MgmtPort), user, pass, nil
}

func EnsureAttackScheduledCap(ctx context.Context, mgmtBaseURL, user, pass string, n int) error {
	perShard, err := PerShardCapBytes(n)
	if err != nil {
		return err
	}
	return ensureCap(ctx, mgmtBaseURL, user, pass, PolicyName, QueuePattern, perShard)
}

func SigIngestPerShardCapBytes(n int) (int64, error) {
	if n < 1 {
		return 0, fmt.Errorf("shard count must be >= 1, got %d", n)
	}
	per := SigIngestMaxLengthBytes / int64(n)
	if per <= SigIngestMaxBundleBytes {
		return 0, fmt.Errorf(
			"BN_INGEST_SHARDS=%d gives a per-shard sig.ingest cap of %d bytes, which does not exceed the %d-byte max ingest bundle; a max-size bundle could never land — lower N below %d (or raise the total cap)",
			n, per, SigIngestMaxBundleBytes, SigIngestMaxLengthBytes/SigIngestMaxBundleBytes)
	}
	return per, nil
}

func EnsureSigIngestCap(ctx context.Context, mgmtBaseURL, user, pass string, n int) error {
	perShard, err := SigIngestPerShardCapBytes(n)
	if err != nil {
		return err
	}
	return ensureCap(ctx, mgmtBaseURL, user, pass, SigIngestPolicyName, SigIngestPattern, perShard)
}

func ensureCap(ctx context.Context, mgmtBaseURL, user, pass, policyName, pattern string, maxLengthBytes int64) error {
	body, err := json.Marshal(map[string]any{
		"pattern":  pattern,
		"apply-to": ApplyTo,
		"priority": 0,
		"definition": map[string]any{
			"max-length-bytes": maxLengthBytes,
			"overflow":         Overflow,
		},
	})
	if err != nil {
		return fmt.Errorf("marshal policy %q: %w", policyName, err)
	}
	endpoint := fmt.Sprintf("%s/api/policies/%s/%s",
		mgmtBaseURL, url.PathEscape(Vhost), url.PathEscape(policyName))

	for {
		retryable, err := putPolicyOnce(ctx, endpoint, user, pass, body, policyName)
		if err == nil {
			return nil
		}
		if !retryable {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("apply policy %q: broker management API not ready before deadline: %w",
				policyName, err)
		case <-time.After(readyRetryInterval):
		}
	}
}

func ListQueues(ctx context.Context, mgmtBaseURL, user, pass string) ([]string, error) {
	endpoint := fmt.Sprintf("%s/api/queues/%s?columns=name", mgmtBaseURL, url.PathEscape(Vhost))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build list-queues request: %w", err)
	}
	req.SetBasicAuth(user, pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list queues via %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read queue list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list queues: broker returned %d: %s", resp.StatusCode, body)
	}
	var queues []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &queues); err != nil {
		return nil, fmt.Errorf("decode queue list: %w", err)
	}
	names := make([]string, len(queues))
	for i, q := range queues {
		names[i] = q.Name
	}
	return names, nil
}

func putPolicyOnce(ctx context.Context, endpoint, user, pass string, body []byte, policyName string) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("build policy request: %w", err)
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return true, fmt.Errorf("apply policy %q via %s: %w", policyName, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusNoContent {
		return false, nil
	}
	msg, _ := io.ReadAll(resp.Body)
	return resp.StatusCode >= 500,
		fmt.Errorf("apply policy %q: broker returned %d: %s", policyName, resp.StatusCode, msg)
}
