package brokerpolicy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"bn/internal/brokerpolicy"
	"bn/internal/dbtest"
)

var (
	mgmtURL string
	user    = dbtest.RabbitMQAdminUser
	pass    = dbtest.RabbitMQAdminPass
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	_, url, terminate, err := dbtest.StartRabbitMQMgmt(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	mgmtURL = url
	code := m.Run()
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

type policyDef struct {
	Pattern    string         `json:"pattern"`
	ApplyTo    string         `json:"apply-to"`
	Definition map[string]any `json:"definition"`
}

func getPolicy(t *testing.T, name string) (def policyDef, found bool) {
	t.Helper()
	u := fmt.Sprintf("%s/api/policies/%s/%s", mgmtURL, "%2F", name)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("build GET: %v", err)
	}
	req.SetBasicAuth(user, pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET policy: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return policyDef{}, false
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET policy %q: status %d: %s", name, resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &def); err != nil {
		t.Fatalf("decode policy %q: %v", name, err)
	}
	return def, true
}

func TestEnsureCreatesCap(t *testing.T) {
	ctx := context.Background()
	if err := brokerpolicy.EnsureAttackScheduledCap(ctx, mgmtURL, user, pass, 1); err != nil {
		t.Fatalf("EnsureAttackScheduledCap: %v", err)
	}

	def, found := getPolicy(t, brokerpolicy.PolicyName)
	if !found {
		t.Fatalf("policy %q absent after Ensure; want it applied", brokerpolicy.PolicyName)
	}
	if def.Pattern != brokerpolicy.QueuePattern {
		t.Errorf("pattern = %q, want %q", def.Pattern, brokerpolicy.QueuePattern)
	}
	if def.ApplyTo != brokerpolicy.ApplyTo {
		t.Errorf("apply-to = %q, want %q", def.ApplyTo, brokerpolicy.ApplyTo)
	}
	if got, ok := def.Definition["max-length-bytes"].(float64); !ok || int64(got) != brokerpolicy.MaxLengthBytes {
		t.Errorf("max-length-bytes = %v, want %d", def.Definition["max-length-bytes"], brokerpolicy.MaxLengthBytes)
	}
	if def.Definition["overflow"] != brokerpolicy.Overflow {
		t.Errorf("overflow = %v, want %q", def.Definition["overflow"], brokerpolicy.Overflow)
	}
}

func TestEnsureIsIdempotent(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := brokerpolicy.EnsureAttackScheduledCap(ctx, mgmtURL, user, pass, 1); err != nil {
			t.Fatalf("EnsureAttackScheduledCap call %d: %v", i+1, err)
		}
	}
	if _, found := getPolicy(t, brokerpolicy.PolicyName); !found {
		t.Fatalf("policy %q absent after two applies", brokerpolicy.PolicyName)
	}
}

func TestEnsureFailsLoudOnBrokerError(t *testing.T) {
	ctx := context.Background()
	err := brokerpolicy.EnsureAttackScheduledCap(ctx, mgmtURL, user, "wrong-password", 1)
	if err == nil {
		t.Fatal("EnsureAttackScheduledCap with bad credentials = nil; want an error")
	}
}

func TestSigIngestPerShardCapBytes(t *testing.T) {
	cases := []struct {
		n       int
		want    int64
		wantErr bool
	}{
		{1, brokerpolicy.SigIngestMaxLengthBytes, false},
		{8, brokerpolicy.SigIngestMaxLengthBytes / 8, false},
		{799, brokerpolicy.SigIngestMaxLengthBytes / 799, false},
		{800, 0, true},
		{0, 0, true},
		{-1, 0, true},
	}
	for _, c := range cases {
		got, err := brokerpolicy.SigIngestPerShardCapBytes(c.n)
		if c.wantErr {
			if err == nil {
				t.Errorf("SigIngestPerShardCapBytes(%d) = %d, nil; want an error", c.n, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("SigIngestPerShardCapBytes(%d) unexpected error: %v", c.n, err)
		} else if got != c.want {
			t.Errorf("SigIngestPerShardCapBytes(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}

func TestEnsureSigIngestCreatesCap(t *testing.T) {
	ctx := context.Background()
	const n = 8
	if err := brokerpolicy.EnsureSigIngestCap(ctx, mgmtURL, user, pass, n); err != nil {
		t.Fatalf("EnsureSigIngestCap: %v", err)
	}

	def, found := getPolicy(t, brokerpolicy.SigIngestPolicyName)
	if !found {
		t.Fatalf("policy %q absent after Ensure; want it applied", brokerpolicy.SigIngestPolicyName)
	}
	if def.Pattern != brokerpolicy.SigIngestPattern {
		t.Errorf("pattern = %q, want %q", def.Pattern, brokerpolicy.SigIngestPattern)
	}
	if def.ApplyTo != brokerpolicy.ApplyTo {
		t.Errorf("apply-to = %q, want %q", def.ApplyTo, brokerpolicy.ApplyTo)
	}
	wantPerShard, err := brokerpolicy.SigIngestPerShardCapBytes(n)
	if err != nil {
		t.Fatalf("SigIngestPerShardCapBytes(%d): %v", n, err)
	}
	if got, ok := def.Definition["max-length-bytes"].(float64); !ok || int64(got) != wantPerShard {
		t.Errorf("max-length-bytes = %v, want %d", def.Definition["max-length-bytes"], wantPerShard)
	}
	if def.Definition["overflow"] != brokerpolicy.Overflow {
		t.Errorf("overflow = %v, want %q", def.Definition["overflow"], brokerpolicy.Overflow)
	}
}

func TestEnsureSigIngestIsIdempotent(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := brokerpolicy.EnsureSigIngestCap(ctx, mgmtURL, user, pass, 8); err != nil {
			t.Fatalf("EnsureSigIngestCap call %d: %v", i+1, err)
		}
	}
	if _, found := getPolicy(t, brokerpolicy.SigIngestPolicyName); !found {
		t.Fatalf("policy %q absent after two applies", brokerpolicy.SigIngestPolicyName)
	}
}

func TestEnsureSigIngestFailsLoudOnBrokerError(t *testing.T) {
	ctx := context.Background()
	if err := brokerpolicy.EnsureSigIngestCap(ctx, mgmtURL, user, "wrong-password", 8); err == nil {
		t.Fatal("EnsureSigIngestCap with bad credentials = nil; want an error")
	}
}

func TestSigIngestCapIs50GiB(t *testing.T) {
	const want = int64(50) * 1024 * 1024 * 1024
	if brokerpolicy.SigIngestMaxLengthBytes != want {
		t.Errorf("SigIngestMaxLengthBytes = %d, want %d (50 GiB)", brokerpolicy.SigIngestMaxLengthBytes, want)
	}
}

func TestSigIngestPatternMatchesQueue(t *testing.T) {
	const want = `^sig\.ingest(\.\d+)?$`
	if brokerpolicy.SigIngestPattern != want {
		t.Fatalf("SigIngestPattern = %q, want %q", brokerpolicy.SigIngestPattern, want)
	}
	re := regexp.MustCompile(brokerpolicy.SigIngestPattern)
	for _, yes := range []string{"sig.ingest", "sig.ingest.1", "sig.ingest.7", "sig.ingest.15"} {
		if !re.MatchString(yes) {
			t.Errorf("SigIngestPattern %q does not match shard %q", brokerpolicy.SigIngestPattern, yes)
		}
	}
	for _, no := range []string{"sigXingest", "xsig.ingest", "sig.ingest.", "sig.ingestX1", "attack.scheduled"} {
		if re.MatchString(no) {
			t.Errorf("SigIngestPattern %q unexpectedly matches %q", brokerpolicy.SigIngestPattern, no)
		}
	}
}

func TestPerShardCapBytes(t *testing.T) {
	cases := []struct {
		n       int
		want    int64
		wantErr bool
	}{
		{1, brokerpolicy.MaxLengthBytes, false},
		{4, brokerpolicy.MaxLengthBytes / 4, false},
		{511, brokerpolicy.MaxLengthBytes / 511, false},
		{512, 0, true},
		{0, 0, true},
		{-1, 0, true},
	}
	for _, c := range cases {
		got, err := brokerpolicy.PerShardCapBytes(c.n)
		if c.wantErr {
			if err == nil {
				t.Errorf("PerShardCapBytes(%d) = %d, nil; want an error", c.n, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("PerShardCapBytes(%d) unexpected error: %v", c.n, err)
		} else if got != c.want {
			t.Errorf("PerShardCapBytes(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}

func TestListQueues(t *testing.T) {
	ctx := context.Background()
	for _, q := range []string{"attack.scheduled.7", "sig.ingest"} {
		putQueue(t, q)
	}
	names, err := brokerpolicy.ListQueues(ctx, mgmtURL, user, pass)
	if err != nil {
		t.Fatalf("ListQueues: %v", err)
	}
	got := map[string]bool{}
	for _, n := range names {
		got[n] = true
	}
	for _, want := range []string{"attack.scheduled.7", "sig.ingest"} {
		if !got[want] {
			t.Errorf("ListQueues missing %q; got %v", want, names)
		}
	}
	if _, err := brokerpolicy.ListQueues(ctx, mgmtURL, user, "wrong-password"); err == nil {
		t.Error("ListQueues with bad credentials = nil; want an error (fail loud, never a partial purge)")
	}
}

func putQueue(t *testing.T, name string) {
	t.Helper()
	u := fmt.Sprintf("%s/api/queues/%s/%s", mgmtURL, "%2F", name)
	req, err := http.NewRequest(http.MethodPut, u, strings.NewReader(`{"durable":true}`))
	if err != nil {
		t.Fatalf("build PUT: %v", err)
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT queue: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("PUT queue %q: status %d: %s", name, resp.StatusCode, b)
	}
}

func TestMgmtEndpointFromAMQP(t *testing.T) {
	base, u, p, err := brokerpolicy.MgmtEndpointFromAMQP(
		"amqp://biased_nonces:s3cret@rabbitmq:5672/")
	if err != nil {
		t.Fatalf("MgmtEndpointFromAMQP: %v", err)
	}
	if base != "http://rabbitmq:15672" {
		t.Errorf("base = %q, want http://rabbitmq:15672", base)
	}
	if u != "biased_nonces" || p != "s3cret" {
		t.Errorf("creds = %q/%q, want biased_nonces/s3cret", u, p)
	}
}

func TestMgmtEndpointFromAMQPRejectsBadInput(t *testing.T) {
	for _, in := range []string{
		"amqp://rabbitmq:5672/",
		"http://biased_nonces:x@rabbitmq/",
		"amqp://biased_nonces:x@/vhost",
	} {
		if _, _, _, err := brokerpolicy.MgmtEndpointFromAMQP(in); err == nil {
			t.Errorf("MgmtEndpointFromAMQP(%q) = nil error; want a boundary error", in)
		}
	}
}
