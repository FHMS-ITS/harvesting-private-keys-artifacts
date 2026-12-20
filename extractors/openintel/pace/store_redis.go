package pace

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"
)

//go:embed lease.lua
var leaseLua string

type RedisStore struct {
	client *redis.Client
	script *redis.Script
}

func NewRedisStore(url string) (*RedisStore, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fatalErr(fmt.Sprintf("invalid shared-pot URL %q: %v", url, err))
	}
	return &RedisStore{
		client: redis.NewClient(opt),
		script: redis.NewScript(leaseLua),
	}, nil
}

func (s *RedisStore) Close() error { return s.client.Close() }

func (s *RedisStore) Lease(want uint64) (Lease, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	res, err := s.script.Run(ctx, s.client, []string{SharedPotKey}, want).Result()
	if err != nil {
		return Lease{}, classifyRedisErr(err)
	}
	return decodeLease(res)
}

func decodeLease(res any) (Lease, error) {
	arr, ok := res.([]any)
	if !ok || len(arr) != 3 {
		return Lease{}, fatalErr(fmt.Sprintf("shared pot returned unexpected lease shape %T (%v)", res, res))
	}
	status, ok := arr[0].(string)
	if !ok {
		return Lease{}, fatalErr(fmt.Sprintf("shared pot lease status not a string: %T", arr[0]))
	}
	switch status {
	case "OK":
		granted, err := luaInt(arr[1])
		if err != nil {
			return Lease{}, fatalErr(fmt.Sprintf("shared pot returned non-integer granted: %v", err))
		}
		if granted < 0 {
			return Lease{}, fatalErr(fmt.Sprintf("shared pot returned negative granted %d", granted))
		}
		rate, err := luaFloat(arr[2])
		if err != nil {
			return Lease{}, fatalErr(fmt.Sprintf("shared pot returned unparseable rate: %v", err))
		}
		if !(isFinite(rate) && rate > 0) {
			return Lease{}, fatalErr(fmt.Sprintf("shared pot returned non-positive rate %v", rate))
		}
		return Lease{Granted: uint64(granted), Rate: rate}, nil
	case "UNSEEDED":
		return Lease{}, transientErr(
			"shared pot has no rate configured (not seeded / mid re-seed); run the deploy/extractors/shared-pot seed")
	case "MISCONFIGURED":
		return Lease{}, fatalErr(
			"shared pot mis-seeded: rate/max_burst is not a positive finite number")
	default:
		return Lease{}, fatalErr(fmt.Sprintf("unexpected shared-pot lease status %q", status))
	}
}

func luaInt(v any) (int64, error) {
	switch x := v.(type) {
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case string:
		return strconv.ParseInt(x, 10, 64)
	default:
		return 0, fmt.Errorf("not an integer: %T", v)
	}
}

func luaFloat(v any) (float64, error) {
	switch x := v.(type) {
	case string:
		return strconv.ParseFloat(x, 64)
	case float64:
		return x, nil
	case int64:
		return float64(x), nil
	default:
		return 0, fmt.Errorf("not a number: %T", v)
	}
}

func classifyRedisErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return transientErr(err.Error())
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return transientErr(err.Error())
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "LOADING ") {
		return transientErr(msg)
	}
	for _, marker := range []string{
		"connection pool timeout",
		"connection refused",
		"connection reset",
		"broken pipe",
		"i/o timeout",
		"EOF",
	} {
		if strings.Contains(msg, marker) {
			return transientErr(msg)
		}
	}
	return fatalErr(msg)
}
