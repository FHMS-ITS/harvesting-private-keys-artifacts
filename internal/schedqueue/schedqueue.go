package schedqueue

import (
	"fmt"
	"os"
	"strconv"
)

const maxShards = 4096

const DefaultEnv = "BN_QUEUE_SHARDS"

const (
	ScheduledBase = "attack.scheduled"
	ResultBase    = "attack.result"
	IngestBase    = "sig.ingest"
)

const (
	IngestShardsEnv     = "BN_INGEST_SHARDS"
	DefaultIngestShards = 8
)

func ShardQueue(base string, i int) string {
	if i == 0 {
		return base
	}
	return fmt.Sprintf("%s.%d", base, i)
}

func ShardForPubkey(pubkey []byte, n int) int {
	const (
		offsetBasis = 2166136261
		prime       = 16777619
	)
	h := uint32(offsetBasis)
	for _, b := range pubkey {
		h ^= uint32(b)
		h *= prime
	}
	return int(h % uint32(n))
}

type RoundRobin struct {
	base string
	n    int
	i    int
}

func NewRoundRobin(base string, n, seed int) *RoundRobin {
	return &RoundRobin{base: base, n: n, i: ((seed % n) + n) % n}
}

func (r *RoundRobin) Next() string {
	q := ShardQueue(r.base, r.i)
	r.i = (r.i + 1) % r.n
	return q
}

func ParseShards(raw string, present bool) (int, error) {
	if !present {
		return 1, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not an integer: %w", DefaultEnv, raw, err)
	}
	if n < 1 {
		return 0, fmt.Errorf("%s must be >= 1, got %d", DefaultEnv, n)
	}
	if n > maxShards {
		return 0, fmt.Errorf("%s must be <= %d, got %d", DefaultEnv, maxShards, n)
	}
	return n, nil
}

func Shards() (int, error) {
	raw, present := os.LookupEnv(DefaultEnv)
	return ParseShards(raw, present)
}

func IngestShards() (int, error) {
	raw, present := os.LookupEnv(IngestShardsEnv)
	if !present {
		return DefaultIngestShards, nil
	}
	return ParseShards(raw, present)
}

func PerShardPrefetch(total, n int) int {
	per := (total + n - 1) / n
	if per < 1 {
		return 1
	}
	return per
}

func AllShardQueues(base string, n int) []string {
	qs := make([]string, n)
	for i := 0; i < n; i++ {
		qs[i] = ShardQueue(base, i)
	}
	return qs
}
