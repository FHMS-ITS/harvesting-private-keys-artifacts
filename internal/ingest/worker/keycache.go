package worker

import (
	"container/list"
	"hash/maphash"
	"sync"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type keyEntry struct {
	keyID int64
	curve v1.Curve
	algo  v1.Algo
}

type keyCache struct {
	seed   maphash.Seed
	shards []*keyShard
	mask   uint64
}

type keyShard struct {
	mu  sync.Mutex
	max int
	m   map[string]*list.Element
	ll  *list.List
}

type lruItem struct {
	pubkey string
	entry  keyEntry
}

func newKeyCache(capacity, shards int) *keyCache {
	if capacity < 1 {
		capacity = 1 << 20
	}
	if shards < 1 {
		shards = 1
	}
	n := 1
	for n < shards {
		n <<= 1
	}
	perShard := capacity / n
	if perShard < 1 {
		perShard = 1
	}
	c := &keyCache{seed: maphash.MakeSeed(), shards: make([]*keyShard, n), mask: uint64(n - 1)}
	for i := range c.shards {
		c.shards[i] = &keyShard{max: perShard, m: make(map[string]*list.Element, perShard), ll: list.New()}
	}
	return c
}

func (c *keyCache) shard(pubkey []byte) *keyShard {
	var h maphash.Hash
	h.SetSeed(c.seed)
	_, _ = h.Write(pubkey)
	return c.shards[h.Sum64()&c.mask]
}

func (c *keyCache) get(pubkey []byte) (keyEntry, bool) {
	s := c.shard(pubkey)
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.m[string(pubkey)]; ok {
		s.ll.MoveToFront(el)
		return el.Value.(*lruItem).entry, true
	}
	return keyEntry{}, false
}

func (c *keyCache) put(pubkey []byte, entry keyEntry) {
	s := c.shard(pubkey)
	key := string(pubkey)
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.m[key]; ok {
		el.Value.(*lruItem).entry = entry
		s.ll.MoveToFront(el)
		return
	}
	s.m[key] = s.ll.PushFront(&lruItem{pubkey: key, entry: entry})
	for s.ll.Len() > s.max {
		back := s.ll.Back()
		if back == nil {
			break
		}
		s.ll.Remove(back)
		delete(s.m, back.Value.(*lruItem).pubkey)
	}
}
