package registry

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

const bundleSize = 100

func randPoints(seed int64, n int) [][]byte {
	rng := rand.New(rand.NewSource(seed))
	out := make([][]byte, n)
	for i := range out {
		r := make([]byte, 32)
		rng.Read(r)
		out[i] = r
	}
	return out
}

func BenchmarkGetOrInsert(b *testing.B) {
	rg := openTempB(b)
	pts := randPoints(1, b.N*bundleSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rg.GetOrInsert(1, int64(i), pts[i*bundleSize:(i+1)*bundleSize]); err != nil {
			b.Fatalf("GetOrInsert: %v", err)
		}
	}
	b.StopTimer()
}

func BenchmarkGetOrInsertWithSecondaryIndex(b *testing.B) {
	rg := openTempB(b)
	pts := randPoints(1, b.N*bundleSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := getOrInsertWithIndex(rg, 1, int64(i), pts[i*bundleSize:(i+1)*bundleSize]); err != nil {
			b.Fatalf("GetOrInsert+index: %v", err)
		}
	}
	b.StopTimer()
}

func getOrInsertWithIndex(rg *Registry, curve int16, ownerKeyID int64, rs [][]byte) error {
	txn := rg.db.TransactionBegin(rg.wo, rg.to, nil)
	defer txn.Destroy()
	for _, r := range rs {
		key := encodeKey(curve, r)
		handle, err := txn.GetPinnedForUpdate(rg.ro, key)
		if err != nil {
			return err
		}
		exists := handle.Exists()
		handle.Destroy()
		if exists {
			continue
		}
		if err := txn.Put(key, encodeOwner(ownerKeyID)); err != nil {
			return err
		}
		idx := make([]byte, 8+len(key))
		binary.BigEndian.PutUint64(idx, uint64(ownerKeyID))
		copy(idx[8:], key)
		if err := txn.Put(idx, nil); err != nil {
			return err
		}
	}
	return txn.Commit()
}

func openTempB(b *testing.B) *Registry {
	b.Helper()
	rg, err := Open(b.TempDir())
	if err != nil {
		b.Fatalf("open registry: %v", err)
	}
	b.Cleanup(rg.Close)
	return rg
}
