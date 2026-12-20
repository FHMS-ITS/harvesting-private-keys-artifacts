package registry

import (
	"bytes"
	"sync"
	"testing"
)

func openTemp(t *testing.T) *Registry {
	t.Helper()
	return openAt(t, t.TempDir())
}

func openAt(t *testing.T, dir string) *Registry {
	t.Helper()
	rg, err := Open(dir)
	if err != nil {
		t.Fatalf("open registry at %q: %v", dir, err)
	}
	t.Cleanup(rg.Close)
	return rg
}

func TestFlush_DrainsTheMemtableToDisk(t *testing.T) {
	rg := openTemp(t)
	rs := make([][]byte, 0, 64)
	for i := 0; i < 64; i++ {
		rs = append(rs, bytes.Repeat([]byte{byte(i)}, 32))
	}
	if _, err := rg.GetOrInsert(1, 70, rs); err != nil {
		t.Fatalf("GetOrInsert: %v", err)
	}
	if got := rg.base.GetProperty("rocksdb.num-files-at-level0"); got != "0" {
		t.Fatalf("before Flush: want 0 L0 files, got %q", got)
	}
	if got := rg.base.GetProperty("rocksdb.cur-size-active-mem-table"); got == "0" {
		t.Fatalf("before Flush: want a non-empty active memtable, got %q", got)
	}

	if err := rg.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	if got := rg.base.GetProperty("rocksdb.num-files-at-level0"); got == "0" {
		t.Fatalf("after Flush: want the memtable written to an L0 file, got %q L0 files", got)
	}
	if got := rg.base.GetProperty("rocksdb.cur-size-active-mem-table-bytes"); got != "0" && got != "" {
		t.Logf("active memtable size after Flush: %q", got)
	}
}

func TestReopen_KeepsBothEntryKinds(t *testing.T) {
	dir := t.TempDir()
	owned := bytes.Repeat([]byte{0x06}, 32)
	seeded := bytes.Repeat([]byte{0x07}, 32)

	func() {
		rg, err := Open(dir)
		if err != nil {
			t.Fatalf("open registry: %v", err)
		}
		defer rg.Close()
		if _, err := rg.GetOrInsert(1, 61, [][]byte{owned}); err != nil {
			t.Fatalf("insert owner point: %v", err)
		}
		if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 1, R: seeded, K: 4}}); err != nil {
			t.Fatalf("seed small nonce: %v", err)
		}
	}()

	rg := openAt(t, dir)
	got, err := rg.GetOrInsert(1, 62, [][]byte{owned})
	if err != nil {
		t.Fatalf("GetOrInsert after reopen: %v", err)
	}
	if got[0].FirstSighting || got[0].Owner != 61 {
		t.Fatalf("after reopen want a collision owned by 61, got %+v", got[0])
	}
	entry, found, err := rg.Get(1, seeded)
	if err != nil || !found {
		t.Fatalf("seeded point after reopen: found=%v err=%v", found, err)
	}
	if !entry.SmallNonce || entry.K != 4 {
		t.Fatalf("seeded point after reopen: want small-nonce k=4, got %+v", entry)
	}
}

func TestGetOrInsert_FirstSightingThenCollision(t *testing.T) {
	rg := openTemp(t)
	r := bytes.Repeat([]byte{0xAB}, 32)

	got, err := rg.GetOrInsert(1, 100, [][]byte{r})
	if err != nil {
		t.Fatalf("first GetOrInsert: %v", err)
	}
	if !got[0].FirstSighting {
		t.Fatalf("first call: want FirstSighting=true, got %+v", got[0])
	}
	if got[0].Owner != 100 {
		t.Fatalf("first call: want owner 100, got %d", got[0].Owner)
	}

	got, err = rg.GetOrInsert(1, 200, [][]byte{r})
	if err != nil {
		t.Fatalf("second GetOrInsert: %v", err)
	}
	if got[0].FirstSighting {
		t.Fatalf("second call: want collision (FirstSighting=false), got %+v", got[0])
	}
	if got[0].Owner != 100 {
		t.Fatalf("collision must report the first owner: want 100, got %d", got[0].Owner)
	}
}

func TestGetOrInsert_WideCurveRIsNotTruncated(t *testing.T) {
	rg := openTemp(t)
	rA := append(bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0xA1}, 34)...)
	rB := append(bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0xB2}, 34)...)

	const wideCurve = int16(4)
	got, err := rg.GetOrInsert(wideCurve, 100, [][]byte{rA})
	if err != nil {
		t.Fatalf("insert rA: %v", err)
	}
	if !got[0].FirstSighting {
		t.Fatalf("rA: want a first sighting, got %+v", got[0])
	}

	got, err = rg.GetOrInsert(wideCurve, 200, [][]byte{rB})
	if err != nil {
		t.Fatalf("insert rB: %v", err)
	}
	if !got[0].FirstSighting {
		t.Fatalf("rB is a DISTINCT point from rA (they differ only after byte 32): "+
			"want a first sighting, got a collision %+v", got[0])
	}

	for _, tc := range []struct {
		name  string
		r     []byte
		owner int64
	}{{"rA", rA, 100}, {"rB", rB, 200}} {
		entry, found, err := rg.Get(wideCurve, tc.r)
		if err != nil || !found {
			t.Fatalf("%s: found=%v err=%v", tc.name, found, err)
		}
		if entry.Owner != tc.owner {
			t.Fatalf("%s: want owner %d, got %d", tc.name, tc.owner, entry.Owner)
		}
	}
}

func TestDeleteAll_ClearsSeedAndOwnerEntries(t *testing.T) {
	rg := openTemp(t)
	owned := bytes.Repeat([]byte{0x04}, 32)
	seeded := bytes.Repeat([]byte{0x05}, 32)
	if _, err := rg.GetOrInsert(1, 77, [][]byte{owned}); err != nil {
		t.Fatalf("insert owner point: %v", err)
	}
	if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 1, R: seeded, K: 3}}); err != nil {
		t.Fatalf("seed small nonce: %v", err)
	}

	if err := rg.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}

	for _, r := range [][]byte{owned, seeded} {
		if _, found, err := rg.Get(1, r); err != nil || found {
			t.Fatalf("after DeleteAll r=%x: want found=false nil err, got found=%v err=%v", r, found, err)
		}
	}
	got, err := rg.GetOrInsert(1, 88, [][]byte{owned})
	if err != nil {
		t.Fatalf("GetOrInsert after DeleteAll: %v", err)
	}
	if !got[0].FirstSighting || got[0].Owner != 88 {
		t.Fatalf("after DeleteAll want a fresh first sighting owned by 88, got %+v", got[0])
	}
}

func TestPruneOwnersForCurve_DeletesOwnersKeepsSeeds(t *testing.T) {
	rg := openTemp(t)
	owned2 := bytes.Repeat([]byte{0x22}, 32)
	seed2 := bytes.Repeat([]byte{0x25}, 32)
	owned1 := bytes.Repeat([]byte{0x11}, 32)
	seed1 := bytes.Repeat([]byte{0x15}, 32)
	if _, err := rg.GetOrInsert(2, 200, [][]byte{owned2}); err != nil {
		t.Fatalf("insert curve2 owner: %v", err)
	}
	if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 2, R: seed2, K: 7}}); err != nil {
		t.Fatalf("seed curve2: %v", err)
	}
	if _, err := rg.GetOrInsert(1, 100, [][]byte{owned1}); err != nil {
		t.Fatalf("insert curve1 owner: %v", err)
	}
	if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 1, R: seed1, K: 9}}); err != nil {
		t.Fatalf("seed curve1: %v", err)
	}

	deleted, kept, err := rg.PruneOwnersForCurve(2)
	if err != nil {
		t.Fatalf("PruneOwnersForCurve(2): %v", err)
	}
	if deleted != 1 || kept != 1 {
		t.Fatalf("prune counts = (deleted=%d, kept=%d), want (1, 1)", deleted, kept)
	}

	if _, found, err := rg.Get(2, owned2); err != nil || found {
		t.Fatalf("curve2 owner after prune: want found=false, got found=%v err=%v", found, err)
	}
	if s, found, err := rg.Get(2, seed2); err != nil || !found || !s.SmallNonce || s.K != 7 {
		t.Fatalf("curve2 seed after prune: want small-nonce k=7 present, got found=%v s=%+v err=%v", found, s, err)
	}
	if s, found, err := rg.Get(1, owned1); err != nil || !found || s.SmallNonce || s.Owner != 100 {
		t.Fatalf("curve1 owner after prune: want owner=100 present, got found=%v s=%+v err=%v", found, s, err)
	}
	if s, found, err := rg.Get(1, seed1); err != nil || !found || !s.SmallNonce || s.K != 9 {
		t.Fatalf("curve1 seed after prune: want small-nonce k=9 present, got found=%v s=%+v err=%v", found, s, err)
	}

	deleted, kept, err = rg.PruneOwnersForCurve(2)
	if err != nil {
		t.Fatalf("PruneOwnersForCurve(2) re-run: %v", err)
	}
	if deleted != 0 || kept != 1 {
		t.Fatalf("idempotent re-run counts = (deleted=%d, kept=%d), want (0, 1)", deleted, kept)
	}

	got, err := rg.GetOrInsert(2, 201, [][]byte{owned2})
	if err != nil {
		t.Fatalf("GetOrInsert after prune: %v", err)
	}
	if !got[0].FirstSighting || got[0].Owner != 201 {
		t.Fatalf("pruned point should reclaim as a fresh first sighting owned by 201, got %+v", got[0])
	}
}

func TestGet_DistinguishesAbsentOwnerAndSmallNonce(t *testing.T) {
	rg := openTemp(t)
	absent := bytes.Repeat([]byte{0x01}, 32)
	owned := bytes.Repeat([]byte{0x02}, 32)
	seeded := bytes.Repeat([]byte{0x03}, 32)

	if _, err := rg.GetOrInsert(1, 42, [][]byte{owned}); err != nil {
		t.Fatalf("seed owner point: %v", err)
	}
	if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 1, R: seeded, K: 9}}); err != nil {
		t.Fatalf("seed small nonce: %v", err)
	}

	if _, found, err := rg.Get(1, absent); err != nil || found {
		t.Fatalf("absent point: want found=false nil err, got found=%v err=%v", found, err)
	}

	got, found, err := rg.Get(1, owned)
	if err != nil || !found {
		t.Fatalf("owner point: want found=true nil err, got found=%v err=%v", found, err)
	}
	if got.SmallNonce || got.Owner != 42 {
		t.Fatalf("owner point: want owner 42, got %+v", got)
	}

	got, found, err = rg.Get(1, seeded)
	if err != nil || !found {
		t.Fatalf("seeded point: want found=true nil err, got found=%v err=%v", found, err)
	}
	if !got.SmallNonce || got.K != 9 {
		t.Fatalf("seeded point: want small-nonce k=9, got %+v", got)
	}

	if _, found, err := rg.Get(2, owned); err != nil || found {
		t.Fatalf("same r under another curve: want found=false nil err, got found=%v err=%v", found, err)
	}
}

func TestGetOrInsert_SeededSmallNoncePointSurvivesARealKey(t *testing.T) {
	rg := openTemp(t)
	r := bytes.Repeat([]byte{0x11}, 32)
	if err := rg.SeedSmallNonces([]SmallNoncePoint{{Curve: 1, R: r, K: 7}}); err != nil {
		t.Fatalf("seed small nonces: %v", err)
	}

	got, err := rg.GetOrInsert(1, 500, [][]byte{r})
	if err != nil {
		t.Fatalf("GetOrInsert on a seeded point: %v", err)
	}
	if got[0].FirstSighting {
		t.Fatalf("a seeded point is not a first sighting: %+v", got[0])
	}
	if !got[0].SmallNonce || got[0].K != 7 {
		t.Fatalf("want small-nonce k=7, got %+v", got[0])
	}
	if got[0].Owner != 0 {
		t.Fatalf("a seeded point has no owner, got %d", got[0].Owner)
	}

	got, err = rg.GetOrInsert(1, 600, [][]byte{r})
	if err != nil {
		t.Fatalf("second GetOrInsert on a seeded point: %v", err)
	}
	if !got[0].SmallNonce || got[0].K != 7 {
		t.Fatalf("seed entry must survive: want small-nonce k=7, got %+v", got[0])
	}
}

func TestGetOrInsert_ConcurrentSinglePointHasExactlyOneWinner(t *testing.T) {
	rg := openTemp(t)
	r := bytes.Repeat([]byte{0x5C}, 32)

	const racers = 16
	results := make([]Sighting, racers)
	errs := make([]error, racers)
	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)
	for i := 0; i < racers; i++ {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			start.Wait()
			got, err := rg.GetOrInsert(1, int64(1000+i), [][]byte{r})
			if err != nil {
				errs[i] = err
				return
			}
			results[i] = got[0]
		}(i)
	}
	start.Done()
	done.Wait()

	winners := 0
	winner := int64(0)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("racer %d: GetOrInsert: %v", i, err)
		}
		if results[i].FirstSighting {
			winners++
			winner = results[i].Owner
		}
	}
	if winners != 1 {
		t.Fatalf("want exactly 1 first-sighting winner, got %d", winners)
	}
	for i := range results {
		if results[i].FirstSighting {
			continue
		}
		if results[i].Owner != winner {
			t.Fatalf("racer %d: loser reports owner %d, want the winner %d", i, results[i].Owner, winner)
		}
	}
}
