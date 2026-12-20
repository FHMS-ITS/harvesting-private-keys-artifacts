package registry

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/linxGnu/grocksdb"
)

const (
	tagOwner byte = 1
	tagSmall byte = 2
)

type Registry struct {
	db    *grocksdb.OptimisticTransactionDB
	base  *grocksdb.DB
	ro    *grocksdb.ReadOptions
	wo    *grocksdb.WriteOptions
	to    *grocksdb.OptimisticTransactionOptions
	cache *grocksdb.Cache
}

const (
	blockCacheBytes = 8 << 30
	bloomBits       = 10
	memtableBytes   = 256 << 20
	memtableCount   = 3
)

func Open(dir string) (*Registry, error) {
	cache := grocksdb.NewLRUCache(blockCacheBytes)
	opened := false
	defer func() {
		if !opened {
			cache.Destroy()
		}
	}()
	bbto := grocksdb.NewDefaultBlockBasedTableOptions()
	bbto.SetBlockCache(cache)
	bbto.SetFilterPolicy(grocksdb.NewBloomFilter(bloomBits))

	opts := grocksdb.NewDefaultOptions()
	defer opts.Destroy()
	defer bbto.Destroy()
	opts.SetCreateIfMissing(true)
	opts.SetBlockBasedTableFactory(bbto)
	opts.SetCompression(grocksdb.LZ4Compression)
	opts.SetWriteBufferSize(memtableBytes)
	opts.SetMaxWriteBufferNumber(memtableCount)
	opts.SetAllowConcurrentMemtableWrites(true)
	opts.SetEnablePipelinedWrite(true)
	db, err := grocksdb.OpenOptimisticTransactionDb(opts, dir)
	if err != nil {
		return nil, fmt.Errorf("open registry at %q: %w", dir, err)
	}
	wo := grocksdb.NewDefaultWriteOptions()
	wo.DisableWAL(false)
	wo.SetSync(false)
	to := grocksdb.NewDefaultOptimisticTransactionOptions()
	to.SetSetSnapshot(true)
	opened = true
	return &Registry{
		db:    db,
		base:  db.GetBaseDB(),
		ro:    grocksdb.NewDefaultReadOptions(),
		wo:    wo,
		to:    to,
		cache: cache,
	}, nil
}

func (rg *Registry) Close() {
	rg.ro.Destroy()
	rg.wo.Destroy()
	rg.to.Destroy()
	rg.db.CloseBaseDB(rg.base)
	rg.db.Close()
	rg.cache.Destroy()
}

type Sighting struct {
	FirstSighting bool
	Owner         int64
	SmallNonce    bool
	K             int64
}

type SmallNoncePoint struct {
	R     []byte
	Curve int16
	K     int64
}

func (rg *Registry) SeedSmallNonces(points []SmallNoncePoint) error {
	if len(points) == 0 {
		return nil
	}
	wb := grocksdb.NewWriteBatch()
	defer wb.Destroy()
	for _, p := range points {
		wb.Put(encodeKey(p.Curve, p.R), encodeSmall(p.K))
	}
	if err := rg.base.Write(rg.wo, wb); err != nil {
		return fmt.Errorf("registry seed %d small-nonce points: %w", len(points), err)
	}
	return nil
}

func (rg *Registry) GetOrInsert(curve int16, ownerKeyID int64, rs [][]byte) ([]Sighting, error) {
	if len(rs) == 0 {
		return nil, nil
	}
	var txn *grocksdb.Transaction
	defer func() {
		if txn != nil {
			txn.Destroy()
		}
	}()
	for attempt := 1; attempt <= maxCommitAttempts; attempt++ {
		txn = rg.db.TransactionBegin(rg.wo, rg.to, txn)
		out, err := rg.getOrInsertTxn(txn, curve, ownerKeyID, rs)
		if err != nil {
			return nil, err
		}
		switch err := txn.Commit(); {
		case err == nil:
			return out, nil
		case isBusy(err):
			continue
		default:
			return nil, fmt.Errorf("registry commit (curve=%d, %d points): %w", curve, len(rs), err)
		}
	}
	return nil, fmt.Errorf("registry commit (curve=%d, %d points): still conflicting after %d attempts",
		curve, len(rs), maxCommitAttempts)
}

func (rg *Registry) Flush() error {
	fo := grocksdb.NewDefaultFlushOptions()
	defer fo.Destroy()
	fo.SetWait(true)
	if err := rg.base.Flush(fo); err != nil {
		return fmt.Errorf("registry flush: %w", err)
	}
	return nil
}

func (rg *Registry) EstimateKeys() (int64, error) {
	prop := rg.base.GetProperty("rocksdb.estimate-num-keys")
	if prop == "" {
		return 0, fmt.Errorf("registry estimate-num-keys: property unavailable")
	}
	n, err := strconv.ParseInt(prop, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("registry estimate-num-keys %q: %w", prop, err)
	}
	return n, nil
}

func (rg *Registry) DeleteAll() error {
	wb := grocksdb.NewWriteBatch()
	defer wb.Destroy()
	wb.DeleteRange(keyspaceStart, keyspaceLimit)
	if err := rg.base.Write(rg.wo, wb); err != nil {
		return fmt.Errorf("registry delete all: %w", err)
	}
	rg.base.CompactRange(grocksdb.Range{Start: keyspaceStart, Limit: keyspaceLimit})
	return nil
}

func (rg *Registry) PruneOwnersForCurve(curve int16) (deleted, kept int64, err error) {
	lo := encodeKey(curve, nil)
	hi := encodeKey(curve+1, nil)
	it := rg.base.NewIterator(rg.ro)
	defer it.Close()
	wb := grocksdb.NewWriteBatch()
	defer wb.Destroy()
	const flushEvery = 100_000
	pending := 0
	flush := func() error {
		if pending == 0 {
			return nil
		}
		if werr := rg.base.Write(rg.wo, wb); werr != nil {
			return fmt.Errorf("prune owners curve=%d: write delete batch: %w", curve, werr)
		}
		wb.Clear()
		pending = 0
		return nil
	}
	for it.Seek(lo); it.Valid(); it.Next() {
		k := it.Key()
		key := k.Data()
		if bytes.Compare(key, hi) >= 0 {
			k.Free()
			break
		}
		v := it.Value()
		val := v.Data()
		isOwner := len(val) == 9 && val[0] == tagOwner
		v.Free()
		if isOwner {
			wb.Delete(key)
			pending++
			deleted++
		} else {
			kept++
		}
		k.Free()
		if pending >= flushEvery {
			if ferr := flush(); ferr != nil {
				return deleted, kept, ferr
			}
		}
	}
	if ierr := it.Err(); ierr != nil {
		return deleted, kept, fmt.Errorf("prune owners curve=%d: iterate: %w", curve, ierr)
	}
	if ferr := flush(); ferr != nil {
		return deleted, kept, ferr
	}
	rg.base.CompactRange(grocksdb.Range{Start: lo, Limit: hi})
	return deleted, kept, nil
}

const maxRBytes = 66

const maxKeyLen = 2 + maxRBytes

var (
	keyspaceStart = []byte{}
	keyspaceLimit = bytes.Repeat([]byte{0xff}, maxKeyLen+1)
)

func (rg *Registry) Get(curve int16, r []byte) (Sighting, bool, error) {
	handle, err := rg.base.GetPinned(rg.ro, encodeKey(curve, r))
	if err != nil {
		return Sighting{}, false, fmt.Errorf("registry get (curve=%d r=%x): %w", curve, r, err)
	}
	defer handle.Destroy()
	if !handle.Exists() {
		return Sighting{}, false, nil
	}
	s, err := decodeValue(handle.Data())
	if err != nil {
		return Sighting{}, false, fmt.Errorf("registry decode (curve=%d r=%x): %w", curve, r, err)
	}
	return s, true, nil
}

func (rg *Registry) getOrInsertTxn(txn *grocksdb.Transaction, curve int16, ownerKeyID int64, rs [][]byte) ([]Sighting, error) {
	out := make([]Sighting, len(rs))
	for i, r := range rs {
		key := encodeKey(curve, r)
		handle, err := txn.GetPinnedForUpdate(rg.ro, key)
		if err != nil {
			return nil, fmt.Errorf("registry get (curve=%d r=%x): %w", curve, r, err)
		}
		if handle.Exists() {
			s, decErr := decodeValue(handle.Data())
			handle.Destroy()
			if decErr != nil {
				return nil, fmt.Errorf("registry decode (curve=%d r=%x): %w", curve, r, decErr)
			}
			out[i] = s
			continue
		}
		handle.Destroy()
		out[i] = Sighting{FirstSighting: true, Owner: ownerKeyID}
		if err := txn.Put(key, encodeOwner(ownerKeyID)); err != nil {
			return nil, fmt.Errorf("registry put (curve=%d r=%x): %w", curve, r, err)
		}
	}
	return out, nil
}

const maxCommitAttempts = 4096

const rocksBusy = "Resource busy"

func isBusy(err error) bool {
	return strings.HasPrefix(err.Error(), rocksBusy)
}

func encodeKey(curve int16, r []byte) []byte {
	key := make([]byte, 2+len(r))
	binary.LittleEndian.PutUint16(key, uint16(curve))
	copy(key[2:], r)
	return key
}

func encodeOwner(keyID int64) []byte {
	v := make([]byte, 9)
	v[0] = tagOwner
	binary.BigEndian.PutUint64(v[1:], uint64(keyID))
	return v
}

func encodeSmall(k int64) []byte {
	v := make([]byte, 9)
	v[0] = tagSmall
	binary.BigEndian.PutUint64(v[1:], uint64(k))
	return v
}

func decodeValue(data []byte) (Sighting, error) {
	if len(data) != 9 {
		return Sighting{}, fmt.Errorf("registry value is %d bytes, want 9", len(data))
	}
	switch data[0] {
	case tagOwner:
		return Sighting{Owner: int64(binary.BigEndian.Uint64(data[1:]))}, nil
	case tagSmall:
		return Sighting{SmallNonce: true, K: int64(binary.BigEndian.Uint64(data[1:]))}, nil
	default:
		return Sighting{}, fmt.Errorf("registry value has unknown tag %d", data[0])
	}
}
