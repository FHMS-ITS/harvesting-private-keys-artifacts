package smallbloom

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"unsafe"

	bloom "github.com/bits-and-blooms/bloom/v3"
	"golang.org/x/sys/unix"
)

const headerSize = 4096

var headerMagic = [8]byte{'B', 'N', 'S', 'B', 'L', 'O', 'O', 'M'}

const headerVersion uint32 = 1

var (
	errForeignFile = errors.New("smallbloom: path holds a non-bloom file")
	errWrongCurve  = errors.New("smallbloom: persisted filter is for a different curve")
	errStale       = errors.New("smallbloom: persisted header does not match config")
)

type header struct {
	curve     int16
	maxBits   uint32
	fp        float64
	m, k      uint64
	elements  uint64
	genDigest [32]byte
}

func (h header) encode() []byte {
	b := make([]byte, headerSize)
	copy(b[0:8], headerMagic[:])
	binary.LittleEndian.PutUint32(b[8:12], headerVersion)
	b[12] = 1
	binary.LittleEndian.PutUint16(b[14:16], uint16(h.curve))
	binary.LittleEndian.PutUint32(b[16:20], h.maxBits)
	binary.LittleEndian.PutUint64(b[20:28], math.Float64bits(h.fp))
	binary.LittleEndian.PutUint64(b[28:36], h.m)
	binary.LittleEndian.PutUint64(b[36:44], h.k)
	binary.LittleEndian.PutUint64(b[44:52], h.elements)
	copy(b[52:84], h.genDigest[:])
	return b
}

func decodeHeader(b []byte, want header) error {
	if len(b) < headerSize {
		return errForeignFile
	}
	if [8]byte(b[0:8]) != headerMagic {
		return errForeignFile
	}
	if binary.LittleEndian.Uint32(b[8:12]) != headerVersion || b[12] != 1 {
		return errStale
	}
	if int16(binary.LittleEndian.Uint16(b[14:16])) != want.curve {
		return errWrongCurve
	}
	got := header{
		curve:    want.curve,
		maxBits:  binary.LittleEndian.Uint32(b[16:20]),
		fp:       math.Float64frombits(binary.LittleEndian.Uint64(b[20:28])),
		m:        binary.LittleEndian.Uint64(b[28:36]),
		k:        binary.LittleEndian.Uint64(b[36:44]),
		elements: binary.LittleEndian.Uint64(b[44:52]),
	}
	copy(got.genDigest[:], b[52:84])
	if got != want {
		return errStale
	}
	return nil
}

func bitsView(region []byte, words uint64) []uint64 {
	return unsafe.Slice((*uint64)(unsafe.Pointer(&region[headerSize])), words)
}

func mmapResident(fd int, length int, write bool) ([]byte, error) {
	prot := unix.PROT_READ
	if write {
		prot |= unix.PROT_WRITE
	}
	region, err := unix.Mmap(fd, 0, length, prot, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return nil, fmt.Errorf("mmap %d bytes: %w", length, err)
	}
	return region, nil
}

func loadMapped(p Params, want header, wordCount uint64) (*Filter, error) {
	f, err := os.Open(p.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}

	hdr := make([]byte, headerSize)
	if _, err := io.ReadFull(f, hdr); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, errForeignFile
		}
		return nil, err
	}
	if err := decodeHeader(hdr, want); err != nil {
		return nil, err
	}
	total := headerSize + int(wordCount*8)
	if fi.Size() != int64(total) {
		return nil, errStale
	}
	region, err := mmapResident(int(f.Fd()), total, false)
	if err != nil {
		return nil, err
	}
	bf := bloom.FromWithM(bitsView(region, wordCount), uint(want.m), uint(want.k))
	return &Filter{bf: bf, params: p, region: region}, nil
}

func buildAndPersist(p Params, want header, wordCount uint64, ops curveOps, log *slog.Logger) (*Filter, error) {
	total := headerSize + int(wordCount*8)
	dir := filepath.Dir(p.Path)
	tmp, err := os.CreateTemp(dir, ".bloom-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp bloom in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	if err := tmp.Truncate(int64(total)); err != nil {
		cleanup()
		return nil, fmt.Errorf("truncate temp bloom to %d: %w", total, err)
	}
	region, err := mmapResident(int(tmp.Fd()), total, true)
	if err != nil {
		cleanup()
		return nil, err
	}

	copy(region[:headerSize], want.encode())
	bits := bitsView(region, wordCount)
	bf := bloom.FromWithM(bits, uint(want.m), uint(want.k))
	log.Info("building small-nonce bloom", "max_bits", p.MaxBits, "fp", p.FP,
		"elements", want.elements, "bits", want.m, "hashes", want.k, "bytes", total)
	if err := buildConcurrent(bits, want.m, uint(want.k), ops, want.elements); err != nil {
		_ = unix.Munmap(region)
		cleanup()
		return nil, fmt.Errorf("build: %w", err)
	}
	if err := unix.Msync(region, unix.MS_SYNC); err != nil {
		_ = unix.Munmap(region)
		cleanup()
		return nil, fmt.Errorf("msync bloom: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = unix.Munmap(region)
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("close temp bloom: %w", err)
	}
	if err := os.Rename(tmpName, p.Path); err != nil {
		_ = unix.Munmap(region)
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("rename temp bloom into place: %w", err)
	}
	return &Filter{bf: bf, params: p, region: region}, nil
}
