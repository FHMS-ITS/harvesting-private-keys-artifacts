package smallbloom

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	bloom "github.com/bits-and-blooms/bloom/v3"
	"golang.org/x/sys/unix"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const MaxBitsCeiling = 32

type Params struct {
	Curve   int16
	MaxBits int
	FP      float64
	Path    string
}

type Filter struct {
	bf     *bloom.BloomFilter
	params Params
	region []byte
}

var ErrNotBuilt = errors.New("smallbloom: filter not built")

func (p Params) resolve() (want header, wordCount uint64, ops curveOps, err error) {
	if p.MaxBits < 1 || p.MaxBits > MaxBitsCeiling {
		return header{}, 0, nil, fmt.Errorf("smallbloom: maxBits %d out of range [1, %d]", p.MaxBits, MaxBitsCeiling)
	}
	if p.FP <= 0 || p.FP >= 1 {
		return header{}, 0, nil, fmt.Errorf("smallbloom: fp %g out of range (0, 1)", p.FP)
	}
	if p.Path == "" {
		return header{}, 0, nil, fmt.Errorf("smallbloom: empty filter path")
	}
	ops, err = opsFor(p.Curve)
	if err != nil {
		return header{}, 0, nil, err
	}
	n := uint64(1)<<uint(p.MaxBits) - 1
	m, k := bloom.EstimateParameters(uint(n), p.FP)
	want = header{
		curve:     p.Curve,
		maxBits:   uint32(p.MaxBits),
		fp:        p.FP,
		m:         uint64(m),
		k:         uint64(k),
		elements:  n,
		genDigest: ops.generatorDigest(),
	}
	return want, (uint64(m) + 63) / 64, ops, nil
}

func Open(p Params, log *slog.Logger) (*Filter, error) {
	want, wordCount, ops, err := p.resolve()
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(p.Path); statErr == nil {
		f, lerr := loadMapped(p, want, wordCount)
		switch {
		case lerr == nil:
			log.Info("loaded small-nonce bloom", "path", p.Path, "curve", p.Curve, "max_bits", p.MaxBits, "bits", want.m, "hashes", want.k)
			return f, nil
		case errors.Is(lerr, errStale):
			log.Warn("small-nonce bloom stale; rebuilding", "path", p.Path, "curve", p.Curve)
		case errors.Is(lerr, errForeignFile):
			return nil, fmt.Errorf("smallbloom: %s holds a non-bloom file; refusing to overwrite it", p.Path)
		case errors.Is(lerr, errWrongCurve):
			return nil, fmt.Errorf("smallbloom: %s holds a filter for a different curve; refusing to "+
				"overwrite it (each curve needs its own file)", p.Path)
		default:
			return nil, fmt.Errorf("load small-nonce bloom %s: %w", p.Path, lerr)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat small-nonce bloom %s: %w", p.Path, statErr)
	}

	return buildAndPersist(p, want, wordCount, ops, log)
}

func OpenExisting(p Params, log *slog.Logger) (*Filter, error) {
	want, wordCount, _, err := p.resolve()
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(p.Path); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, ErrNotBuilt
		}
		return nil, fmt.Errorf("stat small-nonce bloom %s: %w", p.Path, statErr)
	}
	f, lerr := loadMapped(p, want, wordCount)
	switch {
	case lerr == nil:
		log.Info("loaded small-nonce bloom", "path", p.Path, "curve", p.Curve, "max_bits", p.MaxBits)
		return f, nil
	case errors.Is(lerr, errStale):
		return nil, fmt.Errorf("smallbloom: %s was built with different parameters than the running "+
			"config (max_bits/fp); rebuild it with `bn build-small-nonce-bloom`", p.Path)
	case errors.Is(lerr, errForeignFile):
		return nil, fmt.Errorf("smallbloom: %s holds a non-bloom file", p.Path)
	case errors.Is(lerr, errWrongCurve):
		return nil, fmt.Errorf("smallbloom: %s holds a filter for a different curve", p.Path)
	default:
		return nil, fmt.Errorf("load small-nonce bloom %s: %w", p.Path, lerr)
	}
}

func (f *Filter) MayContain(r []byte) bool { return f.bf.Test(r) }

func (f *Filter) MayContainTwoSided(r []byte) bool {
	if f.bf.Test(r) {
		return true
	}
	if twin, ok := negationTwin(f.params.Curve, r); ok {
		return f.bf.Test(twin)
	}
	return false
}

func negationTwin(curve int16, r []byte) (twin []byte, ok bool) {
	switch curve {
	case int16(v1.Curve_CURVE_EDWARDS25519), int16(v1.Curve_CURVE_EDWARDS448):
		if len(r) == 0 {
			return nil, false
		}
		twin = append([]byte(nil), r...)
		twin[len(twin)-1] ^= 0x80
		return twin, true
	default:
		return nil, false
	}
}

func (f *Filter) Close() error {
	if f.region == nil {
		return nil
	}
	region := f.region
	f.region = nil
	if err := unix.Munmap(region); err != nil {
		return fmt.Errorf("smallbloom: munmap: %w", err)
	}
	return nil
}
