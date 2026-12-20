package smallbloom

import (
	"runtime"
	"sync/atomic"

	bloom "github.com/bits-and-blooms/bloom/v3"
	"golang.org/x/sync/errgroup"
)

func buildWorkers() int {
	n := runtime.GOMAXPROCS(0)
	if n < 1 {
		n = 1
	}
	return n
}

func buildConcurrent(bits []uint64, m uint64, k uint, ops curveOps, elements uint64) error {
	if elements == 0 {
		return nil
	}
	w := uint64(buildWorkers())
	if w > elements {
		w = elements
	}

	var g errgroup.Group
	span := (elements + w - 1) / w
	for i := uint64(0); i < w; i++ {
		start := 1 + i*span
		if start > elements {
			break
		}
		end := start + span
		if end > elements+1 {
			end = elements + 1
		}
		g.Go(func() error {
			return ops.walkSegment(start, end, func(r []byte) error {
				for _, loc := range bloom.Locations(r, k) {
					idx := loc % m
					atomic.OrUint64(&bits[idx>>6], uint64(1)<<(idx&63))
				}
				return nil
			})
		})
	}
	return g.Wait()
}
