package main

import (
	"math"
	"testing"

	"bn/internal/schedule"
)

func TestSchedulePoolSize(t *testing.T) {
	reserve := int64(schedule.PoolConnReserve)

	t.Run("serial default sizes pool to 1 + reserve", func(t *testing.T) {
		got, err := schedulePoolSize(1)
		if err != nil || int64(got) != 1+reserve {
			t.Fatalf("got %d, err %v; want %d, nil", got, err, 1+reserve)
		}
	})

	t.Run("a high degree is accepted (no fixed cap) and sizes the pool to match", func(t *testing.T) {
		got, err := schedulePoolSize(64)
		if err != nil || int64(got) != 64+reserve {
			t.Fatalf("got %d, err %v; want %d, nil", got, err, 64+reserve)
		}
	})

	t.Run("below one fails loud", func(t *testing.T) {
		for _, c := range []int{0, -5} {
			if got, err := schedulePoolSize(c); err == nil {
				t.Fatalf("schedulePoolSize(%d) = %d, nil; want an error", c, got)
			}
		}
	})

	t.Run("pool-size overflow of int32 fails loud", func(t *testing.T) {
		if got, err := schedulePoolSize(math.MaxInt32); err == nil {
			t.Fatalf("schedulePoolSize(MaxInt32) = %d, nil; want an overflow error", got)
		}
	})

	t.Run("the largest non-overflowing degree is accepted", func(t *testing.T) {
		maxDegree := math.MaxInt32 - int(reserve)
		got, err := schedulePoolSize(maxDegree)
		if err != nil || int64(got) != math.MaxInt32 {
			t.Fatalf("got %d, err %v; want %d, nil", got, err, int64(math.MaxInt32))
		}
	})
}
