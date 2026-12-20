package dispatch

import (
	"testing"
	"time"
)

func TestDebounceRemaining(t *testing.T) {
	base := time.Unix(1_000_000, 0)
	const floor = 100 * time.Millisecond
	cases := []struct {
		name      string
		lastSweep time.Time
		now       time.Time
		want      time.Duration
	}{
		{"zero lastSweep sweeps immediately", time.Time{}, base, 0},
		{"elapsed past floor no wait", base, base.Add(200 * time.Millisecond), 0},
		{"elapsed exactly floor no wait", base, base.Add(floor), 0},
		{"elapsed under floor waits the remainder", base, base.Add(30 * time.Millisecond), 70 * time.Millisecond},
		{"no elapsed waits the full floor", base, base, floor},
	}
	for _, c := range cases {
		if got := debounceRemaining(c.lastSweep, floor, c.now); got != c.want {
			t.Errorf("%s: debounceRemaining(%s elapsed, floor %s)=%s, want %s",
				c.name, c.now.Sub(c.lastSweep), floor, got, c.want)
		}
	}
}
