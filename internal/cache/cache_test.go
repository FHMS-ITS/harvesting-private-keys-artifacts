package cache

import (
	"context"
	"errors"
	"testing"
)

func TestSourcesLookupHitAndMiss(t *testing.T) {
	c := NewSources(func(context.Context) (map[string]bool, error) {
		return map[string]bool{"bitcoin": true, "tls": false}, nil
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if norm, ok := c.Normalized("bitcoin"); !ok || !norm {
		t.Errorf("bitcoin = (%v, %v), want (true, true)", norm, ok)
	}
	if norm, ok := c.Normalized("tls"); !ok || norm {
		t.Errorf("tls = (%v, %v), want (false, true)", norm, ok)
	}
	if _, ok := c.Normalized("unregistered"); ok {
		t.Error("unregistered source reported as known")
	}
}

func TestSourcesBeforeRefreshKnowsNothing(t *testing.T) {
	c := NewSources(func(context.Context) (map[string]bool, error) { return nil, nil })
	if _, ok := c.Normalized("bitcoin"); ok {
		t.Error("source known before any Refresh")
	}
}

func TestSourcesRefreshPropagatesLoadError(t *testing.T) {
	want := errors.New("db down")
	c := NewSources(func(context.Context) (map[string]bool, error) { return nil, want })
	if err := c.Refresh(context.Background()); !errors.Is(err, want) {
		t.Fatalf("Refresh err = %v, want %v", err, want)
	}
}

func TestSourcesNormalizedOrRefreshFindsLateRegistration(t *testing.T) {
	reg := map[string]bool{}
	calls := 0
	c := NewSources(func(context.Context) (map[string]bool, error) {
		calls++
		out := make(map[string]bool, len(reg))
		for k, v := range reg {
			out[k] = v
		}
		return out, nil
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	reg["newsrc"] = true
	if _, ok := c.Normalized("newsrc"); ok {
		t.Fatal("stale snapshot already knows newsrc")
	}
	if norm, ok := c.NormalizedOrRefresh(context.Background(), "newsrc"); !ok || !norm {
		t.Fatalf("NormalizedOrRefresh(newsrc) = (%v, %v), want (true, true)", norm, ok)
	}
	if calls != 2 {
		t.Fatalf("loader called %d times, want 2 (initial + one on-miss reload)", calls)
	}
}

func TestSourcesNormalizedOrRefreshThrottlesMisses(t *testing.T) {
	calls := 0
	c := NewSources(func(context.Context) (map[string]bool, error) {
		calls++
		return map[string]bool{}, nil
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, ok := c.NormalizedOrRefresh(context.Background(), "ghost"); ok {
		t.Fatal("ghost reported known")
	}
	if _, ok := c.NormalizedOrRefresh(context.Background(), "ghost"); ok {
		t.Fatal("ghost reported known")
	}
	if calls != 2 {
		t.Fatalf("loader called %d times, want 2 (initial + one throttled on-miss)", calls)
	}
}

func TestSourcesRefreshSwapsSnapshot(t *testing.T) {
	snap := map[string]bool{"a": false}
	c := NewSources(func(context.Context) (map[string]bool, error) { return snap, nil })
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	snap = map[string]bool{"b": true}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, ok := c.Normalized("a"); ok {
		t.Error("stale source still present after refresh")
	}
	if norm, ok := c.Normalized("b"); !ok || !norm {
		t.Errorf("b = (%v, %v), want (true, true)", norm, ok)
	}
}
