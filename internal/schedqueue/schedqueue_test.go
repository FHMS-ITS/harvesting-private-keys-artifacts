package schedqueue

import (
	"encoding/json"
	"os"
	"testing"
)

func TestShardQueueNaming(t *testing.T) {
	cases := []struct {
		base  string
		shard int
		want  string
	}{
		{ScheduledBase, 0, "attack.scheduled"},
		{ScheduledBase, 1, "attack.scheduled.1"},
		{ScheduledBase, 3, "attack.scheduled.3"},
		{ResultBase, 0, "attack.result"},
		{ResultBase, 2, "attack.result.2"},
	}
	for _, c := range cases {
		if got := ShardQueue(c.base, c.shard); got != c.want {
			t.Errorf("ShardQueue(%q, %d) = %q, want %q", c.base, c.shard, got, c.want)
		}
	}
}

func TestAllShardQueues(t *testing.T) {
	if got := AllShardQueues(ScheduledBase, 1); len(got) != 1 || got[0] != "attack.scheduled" {
		t.Fatalf("AllShardQueues(N=1) = %v, want [attack.scheduled]", got)
	}
	got := AllShardQueues(ScheduledBase, 4)
	want := []string{"attack.scheduled", "attack.scheduled.1", "attack.scheduled.2", "attack.scheduled.3"}
	if len(got) != len(want) {
		t.Fatalf("AllShardQueues(N=4) = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("AllShardQueues[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestShardNamesGoldenFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/shards.json")
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fixture struct {
		Names []struct {
			Base  string `json:"base"`
			Shard int    `json:"shard"`
			Name  string `json:"name"`
		} `json:"names"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	if len(fixture.Names) == 0 {
		t.Fatal("golden fixture has no naming cases")
	}
	for _, n := range fixture.Names {
		if got := ShardQueue(n.Base, n.Shard); got != n.Name {
			t.Errorf("golden: ShardQueue(%q, %d) = %q, want %q", n.Base, n.Shard, got, n.Name)
		}
	}
}

func TestPerShardPrefetch(t *testing.T) {
	cases := []struct{ total, n, want int }{
		{1, 4, 1},
		{10, 4, 3},
		{8, 4, 2},
		{512, 4, 128},
		{2, 1, 2},
		{1, 1, 1},
	}
	for _, c := range cases {
		if got := PerShardPrefetch(c.total, c.n); got != c.want {
			t.Errorf("PerShardPrefetch(%d, %d) = %d, want %d", c.total, c.n, got, c.want)
		}
	}
}

func TestRoundRobinSpread(t *testing.T) {
	rr := NewRoundRobin(ScheduledBase, 4, 0)
	want := []string{
		"attack.scheduled", "attack.scheduled.1", "attack.scheduled.2", "attack.scheduled.3",
		"attack.scheduled", "attack.scheduled.1",
	}
	for i, w := range want {
		if got := rr.Next(); got != w {
			t.Errorf("Next() call %d = %q, want %q", i, got, w)
		}
	}
}

func TestRoundRobinSeeded(t *testing.T) {
	rr := NewRoundRobin(ScheduledBase, 4, 6)
	want := []string{"attack.scheduled.2", "attack.scheduled.3", "attack.scheduled", "attack.scheduled.1"}
	for i, w := range want {
		if got := rr.Next(); got != w {
			t.Errorf("seeded Next() call %d = %q, want %q", i, got, w)
		}
	}
}

func TestRoundRobinSingleShard(t *testing.T) {
	rr := NewRoundRobin(ResultBase, 1, 0)
	for i := 0; i < 3; i++ {
		if got := rr.Next(); got != "attack.result" {
			t.Errorf("N=1 Next() call %d = %q, want attack.result", i, got)
		}
	}
}

func TestParseShardsFailsLoud(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		present bool
		want    int
		wantErr bool
	}{
		{"unset defaults to 1", "", false, 1, false},
		{"one", "1", true, 1, false},
		{"four", "4", true, 4, false},
		{"set-but-empty fails", "", true, 0, true},
		{"zero fails", "0", true, 0, true},
		{"negative fails", "-1", true, 0, true},
		{"non-int fails", "x", true, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseShards(c.raw, c.present)
			if c.wantErr {
				if err == nil {
					t.Fatalf("ParseShards(%q, %v) = %d, nil; want error", c.raw, c.present, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseShards(%q, %v) unexpected error: %v", c.raw, c.present, err)
			}
			if got != c.want {
				t.Errorf("ParseShards(%q, %v) = %d, want %d", c.raw, c.present, got, c.want)
			}
		})
	}
}

func TestShardForPubkeyStable(t *testing.T) {
	const n = 8
	keys := [][]byte{
		{0x02, 0xaa, 0xbb, 0xcc},
		{0x03},
		[]byte("a-32-byte-x-only-schnorr-pubkey!"),
		{},
	}
	for _, k := range keys {
		first := ShardForPubkey(k, n)
		if first < 0 || first >= n {
			t.Fatalf("ShardForPubkey(%x, %d) = %d, want in [0,%d)", k, n, first, n)
		}
		for i := 0; i < 50; i++ {
			if got := ShardForPubkey(k, n); got != first {
				t.Fatalf("ShardForPubkey(%x) not stable: call %d = %d, first = %d", k, i, got, first)
			}
		}
	}
}

func TestIngestShards(t *testing.T) {
	if DefaultIngestShards != 8 {
		t.Fatalf("DefaultIngestShards = %d, want 8", DefaultIngestShards)
	}
	t.Run("unset defaults to 8", func(t *testing.T) {
		os.Unsetenv(IngestShardsEnv)
		got, err := IngestShards()
		if err != nil || got != DefaultIngestShards {
			t.Fatalf("IngestShards() unset = %d, %v; want %d, nil", got, err, DefaultIngestShards)
		}
	})
	t.Run("valid value parses", func(t *testing.T) {
		t.Setenv(IngestShardsEnv, "16")
		got, err := IngestShards()
		if err != nil || got != 16 {
			t.Fatalf("IngestShards()=16 gave %d, %v; want 16, nil", got, err)
		}
	})
	t.Run("set-but-invalid fails loud", func(t *testing.T) {
		t.Setenv(IngestShardsEnv, "0")
		if got, err := IngestShards(); err == nil {
			t.Fatalf("IngestShards()=0 = %d, nil; want error", got)
		}
	})
}

func TestShardForPubkeyDistributes(t *testing.T) {
	const n = 8
	hit := make(map[int]bool)
	for i := 0; i < 2000; i++ {
		pk := []byte{byte(i), byte(i >> 8), 0x02}
		s := ShardForPubkey(pk, n)
		if s < 0 || s >= n {
			t.Fatalf("ShardForPubkey out of range: %d", s)
		}
		hit[s] = true
	}
	if len(hit) != n {
		t.Errorf("pubkeys reached only %d of %d shards: %v", len(hit), n, hit)
	}
}

func TestParseShardsGoldenFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/shards.json")
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fixture struct {
		Parse []struct {
			Raw     string `json:"raw"`
			Present bool   `json:"present"`
			OK      bool   `json:"ok"`
			Value   int    `json:"value"`
		} `json:"parse"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	if len(fixture.Parse) == 0 {
		t.Fatal("golden fixture has no parse cases")
	}
	for _, c := range fixture.Parse {
		got, err := ParseShards(c.Raw, c.Present)
		if c.OK {
			if err != nil {
				t.Errorf("golden: ParseShards(%q, %v) unexpected error: %v", c.Raw, c.Present, err)
			} else if got != c.Value {
				t.Errorf("golden: ParseShards(%q, %v) = %d, want %d", c.Raw, c.Present, got, c.Value)
			}
		} else if err == nil {
			t.Errorf("golden: ParseShards(%q, %v) = %d, nil; want error", c.Raw, c.Present, got)
		}
	}
}
