package pgstore_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

func bySourcePGSQL(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/grafana/dashboards/lab-screen.json")
	if err != nil {
		t.Fatalf("read lab-screen.json: %v", err)
	}
	var d struct {
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				RefID  string `json:"refId"`
				RawSQL string `json:"rawSql"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("parse lab-screen.json: %v", err)
	}
	for _, p := range d.Panels {
		if p.Title != "By source" {
			continue
		}
		for _, tg := range p.Targets {
			if tg.RefID == "A" {
				return tg.RawSQL
			}
		}
	}
	t.Fatal(`lab-screen "By source" panel: Postgres target (refId "A") not found`)
	return ""
}

func seedBrokenKey(t *testing.T, pubkey []byte, source string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, status) VALUES ($1,$2,1,1,2)`,
		pubkey, source); err != nil {
		t.Fatalf("seed key %x/%s: %v", pubkey, source, err)
	}
}

func seedBreakClass(t *testing.T, pubkey []byte, source string, class int16) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.key_break_class (pubkey, source, class, replay) VALUES ($1,$2,$3,NULL)`,
		pubkey, source, class); err != nil {
		t.Fatalf("seed class %x/%s/%d: %v", pubkey, source, class, err)
	}
}

func seedSourceStatsRow(t *testing.T, source string, sigs, keys int64) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.source_stats (source, signatures, keys) VALUES ($1,$2,$3)`,
		source, sigs, keys); err != nil {
		t.Fatalf("seed source_stats %s: %v", source, err)
	}
}

func TestLabScreenBySourceClassification(t *testing.T) {
	reset(t)
	registerSource(t, "bitcoin", false)

	k1 := []byte("bysrc-k1")
	seedBrokenKey(t, k1, "bitcoin")
	seedBreakClass(t, k1, "bitcoin", 1)
	k2 := []byte("bysrc-k2")
	seedBrokenKey(t, k2, "bitcoin")
	seedBreakClass(t, k2, "bitcoin", 1)
	seedBreakClass(t, k2, "bitcoin", 3)
	k3 := []byte("bysrc-k3")
	seedBrokenKey(t, k3, "bitcoin")
	seedBreakClass(t, k3, "bitcoin", 3)
	seedBreakClass(t, k3, "bitcoin", 4)
	k4 := []byte("bysrc-k4")
	seedBrokenKey(t, k4, "@pooled")
	seedBreakClass(t, k4, "@pooled", 1)
	k5 := []byte("bysrc-k5")
	seedBrokenKey(t, k5, "bitcoin")
	seedBrokenKey(t, k5, "ethereum")
	seedBreakClass(t, k5, "bitcoin", 1)

	seedSourceStatsRow(t, "bitcoin", 100, 5)
	seedSourceStatsRow(t, "ethereum", 50, 2)

	type rec struct{ keys, signatures, recovered, trivial, hnp int64 }
	got := map[string]rec{}
	rows, err := pool.Query(context.Background(), bySourcePGSQL(t))
	if err != nil {
		t.Fatalf("run By-source query: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var src string
		var r rec
		if err := rows.Scan(&src, &r.keys, &r.signatures, &r.recovered, &r.trivial, &r.hnp); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got[src] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	want := map[string]rec{
		"bitcoin":  {keys: 5, signatures: 100, recovered: 4, trivial: 2, hnp: 2},
		"ethereum": {keys: 2, signatures: 50, recovered: 1, trivial: 0, hnp: 0},
		"@pooled":  {keys: 0, signatures: 0, recovered: 1, trivial: 0, hnp: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d rows %+v, want %d %+v", len(got), got, len(want), want)
	}
	for src, w := range want {
		if got[src] != w {
			t.Errorf("source %q = %+v, want %+v", src, got[src], w)
		}
	}
	if _, ok := got["@pooled"]; !ok {
		t.Error("@pooled row must appear (decision: add it anyway)")
	}
}
