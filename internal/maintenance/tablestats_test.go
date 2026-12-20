package maintenance

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func gaugeByTable(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			var table string
			for _, l := range m.GetLabel() {
				if l.GetName() == "table" {
					table = l.GetValue()
				}
			}
			g := m.GetGauge()
			if g == nil {
				t.Fatalf("%s: metric %v is not a gauge", name, m)
			}
			out[table] = g.GetValue()
		}
	}
	return out
}

func tableCount(t *testing.T, ctx context.Context, table string) int64 {
	t.Helper()
	var n int64
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestCollectTableStatsRegularTable(t *testing.T) {
	ctx := context.Background()
	const source = "tablestats-regular-test"
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source)
		 SELECT g, $1 FROM generate_series(1, 1000) g ON CONFLICT DO NOTHING`, source); err != nil {
		t.Fatalf("insert fixture: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM bn.pending_schedule WHERE source = $1", source)
	})
	if _, err := pool.Exec(ctx, "ANALYZE bn.pending_schedule"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	if err := CollectTableStats(ctx, pool, m); err != nil {
		t.Fatalf("CollectTableStats: %v", err)
	}

	want := tableCount(t, ctx, "bn.pending_schedule")
	rows := gaugeByTable(t, reg, "bn_pg_table_rows")
	if got := rows["bn.pending_schedule"]; int64(got) != want {
		t.Fatalf("bn_pg_table_rows{table=bn.pending_schedule} = %v, want %d (reltuples after ANALYZE)", got, want)
	}
	bytesByTable := gaugeByTable(t, reg, "bn_pg_table_bytes")
	if got := bytesByTable["bn.pending_schedule"]; got <= 0 {
		t.Fatalf("bn_pg_table_bytes{table=bn.pending_schedule} = %v, want > 0 for a populated table", got)
	}
}

func TestCollectTableStatsPartitionRollup(t *testing.T) {
	ctx := context.Background()
	const source = "tablestats-partition-test"
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo)
		 SELECT decode(lpad(to_hex(g), 64, '0'), 'hex'), $1, 1, 1
		 FROM generate_series(1, 500) g ON CONFLICT DO NOTHING`, source); err != nil {
		t.Fatalf("insert keys fixture: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM bn.keys WHERE source = $1", source)
	})
	if _, err := pool.Exec(ctx, "ANALYZE bn.keys"); err != nil {
		t.Fatalf("analyze parent: %v", err)
	}

	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	if err := CollectTableStats(ctx, pool, m); err != nil {
		t.Fatalf("CollectTableStats: %v", err)
	}

	rows := gaugeByTable(t, reg, "bn_pg_table_rows")
	bytesByTable := gaugeByTable(t, reg, "bn_pg_table_bytes")

	for _, seen := range []map[string]float64{rows, bytesByTable} {
		for table := range seen {
			if len(table) > len("bn.keys_") && table[:len("bn.keys_")] == "bn.keys_" {
				t.Fatalf("per-leaf series %q leaked; leaves must roll up under bn.keys", table)
			}
		}
	}
	want := tableCount(t, ctx, "bn.keys")
	if got, ok := rows["bn.keys"]; !ok {
		t.Fatalf("bn_pg_table_rows has no bn.keys series; leaves not rolled up under the root")
	} else if int64(got) != want {
		t.Fatalf("bn_pg_table_rows{table=bn.keys} = %v, want %d (reltuples summed across leaves)", got, want)
	}
	if got := bytesByTable["bn.keys"]; got <= 0 {
		t.Fatalf("bn_pg_table_bytes{table=bn.keys} = %v, want > 0 (leaf sizes summed)", got)
	}
}
