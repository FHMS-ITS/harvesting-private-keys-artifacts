package pgstore

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestFlushReuseEdgesTxCanonicalOrder(t *testing.T) {
	edges := []reuseEdge{
		{curve: 8, r: []byte{0x02}, pubkey: []byte{0x20}, source: "b", msgHash: []byte{0x02}},
		{curve: 8, r: []byte{0x01}, pubkey: []byte{0x20}, source: "a", msgHash: []byte{0x01}},
		{curve: 8, r: []byte{0x02}, pubkey: []byte{0x10}, source: "a", msgHash: []byte{0x09}},
		{curve: 1, r: []byte{0xff}, pubkey: []byte{0x10}, source: "a", msgHash: []byte{0x01}},
		{curve: 8, r: []byte{0x01}, pubkey: []byte{0x20}, source: "a", msgHash: []byte{0x00}},
	}
	m := &recordingExecQuerier{}
	if err := flushReuseEdgesTx(context.Background(), m, edges); err != nil {
		t.Fatalf("flushReuseEdgesTx: %v", err)
	}

	if len(m.calls) != 1 {
		t.Fatalf("flush issued %d Execs, want 1 (a single unnest batch INSERT)", len(m.calls))
	}
	c := m.calls[0]
	if !strings.Contains(c.sql, "INSERT INTO bn.nonce_reuse_members") || !strings.Contains(c.sql, "unnest") {
		t.Fatalf("flush SQL is not a batched unnest INSERT into nonce_reuse_members: %q", c.sql)
	}

	curves := c.args[0].([]int16)
	rs := c.args[1].([][]byte)
	pubkeys := c.args[2].([][]byte)
	sources := c.args[3].([]string)
	hashes := c.args[4].([][]byte)
	n := len(edges)
	if len(curves) != n || len(rs) != n || len(pubkeys) != n || len(sources) != n || len(hashes) != n {
		t.Fatalf("parallel array lengths = (%d,%d,%d,%d,%d), want %d each",
			len(curves), len(rs), len(pubkeys), len(sources), len(hashes), n)
	}

	less := func(i, j int) bool {
		if curves[i] != curves[j] {
			return curves[i] < curves[j]
		}
		if v := bytes.Compare(rs[i], rs[j]); v != 0 {
			return v < 0
		}
		if v := bytes.Compare(pubkeys[i], pubkeys[j]); v != 0 {
			return v < 0
		}
		if sources[i] != sources[j] {
			return sources[i] < sources[j]
		}
		return bytes.Compare(hashes[i], hashes[j]) < 0
	}
	for i := 1; i < n; i++ {
		if less(i, i-1) {
			t.Errorf("row[%d]=(%d,%x,%x,%q,%x) before row[%d]=(%d,%x,%x,%q,%x): not canonical "+
				"(curve,r,pubkey,source,msg_hash) order, so two drainers on this component can 40P01",
				i-1, curves[i-1], rs[i-1], pubkeys[i-1], sources[i-1], hashes[i-1],
				i, curves[i], rs[i], pubkeys[i], sources[i], hashes[i])
		}
	}
}
