package pgstore

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordingExecQuerier struct{ calls []recordedExec }

type recordedExec struct {
	sql  string
	args []any
}

func (m *recordingExecQuerier) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	m.calls = append(m.calls, recordedExec{sql, args})
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func (m *recordingExecQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	panic("applyReuseTx ordering test: unexpected QueryRow")
}

func TestApplyReuseTxDeterministicLockOrder(t *testing.T) {
	findings := []NonceReuseFinding{
		{Curve: 8, R: []byte{0x03}, Kind: 2, Members: []ReuseMemberRef{
			{Pubkey: []byte{0x02}, Source: "s", MsgHash: []byte{0x10}},
			{Pubkey: []byte{0x01}, Source: "s", MsgHash: []byte{0x11}},
		}},
		{Curve: 1, R: []byte{0x02}, Kind: 2},
		{Curve: 1, R: []byte{0x01}, Kind: 2},
	}
	recoveries := []SharedNonceRecovery{
		{Pubkey: []byte{0xCC}, Source: "s", Privkey: []byte{1}, Cause: CauseSharedNonce},
		{Pubkey: []byte{0xAA}, Source: "s", Privkey: []byte{1}, Cause: CauseSharedNonce},
		{Pubkey: []byte{0xBB}, Source: "s", Privkey: []byte{1}, Cause: CauseSharedNonce},
	}

	m := &recordingExecQuerier{}
	if _, err := applyReuseTx(context.Background(), m, findings, recoveries, true); err != nil {
		t.Fatalf("applyReuseTx: %v", err)
	}

	var gotNR [][2]any
	var memberPubkeys [][][]byte
	var gotKeyPubkeys [][]byte
	for _, c := range m.calls {
		switch {
		case strings.Contains(c.sql, "INSERT INTO bn.nonce_reuse (curve, r, member_count"):
			gotNR = append(gotNR, [2]any{c.args[0], c.args[1]})
		case strings.Contains(c.sql, "INSERT INTO bn.nonce_reuse_members"):
			memberPubkeys = append(memberPubkeys, c.args[2].([][]byte))
		case strings.Contains(c.sql, "UPDATE bn.keys") || (strings.Contains(c.sql, "bn.keys") && strings.Contains(c.sql, "status = $2")):
			gotKeyPubkeys = append(gotKeyPubkeys, c.args[0].([]byte))
		}
	}

	wantNR := [][2]any{{int16(1), []byte{0x01}}, {int16(1), []byte{0x02}}, {int16(8), []byte{0x03}}}
	if len(gotNR) != len(wantNR) {
		t.Fatalf("nonce_reuse upserts = %d, want %d", len(gotNR), len(wantNR))
	}
	for i := range wantNR {
		if gotNR[i][0].(int16) != wantNR[i][0].(int16) || !bytes.Equal(gotNR[i][1].([]byte), wantNR[i][1].([]byte)) {
			t.Errorf("nonce_reuse upsert[%d] = (%v,%x), want (%v,%x)", i,
				gotNR[i][0], gotNR[i][1], wantNR[i][0], wantNR[i][1])
		}
	}

	if len(memberPubkeys) == 0 {
		t.Fatal("no nonce_reuse_members insert captured")
	}
	for _, pks := range memberPubkeys {
		for i := 1; i < len(pks); i++ {
			if bytes.Compare(pks[i-1], pks[i]) > 0 {
				t.Errorf("nonce_reuse_members pubkeys not sorted: %x before %x", pks[i-1], pks[i])
			}
		}
	}

	wantKeys := [][]byte{{0xAA}, {0xBB}, {0xCC}}
	if len(gotKeyPubkeys) != len(wantKeys) {
		t.Fatalf("key-break UPDATEs = %d (%x), want %d", len(gotKeyPubkeys), gotKeyPubkeys, len(wantKeys))
	}
	for i := range wantKeys {
		if !bytes.Equal(gotKeyPubkeys[i], wantKeys[i]) {
			t.Errorf("key-break UPDATE[%d] pubkey = %x, want %x", i, gotKeyPubkeys[i], wantKeys[i])
		}
	}
}
