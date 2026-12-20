package pgstore_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/google/uuid"
)

func keyBreakClasses(t *testing.T, pubkey []byte) []int {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT class FROM bn.key_break_class WHERE pubkey=$1 ORDER BY class`, pubkey)
	if err != nil {
		t.Fatalf("read key_break_class: %v", err)
	}
	defer rows.Close()
	var classes []int
	for rows.Next() {
		var c int
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan class: %v", err)
		}
		classes = append(classes, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate classes: %v", err)
	}
	return classes
}

func keyBreakReplay(t *testing.T, pubkey []byte, class int) map[string]any {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(context.Background(),
		`SELECT replay FROM bn.key_break_class WHERE pubkey=$1 AND class=$2`, pubkey, class).Scan(&raw); err != nil {
		t.Fatalf("read replay (class %d): %v", class, err)
	}
	if raw == nil {
		t.Fatalf("replay for class %d is NULL, want a blob", class)
	}
	var blob map[string]any
	if err := json.Unmarshal(raw, &blob); err != nil {
		t.Fatalf("parse replay (class %d): %v", class, err)
	}
	return blob
}

func eqInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestApplyIngestAccumulatesMultipleClasses(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	a := testsig.ECDSANonceKey(t, 0x5A20, 5, 1)
	b := testsig.ECDSANonceKey(t, 0x5A20, 5, 2)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, a.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, a.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	_, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: a.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: false,
		Sigs: []pgstore.SigInsert{
			{R: a.Sig.R, S: a.Sig.S, MsgHash: a.Sig.MsgHash, IngestSeq: 1},
			{R: b.Sig.R, S: b.Sig.S, MsgHash: b.Sig.MsgHash, IngestSeq: 2},
		},
		Recovered: a.Priv, RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.ClassIntraKeyReuse,
			Sigs: []pgstore.SignatureRef{
				{R: a.Sig.R, MsgHash: a.Sig.MsgHash}, {R: b.Sig.R, MsgHash: b.Sig.MsgHash},
			},
		}},
	})
	if err != nil || !recovered {
		t.Fatalf("ApplyIngest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	if got := keyBreakClasses(t, a.Pubkey); !eqInts(got, []int{2, 5}) {
		t.Errorf("key_break_class = %v, want [2 5] (intra_key_reuse + small_nonce)", got)
	}
	if _, _, status, _ := keyRowFor(t, a.Pubkey, "bitcoin"); status != 2 {
		t.Errorf("status = %d, want 2 (single collapsed BROKEN)", status)
	}
	blob := keyBreakReplay(t, a.Pubkey, 5)
	if blob["class"] != float64(5) {
		t.Errorf("small-nonce blob class = %v, want 5", blob["class"])
	}
	if mp, ok := blob["matched_param"].(map[string]any); !ok || mp["small_nonce"] != true {
		t.Errorf("small-nonce blob matched_param = %v, want {small_nonce:true}", blob["matched_param"])
	}
	if sigs, ok := blob["signatures"].([]any); !ok || len(sigs) != 1 {
		t.Errorf("small-nonce blob signatures = %v, want 1 entry", blob["signatures"])
	}
}

func TestKeyBreakClassAccumulatesOnAlreadyBrokenKey(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A30, 5, 1)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil || !recovered {
		t.Fatalf("ingest 1 = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	kd := testsig.ECDSANonceKey(t, 0x5A30, 0x5A30, 7)
	_, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:             []pgstore.SigInsert{{R: kd.Sig.R, S: kd.Sig.S, MsgHash: kd.Sig.MsgHash, IngestSeq: 2}},
		Recovered:        kd.Priv,
		RecoveredCause:   pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{Class: pgstore.ClassKEqualD, Sigs: []pgstore.SignatureRef{{R: kd.Sig.R, MsgHash: kd.Sig.MsgHash}}}},
	})
	if err != nil {
		t.Fatalf("ingest 2: %v", err)
	}
	if recovered {
		t.Errorf("ingest 2 recoveredNow = true, want false (key already broken)")
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{3, 5}) {
		t.Errorf("key_break_class = %v, want [3 5] (k_eq_d accumulated onto small_nonce)", got)
	}
}

func TestApplyIngestRecoveryWithoutClassFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	sig := testsig.ECDSANonceKey(t, 0x5A50, 0x9E77, 1)
	keyID, err := s.GetOrCreateKeyID(ctx, sig.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: sig.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:      []pgstore.SigInsert{{R: sig.Sig.R, S: sig.Sig.S, MsgHash: sig.Sig.MsgHash, IngestSeq: 1}},
		Recovered: sig.Priv, RecoveredCause: pgstore.CauseDupNonce,
	}); err == nil {
		t.Fatal("ApplyIngest recovery with no matching bn.key_break_class row = nil error, want fail-loud (the cause would be lost)")
	}
}

func TestApplyIngestRecordsIntraKeyReuseOnBrokenKeySkip(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	d := int64(0x5A40)
	small := testsig.ECDSANonceKey(t, d, 5, 1)
	own := testsig.ECDSANonceKey(t, d, 0x9E7701, 2)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{
			{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1},
			{R: own.Sig.R, S: own.Sig.S, MsgHash: own.Sig.MsgHash, IngestSeq: 2},
		},
	}); err != nil || !recovered {
		t.Fatalf("ingest 1 = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	own2 := testsig.ECDSANonceKey(t, d, 0x9E7701, 3)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: own2.Sig.R, S: own2.Sig.S, MsgHash: own2.Sig.MsgHash, IngestSeq: 3}},
	}); err != nil {
		t.Fatalf("ingest 2: %v", err)
	}

	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{2, 5}) {
		t.Errorf("key_break_class = %v, want [2 5] (intra_key_reuse recorded at the skip + small_nonce)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Errorf("pending_reuse = %x, want empty (intra-key reuse of a broken key skips the edge)", rows)
	}
}

func TestApplyIngestNoIntraKeyReuseOnRedeliveryOfBrokenKey(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	d := int64(0x5A45)
	small := testsig.ECDSANonceKey(t, d, 5, 1)
	own := testsig.ECDSANonceKey(t, d, 0x9E7702, 2)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{
			{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1},
			{R: own.Sig.R, S: own.Sig.S, MsgHash: own.Sig.MsgHash, IngestSeq: 2},
		},
	}); err != nil || !recovered {
		t.Fatalf("ingest 1 = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: own.Sig.R, S: own.Sig.S, MsgHash: own.Sig.MsgHash, IngestSeq: 99}},
	}); err != nil {
		t.Fatalf("ingest 2: %v", err)
	} else if recovered {
		t.Errorf("ingest 2 recoveredNow = true, want false (re-delivery of an already-broken key)")
	}

	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class = %v, want [5] (a re-delivery is not intra-key reuse)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Errorf("pending_reuse = %x, want empty (a re-delivery enqueues nothing)", rows)
	}
}

func TestApplyResultBatchWritesHNPClass(t *testing.T) {
	reset(t)
	s := newBareStore()
	pubkey := testPubkeyBytes(5099)
	seedActiveKeyAt(t, pubkey, 64)

	applyResult(t, s, uuid.New(), successResult(pubkey, testSource, testScalarBytes(9099),
		[]*v1.SignatureRef{{R: testScalarBytes(8101), MsgHash: testScalarBytes(8102)}}))

	if got := keyBreakClasses(t, pubkey); !eqInts(got, []int{1}) {
		t.Errorf("key_break_class = %v, want [1] (hnp)", got)
	}
	blob := keyBreakReplay(t, pubkey, 1)
	if blob["v"] != float64(1) || blob["class"] != float64(1) {
		t.Errorf("blob header = %v, want v=1 class=1", blob)
	}
	sigs, ok := blob["signatures"].([]any)
	if !ok || len(sigs) != 1 {
		t.Fatalf("blob signatures = %v, want 1 entry", blob["signatures"])
	}
	first, _ := sigs[0].(map[string]any)
	if first["r"] != hex.EncodeToString(testScalarBytes(8101)) || first["orientation"] != "as_is" {
		t.Errorf("blob sig[0] = %v, want r=hex(8101) orientation=as_is", first)
	}
	if _, ok := blob["bias"].(map[string]any); !ok {
		t.Errorf("blob has no bias object: %v", blob["bias"])
	}
	red, ok := blob["reduction"].(map[string]any)
	if !ok || red["reduction"] != "flatter" {
		t.Errorf("blob reduction = %v, want reduction=flatter", blob["reduction"])
	}
}

func TestApplyResultBatchHNPBlobRecordsNegatedOrientation(t *testing.T) {
	reset(t)
	s := newBareStore()
	pubkey := testPubkeyBytes(5098)
	seedActiveKeyAt(t, pubkey, 64)

	att := &v1.AttemptResult{
		BiasType: v1.BiasType_BIAS_TYPE_COMMON, BiasPosition: 1, BiasSize: 6,
		SignatureCount: 2, Normalized: false, Outcome: v1.Outcome_OUTCOME_SUCCESS,
		WallTimeUs: 10, CompletedAtMs: 1_700_000_000_003,
		ReconcileOrientation: true,
		Payload:              &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(9098)},
	}
	applyResult(t, s, uuid.New(), &v1.AttackJobResult{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Source:   testSource,
		Attempts: []*v1.AttemptResult{att},
		RecoverySignatures: []*v1.SignatureRef{
			{R: testScalarBytes(8201), MsgHash: testScalarBytes(8202)},
			{R: testScalarBytes(8203), MsgHash: testScalarBytes(8204)},
		},
		RecoveryOrientations:   []bool{false, true},
		WinningReduction:       "flatter",
		WinningReductionParams: "{}",
	})

	blob := keyBreakReplay(t, pubkey, 1)
	sigs, ok := blob["signatures"].([]any)
	if !ok || len(sigs) != 2 {
		t.Fatalf("blob signatures = %v, want 2 entries", blob["signatures"])
	}
	s0, _ := sigs[0].(map[string]any)
	s1, _ := sigs[1].(map[string]any)
	if s0["orientation"] != "as_is" || s1["orientation"] != "negated" {
		t.Errorf("orientations = [%v %v], want [as_is negated]", s0["orientation"], s1["orientation"])
	}
}
