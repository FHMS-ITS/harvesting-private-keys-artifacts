package runner

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bn/internal/chstore"
	"bn/internal/curve"
	"bn/internal/params"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func testScalarBytes(seed uint64) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	x.Mod(x, new(big.Int).Sub(n, big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	out := make([]byte, 32)
	x.FillBytes(out)
	return out
}

func testPubkeyBytes(seed uint64) []byte {
	d := new(big.Int).SetBytes(testScalarBytes(seed))
	return curve.Secp256k1.SEC1Compress(curve.Secp256k1.ScalarMulGenerator(d))
}

func fakeCase(state v1.KeyState, recovered []byte) *v1.VerifyCase {
	return &v1.VerifyCase{
		Bundle:   &v1.Bundle{Pubkey: testPubkeyBytes(3001)},
		Expected: &v1.ExpectedOutcome{TerminalState: state, RecoveredPrivateKey: recovered},
	}
}

func TestIsTerminalMatchAcceptsExpectedStateAndRejectsOthers(t *testing.T) {
	cases := []struct {
		actual int16
		want   v1.KeyState
		match  bool
	}{
		{pgStatusBroken, v1.KeyState_KEY_STATE_BROKEN_HNP, true},
		{pgStatusBroken, v1.KeyState_KEY_STATE_BROKEN_DUPNONCE, true},
		{pgStatusBroken, v1.KeyState_KEY_STATE_BROKEN_KEQUALD, true},
		{pgStatusActive, v1.KeyState_KEY_STATE_ACTIVE, false},
		{pgStatusActive, v1.KeyState_KEY_STATE_BROKEN_HNP, false},
		{pgStatusBroken, v1.KeyState_KEY_STATE_ACTIVE, false},
		{0, v1.KeyState_KEY_STATE_BROKEN_HNP, false},
		{0, v1.KeyState_KEY_STATE_ACTIVE, false},
	}
	for _, c := range cases {
		if got := isTerminalMatch(c.actual, c.want); got != c.match {
			t.Errorf("isTerminalMatch(actual=%d, want=%v) = %v, want %v",
				c.actual, c.want, got, c.match)
		}
	}
}

func TestMatchesRespectsRecoveredKey(t *testing.T) {
	planted := testScalarBytes(3002)
	c := fakeCase(v1.KeyState_KEY_STATE_BROKEN_HNP, planted)
	hnpClasses := []int16{int16(pgstore.ClassHNP)}

	if !matches(c.Expected, pgStatusBroken, planted, hnpClasses) {
		t.Error("identical recovered key did not match")
	}
	if matches(c.Expected, pgStatusBroken, testScalarBytes(3003), hnpClasses) {
		t.Error("divergent recovered key was treated as match")
	}
	cWithoutKey := fakeCase(v1.KeyState_KEY_STATE_BROKEN_HNP, nil)
	if !matches(cWithoutKey.Expected, pgStatusBroken, nil, hnpClasses) {
		t.Error("BROKEN_HNP with no asserted key did not match")
	}
}

func TestMatchesVerifiesCauseAgainstClasses(t *testing.T) {
	c := fakeCase(v1.KeyState_KEY_STATE_BROKEN_DUPNONCE, nil)
	if !matches(c.Expected, pgStatusBroken, nil, []int16{int16(pgstore.ClassIntraKeyReuse)}) {
		t.Error("expected cause present in class profile did not match")
	}
	if matches(c.Expected, pgStatusBroken, nil, []int16{int16(pgstore.ClassHNP)}) {
		t.Error("mismatched cause class was treated as match")
	}
	if matches(c.Expected, pgStatusBroken, nil, nil) {
		t.Error("empty class profile was treated as match for a BROKEN expectation")
	}
}

func loadAttackParams(t *testing.T) *params.Config {
	t.Helper()
	cfg, err := params.Load("../../../config/attack-params.json")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

type fakeLedger struct{}

func (fakeLedger) CellOutcomes(context.Context, []byte, string) ([]chstore.CellOutcome, error) {
	return nil, nil
}

func validOptions(t *testing.T) Options {
	t.Helper()
	return Options{
		Cases:        []*v1.VerifyCase{fakeCase(v1.KeyState_KEY_STATE_ACTIVE, nil)},
		APIAddr:      "localhost:50051",
		PGURL:        "postgres://example",
		Ledger:       fakeLedger{},
		AttackParams: loadAttackParams(t),
	}
}

func TestValidateOptionsApplyDefaults(t *testing.T) {
	opts := validOptions(t)
	if err := validateOptions(&opts); err != nil {
		t.Fatalf("validateOptions: %v", err)
	}
	if opts.Concurrency != 8 {
		t.Errorf("Concurrency default = %d, want 8", opts.Concurrency)
	}
	if opts.PollInterval == 0 {
		t.Errorf("PollInterval default = 0, want non-zero")
	}
}

func TestValidateOptionsRejectsMissingRequired(t *testing.T) {
	for name, mut := range map[string]func(*Options){
		"empty cases":      func(o *Options) { o.Cases = nil },
		"empty apiaddr":    func(o *Options) { o.APIAddr = "" },
		"empty pgurl":      func(o *Options) { o.PGURL = "" },
		"no ledger":        func(o *Options) { o.Ledger = nil },
		"no attack params": func(o *Options) { o.AttackParams = nil },
	} {
		t.Run(name, func(t *testing.T) {
			o := validOptions(t)
			mut(&o)
			if err := validateOptions(&o); err == nil {
				t.Errorf("validateOptions(%s) accepted an invalid Options", name)
			}
		})
	}
}

func negativeCase(id string, curve v1.Curve, n int) *v1.VerifyCase {
	c := fakeCase(v1.KeyState_KEY_STATE_ACTIVE, nil)
	c.Id = id
	c.Bundle.Curve = curve
	c.Bundle.Algo = v1.Algo_ALGO_ECDSA
	c.Bundle.Signatures = make([]*v1.Signature, n)
	return c
}

func TestPlanNegativesRefusesAVacuousControl(t *testing.T) {
	opts := validOptions(t)
	opts.Cases = []*v1.VerifyCase{negativeCase("k1", v1.Curve_CURVE_SECP256K1, 8)}
	plans, err := planNegatives(opts)
	if err != nil {
		t.Fatalf("planNegatives: %v", err)
	}
	if len(plans["k1"]) == 0 {
		t.Fatal("secp256k1 n=8 control has no scheduled cell")
	}
	opts.Cases = []*v1.VerifyCase{negativeCase("bp", v1.Curve_CURVE_BRAINPOOLP256R1, 8)}
	if _, err := planNegatives(opts); err == nil || !strings.Contains(err.Error(), "vacuous") {
		t.Fatalf("planNegatives on an unconfigured curve: %v, want the vacuous-control error", err)
	}
}

func TestNegativeRowStep(t *testing.T) {
	tests := []struct {
		name string
		row  keyRow
		want verdictKind
	}{
		{"absent", keyRow{}, verdictWait},
		{"broken", keyRow{exists: true, status: pgStatusBroken, signatureCount: 8, lastScheduled: 8}, verdictFail},
		{"unknown status", keyRow{exists: true, status: 7, signatureCount: 8, lastScheduled: 8}, verdictErr},
		{"count below", keyRow{exists: true, status: pgStatusActive, signatureCount: 4}, verdictWait},
		{"count above", keyRow{exists: true, status: pgStatusActive, signatureCount: 9, lastScheduled: 9}, verdictErr},
		{"watermark short", keyRow{exists: true, status: pgStatusActive, signatureCount: 8, lastScheduled: 4}, verdictWait},
		{"settled", keyRow{exists: true, status: pgStatusActive, signatureCount: 8, lastScheduled: 8}, verdictProceed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := negativeRowStep(tt.row, 8); got != tt.want {
				t.Fatalf("negativeRowStep = %v, want %v", got, tt.want)
			}
		})
	}
}

func outcome(c params.Scheduled, o int8, msg *string) chstore.CellOutcome {
	id := scheduledID(c)
	return chstore.CellOutcome{BiasType: id.biasType, BiasPosition: id.biasPosition, BiasSize: id.biasSize,
		SignatureCount: id.signatureCount, Normalized: id.normalized, Outcome: o, Rows: 1, LastError: msg}
}

func TestNegativeLedgerChecks(t *testing.T) {
	cells := []params.Scheduled{
		{BiasType: 1, BiasPosition: 1, BiasSize: 40, SignatureCount: 8},
		{BiasType: 2, BiasPosition: 2, BiasSize: 50, SignatureCount: 7},
	}
	extra := params.Scheduled{BiasType: 1, BiasPosition: 2, BiasSize: 60, SignatureCount: 8}
	expected := map[cellID]struct{}{scheduledID(cells[0]): {}, scheduledID(cells[1]): {}}
	settled := keyRow{exists: true, status: pgStatusActive, signatureCount: 8, lastScheduled: 8}
	boom := "solver crashed"
	allFailure := []chstore.CellOutcome{outcome(cells[0], ledgerFailure, nil), outcome(cells[1], ledgerFailure, nil)}
	tests := []struct {
		name    string
		row     keyRow
		ledger  []chstore.CellOutcome
		classes []int16
		want    verdictKind
		reason  string
	}{
		{"all failure", settled, allFailure, nil, verdictPass, ""},
		{"error cell", settled, []chstore.CellOutcome{outcome(cells[0], ledgerFailure, nil), outcome(cells[1], ledgerError, &boom)}, nil, verdictFail, boom},
		{"success cell", settled, []chstore.CellOutcome{outcome(cells[0], ledgerSuccess, nil), outcome(cells[1], ledgerFailure, nil)}, nil, verdictFail, "SUCCESS"},
		{"extra cell", settled, append(append([]chstore.CellOutcome{}, allFailure...), outcome(extra, ledgerFailure, nil)), nil, verdictFail, "not in the expected set"},
		{"class row", settled, allFailure, []int16{int16(pgstore.ClassHNP)}, verdictFail, "break class"},
		{"broke meanwhile", keyRow{exists: true, status: pgStatusBroken, signatureCount: 8, lastScheduled: 8}, allFailure, nil, verdictFail, "recovered"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := negativeFinal(tt.row, 8, tt.ledger, tt.classes, expected)
			if got != tt.want || !strings.Contains(reason, tt.reason) {
				t.Fatalf("negativeFinal = (%v, %q), want (%v, ~%q)", got, reason, tt.want, tt.reason)
			}
		})
	}
}

func TestPgStateNameRoundTripsKnownCodes(t *testing.T) {
	if got := pgStateName(pgStatusActive); got != v1.KeyState_KEY_STATE_ACTIVE.String() {
		t.Errorf("pgStateName(active) = %q", got)
	}
	if got := pgStateName(pgStatusBroken); got != "KEY_STATE_BROKEN" {
		t.Errorf("pgStateName(broken) = %q, want KEY_STATE_BROKEN", got)
	}
	if got := pgStateName(99); !strings.Contains(got, "UNKNOWN") {
		t.Errorf("pgStateName(99) = %q, want UNKNOWN substring", got)
	}
}

func TestWriteBundleAsMsgpackProducesNonEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.msgpack")
	bundle := &v1.Bundle{
		Pubkey: testPubkeyBytes(3004),
		Signatures: []*v1.Signature{
			{MsgHash: testScalarBytes(3005), R: testScalarBytes(3006), S: testScalarBytes(3007)},
		},
	}
	if err := writeBundleAsMsgpack(path, bundle); err != nil {
		t.Fatalf("writeBundleAsMsgpack: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Size() == 0 {
		t.Fatalf("writeBundleAsMsgpack produced an empty file at %s", path)
	}
}
