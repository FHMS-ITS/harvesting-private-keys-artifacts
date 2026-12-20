package runner_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	"bn/internal/chstore"
	"bn/internal/dbtest"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/verify/runner"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type stubIngest struct {
	v1.UnimplementedIngestServiceServer
	pool              *pgxpool.Pool
	mu                sync.Mutex
	terminalForPubkey map[string]plantedTerminal
}

type plantedTerminal struct {
	status    int16
	recovered []byte
	class     int16
}

func (s *stubIngest) SubmitBatch(ctx context.Context, req *v1.SubmitRequest) (*v1.SubmitResponse, error) {
	pubkey := req.GetBundle().GetPubkey()
	if len(pubkey) == 0 {
		return &v1.SubmitResponse{AcceptedCount: 0, RejectedCount: 1, ErrorMessage: "empty pubkey"}, nil
	}
	s.mu.Lock()
	planted, ok := s.terminalForPubkey[string(pubkey)]
	s.mu.Unlock()
	if !ok {
		return &v1.SubmitResponse{AcceptedCount: 0, RejectedCount: 1, ErrorMessage: "no planted terminal for pubkey"}, nil
	}
	curve := int16(req.GetBundle().GetCurve())
	algo := int16(req.GetBundle().GetAlgo())
	source := req.GetBundle().GetSource()
	if source == "" {
		return &v1.SubmitResponse{AcceptedCount: 0, RejectedCount: 1, ErrorMessage: "empty source"}, nil
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, status, recovered_private_key,
		                      last_scheduled_signature_count)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (pubkey, source) DO UPDATE SET status = EXCLUDED.status,
			 recovered_private_key = EXCLUDED.recovered_private_key`,
		pubkey, source, curve, algo, int64(len(req.GetBundle().GetSignatures())), planted.status, planted.recovered,
		int32(len(req.GetBundle().GetSignatures())))
	if err != nil {
		return nil, fmt.Errorf("plant terminal: %w", err)
	}
	if planted.class != 0 {
		if _, err := s.pool.Exec(ctx,
			`INSERT INTO bn.key_break_class (pubkey, source, class)
			 VALUES ($1, $2, $3) ON CONFLICT (pubkey, source, class) DO NOTHING`,
			pubkey, source, planted.class); err != nil {
			return nil, fmt.Errorf("plant key_break_class: %w", err)
		}
	}
	return &v1.SubmitResponse{AcceptedCount: 1}, nil
}

func startStubGRPC(t *testing.T, stub *stubIngest) (string, func()) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gs := grpc.NewServer()
	v1.RegisterIngestServiceServer(gs, stub)
	go func() { _ = gs.Serve(lis) }()
	return lis.Addr().String(), func() {
		gs.Stop()
		_ = lis.Close()
	}
}

func startPostgresWithMigrations(t *testing.T) (string, *pgxpool.Pool, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	url, terminate, err := dbtest.StartPostgres(ctx)
	if err != nil {
		t.Fatalf("StartPostgres: %v", err)
	}
	cleanup := func() {
		if err := terminate(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "terminate pg:", err)
		}
	}
	if err := pgmig.Up(context.Background(), url); err != nil {
		cleanup()
		t.Fatalf("pg migrate up: %v", err)
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		cleanup()
		t.Fatalf("pgxpool new: %v", err)
	}
	return url, pool, func() {
		pool.Close()
		cleanup()
	}
}

func makeCase(id string, pubkey []byte, expected v1.KeyState, recovered []byte) *v1.VerifyCase {
	return &v1.VerifyCase{
		Id: id,
		Bundle: &v1.Bundle{
			Pubkey: pubkey,
			Curve:  v1.Curve_CURVE_SECP256K1,
			Algo:   v1.Algo_ALGO_ECDSA,
			Source: "verify-pipeline-test",
			Signatures: []*v1.Signature{
				{MsgHash: []byte{0x01}, R: []byte{0x02}, S: []byte{0x03}},
			},
		},
		Expected: &v1.ExpectedOutcome{
			TerminalState:       expected,
			RecoveredPrivateKey: recovered,
		},
		Origin:         v1.Origin_ORIGIN_SYNTHESISED,
		SubmissionPath: v1.SubmissionPath_SUBMISSION_PATH_GRPC,
		Tags:           map[string]string{"scenario": "success"},
	}
}

func TestRunnerPassesForCorrectTerminalStateAndKey(t *testing.T) {
	pgURL, pool, stopPG := startPostgresWithMigrations(t)
	defer stopPG()

	const pubkeyA = "pubkey-a-secp256k1-test-bundle-1"
	const pubkeyB = "pubkey-b-secp256k1-test-bundle-2"
	recoveredA := []byte{0xAA, 0xBB, 0xCC}
	recoveredB := []byte{0xDD, 0xEE, 0xFF}
	stub := &stubIngest{
		pool: pool,
		terminalForPubkey: map[string]plantedTerminal{
			pubkeyA: {status: 2, recovered: recoveredA, class: int16(pgstore.ClassHNP)},
			pubkeyB: {status: 2, recovered: recoveredB, class: int16(pgstore.ClassHNP)},
		},
	}
	addr, stopGRPC := startStubGRPC(t, stub)
	defer stopGRPC()

	cases := []*v1.VerifyCase{
		makeCase("case-a", []byte(pubkeyA), v1.KeyState_KEY_STATE_BROKEN_HNP, recoveredA),
		makeCase("case-b", []byte(pubkeyB), v1.KeyState_KEY_STATE_BROKEN_HNP, recoveredB),
	}

	report, err := runner.Run(context.Background(), testOptions(t, addr, pgURL, cases, emptyLedger))
	if err != nil {
		t.Fatalf("runner.Run: %v\n%+v", err, report.Cases)
	}
	if report.Summary.Pass != 2 || report.Summary.Fail != 0 || report.Summary.Error != 0 {
		t.Fatalf("summary = %+v, want pass=2 fail=0 error=0; cases=%+v", report.Summary, report.Cases)
	}
	for _, c := range report.Cases {
		if !c.Pass {
			t.Errorf("case %s did not pass: %+v", c.ID, c)
		}
	}
}

func TestRunnerFailsWhenActualStateDiffers(t *testing.T) {
	pgURL, pool, stopPG := startPostgresWithMigrations(t)
	defer stopPG()

	const pubkey = "pubkey-state-mismatch-test"
	stub := &stubIngest{
		pool: pool,
		terminalForPubkey: map[string]plantedTerminal{
			pubkey: {status: 2, recovered: []byte{0x42}, class: int16(pgstore.ClassIntraKeyReuse)},
		},
	}
	addr, stopGRPC := startStubGRPC(t, stub)
	defer stopGRPC()

	cases := []*v1.VerifyCase{
		makeCase("case-mismatch", []byte(pubkey), v1.KeyState_KEY_STATE_BROKEN_HNP, []byte{0x42}),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	report, _ := runner.Run(ctx, testOptions(t, addr, pgURL, cases, emptyLedger))
	if report.Summary.Pass != 0 {
		t.Errorf("expected 0 passes for a state-mismatch run; got summary=%+v", report.Summary)
	}
	if report.Summary.Fail+report.Summary.Error == 0 {
		t.Errorf("expected fail or error on state mismatch; got summary=%+v", report.Summary)
	}
}

func TestRunnerFailsWhenRecoveredKeyDiffers(t *testing.T) {
	pgURL, pool, stopPG := startPostgresWithMigrations(t)
	defer stopPG()

	const pubkey = "pubkey-key-mismatch-test"
	stub := &stubIngest{
		pool: pool,
		terminalForPubkey: map[string]plantedTerminal{
			pubkey: {status: 2, recovered: []byte{0x42, 0x42}, class: int16(pgstore.ClassHNP)},
		},
	}
	addr, stopGRPC := startStubGRPC(t, stub)
	defer stopGRPC()

	cases := []*v1.VerifyCase{
		makeCase("case-wrong-key", []byte(pubkey), v1.KeyState_KEY_STATE_BROKEN_HNP, []byte{0x01, 0x02, 0x03}),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	report, err := runner.Run(ctx, testOptions(t, addr, pgURL, cases, emptyLedger))
	if err == nil {
		t.Fatalf("expected non-nil error on key mismatch; report=%+v", report)
	}
	if report.Summary.Fail != 1 {
		t.Errorf("expected 1 fail on key mismatch; got summary=%+v", report.Summary)
	}
}

func TestRunnerFailsLoudOnSourceOrientationConflict(t *testing.T) {
	pgURL, pool, stopPG := startPostgresWithMigrations(t)
	defer stopPG()

	const source = "verify-pipeline-test"
	store := pgstore.New(pool)
	if _, err := store.RegisterSource(context.Background(), source, true, "pre-registered normalized"); err != nil {
		t.Fatalf("pre-register source: %v", err)
	}

	const pubkey = "pubkey-orientation-conflict-test"
	recovered := []byte{0x11, 0x22, 0x33}
	stub := &stubIngest{
		pool: pool,
		terminalForPubkey: map[string]plantedTerminal{
			pubkey: {status: 2, recovered: recovered, class: int16(pgstore.ClassHNP)},
		},
	}
	addr, stopGRPC := startStubGRPC(t, stub)
	defer stopGRPC()

	cases := []*v1.VerifyCase{
		makeCase("case-orientation", []byte(pubkey), v1.KeyState_KEY_STATE_BROKEN_HNP, recovered),
	}

	_, err := runner.Run(context.Background(), testOptions(t, addr, pgURL, cases, emptyLedger))
	if err == nil {
		t.Fatal("expected runner.Run to fail loud on source-orientation conflict; got nil error " +
			"(the orientation conflict was silently swallowed and the run reported green)")
	}
	if !strings.Contains(err.Error(), "changing orientation invalidates prior recoveries") {
		t.Errorf("expected the orientation-conflict error to surface; got: %v", err)
	}
}

type fakeLedger map[string][]chstore.CellOutcome

func (f fakeLedger) CellOutcomes(_ context.Context, pubkey []byte, _ string) ([]chstore.CellOutcome, error) {
	return f[string(pubkey)], nil
}

var emptyLedger = fakeLedger{}

func loadAttackParams(t *testing.T) *params.Config {
	t.Helper()
	cfg, err := params.Load("../../../config/attack-params.json")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func testOptions(t *testing.T, addr, pgURL string, cases []*v1.VerifyCase, ledger runner.LedgerReader) runner.Options {
	t.Helper()
	return runner.Options{
		Cases:        cases,
		APIAddr:      addr,
		PGURL:        pgURL,
		Ledger:       ledger,
		AttackParams: loadAttackParams(t),
		Concurrency:  2,
		PollInterval: 50 * time.Millisecond,
	}
}

func cellOutcomes(cells []params.Scheduled, outcome int8) []chstore.CellOutcome {
	out := make([]chstore.CellOutcome, len(cells))
	for i, c := range cells {
		out[i] = chstore.CellOutcome{BiasType: int8(c.BiasType), BiasPosition: int32(c.BiasPosition),
			BiasSize: int32(c.BiasSize), SignatureCount: int32(c.SignatureCount), Normalized: c.Normalized,
			Outcome: outcome, Rows: 1}
	}
	return out
}

func TestRunnerNegativeControl(t *testing.T) {
	pgURL, pool, stopPG := startPostgresWithMigrations(t)
	defer stopPG()
	cfg := loadAttackParams(t)
	expected, err := cfg.Feasible(params.CurveCode["SECP256K1"], params.AlgoCode["ECDSA"], false, 0, 8)
	if err != nil {
		t.Fatal(err)
	}
	boom := "solver crashed"
	withError := cellOutcomes(expected, 2)
	withError[0].Outcome, withError[0].LastError = 3, &boom
	ledger := fakeLedger{
		"pk-neg-pass":  cellOutcomes(expected, 2),
		"pk-neg-error": withError,
	}
	stub := &stubIngest{pool: pool, terminalForPubkey: map[string]plantedTerminal{
		"pk-neg-pass":  {status: 1},
		"pk-neg-error": {status: 1},
	}}
	addr, stopGRPC := startStubGRPC(t, stub)
	defer stopGRPC()

	mk := func(id, pk string) *v1.VerifyCase {
		c := makeCase(id, []byte(pk), v1.KeyState_KEY_STATE_ACTIVE, nil)
		c.Bundle.Signatures = make([]*v1.Signature, 8)
		for i := range c.Bundle.Signatures {
			c.Bundle.Signatures[i] = &v1.Signature{MsgHash: []byte{byte(i + 1)}, R: []byte{0x02}, S: []byte{0x03}}
		}
		c.Tags = map[string]string{"scenario": "failure"}
		return c
	}
	cases := []*v1.VerifyCase{mk("neg-pass", "pk-neg-pass"), mk("neg-error", "pk-neg-error")}
	opts := testOptions(t, addr, pgURL, cases, ledger)
	opts.Stdout = io.Discard
	report, err := runner.Run(context.Background(), opts)
	if err == nil {
		t.Fatal("Run passed although one negative control has an ERROR cell")
	}
	byID := map[string]runner.CaseResult{}
	for _, c := range report.Cases {
		byID[c.ID] = c
	}
	if pass := byID["neg-pass"]; !pass.Pass || pass.ExpectedCells != len(expected) {
		t.Errorf("neg-pass: %+v, want PASS over %d cells", pass, len(expected))
	}
	if e := byID["neg-error"]; e.Pass || !strings.Contains(e.Reason, boom) {
		t.Errorf("neg-error: %+v, want FAIL naming %q", e, boom)
	}
}
