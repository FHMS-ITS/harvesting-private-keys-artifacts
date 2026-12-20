package reuse

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type mockSolverStore struct {
	mu          sync.Mutex
	points      []pgstore.ReuseSolverPoint
	members     []pgstore.ReuseMember
	root        []byte
	complete    bool
	walks       int
	appliedRecs []pgstore.SharedNonceRecovery
	stuckState  map[string]int64
	stuckMarks  map[string]int64
}

func (m *mockSolverStore) PendingReuseSolverComponents(ctx context.Context) ([]pgstore.ReuseSolverPoint, error) {
	return m.points, nil
}
func (m *mockSolverStore) WalkReuseComponentReadOnly(ctx context.Context, curve int16, r []byte) ([]pgstore.ReuseMember, []byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.walks++
	if !m.complete {
		return nil, nil, false, nil
	}
	return m.members, m.root, true, nil
}
func (m *mockSolverStore) ApplyReuseRecoveries(ctx context.Context, f []pgstore.NonceReuseFinding, recs []pgstore.SharedNonceRecovery) (pgstore.ReuseTransitions, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appliedRecs = append(m.appliedRecs, recs...)
	tr := pgstore.ReuseTransitions{}
	for _, r := range recs {
		tr[r.Cause]++
	}
	return tr, nil
}
func (m *mockSolverStore) ReuseSolverStuckEdgeCount(ctx context.Context, root []byte) (int64, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ec, ok := m.stuckState[string(root)]
	return ec, "", ok, nil
}
func (m *mockSolverStore) MarkReuseComponentStuck(ctx context.Context, root []byte, ec int64, sig string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stuckMarks == nil {
		m.stuckMarks = map[string]int64{}
	}
	m.stuckMarks[string(root)] = ec
	return nil
}

type noopSolverMetrics struct{}

func (noopSolverMetrics) ReuseSolverKeysRecovered(pgstore.RecoveryCause, int) {}
func (noopSolverMetrics) ReuseSolverStuck(int16, int)                         {}
func (noopSolverMetrics) ReuseSolverError(int16, int)                         {}

func solverMember(t *testing.T, keyID int64, d, k, h int64) pgstore.ReuseMember {
	ks := testsig.ECDSANonceKey(t, d, k, h)
	return pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_SECP256K1), Algo: int16(v1.Algo_ALGO_ECDSA),
		R: ks.Sig.R, S: ks.Sig.S, MsgHash: ks.Sig.MsgHash, KeyID: keyID, Pubkey: ks.Pubkey, Source: "bitcoin",
	}
}

func testSolverWorker(t *testing.T, store ReuseSolverStore, budget SeedBudget) *ReuseSolverWorker {
	w, err := NewReuseSolverWorker(store, noopSolverMetrics{}, budget, time.Hour, 1, time.Minute, time.Minute, 1000,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewReuseSolverWorker: %v", err)
	}
	return w
}

func testSolverWorkerLog(t *testing.T, store ReuseSolverStore, budget SeedBudget, threshold int, buf *bytes.Buffer) *ReuseSolverWorker {
	w, err := NewReuseSolverWorker(store, noopSolverMetrics{}, budget, time.Hour, 1, time.Minute, time.Minute, threshold,
		slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err != nil {
		t.Fatalf("NewReuseSolverWorker: %v", err)
	}
	return w
}

func TestReuseSolverLogsNotableComponentAndSummary(t *testing.T) {
	members := []pgstore.ReuseMember{
		solverMember(t, 1, 0xAAAA, 11, 1001), solverMember(t, 1, 0xAAAA, 22, 1002),
		solverMember(t, 2, 0xBBBB, 11, 1003), solverMember(t, 2, 0xBBBB, 22, 1004),
		solverMember(t, 3, 0xCCCC, 11, 1005), solverMember(t, 3, 0xCCCC, 22, 1006),
	}
	store := &mockSolverStore{
		points:  []pgstore.ReuseSolverPoint{{Curve: members[0].Curve, R: members[0].R}},
		members: members, root: []byte("root-A"), complete: true, stuckState: map[string]int64{},
	}
	var buf bytes.Buffer
	w := testSolverWorkerLog(t, store, InlineSeedBudget, 3, &buf)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`msg="loaded component"`, "keys=3", "points=2", "members=6",
		`msg="solved component"`, "recovered=3", "elapsed=",
		`msg="reuse solver pass complete"`, "keys_recovered=3",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q\n--- log ---\n%s", want, out)
		}
	}
}

func TestReuseSolverBelowThresholdOnlySummary(t *testing.T) {
	members := []pgstore.ReuseMember{
		solverMember(t, 1, 0xAAAA, 11, 1001), solverMember(t, 1, 0xAAAA, 22, 1002),
		solverMember(t, 2, 0xBBBB, 11, 1003), solverMember(t, 2, 0xBBBB, 22, 1004),
	}
	store := &mockSolverStore{
		points:  []pgstore.ReuseSolverPoint{{Curve: members[0].Curve, R: members[0].R}},
		members: members, root: []byte("root-A"), complete: true, stuckState: map[string]int64{},
	}
	var buf bytes.Buffer
	w := testSolverWorkerLog(t, store, InlineSeedBudget, 1000, &buf)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, `msg="loaded component"`) || strings.Contains(out, `msg="solved component"`) {
		t.Fatalf("a component below the threshold must not log load/solve:\n%s", out)
	}
	for _, want := range []string{`msg="reuse solver pass complete"`, "components_solved=1", "keys_recovered=2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary missing %q (must prove the component solved AND stayed quiet):\n%s", want, out)
		}
	}
}

func TestReuseSolverLogsAbortAlways(t *testing.T) {
	members := ringFixture(t)
	store := &mockSolverStore{
		points:  []pgstore.ReuseSolverPoint{{Curve: members[0].Curve, R: members[0].R}},
		members: members, root: []byte("root-ring"), complete: true, stuckState: map[string]int64{},
	}
	budget := SeedBudget{MaxCycleEdges: 4, MaxCycles: 1 << 14, MaxSolves: 1 << 14}
	var buf bytes.Buffer
	w := testSolverWorkerLog(t, store, budget, 1000, &buf)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "ABORTED over budget") {
		t.Fatalf("an over-budget abort must log regardless of the threshold:\n%s", out)
	}
	if !strings.Contains(out, "stuck=1") {
		t.Fatalf("the pass summary must count the stuck component:\n%s", out)
	}
}

func TestReuseSolverRecoversAndDedups(t *testing.T) {
	members := []pgstore.ReuseMember{
		solverMember(t, 1, 0xAAAA, 11, 1001), solverMember(t, 1, 0xAAAA, 22, 1002),
		solverMember(t, 2, 0xBBBB, 11, 1003), solverMember(t, 2, 0xBBBB, 22, 1004),
	}
	store := &mockSolverStore{
		points: []pgstore.ReuseSolverPoint{
			{Curve: members[0].Curve, R: members[0].R},
			{Curve: members[1].Curve, R: members[1].R},
		},
		members: members, root: []byte("root-A"), complete: true, stuckState: map[string]int64{},
	}
	w := testSolverWorker(t, store, InlineSeedBudget)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if store.walks != 1 {
		t.Fatalf("walks=%d, want 1 (the covered set must collapse the second point)", store.walks)
	}
	if len(store.appliedRecs) != 2 {
		t.Fatalf("recoveries=%d, want 2 (A and B)", len(store.appliedRecs))
	}
	if len(store.stuckMarks) != 0 {
		t.Fatalf("stuck marks=%d, want 0 (the 4-cycle seeds within budget)", len(store.stuckMarks))
	}
}

func TestReuseSolverMarksStuck(t *testing.T) {
	members := ringFixture(t)
	store := &mockSolverStore{
		points:  []pgstore.ReuseSolverPoint{{Curve: members[0].Curve, R: members[0].R}},
		members: members, root: []byte("root-ring"), complete: true, stuckState: map[string]int64{},
	}
	budget := SeedBudget{MaxCycleEdges: 4, MaxCycles: 1 << 14, MaxSolves: 1 << 14}
	w := testSolverWorker(t, store, budget)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if ec, ok := store.stuckMarks["root-ring"]; !ok || ec != int64(len(members)) {
		t.Fatalf("stuck mark = (%d, %v), want (%d, true) — an over-budget core must be recorded STUCK", ec, ok, len(members))
	}
}

func TestReuseSolverDefersIncompleteWalk(t *testing.T) {
	store := &mockSolverStore{
		points:   []pgstore.ReuseSolverPoint{{Curve: 0, R: []byte("r")}},
		complete: false, stuckState: map[string]int64{},
	}
	w := testSolverWorker(t, store, InlineSeedBudget)
	if _, err := w.pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if len(store.appliedRecs) != 0 || len(store.stuckMarks) != 0 {
		t.Fatalf("deferred component must not be solved or marked stuck (recs=%d stuck=%d)", len(store.appliedRecs), len(store.stuckMarks))
	}
}

func TestReuseSolverPollBackoff(t *testing.T) {
	const minI, maxI = 5 * time.Minute, time.Hour
	cases := []struct {
		name       string
		current    time.Duration
		productive bool
		want       time.Duration
	}{
		{"productive resets to min", 30 * time.Minute, true, minI},
		{"productive at max resets to min", maxI, true, minI},
		{"idle doubles", minI, false, 10 * time.Minute},
		{"idle caps at max", 40 * time.Minute, false, maxI},
		{"idle already at max stays max", maxI, false, maxI},
	}
	for _, c := range cases {
		if got := nextPollInterval(c.current, minI, maxI, c.productive); got != c.want {
			t.Errorf("%s: nextPollInterval(%s, %s, %s, %v)=%s, want %s", c.name, c.current, minI, maxI, c.productive, got, c.want)
		}
	}
}

func TestReuseSolverPassProductivity(t *testing.T) {
	members := []pgstore.ReuseMember{
		solverMember(t, 1, 0xAAAA, 11, 1001), solverMember(t, 1, 0xAAAA, 11, 1002),
	}
	rec := &mockSolverStore{
		points:  []pgstore.ReuseSolverPoint{{Curve: members[0].Curve, R: members[0].R}},
		members: members, root: []byte("root-A"), complete: true, stuckState: map[string]int64{},
	}
	if productive, err := testSolverWorker(t, rec, InlineSeedBudget).pass(context.Background()); err != nil || !productive {
		t.Fatalf("recovering pass: productive=%v err=%v, want productive=true", productive, err)
	}
	defr := &mockSolverStore{
		points:   []pgstore.ReuseSolverPoint{{Curve: 0, R: []byte("r")}},
		complete: false, stuckState: map[string]int64{},
	}
	if productive, err := testSolverWorker(t, defr, InlineSeedBudget).pass(context.Background()); err != nil || productive {
		t.Fatalf("deferred pass: productive=%v err=%v, want productive=false", productive, err)
	}
}
