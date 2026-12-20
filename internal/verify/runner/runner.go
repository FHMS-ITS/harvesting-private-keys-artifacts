package runner

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vmihailenco/msgpack/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"bn/internal/backfill"
	"bn/internal/chstore"
	"bn/internal/params"
	"bn/internal/pgpool"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const (
	pgStatusActive int16 = 1
	pgStatusBroken int16 = 2
)

const synthSourceNormalized = false

const (
	ledgerSuccess int8 = 1
	ledgerFailure int8 = 2
	ledgerError   int8 = 3
)

type LedgerReader interface {
	CellOutcomes(ctx context.Context, pubkey []byte, source string) ([]chstore.CellOutcome, error)
}

type Options struct {
	Cases        []*v1.VerifyCase
	APIAddr      string
	PGURL        string
	Ledger       LedgerReader
	AttackParams *params.Config
	Concurrency  int
	PollInterval time.Duration
	ReportPath   string
	Stdout       io.Writer
	Log          *slog.Logger
}

type CaseResult struct {
	ID                   string        `json:"id"`
	Origin               string        `json:"origin"`
	Scenario             string        `json:"scenario,omitempty"`
	SubmissionPath       string        `json:"submission_path"`
	PubkeyHex            string        `json:"pubkey_hex"`
	ExpectedState        string        `json:"expected_state"`
	ActualState          string        `json:"actual_state"`
	ExpectedRecoveredHex string        `json:"expected_recovered_hex,omitempty"`
	ActualRecoveredHex   string        `json:"actual_recovered_hex,omitempty"`
	ExpectedCells        int           `json:"expected_cells,omitempty"`
	Pass                 bool          `json:"pass"`
	Reason               string        `json:"reason,omitempty"`
	Error                string        `json:"error,omitempty"`
	Duration             time.Duration `json:"duration_ns"`
}

type Summary struct {
	Total int `json:"total"`
	Pass  int `json:"pass"`
	Fail  int `json:"fail"`
	Error int `json:"error"`
}

type Report struct {
	StartedAtMs int64        `json:"started_at_ms"`
	EndedAtMs   int64        `json:"ended_at_ms"`
	Summary     Summary      `json:"summary"`
	Cases       []CaseResult `json:"cases"`
}

func Run(ctx context.Context, opts Options) (Report, error) {
	if err := validateOptions(&opts); err != nil {
		return Report{}, err
	}
	negativeCells, err := planNegatives(opts)
	if err != nil {
		return Report{}, err
	}

	pool, err := pgpool.New(ctx, opts.PGURL)
	if err != nil {
		return Report{}, fmt.Errorf("connect postgres: %w", err)
	}
	defer pool.Close()

	if err := registerSources(ctx, pool, opts.Cases); err != nil {
		return Report{}, fmt.Errorf("register sources: %w", err)
	}

	conn, err := grpc.NewClient(opts.APIAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return Report{}, fmt.Errorf("grpc dial %s: %w", opts.APIAddr, err)
	}
	defer conn.Close()
	apiClient := v1.NewIngestServiceClient(conn)

	report := Report{
		StartedAtMs: nowMs(),
		Cases:       make([]CaseResult, len(opts.Cases)),
	}

	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	for i, c := range opts.Cases {
		i, c := i, c
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			report.Cases[i] = drive(ctx, opts, pool, apiClient, c, negativeCells[c.GetId()])
			emitLine(opts.Stdout, report.Cases[i])
		}()
	}
	wg.Wait()

	report.EndedAtMs = nowMs()
	for _, r := range report.Cases {
		report.Summary.Total++
		switch {
		case r.Error != "":
			report.Summary.Error++
		case r.Pass:
			report.Summary.Pass++
		default:
			report.Summary.Fail++
		}
	}
	emitSummary(opts.Stdout, report.Summary)
	if err := writeReport(opts.ReportPath, report); err != nil {
		return report, err
	}
	if report.Summary.Fail+report.Summary.Error > 0 {
		return report, fmt.Errorf("verify-pipeline: %d failed, %d errored",
			report.Summary.Fail, report.Summary.Error)
	}
	return report, nil
}

func drive(
	ctx context.Context,
	opts Options,
	pool *pgxpool.Pool,
	apiClient v1.IngestServiceClient,
	c *v1.VerifyCase,
	negativeCells []params.Scheduled,
) CaseResult {
	started := time.Now()
	res := CaseResult{
		ID:                   c.GetId(),
		Origin:               c.GetOrigin().String(),
		Scenario:             c.GetTags()["scenario"],
		SubmissionPath:       c.GetSubmissionPath().String(),
		PubkeyHex:            hex.EncodeToString(c.GetBundle().GetPubkey()),
		ExpectedState:        c.GetExpected().GetTerminalState().String(),
		ExpectedRecoveredHex: hex.EncodeToString(c.GetExpected().GetRecoveredPrivateKey()),
	}

	switch c.GetSubmissionPath() {
	case v1.SubmissionPath_SUBMISSION_PATH_GRPC:
		if err := submitViaGRPC(ctx, apiClient, c); err != nil {
			res.Error = fmt.Sprintf("submit gRPC: %v", err)
			res.Duration = time.Since(started)
			return res
		}
	case v1.SubmissionPath_SUBMISSION_PATH_BACKFILL:
		if err := submitViaBackfill(ctx, opts, c); err != nil {
			res.Error = fmt.Sprintf("submit backfill: %v", err)
			res.Duration = time.Since(started)
			return res
		}
	default:
		res.Error = fmt.Sprintf("unsupported submission_path: %s", c.GetSubmissionPath())
		res.Duration = time.Since(started)
		return res
	}

	if c.GetExpected().GetTerminalState() == v1.KeyState_KEY_STATE_ACTIVE {
		settleNegative(ctx, opts, pool, c, negativeCells, &res)
		res.Duration = time.Since(started)
		return res
	}

	state, recovered, err := pollTerminal(ctx, pool, c.GetBundle().GetPubkey(),
		c.GetExpected().GetTerminalState(), opts.PollInterval)
	res.Duration = time.Since(started)
	if err != nil {
		res.Error = fmt.Sprintf("poll: %v", err)
		return res
	}
	classes, err := readKeyClasses(ctx, pool, c.GetBundle().GetPubkey())
	if err != nil {
		res.Error = fmt.Sprintf("read key_break_class: %v", err)
		return res
	}
	res.ActualState = pgStateName(state)
	res.ActualRecoveredHex = hex.EncodeToString(recovered)
	res.Pass = matches(c.GetExpected(), state, recovered, classes)
	return res
}

func submitViaGRPC(ctx context.Context, c v1.IngestServiceClient, vc *v1.VerifyCase) error {
	req := &v1.SubmitRequest{
		SubmissionId: "verify-" + vc.GetId(),
		Bundle:       vc.GetBundle(),
	}
	resp, err := c.SubmitBatch(ctx, req)
	if err != nil {
		return err
	}
	if resp.GetAcceptedCount() == 0 {
		return fmt.Errorf("api rejected: %s", resp.GetErrorMessage())
	}
	return nil
}

func submitViaBackfill(ctx context.Context, opts Options, vc *v1.VerifyCase) error {
	dir, err := os.MkdirTemp("", "verify-pipeline-backfill-*")
	if err != nil {
		return fmt.Errorf("mktmp: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "case.msgpack")
	if err := writeBundleAsMsgpack(path, vc.GetBundle()); err != nil {
		return err
	}
	args := backfill.MsgpackArgs{
		From:    path,
		Source:  vc.GetBundle().GetSource(),
		Curve:   vc.GetBundle().GetCurve(),
		Algo:    vc.GetBundle().GetAlgo(),
		APIAddr: opts.APIAddr,
		Streams: 1,
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	summary, err := backfill.MsgpackRun(ctx, args, log)
	if err != nil {
		return err
	}
	if summary.BundlesAccepted == 0 {
		return fmt.Errorf("backfill accepted no bundles (rejected=%d)", summary.BundlesRejected)
	}
	return nil
}

func writeBundleAsMsgpack(path string, bundle *v1.Bundle) (err error) {
	rec := backfill.MsgpackRecord{
		Q:   bundle.GetPubkey(),
		Sig: make([]backfill.MsgpackRecordSig, 0, len(bundle.GetSignatures())),
	}
	for _, s := range bundle.GetSignatures() {
		rec.Sig = append(rec.Sig, backfill.MsgpackRecordSig{
			H: s.GetMsgHash(),
			R: s.GetR(),
			S: s.GetS(),
		})
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", path, cerr)
		}
	}()
	enc := msgpack.NewEncoder(f)
	if err := enc.Encode(&rec); err != nil {
		return fmt.Errorf("encode msgpack: %w", err)
	}
	return nil
}

func pollTerminal(
	ctx context.Context,
	pool *pgxpool.Pool,
	pubkey []byte,
	expected v1.KeyState,
	interval time.Duration,
) (int16, []byte, error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		state, recovered, err := readKeyState(ctx, pool, pubkey)
		if err != nil {
			return 0, nil, err
		}
		if isTerminalMatch(state, expected) {
			return state, recovered, nil
		}
		select {
		case <-ctx.Done():
			return state, recovered, ctx.Err()
		case <-ticker.C:
		}
	}
}

func readKeyState(ctx context.Context, pool *pgxpool.Pool, pubkey []byte) (int16, []byte, error) {
	var state int16
	var recovered []byte
	err := pool.QueryRow(ctx,
		`SELECT status, COALESCE(recovered_private_key, '\x'::bytea) FROM bn.keys WHERE pubkey=$1`,
		pubkey,
	).Scan(&state, &recovered)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, nil
		}
		return 0, nil, fmt.Errorf("select bn.keys: %w", err)
	}
	return state, recovered, nil
}

func readKeyClasses(ctx context.Context, pool *pgxpool.Pool, pubkey []byte) ([]int16, error) {
	rows, err := pool.Query(ctx,
		`SELECT class FROM bn.key_break_class WHERE pubkey=$1`, pubkey)
	if err != nil {
		return nil, fmt.Errorf("select bn.key_break_class: %w", err)
	}
	defer rows.Close()
	var classes []int16
	for rows.Next() {
		var c int16
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("scan class: %w", err)
		}
		classes = append(classes, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate key_break_class: %w", err)
	}
	return classes, nil
}

func keyStateBreakClass(s v1.KeyState) (int16, bool) {
	switch s {
	case v1.KeyState_KEY_STATE_BROKEN_HNP:
		return int16(pgstore.ClassHNP), true
	case v1.KeyState_KEY_STATE_BROKEN_DUPNONCE:
		return int16(pgstore.ClassIntraKeyReuse), true
	case v1.KeyState_KEY_STATE_BROKEN_KEQUALD:
		return int16(pgstore.ClassKEqualD), true
	case v1.KeyState_KEY_STATE_BROKEN_SHAREDNONCE:
		return int16(pgstore.ClassCrossKeyReuse), true
	case v1.KeyState_KEY_STATE_BROKEN_SMALLNONCE:
		return int16(pgstore.ClassSmallNonce), true
	case v1.KeyState_KEY_STATE_BROKEN_NONCE_IS_HASH:
		return int16(pgstore.ClassKEqualH), true
	case v1.KeyState_KEY_STATE_BROKEN_KEQUALQX:
		return int16(pgstore.ClassKEqualQx), true
	case v1.KeyState_KEY_STATE_BROKEN_KEQUALQY:
		return int16(pgstore.ClassKEqualQy), true
	case v1.KeyState_KEY_STATE_BROKEN_SMALL_PRIVATEKEY:
		return int16(pgstore.ClassSmallPrivatekey), true
	default:
		return 0, false
	}
}

func isTerminalMatch(actual int16, expected v1.KeyState) bool {
	if _, ok := keyStateBreakClass(expected); ok {
		return actual == pgStatusBroken
	}
	return false
}

func matches(expected *v1.ExpectedOutcome, actual int16, recovered []byte, classes []int16) bool {
	want := expected.GetTerminalState()
	if !isTerminalMatch(actual, want) {
		return false
	}
	if class, ok := keyStateBreakClass(want); ok {
		found := false
		for _, c := range classes {
			if c == class {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(expected.GetRecoveredPrivateKey()) == 0 {
		return true
	}
	return bytes.Equal(expected.GetRecoveredPrivateKey(), recovered)
}

func planNegatives(opts Options) (map[string][]params.Scheduled, error) {
	out := map[string][]params.Scheduled{}
	for _, c := range opts.Cases {
		if c.GetExpected().GetTerminalState() != v1.KeyState_KEY_STATE_ACTIVE {
			continue
		}
		if _, dup := out[c.GetId()]; dup {
			return nil, fmt.Errorf("case id %q appears twice", c.GetId())
		}
		curveName := strings.TrimPrefix(c.GetBundle().GetCurve().String(), "CURVE_")
		curveCode, ok := params.CurveCode[curveName]
		if !ok {
			return nil, fmt.Errorf("case %s: unknown curve %s", c.GetId(), curveName)
		}
		algoName := strings.TrimPrefix(c.GetBundle().GetAlgo().String(), "ALGO_")
		algoCode, ok := params.AlgoCode[algoName]
		if !ok {
			return nil, fmt.Errorf("case %s: unknown algo %s", c.GetId(), algoName)
		}
		count := len(c.GetBundle().GetSignatures())
		cells, err := opts.AttackParams.Feasible(curveCode, algoCode, synthSourceNormalized, 0, count)
		if err != nil {
			return nil, fmt.Errorf("case %s: Feasible: %w", c.GetId(), err)
		}
		if len(cells) == 0 {
			return nil, fmt.Errorf("case %s: no cell is scheduled for %s/%s n=%d, so the negative "+
				"check would be vacuous; exclude the case in the manifest", c.GetId(), curveName, algoName, count)
		}
		out[c.GetId()] = cells
	}
	return out, nil
}

type cellID struct {
	biasType       int8
	biasPosition   int32
	biasSize       int32
	signatureCount int32
	normalized     bool
}

func (c cellID) String() string {
	return fmt.Sprintf("(type=%d pos=%d size=%d n=%d normalized=%t)",
		c.biasType, c.biasPosition, c.biasSize, c.signatureCount, c.normalized)
}

func scheduledID(s params.Scheduled) cellID {
	return cellID{int8(s.BiasType), int32(s.BiasPosition), int32(s.BiasSize), int32(s.SignatureCount), s.Normalized}
}

func ledgerID(c chstore.CellOutcome) cellID {
	return cellID{c.BiasType, c.BiasPosition, c.BiasSize, c.SignatureCount, c.Normalized}
}

type verdictKind int

const (
	verdictWait verdictKind = iota
	verdictProceed
	verdictPass
	verdictFail
	verdictErr
)

type keyRow struct {
	exists         bool
	status         int16
	recovered      []byte
	signatureCount int64
	lastScheduled  int32
}

func readKeyRow(ctx context.Context, pool *pgxpool.Pool, pubkey []byte, source string) (keyRow, error) {
	r := keyRow{exists: true}
	err := pool.QueryRow(ctx,
		`SELECT status, COALESCE(recovered_private_key, '\x'::bytea), signature_count,
		        last_scheduled_signature_count
		 FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source,
	).Scan(&r.status, &r.recovered, &r.signatureCount, &r.lastScheduled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return keyRow{}, nil
		}
		return keyRow{}, fmt.Errorf("select bn.keys: %w", err)
	}
	return r, nil
}

func negativeRowStep(row keyRow, want int64) (verdictKind, string) {
	switch {
	case !row.exists:
		return verdictWait, "row absent"
	case row.status == pgStatusBroken:
		return verdictFail, "unbiased key recovered"
	case row.status != pgStatusActive:
		return verdictErr, fmt.Sprintf("unknown key status %d", row.status)
	case row.signatureCount < want:
		return verdictWait, "ingest in flight"
	case row.signatureCount > want:
		return verdictErr, fmt.Sprintf("ingest count %d > submitted %d", row.signatureCount, want)
	case int64(row.lastScheduled) < row.signatureCount:
		return verdictWait, "dispatcher in flight"
	default:
		return verdictProceed, ""
	}
}

func negativeFinal(row keyRow, want int64, ledger []chstore.CellOutcome, classes []int16,
	expected map[cellID]struct{}) (verdictKind, string) {
	if kind, reason := negativeRowStep(row, want); kind != verdictProceed {
		return kind, reason
	}
	if len(classes) > 0 {
		return verdictFail, fmt.Sprintf("break class rows %v recorded for an ACTIVE key", classes)
	}
	for _, l := range ledger {
		id := ledgerID(l)
		if _, ok := expected[id]; !ok {
			return verdictFail, fmt.Sprintf("ledger cell %s is not in the expected set", id)
		}
	}
	for _, l := range ledger {
		switch l.Outcome {
		case ledgerFailure:
		case ledgerError:
			msg := "<no message>"
			if l.LastError != nil {
				msg = *l.LastError
			}
			return verdictFail, fmt.Sprintf("ledger cell %s outcome ERROR: %s", ledgerID(l), msg)
		case ledgerSuccess:
			return verdictFail, fmt.Sprintf("ledger cell %s outcome SUCCESS on an unbiased key", ledgerID(l))
		default:
			return verdictErr, fmt.Sprintf("ledger cell %s has unknown outcome %d", ledgerID(l), l.Outcome)
		}
	}
	return verdictPass, ""
}

func settleNegative(ctx context.Context, opts Options, pool *pgxpool.Pool, c *v1.VerifyCase,
	cells []params.Scheduled, res *CaseResult) {
	expected := make(map[cellID]struct{}, len(cells))
	for _, s := range cells {
		expected[scheduledID(s)] = struct{}{}
	}
	res.ExpectedCells = len(expected)
	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()
	waiting := ""
	for {
		kind, reason, err := negativeTick(ctx, opts, pool, c, expected, res)
		if err != nil {
			res.Error = err.Error()
			return
		}
		switch kind {
		case verdictPass:
			res.Pass = true
			return
		case verdictFail:
			res.Reason = reason
			return
		case verdictErr:
			res.Error = reason
			return
		}
		waiting = reason
		select {
		case <-ctx.Done():
			res.Error = fmt.Sprintf("poll: %v; last: %s", ctx.Err(), waiting)
			return
		case <-ticker.C:
		}
	}
}

func negativeTick(ctx context.Context, opts Options, pool *pgxpool.Pool, c *v1.VerifyCase,
	expected map[cellID]struct{}, res *CaseResult) (verdictKind, string, error) {
	pubkey, source := c.GetBundle().GetPubkey(), c.GetBundle().GetSource()
	want := int64(len(c.GetBundle().GetSignatures()))
	row, err := readKeyRow(ctx, pool, pubkey, source)
	if err != nil {
		return 0, "", err
	}
	res.ActualState = pgStateName(row.status)
	res.ActualRecoveredHex = hex.EncodeToString(row.recovered)
	if kind, reason := negativeRowStep(row, want); kind != verdictProceed {
		return kind, reason, nil
	}
	ledger, err := opts.Ledger.CellOutcomes(ctx, pubkey, source)
	if err != nil {
		return 0, "", fmt.Errorf("read ledger: %w", err)
	}
	attempted := 0
	for _, l := range ledger {
		if _, ok := expected[ledgerID(l)]; ok {
			attempted++
		}
	}
	if attempted < len(expected) {
		return verdictWait, fmt.Sprintf("ledger %d/%d cells", attempted, len(expected)), nil
	}
	again, err := readKeyRow(ctx, pool, pubkey, source)
	if err != nil {
		return 0, "", err
	}
	classes, err := readKeyClasses(ctx, pool, pubkey)
	if err != nil {
		return 0, "", err
	}
	res.ActualState = pgStateName(again.status)
	res.ActualRecoveredHex = hex.EncodeToString(again.recovered)
	kind, reason := negativeFinal(again, want, ledger, classes, expected)
	return kind, reason, nil
}

func registerSources(ctx context.Context, pool *pgxpool.Pool, cases []*v1.VerifyCase) error {
	seen := map[string]struct{}{}
	store := pgstore.New(pool)
	for _, c := range cases {
		src := c.GetBundle().GetSource()
		if src == "" {
			continue
		}
		if _, ok := seen[src]; ok {
			continue
		}
		seen[src] = struct{}{}
		if _, err := store.RegisterSource(ctx, src, synthSourceNormalized, "verify-pipeline auto-registered"); err != nil {
			return fmt.Errorf("register source %q: %w", src, err)
		}
	}
	return nil
}

func pgStateName(state int16) string {
	switch state {
	case pgStatusActive:
		return v1.KeyState_KEY_STATE_ACTIVE.String()
	case pgStatusBroken:
		return "KEY_STATE_BROKEN"
	case 0:
		return v1.KeyState_KEY_STATE_UNSPECIFIED.String()
	default:
		return fmt.Sprintf("UNKNOWN(%d)", state)
	}
}

func validateOptions(opts *Options) error {
	if len(opts.Cases) == 0 {
		return errors.New("Cases must be non-empty")
	}
	if opts.APIAddr == "" {
		return errors.New("APIAddr is required")
	}
	if opts.PGURL == "" {
		return errors.New("PGURL is required")
	}
	if opts.Ledger == nil {
		return errors.New("Ledger is required")
	}
	if opts.AttackParams == nil {
		return errors.New("AttackParams is required")
	}
	if opts.Concurrency == 0 {
		opts.Concurrency = 8
	}
	if opts.PollInterval == 0 {
		opts.PollInterval = 200 * time.Millisecond
	}
	return nil
}

func emitLine(w io.Writer, r CaseResult) {
	if w == nil {
		w = os.Stdout
	}
	tag := "PASS"
	switch {
	case r.Error != "":
		tag = "ERR "
	case !r.Pass:
		tag = "FAIL"
	}
	dur := r.Duration.Truncate(time.Millisecond)
	fmt.Fprintf(w, "[%s] %s  expected=%s actual=%s  (%s)\n",
		tag, r.ID, r.ExpectedState, r.ActualState, dur)
	if r.Error != "" {
		fmt.Fprintf(w, "       error: %s\n", r.Error)
	}
	if r.Reason != "" {
		fmt.Fprintf(w, "       reason: %s\n", r.Reason)
	}
}

func emitSummary(w io.Writer, s Summary) {
	if w == nil {
		w = os.Stdout
	}
	fmt.Fprintf(w, "summary: total=%d pass=%d fail=%d error=%d\n",
		s.Total, s.Pass, s.Fail, s.Error)
}

func writeReport(path string, r Report) (err error) {
	if path == "" {
		return nil
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", path, cerr)
		}
	}()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	return nil
}

func nowMs() int64 {
	return time.Now().UnixMilli()
}
