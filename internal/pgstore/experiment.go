package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"bn/internal/brokerpolicy"
	"bn/internal/outbox"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const experimentJobsPerMessage = 32

const experimentFetchBatch = 1024

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

type KeyTarget struct {
	Pubkey         []byte
	KeyID          int64
	SignatureCount int64
}

func (s *Store) ListActiveKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, minCount int, limit int, pubkeys [][]byte) ([]KeyTarget, error) {
	if source == "" {
		return nil, fmt.Errorf("list active keys: source is required")
	}
	sql := `SELECT k.pubkey, p.key_id, k.signature_count
	        FROM bn.keys k JOIN bn.pubkeys p ON p.pubkey = k.pubkey
	        WHERE k.status = $1 AND k.curve = $2 AND k.algo = $3 AND k.source = $4
	          AND k.signature_count >= $5`
	args := []any{statusActive, int16(curve), int16(algo), source, int64(minCount)}
	if len(pubkeys) > 0 {
		args = append(args, pubkeys)
		sql += fmt.Sprintf(" AND k.pubkey = ANY($%d)", len(args))
	}
	sql += " ORDER BY k.pubkey"
	if limit > 0 {
		args = append(args, limit)
		sql += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list active keys (curve=%d algo=%d source=%q): %w", curve, algo, source, err)
	}
	defer rows.Close()
	var out []KeyTarget
	for rows.Next() {
		var kt KeyTarget
		if err := rows.Scan(&kt.Pubkey, &kt.KeyID, &kt.SignatureCount); err != nil {
			return nil, fmt.Errorf("scan active key: %w", err)
		}
		out = append(out, kt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active keys: %w", err)
	}
	return out, nil
}

func (s *Store) SourceNormalized(ctx context.Context, source string) (bool, error) {
	if source == PooledSource {
		return false, fmt.Errorf("@pooled has no single normalized flag (it is per-key)")
	}
	var normalized bool
	switch err := s.pool.QueryRow(ctx,
		`SELECT normalized FROM bn.sources WHERE source=$1`, source).Scan(&normalized); {
	case err == nil:
		return normalized, nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, fmt.Errorf("source %q is not registered in bn.sources", source)
	default:
		return false, fmt.Errorf("resolve normalized for source %q: %w", source, err)
	}
}

func (s *Store) CreateExperiment(ctx context.Context, name string, spec []byte) (string, error) {
	if name == "" {
		return "", fmt.Errorf("create experiment: name is required")
	}
	if len(spec) == 0 {
		return "", fmt.Errorf("create experiment: spec is required")
	}
	var id string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO bn.experiments (name, spec) VALUES ($1, $2) RETURNING id`,
		name, spec).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return "", fmt.Errorf("experiment name %q already exists", name)
		}
		return "", fmt.Errorf("create experiment %q: %w", name, err)
	}
	return id, nil
}

func (s *Store) EnqueueExperimentJob(ctx context.Context, experimentID string, pubkey []byte, keyID int64, curve v1.Curve, algo v1.Algo, source string, params []outbox.Param) (string, []byte, error) {
	fetchCount := 0
	for _, p := range params {
		if p.SignatureCount > fetchCount {
			fetchCount = p.SignatureCount
		}
	}
	sigsByJob, err := s.FetchOutboxJobSignatures(ctx,
		[]DrainedJob{{KeyID: keyID, Source: source}}, []int{fetchCount})
	if err != nil {
		return "", nil, fmt.Errorf("fetch experiment oldest signatures: %w", err)
	}
	jobID, aj, err := buildEmbeddedOldestJob(pubkey, curve, algo, source, params, sigsByJob[0].Oldest, keyID)
	if err != nil {
		return "", nil, err
	}
	if err := s.recordExperimentJob(ctx, experimentID, pubkey, source, jobID); err != nil {
		return "", nil, err
	}
	envs, err := PackJobs([]*v1.AttackJob{aj}, experimentJobsPerMessage, int64(liveSlideJobTargetMs)*1000, brokerpolicy.MinPerShardCapBytes)
	if err != nil {
		return "", nil, fmt.Errorf("pack experiment oldest job (key_id=%d): %w", keyID, err)
	}
	if len(envs) != 1 {
		return "", nil, fmt.Errorf("packing one experiment job yielded %d envelopes, want 1", len(envs))
	}
	return jobID, envs[0], nil
}

func (s *Store) EnqueueExperimentWindowJobs(ctx context.Context, experimentID string, pubkey []byte, keyID int64, curve v1.Curve, algo v1.Algo, source string, cells []outbox.Param, count int64, plan WindowPlan, dryRun bool) (payloads [][]byte, jobs, windows int, err error) {
	seqs, err := orderedSignatureSeqs(ctx, s.pool, keyID, source, count)
	if err != nil {
		return nil, 0, 0, err
	}
	type plannedChunk struct {
		cell          outbox.Param
		endSeqs       []int64
		ingestOffsets []uint32
	}
	var planned []plannedChunk
	for _, cell := range cells {
		chunkSeqs, err := windowChunksFromSeqs(seqs, count, cell.SignatureCount, plan, 0, keyID, source)
		if err != nil {
			return nil, 0, 0, err
		}
		for _, cs := range chunkSeqs {
			jobs++
			windows += len(cs.EndSeqs)
			planned = append(planned, plannedChunk{cell: cell, endSeqs: cs.EndSeqs, ingestOffsets: cs.IngestOffsets})
		}
	}
	if dryRun {
		return nil, jobs, windows, nil
	}
	var builtJobs []*v1.AttackJob
	for start := 0; start < len(planned); start += experimentFetchBatch {
		batchEnd := start + experimentFetchBatch
		if batchEnd > len(planned) {
			batchEnd = len(planned)
		}
		batch := planned[start:batchEnd]
		fetchJobs := make([]DrainedJob, len(batch))
		ns := make([]int, len(batch))
		for i, pc := range batch {
			fetchJobs[i] = DrainedJob{KeyID: keyID, Source: source, WindowEndSeqs: pc.endSeqs}
			ns[i] = pc.cell.SignatureCount
		}
		pools, err := s.FetchOutboxJobSignatures(ctx, fetchJobs, ns)
		if err != nil {
			return nil, 0, 0, err
		}
		for i, pc := range batch {
			jobID, aj, err := buildEmbeddedWindowJobFromPool(pubkey, curve, algo, source, pc.cell, pc.endSeqs, pc.ingestOffsets, pools[i].Pool, keyID)
			if err != nil {
				return nil, 0, 0, err
			}
			if err := s.recordExperimentJob(ctx, experimentID, pubkey, source, jobID); err != nil {
				return nil, 0, 0, err
			}
			builtJobs = append(builtJobs, aj)
		}
	}
	payloads, err = PackJobs(builtJobs, experimentJobsPerMessage, int64(liveSlideJobTargetMs)*1000, brokerpolicy.MinPerShardCapBytes)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("pack experiment window jobs (key_id=%d): %w", keyID, err)
	}
	return payloads, jobs, windows, nil
}

func (s *Store) recordExperimentJob(ctx context.Context, experimentID string, pubkey []byte, source, jobID string) error {
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO bn.experiment_jobs (experiment_id, pubkey, source, job_id) VALUES ($1,$2,$3,$4)`,
		experimentID, pubkey, source, jobID); err != nil {
		return fmt.Errorf("insert experiment_jobs row: %w", err)
	}
	return nil
}

func buildEmbeddedOldestJob(pubkey []byte, curve v1.Curve, algo v1.Algo, source string, params []outbox.Param, oldest []SigRow, keyID int64) (string, *v1.AttackJob, error) {
	aj, jobID, err := newAttackJob(pubkey, curve, algo, source, params)
	if err != nil {
		return "", nil, err
	}
	if len(oldest) == 0 {
		return "", nil, fmt.Errorf("no signatures for experiment key_id=%d source=%q: a cell was dispatched with no backing signatures", keyID, source)
	}
	embedded := make([]*v1.EmbeddedSig, len(oldest))
	for i, sig := range oldest {
		embedded[i] = &v1.EmbeddedSig{R: sig.R, S: sig.S, MsgHash: sig.MsgHash}
	}
	aj.Signatures = embedded
	for _, p := range aj.Params {
		p.WindowOffsets = []uint32{0}
		p.WindowIngestOffsets = []uint32{0}
	}
	return jobID, aj, nil
}

func buildEmbeddedWindowJobFromPool(pubkey []byte, curve v1.Curve, algo v1.Algo, source string, cell outbox.Param, endSeqs []int64, ingestOffsets []uint32, pool []SeqSigRow, keyID int64) (string, *v1.AttackJob, error) {
	aj, jobID, err := newAttackJob(pubkey, curve, algo, source, []outbox.Param{cell})
	if err != nil {
		return "", nil, err
	}
	if err := EmbedWindowedJobFromPool(aj, pool, endSeqs, ingestOffsets, cell.SignatureCount, keyID, source); err != nil {
		return "", nil, fmt.Errorf("embed experiment window job (key_id=%d source=%q): %w", keyID, source, err)
	}
	return jobID, aj, nil
}

func newAttackJob(pubkey []byte, curve v1.Curve, algo v1.Algo, source string, params []outbox.Param) (*v1.AttackJob, string, error) {
	if len(params) == 0 {
		return nil, "", fmt.Errorf("experiment job: at least one param is required")
	}
	pbParams := make([]*v1.AttackParam, len(params))
	for i, p := range params {
		pbp, err := p.ToProto()
		if err != nil {
			return nil, "", fmt.Errorf("experiment job: param %d: %w", i, err)
		}
		pbParams[i] = pbp
	}
	jobID := uuid.New()
	return &v1.AttackJob{
		JobId:  jobID[:],
		Pubkey: pubkey,
		Curve:  curve,
		Algo:   algo,
		Source: source,
		Params: pbParams,
	}, jobID.String(), nil
}

type CellStatus struct {
	BiasType       int16
	BiasPosition   int16
	BiasSize       int
	SignatureCount int
	Success        int
	Failure        int
	Error          int
}

type Recovered struct {
	Pubkey  []byte
	Source  string
	PrivKey []byte
}

type ExperimentStatus struct {
	Name      string
	ID        string
	CreatedAt time.Time
	Spec      []byte
	Jobs      int
	Pending   int
	Cells     []CellStatus
	Recovered []Recovered
}

func (s *Store) ExperimentStatusByName(ctx context.Context, name string) (ExperimentStatus, error) {
	var st ExperimentStatus
	st.Name = name
	switch err := s.pool.QueryRow(ctx,
		`SELECT id, created_at, spec FROM bn.experiments WHERE name = $1`, name).
		Scan(&st.ID, &st.CreatedAt, &st.Spec); {
	case errors.Is(err, pgx.ErrNoRows):
		return ExperimentStatus{}, fmt.Errorf("no experiment named %q", name)
	case err != nil:
		return ExperimentStatus{}, fmt.Errorf("read experiment %q: %w", name, err)
	}

	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.experiment_jobs WHERE experiment_id = $1`, st.ID).
		Scan(&st.Jobs); err != nil {
		return ExperimentStatus{}, fmt.Errorf("count experiment jobs: %w", err)
	}

	recRows, err := s.pool.Query(ctx, `
		SELECT DISTINCT k.pubkey, k.source, k.recovered_private_key
		FROM bn.experiment_jobs ej
		JOIN bn.keys k ON k.pubkey = ej.pubkey AND k.source = ej.source
		WHERE ej.experiment_id = $1 AND k.recovered_private_key IS NOT NULL`, st.ID)
	if err != nil {
		return ExperimentStatus{}, fmt.Errorf("read experiment recoveries: %w", err)
	}
	defer recRows.Close()
	for recRows.Next() {
		var r Recovered
		if err := recRows.Scan(&r.Pubkey, &r.Source, &r.PrivKey); err != nil {
			return ExperimentStatus{}, fmt.Errorf("scan recovery: %w", err)
		}
		st.Recovered = append(st.Recovered, r)
	}
	if err := recRows.Err(); err != nil {
		return ExperimentStatus{}, fmt.Errorf("iterate recoveries: %w", err)
	}
	return st, nil
}

func (s *Store) ExperimentJobIDs(ctx context.Context, experimentID string) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT job_id FROM bn.experiment_jobs WHERE experiment_id = $1`, experimentID)
	if err != nil {
		return nil, fmt.Errorf("read experiment job ids: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan experiment job id: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate experiment job ids: %w", err)
	}
	return out, nil
}

type ExperimentSummary struct {
	Name      string
	ID        string
	CreatedAt time.Time
	Jobs      int
}

func (s *Store) ListExperiments(ctx context.Context) ([]ExperimentSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.name, e.id, e.created_at,
		       (SELECT count(*) FROM bn.experiment_jobs ej WHERE ej.experiment_id = e.id) AS jobs
		FROM bn.experiments e
		ORDER BY e.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list experiments: %w", err)
	}
	defer rows.Close()
	var out []ExperimentSummary
	for rows.Next() {
		var e ExperimentSummary
		if err := rows.Scan(&e.Name, &e.ID, &e.CreatedAt, &e.Jobs); err != nil {
			return nil, fmt.Errorf("scan experiment summary: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate experiments: %w", err)
	}
	return out, nil
}
