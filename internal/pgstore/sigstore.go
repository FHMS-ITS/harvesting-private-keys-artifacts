package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func (s *Store) GetOrCreateKeyID(ctx context.Context, pubkey []byte, curve v1.Curve, algo v1.Algo) (int64, error) {
	keyID, _, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, curve, algo)
	return keyID, err
}

func (s *Store) GetOrCreateKeyIDInserted(ctx context.Context, pubkey []byte, curve v1.Curve, algo v1.Algo) (keyID int64, inserted bool, err error) {
	if len(pubkey) == 0 {
		return 0, false, fmt.Errorf("get-or-create key_id: pubkey is required")
	}
	var storedCurve, storedAlgo int16
	err = s.pool.QueryRow(ctx, `
		INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, $2, $3)
		ON CONFLICT (pubkey) DO NOTHING
		RETURNING key_id, curve, algo`,
		pubkey, int16(curve), int16(algo)).Scan(&keyID, &storedCurve, &storedAlgo)
	switch {
	case err == nil:
		inserted = true
	case errors.Is(err, pgx.ErrNoRows):
		inserted = false
		if err = s.pool.QueryRow(ctx,
			`SELECT key_id, curve, algo FROM bn.pubkeys WHERE pubkey=$1`, pubkey).
			Scan(&keyID, &storedCurve, &storedAlgo); err != nil {
			return 0, false, fmt.Errorf("read pubkey key_id: %w", err)
		}
	default:
		return 0, false, fmt.Errorf("insert pubkey: %w", err)
	}
	if storedCurve != int16(curve) || storedAlgo != int16(algo) {
		return 0, false, fmt.Errorf(
			"pubkey already registered as curve=%d algo=%d, refusing to alias it to curve=%d algo=%d (a pubkey is one curve/algo)",
			storedCurve, storedAlgo, int16(curve), int16(algo))
	}
	return keyID, inserted, nil
}

type SigInsert struct {
	R, S, MsgHash []byte
	IngestSeq     int64
	Metadata      map[string]string
}

func insertSignatures(ctx context.Context, tx pgx.Tx, keyID int64, source string, sigs []SigInsert) (int64, error) {
	if len(sigs) == 0 {
		return 0, nil
	}
	rs := make([][]byte, len(sigs))
	ss := make([][]byte, len(sigs))
	hs := make([][]byte, len(sigs))
	seqs := make([]int64, len(sigs))
	metas := make([]*string, len(sigs))
	for i, sig := range sigs {
		rs[i], ss[i], hs[i], seqs[i] = sig.R, sig.S, sig.MsgHash, sig.IngestSeq
		if len(sig.Metadata) > 0 {
			j, err := json.Marshal(sig.Metadata)
			if err != nil {
				return 0, fmt.Errorf("marshal signature metadata: %w", err)
			}
			s := string(j)
			metas[i] = &s
		}
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq, metadata)
		SELECT $1, u.r, u.s, u.msg_hash, $2, u.ingest_seq, u.meta::jsonb
		FROM unnest($3::bytea[], $4::bytea[], $5::bytea[], $6::bigint[], $7::text[]) AS u(r, s, msg_hash, ingest_seq, meta)
		ON CONFLICT (key_id, r, msg_hash) DO NOTHING`,
		keyID, source, rs, ss, hs, seqs, metas)
	if err != nil {
		return 0, fmt.Errorf("insert signatures: %w", err)
	}
	return tag.RowsAffected(), nil
}

type SigRow struct {
	R, S, MsgHash []byte
}

const oldestSigsPooledSQL = `SELECT r, s, msg_hash FROM bn.signatures
	 WHERE key_id=$1 ORDER BY ingest_seq ASC LIMIT $2`
const oldestSigsPerSourceSQL = `SELECT r, s, msg_hash FROM bn.signatures
	 WHERE key_id=$1 AND source=$2 ORDER BY ingest_seq ASC LIMIT $3`

func (s *Store) FetchOldestSignatures(ctx context.Context, keyID int64, source string, n int) ([]SigRow, error) {
	if keyID <= 0 {
		return nil, fmt.Errorf("fetch oldest signatures: key_id is required (got %d)", keyID)
	}
	if source == "" {
		return nil, fmt.Errorf("fetch oldest signatures: source is required")
	}
	if n <= 0 {
		return nil, fmt.Errorf("fetch oldest signatures: n must be > 0 (got %d)", n)
	}
	var rows pgx.Rows
	var err error
	if source == PooledSource {
		rows, err = s.pool.Query(ctx, oldestSigsPooledSQL, keyID, n)
	} else {
		rows, err = s.pool.Query(ctx, oldestSigsPerSourceSQL, keyID, source, n)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch oldest signatures (key_id=%d source=%q n=%d): %w", keyID, source, n, err)
	}
	defer rows.Close()
	var out []SigRow
	for rows.Next() {
		var r, sVal, msgHash []byte
		if err := rows.Scan(&r, &sVal, &msgHash); err != nil {
			return nil, fmt.Errorf("scan oldest-signature row: %w", err)
		}
		out = append(out, SigRow{R: r, S: sVal, MsgHash: msgHash})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate oldest-signature rows: %w", err)
	}
	return out, nil
}

const seqBandAfterPerSourceSQL = `SELECT ingest_seq FROM bn.signatures
	 WHERE key_id=$1 AND source=$2 AND ingest_seq > $3 ORDER BY ingest_seq ASC LIMIT $4`
const seqBandAfterPooledSQL = `SELECT ingest_seq FROM bn.signatures
	 WHERE key_id=$1 AND ingest_seq > $2 ORDER BY ingest_seq ASC LIMIT $3`

func (s *Store) FetchSeqBandAfter(ctx context.Context, keyID int64, source string, afterSeq int64, limit int) ([]int64, error) {
	if keyID <= 0 {
		return nil, fmt.Errorf("fetch seq band: key_id is required (got %d)", keyID)
	}
	if source == "" {
		return nil, fmt.Errorf("fetch seq band: source is required")
	}
	if afterSeq < 0 {
		return nil, fmt.Errorf("fetch seq band: afterSeq must be >= 0 (got %d)", afterSeq)
	}
	if limit <= 0 {
		return nil, fmt.Errorf("fetch seq band: limit must be > 0 (got %d)", limit)
	}
	var rows pgx.Rows
	var err error
	if source == PooledSource {
		rows, err = s.pool.Query(ctx, seqBandAfterPooledSQL, keyID, afterSeq, limit)
	} else {
		rows, err = s.pool.Query(ctx, seqBandAfterPerSourceSQL, keyID, source, afterSeq, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch seq band (key_id=%d source=%q after=%d limit=%d): %w", keyID, source, afterSeq, limit, err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, fmt.Errorf("scan seq-band row: %w", err)
		}
		out = append(out, seq)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate seq-band rows: %w", err)
	}
	return out, nil
}

type SeqSigRow struct {
	R, S, MsgHash []byte
	IngestSeq     int64
}

const slideWindowPoolPerSourceSQL = `
	SELECT r, s, msg_hash, ingest_seq
	FROM bn.signatures
	WHERE key_id=$1 AND source=$2
	  AND ingest_seq >= COALESCE(
	        (SELECT ingest_seq FROM bn.signatures
	          WHERE key_id=$1 AND source=$2
	            AND ingest_seq <= (SELECT min(e) FROM unnest($3::bigint[]) e)
	          ORDER BY ingest_seq DESC OFFSET ($4::int - 1) LIMIT 1),
	        (SELECT min(ingest_seq) FROM bn.signatures WHERE key_id=$1 AND source=$2))
	  AND ingest_seq <= (SELECT max(e) FROM unnest($3::bigint[]) e)
	ORDER BY ingest_seq ASC`

const slideWindowPoolPooledSQL = `
	SELECT r, s, msg_hash, ingest_seq
	FROM bn.signatures
	WHERE key_id=$1
	  AND ingest_seq >= COALESCE(
	        (SELECT ingest_seq FROM bn.signatures
	          WHERE key_id=$1
	            AND ingest_seq <= (SELECT min(e) FROM unnest($2::bigint[]) e)
	          ORDER BY ingest_seq DESC OFFSET ($3::int - 1) LIMIT 1),
	        (SELECT min(ingest_seq) FROM bn.signatures WHERE key_id=$1))
	  AND ingest_seq <= (SELECT max(e) FROM unnest($2::bigint[]) e)
	ORDER BY ingest_seq ASC`

func (s *Store) FetchSlideWindowPool(ctx context.Context, keyID int64, source string, endSeqs []int64, n int) ([]SeqSigRow, error) {
	if keyID <= 0 {
		return nil, fmt.Errorf("fetch slide window pool: key_id is required (got %d)", keyID)
	}
	if source == "" {
		return nil, fmt.Errorf("fetch slide window pool: source is required")
	}
	if n <= 0 {
		return nil, fmt.Errorf("fetch slide window pool: n must be > 0 (got %d)", n)
	}
	if len(endSeqs) == 0 {
		return nil, fmt.Errorf("fetch slide window pool: at least one window end seq is required")
	}
	var rows pgx.Rows
	var err error
	if source == PooledSource {
		rows, err = s.pool.Query(ctx, slideWindowPoolPooledSQL, keyID, endSeqs, n)
	} else {
		rows, err = s.pool.Query(ctx, slideWindowPoolPerSourceSQL, keyID, source, endSeqs, n)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch slide window pool (key_id=%d source=%q n=%d): %w", keyID, source, n, err)
	}
	defer rows.Close()
	var out []SeqSigRow
	for rows.Next() {
		var row SeqSigRow
		if err := rows.Scan(&row.R, &row.S, &row.MsgHash, &row.IngestSeq); err != nil {
			return nil, fmt.Errorf("scan slide-window row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate slide-window rows: %w", err)
	}
	return out, nil
}

type OutboxJobSigs struct {
	Oldest []SigRow
	Pool   []SeqSigRow
}

func (s *Store) FetchOutboxJobSignatures(ctx context.Context, jobs []DrainedJob, ns []int) ([]OutboxJobSigs, error) {
	if len(jobs) != len(ns) {
		return nil, fmt.Errorf("fetch outbox job signatures: %d jobs but %d sizes", len(jobs), len(ns))
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	batch := &pgx.Batch{}
	for i, j := range jobs {
		if j.KeyID <= 0 {
			return nil, fmt.Errorf("fetch outbox job signatures: job %d key_id required (got %d)", i, j.KeyID)
		}
		if j.Source == "" {
			return nil, fmt.Errorf("fetch outbox job signatures: job %d source required", i)
		}
		if ns[i] <= 0 {
			return nil, fmt.Errorf("fetch outbox job signatures: job %d n must be > 0 (got %d)", i, ns[i])
		}
		switch {
		case len(j.WindowEndSeqs) > 0 && j.Source == PooledSource:
			batch.Queue(slideWindowPoolPooledSQL, j.KeyID, j.WindowEndSeqs, ns[i])
		case len(j.WindowEndSeqs) > 0:
			batch.Queue(slideWindowPoolPerSourceSQL, j.KeyID, j.Source, j.WindowEndSeqs, ns[i])
		case j.Source == PooledSource:
			batch.Queue(oldestSigsPooledSQL, j.KeyID, ns[i])
		default:
			batch.Queue(oldestSigsPerSourceSQL, j.KeyID, j.Source, ns[i])
		}
	}
	br := s.pool.SendBatch(ctx, batch)
	out := make([]OutboxJobSigs, len(jobs))
	scanErr := scanOutboxJobSigs(br, jobs, out)
	if closeErr := br.Close(); scanErr == nil && closeErr != nil {
		return nil, fmt.Errorf("close outbox-signature batch: %w", closeErr)
	}
	if scanErr != nil {
		return nil, scanErr
	}
	return out, nil
}

func scanOutboxJobSigs(br pgx.BatchResults, jobs []DrainedJob, out []OutboxJobSigs) error {
	for i, j := range jobs {
		rows, err := br.Query()
		if err != nil {
			return fmt.Errorf("fetch outbox job sigs (key_id=%d source=%q): %w", j.KeyID, j.Source, err)
		}
		if len(j.WindowEndSeqs) > 0 {
			var pool []SeqSigRow
			for rows.Next() {
				var row SeqSigRow
				if err := rows.Scan(&row.R, &row.S, &row.MsgHash, &row.IngestSeq); err != nil {
					rows.Close()
					return fmt.Errorf("scan windowed job sig (key_id=%d): %w", j.KeyID, err)
				}
				pool = append(pool, row)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return fmt.Errorf("iterate windowed job sigs (key_id=%d): %w", j.KeyID, err)
			}
			rows.Close()
			out[i].Pool = pool
		} else {
			var sigs []SigRow
			for rows.Next() {
				var row SigRow
				if err := rows.Scan(&row.R, &row.S, &row.MsgHash); err != nil {
					rows.Close()
					return fmt.Errorf("scan oldest-N job sig (key_id=%d): %w", j.KeyID, err)
				}
				sigs = append(sigs, row)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return fmt.Errorf("iterate oldest-N job sigs (key_id=%d): %w", j.KeyID, err)
			}
			rows.Close()
			out[i].Oldest = sigs
		}
	}
	return nil
}

func countDistinctSignatures(ctx context.Context, tx pgx.Tx, keyID int64) (int64, error) {
	var n int64
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM bn.signatures WHERE key_id=$1`, keyID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count distinct signatures: %w", err)
	}
	return n, nil
}
