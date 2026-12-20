package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func (s *Store) RecordSmallPrivatekeyBreak(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, k uint64) (bool, int, error) {
	if s.recoverSmallPrivatekey == nil {
		return false, 0, fmt.Errorf("small-privatekey backfill: no recovery function configured (pubkey=%x k=%d)", pubkey, k)
	}
	priv, ok, err := s.recoverSmallPrivatekey(curve, algo, pubkey, k)
	if err != nil {
		return false, 0, fmt.Errorf("small-privatekey recovery (pubkey=%x k=%d): %w", pubkey, k, err)
	}
	if !ok {
		return false, 0, fmt.Errorf("small-privatekey: confirmed scalar %d does not recover pubkey %x (curve %d) — engine inconsistency or non-canonical pubkey encoding", k, pubkey, curve)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, 0, fmt.Errorf("begin small-privatekey break tx (pubkey=%x): %w", pubkey, err)
	}
	defer tx.Rollback(ctx)

	rows, err := tx.Query(ctx, `SELECT source FROM bn.keys WHERE pubkey=$1 ORDER BY source FOR NO KEY UPDATE`, pubkey)
	if err != nil {
		return false, 0, fmt.Errorf("lock key sources (pubkey=%x): %w", pubkey, err)
	}
	var realSources []string
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			rows.Close()
			return false, 0, fmt.Errorf("scan key source (pubkey=%x): %w", pubkey, err)
		}
		if src != PooledSource {
			realSources = append(realSources, src)
		}
	}
	if err := rows.Err(); err != nil {
		return false, 0, fmt.Errorf("iterate key sources (pubkey=%x): %w", pubkey, err)
	}
	rows.Close()
	if len(realSources) == 0 {
		return false, 0, nil
	}

	tag, err := tx.Exec(ctx, `
		UPDATE bn.keys
		   SET status = $2, recovered_private_key = $3, updated_at = now()
		 WHERE pubkey = $1 AND status = $4`,
		pubkey, statusBroken, priv, statusActive)
	if err != nil {
		return false, 0, fmt.Errorf("transition key to BROKEN (pubkey=%x): %w", pubkey, err)
	}
	broke := tag.RowsAffected() > 0

	replay := mustSmallPrivatekeyReplay(curve, algo, k)
	for _, src := range realSources {
		if _, err := insertKeyBreakClassTx(ctx, tx, pubkey, src, ClassSmallPrivatekey, replay); err != nil {
			return false, 0, err
		}
	}
	if broke {
		if err := enqueueKeyReuseGroupsTx(ctx, tx, pubkey); err != nil {
			return false, 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, 0, fmt.Errorf("commit small-privatekey break (pubkey=%x): %w", pubkey, err)
	}
	return broke, len(realSources), nil
}

func (s *Store) PubkeyRelPages(ctx context.Context) (int64, error) {
	var rp int64
	if err := s.pool.QueryRow(ctx,
		`SELECT relpages FROM pg_class WHERE oid = 'bn.pubkeys'::regclass`).Scan(&rp); err != nil {
		return 0, fmt.Errorf("read bn.pubkeys relpages: %w", err)
	}
	if rp < 1 {
		rp = 1
	}
	return rp, nil
}

func (s *Store) StreamPubkeyCtidRange(ctx context.Context, loBlock, hiBlock int64, fn func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error) error {
	if loBlock < 0 {
		return fmt.Errorf("stream pubkey ctid range: negative loBlock %d", loBlock)
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire conn for pubkey ctid range [%d,%d): %w", loBlock, hiBlock, err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET max_parallel_workers_per_gather = 0"); err != nil {
		return fmt.Errorf("disable intra-scan parallel (pubkey ctid range [%d,%d)): %w", loBlock, hiBlock, err)
	}
	var q string
	if hiBlock < 0 {
		q = fmt.Sprintf(`SELECT key_id, curve, algo, pubkey FROM bn.pubkeys WHERE ctid >= '(%d,0)'::tid`, loBlock)
	} else {
		q = fmt.Sprintf(`SELECT key_id, curve, algo, pubkey FROM bn.pubkeys WHERE ctid >= '(%d,0)'::tid AND ctid < '(%d,0)'::tid`, loBlock, hiBlock)
	}
	pgrows, err := conn.Query(ctx, q)
	if err != nil {
		return fmt.Errorf("stream pubkey ctid range [%d,%d): %w", loBlock, hiBlock, err)
	}
	defer pgrows.Close()
	for pgrows.Next() {
		var keyID int64
		var curve, algo int16
		var pubkey []byte
		if err := pgrows.Scan(&keyID, &curve, &algo, &pubkey); err != nil {
			return fmt.Errorf("scan pubkey row (ctid range [%d,%d)): %w", loBlock, hiBlock, err)
		}
		if err := fn(keyID, v1.Curve(curve), v1.Algo(algo), pubkey); err != nil {
			return err
		}
	}
	if err := pgrows.Err(); err != nil {
		return fmt.Errorf("iterate pubkey ctid range [%d,%d): %w", loBlock, hiBlock, err)
	}
	return nil
}
