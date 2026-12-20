package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func singleSigTrivialClass(class BreakClass) bool {
	switch class {
	case ClassKEqualD, ClassKEqualH, ClassKEqualQx, ClassKEqualQy, ClassSmallNonce:
		return true
	default:
		return false
	}
}

func (s *Store) RecordTrivialBreak(
	ctx context.Context,
	class BreakClass,
	curve v1.Curve, algo v1.Algo,
	pubkey []byte, source string,
	priv []byte,
	replaySigs []SignatureRef,
) (bool, error) {
	if !singleSigTrivialClass(class) {
		return false, fmt.Errorf("RecordTrivialBreak: class %d is not a single-signature trivial break", class)
	}
	if len(priv) == 0 {
		return false, fmt.Errorf("RecordTrivialBreak: empty private key (pubkey=%x class=%d)", pubkey, class)
	}
	replay := mustReplay(class, curve, algo, replaySigs)

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, fmt.Errorf("begin trivial break tx (pubkey=%x): %w", pubkey, err)
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		UPDATE bn.keys
		   SET status = $2, recovered_private_key = $3, updated_at = now()
		 WHERE pubkey = $1 AND status = $4`,
		pubkey, statusBroken, priv, statusActive)
	if err != nil {
		return false, fmt.Errorf("transition key to BROKEN (pubkey=%x): %w", pubkey, err)
	}

	if _, err := insertKeyBreakClassTx(ctx, tx, pubkey, source, class, replay); err != nil {
		return false, err
	}

	broke := tag.RowsAffected() > 0
	if broke {
		if err := enqueueKeyReuseGroupsTx(ctx, tx, pubkey); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit trivial break (pubkey=%x): %w", pubkey, err)
	}
	return broke, nil
}

func (s *Store) PubkeyKeyIDRange(ctx context.Context) (loKeyID, hiKeyID int64, ok bool, err error) {
	var lo, hi *int64
	if err := s.pool.QueryRow(ctx,
		`SELECT min(key_id), max(key_id) FROM bn.pubkeys`).Scan(&lo, &hi); err != nil {
		return 0, 0, false, fmt.Errorf("read pubkey key_id range: %w", err)
	}
	if lo == nil || hi == nil {
		return 0, 0, false, nil
	}
	return *lo, *hi, true, nil
}

func (s *Store) EstimatedPubkeyCount(ctx context.Context) (n int64, ok bool, err error) {
	var reltuples float64
	if err := s.pool.QueryRow(ctx,
		`SELECT reltuples FROM pg_class WHERE oid = 'bn.pubkeys'::regclass`).Scan(&reltuples); err != nil {
		return 0, false, fmt.Errorf("estimate pubkey count: %w", err)
	}
	if reltuples < 0 {
		return 0, false, nil
	}
	return int64(reltuples), true, nil
}

func (s *Store) StreamPartitionWithHash(ctx context.Context, partition string, fn func(keyID int64, r, msgHash []byte) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire conn for partition %s: %w", partition, err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET max_parallel_workers_per_gather = 0"); err != nil {
		return fmt.Errorf("disable intra-partition parallel scan (%s): %w", partition, err)
	}
	tbl := pgx.Identifier{"bn", partition}.Sanitize()
	rows, err := conn.Query(ctx, "SELECT key_id, r, msg_hash FROM "+tbl)
	if err != nil {
		return fmt.Errorf("stream partition %s: %w", partition, err)
	}
	defer rows.Close()
	for rows.Next() {
		var keyID int64
		var r, msgHash []byte
		if err := rows.Scan(&keyID, &r, &msgHash); err != nil {
			return fmt.Errorf("scan partition %s: %w", partition, err)
		}
		if err := fn(keyID, r, msgHash); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate partition %s: %w", partition, err)
	}
	return nil
}

type TrivialSourceSig struct {
	Source  string
	S       []byte
	MsgHash []byte
}

func (s *Store) RefetchTrivialSigsPerSource(ctx context.Context, keyID int64, r []byte) ([]TrivialSourceSig, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT ON (source) source, s, msg_hash
		   FROM bn.signatures
		  WHERE key_id = $1 AND r = $2
		  ORDER BY source, msg_hash`, keyID, r)
	if err != nil {
		return nil, fmt.Errorf("refetch trivial sigs per source (key_id=%d r=%x): %w", keyID, r, err)
	}
	defer rows.Close()
	var out []TrivialSourceSig
	for rows.Next() {
		var t TrivialSourceSig
		if err := rows.Scan(&t.Source, &t.S, &t.MsgHash); err != nil {
			return nil, fmt.Errorf("scan trivial sig (key_id=%d r=%x): %w", keyID, r, err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate trivial sigs (key_id=%d r=%x): %w", keyID, r, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no signature for (key_id=%d r=%x)", keyID, r)
	}
	return out, nil
}

func (s *Store) RefetchKEqualsHSig(ctx context.Context, keyID int64, r, msgHash []byte) (sSig []byte, source string, err error) {
	if err := s.pool.QueryRow(ctx,
		`SELECT s, source FROM bn.signatures WHERE key_id = $1 AND r = $2 AND msg_hash = $3`,
		keyID, r, msgHash,
	).Scan(&sSig, &source); err != nil {
		return nil, "", fmt.Errorf("refetch k==h signature (key_id=%d r=%x msg_hash=%x): %w", keyID, r, msgHash, err)
	}
	return sSig, source, nil
}

func (s *Store) StreamPubkeys(
	ctx context.Context, loKeyID, hiKeyID int64,
	fn func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error,
) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire conn for pubkey range [%d,%d): %w", loKeyID, hiKeyID, err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET max_parallel_workers_per_gather = 0"); err != nil {
		return fmt.Errorf("disable intra-scan parallel (pubkey range [%d,%d)): %w", loKeyID, hiKeyID, err)
	}
	rows, err := conn.Query(ctx,
		`SELECT key_id, curve, algo, pubkey FROM bn.pubkeys WHERE key_id >= $1 AND key_id < $2`,
		loKeyID, hiKeyID)
	if err != nil {
		return fmt.Errorf("stream pubkey range [%d,%d): %w", loKeyID, hiKeyID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var keyID int64
		var curve, algo int16
		var pubkey []byte
		if err := rows.Scan(&keyID, &curve, &algo, &pubkey); err != nil {
			return fmt.Errorf("scan pubkey row (range [%d,%d)): %w", loKeyID, hiKeyID, err)
		}
		if err := fn(keyID, v1.Curve(curve), v1.Algo(algo), pubkey); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate pubkey range [%d,%d): %w", loKeyID, hiKeyID, err)
	}
	return nil
}
