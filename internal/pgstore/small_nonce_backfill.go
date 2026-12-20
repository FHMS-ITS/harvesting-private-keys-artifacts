package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func (s *Store) RecordSmallNonceBreak(
	ctx context.Context,
	curve v1.Curve, algo v1.Algo,
	pubkey []byte, source string,
	k int64,
	r, sSig, msgHash []byte,
	normalized bool,
) (bool, error) {
	if s.recoverSmallNonce == nil {
		return false, fmt.Errorf(
			"small-nonce backfill: no recovery function configured (r=%x, k=%d)", r, k)
	}
	priv, ok, err := s.recoverSmallNonce(curve, algo, pubkey, k, r, sSig, msgHash, normalized)
	if err != nil {
		return false, fmt.Errorf("small-nonce recovery (pubkey=%x r=%x k=%d): %w", pubkey, r, k, err)
	}
	if !ok {
		return false, nil
	}
	return s.RecordTrivialBreak(ctx, ClassSmallNonce, curve, algo, pubkey, source, priv,
		[]SignatureRef{{R: r, MsgHash: msgHash}})
}

func (s *Store) DistinctCorpusCurves(ctx context.Context) ([]int16, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT curve FROM bn.pubkeys ORDER BY curve`)
	if err != nil {
		return nil, fmt.Errorf("read distinct corpus curves: %w", err)
	}
	defer rows.Close()
	var curves []int16
	for rows.Next() {
		var c int16
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("scan curve: %w", err)
		}
		curves = append(curves, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate distinct corpus curves: %w", err)
	}
	return curves, nil
}

func (s *Store) LookupPubkeyByKeyID(ctx context.Context, keyID int64) (v1.Curve, v1.Algo, []byte, error) {
	var curve, algo int16
	var pubkey []byte
	if err := s.pool.QueryRow(ctx,
		`SELECT curve, algo, pubkey FROM bn.pubkeys WHERE key_id = $1`, keyID,
	).Scan(&curve, &algo, &pubkey); err != nil {
		return 0, 0, nil, fmt.Errorf("lookup pubkey for key_id %d: %w", keyID, err)
	}
	return v1.Curve(curve), v1.Algo(algo), pubkey, nil
}

func (s *Store) RefetchSmallNonceSig(ctx context.Context, keyID int64, r []byte) (sSig, msgHash []byte, source string, err error) {
	if err := s.pool.QueryRow(ctx,
		`SELECT s, msg_hash, source FROM bn.signatures WHERE key_id = $1 AND r = $2 LIMIT 1`, keyID, r,
	).Scan(&sSig, &msgHash, &source); err != nil {
		return nil, nil, "", fmt.Errorf("refetch signature (key_id=%d r=%x): %w", keyID, r, err)
	}
	return sSig, msgHash, source, nil
}

func (s *Store) SignaturePartitions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.relname
		FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = 'bn.signatures'::regclass
		ORDER BY c.relname`)
	if err != nil {
		return nil, fmt.Errorf("list signature partitions: %w", err)
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan partition name: %w", err)
		}
		parts = append(parts, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate signature partitions: %w", err)
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("bn.signatures has no partitions")
	}
	return parts, nil
}

func (s *Store) StreamPartition(ctx context.Context, partition string, fn func(keyID int64, r []byte) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire conn for partition %s: %w", partition, err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET max_parallel_workers_per_gather = 0"); err != nil {
		return fmt.Errorf("disable intra-partition parallel scan (%s): %w", partition, err)
	}
	tbl := pgx.Identifier{"bn", partition}.Sanitize()
	rows, err := conn.Query(ctx, "SELECT key_id, r FROM "+tbl)
	if err != nil {
		return fmt.Errorf("stream partition %s: %w", partition, err)
	}
	defer rows.Close()
	for rows.Next() {
		var keyID int64
		var r []byte
		if err := rows.Scan(&keyID, &r); err != nil {
			return fmt.Errorf("scan partition %s: %w", partition, err)
		}
		if err := fn(keyID, r); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate partition %s: %w", partition, err)
	}
	return nil
}
