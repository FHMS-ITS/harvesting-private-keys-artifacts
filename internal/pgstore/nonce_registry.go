package pgstore

import (
	"context"
	"fmt"

	"bn/internal/registry"

	"github.com/jackc/pgx/v5"
)

type NonceCollision struct {
	R          []byte
	OwnerKeyID int64
	K          *int64
}

func classifyNonceRegistry(reg *registry.Registry, curve int16, keyID int64, rs [][]byte) ([]NonceCollision, error) {
	if len(rs) == 0 {
		return nil, nil
	}
	distinct := make([][]byte, 0, len(rs))
	seen := make(map[string]struct{}, len(rs))
	for _, r := range rs {
		if _, dup := seen[string(r)]; dup {
			continue
		}
		seen[string(r)] = struct{}{}
		distinct = append(distinct, r)
	}

	sightings, err := reg.GetOrInsert(curve, keyID, distinct)
	if err != nil {
		return nil, fmt.Errorf("classify nonce registry (curve=%d key_id=%d): %w", curve, keyID, err)
	}
	var out []NonceCollision
	for i, s := range sightings {
		if s.FirstSighting {
			continue
		}
		c := NonceCollision{R: distinct[i]}
		if s.SmallNonce {
			k := s.K
			c.K = &k
		} else {
			c.OwnerKeyID = s.Owner
		}
		out = append(out, c)
	}
	return out, nil
}

func enqueuePendingReuse(ctx context.Context, tx pgx.Tx, curve int16, rs [][]byte) error {
	if len(rs) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO bn.pending_reuse (curve, r)
		SELECT $1, u.r FROM unnest($2::bytea[]) AS u(r)
		ORDER BY u.r
		ON CONFLICT (curve, r) DO NOTHING`, curve, rs); err != nil {
		return fmt.Errorf("enqueue pending_reuse: %w", err)
	}
	if _, err := tx.Exec(ctx, "NOTIFY reuse"); err != nil {
		return fmt.Errorf("notify reuse: %w", err)
	}
	return nil
}

type rMsg struct{ r, msg string }

func resolveReuseCollisions(ctx context.Context, tx pgx.Tx, u IngestUpdate, collisions []NonceCollision, delta int64) (map[string]SigInsert, error) {
	out := make(map[string]SigInsert, len(collisions))
	if int(delta) == len(u.Sigs) {
		for _, c := range collisions {
			if c.K != nil {
				continue
			}
			sig, ok := sigForR(u.Sigs, c.R)
			if !ok {
				return nil, fmt.Errorf("apply ingest: reuse collision r=%x has no signature in the bundle", c.R)
			}
			out[string(c.R)] = sig
		}
		return out, nil
	}

	colR := make(map[string]struct{}, len(collisions))
	for _, c := range collisions {
		if c.K == nil {
			colR[string(c.R)] = struct{}{}
		}
	}
	byR := make(map[string][]SigInsert, len(colR))
	seen := make(map[rMsg]struct{}, len(u.Sigs))
	var probeR, probeMsg [][]byte
	for _, sig := range u.Sigs {
		if _, ok := colR[string(sig.R)]; !ok {
			continue
		}
		k := rMsg{string(sig.R), string(sig.MsgHash)}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		byR[string(sig.R)] = append(byR[string(sig.R)], sig)
		probeR = append(probeR, sig.R)
		probeMsg = append(probeMsg, sig.MsgHash)
	}
	stored, err := storedIngestSeqsTx(ctx, tx, u.KeyID, probeR, probeMsg)
	if err != nil {
		return nil, err
	}
	for _, c := range collisions {
		if c.K != nil {
			continue
		}
		sigs, ok := byR[string(c.R)]
		if !ok {
			return nil, fmt.Errorf("apply ingest: reuse collision r=%x has no signature in the bundle", c.R)
		}
		for _, sig := range sigs {
			if st, ok := stored[rMsg{string(c.R), string(sig.MsgHash)}]; ok && st == sig.IngestSeq {
				out[string(c.R)] = sig
				break
			}
		}
	}
	return out, nil
}

func storedIngestSeqsTx(ctx context.Context, tx pgx.Tx, keyID int64, rs, msgs [][]byte) (map[rMsg]int64, error) {
	out := make(map[rMsg]int64, len(rs))
	if len(rs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT r, msg_hash, ingest_seq FROM bn.signatures
		WHERE key_id = $1 AND (r, msg_hash) IN (SELECT * FROM unnest($2::bytea[], $3::bytea[]))`,
		keyID, rs, msgs)
	if err != nil {
		return nil, fmt.Errorf("probe stored ingest_seq (key_id=%d): %w", keyID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var r, msg []byte
		var seq int64
		if err := rows.Scan(&r, &msg, &seq); err != nil {
			return nil, fmt.Errorf("scan stored ingest_seq (key_id=%d): %w", keyID, err)
		}
		out[rMsg{string(r), string(msg)}] = seq
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate stored ingest_seq (key_id=%d): %w", keyID, err)
	}
	return out, nil
}

func writeReuseEdgeTx(ctx context.Context, q execer, curve int16, r, pubkey []byte, source string, msgHash []byte) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		VALUES ($1, $2, $3, $4, $5, false)
		ON CONFLICT (curve, r, pubkey, source, msg_hash) DO NOTHING`,
		curve, r, pubkey, source, msgHash); err != nil {
		return fmt.Errorf("write reuse edge (curve=%d r=%x pubkey=%x): %w", curve, r, pubkey, err)
	}
	return nil
}
