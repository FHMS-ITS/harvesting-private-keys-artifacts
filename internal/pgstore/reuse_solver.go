package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type ReuseSolverPoint struct {
	Curve int16
	R     []byte
}

func (s *Store) PendingReuseSolverComponents(ctx context.Context) ([]ReuseSolverPoint, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT cm.curve, cm.r
		FROM bn.cross_key_member cm
		WHERE EXISTS (
			SELECT 1 FROM bn.keys k
			WHERE k.pubkey = cm.pubkey AND k.recovered_private_key IS NULL
		)
		ORDER BY cm.curve, cm.r`)
	if err != nil {
		return nil, fmt.Errorf("query pending reuse-solver components: %w", err)
	}
	defer rows.Close()
	var out []ReuseSolverPoint
	for rows.Next() {
		var p ReuseSolverPoint
		if err := rows.Scan(&p.Curve, &p.R); err != nil {
			return nil, fmt.Errorf("scan pending reuse-solver component: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending reuse-solver components: %w", err)
	}
	return out, nil
}

func (s *Store) WalkReuseComponentReadOnly(ctx context.Context, startCurve int16, startR []byte) (members []ReuseMember, root []byte, complete bool, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, nil, false, fmt.Errorf("reuse-solver walk acquire conn: %w", err)
	}
	defer conn.Release()

	visitedNonces := map[reuseNonce]bool{}
	visitedKeys := map[string]bool{}
	nonceQueue := []reuseNonce{{startCurve, string(startR)}}
	var keyQueue [][]byte

	for len(nonceQueue) > 0 || len(keyQueue) > 0 {
		for len(nonceQueue) > 0 {
			nn := nonceQueue[0]
			nonceQueue = nonceQueue[1:]
			if visitedNonces[nn] {
				continue
			}
			visitedNonces[nn] = true
			rr := []byte(nn.r)
			keys, err := keysForNonceTx(ctx, conn, nn.curve, rr)
			if err != nil {
				return nil, nil, false, err
			}
			for _, p := range keys {
				if !visitedKeys[string(p)] {
					keyQueue = append(keyQueue, p)
				}
			}
		}
		for len(keyQueue) > 0 {
			p := keyQueue[0]
			keyQueue = keyQueue[1:]
			if visitedKeys[string(p)] {
				continue
			}
			visitedKeys[string(p)] = true
			nonces, err := noncesForKeyTx(ctx, conn, p)
			if err != nil {
				return nil, nil, false, err
			}
			for _, n := range nonces {
				if !visitedNonces[n] {
					nonceQueue = append(nonceQueue, n)
				}
			}
		}
	}
	curves := make([]int16, 0, len(visitedNonces))
	rs := make([][]byte, 0, len(visitedNonces))
	for n := range visitedNonces {
		curves = append(curves, n.curve)
		rs = append(rs, []byte(n.r))
		enc := append([]byte{byte(n.curve >> 8), byte(n.curve)}, []byte(n.r)...)
		if root == nil || bytes.Compare(enc, root) < 0 {
			root = enc
		}
	}
	pending, err := anyPointPending(ctx, conn, curves, rs)
	if err != nil {
		return nil, nil, false, err
	}
	if pending {
		return nil, nil, false, nil
	}
	members, err = materializeReuseMembersTx(ctx, conn, curves, rs)
	if err != nil {
		return nil, nil, false, err
	}
	return members, root, true, nil
}

func anyPointPending(ctx context.Context, q reuseQuerier, curves []int16, rs [][]byte) (bool, error) {
	var pending bool
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM bn.pending_reuse
			WHERE (curve, r) IN (SELECT * FROM unnest($1::smallint[], $2::bytea[])))`,
		curves, rs).Scan(&pending); err != nil {
		return false, fmt.Errorf("reuse-solver pending check: %w", err)
	}
	return pending, nil
}

func (s *Store) ApplyReuseRecoveries(ctx context.Context, findings []NonceReuseFinding, recoveries []SharedNonceRecovery) (ReuseTransitions, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin apply reuse recoveries: %w", err)
	}
	defer tx.Rollback(ctx)
	tr, err := applyReuseTx(ctx, tx, findings, recoveries, false)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit apply reuse recoveries: %w", err)
	}
	return tr, nil
}

func (s *Store) ReuseSolverStuckEdgeCount(ctx context.Context, root []byte) (edgeCount int64, budgetSig string, found bool, err error) {
	err = s.pool.QueryRow(ctx,
		`SELECT edge_count, budget_sig FROM bn.reuse_solver_state WHERE component_root = $1`, root).
		Scan(&edgeCount, &budgetSig)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, nil
		}
		return 0, "", false, fmt.Errorf("read reuse-solver stuck state: %w", err)
	}
	return edgeCount, budgetSig, true, nil
}

func (s *Store) MarkReuseComponentStuck(ctx context.Context, root []byte, edgeCount int64, budgetSig string) error {
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO bn.reuse_solver_state (component_root, edge_count, budget_sig, attempted_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (component_root)
		DO UPDATE SET edge_count = EXCLUDED.edge_count, budget_sig = EXCLUDED.budget_sig, attempted_at = now()`,
		root, edgeCount, budgetSig); err != nil {
		return fmt.Errorf("mark reuse component stuck: %w", err)
	}
	return nil
}
