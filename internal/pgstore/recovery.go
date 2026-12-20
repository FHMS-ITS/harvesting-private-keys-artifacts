package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"

	"bn/internal/registry"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ListenReuse(ctx context.Context, log *slog.Logger) (*NotifyDoorbell, error) {
	return s.Listen(ctx, "reuse", log)
}

type ComponentSolveFunc func(members []ReuseMember) ([]NonceReuseFinding, []SharedNonceRecovery, int, error)

type reuseNonce struct {
	curve int16
	r     string
}

type reuseGeneration struct {
	memberEdges int64
	knownKeys   int64
}

type ReuseSolveMemo struct {
	mu     sync.Mutex
	solved map[reuseNonce]reuseGeneration
}

func NewReuseSolveMemo() *ReuseSolveMemo {
	return &ReuseSolveMemo{solved: map[reuseNonce]reuseGeneration{}}
}

func (m *ReuseSolveMemo) solvedAt(n reuseNonce, g reuseGeneration) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, ok := m.solved[n]
	return ok && prev == g
}

func (m *ReuseSolveMemo) record(gens map[reuseNonce]reuseGeneration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for n, g := range gens {
		m.solved[n] = g
	}
}

func (m *ReuseSolveMemo) forget(n reuseNonce) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.solved, n)
}

func (s *Store) ProcessNextPendingReuse(ctx context.Context, solve ComponentSolveFunc, memo *ReuseSolveMemo) (bool, ReuseTransitions, ReuseSkips, error) {
	reg, err := s.nonceRegistryOrErr()
	if err != nil {
		return false, nil, nil, fmt.Errorf("process pending reuse: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, nil, nil, fmt.Errorf("begin process pending reuse: %w", err)
	}
	defer tx.Rollback(ctx)

	var curve int16
	var r []byte
	err = tx.QueryRow(ctx, `
		SELECT curve, r FROM bn.pending_reuse
		ORDER BY curve, r
		FOR UPDATE SKIP LOCKED
		LIMIT 1`).Scan(&curve, &r)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, nil, nil
	}
	if err != nil {
		return false, nil, nil, fmt.Errorf("claim pending reuse: %w", err)
	}
	claimed := reuseNonce{curve, string(r)}

	gen, err := reusePointGenerationTx(ctx, tx, curve, r)
	if err != nil {
		return false, nil, nil, err
	}
	if memo.solvedAt(claimed, gen) {
		if _, err := tx.Exec(ctx,
			`DELETE FROM bn.pending_reuse WHERE curve=$1 AND r=$2`, curve, r); err != nil {
			return false, nil, nil, fmt.Errorf("delete already-solved pending reuse (curve=%d r=%x): %w", curve, r, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return false, nil, nil, fmt.Errorf("commit skip pending reuse: %w", err)
		}
		memo.forget(claimed)
		return true, ReuseTransitions{}, nil, nil
	}

	_, ownerEdges, err := loadOwnerEdgesTx(ctx, tx, reg, curve, r)
	if err != nil {
		return false, nil, nil, err
	}
	newcomerPairs, err := reuseMemberPairsTx(ctx, tx, curve, r)
	if err != nil {
		return false, nil, nil, err
	}
	probePairs := newcomerPairs
	for _, e := range ownerEdges {
		probePairs = append(probePairs, pubkeyMsg{pubkey: e.pubkey, msgHash: e.msgHash})
	}
	if intraKeyOnlyPairs(probePairs) {
		if err := flushReuseEdgesTx(ctx, tx, ownerEdges); err != nil {
			return false, nil, nil, err
		}
		pointMembers, err := materializeReuseMembersTx(ctx, tx, []int16{curve}, [][]byte{r})
		if err != nil {
			return false, nil, nil, err
		}
		if !intraKeyOnly(pointMembers) {
			return false, nil, nil, fmt.Errorf("intra-key probe/materialize disagreement for claimed reuse point (curve=%d r=%x): a concurrent edge likely landed; the point stays pending and re-drains as a full walk", curve, r)
		}
		findings, recoveries, skipped, err := solve(pointMembers)
		if err != nil {
			return false, nil, nil, fmt.Errorf("solve intra-key reuse point (curve=%d r=%x): %w", curve, r, err)
		}
		transitions, err := applyReuseTx(ctx, tx, findings, recoveries, true)
		if err != nil {
			return false, nil, nil, err
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM bn.pending_reuse WHERE curve=$1 AND r=$2`, curve, r); err != nil {
			return false, nil, nil, fmt.Errorf("delete intra-key pending reuse (curve=%d r=%x): %w", curve, r, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return false, nil, nil, fmt.Errorf("commit intra-key process pending reuse: %w", err)
		}
		memo.forget(claimed)
		return true, transitions, reuseSkipsFor(curve, skipped), nil
	}

	members, curves, rs, err := reuseComponentTx(ctx, tx, reg, curve, r)
	if err != nil {
		return false, nil, nil, err
	}

	findings, recoveries, skipped, err := solve(members)
	if err != nil {
		return false, nil, nil, fmt.Errorf("solve reuse component (curve=%d r=%x): %w", curve, r, err)
	}
	transitions, err := applyReuseTx(ctx, tx, findings, recoveries, true)
	if err != nil {
		return false, nil, nil, err
	}

	if _, err := tx.Exec(ctx,
		`DELETE FROM bn.pending_reuse WHERE curve=$1 AND r=$2`, curve, r); err != nil {
		return false, nil, nil, fmt.Errorf("delete claimed pending reuse (curve=%d r=%x): %w", curve, r, err)
	}
	siblingGens, err := reusePendingGenerationsTx(ctx, tx, curves, rs)
	if err != nil {
		return false, nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, nil, nil, fmt.Errorf("commit process pending reuse: %w", err)
	}
	memo.record(siblingGens)
	memo.forget(claimed)
	return true, transitions, reuseSkipsFor(curve, skipped), nil
}

func reuseSkipsFor(curve int16, skipped int) ReuseSkips {
	if skipped <= 0 {
		return nil
	}
	return ReuseSkips{curve: skipped}
}

func intraKeyOnly(members []ReuseMember) bool {
	if len(members) < 2 {
		return false
	}
	pubkey := members[0].Pubkey
	msgs := map[string]struct{}{}
	for i := range members {
		if !bytes.Equal(members[i].Pubkey, pubkey) {
			return false
		}
		msgs[string(members[i].MsgHash)] = struct{}{}
	}
	return len(msgs) >= 2
}

func reusePointGenerationTx(ctx context.Context, tx pgx.Tx, curve int16, r []byte) (reuseGeneration, error) {
	var g reuseGeneration
	if err := tx.QueryRow(ctx, `
		SELECT count(DISTINCT (m.pubkey, m.source, m.msg_hash)),
		       count(DISTINCT m.pubkey) FILTER (WHERE k.recovered_private_key IS NOT NULL)
		FROM bn.nonce_reuse_members m
		LEFT JOIN bn.keys k ON k.pubkey = m.pubkey
		WHERE m.curve = $1 AND m.r = $2`, curve, r).Scan(&g.memberEdges, &g.knownKeys); err != nil {
		return reuseGeneration{}, fmt.Errorf("read reuse point generation (curve=%d r=%x): %w", curve, r, err)
	}
	return g, nil
}

func reusePendingGenerationsTx(ctx context.Context, tx pgx.Tx, curves []int16, rs [][]byte) (map[reuseNonce]reuseGeneration, error) {
	rows, err := tx.Query(ctx, `
		SELECT m.curve, m.r,
		       count(DISTINCT (m.pubkey, m.source, m.msg_hash)),
		       count(DISTINCT m.pubkey) FILTER (WHERE k.recovered_private_key IS NOT NULL)
		FROM bn.nonce_reuse_members m
		LEFT JOIN bn.keys k ON k.pubkey = m.pubkey
		WHERE (m.curve, m.r) IN (SELECT * FROM unnest($1::smallint[], $2::bytea[]))
		  AND EXISTS (SELECT 1 FROM bn.pending_reuse pr WHERE pr.curve = m.curve AND pr.r = m.r)
		GROUP BY m.curve, m.r`, curves, rs)
	if err != nil {
		return nil, fmt.Errorf("read reuse pending generations: %w", err)
	}
	defer rows.Close()
	out := map[reuseNonce]reuseGeneration{}
	for rows.Next() {
		var c int16
		var rr []byte
		var g reuseGeneration
		if err := rows.Scan(&c, &rr, &g.memberEdges, &g.knownKeys); err != nil {
			return nil, fmt.Errorf("scan reuse pending generation: %w", err)
		}
		out[reuseNonce{c, string(rr)}] = g
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reuse pending generations: %w", err)
	}
	return out, nil
}

func reuseComponentTx(ctx context.Context, tx pgx.Tx, reg *registry.Registry, startCurve int16, startR []byte) ([]ReuseMember, []int16, [][]byte, error) {
	visitedNonces := map[reuseNonce]bool{}
	visitedKeys := map[string]bool{}
	nonceQueue := []reuseNonce{{startCurve, string(startR)}}
	var keyQueue [][]byte

	var ownerEdges []reuseEdge

	for len(nonceQueue) > 0 || len(keyQueue) > 0 {
		for len(nonceQueue) > 0 {
			nn := nonceQueue[0]
			nonceQueue = nonceQueue[1:]
			if visitedNonces[nn] {
				continue
			}
			visitedNonces[nn] = true
			rr := []byte(nn.r)
			ownerPubkey, edges, err := loadOwnerEdgesTx(ctx, tx, reg, nn.curve, rr)
			if err != nil {
				return nil, nil, nil, err
			}
			ownerEdges = append(ownerEdges, edges...)
			if ownerPubkey != nil && !visitedKeys[string(ownerPubkey)] {
				keyQueue = append(keyQueue, ownerPubkey)
			}
			keys, err := keysForNonceTx(ctx, tx, nn.curve, rr)
			if err != nil {
				return nil, nil, nil, err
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
			nonces, err := noncesForKeyTx(ctx, tx, p)
			if err != nil {
				return nil, nil, nil, err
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
	}
	if err := flushReuseEdgesTx(ctx, tx, ownerEdges); err != nil {
		return nil, nil, nil, err
	}
	if err := populateCrossKeyMembersForComponentTx(ctx, tx, curves, rs); err != nil {
		return nil, nil, nil, err
	}
	if err := lockClaimedPointMembersTx(ctx, tx, startCurve, startR); err != nil {
		return nil, nil, nil, err
	}
	members, err := materializeReuseMembersTx(ctx, tx, curves, rs)
	if err != nil {
		return nil, nil, nil, err
	}
	return members, curves, rs, nil
}

func lockClaimedPointMembersTx(ctx context.Context, tx pgx.Tx, curve int16, r []byte) error {
	if _, err := tx.Exec(ctx, `
		SELECT 1 FROM bn.keys
		WHERE pubkey IN (SELECT pubkey FROM bn.nonce_reuse_members WHERE curve = $1 AND r = $2)
		FOR SHARE`, curve, r); err != nil {
		return fmt.Errorf("lock claimed point members (curve=%d r=%x): %w", curve, r, err)
	}
	return nil
}

func loadOwnerEdgesTx(ctx context.Context, tx reuseQuerier, reg *registry.Registry, curve int16, r []byte) ([]byte, []reuseEdge, error) {
	entry, found, err := reg.Get(curve, r)
	if err != nil {
		return nil, nil, fmt.Errorf("read registry owner (curve=%d r=%x): %w", curve, r, err)
	}
	if !found {
		return nil, nil, fmt.Errorf("load owner edge: nonce registry has no (curve=%d r=%x) for an enqueued reuse point", curve, r)
	}
	if entry.SmallNonce {
		return nil, nil, fmt.Errorf("load owner edge: registry (curve=%d r=%x) is a small-nonce point k=%d (it must be recovered inline at ingest, never enqueued for graph reuse)", curve, r, entry.K)
	}
	owner := entry.Owner

	rows, err := tx.Query(ctx,
		`SELECT msg_hash, source FROM bn.signatures WHERE key_id=$1 AND r=$2`, owner, r)
	if err != nil {
		return nil, nil, fmt.Errorf("read owner sigs (key_id=%d r=%x): %w", owner, r, err)
	}
	type ownerSig struct {
		msgHash []byte
		source  string
	}
	var sigs []ownerSig
	for rows.Next() {
		var os ownerSig
		if err := rows.Scan(&os.msgHash, &os.source); err != nil {
			rows.Close()
			return nil, nil, fmt.Errorf("scan owner sig (key_id=%d r=%x): %w", owner, r, err)
		}
		sigs = append(sigs, os)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate owner sigs (key_id=%d r=%x): %w", owner, r, err)
	}
	if len(sigs) == 0 {
		return nil, nil, nil
	}
	var ownerPubkey []byte
	if err := tx.QueryRow(ctx,
		`SELECT pubkey FROM bn.pubkeys WHERE key_id=$1`, owner).Scan(&ownerPubkey); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read owner pubkey (key_id=%d): %w", owner, err)
	}
	edges := make([]reuseEdge, len(sigs))
	for i, os := range sigs {
		edges[i] = reuseEdge{curve: curve, r: r, pubkey: ownerPubkey, source: os.source, msgHash: os.msgHash}
	}
	return ownerPubkey, edges, nil
}

type pubkeyMsg struct {
	pubkey  []byte
	msgHash []byte
}

func reuseMemberPairsTx(ctx context.Context, tx reuseQuerier, curve int16, r []byte) ([]pubkeyMsg, error) {
	rows, err := tx.Query(ctx,
		`SELECT pubkey, msg_hash FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`, curve, r)
	if err != nil {
		return nil, fmt.Errorf("read reuse member pairs (curve=%d r=%x): %w", curve, r, err)
	}
	defer rows.Close()
	var out []pubkeyMsg
	for rows.Next() {
		var p pubkeyMsg
		if err := rows.Scan(&p.pubkey, &p.msgHash); err != nil {
			return nil, fmt.Errorf("scan reuse member pair (curve=%d r=%x): %w", curve, r, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reuse member pairs (curve=%d r=%x): %w", curve, r, err)
	}
	return out, nil
}

func intraKeyOnlyPairs(pairs []pubkeyMsg) bool {
	if len(pairs) < 2 {
		return false
	}
	pubkey := pairs[0].pubkey
	msgs := map[string]struct{}{}
	for i := range pairs {
		if !bytes.Equal(pairs[i].pubkey, pubkey) {
			return false
		}
		msgs[string(pairs[i].msgHash)] = struct{}{}
	}
	return len(msgs) >= 2
}

type reuseEdge struct {
	curve   int16
	r       []byte
	pubkey  []byte
	source  string
	msgHash []byte
}

func flushReuseEdgesTx(ctx context.Context, q execer, edges []reuseEdge) error {
	if len(edges) == 0 {
		return nil
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].curve != edges[j].curve {
			return edges[i].curve < edges[j].curve
		}
		if c := bytes.Compare(edges[i].r, edges[j].r); c != 0 {
			return c < 0
		}
		if c := bytes.Compare(edges[i].pubkey, edges[j].pubkey); c != 0 {
			return c < 0
		}
		if edges[i].source != edges[j].source {
			return edges[i].source < edges[j].source
		}
		return bytes.Compare(edges[i].msgHash, edges[j].msgHash) < 0
	})
	curves := make([]int16, len(edges))
	rs := make([][]byte, len(edges))
	pubkeys := make([][]byte, len(edges))
	sources := make([]string, len(edges))
	hashes := make([][]byte, len(edges))
	for i, e := range edges {
		curves[i], rs[i], pubkeys[i], sources[i], hashes[i] = e.curve, e.r, e.pubkey, e.source, e.msgHash
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		SELECT u.curve, u.r, u.pubkey, u.source, u.msg_hash, false
		FROM unnest($1::smallint[], $2::bytea[], $3::bytea[], $4::text[], $5::bytea[])
		     AS u(curve, r, pubkey, source, msg_hash)
		ON CONFLICT (curve, r, pubkey, source, msg_hash) DO NOTHING`,
		curves, rs, pubkeys, sources, hashes); err != nil {
		return fmt.Errorf("flush reuse edges: %w", err)
	}
	return nil
}

type reuseQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func keysForNonceTx(ctx context.Context, tx reuseQuerier, curve int16, r []byte) ([][]byte, error) {
	rows, err := tx.Query(ctx,
		`SELECT DISTINCT pubkey FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`, curve, r)
	if err != nil {
		return nil, fmt.Errorf("read keys for nonce (curve=%d r=%x): %w", curve, r, err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var p []byte
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("scan key for nonce (curve=%d r=%x): %w", curve, r, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate keys for nonce (curve=%d r=%x): %w", curve, r, err)
	}
	return out, nil
}

func noncesForKeyTx(ctx context.Context, tx reuseQuerier, pubkey []byte) ([]reuseNonce, error) {
	var known bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM bn.keys WHERE pubkey=$1 AND recovered_private_key IS NOT NULL)`,
		pubkey).Scan(&known); err != nil {
		return nil, fmt.Errorf("check key recovered (pubkey=%x): %w", pubkey, err)
	}
	query := `SELECT DISTINCT curve, r FROM bn.nonce_reuse_members WHERE pubkey=$1`
	if known {
		query = `SELECT curve, r FROM bn.cross_key_member WHERE pubkey=$1`
	}
	rows, err := tx.Query(ctx, query, pubkey)
	if err != nil {
		return nil, fmt.Errorf("read nonces for key (pubkey=%x): %w", pubkey, err)
	}
	defer rows.Close()
	var out []reuseNonce
	for rows.Next() {
		var c int16
		var r []byte
		if err := rows.Scan(&c, &r); err != nil {
			return nil, fmt.Errorf("scan nonce for key (pubkey=%x): %w", pubkey, err)
		}
		out = append(out, reuseNonce{c, string(r)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate nonces for key (pubkey=%x): %w", pubkey, err)
	}
	return out, nil
}

func materializeReuseMembersTx(ctx context.Context, tx reuseQuerier, curves []int16, rs [][]byte) ([]ReuseMember, error) {
	rows, err := tx.Query(ctx, `
		SELECT pk.curve, pk.algo, src.normalized,
		       m.r, sig.s, m.msg_hash, sig.key_id, m.pubkey, m.source, k.recovered_private_key
		FROM bn.nonce_reuse_members m
		JOIN bn.pubkeys  pk  ON pk.pubkey = m.pubkey
		JOIN bn.sources  src ON src.source = m.source
		JOIN bn.signatures sig ON sig.key_id = pk.key_id AND sig.r = m.r AND sig.msg_hash = m.msg_hash
		LEFT JOIN bn.keys k ON k.pubkey = m.pubkey AND k.source = m.source
		WHERE (m.curve, m.r) IN (SELECT * FROM unnest($1::smallint[], $2::bytea[]))`,
		curves, rs)
	if err != nil {
		return nil, fmt.Errorf("materialise reuse members: %w", err)
	}
	defer rows.Close()
	var out []ReuseMember
	for rows.Next() {
		var m ReuseMember
		if err := rows.Scan(&m.Curve, &m.Algo, &m.Normalized,
			&m.R, &m.S, &m.MsgHash, &m.KeyID, &m.Pubkey, &m.Source, &m.KnownPriv); err != nil {
			return nil, fmt.Errorf("scan reuse member: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reuse members: %w", err)
	}
	return out, nil
}
