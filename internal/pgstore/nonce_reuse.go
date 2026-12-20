package pgstore

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
)

type ReuseMember struct {
	Curve      int16
	Algo       int16
	Normalized bool
	R          []byte
	S          []byte
	MsgHash    []byte
	KeyID      int64
	Pubkey     []byte
	Source     string
	KnownPriv  []byte
}

type ReuseMemberRef struct {
	Pubkey    []byte
	Source    string
	MsgHash   []byte
	Recovered bool
}

type NonceReuseFinding struct {
	Curve            int16
	R                []byte
	Kind             int16
	MemberCount      int
	DistinctKeyCount int
	Members          []ReuseMemberRef
}

type SharedNonceRecovery struct {
	Pubkey  []byte
	Source  string
	Privkey []byte
	Cause   RecoveryCause
}

type ReuseStatusInfo struct {
	Pending    int
	Findings   int
	IntraKey   int
	CrossKey   int
	Mixed      int
	Recoveries int
}

func (s *Store) ReuseStatus(ctx context.Context) (ReuseStatusInfo, error) {
	var info ReuseStatusInfo
	if err := s.pool.QueryRow(ctx, `
		SELECT
		  count(*),
		  count(*) FILTER (WHERE kind = 1),
		  count(*) FILTER (WHERE kind = 2),
		  count(*) FILTER (WHERE kind = 3)
		FROM bn.nonce_reuse`).Scan(
		&info.Findings, &info.IntraKey, &info.CrossKey, &info.Mixed); err != nil {
		return ReuseStatusInfo{}, fmt.Errorf("read reuse ledger tallies: %w", err)
	}
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_reuse`).Scan(&info.Pending); err != nil {
		return ReuseStatusInfo{}, fmt.Errorf("read pending reuse depth: %w", err)
	}
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.key_break_class WHERE class = $1`, int16(ClassCrossKeyReuse)).
		Scan(&info.Recoveries); err != nil {
		return ReuseStatusInfo{}, fmt.Errorf("read cross-key-reuse count: %w", err)
	}
	return info, nil
}

type ReuseTransitions map[RecoveryCause]int

type ReuseSkips map[int16]int

func applyReuseTx(ctx context.Context, q execQuerier, findings []NonceReuseFinding, recoveries []SharedNonceRecovery, reEnqueue bool) (ReuseTransitions, error) {
	slices.SortFunc(findings, func(a, b NonceReuseFinding) int {
		if c := cmp.Compare(a.Curve, b.Curve); c != 0 {
			return c
		}
		return bytes.Compare(a.R, b.R)
	})
	slices.SortFunc(recoveries, func(a, b SharedNonceRecovery) int {
		return bytes.Compare(a.Pubkey, b.Pubkey)
	})
	for _, f := range findings {
		if err := upsertReuseFindingTx(ctx, q, f); err != nil {
			return nil, err
		}
	}
	transitioned := ReuseTransitions{}
	for _, r := range recoveries {
		ok, err := recordSharedNonceRecoveryTx(ctx, q, r, reEnqueue)
		if err != nil {
			return nil, err
		}
		if ok {
			transitioned[r.Cause]++
		}
	}
	return transitioned, nil
}

func upsertReuseFindingTx(ctx context.Context, q execer, f NonceReuseFinding) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.nonce_reuse (curve, r, member_count, distinct_key_count, kind)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (curve, r) DO UPDATE SET
			member_count       = EXCLUDED.member_count,
			distinct_key_count = EXCLUDED.distinct_key_count,
			kind               = EXCLUDED.kind,
			detected_at        = now()`,
		f.Curve, f.R, f.MemberCount, f.DistinctKeyCount, f.Kind); err != nil {
		return fmt.Errorf("upsert nonce_reuse (curve=%d r=%x): %w", f.Curve, f.R, err)
	}
	slices.SortFunc(f.Members, func(a, b ReuseMemberRef) int {
		if c := bytes.Compare(a.Pubkey, b.Pubkey); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Source, b.Source); c != 0 {
			return c
		}
		return bytes.Compare(a.MsgHash, b.MsgHash)
	})
	pubkeys := make([][]byte, len(f.Members))
	sources := make([]string, len(f.Members))
	hashes := make([][]byte, len(f.Members))
	recovered := make([]bool, len(f.Members))
	for i, m := range f.Members {
		pubkeys[i], sources[i], hashes[i], recovered[i] = m.Pubkey, m.Source, m.MsgHash, m.Recovered
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		SELECT $1, $2, u.pubkey, u.source, u.msg_hash, u.recovered
		FROM unnest($3::bytea[], $4::text[], $5::bytea[], $6::bool[]) AS u(pubkey, source, msg_hash, recovered)
		ON CONFLICT (curve, r, pubkey, source, msg_hash)
		DO UPDATE SET recovered = bn.nonce_reuse_members.recovered OR EXCLUDED.recovered`,
		f.Curve, f.R, pubkeys, sources, hashes, recovered); err != nil {
		return fmt.Errorf("upsert nonce_reuse_members (curve=%d r=%x): %w", f.Curve, f.R, err)
	}
	return nil
}

func recordSharedNonceRecoveryTx(ctx context.Context, q execQuerier, r SharedNonceRecovery, reEnqueue bool) (bool, error) {
	if err := validateReuseCause(r.Cause); err != nil {
		return false, err
	}
	return recordKeyBreakTx(ctx, q, r.Pubkey, r.Source, r.Privkey, r.Cause, reEnqueue)
}

func validateReuseCause(cause RecoveryCause) error {
	switch cause {
	case CauseSharedNonce, CauseDupNonce:
		return nil
	default:
		return fmt.Errorf("reuse recovery: unsupported cause %d (want shared-nonce=%d or dup-nonce=%d)",
			cause, CauseSharedNonce, CauseDupNonce)
	}
}

func recordKeyBreakTx(ctx context.Context, q execQuerier, pubkey []byte, source string, privkey []byte, cause RecoveryCause, reEnqueue bool) (bool, error) {
	if _, err := q.Exec(ctx,
		`SELECT source FROM bn.keys WHERE pubkey = $1 ORDER BY source FOR NO KEY UPDATE`, pubkey); err != nil {
		return false, fmt.Errorf("lock key rows in order (pubkey=%x): %w", pubkey, err)
	}
	tag, err := q.Exec(ctx, `
		UPDATE bn.keys
		   SET status = $2, recovered_private_key = $3, updated_at = now()
		 WHERE pubkey = $1 AND status = $4`,
		pubkey, statusBroken, privkey, statusActive)
	if err != nil {
		return false, fmt.Errorf("transition key to BROKEN (pubkey=%x): %w", pubkey, err)
	}
	if _, err := insertKeyBreakClassTx(ctx, q, pubkey, source, BreakClassFor(cause), nil); err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if reEnqueue {
		if err := enqueueKeyReuseGroupsTx(ctx, q, pubkey); err != nil {
			return false, err
		}
	}
	return true, nil
}

func enqueueKeyReuseGroupsTx(ctx context.Context, q execer, pubkey []byte) error {
	tag, err := q.Exec(ctx, `
		INSERT INTO bn.pending_reuse (curve, r)
		SELECT curve, r FROM bn.cross_key_member WHERE pubkey = $1
		ORDER BY curve, r
		ON CONFLICT DO NOTHING`, pubkey)
	if err != nil {
		return fmt.Errorf("re-enqueue reuse groups for broken key %x: %w", pubkey, err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err := q.Exec(ctx, "NOTIFY reuse"); err != nil {
		return fmt.Errorf("notify reuse (broken key %x): %w", pubkey, err)
	}
	return nil
}
