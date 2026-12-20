package pgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/outbox"
	"bn/internal/params"
	"bn/internal/registry"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const (
	statusActive int16 = 1
	statusBroken int16 = 2
)

const (
	biasTypeZero   int16 = 1
	biasTypeCommon int16 = 2

	biasPositionPrefix     int16 = 1
	biasPositionSuffix     int16 = 2
	biasPositionOffsetBase int16 = 1000
)

type RecoveryCause int16

const (
	CauseDupNonce        RecoveryCause = 2
	CauseKEqualD         RecoveryCause = 3
	CauseSharedNonce     RecoveryCause = 4
	CauseSmallNonce      RecoveryCause = 5
	CauseNonceIsHash     RecoveryCause = 6
	CauseKEqualQx        RecoveryCause = 7
	CauseKEqualQy        RecoveryCause = 8
	CauseSmallPrivatekey RecoveryCause = 9
)

type BreakClass int16

const (
	ClassHNP             BreakClass = 1
	ClassIntraKeyReuse   BreakClass = 2
	ClassKEqualD         BreakClass = 3
	ClassCrossKeyReuse   BreakClass = 4
	ClassSmallNonce      BreakClass = 5
	ClassKEqualH         BreakClass = 6
	ClassKEqualQx        BreakClass = 7
	ClassKEqualQy        BreakClass = 8
	ClassSmallPrivatekey BreakClass = 9
)

func BreakClassFor(cause RecoveryCause) BreakClass { return BreakClass(cause) }

func classKeys(m map[BreakClass][]SignatureRef) []BreakClass {
	out := make([]BreakClass, 0, len(m))
	for c := range m {
		out = append(out, c)
	}
	return out
}

type Store struct {
	pool                   *pgxpool.Pool
	schedConfig            *params.Config
	schedDisabled          bool
	oneshotIngest          bool
	recoverSmallNonce      SmallNonceRecoverFunc
	probeSmallNonce        SmallNonceProbeFunc
	confirmSmallNonce      SmallNonceConfirmFunc
	smallNonceGate         SmallNonceGateFunc
	smallNonceHits         sync.Map
	recoverSmallPrivatekey SmallPrivatekeyRecoverFunc
	pubkeyProbeKey         PubkeyProbeKeyFunc
	smallPrivatekeyHits    sync.Map
	nonceRegistry          *registry.Registry
	scheduleNotifier       *ScheduleNotifier
	targeting              atomic.Pointer[targetingSet]

	sourceStatsMu      sync.Mutex
	sourceStatsPending map[string]sourceStatDelta

	scheduleWindowOverride *window.Mode

	scheduleClasses map[targetingClassKey]bool
}

func (s *Store) targetingSnapshot() targetingSet {
	if p := s.targeting.Load(); p != nil {
		return *p
	}
	return nil
}

type SmallNonceRecoverFunc func(curve v1.Curve, algo v1.Algo, pubkey []byte, k int64,
	r, s, msgHash []byte, normalized bool) (priv []byte, ok bool, err error)

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, sourceStatsPending: make(map[string]sourceStatDelta)}
}

func (s *Store) UseSmallNonceRecovery(fn SmallNonceRecoverFunc) { s.recoverSmallNonce = fn }

func (s *Store) UseNonceRegistry(r *registry.Registry) { s.nonceRegistry = r }

func (s *Store) UseOneShotIngest(enabled bool) { s.oneshotIngest = enabled }

func (s *Store) nonceRegistryOrErr() (*registry.Registry, error) {
	if s.nonceRegistry == nil {
		return nil, fmt.Errorf("no nonce registry attached to this store: " +
			"call UseNonceRegistry before ingesting")
	}
	return s.nonceRegistry, nil
}

func (s *Store) UseConfigScheduler(cfg *params.Config) { s.schedConfig = cfg }

func (s *Store) SetScheduleWindowModeOverride(mode window.Mode) { s.scheduleWindowOverride = &mode }

func (s *Store) SetScheduleClasses(source string, classes map[targetingClassKey]bool) error {
	if len(classes) == 0 {
		return fmt.Errorf("set schedule classes: at least one class is required")
	}
	snap := s.targetingSnapshot()
	enabled := func(c targetingClassKey) bool {
		if source == PooledSource {
			for k := range snap {
				if k.biasType == c.biasType && k.position == c.position {
					return true
				}
			}
			return false
		}
		return snap.enabled(source, c.biasType, c.position)
	}
	var missing []string
	for c := range classes {
		if !enabled(c) {
			missing = append(missing, c.biasType+"-"+c.position)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("set schedule classes: %v not targeting-enabled for source %q (enabled: %v); "+
			"enable them (bn target enable) or drop them from --class",
			missing, source, enabledClassNames(snap, source))
	}
	s.scheduleClasses = classes
	return nil
}

func (s *Store) DisableScheduling() { s.schedDisabled = true }

func (s *Store) ActiveParamsCount(ctx context.Context) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.attack_params WHERE active`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count active attack_params: %w", err)
	}
	return n, nil
}

type ClassFinding struct {
	Class BreakClass
	Sigs  []SignatureRef
}

type IngestUpdate struct {
	Pubkey           []byte
	KeyID            int64
	Source           string
	Curve            v1.Curve
	Algo             v1.Algo
	Normalized       bool
	Sigs             []SigInsert
	PubkeyMetadata   map[string]string
	Recovered        []byte
	RecoveredCause   RecoveryCause
	ExhibitedClasses []ClassFinding
}

type Cross struct {
	SignatureCount int
	Source         string
	Params         []outbox.Param
	BiasClasses    []string
}

func (s *Store) ApplyIngest(ctx context.Context, u IngestUpdate) (bool, error) {
	collisions, bloomFindings, err := s.classifyBundle(ctx, u)
	if err != nil {
		return false, err
	}
	recoveredNow, _, err := s.applyIngestTx(ctx, u, collisions, bloomFindings, nil)
	return recoveredNow, err
}

func (s *Store) ApplyIngestFast(ctx context.Context, u IngestUpdate, inserted bool) (recoveredNow bool, recoveredCause RecoveryCause, fastPath bool, err error) {
	collisions, bloomFindings, err := s.classifyBundle(ctx, u)
	if err != nil {
		return false, 0, false, err
	}
	spk, err := s.resolveSmallPrivatekey(u.Curve, u.Algo, u.Pubkey)
	if err != nil {
		return false, 0, false, err
	}
	if s.oneshotIngest && inserted && len(u.Sigs) == 1 && u.Recovered == nil &&
		len(collisions) == 0 && len(bloomFindings) == 0 && spk == nil {
		recoveredNow, err = s.applyIngestOneShot(ctx, u)
		return recoveredNow, 0, true, err
	}
	recoveredNow, recoveredCause, err = s.applyIngestTx(ctx, u, collisions, bloomFindings, spk)
	return recoveredNow, recoveredCause, false, err
}

func pubkeyMetadataJSON(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "{}", nil
	}
	j, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("marshal pubkey_metadata: %w", err)
	}
	return string(j), nil
}

func (s *Store) applyIngestOneShot(ctx context.Context, u IngestUpdate) (bool, error) {
	rs := make([][]byte, len(u.Sigs))
	ss := make([][]byte, len(u.Sigs))
	hs := make([][]byte, len(u.Sigs))
	seqs := make([]int64, len(u.Sigs))
	metas := make([]*string, len(u.Sigs))
	for i, sig := range u.Sigs {
		rs[i], ss[i], hs[i], seqs[i] = sig.R, sig.S, sig.MsgHash, sig.IngestSeq
		if len(sig.Metadata) > 0 {
			j, err := json.Marshal(sig.Metadata)
			if err != nil {
				return false, fmt.Errorf("oneshot ingest: marshal signature metadata: %w", err)
			}
			m := string(j)
			metas[i] = &m
		}
	}

	metaJSON, err := pubkeyMetadataJSON(u.PubkeyMetadata)
	if err != nil {
		return false, err
	}
	var delta, newCount int64
	var keyRowInserted bool
	if err := s.pool.QueryRow(ctx, `
		WITH ins AS (
			INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq, metadata)
			SELECT $1, u.r, u.s, u.msg_hash, $2, u.ingest_seq, u.meta::jsonb
			FROM unnest($3::bytea[], $4::bytea[], $5::bytea[], $6::bigint[], $7::text[])
			     AS u(r, s, msg_hash, ingest_seq, meta)
			ON CONFLICT (key_id, r, msg_hash) DO NOTHING
			RETURNING 1
		),
		d AS (SELECT count(*)::bigint AS delta FROM ins),
		pre AS (SELECT 1 FROM bn.keys WHERE pubkey=$8 AND source=$2)
		INSERT INTO bn.keys (pubkey, source, curve, algo, status, recovered_private_key, metadata, signature_count)
		VALUES ($8, $2, $9, $10,
		        COALESCE((SELECT status FROM bn.keys WHERE pubkey=$8 LIMIT 1), 1),
		        (SELECT recovered_private_key FROM bn.keys WHERE pubkey=$8 LIMIT 1),
		        COALESCE((SELECT metadata FROM bn.keys WHERE pubkey=$8 LIMIT 1), '{}'::jsonb) || $11::jsonb,
		        (SELECT delta FROM d))
		ON CONFLICT (pubkey, source)
		DO UPDATE SET signature_count = bn.keys.signature_count + (SELECT delta FROM d),
		              metadata = bn.keys.metadata || $11::jsonb,
		              updated_at = now()
		RETURNING (SELECT delta FROM d), signature_count, NOT EXISTS (SELECT 1 FROM pre)`,
		u.KeyID, u.Source, rs, ss, hs, seqs, metas, u.Pubkey, int16(u.Curve), int16(u.Algo), metaJSON).
		Scan(&delta, &newCount, &keyRowInserted); err != nil {
		return false, fmt.Errorf("oneshot ingest cte: %w", err)
	}

	if delta > 0 || keyRowInserted {
		keysDelta := int64(0)
		if keyRowInserted {
			keysDelta = 1
		}
		s.addSourceStat(u.Source, delta, keysDelta)
	}
	return false, nil
}

func (s *Store) classifyBundle(ctx context.Context, u IngestUpdate) ([]NonceCollision, []smallNonceFinding, error) {
	if u.Source == "" {
		return nil, nil, fmt.Errorf("apply ingest: source is required")
	}
	if u.Source == PooledSource {
		return nil, nil, fmt.Errorf("apply ingest: source %q is reserved for the pooled scope sentinel", PooledSource)
	}
	if u.KeyID <= 0 {
		return nil, nil, fmt.Errorf("apply ingest: key_id is required (got %d)", u.KeyID)
	}
	reg, err := s.nonceRegistryOrErr()
	if err != nil {
		return nil, nil, fmt.Errorf("apply ingest: %w", err)
	}
	rs := make([][]byte, len(u.Sigs))
	for i, sig := range u.Sigs {
		rs[i] = sig.R
	}
	collisions, err := classifyNonceRegistry(reg, int16(u.Curve), u.KeyID, rs)
	if err != nil {
		return nil, nil, err
	}

	if s.smallNonceGate != nil && s.smallNonceGate(int16(u.Curve)) {
		return nil, nil, fmt.Errorf("apply ingest: curve %d is small-nonce Bloom-capable but no filter "+
			"is loaded; build it with `bn build-small-nonce-bloom` before ingesting this curve", u.Curve)
	}

	bloomFindings, err := s.resolveBloomSmallNonce(int16(u.Curve), rs)
	if err != nil {
		return nil, nil, err
	}
	return collisions, bloomFindings, nil
}

func (s *Store) applyIngestTx(ctx context.Context, u IngestUpdate, collisions []NonceCollision, bloomFindings []smallNonceFinding, spk *smallPrivatekeyFinding) (bool, RecoveryCause, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	delta, err := insertSignatures(ctx, tx, u.KeyID, u.Source, u.Sigs)
	if err != nil {
		return false, 0, err
	}

	var (
		curCount     int64
		curStatus    int16
		perSourceRow bool
		pooledExists bool
		pooledCount  int64
	)
	lockRows, err := tx.Query(ctx,
		`SELECT source, signature_count, status
		   FROM bn.keys WHERE pubkey=$1 ORDER BY source FOR UPDATE`, u.Pubkey)
	if err != nil {
		return false, 0, fmt.Errorf("lock key rows: %w", err)
	}
	for lockRows.Next() {
		var src string
		var cnt int64
		var st int16
		if err := lockRows.Scan(&src, &cnt, &st); err != nil {
			lockRows.Close()
			return false, 0, fmt.Errorf("scan locked key row: %w", err)
		}
		switch src {
		case u.Source:
			curCount, curStatus, perSourceRow = cnt, st, true
		case PooledSource:
			pooledCount, pooledExists = cnt, true
		}
	}
	err = lockRows.Err()
	lockRows.Close()
	if err != nil {
		return false, 0, fmt.Errorf("iterate locked key rows: %w", err)
	}

	newSourceKeyRow := false
	if !perSourceRow {
		err = tx.QueryRow(ctx, `
			INSERT INTO bn.keys (pubkey, source, curve, algo, status, recovered_private_key, metadata)
			VALUES ($1, $2, $3, $4,
			        COALESCE((SELECT status FROM bn.keys WHERE pubkey=$1 LIMIT 1), 1),
			        (SELECT recovered_private_key FROM bn.keys WHERE pubkey=$1 LIMIT 1),
			        COALESCE((SELECT metadata FROM bn.keys WHERE pubkey=$1 LIMIT 1), '{}'::jsonb))
			ON CONFLICT (pubkey, source) DO NOTHING
			RETURNING signature_count, status`,
			u.Pubkey, u.Source, int16(u.Curve), int16(u.Algo)).
			Scan(&curCount, &curStatus)
		switch {
		case err == nil:
			newSourceKeyRow = true
		case errors.Is(err, pgx.ErrNoRows):
			if err = tx.QueryRow(ctx,
				`SELECT signature_count, status
				   FROM bn.keys WHERE pubkey=$1 AND source=$2 FOR UPDATE`, u.Pubkey, u.Source).
				Scan(&curCount, &curStatus); err != nil {
				return false, 0, fmt.Errorf("lock key row after insert race: %w", err)
			}
		default:
			return false, 0, fmt.Errorf("ensure key row: %w", err)
		}
	}

	reuseSig, err := resolveReuseCollisions(ctx, tx, u, collisions, delta)
	if err != nil {
		return false, 0, err
	}
	var reuseRs [][]byte
	var intraKeyReuseOnBrokenKey bool
	for _, c := range collisions {
		if c.K != nil {
			continue
		}
		sig, ok := reuseSig[string(c.R)]
		if !ok {
			continue
		}
		if c.OwnerKeyID == u.KeyID && curStatus != statusActive {
			intraKeyReuseOnBrokenKey = true
			continue
		}
		if err := writeReuseEdgeTx(ctx, tx, int16(u.Curve), c.R, u.Pubkey, u.Source, sig.MsgHash); err != nil {
			return false, 0, err
		}
		if c.OwnerKeyID != u.KeyID {
			if err := writeCrossKeyMemberTx(ctx, tx, int16(u.Curve), c.R, u.Pubkey); err != nil {
				return false, 0, err
			}
		}
		reuseRs = append(reuseRs, c.R)
	}
	if err := enqueuePendingReuse(ctx, tx, int16(u.Curve), reuseRs); err != nil {
		return false, 0, err
	}

	newCount := curCount + delta
	newStatus := curStatus

	recPriv, recCause := u.Recovered, u.RecoveredCause
	smallFindings := bloomFindings
	for _, c := range collisions {
		if c.K != nil {
			smallFindings = append(smallFindings, smallNonceFinding{r: c.R, k: *c.K})
		}
	}
	smallPriv, smallSig, err := s.recoverInlineSmallNonce(u, smallFindings)
	if err != nil {
		return false, 0, err
	}
	if smallPriv != nil && curStatus == statusActive &&
		recCause != CauseKEqualD && recCause != CauseNonceIsHash &&
		recCause != CauseKEqualQx && recCause != CauseKEqualQy {
		recPriv, recCause = smallPriv, CauseSmallNonce
	}
	if spk != nil && curStatus == statusActive {
		recPriv, recCause = spk.priv, CauseSmallPrivatekey
	}

	var recovered []byte
	recoveredNow := recPriv != nil && curStatus == statusActive
	if recoveredNow {
		recovered = recPriv
		switch recCause {
		case CauseDupNonce, CauseKEqualD, CauseNonceIsHash, CauseSmallNonce, CauseKEqualQx, CauseKEqualQy, CauseSmallPrivatekey:
			newStatus = statusBroken
		default:
			return false, 0, fmt.Errorf("apply ingest: recovery with unexpected cause %d", recCause)
		}
	}

	pooledActivated := false
	var pooledAbs int64
	if newStatus == statusActive {
		if !pooledExists {
			var sourceCount int
			if err := tx.QueryRow(ctx,
				`SELECT count(*) FROM bn.keys WHERE pubkey=$1 AND source != $2`,
				u.Pubkey, PooledSource).Scan(&sourceCount); err != nil {
				return false, 0, fmt.Errorf("count distinct sources: %w", err)
			}
			if sourceCount >= 2 {
				pooledAbs, err = countDistinctSignatures(ctx, tx, u.KeyID)
				if err != nil {
					return false, 0, err
				}
				if pooledAbs <= 0 {
					return false, 0, fmt.Errorf(
						"apply ingest: source_count=%d but pooled distinct count=%d (>0 required for 1→2 transition)",
						sourceCount, pooledAbs)
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, recovered_private_key, metadata)
					SELECT $1, $2, curve, algo, $3, 0, status, recovered_private_key, metadata
					FROM bn.keys WHERE pubkey=$1 AND source != $2 LIMIT 1`,
					u.Pubkey, PooledSource, pooledAbs); err != nil {
					return false, 0, fmt.Errorf("create pooled row: %w", err)
				}
				pooledExists = true
				pooledActivated = true
			}
		} else {
			pooledAbs = pooledCount + delta
			if pooledAbs <= 0 {
				return false, 0, fmt.Errorf(
					"apply ingest: pooled axis active but pooled distinct count=%d (>0 required)",
					pooledAbs)
			}
		}
	}

	metaJSON, err := pubkeyMetadataJSON(u.PubkeyMetadata)
	if err != nil {
		return false, 0, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE bn.keys SET
		  signature_count = $3,
		  metadata = bn.keys.metadata || $4::jsonb,
		  updated_at = now()
		WHERE pubkey=$1 AND source=$2`,
		u.Pubkey, u.Source, newCount, metaJSON); err != nil {
		return false, 0, fmt.Errorf("update key row: %w", err)
	}
	if pooledExists && !pooledActivated {
		if _, err := tx.Exec(ctx, `
			UPDATE bn.keys SET
			  signature_count = $2,
			  updated_at = now()
			WHERE pubkey=$1 AND source=$3`,
			u.Pubkey, pooledAbs, PooledSource); err != nil {
			return false, 0, fmt.Errorf("update pooled row: %w", err)
		}
	}
	if newStatus != curStatus || recovered != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE bn.keys SET
			  status = $2,
			  recovered_private_key = COALESCE(recovered_private_key, $3),
			  updated_at = now()
			WHERE pubkey=$1`,
			u.Pubkey, newStatus, recovered); err != nil {
			return false, 0, fmt.Errorf("update key status: %w", err)
		}
	}

	classSigs := make(map[BreakClass][]SignatureRef, len(u.ExhibitedClasses)+3)
	for _, f := range u.ExhibitedClasses {
		classSigs[f.Class] = f.Sigs
	}
	if smallPriv != nil {
		classSigs[ClassSmallNonce] = []SignatureRef{smallSig}
	}
	if spk != nil {
		classSigs[ClassSmallPrivatekey] = nil
	}
	if intraKeyReuseOnBrokenKey {
		if _, ok := classSigs[ClassIntraKeyReuse]; !ok {
			classSigs[ClassIntraKeyReuse] = nil
		}
	}
	for class, sigs := range classSigs {
		var replay []byte
		switch {
		case class == ClassSmallPrivatekey:
			replay = mustSmallPrivatekeyReplay(u.Curve, u.Algo, spk.k)
		case len(sigs) > 0:
			replay = mustReplay(class, u.Curve, u.Algo, sigs)
		}
		if _, err := insertKeyBreakClassTx(ctx, tx, u.Pubkey, u.Source, class, replay); err != nil {
			return false, 0, err
		}
	}

	if recoveredNow {
		if _, ok := classSigs[BreakClassFor(recCause)]; !ok {
			return false, 0, fmt.Errorf(
				"apply ingest: recovery cause %d transitioned the key to BROKEN but wrote no matching "+
					"bn.key_break_class row (classes written: %v) — the cause would be lost", recCause, classKeys(classSigs))
		}
	}

	if recoveredNow {
		if err := enqueueKeyReuseGroupsTx(ctx, tx, u.Pubkey); err != nil {
			return false, 0, err
		}
	}

	scheduled := false
	if newStatus == statusActive && delta > 0 {
		var schedSources []string
		if newCount >= 2 {
			schedSources = append(schedSources, u.Source)
		}
		if pooledExists {
			schedSources = append(schedSources, PooledSource)
		}
		if len(schedSources) > 0 {
			if err := enqueuePendingSchedule(ctx, tx, u.KeyID, schedSources); err != nil {
				return false, 0, err
			}
			scheduled = true
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return false, 0, fmt.Errorf("commit tx: %w", err)
	}

	if scheduled {
		s.scheduleNotifier.Signal()
	}

	if delta > 0 || newSourceKeyRow {
		keysDelta := int64(0)
		if newSourceKeyRow {
			keysDelta = 1
		}
		s.addSourceStat(u.Source, delta, keysDelta)
	}
	return recoveredNow, recCause, nil
}

func orderedSignatureSeqs(ctx context.Context, q querier, keyID int64, source string, count int64) ([]int64, error) {
	var rows pgx.Rows
	var err error
	if source == PooledSource {
		rows, err = q.Query(ctx,
			`SELECT ingest_seq FROM bn.signatures WHERE key_id=$1 ORDER BY ingest_seq LIMIT $2`,
			keyID, count)
	} else {
		rows, err = q.Query(ctx,
			`SELECT ingest_seq FROM bn.signatures WHERE key_id=$1 AND source=$2 ORDER BY ingest_seq LIMIT $3`,
			keyID, source, count)
	}
	if err != nil {
		return nil, fmt.Errorf("ordered signature seqs (key_id=%d source=%q): %w", keyID, source, err)
	}
	defer rows.Close()
	seqs := make([]int64, 0, count)
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, fmt.Errorf("scan ordered signature seq: %w", err)
		}
		seqs = append(seqs, seq)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ordered signature seqs: %w", err)
	}
	return seqs, nil
}

func (s *Store) recoverInlineSmallNonce(u IngestUpdate, findings []smallNonceFinding) ([]byte, SignatureRef, error) {
	for _, f := range findings {
		if s.recoverSmallNonce == nil {
			return nil, SignatureRef{}, fmt.Errorf(
				"apply ingest: r=%x is a small nonce (k=%d) but no small-nonce recovery function is configured",
				f.r, f.k)
		}
		sig, ok := sigForR(u.Sigs, f.r)
		if !ok {
			return nil, SignatureRef{}, fmt.Errorf(
				"apply ingest: small-nonce r=%x has no signature in the bundle", f.r)
		}
		priv, ok, err := s.recoverSmallNonce(u.Curve, u.Algo, u.Pubkey, f.k, sig.R, sig.S, sig.MsgHash, u.Normalized)
		if err != nil {
			return nil, SignatureRef{}, fmt.Errorf("small-nonce recovery (r=%x, k=%d): %w", f.r, f.k, err)
		}
		if ok {
			return priv, SignatureRef{R: sig.R, MsgHash: sig.MsgHash}, nil
		}
	}
	return nil, SignatureRef{}, nil
}

func sigForR(sigs []SigInsert, r []byte) (SigInsert, bool) {
	for _, sig := range sigs {
		if bytes.Equal(sig.R, r) {
			return sig, true
		}
	}
	return SigInsert{}, false
}

const PooledSource = "@pooled"

func (s *Store) thresholdCrosses(ctx context.Context, q querier, pubkey []byte, curve v1.Curve, algo v1.Algo, source string, sourceNormalized bool, watermark int32, count int64) ([]Cross, error) {
	if s.schedDisabled {
		return nil, nil
	}
	var crosses []Cross
	var err error
	if s.schedConfig != nil {
		crosses, err = s.formulaCrosses(curve, algo, source, sourceNormalized, watermark, count)
	} else {
		crosses, err = tunedCrosses(ctx, q, curve, algo, source, sourceNormalized, watermark, count)
	}
	if err != nil {
		return nil, err
	}
	return s.gateTargeting(ctx, q, pubkey, source, crosses)
}

func (s *Store) formulaCrosses(curve v1.Curve, algo v1.Algo, source string, sourceNormalized bool, watermark int32, count int64) ([]Cross, error) {
	sched, err := s.schedConfig.Feasible(int16(curve), int16(algo), sourceNormalized, int(watermark), int(count))
	if err != nil {
		return nil, fmt.Errorf("formula crosses (curve=%d algo=%d): %w", curve, algo, err)
	}
	sort.Slice(sched, func(i, j int) bool {
		a, b := sched[i], sched[j]
		switch {
		case a.SignatureCount != b.SignatureCount:
			return a.SignatureCount < b.SignatureCount
		case a.BiasType != b.BiasType:
			return a.BiasType < b.BiasType
		case a.BiasPosition != b.BiasPosition:
			return a.BiasPosition < b.BiasPosition
		default:
			return a.BiasSize < b.BiasSize
		}
	})
	var out []Cross
	for _, sc := range sched {
		biasClass, err := classifyBias(sc.BiasType, sc.BiasPosition)
		if err != nil {
			return nil, err
		}
		param := outbox.Param{
			BiasType:             sc.BiasType,
			BiasPosition:         sc.BiasPosition,
			BiasSize:             sc.BiasSize,
			SignatureCount:       sc.SignatureCount,
			Normalized:           sc.Normalized,
			Reduction:            sc.Reduction,
			ReductionParams:      sc.ReductionParams,
			EliminateAlpha:       sc.EliminateAlpha,
			Centering:            params.CenteringFor(sc.BiasType, sc.BiasPosition, sc.Normalized),
			ReconcileOrientation: params.ReconcileOrientationFor(sc.BiasType, sc.BiasPosition, sourceNormalized),
		}
		out = appendToCross(out, source, sc.SignatureCount, param, biasClass)
	}
	return out, nil
}

func tunedCrosses(ctx context.Context, q querier, curve v1.Curve, algo v1.Algo, source string, sourceNormalized bool, watermark int32, count int64) ([]Cross, error) {
	rows, err := q.Query(ctx, `
		WITH active AS (
		    SELECT bias_type, bias_position, bias_size, signature_count, normalized,
		           reduction, reduction_params::text AS reduction_params, eliminate_alpha
		    FROM bn.attack_params
		    WHERE active AND curve=$1 AND algo=$2
		      AND ((bias_type = $3 AND bias_position IN ($7,$8) AND normalized = $4)
		           OR (NOT (bias_type = $3 AND bias_position IN ($7,$8)) AND normalized = false))
		),
		breakovers AS (
		    SELECT bias_type, bias_position, normalized, bias_size, MIN(signature_count) AS breakover
		    FROM active GROUP BY bias_type, bias_position, normalized, bias_size
		),
		collapsed AS (
		    SELECT bias_type, bias_position, normalized, breakover, MIN(bias_size) AS bias_size
		    FROM breakovers
		    WHERE breakover > $5 AND breakover <= $6
		    GROUP BY bias_type, bias_position, normalized, breakover
		)
		SELECT c.breakover, a.bias_type, a.bias_position, a.bias_size, a.normalized,
		       a.reduction, a.reduction_params, a.eliminate_alpha
		FROM collapsed c
		JOIN active a
		  ON a.bias_type = c.bias_type AND a.bias_position = c.bias_position
		 AND a.normalized = c.normalized AND a.bias_size = c.bias_size
		 AND a.signature_count = c.breakover
		ORDER BY c.breakover, a.bias_type, a.bias_position, a.bias_size`,
		int16(curve), int16(algo), biasTypeZero, sourceNormalized, watermark, count,
		biasPositionPrefix, biasPositionSuffix)
	if err != nil {
		return nil, fmt.Errorf("query crossed thresholds: %w", err)
	}
	defer rows.Close()
	var out []Cross
	for rows.Next() {
		var sc, biasSize int
		var biasType, biasPos int16
		var rowNormalized, eliminateAlpha bool
		var reduction, reductionParams string
		if err := rows.Scan(&sc, &biasType, &biasPos, &biasSize, &rowNormalized,
			&reduction, &reductionParams, &eliminateAlpha); err != nil {
			return nil, fmt.Errorf("scan threshold row: %w", err)
		}
		biasClass, err := classifyBias(biasType, biasPos)
		if err != nil {
			return nil, err
		}
		param := outbox.Param{
			BiasType:             biasType,
			BiasPosition:         biasPos,
			BiasSize:             biasSize,
			SignatureCount:       sc,
			Normalized:           rowNormalized,
			Reduction:            reduction,
			ReductionParams:      json.RawMessage(reductionParams),
			EliminateAlpha:       eliminateAlpha,
			Centering:            params.CenteringFor(biasType, biasPos, rowNormalized),
			ReconcileOrientation: params.ReconcileOrientationFor(biasType, biasPos, sourceNormalized),
		}
		out = appendToCross(out, source, sc, param, biasClass)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate threshold rows: %w", err)
	}
	return out, nil
}

func appendToCross(out []Cross, source string, sc int, param outbox.Param, biasClass string) []Cross {
	if n := len(out); n > 0 && out[n-1].SignatureCount == sc {
		out[n-1].Params = append(out[n-1].Params, param)
		out[n-1].BiasClasses = append(out[n-1].BiasClasses, biasClass)
		return out
	}
	return append(out, Cross{
		SignatureCount: sc,
		Source:         source,
		Params:         []outbox.Param{param},
		BiasClasses:    []string{biasClass},
	})
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Store) crossNormalized(ctx context.Context, q rowQuerier, pubkey []byte, crossSource string) (bool, error) {
	if crossSource == PooledSource {
		var normalized *bool
		if err := q.QueryRow(ctx, `
			SELECT bool_or(s.normalized)
			FROM bn.keys k JOIN bn.sources s ON s.source = k.source
			WHERE k.pubkey = $1 AND k.source <> $2`,
			pubkey, PooledSource).Scan(&normalized); err != nil {
			return false, fmt.Errorf("resolve pooled normalized: %w", err)
		}
		if normalized == nil {
			return false, fmt.Errorf("pooled scope for pubkey: no registered contributing source")
		}
		return *normalized, nil
	}
	var normalized bool
	switch err := q.QueryRow(ctx,
		`SELECT normalized FROM bn.sources WHERE source=$1`, crossSource).Scan(&normalized); {
	case err == nil:
		return normalized, nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, fmt.Errorf("source %q is not registered in bn.sources", crossSource)
	default:
		return false, fmt.Errorf("resolve normalized for source %q: %w", crossSource, err)
	}
}

func classifyBias(biasType, biasPos int16) (string, error) {
	offset := biasPos > biasPositionOffsetBase
	switch {
	case biasType == biasTypeZero && biasPos == biasPositionPrefix:
		return "zero_prefix", nil
	case biasType == biasTypeZero && biasPos == biasPositionSuffix:
		return "zero_suffix", nil
	case biasType == biasTypeZero && offset:
		return "zero_offset", nil
	case biasType == biasTypeCommon && biasPos == biasPositionPrefix:
		return "common_prefix", nil
	case biasType == biasTypeCommon && biasPos == biasPositionSuffix:
		return "common_suffix", nil
	case biasType == biasTypeCommon && offset:
		return "common_offset", nil
	default:
		return "", fmt.Errorf("unknown (bias_type=%d, bias_position=%d) — expected bias_type 1|2 and bias_position 1|2|>%d", biasType, biasPos, biasPositionOffsetBase)
	}
}

func applyResultSuccessTx(ctx context.Context, q execer, pubkey []byte, recovered []byte) (bool, error) {
	if _, err := q.Exec(ctx,
		`SELECT source FROM bn.keys WHERE pubkey = $1 ORDER BY source FOR NO KEY UPDATE`, pubkey); err != nil {
		return false, fmt.Errorf("lock key rows in order (HNP, pubkey=%x): %w", pubkey, err)
	}
	tag, err := q.Exec(ctx, `
		UPDATE bn.keys
		   SET status = $2,
		       recovered_private_key = $3,
		       updated_at = now()
		 WHERE pubkey = $1 AND status = $4`,
		pubkey, statusBroken, recovered, statusActive)
	if err != nil {
		return false, fmt.Errorf("transition key to BROKEN (HNP): %w", err)
	}
	transitioned := tag.RowsAffected() > 0
	if transitioned {
		if err := enqueueKeyReuseGroupsTx(ctx, q, pubkey); err != nil {
			return false, err
		}
	}
	return transitioned, nil
}

type SignatureRef struct {
	R       []byte
	MsgHash []byte
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type execQuerier interface {
	execer
	rowQuerier
}

func insertKeyBreakClassTx(ctx context.Context, q execer, pubkey []byte, source string, class BreakClass, replay []byte) (bool, error) {
	var replayArg any
	if replay != nil {
		replayArg = string(replay)
	}
	tag, err := q.Exec(ctx, `
		INSERT INTO bn.key_break_class (pubkey, source, class, replay)
		VALUES ($1, $2, $3, $4::jsonb)
		ON CONFLICT (pubkey, source, class) DO NOTHING`,
		pubkey, source, int16(class), replayArg)
	if err != nil {
		return false, fmt.Errorf("insert key_break_class (pubkey=%x source=%q class=%d): %w", pubkey, source, class, err)
	}
	return tag.RowsAffected() > 0, nil
}

type DrainedJob struct {
	KeyID         int64
	Source        string
	WindowEndSeqs []int64
}

type RegisterSourceResult struct {
	Inserted bool
	Existed  bool
}

func (s *Store) RegisterSource(ctx context.Context, name string, normalized bool, description string) (RegisterSourceResult, error) {
	if name == "" {
		return RegisterSourceResult{}, fmt.Errorf("register source: name is required")
	}
	var desc any
	if description != "" {
		desc = description
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RegisterSourceResult{}, fmt.Errorf("register source: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existing bool
	switch err := tx.QueryRow(ctx,
		`SELECT normalized FROM bn.sources WHERE source=$1`, name).Scan(&existing); {
	case err == nil:
		if existing != normalized {
			return RegisterSourceResult{}, fmt.Errorf(
				"register source %q: already registered with normalized=%t, refusing to overwrite with %t "+
					"(changing orientation invalidates prior recoveries)",
				name, existing, normalized)
		}
		if err := tx.Commit(ctx); err != nil {
			return RegisterSourceResult{}, fmt.Errorf("register source: commit: %w", err)
		}
		return RegisterSourceResult{Existed: true}, nil
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return RegisterSourceResult{}, fmt.Errorf("register source %q: lookup: %w", name, err)
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized, description) VALUES ($1,$2,$3)`,
		name, normalized, desc); err != nil {
		return RegisterSourceResult{}, fmt.Errorf("register source %q: insert: %w", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RegisterSourceResult{}, fmt.Errorf("register source: commit: %w", err)
	}
	return RegisterSourceResult{Inserted: true}, nil
}

func (s *Store) LoadSources(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT source, normalized FROM bn.sources`)
	if err != nil {
		return nil, fmt.Errorf("load sources: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var normalized bool
		if err := rows.Scan(&name, &normalized); err != nil {
			return nil, fmt.Errorf("scan source: %w", err)
		}
		out[name] = normalized
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sources: %w", err)
	}
	return out, nil
}
