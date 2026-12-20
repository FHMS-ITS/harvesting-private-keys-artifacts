package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	v1 "bn/schemas/gen/go/biased_nonces/v1"

	"bn/internal/registry"
	"bn/internal/validate"

	"github.com/jackc/pgx/v5"
)

const (
	rebuildPageRows = 20_000

	rebuildPointsPerCall = 1_000
)

const rebuildProgressEvery = 30 * time.Second

type rebuildShard struct {
	table       string
	fromKeyID   int64
	fromR       []byte
	fromMsgHash []byte
}

type rebuildQueue struct {
	mu     sync.Mutex
	shards []rebuildShard
	err    error
}

func newRebuildQueue(shards []rebuildShard) *rebuildQueue {
	return &rebuildQueue{shards: shards}
}

func (q *rebuildQueue) next() (rebuildShard, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil || len(q.shards) == 0 {
		return rebuildShard{}, false
	}
	sh := q.shards[len(q.shards)-1]
	q.shards = q.shards[:len(q.shards)-1]
	return sh, true
}

func (q *rebuildQueue) done(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err != nil && q.err == nil {
		q.err = err
	}
}

func (q *rebuildQueue) remaining() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.shards)
}

func (q *rebuildQueue) failure() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.err
}

type rebuildRow struct {
	keyID      int64
	r          []byte
	s          []byte
	msgHash    []byte
	source     string
	pubkey     []byte
	curve      int16
	algo       int16
	normalized bool
}

func (s *Store) RebuildFromSignatures(ctx context.Context, workers int, log *slog.Logger) error {
	if workers < 1 {
		return fmt.Errorf("rebuild registry: workers must be >= 1, got %d", workers)
	}
	if log == nil {
		return errors.New("rebuild registry: nil logger")
	}
	if _, err := s.nonceRegistryOrErr(); err != nil {
		return fmt.Errorf("rebuild registry: %w", err)
	}
	shards, err := s.rebuildShards(ctx)
	if err != nil {
		return err
	}
	log.Info("rebuilding the nonce registry from bn.signatures",
		"workers", workers, "shards", len(shards))

	q := newRebuildQueue(shards)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				sh, ok := q.next()
				if !ok {
					return
				}
				q.done(s.rebuildScanShard(ctx, sh, q, log))
			}
		}()
	}
	wg.Wait()
	if err := q.failure(); err != nil {
		return err
	}
	log.Info("nonce registry rebuild complete")
	return nil
}

func (s *Store) rebuildShards(ctx context.Context) ([]rebuildShard, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT quote_ident(n.nspname) || '.' || quote_ident(c.relname)
		  FROM pg_inherits i
		  JOIN pg_class c   ON c.oid = i.inhrelid
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE i.inhparent = 'bn.signatures'::regclass
		 ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("rebuild registry: enumerate bn.signatures partitions: %w", err)
	}
	defer rows.Close()

	var shards []rebuildShard
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, fmt.Errorf("rebuild registry: scan partition name: %w", err)
		}
		shards = append(shards, rebuildShard{
			table: table, fromKeyID: 0, fromR: []byte{}, fromMsgHash: []byte{}})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rebuild registry: iterate partitions: %w", err)
	}
	if len(shards) == 0 {
		return nil, errors.New("rebuild registry: bn.signatures has no partitions, so there is " +
			"nothing to scan; the scan is partition-aligned and a de-partitioned table needs " +
			"this sharding revisited rather than silently skipped")
	}
	return shards, nil
}

func (s *Store) rebuildScanShard(ctx context.Context, sh rebuildShard, q *rebuildQueue,
	log *slog.Logger) error {
	reg, err := s.nonceRegistryOrErr()
	if err != nil {
		return err
	}
	cur := sh
	scanned := 0
	lastLog := time.Now()
	batch := newRebuildBatch(s, reg)
	for {
		rows, err := s.rebuildPage(ctx, cur)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return batch.flush(ctx)
		}
		if err := s.rebuildAttachKeyMeta(ctx, rows); err != nil {
			return err
		}
		for _, row := range rows {
			if err := batch.add(ctx, row); err != nil {
				return err
			}
		}
		last := rows[len(rows)-1]
		cur.fromKeyID, cur.fromR, cur.fromMsgHash = last.keyID, last.r, last.msgHash
		scanned += len(rows)

		if time.Since(lastLog) >= rebuildProgressEvery {
			log.Info("nonce registry rebuild progress",
				"partition", sh.table, "at_key_id", cur.fromKeyID,
				"rows_scanned", scanned, "shards_remaining", q.remaining())
			lastLog = time.Now()
		}

		if len(rows) < rebuildPageRows {
			return batch.flush(ctx)
		}
	}
}

func rebuildPageSQL(table string) string {
	return `
		SELECT g.key_id, g.r, g.msg_hash
		FROM ` + table + ` g
		WHERE (g.key_id, g.r, g.msg_hash) > ($1, $2, $3)
		ORDER BY g.key_id, g.r, g.msg_hash
		LIMIT $4`
}

type rebuildKeyMeta struct {
	pubkey []byte
	curve  int16
	algo   int16
}

func (s *Store) rebuildLoadKeyMeta(ctx context.Context, keyID int64) (rebuildKeyMeta, error) {
	var m rebuildKeyMeta
	err := s.pool.QueryRow(ctx,
		`SELECT pubkey, curve, algo FROM bn.pubkeys WHERE key_id = $1`, keyID).
		Scan(&m.pubkey, &m.curve, &m.algo)
	if errors.Is(err, pgx.ErrNoRows) {
		return rebuildKeyMeta{}, fmt.Errorf("rebuild registry: signature key_id=%d resolves to "+
			"no bn.pubkeys row: its curve is unknown, so the nonce point cannot be keyed", keyID)
	}
	if err != nil {
		return rebuildKeyMeta{}, fmt.Errorf("rebuild registry: read key_id=%d metadata: %w", keyID, err)
	}
	return m, nil
}

func (s *Store) rebuildHydrate(ctx context.Context, row rebuildRow) (rebuildRow, error) {
	var normalized *bool
	err := s.pool.QueryRow(ctx, `
		SELECT g.s, g.source, src.normalized
		  FROM bn.signatures g
		  LEFT JOIN bn.sources src ON src.source = g.source
		 WHERE g.key_id = $1 AND g.r = $2 AND g.msg_hash = $3`,
		row.keyID, row.r, row.msgHash).Scan(&row.s, &row.source, &normalized)
	if errors.Is(err, pgx.ErrNoRows) {
		return rebuildRow{}, fmt.Errorf("rebuild registry: signature (key_id=%d r=%x) vanished "+
			"between the scan and its finding: bn.signatures must not be written during a rebuild",
			row.keyID, row.r)
	}
	if err != nil {
		return rebuildRow{}, fmt.Errorf("rebuild registry: load signature (key_id=%d r=%x): %w",
			row.keyID, row.r, err)
	}
	if normalized == nil {
		return rebuildRow{}, fmt.Errorf("rebuild registry: signature (key_id=%d r=%x) names "+
			"source %q, which resolves to no bn.sources row: its ±k convention is unknown, so a "+
			"recovery from it cannot be oriented", row.keyID, row.r, row.source)
	}
	row.normalized = *normalized
	return row, nil
}

func (s *Store) rebuildPage(ctx context.Context, sh rebuildShard) ([]rebuildRow, error) {
	rows, err := s.pool.Query(ctx, rebuildPageSQL(sh.table),
		sh.fromKeyID, sh.fromR, sh.fromMsgHash, rebuildPageRows)
	if err != nil {
		return nil, fmt.Errorf("rebuild registry: scan page of %s from (key_id=%d r=%x): %w",
			sh.table, sh.fromKeyID, sh.fromR, err)
	}
	defer rows.Close()

	out := make([]rebuildRow, 0, rebuildPageRows)
	for rows.Next() {
		var row rebuildRow
		if err := rows.Scan(&row.keyID, &row.r, &row.msgHash); err != nil {
			return nil, fmt.Errorf("rebuild registry: scan row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rebuild registry: iterate page of %s from (key_id=%d r=%x): %w",
			sh.table, sh.fromKeyID, sh.fromR, err)
	}
	return out, nil
}

func (s *Store) rebuildAttachKeyMeta(ctx context.Context, rows []rebuildRow) error {
	var lastKeyID int64
	var meta rebuildKeyMeta
	for i := range rows {
		if rows[i].keyID != lastKeyID {
			m, err := s.rebuildLoadKeyMeta(ctx, rows[i].keyID)
			if err != nil {
				return err
			}
			meta, lastKeyID = m, rows[i].keyID
		}
		rows[i].pubkey, rows[i].curve, rows[i].algo = meta.pubkey, meta.curve, meta.algo
		if err := rebuildCheckNonceWidth(rows[i]); err != nil {
			return err
		}
	}
	return nil
}

func rebuildCheckNonceWidth(row rebuildRow) error {
	want, err := validate.NonceWidth(v1.Algo(row.algo), v1.Curve(row.curve))
	if err != nil {
		return fmt.Errorf("rebuild registry: signature (key_id=%d r=%x): %w", row.keyID, row.r, err)
	}
	if len(row.r) != want {
		return fmt.Errorf("rebuild registry: signature (key_id=%d) has r of %d bytes, want %d "+
			"for curve %d/algo %d: a wrong-width r does not fail in the registry, it silently "+
			"keys a different point", row.keyID, len(row.r), want, row.curve, row.algo)
	}
	return nil
}

type rebuildBatch struct {
	s     *Store
	reg   registryWriter
	keyID int64
	curve int16
	rs    [][]byte
	rows  []rebuildRow

	prevKeyID int64
	prevR     []byte
}

type registryWriter interface {
	GetOrInsert(curve int16, ownerKeyID int64, rs [][]byte) ([]registry.Sighting, error)
}

func newRebuildBatch(s *Store, reg registryWriter) *rebuildBatch {
	return &rebuildBatch{s: s, reg: reg}
}

func (b *rebuildBatch) add(ctx context.Context, row rebuildRow) error {
	adjacentDup := b.prevKeyID == row.keyID && bytes.Equal(b.prevR, row.r)
	b.prevKeyID, b.prevR = row.keyID, row.r
	if adjacentDup {
		return b.s.rebuildRecordIntraKeyDup(ctx, row)
	}

	if b.keyID != 0 && (row.keyID != b.keyID || row.curve != b.curve) {
		if err := b.flush(ctx); err != nil {
			return err
		}
	}
	b.keyID, b.curve = row.keyID, row.curve
	b.rs = append(b.rs, row.r)
	b.rows = append(b.rows, row)
	if len(b.rs) >= rebuildPointsPerCall {
		return b.flush(ctx)
	}
	return nil
}

func (b *rebuildBatch) flush(ctx context.Context) error {
	if len(b.rs) == 0 {
		b.reset()
		return nil
	}
	sightings, err := b.reg.GetOrInsert(b.curve, b.keyID, b.rs)
	if err != nil {
		return fmt.Errorf("rebuild registry: record %d points for key_id=%d: %w",
			len(b.rs), b.keyID, err)
	}
	if len(sightings) != len(b.rows) {
		return fmt.Errorf("rebuild registry: GetOrInsert returned %d sightings for %d points "+
			"(key_id=%d): the per-point mapping is broken", len(sightings), len(b.rows), b.keyID)
	}
	for i, sight := range sightings {
		if err := b.s.rebuildRecordSighting(ctx, b.rows[i], sight); err != nil {
			return err
		}
	}
	b.reset()
	return nil
}

func (b *rebuildBatch) reset() {
	b.rs = b.rs[:0]
	b.rows = b.rows[:0]
	b.keyID, b.curve = 0, 0
}

func (s *Store) rebuildRecordSighting(ctx context.Context, row rebuildRow, sight registry.Sighting) error {
	switch {
	case sight.FirstSighting:
		return nil

	case sight.SmallNonce:
		hydrated, err := s.rebuildHydrate(ctx, row)
		if err != nil {
			return err
		}
		return s.rebuildRecoverSmallNonce(ctx, hydrated, sight.K)

	case sight.Owner == row.keyID:
		return nil

	default:
		hydrated, err := s.rebuildHydrate(ctx, row)
		if err != nil {
			return err
		}
		return s.rebuildRecordCrossKeyReuse(ctx, hydrated)
	}
}

func (s *Store) rebuildRecordCrossKeyReuse(ctx context.Context, row rebuildRow) error {
	return s.rebuildInTx(ctx, func(tx pgx.Tx) error {
		if err := writeReuseEdgeTx(ctx, tx, row.curve, row.r, row.pubkey, row.source, row.msgHash); err != nil {
			return err
		}
		return enqueuePendingReuse(ctx, tx, row.curve, [][]byte{row.r})
	})
}

func (s *Store) rebuildRecordIntraKeyDup(ctx context.Context, row rebuildRow) error {
	reg, err := s.nonceRegistryOrErr()
	if err != nil {
		return err
	}
	entry, found, err := reg.Get(row.curve, row.r)
	if err != nil {
		return fmt.Errorf("rebuild registry: classify intra-key duplicate (curve=%d r=%x): %w",
			row.curve, row.r, err)
	}
	if found && entry.SmallNonce {
		return nil
	}

	row, err = s.rebuildHydrate(ctx, row)
	if err != nil {
		return err
	}
	active, err := s.rebuildKeyIsActive(ctx, row.pubkey, row.source)
	if err != nil {
		return err
	}
	if !active {
		return nil
	}
	return s.rebuildRecordCrossKeyReuse(ctx, row)
}

func (s *Store) rebuildRecoverSmallNonce(ctx context.Context, row rebuildRow, k int64) error {
	if s.recoverSmallNonce == nil {
		return fmt.Errorf("rebuild registry: nonce point (curve=%d r=%x) is a seeded small "+
			"nonce (k=%d) but no small-nonce recovery function is configured", row.curve, row.r, k)
	}
	priv, ok, err := s.recoverSmallNonce(v1.Curve(row.curve), v1.Algo(row.algo), row.pubkey, k,
		row.r, row.s, row.msgHash, row.normalized)
	if err != nil {
		return fmt.Errorf("rebuild registry: small-nonce recovery (r=%x k=%d): %w", row.r, k, err)
	}
	if !ok {
		return nil
	}
	return s.rebuildInTx(ctx, func(tx pgx.Tx) error {
		if _, err := insertKeyBreakClassTx(ctx, tx, row.pubkey, row.source,
			BreakClassFor(CauseSmallNonce),
			mustReplay(BreakClassFor(CauseSmallNonce), v1.Curve(row.curve), v1.Algo(row.algo),
				[]SignatureRef{{R: row.r, MsgHash: row.msgHash}})); err != nil {
			return err
		}
		_, err := recordKeyBreakTx(ctx, tx, row.pubkey, row.source, priv, CauseSmallNonce, true)
		return err
	})
}

func (s *Store) rebuildKeyIsActive(ctx context.Context, pubkey []byte, source string) (bool, error) {
	var status int16
	err := s.pool.QueryRow(ctx,
		`SELECT status FROM bn.keys WHERE pubkey = $1 AND source = $2`, pubkey, source).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("rebuild registry: no bn.keys row for (pubkey=%x source=%q) "+
			"although bn.signatures holds its signatures", pubkey, source)
	}
	if err != nil {
		return false, fmt.Errorf("rebuild registry: read key status (pubkey=%x source=%q): %w",
			pubkey, source, err)
	}
	return status == statusActive, nil
}

func (s *Store) rebuildInTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("rebuild registry: begin tx: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("rebuild registry: commit: %w", err)
	}
	return nil
}
