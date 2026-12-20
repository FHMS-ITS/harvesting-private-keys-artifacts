package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"bn/internal/attemptrow"
	"bn/internal/chstore"
	"bn/internal/pgstore"
	"bn/internal/validate"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const (
	chInsertMaxRetries     = 8
	chInsertInitialBackoff = 250 * time.Millisecond
	chInsertMaxBackoff     = 30 * time.Second
)

type ResultStore interface {
	ApplyResultBatch(ctx context.Context, items []pgstore.ResultItem) (pgstore.BatchSummary, error)
}

type ChStore interface {
	InsertAttempts(ctx context.Context, rows []attemptrow.Row) error
}

type Delivery interface {
	Body() []byte
	Ack() error
	Nack(requeue bool) error
}

func Adapt[D Delivery](ctx context.Context, in <-chan D) <-chan Delivery {
	out := make(chan Delivery)
	go func() {
		defer close(out)
		for d := range in {
			select {
			case out <- d:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

type Handler struct {
	pg           ResultStore
	ch           ChStore
	log          *slog.Logger
	metrics      *Metrics
	batchSize    int
	batchTimeout time.Duration
}

func New(pg ResultStore, ch ChStore, log *slog.Logger, metrics *Metrics, batchSize int, batchTimeout time.Duration) *Handler {
	return &Handler{pg: pg, ch: ch, log: log, metrics: metrics, batchSize: batchSize, batchTimeout: batchTimeout}
}

type permanentError struct {
	reason string
	err    error
}

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func permanent(reason string, err error) error { return permanentError{reason: reason, err: err} }

type pendingBatch struct {
	items    []pgstore.ResultItem
	delivery Delivery
}

func (h *Handler) Run(ctx context.Context, deliveries <-chan Delivery) error {
	var pending []pendingBatch
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}
	}
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		err := h.settle(ctx, pending)
		pending = pending[:0]
		stopTimer()
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case d, ok := <-deliveries:
			if !ok {
				return nil
			}
			items, dropped, err := decode(d.Body())
			h.reportDropped(dropped)
			if err != nil {
				var perm permanentError
				reason := "invalid"
				if errors.As(err, &perm) {
					reason = perm.reason
				}
				h.log.Error("dropping unprocessable result batch", "reason", reason, "err", err)
				if h.metrics != nil && reason != "invalid" {
					h.metrics.ResultPoison.WithLabelValues(reason).Inc()
				}
				if nerr := d.Nack(false); nerr != nil {
					h.log.Error("nack failed", "err", nerr)
				}
				continue
			}
			pending = append(pending, pendingBatch{items: items, delivery: d})
			if len(pending) == 1 {
				timer = time.NewTimer(h.batchTimeout)
				timerC = timer.C
			}
			if len(pending) >= h.batchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-timerC:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

func (h *Handler) settle(ctx context.Context, pending []pendingBatch) error {
	var items []pgstore.ResultItem
	for _, p := range pending {
		items = append(items, p.items...)
	}

	ledgerRows, err := pgstore.FlattenResults(items)
	if err != nil {
		return fmt.Errorf("flatten result batch: %w", err)
	}

	if err := h.insertCH(ctx, ledgerRows); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		h.requeue(pending)
		return err
	}

	summary, err := h.pg.ApplyResultBatch(ctx, items)
	if err != nil {
		if h.metrics != nil {
			h.metrics.AttemptWriteError.WithLabelValues(pgstore.ClassifyWriteError(err)).Inc()
		}
		if !pgstore.IsTransient(err) {
			h.requeue(pending)
			return fmt.Errorf("postgres settle (structural, not retried): %w", err)
		}
		h.log.Warn("requeueing batch after transient postgres error", "size", len(pending), "err", err)
		h.requeue(pending)
		return nil
	}

	if h.metrics != nil {
		for _, p := range pending {
			for _, it := range p.items {
				for _, a := range it.Result.Attempts {
					h.metrics.AttemptWritten.WithLabelValues(a.Outcome.String()).Inc()
				}
			}
		}
		if summary.Transitions > 0 {
			h.metrics.KeysStatusTransition.WithLabelValues("active", "broken_hnp").Add(float64(summary.Transitions))
		}
	}
	for _, p := range pending {
		if err := p.delivery.Ack(); err != nil {
			h.log.Error("ack failed", "err", err)
		}
	}
	return nil
}

func (h *Handler) insertCH(ctx context.Context, rows []attemptrow.Row) error {
	if len(rows) == 0 {
		return nil
	}
	backoff := chInsertInitialBackoff
	for attempt := 0; ; attempt++ {
		err := h.ch.InsertAttempts(ctx, rows)
		if err == nil {
			return nil
		}
		if h.metrics != nil {
			h.metrics.CHWriteError.WithLabelValues(chstore.ClassifyWriteError(err)).Inc()
		}
		if !chstore.IsTransient(err) {
			return fmt.Errorf("clickhouse insert (structural, not retried): %w", err)
		}
		if attempt >= chInsertMaxRetries {
			return fmt.Errorf("clickhouse insert failed after %d retries: %w", attempt+1, err)
		}
		h.log.Warn("clickhouse insert transient error, backing off",
			"attempt", attempt+1, "backoff", backoff, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > chInsertMaxBackoff {
			backoff = chInsertMaxBackoff
		}
	}
}

func (h *Handler) requeue(pending []pendingBatch) {
	for _, p := range pending {
		if nerr := p.delivery.Nack(true); nerr != nil {
			h.log.Error("nack failed", "err", nerr)
		}
	}
}

type droppedResult struct {
	jobID     string
	reason    string
	errText   string
	recovery  bool
	pubkey    []byte
	curve     v1.Curve
	algo      v1.Algo
	recovered []byte
	rawB64    string
}

func decode(body []byte) (items []pgstore.ResultItem, dropped []droppedResult, err error) {
	var b v1.AttackJobResultBatch
	if uerr := proto.Unmarshal(body, &b); uerr != nil {
		return nil, nil, permanent("unmarshal", fmt.Errorf("unmarshal attack job result batch: %w", uerr))
	}
	if len(b.Results) == 0 {
		return nil, nil, permanent("empty_batch", fmt.Errorf("attack job result batch carries no results"))
	}
	items = make([]pgstore.ResultItem, 0, len(b.Results))
	for _, r := range b.Results {
		v, verr := validate.AttackJobResult(r)
		if verr != nil {
			dropped = append(dropped, newDroppedResult(r, verr))
			continue
		}
		items = append(items, pgstore.ResultItem{JobID: v.JobID, Result: r})
	}
	if len(items) == 0 {
		return nil, dropped, permanent("invalid", fmt.Errorf("attack job result batch has %d results, all invalid", len(b.Results)))
	}
	return items, dropped, nil
}

func formatJobID(b []byte) string {
	if u, err := uuid.FromBytes(b); err == nil {
		return u.String()
	}
	return fmt.Sprintf("%x", b)
}

func newDroppedResult(r *v1.AttackJobResult, verr error) droppedResult {
	d := droppedResult{jobID: formatJobID(r.GetJobId()), reason: "invalid", errText: verr.Error(), recovery: hasSuccessAttempt(r)}
	var ve *validate.Error
	if errors.As(verr, &ve) {
		d.reason = ve.Reason
	}
	if d.recovery {
		d.pubkey = r.GetPubkey()
		d.curve = r.GetCurve()
		d.algo = r.GetAlgo()
		d.recovered = firstRecoveredKey(r)
		if raw, merr := proto.Marshal(r); merr == nil {
			d.rawB64 = base64.StdEncoding.EncodeToString(raw)
		}
	}
	return d
}

func hasSuccessAttempt(r *v1.AttackJobResult) bool {
	for _, a := range r.Attempts {
		if a.Outcome == v1.Outcome_OUTCOME_SUCCESS {
			return true
		}
	}
	return false
}

func firstRecoveredKey(r *v1.AttackJobResult) []byte {
	for _, a := range r.Attempts {
		if a.Outcome == v1.Outcome_OUTCOME_SUCCESS {
			return a.GetRecoveredPrivateKey()
		}
	}
	return nil
}

func (h *Handler) reportDropped(dropped []droppedResult) {
	inner := 0
	for _, d := range dropped {
		if !d.recovery {
			inner++
			continue
		}
		if h.metrics != nil {
			h.metrics.RecoveryDropped.WithLabelValues(d.reason).Inc()
		}
		h.log.Error("RECOVERY dropped at validation — a genuine recovery may be lost; redeploy workers and re-attack the axis",
			"reason", d.reason,
			"job_id", d.jobID,
			"pubkey", fmt.Sprintf("%x", d.pubkey),
			"curve", d.curve.String(),
			"algo", d.algo.String(),
			"recovered_private_key", fmt.Sprintf("%x", d.recovered),
			"validation_err", d.errText,
			"raw_message_b64", d.rawB64,
		)
	}
	if inner > 0 {
		if h.metrics != nil {
			h.metrics.ResultPoison.WithLabelValues("inner_invalid").Add(float64(inner))
		}
		h.log.Error("dropping invalid inner results in batch", "count", inner)
	}
}
