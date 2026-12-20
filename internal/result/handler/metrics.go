package handler

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	AttemptWritten       *prometheus.CounterVec
	KeysStatusTransition *prometheus.CounterVec
	ResultPoison         *prometheus.CounterVec
	RecoveryDropped      *prometheus.CounterVec
	AttemptWriteError    *prometheus.CounterVec
	CHWriteError         *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		AttemptWritten: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_attempt_written_total",
				Help: "Attempts settled to the ClickHouse ledger, by outcome.",
			},
			[]string{"outcome"},
		),
		KeysStatusTransition: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_keys_status_transition_total",
				Help: "bn.keys.status transitions actually applied, by from/to.",
			},
			[]string{"from", "to"},
		),
		ResultPoison: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_result_poison_total",
				Help: "AttackJobResult messages dropped as poison, by reason class.",
			},
			[]string{"reason"},
		),
		RecoveryDropped: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_recovery_dropped_total",
				Help: "ALERT: SUCCESS (recovery) results dropped at validation, by offending field. " +
					"Should be ~0 with healthy workers; a non-zero rate means a worker skew is losing recoveries.",
			},
			[]string{"reason"},
		),
		AttemptWriteError: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_attempts_write_error_total",
				Help: "Postgres break-settle (bn.keys + bn.key_break_class) failures, by reason class.",
			},
			[]string{"reason"},
		),
		CHWriteError: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_ch_write_error_total",
				Help: "ClickHouse attempts-ledger insert failures, by reason class " +
					"(context_canceled, transient, structural).",
			},
			[]string{"reason"},
		),
	}
	reg.MustRegister(m.AttemptWritten, m.KeysStatusTransition, m.ResultPoison,
		m.RecoveryDropped, m.AttemptWriteError, m.CHWriteError)
	return m
}
