package worker

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	BundleIngested           *prometheus.CounterVec
	SignatureIngested        *prometheus.CounterVec
	KEqualsDRecovered        prometheus.Counter
	NonceIsHashRecovered     prometheus.Counter
	KEqualsQxRecovered       prometheus.Counter
	KEqualsQyRecovered       prometheus.Counter
	SmallNonceRecovered      prometheus.Counter
	SmallPrivatekeyRecovered prometheus.Counter
	KeysStatusTransition     *prometheus.CounterVec
	PGTxDuration             prometheus.Histogram
	ReuseComponentSkipped    *prometheus.CounterVec
	ReuseDeadlock            prometheus.Counter
	IngestPath               *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		BundleIngested: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_bundle_ingested_total",
				Help: "Bundles handled by the ingest worker, by source.",
			},
			[]string{"source"},
		),
		SignatureIngested: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_signature_ingested_total",
				Help: "Signatures handled by the ingest worker, by source, curve, algo.",
			},
			[]string{"source", "curve", "algo"},
		),
		KEqualsDRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_k_equals_d_recovered_total",
			Help: "Single-signature k==d (r==Q.x) private-key recoveries at ingest (probe-independent).",
		}),
		NonceIsHashRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_nonce_is_hash_recovered_total",
			Help: "Single-signature k==h (nonce==message digest) private-key recoveries at ingest.",
		}),
		KEqualsQxRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_k_equals_qx_recovered_total",
			Help: "Single-signature k==qx (nonce==pubkey x-coordinate) private-key recoveries at ingest.",
		}),
		KEqualsQyRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_k_equals_qy_recovered_total",
			Help: "Single-signature k==qy (nonce==pubkey y-coordinate) private-key recoveries at ingest.",
		}),
		SmallNonceRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_small_nonce_recovered_total",
			Help: "Single-signature small-nonce (k < 2^max-bits) private-key recoveries at ingest.",
		}),
		SmallPrivatekeyRecovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_small_privatekey_recovered_total",
			Help: "Small-private-key (min(d, order−d) < 2^max-bits) recoveries at ingest, via pubkey Bloom probe.",
		}),
		KeysStatusTransition: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_keys_status_transition_total",
				Help: "bn.keys.status transitions actually applied, by from/to.",
			},
			[]string{"from", "to"},
		),
		PGTxDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "bn_pg_tx_duration_seconds",
			Help:    "PostgreSQL ingest transaction latency.",
			Buckets: prometheus.ExponentialBuckets(0.001, 4, 8),
		}),
		ReuseComponentSkipped: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_reuse_component_skipped_total",
				Help: "Oversized cyclic reuse components the recovery worker skipped (seedless-cycle stage only), by curve.",
			},
			[]string{"curve"},
		),
		ReuseDeadlock: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_reuse_deadlock_total",
			Help: "Reuse-drain components that 40P01-deadlocked against a peer drainer and were left pending for retry (steady-state ~0; a sustained rise means the canonical cross-writer insert-order guarantee regressed).",
		}),
		IngestPath: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_ingest_path_total",
				Help: "Ingest bundles by path: fast (one-shot CTE) vs slow (full transaction).",
			},
			[]string{"path"},
		),
	}
	reg.MustRegister(
		m.BundleIngested,
		m.SignatureIngested,
		m.KEqualsDRecovered,
		m.NonceIsHashRecovered,
		m.KEqualsQxRecovered,
		m.KEqualsQyRecovered,
		m.SmallNonceRecovered,
		m.SmallPrivatekeyRecovered,
		m.KeysStatusTransition,
		m.PGTxDuration,
		m.ReuseComponentSkipped,
		m.ReuseDeadlock,
		m.IngestPath,
	)
	return m
}
