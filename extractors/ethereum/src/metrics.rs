use extractor_ratelimit::shared::MetricsSink;
use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry};

pub struct Metrics {
    pub skipped_total: IntCounterVec,
    pub mismatch_total: IntCounterVec,
    pub extracted_total: IntCounterVec,
    pub reorg_events_total: IntCounterVec,
    pub bundles_submitted_total: IntCounter,
    pub shared_pot_degraded: IntGauge,
    pub shared_pot_store_errors_total: IntCounter,
    pub progress: extractor_common::metrics::ProgressGauges,
}

impl Metrics {
    pub fn new(registry: &Registry, chain: &str) -> Result<Self, prometheus::Error> {
        let skipped_total = IntCounterVec::new(
            Opts::new(
                "ethereum_extractor_skipped_total",
                "Items skipped at extraction time, by reason (no_signature, auth_no_signature, auth_bad_parity, auth_unrecoverable, unsupported_envelope) — fail-soft skips of tolerated wild data, never a halt.",
            )
            .const_label("chain", chain),
            &["reason"],
        )?;
        let mismatch_total = IntCounterVec::new(
            Opts::new(
                "ethereum_extractor_mismatch_total",
                "Address-derivation verification failures — either an extractor bug or RPC corruption.",
            )
            .const_label("chain", chain),
            &["kind"],
        )?;
        let extracted_total = IntCounterVec::new(
            Opts::new(
                "ethereum_extractor_extracted_total",
                "Signatures extracted and submitted to bn api.",
            )
            .const_label("chain", chain),
            &["kind"],
        )?;
        let reorg_events_total = IntCounterVec::new(
            Opts::new(
                "ethereum_extractor_reorg_events_total",
                "Ring-buffer divergence events triggering re-extraction.",
            )
            .const_label("chain", chain),
            &["depth_bucket"],
        )?;
        let bundles_submitted_total = IntCounter::with_opts(
            Opts::new(
                "ethereum_extractor_bundles_submitted_total",
                "Per-pubkey Bundles submitted to bn api (one pubkey each); rate() is keys/s.",
            )
            .const_label("chain", chain),
        )?;
        let shared_pot_degraded = IntGauge::with_opts(
            Opts::new(
                "ethereum_extractor_shared_pot_degraded",
                "1 while the shared-pot Redis is unreachable/unseeded (fail-closed ⇒ paused, \
                 fail-open ⇒ uncapped), else 0.",
            )
            .const_label("chain", chain),
        )?;
        let shared_pot_store_errors_total = IntCounter::with_opts(
            Opts::new(
                "ethereum_extractor_shared_pot_store_errors_total",
                "Shared-pot store errors observed (transient + fatal).",
            )
            .const_label("chain", chain),
        )?;

        registry.register(Box::new(skipped_total.clone()))?;
        registry.register(Box::new(mismatch_total.clone()))?;
        registry.register(Box::new(extracted_total.clone()))?;
        registry.register(Box::new(reorg_events_total.clone()))?;
        registry.register(Box::new(bundles_submitted_total.clone()))?;
        registry.register(Box::new(shared_pot_degraded.clone()))?;
        registry.register(Box::new(shared_pot_store_errors_total.clone()))?;

        let progress = extractor_common::metrics::ProgressGauges::new(registry, chain)?;

        Ok(Self {
            skipped_total,
            mismatch_total,
            extracted_total,
            reorg_events_total,
            bundles_submitted_total,
            shared_pot_degraded,
            shared_pot_store_errors_total,
            progress,
        })
    }

    pub fn shared_pot_sink(&self) -> Box<dyn MetricsSink> {
        Box::new(extractor_common::metrics::SharedPotSink::new(
            self.shared_pot_degraded.clone(),
            self.shared_pot_store_errors_total.clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_register_without_collision() {
        let registry = Registry::new();
        let metrics = Metrics::new(&registry, "ethereum").expect("register");
        metrics
            .skipped_total
            .with_label_values(&["no_signature"])
            .inc();
        metrics
            .mismatch_total
            .with_label_values(&["outer_tx"])
            .inc();
        metrics
            .extracted_total
            .with_label_values(&["outer_tx"])
            .inc();
        metrics
            .reorg_events_total
            .with_label_values(&["shallow"])
            .inc();
        metrics.bundles_submitted_total.inc_by(3);
        metrics.progress.processed_height.set(100);
        metrics.progress.chain_tip_height.set(101);
        let families = registry.gather();
        assert_eq!(families.len(), 9);
        for fam in families {
            for m in fam.get_metric() {
                let labels: Vec<&str> = m.get_label().iter().map(|l| l.get_name()).collect();
                assert!(
                    labels.contains(&"chain"),
                    "missing chain label on {}",
                    fam.get_name()
                );
            }
        }
        assert_eq!(metrics.bundles_submitted_total.get(), 3);
    }
}
