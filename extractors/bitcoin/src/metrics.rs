use extractor_ratelimit::shared::MetricsSink;
use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry};

pub struct Metrics {
    pub blocks_processed_total: IntCounter,
    pub signatures_submitted_total: IntCounter,
    pub bundles_submitted_total: IntCounter,
    pub reorg_events_total: IntCounterVec,
    pub orphans_total: IntCounterVec,
    pub shared_pot_degraded: IntGauge,
    pub shared_pot_store_errors_total: IntCounter,
    pub progress: extractor_common::metrics::ProgressGauges,
}

impl Metrics {
    pub fn new(registry: &Registry, chain: &str) -> Result<Self, prometheus::Error> {
        let blocks_processed_total = IntCounter::with_opts(
            Opts::new(
                "bitcoin_extractor_blocks_processed_total",
                "Canonical blocks extracted and submitted; rate() is blocks/s.",
            )
            .const_label("chain", chain),
        )?;
        let signatures_submitted_total = IntCounter::with_opts(
            Opts::new(
                "bitcoin_extractor_signatures_submitted_total",
                "Signatures attributed to a pubkey and submitted to bn api; rate() is sigs/s.",
            )
            .const_label("chain", chain),
        )?;
        let bundles_submitted_total = IntCounter::with_opts(
            Opts::new(
                "bitcoin_extractor_bundles_submitted_total",
                "Per-pubkey Bundles submitted to bn api (one pubkey each); rate() is keys/s.",
            )
            .const_label("chain", chain),
        )?;
        let reorg_events_total = IntCounterVec::new(
            Opts::new(
                "bitcoin_extractor_reorg_events_total",
                "Ring-buffer divergence events triggering additive re-extraction.",
            )
            .const_label("chain", chain),
            &["depth_bucket"],
        )?;
        let orphans_total = IntCounterVec::new(
            Opts::new(
                "bitcoin_extractor_orphans_total",
                "Signed inputs that could not be attributed to a pubkey, by reason.",
            )
            .const_label("chain", chain),
            &["reason"],
        )?;

        let shared_pot_degraded = IntGauge::with_opts(
            Opts::new(
                "bitcoin_extractor_shared_pot_degraded",
                "1 while the shared-pot Redis is unreachable/unseeded (fail-closed ⇒ paused, \
                 fail-open ⇒ uncapped), else 0.",
            )
            .const_label("chain", chain),
        )?;
        let shared_pot_store_errors_total = IntCounter::with_opts(
            Opts::new(
                "bitcoin_extractor_shared_pot_store_errors_total",
                "Shared-pot store errors observed (transient + fatal).",
            )
            .const_label("chain", chain),
        )?;

        registry.register(Box::new(blocks_processed_total.clone()))?;
        registry.register(Box::new(signatures_submitted_total.clone()))?;
        registry.register(Box::new(bundles_submitted_total.clone()))?;
        registry.register(Box::new(reorg_events_total.clone()))?;
        registry.register(Box::new(orphans_total.clone()))?;
        registry.register(Box::new(shared_pot_degraded.clone()))?;
        registry.register(Box::new(shared_pot_store_errors_total.clone()))?;

        let progress = extractor_common::metrics::ProgressGauges::new(registry, chain)?;

        Ok(Self {
            blocks_processed_total,
            signatures_submitted_total,
            bundles_submitted_total,
            reorg_events_total,
            orphans_total,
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
        let metrics = Metrics::new(&registry, "bitcoin").expect("register");
        metrics.blocks_processed_total.inc();
        metrics.signatures_submitted_total.inc_by(2);
        metrics.bundles_submitted_total.inc_by(3);
        metrics.reorg_events_total.with_label_values(&["1"]).inc();
        metrics
            .orphans_total
            .with_label_values(&["no_candidate_verified"])
            .inc();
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
