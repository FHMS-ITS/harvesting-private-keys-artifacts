use extractor_ratelimit::shared::MetricsSink;
use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry};

pub struct Metrics {
    pub blocks_decoded_total: IntCounter,
    pub sigs_extracted_total: IntCounterVec,
    pub bundles_submitted_total: IntCounter,
    pub shared_pot_degraded: IntGauge,
    pub shared_pot_store_errors_total: IntCounter,
    pub progress: extractor_common::metrics::ProgressGauges,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Result<Self, prometheus::Error> {
        let blocks_decoded_total = IntCounter::with_opts(Opts::new(
            "cardano_extractor_blocks_decoded_total",
            "Blocks successfully decoded and extracted.",
        ))?;
        registry.register(Box::new(blocks_decoded_total.clone()))?;

        let sigs_extracted_total = IntCounterVec::new(
            Opts::new(
                "cardano_extractor_sigs_extracted_total",
                "Verified Ed25519 signatures extracted (pre per-key cap), by source population.",
            ),
            &["kind"],
        )?;
        registry.register(Box::new(sigs_extracted_total.clone()))?;

        let bundles_submitted_total = IntCounter::with_opts(Opts::new(
            "cardano_extractor_bundles_submitted_total",
            "Per-pubkey Bundles submitted to bn api (one pubkey each); rate() is keys/s.",
        ))?;
        registry.register(Box::new(bundles_submitted_total.clone()))?;

        let shared_pot_degraded = IntGauge::with_opts(Opts::new(
            "cardano_extractor_shared_pot_degraded",
            "1 while the shared-pot Redis is unreachable/unseeded (fail-closed ⇒ paused, \
             fail-open ⇒ uncapped), else 0.",
        ))?;
        registry.register(Box::new(shared_pot_degraded.clone()))?;

        let shared_pot_store_errors_total = IntCounter::with_opts(Opts::new(
            "cardano_extractor_shared_pot_store_errors_total",
            "Shared-pot store errors observed (transient + fatal).",
        ))?;
        registry.register(Box::new(shared_pot_store_errors_total.clone()))?;

        let progress = extractor_common::metrics::ProgressGauges::new(registry, "cardano")?;

        Ok(Self {
            blocks_decoded_total,
            sigs_extracted_total,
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
        let metrics = Metrics::new(&registry).expect("register");
        metrics.blocks_decoded_total.inc();
        metrics
            .sigs_extracted_total
            .with_label_values(&["tx_vkey"])
            .inc();
        metrics.bundles_submitted_total.inc_by(3);
        metrics.progress.processed_height.set(100);
        metrics.progress.chain_tip_height.set(101);
        assert_eq!(registry.gather().len(), 7);
        assert_eq!(metrics.blocks_decoded_total.get(), 1);
        assert_eq!(
            metrics
                .sigs_extracted_total
                .with_label_values(&["tx_vkey"])
                .get(),
            1
        );
        assert_eq!(metrics.bundles_submitted_total.get(), 3);
    }
}
