use extractor_ratelimit::shared::MetricsSink;
use prometheus::{IntCounter, IntGauge, Opts, Registry};

pub struct Metrics {
    pub precompile_verify_failed_total: IntCounter,
    pub precompile_invalid_total: IntCounter,
    pub shared_pot_degraded: IntGauge,
    pub shared_pot_store_errors_total: IntCounter,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Result<Self, prometheus::Error> {
        let precompile_verify_failed_total = IntCounter::with_opts(Opts::new(
            "solana_extractor_precompile_verify_failed_total",
            "Ed25519 precompile entries that resolved but failed the EdDSA verify.",
        ))?;
        registry.register(Box::new(precompile_verify_failed_total.clone()))?;

        let precompile_invalid_total = IntCounter::with_opts(Opts::new(
            "solana_extractor_precompile_invalid_total",
            "Ed25519 precompile entries skipped because their offsets did not \
             resolve (out of range / missing instruction / truncated); expected \
             background from SIMD-0159 committed-but-failed precompiles.",
        ))?;
        registry.register(Box::new(precompile_invalid_total.clone()))?;

        let shared_pot_degraded = IntGauge::with_opts(Opts::new(
            "solana_extractor_shared_pot_degraded",
            "1 while the shared-pot Redis is unreachable/unseeded (fail-closed ⇒ paused, \
             fail-open ⇒ uncapped), else 0.",
        ))?;
        registry.register(Box::new(shared_pot_degraded.clone()))?;

        let shared_pot_store_errors_total = IntCounter::with_opts(Opts::new(
            "solana_extractor_shared_pot_store_errors_total",
            "Shared-pot store errors observed (transient + fatal).",
        ))?;
        registry.register(Box::new(shared_pot_store_errors_total.clone()))?;

        Ok(Self {
            precompile_verify_failed_total,
            precompile_invalid_total,
            shared_pot_degraded,
            shared_pot_store_errors_total,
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
        metrics.precompile_verify_failed_total.inc();
        metrics.precompile_invalid_total.inc();
        let families = registry.gather();
        assert_eq!(families.len(), 4);
        assert_eq!(metrics.precompile_verify_failed_total.get(), 1);
        assert_eq!(metrics.precompile_invalid_total.get(), 1);
    }
}
