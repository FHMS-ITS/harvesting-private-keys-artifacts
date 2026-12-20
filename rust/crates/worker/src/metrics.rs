use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use hnp::{BiasPosition, BiasType};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use tokio::net::TcpListener;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OutcomeLabels {
    pub curve: String,
    pub algo: String,
    pub bias_class: String,
    pub reduction: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AttemptLabels {
    pub curve: String,
    pub algo: String,
    pub bias_class: String,
    pub reduction: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct InvalidReasonLabel {
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SourceLabel {
    pub source: String,
}

pub struct Metrics {
    pub registry: Registry,
    pub attempt_duration: Family<AttemptLabels, Histogram>,
    pub attempt_outcome: Family<OutcomeLabels, Counter>,
    pub reductions: Family<OutcomeLabels, Counter>,
    pub reductions_by_source: Family<SourceLabel, Counter>,
    pub job_inflight: Gauge,
    pub undecodable_dropped: Counter,
    pub invalid_job_dropped: Family<InvalidReasonLabel, Counter>,
    pub batch_jobs: Histogram,
    pub batch_tail_dropped: Counter,
}

impl Metrics {
    pub fn new(binary: &str, version: &str, instance: &str) -> Arc<Self> {
        let mut root = Registry::default();
        let sub = root.sub_registry_with_labels(
            [
                ("binary".into(), binary.to_string().into()),
                ("version".into(), version.to_string().into()),
                ("instance".into(), instance.to_string().into()),
            ]
            .into_iter(),
        );

        let attempt_duration = Family::<AttemptLabels, Histogram>::new_with_constructor(|| {
            Histogram::new(exponential_buckets(0.1, 4.0, 9))
        });
        sub.register(
            "bn_attempt_duration_seconds",
            "Reduction wall time per attempt, by curve/algo/bias_class/reduction.",
            attempt_duration.clone(),
        );

        let attempt_outcome = Family::<OutcomeLabels, Counter>::default();
        sub.register(
            "bn_attempt_outcome",
            "Attempts by outcome, labelled by curve/algo/bias_class/reduction/outcome.",
            attempt_outcome.clone(),
        );

        let reductions = Family::<OutcomeLabels, Counter>::default();
        sub.register(
            "bn_reductions",
            "Lattice reductions run (windows_tried per attempt), same labels as bn_attempt_outcome.",
            reductions.clone(),
        );

        let reductions_by_source = Family::<SourceLabel, Counter>::default();
        sub.register(
            "bn_reductions_by_source",
            "Lattice reductions run, split by job source only (Lab-screen work mix).",
            reductions_by_source.clone(),
        );

        let job_inflight = Gauge::default();
        sub.register(
            "bn_job_inflight",
            "Number of attack jobs currently being processed by this worker.",
            job_inflight.clone(),
        );

        let undecodable_dropped = Counter::default();
        sub.register(
            "bn_worker_undecodable_dropped",
            "Undecodable AttackJob deliveries dropped (unattributable poison).",
            undecodable_dropped.clone(),
        );

        let invalid_job_dropped = Family::<InvalidReasonLabel, Counter>::default();
        sub.register(
            "bn_worker_invalid_job_dropped",
            "Decoded AttackJob deliveries dropped on required-field validation, by reason.",
            invalid_job_dropped.clone(),
        );

        let batch_jobs = Histogram::new(exponential_buckets(1.0, 2.0, 7));
        sub.register(
            "bn_worker_batch_jobs",
            "Jobs bundled per consumed AttackJobBatch delivery.",
            batch_jobs.clone(),
        );

        let batch_tail_dropped = Counter::default();
        sub.register(
            "bn_worker_batch_tail_dropped",
            "Not-run tail jobs dropped after a batch hit the per-delivery dispatch deadline.",
            batch_tail_dropped.clone(),
        );

        Arc::new(Self {
            registry: root,
            attempt_duration,
            attempt_outcome,
            reductions,
            reductions_by_source,
            job_inflight,
            undecodable_dropped,
            invalid_job_dropped,
            batch_jobs,
            batch_tail_dropped,
        })
    }

    pub fn record_undecodable_dropped(&self) {
        self.undecodable_dropped.inc();
    }

    pub fn record_invalid_job_dropped(&self, reason: &str) {
        self.invalid_job_dropped
            .get_or_create(&InvalidReasonLabel {
                reason: reason.into(),
            })
            .inc();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_attempt(
        &self,
        curve: &str,
        algo: &str,
        bias_class: &str,
        reduction: &str,
        outcome: &str,
        source: &str,
        reductions: u64,
    ) {
        let labels = OutcomeLabels {
            curve: curve.into(),
            algo: algo.into(),
            bias_class: bias_class.into(),
            reduction: reduction.into(),
            outcome: outcome.into(),
        };
        self.attempt_outcome.get_or_create(&labels).inc();
        self.reductions.get_or_create(&labels).inc_by(reductions);
        self.reductions_by_source
            .get_or_create(&SourceLabel {
                source: source.into(),
            })
            .inc_by(reductions);
    }

    pub fn observe_batch_jobs(&self, n: usize) {
        self.batch_jobs.observe(n as f64);
    }

    pub fn record_batch_tail_dropped(&self, n: u64) {
        self.batch_tail_dropped.inc_by(n);
    }

    pub fn observe_attempt_duration(
        &self,
        curve: &str,
        algo: &str,
        bias_class: &str,
        reduction: &str,
        seconds: f64,
    ) {
        self.attempt_duration
            .get_or_create(&AttemptLabels {
                curve: curve.into(),
                algo: algo.into(),
                bias_class: bias_class.into(),
                reduction: reduction.into(),
            })
            .observe(seconds);
    }
}

pub fn classify_bias(t: BiasType, p: BiasPosition) -> &'static str {
    match (t, p) {
        (BiasType::Zero, BiasPosition::Prefix) => "zero_prefix",
        (BiasType::Zero, BiasPosition::Suffix) => "zero_suffix",
        (BiasType::Common, BiasPosition::Prefix) => "common_prefix",
        (BiasType::Common, BiasPosition::Suffix) => "common_suffix",
        (BiasType::Zero, BiasPosition::Offset(_)) => "zero_offset",
        (BiasType::Common, BiasPosition::Offset(_)) => "common_offset",
    }
}

pub fn curve_label(c: biased_nonces_schemas::biased_nonces::v1::Curve) -> &'static str {
    use biased_nonces_schemas::biased_nonces::v1::Curve as C;
    match c {
        C::Secp256k1 => "CURVE_SECP256K1",
        C::Secp256r1 => "CURVE_SECP256R1",
        C::Secp384r1 => "CURVE_SECP384R1",
        C::Secp521r1 => "CURVE_SECP521R1",
        C::Brainpoolp256r1 => "CURVE_BRAINPOOLP256R1",
        C::Brainpoolp384r1 => "CURVE_BRAINPOOLP384R1",
        C::Brainpoolp512r1 => "CURVE_BRAINPOOLP512R1",
        C::Edwards25519 => "CURVE_EDWARDS25519",
        C::Edwards448 => "CURVE_EDWARDS448",
        C::Unspecified => "CURVE_UNSPECIFIED",
    }
}

pub fn algo_label(a: biased_nonces_schemas::biased_nonces::v1::Algo) -> &'static str {
    use biased_nonces_schemas::biased_nonces::v1::Algo as A;
    match a {
        A::Ecdsa => "ALGO_ECDSA",
        A::Schnorr => "ALGO_SCHNORR",
        A::Eddsa => "ALGO_EDDSA",
        A::Unspecified => "ALGO_UNSPECIFIED",
    }
}

pub fn outcome_label(o: biased_nonces_schemas::biased_nonces::v1::Outcome) -> &'static str {
    use biased_nonces_schemas::biased_nonces::v1::Outcome as O;
    match o {
        O::Success => "OUTCOME_SUCCESS",
        O::Failure => "OUTCOME_FAILURE",
        O::Error => "OUTCOME_ERROR",
        O::Unspecified => "OUTCOME_UNSPECIFIED",
    }
}

pub async fn serve(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(addr).await?;
    eprintln!("info: metrics listener started on {addr}");
    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let metrics = metrics.clone();
                async move { Ok::<_, Infallible>(handle(req, metrics)) }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await
            {
                eprintln!("warn: metrics connection: {e}");
            }
        });
    }
}

fn handle(req: Request<Incoming>, metrics: Arc<Metrics>) -> Response<Full<Bytes>> {
    if req.uri().path() != "/metrics" {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found\n")))
            .expect("static response always builds");
    }
    let mut buf = String::new();
    if let Err(e) = encode(&mut buf, &metrics.registry) {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(format!("encode: {e}"))))
            .expect("static response always builds");
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(
            "content-type",
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )
        .body(Full::new(Bytes::from(buf)))
        .expect("response with valid body always builds")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::{BiasPosition, BiasType};

    #[test]
    fn metric_inventory() {
        let m = Metrics::new("attack-worker", "v0", "host-1");
        m.record_attempt(
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "zero_prefix",
            "flatter",
            "OUTCOME_SUCCESS",
            "bitcoin",
            3,
        );
        m.observe_attempt_duration(
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "zero_prefix",
            "flatter",
            0.1,
        );
        m.job_inflight.set(0);
        m.record_undecodable_dropped();
        m.record_invalid_job_dropped("unspecified_curve");
        m.observe_batch_jobs(4);
        m.record_batch_tail_dropped(2);

        let mut buf = String::new();
        encode(&mut buf, &m.registry).unwrap();

        for name in [
            "bn_attempt_duration_seconds",
            "bn_attempt_outcome_total",
            "bn_reductions_total",
            "bn_reductions_by_source_total",
            "bn_job_inflight",
            "bn_worker_undecodable_dropped_total",
            "bn_worker_invalid_job_dropped_total",
            "bn_worker_batch_jobs",
            "bn_worker_batch_tail_dropped_total",
        ] {
            assert!(buf.contains(name), "scrape missing {name}:\n{buf}");
        }

        for doubled in [
            "bn_attempt_outcome_total_total",
            "bn_reductions_total_total",
            "bn_reductions_by_source_total_total",
        ] {
            assert!(
                !buf.contains(doubled),
                "counter registered with a redundant _total suffix:\n{buf}"
            );
        }

        for forbidden in ["pubkey", "attack_params_id", "signature_count"] {
            assert!(
                !buf.contains(forbidden),
                "forbidden label {forbidden} appears in scrape:\n{buf}"
            );
        }

        for label in [
            "binary=\"attack-worker\"",
            "version=\"v0\"",
            "instance=\"host-1\"",
        ] {
            assert!(buf.contains(label), "process label {label} missing:\n{buf}");
        }
    }

    #[test]
    fn record_attempt_counts_reductions_by_window_count() {
        let m = Metrics::new("attack-worker", "v0", "host-1");
        let labels = OutcomeLabels {
            curve: "CURVE_SECP256K1".into(),
            algo: "ALGO_ECDSA".into(),
            bias_class: "zero_prefix".into(),
            reduction: "flatter".into(),
            outcome: "OUTCOME_FAILURE".into(),
        };
        m.record_attempt(
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "zero_prefix",
            "flatter",
            "OUTCOME_FAILURE",
            "bitcoin",
            5,
        );
        m.record_attempt(
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "zero_prefix",
            "flatter",
            "OUTCOME_FAILURE",
            "ethereum",
            3,
        );
        assert_eq!(
            m.attempt_outcome.get_or_create(&labels).get(),
            2,
            "two attempts recorded"
        );
        assert_eq!(
            m.reductions.get_or_create(&labels).get(),
            8,
            "reductions accumulate the window counts (5 + 3)"
        );
        let btc = m
            .reductions_by_source
            .get_or_create(&SourceLabel {
                source: "bitcoin".into(),
            })
            .get();
        let eth = m
            .reductions_by_source
            .get_or_create(&SourceLabel {
                source: "ethereum".into(),
            })
            .get();
        assert_eq!(btc, 5, "bitcoin reductions == its window count");
        assert_eq!(eth, 3, "ethereum reductions == its window count");
        assert_eq!(
            btc + eth,
            8,
            "per-source reductions reconcile with the total"
        );
    }

    #[test]
    fn classify_bias_covers_documented_set() {
        assert_eq!(
            classify_bias(BiasType::Zero, BiasPosition::Prefix),
            "zero_prefix"
        );
        assert_eq!(
            classify_bias(BiasType::Zero, BiasPosition::Suffix),
            "zero_suffix"
        );
        assert_eq!(
            classify_bias(BiasType::Common, BiasPosition::Prefix),
            "common_prefix"
        );
        assert_eq!(
            classify_bias(BiasType::Common, BiasPosition::Suffix),
            "common_suffix"
        );
    }
}
