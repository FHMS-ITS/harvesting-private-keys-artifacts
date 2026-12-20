#[cfg(feature = "metrics")]
mod server {
    use std::convert::Infallible;

    use http_body_util::Full;
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use prometheus::{Encoder, Registry, TextEncoder};
    use tokio::net::TcpListener;

    pub async fn serve(listener: TcpListener, registry: Registry) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let io = TokioIo::new(stream);
            let registry = registry.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let registry = registry.clone();
                    async move { Ok::<_, Infallible>(handle(&req, &registry)) }
                });
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await
                {
                    tracing::warn!(error = %e, "metrics connection error");
                }
            });
        }
    }

    fn handle(req: &Request<Incoming>, registry: &Registry) -> Response<Full<Bytes>> {
        if req.uri().path() != "/metrics" {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found\n")))
                .expect("static response always builds");
        }
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        if let Err(e) = encoder.encode(&registry.gather(), &mut buf) {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from(format!("encode: {e}\n"))))
                .expect("error response always builds");
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(hyper::header::CONTENT_TYPE, encoder.format_type())
            .body(Full::new(Bytes::from(buf)))
            .expect("response with valid body always builds")
    }
}

#[cfg(feature = "metrics")]
pub use server::serve;

#[cfg(feature = "metrics")]
pub fn depth_bucket(depth: u64) -> &'static str {
    match depth {
        0..=1 => "1",
        2..=4 => "2-4",
        5..=16 => "5-16",
        17..=64 => "17-64",
        65..=256 => "65-256",
        _ => "deep",
    }
}

#[cfg(feature = "metrics")]
pub struct ProgressGauges {
    pub processed_height: prometheus::IntGauge,
    pub chain_tip_height: prometheus::IntGauge,
}

#[cfg(feature = "metrics")]
impl ProgressGauges {
    pub fn new(registry: &prometheus::Registry, chain: &str) -> Result<Self, prometheus::Error> {
        use prometheus::{IntGauge, Opts};
        let processed_height = IntGauge::with_opts(
            Opts::new(
                "extractor_processed_height",
                "Highest block height handed to the submit pool (bitcoin/ethereum) or server-acked \
                 watermark slot (cardano); chain-native unit, chain in the `chain` label.",
            )
            .const_label("chain", chain),
        )?;
        let chain_tip_height = IntGauge::with_opts(
            Opts::new(
                "extractor_chain_tip_height",
                "Current chain tip height (bitcoin/ethereum) or slot (cardano) observed by this \
                 extractor; chain_tip_height - processed_height is how far behind the tip it is.",
            )
            .const_label("chain", chain),
        )?;
        registry.register(Box::new(processed_height.clone()))?;
        registry.register(Box::new(chain_tip_height.clone()))?;
        Ok(Self {
            processed_height,
            chain_tip_height,
        })
    }
}

#[cfg(feature = "pot-sink")]
pub struct SharedPotSink {
    degraded: prometheus::IntGauge,
    store_errors: prometheus::IntCounter,
}

#[cfg(feature = "pot-sink")]
impl SharedPotSink {
    pub fn new(degraded: prometheus::IntGauge, store_errors: prometheus::IntCounter) -> Self {
        Self {
            degraded,
            store_errors,
        }
    }
}

#[cfg(feature = "pot-sink")]
impl extractor_ratelimit::shared::MetricsSink for SharedPotSink {
    fn set_degraded(&self, degraded: bool) {
        self.degraded.set(degraded as i64);
    }
    fn inc_store_errors(&self) {
        self.store_errors.inc();
    }
}

#[cfg(all(test, feature = "metrics"))]
mod metrics_tests {
    use super::*;
    use prometheus::{IntCounter, Opts, Registry};
    use tokio::net::TcpListener;

    #[test]
    fn progress_gauges_register_with_chain_label_and_roundtrip() {
        let registry = Registry::new();
        let g = ProgressGauges::new(&registry, "bitcoin").expect("register");
        g.processed_height.set(987_654);
        g.chain_tip_height.set(987_789);

        let families = registry.gather();
        assert_eq!(families.len(), 2, "exactly the two sync gauges");
        let names: Vec<&str> = families.iter().map(|f| f.get_name()).collect();
        assert!(
            names.contains(&"extractor_processed_height"),
            "names: {names:?}"
        );
        assert!(
            names.contains(&"extractor_chain_tip_height"),
            "names: {names:?}"
        );
        for fam in &families {
            for m in fam.get_metric() {
                let labels: Vec<&str> = m.get_label().iter().map(|l| l.get_name()).collect();
                assert!(
                    labels.contains(&"chain"),
                    "missing chain label on {}",
                    fam.get_name()
                );
            }
        }
        assert_eq!(g.processed_height.get(), 987_654);
        assert_eq!(g.chain_tip_height.get(), 987_789);
    }

    #[test]
    fn depth_bucket_partitions_low_cardinality_buckets() {
        assert_eq!(depth_bucket(0), "1");
        assert_eq!(depth_bucket(1), "1");
        assert_eq!(depth_bucket(2), "2-4");
        assert_eq!(depth_bucket(4), "2-4");
        assert_eq!(depth_bucket(5), "5-16");
        assert_eq!(depth_bucket(257), "deep");
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to metrics listener");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn serve_exposes_registry_at_metrics_and_404s_others() {
        let registry = Registry::new();
        let counter =
            IntCounter::with_opts(Opts::new("common_test_total", "test counter")).expect("counter");
        registry
            .register(Box::new(counter.clone()))
            .expect("register");
        counter.inc_by(7);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(serve(listener, registry));

        let metrics_resp = http_get(addr, "/metrics").await;
        assert!(
            metrics_resp.starts_with("HTTP/1.1 200"),
            "expected 200 on /metrics, got:\n{metrics_resp}"
        );
        assert!(
            metrics_resp.contains("common_test_total 7"),
            "scrape missing our counter value:\n{metrics_resp}"
        );

        let other_resp = http_get(addr, "/not-metrics").await;
        assert!(
            other_resp.starts_with("HTTP/1.1 404"),
            "expected 404 on a non-metrics path, got:\n{other_resp}"
        );
    }
}

#[cfg(all(test, feature = "pot-sink"))]
mod pot_sink_tests {
    use super::*;
    use extractor_ratelimit::shared::MetricsSink;
    use prometheus::{IntCounter, IntGauge, Opts};

    #[test]
    fn shared_pot_sink_mirrors_callbacks_onto_prometheus_handles() {
        let degraded =
            IntGauge::with_opts(Opts::new("common_test_degraded", "degraded")).expect("gauge");
        let store_errors =
            IntCounter::with_opts(Opts::new("common_test_store_errors_total", "errors"))
                .expect("counter");
        let sink = SharedPotSink::new(degraded.clone(), store_errors.clone());

        sink.set_degraded(true);
        assert_eq!(degraded.get(), 1);
        sink.set_degraded(false);
        assert_eq!(degraded.get(), 0);

        sink.inc_store_errors();
        sink.inc_store_errors();
        assert_eq!(store_errors.get(), 2);
    }
}
