use anyhow::{anyhow, Context, Result};
use extractor_ratelimit::shared::{RealTimer, RedisStore, SharedPacer};
use extractor_ratelimit::Pacer;
use prometheus::IntCounter;
use rayon::prelude::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Runtime;
use tonic::transport::{Channel, Endpoint};
use tonic::Code;
use tracing::warn;

use crate::classify::SigAlgo;
use crate::skip_set::{identity_hash, SkipSet};
use crate::submit_sink::{SubmitOutcome, SubmitSink};
use crate::types::SigRecord;

mod proto {
    tonic::include_proto!("biased_nonces.v1");
}

use proto::ingest_service_client::IngestServiceClient;
use proto::{Bundle, Signature, SubmitRequest};

const CURVE_SECP256K1: i32 = 1;
const ALGO_ECDSA: i32 = 1;
const ALGO_SCHNORR: i32 = 2;

const MAX_SUBMIT_ATTEMPTS: u32 = 8;
const SUBMIT_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);
const SUBMIT_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);

fn submit_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(20);
    let secs = SUBMIT_RETRY_BASE_DELAY
        .as_secs()
        .saturating_mul(1u64 << shift)
        .min(SUBMIT_RETRY_MAX_DELAY.as_secs());
    Duration::from_secs(secs)
}

enum SubmitError {
    Transient(anyhow::Error),
    Terminal(anyhow::Error),
}

fn is_transient_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        Code::Unavailable
            | Code::Unknown
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
    )
}

fn retry_submit<T>(
    mut op: impl FnMut() -> std::result::Result<T, SubmitError>,
    backoff: impl Fn(u32) -> Duration,
    max_attempts: u32,
    label: &str,
) -> Result<T> {
    let mut attempt = 1u32;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(SubmitError::Terminal(e)) => return Err(e),
            Err(SubmitError::Transient(e)) => {
                if attempt >= max_attempts {
                    return Err(e.context(format!(
                        "{label}: transient submit failure persisted after {attempt} attempts"
                    )));
                }
                let delay = backoff(attempt);
                warn!(
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    error = %e,
                    "transient {label} — retrying",
                );
                std::thread::sleep(delay);
                attempt += 1;
            }
        }
    }
}

#[derive(Default)]
pub struct SubmitStats {
    pub skipped: AtomicU64,
    pub emitted: AtomicU64,
}

pub struct GrpcSink {
    runtime: Arc<Runtime>,
    client: IngestServiceClient<Channel>,
    source: String,
    skip_set: Option<Arc<SkipSet>>,
    stats: Arc<SubmitStats>,
    bundles_submitted: IntCounter,
    limiter: Option<Arc<Mutex<Pacer>>>,
    shared_pot: Option<SharedPacer<RedisStore, RealTimer>>,
}

impl GrpcSink {
    pub fn connect(
        endpoint: &str,
        source: &str,
        connect_timeout: Duration,
        skip_set: Option<Arc<SkipSet>>,
        stats: Arc<SubmitStats>,
        bundles_submitted: IntCounter,
    ) -> Result<Self> {
        if source.is_empty() {
            anyhow::bail!("grpc_sink: source must be set (e.g. --source bitcoin)");
        }
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .context("build tokio runtime for grpc sink")?,
        );
        let ep: Endpoint = Endpoint::from_shared(endpoint.to_string())
            .with_context(|| format!("invalid endpoint {endpoint:?}"))?
            .connect_timeout(connect_timeout)
            .tcp_keepalive(Some(Duration::from_secs(60)))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(60));
        let channel = runtime
            .block_on(async { ep.connect().await })
            .with_context(|| format!("connect to ingest API at {endpoint:?}"))?;
        let client = IngestServiceClient::new(channel);
        Ok(Self {
            runtime,
            client,
            source: source.to_string(),
            skip_set,
            stats,
            bundles_submitted,
            limiter: None,
            shared_pot: None,
        })
    }

    pub fn set_rate_limit(&mut self, limiter: Arc<Mutex<Pacer>>) {
        self.limiter = Some(limiter);
    }

    pub fn set_shared_pot(&mut self, pacer: SharedPacer<RedisStore, RealTimer>) {
        self.shared_pot = Some(pacer);
    }

    fn submit_block_inner(
        &mut self,
        height: u32,
        sigs: &[SigRecord],
        deadline: Duration,
    ) -> Result<SubmitOutcome> {
        let filtered = match self.skip_set.as_ref() {
            Some(set) => {
                let (kept, skipped) = drop_already_ingested(sigs, set)?;
                self.stats
                    .skipped
                    .fetch_add(skipped as u64, Ordering::Relaxed);
                Some(kept)
            }
            None => None,
        };
        let sigs: &[SigRecord] = filtered.as_deref().unwrap_or(sigs);
        self.stats
            .emitted
            .fetch_add(sigs.len() as u64, Ordering::Relaxed);

        if sigs.is_empty() {
            return Ok(SubmitOutcome {
                bundles: 0,
                accepted: 0,
                rejected: 0,
            });
        }
        let bundles = group_into_bundles(sigs, &self.source);
        let n_bundles = bundles.len();

        if let Some(p) = self.limiter.as_ref() {
            p.lock()
                .unwrap_or_else(|e| e.into_inner())
                .pace(n_bundles as u64);
        }
        if let Some(sp) = self.shared_pot.as_mut() {
            sp.charge(n_bundles as u64)
                .map_err(|e| anyhow::anyhow!("shared pot: {e}"))?;
        }

        let requests: Vec<SubmitRequest> = bundles
            .into_iter()
            .map(|b| SubmitRequest {
                submission_id: format!("bitcoin-blk-{height:08}-{}", short_hash(&b.pubkey)),
                bundle: Some(b),
            })
            .collect();

        let outcome = retry_submit(
            || self.submit_stream_once(height, &requests, deadline, n_bundles),
            submit_backoff,
            MAX_SUBMIT_ATTEMPTS,
            &format!("submit block {height}"),
        )?;
        self.bundles_submitted.inc_by(outcome.bundles);
        Ok(outcome)
    }

    fn submit_stream_once(
        &self,
        height: u32,
        requests: &[SubmitRequest],
        deadline: Duration,
        n_bundles: usize,
    ) -> std::result::Result<SubmitOutcome, SubmitError> {
        let mut client = self.client.clone();
        let requests = requests.to_vec();
        let result = self.runtime.block_on(async move {
            let stream = tonic::Request::new(tokio_stream::iter(requests));
            tokio::time::timeout(deadline, client.submit_stream(stream)).await
        });
        let resp = match result {
            Err(_elapsed) => {
                return Err(SubmitError::Transient(anyhow!(
                    "submit deadline {deadline:?} exceeded for block {height}"
                )))
            }
            Ok(Err(status)) => {
                let msg = anyhow!("submit_stream block {height}: {status}");
                return Err(if is_transient_status(&status) {
                    SubmitError::Transient(msg)
                } else {
                    SubmitError::Terminal(msg)
                });
            }
            Ok(Ok(resp)) => resp,
        };
        let body = resp.into_inner();
        if body.rejected_count > 0 {
            return Err(SubmitError::Terminal(anyhow!(
                "block {height}: server rejected {} of {} bundles ({})",
                body.rejected_count,
                n_bundles,
                body.error_message,
            )));
        }
        Ok(SubmitOutcome {
            bundles: n_bundles as u64,
            accepted: body.accepted_count,
            rejected: body.rejected_count,
        })
    }
}

impl SubmitSink for GrpcSink {
    fn submit_block(
        &mut self,
        height: u32,
        sigs: &[SigRecord],
        deadline: Duration,
    ) -> Result<SubmitOutcome> {
        self.submit_block_inner(height, sigs, deadline)
    }
}

fn drop_already_ingested(sigs: &[SigRecord], set: &SkipSet) -> Result<(Vec<SigRecord>, usize)> {
    let kept: Vec<SigRecord> = sigs
        .par_iter()
        .map(|s| -> Result<Option<SigRecord>> {
            let id = identity_hash(s.q.as_ref(), s.r.as_ref(), s.h.as_ref())
                .context("skip-set identity for attributed signature")?;
            Ok(if set.contains(&id) {
                None
            } else {
                Some(s.clone())
            })
        })
        .collect::<Result<Vec<Option<SigRecord>>>>()?
        .into_iter()
        .flatten()
        .collect();
    let skipped = sigs.len() - kept.len();
    Ok((kept, skipped))
}

fn group_into_bundles(sigs: &[SigRecord], source: &str) -> Vec<Bundle> {
    let mut by_key: HashMap<(i32, Vec<u8>), Vec<Signature>> = HashMap::new();
    for s in sigs {
        let algo = match s.algo {
            SigAlgo::Schnorr => ALGO_SCHNORR,
            SigAlgo::Ecdsa => ALGO_ECDSA,
        };
        let mut sig_meta: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        sig_meta.insert("txid".to_string(), hex::encode(s.tx.as_ref()));
        sig_meta.insert("blk".to_string(), s.blk.to_string());
        sig_meta.insert("sp".to_string(), s.sp.to_string());
        sig_meta.insert("ht".to_string(), s.ht.to_string());

        by_key
            .entry((algo, s.q.as_ref().to_vec()))
            .or_default()
            .push(Signature {
                msg_hash: s.h.as_ref().to_vec(),
                r: s.r.as_ref().to_vec(),
                s: s.s.as_ref().to_vec(),
                metadata: sig_meta.into_iter().collect(),
                eddsa_nonce_hash: Default::default(),
            });
    }
    by_key
        .into_iter()
        .map(|((algo, pubkey), signatures)| Bundle {
            pubkey,
            curve: CURVE_SECP256K1,
            algo,
            source: source.to_string(),
            pubkey_metadata: HashMap::new(),
            signatures,
        })
        .collect()
}

fn short_hash(bytes: &[u8]) -> String {
    let take = bytes.len().min(6);
    hex::encode(&bytes[..take])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_bytes::ByteBuf;
    use std::cell::Cell;

    #[test]
    fn retry_submit_retries_transient_then_succeeds() {
        let calls = Cell::new(0u32);
        let out = retry_submit(
            || {
                let n = calls.get() + 1;
                calls.set(n);
                if n < 3 {
                    Err(SubmitError::Transient(anyhow::anyhow!(
                        "submit deadline 60s exceeded (attempt {n})"
                    )))
                } else {
                    Ok(n)
                }
            },
            |_| Duration::ZERO,
            8,
            "submit block 650974",
        )
        .expect("should succeed once the transient stall clears");
        assert_eq!(out, 3);
        assert_eq!(calls.get(), 3, "should retry twice before succeeding");
    }

    #[test]
    fn retry_submit_gives_up_loud_after_budget() {
        let calls = Cell::new(0u32);
        let err = retry_submit::<()>(
            || {
                calls.set(calls.get() + 1);
                Err(SubmitError::Transient(anyhow::anyhow!(
                    "bn-api unreachable"
                )))
            },
            |_| Duration::ZERO,
            5,
            "submit block 650974",
        )
        .expect_err("a sustained outage must surface, not loop forever");
        assert_eq!(calls.get(), 5, "should attempt exactly max_attempts times");
        assert!(
            err.to_string().contains("after 5 attempts"),
            "give-up error must report the attempt count; got: {err}"
        );
    }

    #[test]
    fn retry_submit_does_not_retry_terminal() {
        let calls = Cell::new(0u32);
        let err = retry_submit::<()>(
            || {
                calls.set(calls.get() + 1);
                Err(SubmitError::Terminal(anyhow::anyhow!(
                    "server rejected 3 of 10 bundles"
                )))
            },
            |_| Duration::ZERO,
            8,
            "submit block 650974",
        )
        .expect_err("a terminal rejection must propagate");
        assert_eq!(calls.get(), 1, "a terminal error must not be retried");
        assert!(
            err.to_string().contains("rejected"),
            "terminal error must propagate its message; got: {err}"
        );
    }

    #[test]
    fn transient_vs_terminal_grpc_status_classification() {
        use tonic::{Code, Status};
        for code in [
            Code::Unavailable,
            Code::Unknown,
            Code::DeadlineExceeded,
            Code::ResourceExhausted,
            Code::Aborted,
        ] {
            assert!(
                is_transient_status(&Status::new(code, "x")),
                "{code:?} must be transient"
            );
        }
        for code in [
            Code::InvalidArgument,
            Code::NotFound,
            Code::Unauthenticated,
            Code::PermissionDenied,
            Code::FailedPrecondition,
        ] {
            assert!(
                !is_transient_status(&Status::new(code, "x")),
                "{code:?} must be terminal"
            );
        }
    }

    fn sig(q: &[u8], algo: SigAlgo, r: u8, s_val: u8) -> SigRecord {
        SigRecord {
            q: ByteBuf::from(q.to_vec()),
            algo,
            h: ByteBuf::from(vec![1u8; 32]),
            r: ByteBuf::from(vec![r; 32]),
            s: ByteBuf::from(vec![s_val; 32]),
            tx: ByteBuf::from(vec![0u8; 32]),
            blk: 100,
            t: 1,
            sp: 13,
            ht: 1,
        }
    }

    #[test]
    fn groups_by_pubkey_and_algo() {
        let q1 = vec![0x02u8; 33];
        let q2 = vec![0x03u8; 33];
        let qs = vec![0x99u8; 32];
        let sigs = vec![
            sig(&q1, SigAlgo::Ecdsa, 1, 1),
            sig(&q1, SigAlgo::Ecdsa, 2, 2),
            sig(&q2, SigAlgo::Ecdsa, 3, 3),
            sig(&qs, SigAlgo::Schnorr, 4, 4),
        ];
        let bundles = group_into_bundles(&sigs, "bitcoin");
        assert_eq!(bundles.len(), 3, "got bundles: {bundles:?}");

        let mut by_alg_pub: HashMap<(i32, Vec<u8>), usize> = HashMap::new();
        for b in &bundles {
            by_alg_pub.insert((b.algo, b.pubkey.clone()), b.signatures.len());
        }
        assert_eq!(by_alg_pub.get(&(ALGO_ECDSA, q1.clone())), Some(&2));
        assert_eq!(by_alg_pub.get(&(ALGO_ECDSA, q2.clone())), Some(&1));
        assert_eq!(by_alg_pub.get(&(ALGO_SCHNORR, qs.clone())), Some(&1));

        for b in &bundles {
            assert_eq!(b.curve, CURVE_SECP256K1);
            assert_eq!(b.source, "bitcoin");
            for s in &b.signatures {
                assert!(s.metadata.contains_key("txid"));
                assert!(s.metadata.contains_key("blk"));
            }
        }
    }

    #[test]
    fn empty_input_yields_no_bundles() {
        let bundles = group_into_bundles(&[], "bitcoin");
        assert!(bundles.is_empty());
    }

    use crate::skip_set::{identity_hash, write_set_file, SkipSet};

    fn load_set(ids: &[[u8; 16]]) -> (tempfile::TempDir, SkipSet) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.skipset");
        write_set_file(&path, ids).unwrap();
        let set = SkipSet::load(&path).unwrap();
        (dir, set)
    }

    #[test]
    fn drops_only_already_ingested_signatures() {
        let q = vec![0x02u8; 33];
        let a = sig(&q, SigAlgo::Ecdsa, 0x01, 0x01);
        let b = sig(&q, SigAlgo::Ecdsa, 0x02, 0x02);
        let a_id = identity_hash(a.q.as_ref(), a.r.as_ref(), a.h.as_ref()).unwrap();
        let (_dir, set) = load_set(&[a_id]);

        let (kept, skipped) = drop_already_ingested(&[a.clone(), b.clone()], &set).unwrap();
        assert_eq!(skipped, 1, "A was already ingested");
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept[0].r.as_ref(),
            b.r.as_ref(),
            "B (not in set) must be the kept sig"
        );
    }

    #[test]
    fn empty_set_keeps_everything() {
        let (_dir, set) = load_set(&[]);
        let a = sig(&[0x02u8; 33], SigAlgo::Ecdsa, 0x01, 0x01);
        let b = sig(&[0x03u8; 33], SigAlgo::Ecdsa, 0x02, 0x02);
        let (kept, skipped) = drop_already_ingested(&[a, b], &set).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(kept.len(), 2);
    }
}
