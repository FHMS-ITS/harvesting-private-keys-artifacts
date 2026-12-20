use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use biased_nonces_schemas::biased_nonces::v1 as pb;
use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use futures_util::StreamExt;
use lapin::options::{
    BasicAckOptions, BasicConsumeOptions, BasicNackOptions, BasicPublishOptions, BasicQosOptions,
    QueueDeclareOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel, Connection, ConnectionProperties, Consumer};
use num_bigint::BigUint;
use prost::Message;
use tokio::signal::unix::{signal, SignalKind};

use crate::dispatch::{
    curve_from_proto, eddsa_curve_from_proto, error_job_result, run_job, EddsaFetchedSig,
    FetchedSig, JobInput, Resolved, ResolvedCurve,
};
use crate::metrics::{algo_label, classify_bias, curve_label, outcome_label, Metrics};
use crate::params::params_row;

pub const POOLED_SENTINEL: &str = "@pooled";

pub const SCHEDULED_BASE: &str = "attack.scheduled";
pub const RESULT_BASE: &str = "attack.result";

pub fn shard_queue(base: &str, i: u16) -> String {
    if i == 0 {
        base.to_string()
    } else {
        format!("{base}.{i}")
    }
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn owned_shard(instance_key: &str, shards: u16) -> u16 {
    (fnv1a_64(instance_key.as_bytes()) % u64::from(shards)) as u16
}

pub struct RoundRobin {
    base: String,
    n: u16,
    i: u16,
}

impl RoundRobin {
    pub fn new(base: &str, n: u16, seed: u16) -> Self {
        Self {
            base: base.to_string(),
            n,
            i: seed % n,
        }
    }

    pub fn next_queue(&mut self) -> String {
        let q = shard_queue(&self.base, self.i);
        self.i = (self.i + 1) % self.n;
        q
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub struct WorkerConfig {
    pub amqp_url: String,
    pub transient_backoff: Duration,
    pub dispatch_timeout: Duration,
    pub prefetch: u16,
    pub shards: u16,
}

#[derive(Debug)]
pub enum ProcessError {
    Undecodable(String),
    Invalid {
        reason: &'static str,
        message: String,
    },
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessError::Undecodable(m) => write!(f, "undecodable job: {m}"),
            ProcessError::Invalid { reason, message } => {
                write!(f, "invalid job ({reason}): {message}")
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsumeOutcome {
    Handled,
    StreamEnded,
    DispatchTimedOut,
}

pub struct Prepared {
    pub job: pb::AttackJob,
    pub input: JobInput,
    pub resolved: Vec<(pb::AttackParam, Resolved)>,
}

pub fn decode_batch(body: &[u8]) -> Result<pb::AttackJobBatch, ProcessError> {
    let batch = pb::AttackJobBatch::decode(body)
        .map_err(|e| ProcessError::Undecodable(format!("decode AttackJobBatch: {e}")))?;
    if batch.jobs.is_empty() {
        return Err(ProcessError::Invalid {
            reason: "empty_batch",
            message: "AttackJobBatch carries no jobs".into(),
        });
    }
    Ok(batch)
}

pub fn prepare_job(job: pb::AttackJob) -> Result<Prepared, ProcessError> {
    let resolved_curve = validate_job(&job)
        .map_err(|(reason, message)| ProcessError::Invalid { reason, message })?;
    let input = match resolved_curve {
        ResolvedCurve::Weierstrass(curve) => JobInput::Weierstrass {
            curve,
            sigs: decode_embedded_sigs(&job, curve)
                .map_err(|(reason, message)| ProcessError::Invalid { reason, message })?,
        },
        ResolvedCurve::Eddsa(curve) => JobInput::Eddsa {
            curve,
            sigs: decode_embedded_sigs_eddsa(&job, curve)
                .map_err(|(reason, message)| ProcessError::Invalid { reason, message })?,
        },
    };

    let mut resolved = Vec::with_capacity(job.params.len());
    for param in &job.params {
        match resolve_param(param) {
            Ok(row) => resolved.push((param.clone(), Resolved::Params(row))),
            Err(msg) => resolved.push((param.clone(), Resolved::Failed(msg))),
        }
    }

    Ok(Prepared {
        job,
        input,
        resolved,
    })
}

fn resolve_param(param: &pb::AttackParam) -> Result<crate::params::ParamsRow, String> {
    let reduction_params: serde_json::Value = serde_json::from_str(&param.reduction_params)
        .map_err(|e| format!("reduction_params is not valid JSON: {e}"))?;
    params_row(
        param.bias_type as i16,
        param.bias_position as i16,
        param.bias_size,
        param.signature_count,
        param.reduction.clone(),
        reduction_params,
        param.eliminate_alpha,
    )
}

pub fn decode_embedded_sigs(
    job: &pb::AttackJob,
    curve: Curve,
) -> Result<Vec<FetchedSig>, (&'static str, String)> {
    if job.signatures.is_empty() {
        return Err((
            "empty_signatures",
            "embedded signatures array is empty".into(),
        ));
    }
    let field_bytes = curve.field_bytes();
    let mut sigs = Vec::with_capacity(job.signatures.len());
    for (i, sig) in job.signatures.iter().enumerate() {
        let r = decode_field(&sig.r, field_bytes, i, "r")?;
        let s = decode_field(&sig.s, field_bytes, i, "s")?;
        let msg_hash = decode_field(&sig.msg_hash, field_bytes, i, "msg_hash")?;
        sigs.push(FetchedSig { r, s, msg_hash });
    }
    Ok(sigs)
}

fn decode_field(
    bytes: &[u8],
    field_bytes: usize,
    index: usize,
    name: &str,
) -> Result<BigUint, (&'static str, String)> {
    if bytes.is_empty() {
        return Err((
            "malformed_signature",
            format!("embedded signature {index}: empty {name}"),
        ));
    }
    if bytes.len() > field_bytes {
        return Err((
            "malformed_signature",
            format!(
                "embedded signature {index}: {name} is {} bytes, exceeds the {field_bytes}-byte field width",
                bytes.len()
            ),
        ));
    }
    Ok(BigUint::from_bytes_be(bytes))
}

pub fn decode_embedded_sigs_eddsa(
    job: &pb::AttackJob,
    curve: EddsaCurve,
) -> Result<Vec<EddsaFetchedSig>, (&'static str, String)> {
    if job.signatures.is_empty() {
        return Err((
            "empty_signatures",
            "embedded signatures array is empty".into(),
        ));
    }
    let width = curve.encoding_len();
    let mut sigs = Vec::with_capacity(job.signatures.len());
    for (i, sig) in job.signatures.iter().enumerate() {
        let e = decode_field(&sig.msg_hash, width, i, "msg_hash")?;
        let s = decode_field(&sig.s, width, i, "s")?;
        let r_enc = decode_point_bytes(&sig.r, width, i)?;
        sigs.push(EddsaFetchedSig { r_enc, e, s });
    }
    Ok(sigs)
}

fn decode_point_bytes(
    bytes: &[u8],
    width: usize,
    index: usize,
) -> Result<Vec<u8>, (&'static str, String)> {
    if bytes.len() != width {
        return Err((
            "malformed_signature",
            format!(
                "embedded signature {index}: r (R_enc) is {} bytes, expected exactly {width}",
                bytes.len()
            ),
        ));
    }
    Ok(bytes.to_vec())
}

fn validate_job(job: &pb::AttackJob) -> Result<ResolvedCurve, (&'static str, String)> {
    if job.pubkey.is_empty() {
        return Err(("empty_pubkey", "empty pubkey".into()));
    }
    if job.params.is_empty() {
        return Err(("no_params", "no attack params".into()));
    }
    if job.signatures.is_empty() {
        return Err((
            "empty_signatures",
            "AttackJob carries no embedded signatures".into(),
        ));
    }
    for p in &job.params {
        if p.bias_type() == pb::BiasType::Unspecified {
            return Err((
                "bad_param",
                "a bundled AttackParam has an unspecified bias_type".into(),
            ));
        }
        if p.bias_position != 1 && p.bias_position != 2 && p.bias_position <= 1000 {
            return Err((
                "bad_param",
                format!(
                    "AttackParam bias_position {} is not prefix/suffix/offset",
                    p.bias_position
                ),
            ));
        }
        if p.bias_size <= 0 || p.signature_count <= 0 {
            return Err((
                "bad_param",
                format!(
                    "AttackParam has non-positive bias_size {} / signature_count {}",
                    p.bias_size, p.signature_count
                ),
            ));
        }
        if p.reduction.is_empty() {
            return Err(("bad_param", "AttackParam has an empty reduction".into()));
        }
        if p.window_offsets.is_empty() {
            return Err((
                "no_windows",
                "AttackParam has an empty window_offsets plan".into(),
            ));
        }
        if p.window_offsets.len() != p.window_ingest_offsets.len() {
            return Err((
                "window_mismatch",
                format!(
                    "AttackParam window_offsets ({}) and window_ingest_offsets ({}) differ in length",
                    p.window_offsets.len(),
                    p.window_ingest_offsets.len()
                ),
            ));
        }
        let n = p.signature_count as usize;
        for &off in &p.window_offsets {
            if off as usize + n > job.signatures.len() {
                return Err((
                    "bad_window",
                    format!(
                        "window [{off}..{}) exceeds the {} embedded signatures",
                        off as usize + n,
                        job.signatures.len()
                    ),
                ));
            }
        }
    }
    if job.source.is_empty() {
        return Err(("bad_source", "AttackJob.source is empty".into()));
    }
    match (job.algo(), job.curve()) {
        (pb::Algo::Unspecified, _) => Err(("unspecified_algo", "unspecified algo".into())),
        (_, pb::Curve::Unspecified) => Err(("unspecified_curve", "unspecified curve".into())),
        (pb::Algo::Ecdsa | pb::Algo::Schnorr, _) => curve_from_proto(job.curve())
            .map(ResolvedCurve::Weierstrass)
            .ok_or((
                "algo_curve_mismatch",
                format!(
                    "algo {:?} requires a Weierstrass curve, got {:?}",
                    job.algo(),
                    job.curve()
                ),
            )),
        (pb::Algo::Eddsa, _) => eddsa_curve_from_proto(job.curve())
            .map(ResolvedCurve::Eddsa)
            .ok_or((
                "algo_curve_mismatch",
                format!("EdDSA requires an Edwards curve, got {:?}", job.curve()),
            )),
    }
}

async fn run_prepared(
    prep: Prepared,
    remaining: Duration,
    dispatch_timeout: Duration,
    metrics: Option<&Metrics>,
) -> (pb::AttackJobResult, bool) {
    let Prepared {
        job,
        input,
        resolved,
    } = prep;
    let curve_lbl = curve_label(job.curve());
    let algo_lbl = algo_label(job.algo());
    let source_lbl = job.source.clone();
    let attempt_labels: Vec<Option<(&'static str, String)>> = resolved
        .iter()
        .map(|(_, res)| match res {
            Resolved::Params(row) => Some((
                classify_bias(row.bias.bias_type, row.bias.position),
                row.reduction.clone(),
            )),
            Resolved::Failed(_) => None,
        })
        .collect();
    let job_for_attribution = job.clone();
    let dispatch = tokio::task::spawn_blocking(move || run_job(&job, &input, &resolved));
    let (result, timed_out) = match run_with_timeout(remaining, dispatch).await {
        Ok(join) => (result_from_join(join, &job_for_attribution), false),
        Err(TimedOut) => (
            timeout_job_result(&job_for_attribution, dispatch_timeout),
            true,
        ),
    };
    if let Some(m) = metrics {
        record_attempt_metrics(
            m,
            curve_lbl,
            algo_lbl,
            &source_lbl,
            &result.attempts,
            &attempt_labels,
        );
    }
    (result, timed_out)
}

pub async fn consume_once(
    consumer: &mut Consumer,
    channel: &Channel,
    result_shards: &mut RoundRobin,
    backoff: Duration,
    dispatch_timeout: Duration,
    metrics: Option<Arc<Metrics>>,
) -> Result<ConsumeOutcome, lapin::Error> {
    let delivery = match consumer.next().await {
        Some(d) => d?,
        None => return Ok(ConsumeOutcome::StreamEnded),
    };

    if let Some(m) = metrics.as_deref() {
        m.job_inflight.inc();
    }
    let m_ref = metrics.as_deref();

    let batch = match decode_batch(&delivery.data) {
        Ok(b) => b,
        Err(ProcessError::Undecodable(msg)) => {
            eprintln!("error: dropping undecodable batch: {msg}");
            if let Some(m) = m_ref {
                m.record_undecodable_dropped();
            }
            delivery
                .nack(BasicNackOptions {
                    requeue: false,
                    ..Default::default()
                })
                .await?;
            if let Some(m) = m_ref {
                m.job_inflight.dec();
            }
            return Ok(ConsumeOutcome::Handled);
        }
        Err(ProcessError::Invalid { reason, message }) => {
            eprintln!("error: dropping invalid batch ({reason}): {message}");
            if let Some(m) = m_ref {
                m.record_invalid_job_dropped(reason);
            }
            delivery
                .nack(BasicNackOptions {
                    requeue: false,
                    ..Default::default()
                })
                .await?;
            if let Some(m) = m_ref {
                m.job_inflight.dec();
            }
            return Ok(ConsumeOutcome::Handled);
        }
    };

    if let Some(m) = m_ref {
        m.observe_batch_jobs(batch.jobs.len());
    }

    let mut prepared: Vec<Prepared> = Vec::with_capacity(batch.jobs.len());
    for job in batch.jobs {
        match prepare_job(job) {
            Ok(p) => prepared.push(p),
            Err(ProcessError::Undecodable(msg)) => {
                unreachable!("prepare_job never yields Undecodable, got: {msg}")
            }
            Err(ProcessError::Invalid { reason, message }) => {
                eprintln!("error: skipping invalid inner job ({reason}): {message}");
                if let Some(m) = m_ref {
                    m.record_invalid_job_dropped(reason);
                }
            }
        }
    }
    if prepared.is_empty() {
        delivery
            .nack(BasicNackOptions {
                requeue: false,
                ..Default::default()
            })
            .await?;
        if let Some(m) = m_ref {
            m.job_inflight.dec();
        }
        return Ok(ConsumeOutcome::Handled);
    }

    let deadline = Instant::now() + dispatch_timeout;
    let mut results: Vec<pb::AttackJobResult> = Vec::with_capacity(prepared.len());
    let mut dropped_tail: Vec<pb::AttackJob> = Vec::new();
    let mut timed_out = false;
    let mut iter = prepared.into_iter();
    #[allow(clippy::while_let_on_iterator)]
    while let Some(prep) = iter.next() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let (result, was_timeout) = run_prepared(prep, remaining, dispatch_timeout, m_ref).await;
        results.push(result);
        if was_timeout {
            dropped_tail.extend(iter.by_ref().map(|p| p.job));
            timed_out = true;
            break;
        }
    }

    if !dropped_tail.is_empty() {
        for job in &dropped_tail {
            eprintln!(
                "warn: dropping not-run batch job {} after the per-delivery dispatch deadline (re-derivable on the key's next crossing)",
                hex_job_id(&job.job_id)
            );
        }
        if let Some(m) = m_ref {
            m.record_batch_tail_dropped(dropped_tail.len() as u64);
        }
    }

    let batch_result = pb::AttackJobResultBatch { results };
    let bytes = batch_result.encode_to_vec();
    let result_queue = result_shards.next_queue();

    if timed_out {
        eprintln!(
            "error: dispatch exceeded the {}ms per-delivery deadline; publishing the batch's completed + OUTCOME_ERROR results, dropped {} not-run tail job(s), exiting to reap the orphaned reduction thread",
            dispatch_timeout.as_millis(),
            dropped_tail.len()
        );
        match publish_result(channel, &result_queue, &bytes).await {
            Ok(()) => {
                if let Err(e) = delivery.ack(BasicAckOptions::default()).await {
                    eprintln!("warn: ack of timed-out batch failed (broker will redeliver after consumer_timeout): {e}");
                }
            }
            Err(e) => {
                eprintln!("warn: publishing the timed-out batch result failed (broker will redeliver after consumer_timeout): {e}");
            }
        }
        if let Some(m) = m_ref {
            m.job_inflight.dec();
        }
        return Ok(ConsumeOutcome::DispatchTimedOut);
    }

    match publish_result(channel, &result_queue, &bytes).await {
        Ok(()) => delivery.ack(BasicAckOptions::default()).await?,
        Err(e) => {
            eprintln!("warn: requeueing after publish failure: {e}");
            tokio::time::sleep(backoff).await;
            delivery
                .nack(BasicNackOptions {
                    requeue: true,
                    ..Default::default()
                })
                .await?;
        }
    }
    if let Some(m) = m_ref {
        m.job_inflight.dec();
    }
    Ok(ConsumeOutcome::Handled)
}

#[derive(Debug, PartialEq, Eq)]
pub struct TimedOut;

async fn run_with_timeout<F>(timeout: Duration, fut: F) -> Result<F::Output, TimedOut>
where
    F: std::future::Future,
{
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| TimedOut)
}

fn timeout_job_result(job: &pb::AttackJob, timeout: Duration) -> pb::AttackJobResult {
    error_job_result(
        job,
        &format!("dispatch timed out after {}ms", timeout.as_millis()),
    )
}

fn result_from_join(
    join: Result<pb::AttackJobResult, tokio::task::JoinError>,
    job: &pb::AttackJob,
) -> pb::AttackJobResult {
    match join {
        Ok(result) => result,
        Err(join_err) => {
            eprintln!("error: dispatch panicked, recording OUTCOME_ERROR: {join_err}");
            error_job_result(job, &format!("dispatch panicked: {join_err}"))
        }
    }
}

fn hex_job_id(b: &[u8]) -> String {
    b.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn record_attempt_metrics(
    metrics: &Metrics,
    curve: &str,
    algo: &str,
    source: &str,
    attempts: &[pb::AttemptResult],
    attempt_labels: &[Option<(&'static str, String)>],
) {
    for (i, attempt) in attempts.iter().enumerate() {
        let Some(Some((bias_class, reduction))) = attempt_labels.get(i) else {
            continue;
        };
        let outcome = outcome_label(attempt.outcome());
        let reductions = attempt.windows_tried.max(0) as u64;
        metrics.record_attempt(
            curve, algo, bias_class, reduction, outcome, source, reductions,
        );
        let secs = attempt.wall_time_us as f64 / 1_000_000.0;
        metrics.observe_attempt_duration(curve, algo, bias_class, reduction, secs);
    }
}

pub async fn publish_result(
    channel: &Channel,
    queue: &str,
    body: &[u8],
) -> Result<(), lapin::Error> {
    channel
        .basic_publish(
            "",
            queue,
            BasicPublishOptions::default(),
            body,
            BasicProperties::default().with_delivery_mode(1),
        )
        .await?
        .await?;
    Ok(())
}

pub async fn declare_and_consume(
    channel: &Channel,
    prefetch: u16,
    shards: u16,
    owned: u16,
) -> Result<Consumer, lapin::Error> {
    channel
        .confirm_select(lapin::options::ConfirmSelectOptions::default())
        .await?;
    channel
        .basic_qos(prefetch, BasicQosOptions::default())
        .await?;
    let durable = QueueDeclareOptions {
        durable: true,
        ..Default::default()
    };
    let feed = shard_queue(SCHEDULED_BASE, owned);
    channel
        .queue_declare(&feed, durable, FieldTable::default())
        .await?;
    for i in 0..shards {
        channel
            .queue_declare(&shard_queue(RESULT_BASE, i), durable, FieldTable::default())
            .await?;
    }
    channel
        .basic_consume(
            &feed,
            &format!("attack-worker-{owned}"),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
}

pub async fn run(
    cfg: WorkerConfig,
    metrics: Option<Arc<Metrics>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = tokio::time::timeout(
        CONNECT_TIMEOUT,
        Connection::connect(&cfg.amqp_url, ConnectionProperties::default()),
    )
    .await
    .map_err(|_| format!("amqp connect timed out after {CONNECT_TIMEOUT:?}"))??;
    let channel = conn.create_channel().await?;
    let instance_key = format!(
        "{}:{}",
        std::env::var("HOSTNAME").unwrap_or_default(),
        std::process::id()
    );
    let owned = owned_shard(&instance_key, cfg.shards);
    let mut consumer = declare_and_consume(&channel, cfg.prefetch, cfg.shards, owned).await?;
    let mut result_shards = RoundRobin::new(RESULT_BASE, cfg.shards, 0);

    eprintln!(
        "info: attack worker consuming feed shard {owned}/{} of {SCHEDULED_BASE} (prefetch {})",
        cfg.shards, cfg.prefetch,
    );
    let mut sigterm =
        signal(SignalKind::terminate()).map_err(|e| format!("install SIGTERM handler: {e}"))?;
    let mut sigint =
        signal(SignalKind::interrupt()).map_err(|e| format!("install SIGINT handler: {e}"))?;
    loop {
        tokio::select! {
            biased;
            _ = sigterm.recv() => {
                eprintln!("info: SIGTERM received; stopping consume loop (in-flight job, if any, is redelivered)");
                break;
            }
            _ = sigint.recv() => {
                eprintln!("info: SIGINT received; stopping consume loop (in-flight job, if any, is redelivered)");
                break;
            }
            res = consume_once(
                &mut consumer,
                &channel,
                &mut result_shards,
                cfg.transient_backoff,
                cfg.dispatch_timeout,
                metrics.clone(),
            ) => {
                match res? {
                    ConsumeOutcome::Handled => {}
                    ConsumeOutcome::StreamEnded => break,
                    ConsumeOutcome::DispatchTimedOut => {
                        return Err(format!(
                            "dispatch exceeded the {}ms per-job timeout; exiting to reap the orphaned reduction thread (result already attributed)",
                            cfg.dispatch_timeout.as_millis()
                        )
                        .into());
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_queue_naming() {
        assert_eq!(shard_queue(SCHEDULED_BASE, 0), "attack.scheduled");
        assert_eq!(shard_queue(SCHEDULED_BASE, 1), "attack.scheduled.1");
        assert_eq!(shard_queue(SCHEDULED_BASE, 3), "attack.scheduled.3");
        assert_eq!(shard_queue(RESULT_BASE, 0), "attack.result");
        assert_eq!(shard_queue(RESULT_BASE, 2), "attack.result.2");
    }

    #[test]
    fn shard_names_match_go_golden() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../internal/schedqueue/testdata/shards.json"
        );
        let raw = std::fs::read_to_string(path).expect("read shared golden fixture");
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("parse golden fixture");
        let names = fixture["names"].as_array().expect("names array");
        assert!(!names.is_empty(), "golden fixture has no naming cases");
        for n in names {
            let base = n["base"].as_str().unwrap();
            let shard = n["shard"].as_u64().unwrap() as u16;
            let want = n["name"].as_str().unwrap();
            assert_eq!(
                shard_queue(base, shard),
                want,
                "golden name mismatch base={base} shard={shard}"
            );
        }
    }

    #[test]
    fn fnv1a_64_matches_canonical_vectors() {
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn owned_shard_is_deterministic_and_in_range() {
        for n in [1u16, 2, 4, 16, 64] {
            let a = owned_shard("host-xyz:12345", n);
            assert_eq!(
                a,
                owned_shard("host-xyz:12345", n),
                "must be deterministic (N={n})"
            );
            assert!(a < n, "owned_shard {a} out of range for N={n}");
        }
    }

    #[test]
    fn owned_shard_single_shard_is_zero() {
        assert_eq!(owned_shard("anything:1", 1), 0);
        assert_eq!(owned_shard(":4242", 1), 0);
    }

    #[test]
    fn owned_shard_spreads_the_fleet_across_all_shards() {
        let n = 16usize;
        let mut counts = [0u32; 16];
        for i in 0..1240u32 {
            let key = format!("worker-host-{}:{}", i % 8, 1000 + i);
            counts[owned_shard(&key, n as u16) as usize] += 1;
        }
        assert!(
            counts.iter().all(|&c| c > 0),
            "every shard must have >=1 worker (no stranded shard): {counts:?}"
        );
        assert!(
            counts.iter().all(|&c| (30..=140).contains(&c)),
            "shard load too skewed: {counts:?}"
        );
    }

    #[test]
    fn round_robin_spreads_wraps_and_seeds() {
        let mut rr = RoundRobin::new(SCHEDULED_BASE, 4, 0);
        let got: Vec<String> = (0..6).map(|_| rr.next_queue()).collect();
        assert_eq!(
            got,
            vec![
                "attack.scheduled",
                "attack.scheduled.1",
                "attack.scheduled.2",
                "attack.scheduled.3",
                "attack.scheduled",
                "attack.scheduled.1",
            ]
        );
        let mut seeded = RoundRobin::new(SCHEDULED_BASE, 4, 6);
        assert_eq!(seeded.next_queue(), "attack.scheduled.2");
        assert_eq!(seeded.next_queue(), "attack.scheduled.3");
        let mut single = RoundRobin::new(RESULT_BASE, 1, 0);
        assert_eq!(single.next_queue(), "attack.result");
        assert_eq!(single.next_queue(), "attack.result");
    }

    fn outcome_key(outcome: &str) -> crate::metrics::OutcomeLabels {
        crate::metrics::OutcomeLabels {
            curve: "CURVE_SECP256K1".into(),
            algo: "ALGO_ECDSA".into(),
            bias_class: "zero_prefix".into(),
            reduction: "flatter".into(),
            outcome: outcome.into(),
        }
    }

    #[test]
    fn record_attempt_metrics_attributes_windows_tried_to_reductions() {
        let m = Metrics::new("attack-worker", "v0", "host-1");
        let attempts = vec![pb::AttemptResult {
            outcome: pb::Outcome::Success as i32,
            wall_time_us: 1_000,
            windows_tried: 5,
            ..Default::default()
        }];
        let labels = vec![Some(("zero_prefix", "flatter".to_string()))];
        record_attempt_metrics(
            &m,
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "bitcoin",
            &attempts,
            &labels,
        );

        let key = outcome_key("OUTCOME_SUCCESS");
        assert_eq!(
            m.reductions.get_or_create(&key).get(),
            5,
            "windowed reductions == windows_tried"
        );
        assert_eq!(
            m.attempt_outcome.get_or_create(&key).get(),
            1,
            "the cell is one attempt regardless of windows tried"
        );
        assert_eq!(
            m.reductions_by_source
                .get_or_create(&crate::metrics::SourceLabel {
                    source: "bitcoin".into(),
                })
                .get(),
            5,
            "per-source reductions == windows_tried, attributed to the job source"
        );
    }

    #[test]
    fn record_attempt_metrics_counts_one_reduction_per_normal_attempt() {
        let m = Metrics::new("attack-worker", "v0", "host-1");
        let attempts = vec![pb::AttemptResult {
            outcome: pb::Outcome::Failure as i32,
            wall_time_us: 500,
            windows_tried: 1,
            ..Default::default()
        }];
        let labels = vec![Some(("zero_prefix", "flatter".to_string()))];
        record_attempt_metrics(
            &m,
            "CURVE_SECP256K1",
            "ALGO_ECDSA",
            "ethereum",
            &attempts,
            &labels,
        );

        let key = outcome_key("OUTCOME_FAILURE");
        assert_eq!(
            m.reductions.get_or_create(&key).get(),
            1,
            "a normal attempt is one reduction"
        );
        assert_eq!(m.attempt_outcome.get_or_create(&key).get(), 1);
    }

    fn valid_job() -> pb::AttackJob {
        pb::AttackJob {
            job_id: "j".into(),
            pubkey: vec![0x02; 33].into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Ecdsa as i32,
            params: vec![pb::AttackParam {
                bias_type: pb::BiasType::Zero as i32,
                bias_position: 1,
                bias_size: 8,
                signature_count: 2,
                normalized: false,
                reduction: "flatter".into(),
                reduction_params: "{}".into(),
                eliminate_alpha: true,
                centering: false,
                reconcile_orientation: true,
                window_offsets: vec![0],
                window_ingest_offsets: vec![0],
            }],
            source: "ethereum".into(),
            signatures: vec![
                pb::EmbeddedSig {
                    r: vec![0x11; 32].into(),
                    s: vec![0x22; 32].into(),
                    msg_hash: vec![0x33; 32].into(),
                },
                pb::EmbeddedSig {
                    r: vec![0x44; 32].into(),
                    s: vec![0x55; 32].into(),
                    msg_hash: vec![0x66; 32].into(),
                },
            ],
        }
    }

    #[test]
    fn decode_batch_roundtrips_valid_envelope() {
        let batch = pb::AttackJobBatch {
            jobs: vec![valid_job(), valid_job()],
        };
        let bytes = batch.encode_to_vec();
        let decoded = decode_batch(&bytes).expect("valid batch decodes");
        assert_eq!(decoded.jobs.len(), 2);
    }

    #[test]
    fn decode_batch_rejects_undecodable_envelope() {
        let err = decode_batch(&[0x0a, 0x05, 0x01]).expect_err("truncated envelope must fail");
        assert!(
            matches!(err, ProcessError::Undecodable(_)),
            "want Undecodable, got {err:?}"
        );
    }

    #[test]
    fn decode_batch_rejects_empty_batch() {
        let bytes = pb::AttackJobBatch { jobs: vec![] }.encode_to_vec();
        match decode_batch(&bytes).expect_err("empty batch must fail") {
            ProcessError::Invalid { reason, .. } => assert_eq!(reason, "empty_batch"),
            other => panic!("want Invalid(empty_batch), got {other:?}"),
        }
    }

    #[test]
    fn prepare_job_accepts_valid_and_rejects_invalid() {
        let prepared = prepare_job(valid_job()).expect("valid job prepares");
        assert_eq!(prepared.job.job_id, "j");
        assert_eq!(prepared.resolved.len(), 1);

        let mut bad = valid_job();
        bad.pubkey = vec![].into();
        match prepare_job(bad) {
            Err(ProcessError::Invalid { reason, .. }) => assert_eq!(reason, "empty_pubkey"),
            Err(other) => panic!("want Invalid(empty_pubkey), got {other:?}"),
            Ok(_) => panic!("empty-pubkey job unexpectedly prepared"),
        }
    }

    #[test]
    fn decode_embedded_sigs_matches_be_decode() {
        let curve = curve_ops::Curve::Secp256k1;
        let job = pb::AttackJob {
            signatures: vec![
                pb::EmbeddedSig {
                    r: vec![0x00, 0x01].into(),
                    s: vec![0x02].into(),
                    msg_hash: vec![0x03, 0x04, 0x05].into(),
                },
                pb::EmbeddedSig {
                    r: vec![0xff].into(),
                    s: vec![0x10, 0x00].into(),
                    msg_hash: vec![0x01].into(),
                },
            ],
            ..valid_job()
        };
        let sigs = decode_embedded_sigs(&job, curve).expect("valid embedded sigs decode");
        assert_eq!(sigs.len(), 2, "one FetchedSig per embedded sig, in order");
        assert_eq!(sigs[0].r, BigUint::from_bytes_be(&[0x00, 0x01]));
        assert_eq!(sigs[0].s, BigUint::from_bytes_be(&[0x02]));
        assert_eq!(
            sigs[0].msg_hash,
            BigUint::from_bytes_be(&[0x03, 0x04, 0x05])
        );
        assert_eq!(sigs[1].r, BigUint::from_bytes_be(&[0xff]));
        assert_eq!(sigs[1].s, BigUint::from_bytes_be(&[0x10, 0x00]));
        assert_eq!(sigs[1].msg_hash, BigUint::from_bytes_be(&[0x01]));
    }

    #[test]
    fn decode_embedded_sigs_rejects_empty_array() {
        let curve = curve_ops::Curve::Secp256k1;
        let job = pb::AttackJob {
            signatures: Vec::new(),
            ..valid_job()
        };
        match decode_embedded_sigs(&job, curve) {
            Err((reason, _)) => assert_eq!(reason, "empty_signatures"),
            Ok(_) => panic!("expected an empty-signatures validate-failure"),
        }
    }

    #[test]
    fn decode_embedded_sigs_rejects_empty_field() {
        let curve = curve_ops::Curve::Secp256k1;
        for mutate in [
            |e: &mut pb::EmbeddedSig| e.r = Vec::new().into(),
            |e: &mut pb::EmbeddedSig| e.s = Vec::new().into(),
            |e: &mut pb::EmbeddedSig| e.msg_hash = Vec::new().into(),
        ] {
            let mut sig = pb::EmbeddedSig {
                r: vec![0x11; 32].into(),
                s: vec![0x22; 32].into(),
                msg_hash: vec![0x33; 32].into(),
            };
            mutate(&mut sig);
            let job = pb::AttackJob {
                signatures: vec![sig],
                ..valid_job()
            };
            match decode_embedded_sigs(&job, curve) {
                Err((reason, _)) => assert_eq!(reason, "malformed_signature"),
                Ok(_) => {
                    panic!("expected a malformed-signature validate-failure on an empty field")
                }
            }
        }
    }

    #[test]
    fn decode_embedded_sigs_rejects_oversized_field() {
        let curve = curve_ops::Curve::Secp256k1;
        let job = pb::AttackJob {
            signatures: vec![pb::EmbeddedSig {
                r: vec![0x11; 33].into(),
                s: vec![0x22; 32].into(),
                msg_hash: vec![0x33; 32].into(),
            }],
            ..valid_job()
        };
        match decode_embedded_sigs(&job, curve) {
            Err((reason, _)) => assert_eq!(reason, "malformed_signature"),
            Ok(_) => {
                panic!("expected a malformed-signature validate-failure on an oversized field")
            }
        }
    }

    #[test]
    fn validate_job_accepts_a_complete_job() {
        let curve = validate_job(&valid_job()).expect("valid job");
        assert_eq!(
            curve,
            ResolvedCurve::Weierstrass(curve_ops::Curve::Secp256k1)
        );
    }

    #[test]
    fn validate_job_accepts_eddsa_with_an_edwards_curve() {
        let mut job = valid_job();
        job.algo = pb::Algo::Eddsa as i32;
        job.curve = pb::Curve::Edwards25519 as i32;
        assert_eq!(
            validate_job(&job).expect("EdDSA on Ed25519 validates"),
            ResolvedCurve::Eddsa(EddsaCurve::Ed25519)
        );
        job.curve = pb::Curve::Edwards448 as i32;
        assert_eq!(
            validate_job(&job).expect("EdDSA on Ed448 validates"),
            ResolvedCurve::Eddsa(EddsaCurve::Ed448)
        );
    }

    #[test]
    fn validate_job_rejects_algo_curve_mismatch() {
        let mut job = valid_job();
        job.algo = pb::Algo::Eddsa as i32;
        match validate_job(&job) {
            Err((reason, _)) => assert_eq!(reason, "algo_curve_mismatch"),
            Ok(_) => panic!("EdDSA on a Weierstrass curve must be rejected"),
        }
        let mut job = valid_job();
        job.curve = pb::Curve::Edwards25519 as i32;
        match validate_job(&job) {
            Err((reason, _)) => assert_eq!(reason, "algo_curve_mismatch"),
            Ok(_) => panic!("ECDSA on an Edwards curve must be rejected"),
        }
    }

    #[test]
    fn validate_job_accepts_pooled_sentinel_source() {
        let mut job = valid_job();
        job.source = POOLED_SENTINEL.into();
        validate_job(&job).expect("@pooled is a valid source");
    }

    fn sweep_job() -> pb::AttackJob {
        let sig = || pb::EmbeddedSig {
            r: vec![0x11; 32].into(),
            s: vec![0x22; 32].into(),
            msg_hash: vec![0x33; 32].into(),
        };
        let mut job = pb::AttackJob {
            signatures: vec![sig(), sig(), sig(), sig()],
            ..valid_job()
        };
        job.params[0].window_offsets = vec![0, 1];
        job.params[0].window_ingest_offsets = vec![0, 1];
        job
    }

    #[test]
    fn validate_job_accepts_a_valid_sweep_job() {
        validate_job(&sweep_job()).expect("a well-formed sweep job validates");
    }

    #[test]
    fn validate_job_rejects_empty_window_offsets() {
        let mut job = valid_job();
        job.params[0].window_offsets = vec![];
        job.params[0].window_ingest_offsets = vec![];
        match validate_job(&job) {
            Err((reason, _)) => assert_eq!(reason, "no_windows"),
            Ok(_) => panic!("expected a no_windows validate-failure on an empty window plan"),
        }
    }

    #[test]
    fn validate_job_rejects_sweep_window_length_mismatch() {
        let mut job = sweep_job();
        job.params[0].window_ingest_offsets = vec![0];
        match validate_job(&job) {
            Err((reason, _)) => assert_eq!(reason, "window_mismatch"),
            Ok(_) => panic!("expected a window_mismatch validate-failure"),
        }
    }

    #[test]
    fn validate_job_rejects_out_of_bounds_sweep_window() {
        let mut job = sweep_job();
        job.params[0].window_offsets = vec![3];
        job.params[0].window_ingest_offsets = vec![3];
        match validate_job(&job) {
            Err((reason, _)) => assert_eq!(reason, "bad_window"),
            Ok(_) => panic!("expected a bad_window validate-failure"),
        }
    }

    #[test]
    fn validate_job_rejects_unspecified_bias_type() {
        let mut job = valid_job();
        job.params[0].bias_type = pb::BiasType::Unspecified as i32;
        match validate_job(&job) {
            Err((reason, msg)) => {
                assert_eq!(reason, "bad_param");
                assert!(msg.contains("bias_type"), "msg: {msg}");
            }
            Ok(_) => panic!("expected a validate-failure on an unspecified bias_type"),
        }
    }

    #[test]
    fn dispatch_timeout_is_attributed_to_an_error_result() {
        let job = valid_job();
        let result = timeout_job_result(&job, Duration::from_millis(14_400_000));
        assert_eq!(result.job_id, job.job_id);
        assert_eq!(result.pubkey, job.pubkey);
        assert_eq!(result.attempts.len(), job.params.len());
        for attempt in &result.attempts {
            assert_eq!(attempt.outcome, pb::Outcome::Error as i32);
            assert!(attempt.completed_at_ms > 0);
            match &attempt.payload {
                Some(pb::attempt_result::Payload::ErrorMessage(m)) => {
                    assert!(
                        m.starts_with("dispatch timed out after"),
                        "msg names the dispatch timeout: {m}"
                    );
                    assert!(m.contains("14400000"), "msg names the timeout in ms: {m}");
                }
                other => panic!("expected an error message, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn dispatch_panic_is_attributed_to_an_error_result() {
        let job = valid_job();
        let join: Result<pb::AttackJobResult, _> =
            tokio::task::spawn_blocking(|| panic!("math-layer invariant")).await;
        assert!(join.is_err(), "the blocking task panicked");
        let result = result_from_join(join, &job);
        assert_eq!(result.job_id, job.job_id);
        assert_eq!(result.pubkey, job.pubkey);
        assert_eq!(result.attempts.len(), job.params.len());
        for attempt in &result.attempts {
            assert_eq!(attempt.outcome, pb::Outcome::Error as i32);
            assert!(attempt.completed_at_ms > 0);
            match &attempt.payload {
                Some(pb::attempt_result::Payload::ErrorMessage(m)) => {
                    assert!(m.starts_with("dispatch panicked:"), "msg: {m}");
                }
                other => panic!("expected an error message, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn ok_join_passes_result_through() {
        let job = valid_job();
        let expected = error_job_result(&job, "sentinel");
        let join: Result<pb::AttackJobResult, _> = Ok(expected.clone());
        let result = result_from_join(join, &job);
        assert_eq!(result, expected);
    }

    #[tokio::test]
    async fn run_with_timeout_returns_value_when_future_completes_in_time() {
        let fut = async { 42_u32 };
        let out = run_with_timeout(Duration::from_secs(10), fut).await;
        assert_eq!(
            out,
            Ok(42),
            "a future that completes in time returns its value"
        );
    }

    #[tokio::test]
    async fn run_with_timeout_times_out_when_future_runs_long() {
        let fut = async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            42_u32
        };
        let out = run_with_timeout(Duration::from_millis(50), fut).await;
        assert_eq!(
            out,
            Err(TimedOut),
            "a future past the deadline yields TimedOut"
        );
    }

    #[test]
    fn validate_job_reason_labels() {
        type Mutate = fn(&mut pb::AttackJob);
        let cases: &[(Mutate, &str)] = &[
            (|j| j.pubkey = Vec::new().into(), "empty_pubkey"),
            (|j| j.params.clear(), "no_params"),
            (
                |j| j.params[0].bias_type = pb::BiasType::Unspecified as i32,
                "bad_param",
            ),
            (|j| j.params[0].bias_position = 0, "bad_param"),
            (|j| j.params[0].bias_size = 0, "bad_param"),
            (|j| j.params[0].signature_count = 0, "bad_param"),
            (|j| j.params[0].reduction = String::new(), "bad_param"),
            (|j| j.source = String::new(), "bad_source"),
            (
                |j| j.curve = pb::Curve::Unspecified as i32,
                "unspecified_curve",
            ),
            (
                |j| j.algo = pb::Algo::Unspecified as i32,
                "unspecified_algo",
            ),
        ];
        for (mutate, want) in cases {
            let mut job = valid_job();
            mutate(&mut job);
            match validate_job(&job) {
                Err((reason, _)) => assert_eq!(reason, *want, "wrong reason for {want}"),
                Ok(_) => panic!("expected a validate-failure yielding reason {want}"),
            }
        }
    }
}
