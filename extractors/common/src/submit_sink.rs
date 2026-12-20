use std::time::Duration;

use biased_nonces_schemas::biased_nonces::v1::Bundle;
use tonic::transport::{Channel, Endpoint};
use tonic::Request;

pub mod pb {
    tonic::include_proto!("biased_nonces.v1");
}

use pb::ingest_service_client::IngestServiceClient;

pub trait SubmitSink: Send + Sync {
    fn submit_slot(&self, slot: u64, bundles: &[Bundle]) -> Result<(), String>;
}

#[derive(Default)]
pub struct RecordingSink {
    calls: std::sync::Mutex<Vec<(u64, Vec<Bundle>)>>,
    fail_slot: Option<u64>,
}

impl RecordingSink {
    pub fn fail_at_slot(slot: u64) -> Self {
        Self {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_slot: Some(slot),
        }
    }

    pub fn calls(&self) -> Vec<(u64, Vec<Bundle>)> {
        self.lock().clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<(u64, Vec<Bundle>)>> {
        self.calls
            .lock()
            .expect("RecordingSink mutex poisoned: submit_slot only pushes to a Vec, cannot panic")
    }
}

impl SubmitSink for RecordingSink {
    fn submit_slot(&self, slot: u64, bundles: &[Bundle]) -> Result<(), String> {
        if self.fail_slot == Some(slot) {
            return Err(format!("rejected by server: slot {slot}"));
        }
        self.lock().push((slot, bundles.to_vec()));
        Ok(())
    }
}

pub fn to_pb_bundle(bundle: &Bundle) -> pb::Bundle {
    pb::Bundle {
        pubkey: bundle.pubkey.to_vec(),
        curve: bundle.curve,
        algo: bundle.algo,
        source: bundle.source.clone(),
        pubkey_metadata: bundle.pubkey_metadata.clone(),
        signatures: bundle
            .signatures
            .iter()
            .map(|s| pb::Signature {
                msg_hash: s.msg_hash.to_vec(),
                r: s.r.to_vec(),
                s: s.s.to_vec(),
                metadata: s.metadata.clone(),
                eddsa_nonce_hash: s.eddsa_nonce_hash.to_vec(),
            })
            .collect(),
    }
}

pub fn new_submission_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is set on or after UNIX_EPOCH")
        .as_nanos() as u64;
    format!("{prefix}{now:016x}-{n:016x}")
}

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
    Transient(String),
    Terminal(String),
}

fn is_transient_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable
            | tonic::Code::Unknown
            | tonic::Code::DeadlineExceeded
            | tonic::Code::ResourceExhausted
            | tonic::Code::Aborted
    )
}

async fn retry_transient<F, Fut>(
    mut op: F,
    backoff: impl Fn(u32) -> Duration,
    max_attempts: u32,
) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), SubmitError>>,
{
    let mut attempt = 1u32;
    loop {
        match op().await {
            Ok(()) => return Ok(()),
            Err(SubmitError::Terminal(message)) => return Err(message),
            Err(SubmitError::Transient(message)) => {
                if attempt >= max_attempts {
                    return Err(format!(
                        "submit stream: transient failure persisted after {attempt} attempts: {message}"
                    ));
                }
                let delay = backoff(attempt);
                tracing::warn!(
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    error = %message,
                    "transient submit failure — retrying"
                );
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

async fn submit_stream_once(
    mut client: IngestServiceClient<Channel>,
    bundles: Vec<pb::Bundle>,
    submit_timeout: Duration,
    submission_prefix: String,
) -> Result<(), SubmitError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<pb::SubmitRequest>(16);
    let producer = tokio::spawn(async move {
        for bundle in bundles {
            let req = pb::SubmitRequest {
                submission_id: new_submission_id(&submission_prefix),
                bundle: Some(bundle),
            };
            if tx.send(req).await.is_err() {
                break;
            }
        }
    });
    let mut request = Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    request.set_timeout(submit_timeout);
    let response = match client.submit_stream(request).await {
        Ok(response) => response.into_inner(),
        Err(status) => {
            let message = format!("submit stream: {status}");
            return Err(if is_transient_status(&status) {
                SubmitError::Transient(message)
            } else {
                SubmitError::Terminal(message)
            });
        }
    };
    producer
        .await
        .map_err(|e| SubmitError::Terminal(format!("producer task: {e}")))?;
    if response.rejected_count > 0 {
        return Err(SubmitError::Terminal(format!(
            "rejected by bn api: {} bundles rejected: {}",
            response.rejected_count, response.error_message
        )));
    }
    Ok(())
}

async fn submit_stream(
    client: &IngestServiceClient<Channel>,
    bundles: Vec<pb::Bundle>,
    submit_timeout: Duration,
    submission_prefix: String,
) -> Result<(), String> {
    retry_transient(
        || {
            submit_stream_once(
                client.clone(),
                bundles.clone(),
                submit_timeout,
                submission_prefix.clone(),
            )
        },
        submit_backoff,
        MAX_SUBMIT_ATTEMPTS,
    )
    .await
}

#[derive(Clone)]
pub struct GrpcSubmitSink {
    client: IngestServiceClient<Channel>,
    submit_timeout: Duration,
    runtime: tokio::runtime::Handle,
    submission_prefix: String,
}

impl GrpcSubmitSink {
    pub async fn connect(
        endpoint: &str,
        submit_timeout: Duration,
        runtime: tokio::runtime::Handle,
        submission_prefix: &str,
    ) -> Result<Self, String> {
        let endpoint_config = Endpoint::from_shared(endpoint.to_string())
            .map_err(|e| format!("connect bn api {endpoint}: {e}"))?
            .timeout(submit_timeout)
            .connect_timeout(submit_timeout);
        let channel = endpoint_config
            .connect()
            .await
            .map_err(|e| format!("connect bn api {endpoint}: {e}"))?;
        Ok(Self {
            client: IngestServiceClient::new(channel),
            submit_timeout,
            runtime,
            submission_prefix: submission_prefix.to_string(),
        })
    }
}

impl SubmitSink for GrpcSubmitSink {
    fn submit_slot(&self, _slot: u64, bundles: &[Bundle]) -> Result<(), String> {
        let pb_bundles: Vec<pb::Bundle> = bundles.iter().map(to_pb_bundle).collect();
        let client = self.client.clone();
        let submit_timeout = self.submit_timeout;
        let submission_prefix = self.submission_prefix.clone();
        self.runtime.clone().block_on(async move {
            submit_stream(&client, pb_bundles, submit_timeout, submission_prefix).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use biased_nonces_schemas::biased_nonces::v1::Signature;

    use super::*;

    #[test]
    fn submission_ids_are_unique_per_call_and_carry_the_prefix() {
        let a = new_submission_id("solana-ext-");
        let b = new_submission_id("solana-ext-");
        assert_ne!(a, b);
        assert!(a.starts_with("solana-ext-"));

        let c = new_submission_id("cardano-ext-");
        assert!(c.starts_with("cardano-ext-"));
    }

    #[test]
    fn to_pb_bundle_maps_every_field() {
        let bundle = Bundle {
            pubkey: vec![1, 2, 3].into(),
            curve: 8,
            algo: 3,
            source: "solana".to_string(),
            pubkey_metadata: HashMap::from([("k".to_string(), "v".to_string())]),
            signatures: vec![Signature {
                msg_hash: vec![4, 5, 6].into(),
                r: vec![7, 8, 9].into(),
                s: vec![10, 11, 12].into(),
                metadata: HashMap::from([("t".to_string(), "abcd".to_string())]),
                eddsa_nonce_hash: vec![13, 14, 15].into(),
            }],
        };

        let pb_bundle = to_pb_bundle(&bundle);

        assert_eq!(pb_bundle.pubkey, vec![1, 2, 3]);
        assert_eq!(pb_bundle.curve, 8);
        assert_eq!(pb_bundle.algo, 3);
        assert_eq!(pb_bundle.source, "solana");
        assert_eq!(
            pb_bundle.pubkey_metadata,
            HashMap::from([("k".to_string(), "v".to_string())])
        );
        assert_eq!(pb_bundle.signatures.len(), 1);
        let sig = &pb_bundle.signatures[0];
        assert_eq!(sig.msg_hash, vec![4, 5, 6]);
        assert_eq!(sig.r, vec![7, 8, 9]);
        assert_eq!(sig.s, vec![10, 11, 12]);
        assert_eq!(
            sig.metadata,
            HashMap::from([("t".to_string(), "abcd".to_string())])
        );
        assert_eq!(sig.eddsa_nonce_hash, vec![13, 14, 15]);
    }

    #[test]
    fn submit_backoff_is_capped_exponential() {
        let secs: Vec<u64> = (1..=8).map(|a| submit_backoff(a).as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn transport_statuses_retry_application_errors_do_not() {
        use tonic::Code;
        for code in [
            Code::Unavailable,
            Code::Unknown,
            Code::DeadlineExceeded,
            Code::ResourceExhausted,
            Code::Aborted,
        ] {
            assert!(
                is_transient_status(&tonic::Status::new(code, "x")),
                "{code:?} should be retried"
            );
        }
        assert!(is_transient_status(&tonic::Status::unknown(
            "transport error"
        )));
        for code in [
            Code::InvalidArgument,
            Code::NotFound,
            Code::Unauthenticated,
            Code::PermissionDenied,
            Code::FailedPrecondition,
            Code::Unimplemented,
        ] {
            assert!(
                !is_transient_status(&tonic::Status::new(code, "x")),
                "{code:?} should NOT be retried"
            );
        }
    }

    #[tokio::test]
    async fn retry_transient_retries_a_blip_then_succeeds() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let result = retry_transient(
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        Err(SubmitError::Transient(format!("transport error {n}")))
                    } else {
                        Ok(())
                    }
                }
            },
            |_| Duration::ZERO,
            MAX_SUBMIT_ATTEMPTS,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_transient_does_not_retry_a_terminal_rejection() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let result = retry_transient(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(SubmitError::Terminal("rejected by bn api".to_string())) }
            },
            |_| Duration::ZERO,
            MAX_SUBMIT_ATTEMPTS,
        )
        .await;
        assert_eq!(result.unwrap_err(), "rejected by bn api");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retry_transient_fails_loud_after_max_attempts() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = AtomicU32::new(0);
        let result = retry_transient(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Err(SubmitError::Transient("transport error".to_string())) }
            },
            |_| Duration::ZERO,
            3,
        )
        .await;
        let err = result.unwrap_err();
        assert!(err.contains("after 3 attempts"), "{err}");
        assert!(err.contains("transport error"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
