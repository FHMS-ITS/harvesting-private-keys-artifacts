use std::time::Duration;
use thiserror::Error;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use tonic::Request;

pub mod pb {
    tonic::include_proto!("biased_nonces.v1");
}

use pb::ingest_service_client::IngestServiceClient;

#[derive(Debug, Error)]
pub enum SinkError {
    #[error("connect bn api: {0}")]
    Connect(String),
    #[error("submit stream: {0}")]
    Submit(String),
    #[error("rejected by bn api: {rejected} bundles rejected: {message}")]
    Rejected { rejected: u64, message: String },
}

#[derive(Clone)]
pub struct GrpcSubmitSink {
    client: IngestServiceClient<Channel>,
    submit_timeout: Duration,
}

impl GrpcSubmitSink {
    pub async fn connect(url: &str, submit_timeout: Duration) -> Result<Self, SinkError> {
        let endpoint = Endpoint::from_shared(url.to_string())
            .map_err(|e| SinkError::Connect(e.to_string()))?
            .timeout(submit_timeout)
            .connect_timeout(submit_timeout);
        let channel = endpoint
            .connect()
            .await
            .map_err(|e| SinkError::Connect(e.to_string()))?;
        Ok(Self {
            client: IngestServiceClient::new(channel),
            submit_timeout,
        })
    }

    pub async fn submit_block(
        &mut self,
        bundles: Vec<pb::Bundle>,
    ) -> Result<pb::SubmitResponse, SinkError> {
        let client = self.client.clone();
        let submit_timeout = self.submit_timeout;
        retry_transient(
            || Self::submit_block_once(client.clone(), bundles.clone(), submit_timeout),
            submit_backoff,
            MAX_SUBMIT_ATTEMPTS,
        )
        .await
    }

    async fn submit_block_once(
        mut client: IngestServiceClient<Channel>,
        bundles: Vec<pb::Bundle>,
        submit_timeout: Duration,
    ) -> Result<pb::SubmitResponse, SubmitError> {
        let (tx, rx) = tokio::sync::mpsc::channel::<pb::SubmitRequest>(16);
        let producer = tokio::spawn(async move {
            for bundle in bundles {
                let req = pb::SubmitRequest {
                    submission_id: new_submission_id(),
                    bundle: Some(bundle),
                };
                if tx.send(req).await.is_err() {
                    break;
                }
            }
        });
        let mut request = Request::new(ReceiverStream::new(rx));
        request.set_timeout(submit_timeout);
        let submit_result = client.submit_stream(request).await;
        producer
            .await
            .map_err(|e| SubmitError::Terminal(SinkError::Submit(format!("producer task: {e}"))))?;
        let response = match submit_result {
            Ok(response) => response.into_inner(),
            Err(status) => {
                let message = format!("submit stream: {status}");
                return Err(if is_transient_status(&status) {
                    SubmitError::Transient(message)
                } else {
                    SubmitError::Terminal(SinkError::Submit(message))
                });
            }
        };
        if response.rejected_count > 0 {
            return Err(SubmitError::Terminal(SinkError::Rejected {
                rejected: response.rejected_count,
                message: response.error_message.clone(),
            }));
        }
        Ok(response)
    }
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
    Terminal(SinkError),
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
) -> Result<pb::SubmitResponse, SinkError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<pb::SubmitResponse, SubmitError>>,
{
    let mut attempt = 1u32;
    loop {
        match op().await {
            Ok(response) => return Ok(response),
            Err(SubmitError::Terminal(err)) => return Err(err),
            Err(SubmitError::Transient(message)) => {
                if attempt >= max_attempts {
                    return Err(SinkError::Submit(format!(
                        "transient failure persisted after {attempt} attempts: {message}"
                    )));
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

fn new_submission_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is set on or after UNIX_EPOCH")
        .as_nanos() as u64;
    format!("ext-{:016x}-{:016x}", now, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_ids_are_unique_per_call() {
        let a = new_submission_id();
        let b = new_submission_id();
        assert_ne!(a, b);
        assert!(a.starts_with("ext-"));
    }

    #[test]
    fn rejected_error_carries_count_and_message() {
        let e = SinkError::Rejected {
            rejected: 3,
            message: "unregistered source 'foo'".to_string(),
        };
        let s = format!("{e}");
        assert!(s.contains("3"));
        assert!(s.contains("unregistered source 'foo'"));
    }

    #[test]
    fn is_transient_status_classifies_codes() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::Unknown,
            tonic::Code::DeadlineExceeded,
            tonic::Code::ResourceExhausted,
            tonic::Code::Aborted,
        ] {
            assert!(
                is_transient_status(&tonic::Status::new(code, "x")),
                "{code:?} should be transient"
            );
        }
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::NotFound,
            tonic::Code::FailedPrecondition,
            tonic::Code::Cancelled,
        ] {
            assert!(
                !is_transient_status(&tonic::Status::new(code, "x")),
                "{code:?} should be terminal"
            );
        }
    }

    #[tokio::test]
    async fn retry_transient_retries_a_blip_then_succeeds() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_transient(
            || {
                attempts.set(attempts.get() + 1);
                let n = attempts.get();
                async move {
                    if n < 3 {
                        Err(SubmitError::Transient(format!("blip {n}")))
                    } else {
                        Ok(pb::SubmitResponse::default())
                    }
                }
            },
            |_| Duration::ZERO,
            MAX_SUBMIT_ATTEMPTS,
        )
        .await;
        assert!(result.is_ok(), "expected Ok after a transient blip");
        assert_eq!(attempts.get(), 3, "should retry twice then succeed");
    }

    #[tokio::test]
    async fn retry_transient_fails_loud_after_max_attempts() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_transient(
            || {
                attempts.set(attempts.get() + 1);
                async { Err::<pb::SubmitResponse, _>(SubmitError::Transient("always".into())) }
            },
            |_| Duration::ZERO,
            4,
        )
        .await;
        assert!(matches!(result, Err(SinkError::Submit(_))));
        assert_eq!(attempts.get(), 4, "should stop at the attempt cap");
    }

    #[tokio::test]
    async fn retry_transient_does_not_retry_a_terminal_rejection() {
        let attempts = std::cell::Cell::new(0u32);
        let result = retry_transient(
            || {
                attempts.set(attempts.get() + 1);
                async {
                    Err::<pb::SubmitResponse, _>(SubmitError::Terminal(SinkError::Rejected {
                        rejected: 1,
                        message: "bad".into(),
                    }))
                }
            },
            |_| Duration::ZERO,
            MAX_SUBMIT_ATTEMPTS,
        )
        .await;
        assert!(matches!(
            result,
            Err(SinkError::Rejected { rejected: 1, .. })
        ));
        assert_eq!(attempts.get(), 1, "a terminal error must not retry");
    }

    #[test]
    fn submit_backoff_is_capped_exponential() {
        assert_eq!(submit_backoff(1), Duration::from_secs(1));
        assert_eq!(submit_backoff(2), Duration::from_secs(2));
        assert_eq!(submit_backoff(4), Duration::from_secs(8));
        assert_eq!(submit_backoff(6), Duration::from_secs(30));
        assert_eq!(submit_backoff(20), Duration::from_secs(30));
    }
}
