use std::time::Duration;

use thiserror::Error;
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
    #[error("submit batch: {0}")]
    Submit(String),
    #[error("rejected by bn api: {rejected} bundle(s) rejected: {message}")]
    Rejected { rejected: u64, message: String },
}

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

    pub async fn submit(&mut self, bundle: pb::Bundle) -> Result<(), SinkError> {
        let req = pb::SubmitRequest {
            submission_id: new_submission_id(),
            bundle: Some(bundle),
        };
        let mut request = Request::new(req);
        request.set_timeout(self.submit_timeout);
        let resp = self
            .client
            .submit_batch(request)
            .await
            .map_err(|e| SinkError::Submit(e.to_string()))?
            .into_inner();
        if resp.rejected_count > 0 {
            return Err(SinkError::Rejected {
                rejected: resp.rejected_count,
                message: resp.error_message,
            });
        }
        Ok(())
    }
}

pub fn new_submission_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is set on or after UNIX_EPOCH")
        .as_nanos() as u64;
    format!("git-{now:016x}-{n:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_ids_are_unique_and_prefixed() {
        let a = new_submission_id();
        let b = new_submission_id();
        assert_ne!(a, b);
        assert!(a.starts_with("git-"));
    }
}
