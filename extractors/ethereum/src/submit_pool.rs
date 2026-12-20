use prometheus::IntCounter;
use tokio::task::JoinSet;

use crate::sink::{pb, GrpcSubmitSink, SinkError};

struct InflightSet {
    inflight: JoinSet<Result<(), SinkError>>,
    error: Option<SinkError>,
}

impl InflightSet {
    fn new() -> Self {
        Self {
            inflight: JoinSet::new(),
            error: None,
        }
    }

    fn len(&self) -> usize {
        self.inflight.len()
    }

    fn spawn<F>(&mut self, fut: F)
    where
        F: std::future::Future<Output = Result<(), SinkError>> + Send + 'static,
    {
        self.inflight.spawn(fut);
    }

    fn take_error(&mut self) -> Result<(), SinkError> {
        match self.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn reap_one(&mut self) -> bool {
        match self.inflight.join_next().await {
            Some(joined) => {
                let res = match joined {
                    Ok(res) => res,
                    Err(join_err) => Err(SinkError::Submit(format!(
                        "submit task join failed: {join_err}"
                    ))),
                };
                if let Err(e) = res {
                    if self.error.is_none() {
                        self.error = Some(e);
                    }
                }
                true
            }
            None => false,
        }
    }

    async fn drain_below(&mut self, cap: usize) -> Result<(), SinkError> {
        self.take_error()?;
        while self.len() >= cap {
            self.reap_one().await;
            self.take_error()?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), SinkError> {
        while self.reap_one().await {}
        self.take_error()
    }
}

pub struct PooledGrpcSink {
    template: GrpcSubmitSink,
    concurrency: usize,
    bundles_submitted_total: IntCounter,
    inflight: InflightSet,
}

impl PooledGrpcSink {
    pub fn new(
        template: GrpcSubmitSink,
        concurrency: usize,
        bundles_submitted_total: IntCounter,
    ) -> Self {
        assert!(concurrency >= 1, "submit pool needs concurrency >= 1");
        Self {
            template,
            concurrency,
            bundles_submitted_total,
            inflight: InflightSet::new(),
        }
    }

    pub async fn submit_block(&mut self, bundles: Vec<pb::Bundle>) -> Result<(), SinkError> {
        self.inflight.drain_below(self.concurrency).await?;
        let n = bundles.len() as u64;
        let mut sink = self.template.clone();
        let counter = self.bundles_submitted_total.clone();
        self.inflight.spawn(async move {
            sink.submit_block(bundles).await?;
            counter.inc_by(n);
            Ok(())
        });
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<(), SinkError> {
        self.inflight.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_job_runs_once_and_flush_drains() {
        let done = Arc::new(AtomicU64::new(0));
        let mut set = InflightSet::new();
        for _ in 0..200u64 {
            set.drain_below(4).await.expect("no error");
            let done = done.clone();
            set.spawn(async move {
                tokio::time::sleep(Duration::from_millis(1)).await;
                done.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
        }
        set.flush().await.expect("flush drains cleanly");
        assert_eq!(
            done.load(Ordering::SeqCst),
            200,
            "every job ran exactly once"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn backpressure_bounds_in_flight() {
        let running = Arc::new(AtomicU64::new(0));
        let max_seen = Arc::new(AtomicU64::new(0));
        let mut set = InflightSet::new();
        for _ in 0..20u64 {
            set.drain_below(2).await.expect("no error");
            let running = running.clone();
            let max_seen = max_seen.clone();
            set.spawn(async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                running.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            });
        }
        set.flush().await.expect("flush");
        assert!(
            max_seen.load(Ordering::SeqCst) <= 2,
            "never more than `cap` in flight, saw {}",
            max_seen.load(Ordering::SeqCst)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn submit_error_surfaces_via_flush() {
        let mut set = InflightSet::new();
        set.spawn(async { Ok(()) });
        set.spawn(async { Err(SinkError::Submit("boom".into())) });
        set.spawn(async { Ok(()) });
        let err = set
            .flush()
            .await
            .expect_err("the worker error must surface");
        assert!(err.to_string().contains("boom"), "{err}");
        set.flush().await.expect("error is surfaced exactly once");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn error_surfaces_at_backpressure_drain() {
        let mut set = InflightSet::new();
        set.spawn(async { Err(SinkError::Submit("first failed".into())) });
        let err = set
            .drain_below(1)
            .await
            .expect_err("the prior failure must surface at the capacity drain");
        assert!(err.to_string().contains("first failed"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sticky_error_survives_a_cancelled_flush() {
        let mut set = InflightSet::new();
        set.spawn(async { Err(SinkError::Submit("acked-past halt".into())) });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Ok(())
        });
        assert!(set.reap_one().await, "reaped the fast failing task");
        assert!(
            set.error.is_some(),
            "the failure is recorded stickily, not lost"
        );
        let err = set
            .flush()
            .await
            .expect_err("the sticky error must survive to the follow-up flush");
        assert!(err.to_string().contains("acked-past halt"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn task_panic_surfaces_loud() {
        let mut set = InflightSet::new();
        set.spawn(async { panic!("kaboom in a submit task") });
        let err = set.flush().await.expect_err("a task panic must surface");
        assert!(err.to_string().contains("join failed"), "{err}");
    }
}
