use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use crossbeam_channel::{bounded, Receiver, Sender};

use crate::submit_sink::{SubmitOutcome, SubmitSink};
use crate::types::SigRecord;

const SUBMIT_QUEUE_PER_WORKER: usize = 2;

struct Job {
    height: u32,
    sigs: Vec<SigRecord>,
    deadline: Duration,
}

struct Inflight {
    pending: u64,
    error: Option<anyhow::Error>,
    workers_alive: usize,
}

pub struct PooledSink {
    tx: Option<Sender<Job>>,
    inflight: Arc<(Mutex<Inflight>, Condvar)>,
    workers: Vec<JoinHandle<()>>,
}

impl PooledSink {
    pub fn spawn(sinks: Vec<Box<dyn SubmitSink + Send>>) -> Self {
        assert!(!sinks.is_empty(), "submit pool needs at least one worker");
        let workers_alive = sinks.len();
        let queue_depth = sinks.len() * SUBMIT_QUEUE_PER_WORKER;
        let (tx, rx) = bounded::<Job>(queue_depth);
        let inflight = Arc::new((
            Mutex::new(Inflight {
                pending: 0,
                error: None,
                workers_alive,
            }),
            Condvar::new(),
        ));

        let mut workers = Vec::with_capacity(sinks.len());
        for (i, sink) in sinks.into_iter().enumerate() {
            let rx = rx.clone();
            let inflight = Arc::clone(&inflight);
            let handle = std::thread::Builder::new()
                .name(format!("submit-worker-{i}"))
                .spawn(move || worker_loop(rx, sink, inflight))
                .expect("spawn submit worker thread");
            workers.push(handle);
        }

        PooledSink {
            tx: Some(tx),
            inflight,
            workers,
        }
    }

    fn take_error(&self) -> Result<()> {
        let (m, _cv) = &*self.inflight;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        match g.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.tx = None;
        for h in std::mem::take(&mut self.workers) {
            h.join()
                .map_err(|p| anyhow!("submit worker thread panicked: {}", panic_msg(p)))?;
        }
        let (m, _cv) = &*self.inflight;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        match g.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl SubmitSink for PooledSink {
    fn submit_block(
        &mut self,
        height: u32,
        sigs: &[SigRecord],
        deadline: Duration,
    ) -> Result<SubmitOutcome> {
        self.take_error()?;

        {
            let (m, _cv) = &*self.inflight;
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            if g.workers_alive == 0 {
                return Err(g
                    .error
                    .take()
                    .unwrap_or_else(|| anyhow!("submit pool has no live workers")));
            }
            g.pending += 1;
        }

        let job = Job {
            height,
            sigs: sigs.to_vec(),
            deadline,
        };
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| anyhow!("submit pool already shut down"))?;
        if tx.send(job).is_err() {
            let (m, _cv) = &*self.inflight;
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.pending = g.pending.saturating_sub(1);
            return Err(g
                .error
                .take()
                .unwrap_or_else(|| anyhow!("submit pool channel closed")));
        }
        Ok(SubmitOutcome::default())
    }

    fn flush(&mut self) -> Result<()> {
        let (m, cv) = &*self.inflight;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(e) = g.error.take() {
                return Err(e);
            }
            if g.pending == 0 {
                return Ok(());
            }
            if g.workers_alive == 0 {
                bail!(
                    "submit pool: {} job(s) outstanding but all workers have exited",
                    g.pending
                );
            }
            g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn worker_loop(
    rx: Receiver<Job>,
    mut sink: Box<dyn SubmitSink + Send>,
    inflight: Arc<(Mutex<Inflight>, Condvar)>,
) {
    struct AliveGuard<'a>(&'a (Mutex<Inflight>, Condvar));
    impl Drop for AliveGuard<'_> {
        fn drop(&mut self) {
            let (m, cv) = self.0;
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.workers_alive = g.workers_alive.saturating_sub(1);
            cv.notify_all();
        }
    }
    let _alive = AliveGuard(&inflight);

    for job in rx.iter() {
        let res = catch_unwind(AssertUnwindSafe(|| {
            sink.submit_block(job.height, &job.sigs, job.deadline)
        }));
        let (m, cv) = &*inflight;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        g.pending = g.pending.saturating_sub(1);
        match res {
            Ok(Ok(_outcome)) => {}
            Ok(Err(e)) => {
                if g.error.is_none() {
                    g.error = Some(e);
                }
            }
            Err(p) => {
                if g.error.is_none() {
                    g.error = Some(anyhow!("submit worker panicked: {}", panic_msg(p)));
                }
            }
        }
        cv.notify_all();
    }
}

fn panic_msg(p: Box<dyn Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_bytes::ByteBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;

    use crate::classify::SigAlgo;

    const DEADLINE: Duration = Duration::from_secs(30);

    fn sig() -> SigRecord {
        SigRecord {
            q: ByteBuf::from(vec![0x02u8; 33]),
            algo: SigAlgo::Ecdsa,
            h: ByteBuf::from(vec![1u8; 32]),
            r: ByteBuf::from(vec![2u8; 32]),
            s: ByteBuf::from(vec![3u8; 32]),
            tx: ByteBuf::from(vec![0u8; 32]),
            blk: 0,
            t: 0,
            sp: 11,
            ht: 1,
        }
    }

    struct FakeSink {
        seen: Arc<Mutex<Vec<u32>>>,
        calls: u64,
        fail_at: Option<u64>,
        panic_at: Option<u64>,
        gate: Option<Arc<Barrier>>,
        gate_at: Option<u64>,
        submitted: Arc<AtomicU64>,
    }

    impl FakeSink {
        fn new(seen: Arc<Mutex<Vec<u32>>>, submitted: Arc<AtomicU64>) -> Self {
            Self {
                seen,
                calls: 0,
                fail_at: None,
                panic_at: None,
                gate: None,
                gate_at: None,
                submitted,
            }
        }
    }

    impl SubmitSink for FakeSink {
        fn submit_block(
            &mut self,
            height: u32,
            _sigs: &[SigRecord],
            _deadline: Duration,
        ) -> Result<SubmitOutcome> {
            self.calls += 1;
            let call = self.calls;
            if self.gate_at == Some(call) {
                if let Some(b) = &self.gate {
                    b.wait();
                }
            }
            if self.panic_at == Some(call) {
                panic!("boom at height {height}");
            }
            if self.fail_at == Some(call) {
                bail!("submit failed at height {height}");
            }
            self.seen.lock().unwrap().push(height);
            self.submitted.fetch_add(1, Ordering::SeqCst);
            Ok(SubmitOutcome::default())
        }
    }

    #[test]
    fn single_worker_preserves_order_and_flush_drains() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(AtomicU64::new(0));
        let sink = FakeSink::new(seen.clone(), submitted.clone());
        let mut pool = PooledSink::spawn(vec![Box::new(sink)]);

        for h in 0..50u32 {
            pool.submit_block(h, &[sig()], DEADLINE).unwrap();
        }
        pool.flush().unwrap();
        assert_eq!(submitted.load(Ordering::SeqCst), 50, "all jobs submitted");
        let got = seen.lock().unwrap().clone();
        assert_eq!(got, (0..50).collect::<Vec<_>>(), "single worker is FIFO");
        pool.shutdown().unwrap();
    }

    #[test]
    fn multi_worker_delivers_every_job_once() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(AtomicU64::new(0));
        let sinks: Vec<Box<dyn SubmitSink + Send>> = (0..4)
            .map(|_| {
                Box::new(FakeSink::new(seen.clone(), submitted.clone()))
                    as Box<dyn SubmitSink + Send>
            })
            .collect();
        let mut pool = PooledSink::spawn(sinks);

        for h in 0..200u32 {
            pool.submit_block(h, &[sig()], DEADLINE).unwrap();
        }
        pool.flush().unwrap();
        assert_eq!(submitted.load(Ordering::SeqCst), 200);
        let mut got = seen.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, (0..200).collect::<Vec<_>>(), "each job exactly once");
        pool.shutdown().unwrap();
    }

    #[test]
    fn submit_error_surfaces_once_via_flush() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(AtomicU64::new(0));
        let mut sink = FakeSink::new(seen.clone(), submitted.clone());
        sink.fail_at = Some(1);
        let mut pool = PooledSink::spawn(vec![Box::new(sink)]);

        pool.submit_block(7, &[sig()], DEADLINE).unwrap();
        let err = pool
            .flush()
            .expect_err("flush must surface the worker error");
        assert!(
            err.to_string().contains("submit failed at height 7"),
            "{err}"
        );
        pool.flush().expect("error is surfaced exactly once");
        pool.shutdown().unwrap();
    }

    #[test]
    fn later_success_after_earlier_failure_still_surfaces() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(AtomicU64::new(0));
        let mut sink = FakeSink::new(seen.clone(), submitted.clone());
        sink.fail_at = Some(2);
        let mut pool = PooledSink::spawn(vec![Box::new(sink)]);

        pool.submit_block(1, &[sig()], DEADLINE).unwrap();
        pool.submit_block(2, &[sig()], DEADLINE).unwrap();
        pool.submit_block(3, &[sig()], DEADLINE).unwrap();
        let err = pool
            .flush()
            .expect_err("first error must survive a later completion reaching pending==0");
        assert!(
            err.to_string().contains("submit failed at height 2"),
            "{err}"
        );
        pool.shutdown().unwrap();
        let got = seen.lock().unwrap().clone();
        assert_eq!(got, vec![1, 3]);
    }

    #[test]
    fn panic_while_blocked_in_flush_fails_loud() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(Barrier::new(2));
        let mut sink = FakeSink::new(seen.clone(), submitted.clone());
        sink.gate = Some(barrier.clone());
        sink.gate_at = Some(1);
        sink.panic_at = Some(1);
        let mut pool = PooledSink::spawn(vec![Box::new(sink)]);

        pool.submit_block(5, &[sig()], DEADLINE).unwrap();
        let b = barrier.clone();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            b.wait();
        });
        let err = pool
            .flush()
            .expect_err("a worker panic must surface as a loud flush error, not a hang");
        assert!(err.to_string().contains("panicked"), "{err}");
        releaser.join().unwrap();
        pool.shutdown().unwrap();
    }
}
