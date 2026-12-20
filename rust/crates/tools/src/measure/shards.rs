use std::ffi::OsString;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::error::MeasureError;

pub fn fan_out(jobs: usize, n: usize) -> Result<(), MeasureError> {
    let exe = std::env::current_exe()
        .map_err(|e| MeasureError::Io(format!("resolve current_exe for fan-out: {e}")))?;
    let base_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let jobs = jobs.min(n).max(1);
    let next = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs)
            .map(|_| {
                scope.spawn(|| -> Result<(), MeasureError> {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            return Ok(());
                        }
                        let status = Command::new(&exe)
                            .args(&base_args)
                            .arg("--only-unit")
                            .arg(i.to_string())
                            .status()
                            .map_err(|e| MeasureError::Io(format!("spawn shard {i} child: {e}")))?;
                        if !status.success() {
                            return Err(MeasureError::ChildProcessFailed {
                                index: i,
                                code: status.code(),
                            });
                        }
                    }
                })
            })
            .collect();
        let mut first_err = None;
        for h in handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    first_err.get_or_insert(e);
                }
                Err(_) => {
                    first_err.get_or_insert(MeasureError::Io("shard worker panicked".into()));
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}
