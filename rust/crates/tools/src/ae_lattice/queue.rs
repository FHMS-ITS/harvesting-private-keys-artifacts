use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use super::{cost, decode_line, to_json, write_text, AeError, JobsFile, KeyResult};

const POLL: Duration = Duration::from_millis(20);

struct Running {
    key_id: String,
    out: PathBuf,
    child: Child,
}

fn kill_all(running: &mut Vec<Running>) {
    for r in running.iter_mut() {
        if let Err(e) = r.child.kill() {
            eprintln!("ae-lattice: kill child for key {}: {e}", r.key_id);
        }
        if let Err(e) = r.child.wait() {
            eprintln!("ae-lattice: reap child for key {}: {e}", r.key_id);
        }
    }
    running.clear();
}

fn read_result(path: &Path, key_id: &str) -> Result<KeyResult, AeError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| AeError::Io(format!("read child result {}: {e}", path.display())))?;
    let res: KeyResult = serde_json::from_str(&text)
        .map_err(|e| AeError::Format(format!("child result {}: {e}", path.display())))?;
    if res.key_id != key_id {
        return Err(AeError::Child(format!(
            "child for key {key_id} wrote a result for {}",
            res.key_id
        )));
    }
    Ok(res)
}

pub fn run_all(file: &JobsFile, out: &Path, procs: usize) -> Result<Vec<KeyResult>, AeError> {
    let exe =
        std::env::current_exe().map_err(|e| AeError::Io(format!("resolve current_exe: {e}")))?;
    let mut work = out.as_os_str().to_owned();
    work.push(".d");
    let work = PathBuf::from(work);
    if work.exists() {
        std::fs::remove_dir_all(&work)
            .map_err(|e| AeError::Io(format!("clear {}: {e}", work.display())))?;
    }
    std::fs::create_dir_all(&work)
        .map_err(|e| AeError::Io(format!("create {}: {e}", work.display())))?;
    let header = to_json(&file.header)?;

    let mut results = Vec::with_capacity(file.lines.len());
    let mut queue = Vec::new();
    for line in &file.lines {
        let jobs = decode_line(line)?;
        if jobs.is_empty() {
            results.push(KeyResult {
                key_id: line.key_id.clone(),
                ladder_cells: 0,
                attempts_run: 0,
                jobs_run: 0,
                outcome: "not_recovered".into(),
                private_key: None,
                winning: None,
                wall_ms: 0,
            });
            continue;
        }
        queue.push((cost(line, &jobs)?, line));
    }
    queue.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.key_id.cmp(&b.1.key_id)));
    let mut pending = queue.into_iter().map(|(_, l)| l);

    let mut running: Vec<Running> = Vec::new();
    loop {
        while running.len() < procs {
            let Some(line) = pending.next() else { break };
            let input = work.join(format!("{}.in.jsonl", line.key_id));
            let result = work.join(format!("{}.json", line.key_id));
            write_text(&input, &format!("{header}\n{}\n", to_json(line)?))?;
            let mut cmd = Command::new(&exe);
            cmd.arg("ae-lattice")
                .arg("--jobs-in")
                .arg(&input)
                .arg("--out")
                .arg(&result)
                .arg("--procs")
                .arg("1")
                .arg("--only-key")
                .arg(&line.key_id)
                .env("OMP_NUM_THREADS", "1")
                .env("OPENBLAS_NUM_THREADS", "1");
            let child = cmd.spawn();
            match child {
                Ok(child) => running.push(Running {
                    key_id: line.key_id.clone(),
                    out: result,
                    child,
                }),
                Err(e) => {
                    kill_all(&mut running);
                    return Err(AeError::Child(format!(
                        "spawn child for key {}: {e}",
                        line.key_id
                    )));
                }
            }
        }
        if running.is_empty() {
            break;
        }
        let mut i = 0;
        let mut progressed = false;
        while i < running.len() {
            let status = match running[i].child.try_wait() {
                Ok(s) => s,
                Err(e) => {
                    let key = running[i].key_id.clone();
                    kill_all(&mut running);
                    return Err(AeError::Child(format!("wait child for key {key}: {e}")));
                }
            };
            match status {
                None => i += 1,
                Some(st) => {
                    let done = running.swap_remove(i);
                    progressed = true;
                    if !st.success() {
                        kill_all(&mut running);
                        return Err(AeError::Child(format!(
                            "child for key {} exited with {st}",
                            done.key_id
                        )));
                    }
                    match read_result(&done.out, &done.key_id) {
                        Ok(r) => results.push(r),
                        Err(e) => {
                            kill_all(&mut running);
                            return Err(e);
                        }
                    }
                }
            }
        }
        if !progressed {
            std::thread::sleep(POLL);
        }
    }
    std::fs::remove_dir_all(&work)
        .map_err(|e| AeError::Io(format!("remove {}: {e}", work.display())))?;
    Ok(results)
}
