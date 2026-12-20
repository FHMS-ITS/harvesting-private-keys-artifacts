pub mod cli;
mod queue;
pub mod rung;

use std::collections::HashSet;
use std::fmt;
use std::path::Path;
use std::time::Instant;

use base64::Engine;
use biased_nonces_schemas::biased_nonces::v1 as pb;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use cli::{AeLatticeArgs, AeRungArgs};

pub const JOBS_SCHEMA: &str = "bn.ae.e2-lattice-jobs/v1";
pub const LATTICE_SCHEMA: &str = "bn.ae.e2-lattice/v1";

#[derive(Debug)]
pub enum AeError {
    Io(String),
    Format(String),
    Job(String),
    Child(String),
    Rung(String),
}

impl fmt::Display for AeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeError::Io(m) => write!(f, "io: {m}"),
            AeError::Format(m) => write!(f, "format: {m}"),
            AeError::Job(m) => write!(f, "job: {m}"),
            AeError::Child(m) => write!(f, "child: {m}"),
            AeError::Rung(m) => write!(f, "ae-rung: {m}"),
        }
    }
}

impl std::error::Error for AeError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobsHeader {
    pub schema: String,
    pub dataset_sha256: String,
    pub config_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobsLine {
    pub key_id: String,
    pub ladder_cells: u32,
    pub ladder_jobs: u32,
    pub batch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Winning {
    pub bias_type: i32,
    pub bias_position: i32,
    pub bias_size: i32,
    pub signature_count: i32,
    pub normalized: bool,
    pub reconcile_orientation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyResult {
    pub key_id: String,
    pub ladder_cells: u32,
    pub attempts_run: u32,
    pub jobs_run: u32,
    pub outcome: String,
    pub private_key: Option<String>,
    pub winning: Option<Winning>,
    pub wall_ms: u64,
}

#[derive(Debug, Serialize)]
struct LatticeHeader<'a> {
    schema: &'a str,
    dataset_sha256: &'a str,
    jobs_sha256: &'a str,
}

pub struct JobsFile {
    pub header: JobsHeader,
    pub lines: Vec<JobsLine>,
    pub sha256: String,
}

fn read_jobs(path: &Path) -> Result<JobsFile, AeError> {
    let raw =
        std::fs::read(path).map_err(|e| AeError::Io(format!("read {}: {e}", path.display())))?;
    let sha256 = hex::encode(Sha256::digest(&raw));
    let text = std::str::from_utf8(&raw)
        .map_err(|e| AeError::Format(format!("{}: not UTF-8: {e}", path.display())))?;
    let mut it = text.lines();
    let first = it
        .next()
        .ok_or_else(|| AeError::Format(format!("{}: empty file", path.display())))?;
    let header: JobsHeader = serde_json::from_str(first)
        .map_err(|e| AeError::Format(format!("{}: header: {e}", path.display())))?;
    if header.schema != JOBS_SCHEMA {
        return Err(AeError::Format(format!(
            "{}: schema {:?}, want {JOBS_SCHEMA:?}",
            path.display(),
            header.schema
        )));
    }
    let mut lines = Vec::new();
    let mut ids = HashSet::new();
    for (i, l) in it.enumerate() {
        let line: JobsLine = serde_json::from_str(l)
            .map_err(|e| AeError::Format(format!("{} line {}: {e}", path.display(), i + 2)))?;
        if !ids.insert(line.key_id.clone()) {
            return Err(AeError::Format(format!(
                "{}: duplicate key_id {:?}",
                path.display(),
                line.key_id
            )));
        }
        lines.push(line);
    }
    Ok(JobsFile {
        header,
        lines,
        sha256,
    })
}

pub fn decode_line(line: &JobsLine) -> Result<Vec<pb::AttackJob>, AeError> {
    if line.ladder_jobs == 0 {
        if !line.batch.is_empty() || line.ladder_cells != 0 {
            return Err(AeError::Format(format!(
                "key {}: ladder_jobs 0 with a batch or cells",
                line.key_id
            )));
        }
        return Ok(Vec::new());
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&line.batch)
        .map_err(|e| AeError::Format(format!("key {}: batch base64: {e}", line.key_id)))?;
    let batch = worker::run::decode_batch(&raw)
        .map_err(|e| AeError::Job(format!("key {}: {e}", line.key_id)))?;
    if batch.jobs.len() != line.ladder_jobs as usize {
        return Err(AeError::Format(format!(
            "key {}: batch has {} jobs, line declares {}",
            line.key_id,
            batch.jobs.len(),
            line.ladder_jobs
        )));
    }
    let cells: usize = batch.jobs.iter().map(|j| j.params.len()).sum();
    if cells != line.ladder_cells as usize {
        return Err(AeError::Format(format!(
            "key {}: batch has {cells} params, line declares {} cells",
            line.key_id, line.ladder_cells
        )));
    }
    Ok(batch.jobs)
}

fn job_count(job: &pb::AttackJob) -> Result<i32, AeError> {
    let first = job
        .params
        .first()
        .ok_or_else(|| AeError::Job("job without params".into()))?
        .signature_count;
    if job.params.iter().any(|p| p.signature_count != first) {
        return Err(AeError::Job("job mixes signature counts".into()));
    }
    Ok(first)
}

pub fn cost(line: &JobsLine, jobs: &[pb::AttackJob]) -> Result<u64, AeError> {
    let mut max = 0;
    for j in jobs {
        max = max.max(job_count(j)?);
    }
    Ok(u64::from(line.ladder_cells) * max as u64)
}

fn run_key(line: &JobsLine) -> Result<KeyResult, AeError> {
    let start = Instant::now();
    let jobs = decode_line(line)?;
    let mut attempts_run = 0u32;
    let mut jobs_run = 0u32;
    let mut found: Option<(Vec<u8>, Winning)> = None;
    let mut prev = 0;
    for job in jobs {
        let count = job_count(&job)?;
        if count <= prev {
            return Err(AeError::Job(format!(
                "key {}: jobs not ascending by count ({count} after {prev})",
                line.key_id
            )));
        }
        prev = count;
        let prep = worker::run::prepare_job(job)
            .map_err(|e| AeError::Job(format!("key {} count {count}: {e}", line.key_id)))?;
        let res = worker::dispatch::run_job(&prep.job, &prep.input, &prep.resolved);
        jobs_run += 1;
        for at in &res.attempts {
            attempts_run += 1;
            let outcome = pb::Outcome::try_from(at.outcome).map_err(|_| {
                AeError::Job(format!(
                    "key {}: unknown outcome code {}",
                    line.key_id, at.outcome
                ))
            })?;
            match outcome {
                pb::Outcome::Success => {
                    let Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) = &at.payload
                    else {
                        return Err(AeError::Job(format!(
                            "key {}: SUCCESS attempt without a recovered key",
                            line.key_id
                        )));
                    };
                    if found.is_none() {
                        found = Some((
                            k.to_vec(),
                            Winning {
                                bias_type: at.bias_type,
                                bias_position: at.bias_position,
                                bias_size: at.bias_size,
                                signature_count: at.signature_count,
                                normalized: at.normalized,
                                reconcile_orientation: at.reconcile_orientation,
                            },
                        ));
                    }
                }
                pb::Outcome::Failure => {}
                pb::Outcome::Error | pb::Outcome::Unspecified => {
                    return Err(AeError::Job(format!(
                        "key {}: attempt {}/{}/{}@{} returned {:?}: {:?}",
                        line.key_id,
                        at.bias_type,
                        at.bias_position,
                        at.bias_size,
                        at.signature_count,
                        outcome,
                        at.payload
                    )));
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let (outcome, private_key, winning) = match found {
        Some((k, w)) => ("recovered", Some(hex::encode(k)), Some(w)),
        None => ("not_recovered", None, None),
    };
    Ok(KeyResult {
        key_id: line.key_id.clone(),
        ladder_cells: line.ladder_cells,
        attempts_run,
        jobs_run,
        outcome: outcome.to_string(),
        private_key,
        winning,
        wall_ms: start.elapsed().as_millis() as u64,
    })
}

fn write_text(path: &Path, text: &str) -> Result<(), AeError> {
    std::fs::write(path, text).map_err(|e| AeError::Io(format!("write {}: {e}", path.display())))
}

fn to_json<T: Serialize>(v: &T) -> Result<String, AeError> {
    serde_json::to_string(v).map_err(|e| AeError::Format(format!("serialize: {e}")))
}

pub fn run(args: &AeLatticeArgs) -> Result<(), AeError> {
    if args.procs == 0 {
        return Err(AeError::Format("--procs must be >= 1".into()));
    }
    let file = read_jobs(&args.jobs_in)?;
    if let Some(key) = &args.only_key {
        let line = file
            .lines
            .iter()
            .find(|l| &l.key_id == key)
            .ok_or_else(|| AeError::Format(format!("--only-key {key:?} not in the jobs file")))?;
        let res = run_key(line)?;
        return write_text(&args.out, &to_json(&res)?);
    }
    let mut results = queue::run_all(&file, &args.out, args.procs)?;
    results.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut text = to_json(&LatticeHeader {
        schema: LATTICE_SCHEMA,
        dataset_sha256: &file.header.dataset_sha256,
        jobs_sha256: &file.sha256,
    })?;
    text.push('\n');
    for r in &results {
        text.push_str(&to_json(r)?);
        text.push('\n');
    }
    write_text(&args.out, &text)
}
