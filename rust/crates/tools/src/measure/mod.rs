pub mod cells;
pub mod ckpt;
pub mod cli;
pub mod error;
pub mod fullattempt;
pub mod misslist;
pub mod output;
pub mod overhead;
pub mod shards;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use cells::MeasureCell;
use ckpt::Manifest;
use cli::Resolved;
use error::MeasureError;
use output::{OutputCell, OverheadPoint};
use sha2::{Digest, Sha256};

fn resolve_cells(r: &Resolved) -> cells::ResolvedCurve {
    match r.curve {
        cli::MeasureCurve::Weierstrass(c) => r.config.resolve(c, r.algo.name()),
        cli::MeasureCurve::Eddsa(e) => r.config.resolve_eddsa(e, r.algo.name()),
    }
}

fn ckpt_dir_for(out: &Path) -> PathBuf {
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(".ckpt");
    out.with_file_name(name)
}

fn n_cell_shards(requested_shards: usize, n_cells: usize) -> usize {
    requested_shards.min(n_cells.max(1))
}

pub fn run(args: &cli::MeasureArgs) -> Result<(), MeasureError> {
    let r = args.resolve()?;
    let rc = resolve_cells(&r);
    let (cells, overhead_sizes): (Vec<MeasureCell>, Vec<u32>) = match &r.cells {
        None => (
            cells::measurement_cells(&rc),
            (2..=cells::max_cap(&rc)).collect(),
        ),
        Some(path) => {
            let ml = misslist::load(path, &rc)?;
            (ml.cells, ml.overhead_sizes)
        }
    };
    let n_shards = n_cell_shards(r.shards, cells.len());
    let ckpt_dir = ckpt_dir_for(&r.out);

    let config_bytes = std::fs::read(args.config.as_path())
        .map_err(|e| MeasureError::Io(format!("read config {:?}: {e}", args.config)))?;
    let expected = Manifest {
        schema: ckpt::CKPT_SCHEMA.to_string(),
        curve: r.curve.canonical_name().to_string(),
        algo: r.algo.name().to_string(),
        reduction: r.reduction.name().to_string(),
        reduction_params: r.reduction.params_json(),
        reps: r.reps,
        seed: r.seed,
        config_sha256: hex::encode(Sha256::digest(&config_bytes)),
        cells_sha256: ckpt::cells_sha256(&cells),
        n_shards: n_shards as u32,
    };

    if let Some(shard) = r.only_unit {
        Manifest::load(&ckpt_dir)?.ensure_matches(&expected)?;
        return measure_shard(&r, &cells, &overhead_sizes, n_shards, &ckpt_dir, shard);
    }

    std::fs::create_dir_all(&ckpt_dir)
        .map_err(|e| MeasureError::Io(format!("create checkpoint dir {ckpt_dir:?}: {e}")))?;
    if Manifest::manifest_exists(&ckpt_dir) {
        Manifest::load(&ckpt_dir)?.ensure_matches(&expected)?;
    }
    expected.write(&ckpt_dir)?;

    let total_work = n_shards + 1;
    let actual_jobs = if r.jobs == 1 {
        for shard in 0..total_work {
            measure_shard(&r, &cells, &overhead_sizes, n_shards, &ckpt_dir, shard)?;
        }
        1
    } else {
        shards::fan_out(r.jobs, total_work)?;
        r.jobs.min(total_work)
    };

    finalize(
        &r,
        &cells,
        &overhead_sizes,
        n_shards,
        &ckpt_dir,
        actual_jobs,
    )
}

fn measure_shard(
    r: &Resolved,
    cells: &[MeasureCell],
    overhead_sizes: &[u32],
    n_shards: usize,
    ckpt_dir: &Path,
    shard: usize,
) -> Result<(), MeasureError> {
    if shard == n_shards {
        return measure_overhead_shard(r, overhead_sizes, ckpt_dir);
    }
    let path = ckpt::shard_path(ckpt_dir, shard as u32);
    let (done, truncate) = ckpt::scan_jsonl::<OutputCell>(&path)?;
    let done: HashSet<String> = done.iter().map(OutputCell::canonical).collect();
    let mut file = ckpt::open_appender(&path, truncate)?;
    for (i, cell) in cells.iter().enumerate() {
        if i % n_shards != shard {
            continue;
        }
        if done.contains(&cell.canonical()) {
            continue;
        }
        let dur =
            fullattempt::measure_full_attempt(cell, r.curve, r.algo, &r.reduction, r.reps, r.seed)?;
        ckpt::append_record(&mut file, &OutputCell::new(cell, dur.as_secs_f64()))?;
    }
    Ok(())
}

fn measure_overhead_shard(
    r: &Resolved,
    overhead_sizes: &[u32],
    ckpt_dir: &Path,
) -> Result<(), MeasureError> {
    let path = ckpt::overhead_path(ckpt_dir);
    let (done, truncate) = ckpt::scan_jsonl::<OverheadPoint>(&path)?;
    let done: HashSet<u32> = done.iter().map(|o| o.snapshot_size).collect();
    let mut file = ckpt::open_appender(&path, truncate)?;
    for &s in overhead_sizes {
        if done.contains(&s) {
            continue;
        }
        let dur = overhead::measure_snapshot_decode(r.curve, r.algo, s, r.reps, r.seed)?;
        ckpt::append_record(
            &mut file,
            &OverheadPoint {
                snapshot_size: s,
                t_overhead_seconds: dur.as_secs_f64(),
            },
        )?;
    }
    Ok(())
}

fn finalize(
    r: &Resolved,
    cells: &[MeasureCell],
    overhead_sizes: &[u32],
    n_shards: usize,
    ckpt_dir: &Path,
    actual_jobs: usize,
) -> Result<(), MeasureError> {
    let mut by_coord: HashMap<String, OutputCell> = HashMap::new();
    for shard in 0..n_shards {
        let (recs, _truncate) =
            ckpt::scan_jsonl::<OutputCell>(&ckpt::shard_path(ckpt_dir, shard as u32))?;
        for rec in recs {
            let coord = rec.canonical();
            if by_coord.insert(coord.clone(), rec).is_some() {
                return Err(MeasureError::DuplicateCell(coord));
            }
        }
    }
    let mut out_cells = Vec::with_capacity(cells.len());
    for cell in cells {
        let coord = cell.canonical();
        match by_coord.remove(&coord) {
            Some(rec) => out_cells.push(rec),
            None => return Err(MeasureError::MissingCell(coord)),
        }
    }
    if let Some((coord, _)) = by_coord.into_iter().next() {
        return Err(MeasureError::DuplicateCell(coord));
    }

    let (over, _truncate) = ckpt::scan_jsonl::<OverheadPoint>(&ckpt::overhead_path(ckpt_dir))?;
    let mut over_by_size: HashMap<u32, OverheadPoint> = HashMap::new();
    for o in over {
        let size = o.snapshot_size;
        if over_by_size.insert(size, o).is_some() {
            return Err(MeasureError::DuplicateCell(format!(
                "overhead snapshot_size {size}"
            )));
        }
    }
    let mut overhead = Vec::new();
    for &s in overhead_sizes {
        match over_by_size.remove(&s) {
            Some(o) => overhead.push(o),
            None => return Err(MeasureError::MissingOverhead(s)),
        }
    }

    let measured_on = if actual_jobs <= 1 {
        output::MEASURED_ON
    } else {
        output::MEASURED_ON_PARALLEL
    };
    let table = output::TimingTable {
        schema: output::TIMING_SCHEMA,
        curve: r.curve.canonical_name().to_string(),
        algo: r.algo.name().to_string(),
        reduction: r.reduction.name().to_string(),
        reduction_params: r.reduction.params_json(),
        units: "seconds",
        provenance: output::Provenance {
            measured_on,
            reps: r.reps,
            openblas_threads: std::env::var("OPENBLAS_NUM_THREADS")
                .ok()
                .and_then(|v| v.parse().ok()),
            jobs: actual_jobs as u32,
        },
        per_job_overhead: overhead,
        cells: out_cells,
    };

    let json = serde_json::to_string_pretty(&table)
        .map_err(|e| MeasureError::Io(format!("serialize table: {e}")))?;
    let tmp = tmp_sibling(&r.out);
    std::fs::write(&tmp, json).map_err(|e| MeasureError::Io(format!("write {tmp:?}: {e}")))?;
    std::fs::rename(&tmp, &r.out)
        .map_err(|e| MeasureError::Io(format!("rename {tmp:?} -> {:?}: {e}", r.out)))?;
    std::fs::remove_dir_all(ckpt_dir)
        .map_err(|e| MeasureError::Io(format!("remove checkpoint dir {ckpt_dir:?}: {e}")))?;
    Ok(())
}

fn tmp_sibling(out: &Path) -> PathBuf {
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    out.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const TINY_CONFIG: &str = r#"{"curves":{"SECP256K1":{
        "reduction":"flatter","reduction_params":{},
        "algos":{"ECDSA":{"end":{
            "zero_prefix":{"bias_loss":2,"min_bias":250},
            "zero_suffix":{"bias_loss":2,"min_bias":250},
            "common_prefix":{"bias_loss":2,"min_bias":250},
            "common_suffix":{"bias_loss":2,"min_bias":250},
            "zero_prefix_normalized":{"bias_loss":2,"min_bias":250},
            "zero_suffix_normalized":{"bias_loss":2,"min_bias":250}}}}}}}"#;

    fn tiny(dir: &Path) -> (Resolved, Vec<MeasureCell>, Vec<u32>) {
        let config_path = dir.join("params.json");
        fs::write(&config_path, TINY_CONFIG).unwrap();
        let args = cli::MeasureArgs {
            curve: "SECP256K1".into(),
            algo: "ECDSA".into(),
            reduction: "flatter".into(),
            rhf: None,
            delta: None,
            eta: None,
            block_size: None,
            max_loops: None,
            precision: None,
            config: config_path,
            reps: 1,
            out: dir.join("timing.json"),
            seed: 0,
            jobs: Some(1),
            shards: Some(1),
            only_unit: None,
            cells: None,
        };
        let r = args.resolve().unwrap();
        let rc = super::resolve_cells(&r);
        let cells = cells::measurement_cells(&rc);
        let overhead_sizes: Vec<u32> = (2..=cells::max_cap(&rc)).collect();
        (r, cells, overhead_sizes)
    }

    #[test]
    fn n_cell_shards_caps_to_cell_count_and_floors_at_one() {
        assert_eq!(n_cell_shards(1024, 5), 5);
        assert_eq!(n_cell_shards(1024, 212_776), 1024);
        assert_eq!(n_cell_shards(8, 0), 1);
    }

    #[test]
    fn measure_shard_skips_already_measured_cells() {
        let dir = tempfile::tempdir().unwrap();
        let (r, cells, overhead_sizes) = tiny(dir.path());
        let ckpt = ckpt_dir_for(&r.out);
        fs::create_dir_all(&ckpt).unwrap();

        const SENTINEL: f64 = 999.0;
        let mut f = ckpt::open_appender(&ckpt::shard_path(&ckpt, 0), None).unwrap();
        ckpt::append_record(&mut f, &OutputCell::new(&cells[0], SENTINEL)).unwrap();
        drop(f);

        measure_shard(&r, &cells, &overhead_sizes, 1, &ckpt, 0).unwrap();

        let (recs, _) = ckpt::scan_jsonl::<OutputCell>(&ckpt::shard_path(&ckpt, 0)).unwrap();
        assert_eq!(recs.len(), cells.len(), "every cell present exactly once");
        let seeded = recs
            .iter()
            .find(|c| c.canonical() == cells[0].canonical())
            .unwrap();
        assert_eq!(
            seeded.t_full_seconds, SENTINEL,
            "the pre-measured cell was skipped, not re-measured"
        );
    }

    #[test]
    fn finalize_fails_loud_on_a_missing_cell() {
        let dir = tempfile::tempdir().unwrap();
        let (r, cells, overhead_sizes) = tiny(dir.path());
        let ckpt = ckpt_dir_for(&r.out);
        fs::create_dir_all(&ckpt).unwrap();

        let mut f = ckpt::open_appender(&ckpt::shard_path(&ckpt, 0), None).unwrap();
        for c in &cells[..cells.len() - 1] {
            ckpt::append_record(&mut f, &OutputCell::new(c, 1.0)).unwrap();
        }
        drop(f);
        let mut of = ckpt::open_appender(&ckpt::overhead_path(&ckpt), None).unwrap();
        for &s in &overhead_sizes {
            ckpt::append_record(
                &mut of,
                &OverheadPoint {
                    snapshot_size: s,
                    t_overhead_seconds: 1.0,
                },
            )
            .unwrap();
        }
        drop(of);

        let err = finalize(&r, &cells, &overhead_sizes, 1, &ckpt, 1).unwrap_err();
        assert!(
            matches!(err, MeasureError::MissingCell(ref c) if *c == cells[cells.len()-1].canonical()),
            "expected MissingCell for the omitted cell, got {err}"
        );
    }

    #[test]
    fn finalize_marks_intrinsic_vs_contended_by_actual_jobs() {
        for (jobs, want_marker) in [
            (1usize, output::MEASURED_ON),
            (4, output::MEASURED_ON_PARALLEL),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (r, cells, overhead_sizes) = tiny(dir.path());
            let ckpt = ckpt_dir_for(&r.out);
            fs::create_dir_all(&ckpt).unwrap();

            let mut f = ckpt::open_appender(&ckpt::shard_path(&ckpt, 0), None).unwrap();
            for c in &cells {
                ckpt::append_record(&mut f, &OutputCell::new(c, 1.0)).unwrap();
            }
            drop(f);
            let mut of = ckpt::open_appender(&ckpt::overhead_path(&ckpt), None).unwrap();
            for &s in &overhead_sizes {
                ckpt::append_record(
                    &mut of,
                    &OverheadPoint {
                        snapshot_size: s,
                        t_overhead_seconds: 1.0,
                    },
                )
                .unwrap();
            }
            drop(of);

            finalize(&r, &cells, &overhead_sizes, 1, &ckpt, jobs).unwrap();
            let table: serde_json::Value =
                serde_json::from_slice(&fs::read(&r.out).unwrap()).unwrap();
            assert_eq!(table["provenance"]["measured_on"], want_marker);
            assert_eq!(table["provenance"]["jobs"], jobs as u64);
            assert!(
                !ckpt.exists(),
                "finalize removes the checkpoint dir on success"
            );
        }
    }
}
