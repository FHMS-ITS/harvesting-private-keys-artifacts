use std::collections::HashSet;
use std::path::Path;

use hnp::{BiasPosition, BiasType};
use serde::Deserialize;

use super::cells::{self, MeasureCell, ResolvedCurve};
use super::error::MeasureError;

pub const MISSLIST_SCHEMA: &str = "bn.backfill.misslist/v1";

#[derive(Deserialize)]
struct MissCell {
    bias_type: String,
    bias_position: String,
    #[serde(default)]
    bias_offset: Option<u32>,
    bias_size: u32,
    signature_count: u32,
    normalized: bool,
    eliminate_alpha: bool,
    centering: bool,
    reconcile_orientation: bool,
}

#[derive(Deserialize)]
struct RawMissList {
    schema: String,
    cells: Vec<MissCell>,
    overhead_sizes: Vec<u32>,
}

pub struct MissList {
    pub cells: Vec<MeasureCell>,
    pub overhead_sizes: Vec<u32>,
}

impl MissCell {
    fn to_measure_cell(&self) -> Result<MeasureCell, MeasureError> {
        let bias_type = match self.bias_type.as_str() {
            "zero" => BiasType::Zero,
            "common" => BiasType::Common,
            other => {
                return Err(MeasureError::UnknownCell(format!(
                    "bad bias_type {other:?}"
                )))
            }
        };
        let bias_position = match (self.bias_position.as_str(), self.bias_offset) {
            ("prefix", _) => BiasPosition::Prefix,
            ("suffix", _) => BiasPosition::Suffix,
            ("offset", Some(o)) => BiasPosition::Offset(o),
            ("offset", None) => {
                return Err(MeasureError::UnknownCell(
                    "offset cell missing bias_offset".to_string(),
                ))
            }
            (other, _) => {
                return Err(MeasureError::UnknownCell(format!(
                    "bad bias_position {other:?}"
                )))
            }
        };
        Ok(MeasureCell {
            bias_type,
            bias_position,
            bias_size: self.bias_size,
            signature_count: self.signature_count,
            normalized: self.normalized,
            eliminate_alpha: self.eliminate_alpha,
            centering: self.centering,
            reconcile_orientation: self.reconcile_orientation,
        })
    }
}

pub fn load(path: &Path, rc: &ResolvedCurve) -> Result<MissList, MeasureError> {
    let bytes = std::fs::read(path)
        .map_err(|e| MeasureError::Io(format!("read miss-list {path:?}: {e}")))?;
    let raw: RawMissList = serde_json::from_slice(&bytes)
        .map_err(|e| MeasureError::Io(format!("parse miss-list {path:?}: {e}")))?;
    if raw.schema != MISSLIST_SCHEMA {
        return Err(MeasureError::Config(format!(
            "miss-list schema {:?} != {MISSLIST_SCHEMA:?}",
            raw.schema
        )));
    }

    let valid: HashSet<String> = cells::measurement_cells(rc)
        .iter()
        .map(MeasureCell::canonical)
        .collect();
    let cap = cells::max_cap(rc);

    let mut seen = HashSet::new();
    let mut out_cells = Vec::with_capacity(raw.cells.len());
    for mc in &raw.cells {
        let cell = mc.to_measure_cell()?;
        let canon = cell.canonical();
        if !valid.contains(&canon) {
            return Err(MeasureError::UnknownCell(canon));
        }
        if seen.insert(canon) {
            out_cells.push(cell);
        }
    }
    out_cells.sort_by_key(|c| c.canonical());

    let mut sizes = raw.overhead_sizes.clone();
    for &s in &sizes {
        if s < 2 || s > cap {
            return Err(MeasureError::Config(format!(
                "miss-list overhead size {s} out of [2, {cap}]"
            )));
        }
    }
    sizes.sort_unstable();
    sizes.dedup();

    Ok(MissList {
        cells: out_cells,
        overhead_sizes: sizes,
    })
}
