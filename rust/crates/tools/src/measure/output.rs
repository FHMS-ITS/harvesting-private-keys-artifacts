use hnp::{BiasPosition, BiasType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::cells::MeasureCell;

pub const TIMING_SCHEMA: &str = "bn.backfill.timing/v1";

#[derive(Serialize)]
pub struct TimingTable {
    pub schema: &'static str,
    pub curve: String,
    pub algo: String,
    pub reduction: String,
    pub reduction_params: Value,
    pub units: &'static str,
    pub provenance: Provenance,
    pub per_job_overhead: Vec<OverheadPoint>,
    pub cells: Vec<OutputCell>,
}

#[derive(Serialize)]
pub struct Provenance {
    pub measured_on: &'static str,
    pub reps: u32,
    pub openblas_threads: Option<u32>,
    pub jobs: u32,
}

pub const MEASURED_ON: &str = "idle-fleet-down-min-of-reps";

pub const MEASURED_ON_PARALLEL: &str = "parallel-contended-min-of-reps";

#[derive(Serialize, Deserialize)]
pub struct OverheadPoint {
    pub snapshot_size: u32,
    pub t_overhead_seconds: f64,
}

#[derive(Serialize, Deserialize)]
pub struct OutputCell {
    pub bias_type: String,
    pub bias_position: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias_offset: Option<u32>,
    pub bias_size: u32,
    pub signature_count: u32,
    pub normalized: bool,
    pub eliminate_alpha: bool,
    pub centering: bool,
    pub reconcile_orientation: bool,
    pub t_full_seconds: f64,
}

impl OutputCell {
    pub fn new(cell: &MeasureCell, t_full_seconds: f64) -> OutputCell {
        let (bias_position, bias_offset) = match cell.bias_position {
            BiasPosition::Prefix => ("prefix", None),
            BiasPosition::Suffix => ("suffix", None),
            BiasPosition::Offset(o) => ("offset", Some(o)),
        };
        OutputCell {
            bias_type: match cell.bias_type {
                BiasType::Zero => "zero",
                BiasType::Common => "common",
            }
            .to_string(),
            bias_position: bias_position.to_string(),
            bias_offset,
            bias_size: cell.bias_size,
            signature_count: cell.signature_count,
            normalized: cell.normalized,
            eliminate_alpha: cell.eliminate_alpha,
            centering: cell.centering,
            reconcile_orientation: cell.reconcile_orientation,
            t_full_seconds,
        }
    }

    pub fn canonical(&self) -> String {
        let off = match (self.bias_position.as_str(), self.bias_offset) {
            ("offset", Some(o)) => o.to_string(),
            _ => "-".to_string(),
        };
        format!(
            "{}|{}|{off}|{}|{}|{}|{}|{}|{}",
            self.bias_type,
            self.bias_position,
            self.bias_size,
            self.signature_count,
            self.normalized,
            self.eliminate_alpha,
            self.centering,
            self.reconcile_orientation,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(bias_type: BiasType, bias_position: BiasPosition) -> MeasureCell {
        MeasureCell {
            bias_type,
            bias_position,
            bias_size: 33,
            signature_count: 7,
            normalized: false,
            eliminate_alpha: !matches!(bias_position, BiasPosition::Offset(_)),
            centering: false,
            reconcile_orientation: false,
        }
    }

    #[test]
    fn output_cell_canonical_round_trips_with_measure_cell() {
        for c in [
            cell(BiasType::Zero, BiasPosition::Prefix),
            cell(BiasType::Zero, BiasPosition::Suffix),
            cell(BiasType::Common, BiasPosition::Prefix),
            cell(BiasType::Zero, BiasPosition::Offset(64)),
            cell(BiasType::Common, BiasPosition::Offset(96)),
        ] {
            let oc = OutputCell::new(&c, 1.5);
            assert_eq!(oc.canonical(), c.canonical(), "canonical drift for {c:?}");
        }
    }
}
