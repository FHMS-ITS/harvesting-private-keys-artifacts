use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};

use crate::cellargs::Algo;
use crate::reduction::ReductionSpec;

#[derive(Debug, Clone)]
pub struct CellSpec {
    pub curve: Curve,
    pub algo: Algo,
    pub bias_type: BiasType,
    pub bias_position: BiasPosition,
    pub eliminate_alpha: bool,
    pub reduction: ReductionSpec,
    pub normalized: bool,
}
