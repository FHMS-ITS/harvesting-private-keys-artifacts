use hnp::{BiasPosition, BiasType};

use crate::cellargs::normalized_invalid_for_class;

pub struct Unit {
    pub group: usize,
    pub normalized: bool,
}

pub fn cell_seed(base: u64, group: usize, bias_size: u32, normalized: bool) -> u64 {
    let norm_mix: u64 = if normalized { 1 } else { 0 };
    base ^ (group as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (bias_size as u64).wrapping_mul(0xD1B5_4A32_D192_ED03)
        ^ norm_mix.wrapping_mul(0xC2B2_AE3D_27D4_EB4F)
}

pub fn enumerate_units(
    group_classes: &[(BiasType, BiasPosition)],
    normalized: &[bool],
) -> Vec<Unit> {
    let mut units = Vec::with_capacity(group_classes.len() * normalized.len());
    for (group, &(bias_type, bias_position)) in group_classes.iter().enumerate() {
        if normalized_invalid_for_class(bias_type, bias_position) {
            units.push(Unit {
                group,
                normalized: false,
            });
        } else {
            for &norm in normalized {
                units.push(Unit {
                    group,
                    normalized: norm,
                });
            }
        }
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_seed_is_deterministic_and_orientation_sensitive() {
        assert_eq!(cell_seed(7, 0, 6, false), cell_seed(7, 0, 6, false));
        assert_ne!(cell_seed(7, 0, 6, false), cell_seed(7, 0, 6, true));
        assert_ne!(cell_seed(7, 0, 6, false), cell_seed(7, 1, 6, false));
    }

    #[test]
    fn enumerate_gates_raw_only_classes() {
        let classes = [
            (BiasType::Zero, BiasPosition::Prefix),
            (BiasType::Common, BiasPosition::Prefix),
            (BiasType::Zero, BiasPosition::Offset(64)),
        ];
        let units = enumerate_units(&classes, &[false, true]);
        assert_eq!(units.len(), 4);
        assert_eq!((units[0].group, units[0].normalized), (0, false));
        assert_eq!((units[1].group, units[1].normalized), (0, true));
        assert_eq!((units[2].group, units[2].normalized), (1, false));
        assert_eq!((units[3].group, units[3].normalized), (2, false));
    }
}
