use hnp::{BiasPosition, BiasType, NonceBias};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub struct ParamsRow {
    pub bias: NonceBias,
    pub signature_count: u32,
    pub eliminate_alpha: bool,
    pub reduction: String,
    pub reduction_params: Value,
}

fn bias_type_from_code(code: i16) -> Option<BiasType> {
    match code {
        1 => Some(BiasType::Zero),
        2 => Some(BiasType::Common),
        _ => None,
    }
}

pub fn params_row(
    bias_type: i16,
    bias_position: i16,
    bias_size: i32,
    signature_count: i32,
    reduction: String,
    reduction_params: Value,
    eliminate_alpha: bool,
) -> Result<ParamsRow, String> {
    let bias_type = bias_type_from_code(bias_type)
        .ok_or_else(|| format!("unknown bias_type code {bias_type}"))?;
    let position = BiasPosition::from_code(bias_position)
        .ok_or_else(|| format!("unknown bias_position code {bias_position}"))?;
    if bias_size <= 0 {
        return Err(format!("bias_size must be > 0, got {bias_size}"));
    }
    if signature_count <= 0 {
        return Err(format!(
            "signature_count must be > 0, got {signature_count}"
        ));
    }
    if reduction.is_empty() {
        return Err("reduction must be non-empty".to_string());
    }
    Ok(ParamsRow {
        bias: NonceBias {
            size: bias_size as u32,
            position,
            bias_type,
        },
        signature_count: signature_count as u32,
        eliminate_alpha,
        reduction,
        reduction_params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::POSITION_OFFSET_BASE;
    use serde_json::json;

    #[test]
    fn maps_fields_to_execution_row() {
        let row = params_row(2, 1, 200, 5, "flatter".into(), json!({}), true).unwrap();
        assert_eq!(
            row.bias,
            NonceBias {
                size: 200,
                position: BiasPosition::Prefix,
                bias_type: BiasType::Common
            }
        );
        assert_eq!(row.signature_count, 5);
        assert!(row.eliminate_alpha);
        assert_eq!(row.reduction, "flatter");
    }

    #[test]
    fn decodes_offset_bias_position() {
        let row = params_row(
            1,
            POSITION_OFFSET_BASE + 64,
            128,
            8,
            "flatter".into(),
            json!({}),
            false,
        )
        .unwrap();
        assert_eq!(
            row.bias,
            NonceBias {
                size: 128,
                position: BiasPosition::Offset(64),
                bias_type: BiasType::Zero
            }
        );
        let err = params_row(
            1,
            POSITION_OFFSET_BASE,
            128,
            8,
            "flatter".into(),
            json!({}),
            false,
        )
        .unwrap_err();
        assert!(err.contains("bias_position"));
    }

    #[test]
    fn rejects_unknown_bias_type_code() {
        let err = params_row(9, 1, 200, 5, "flatter".into(), json!({}), true).unwrap_err();
        assert!(err.contains("bias_type"));
    }

    #[test]
    fn rejects_non_positive_signature_count() {
        let err = params_row(1, 1, 200, 0, "flatter".into(), json!({}), true).unwrap_err();
        assert!(err.contains("signature_count"));
    }

    #[test]
    fn rejects_empty_reduction() {
        let err = params_row(1, 1, 200, 5, String::new(), json!({}), true).unwrap_err();
        assert!(err.contains("reduction"));
    }
}
