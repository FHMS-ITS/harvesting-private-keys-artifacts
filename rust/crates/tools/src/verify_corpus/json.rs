use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use biased_nonces_schemas::biased_nonces::v1 as pb;
use serde_json::{json, Map, Value};

use super::error::VerifyCorpusError;

pub fn encode_case(case: &pb::VerifyCase) -> Result<String, VerifyCorpusError> {
    let mut root = Map::new();
    root.insert("id".into(), Value::String(case.id.clone()));
    root.insert(
        "bundle".into(),
        encode_bundle(case.bundle.as_ref().ok_or_else(|| {
            VerifyCorpusError::Json("VerifyCase.bundle is required".to_string())
        })?)?,
    );
    root.insert(
        "expected".into(),
        encode_expected(case.expected.as_ref().ok_or_else(|| {
            VerifyCorpusError::Json("VerifyCase.expected is required".to_string())
        })?),
    );
    root.insert("origin".into(), Value::String(origin_name(case.origin)));
    root.insert(
        "submissionPath".into(),
        Value::String(submission_path_name(case.submission_path)),
    );
    root.insert("tags".into(), encode_tags(&case.tags));
    serde_json::to_string(&Value::Object(root))
        .map_err(|e| VerifyCorpusError::Json(format!("serialise VerifyCase: {e}")))
}

fn encode_bundle(bundle: &pb::Bundle) -> Result<Value, VerifyCorpusError> {
    let mut signatures = Vec::with_capacity(bundle.signatures.len());
    for sig in &bundle.signatures {
        signatures.push(encode_signature(sig));
    }
    Ok(json!({
        "pubkey": b64(&bundle.pubkey),
        "curve": curve_name(bundle.curve),
        "algo": algo_name(bundle.algo),
        "source": bundle.source,
        "pubkeyMetadata": encode_tags(&bundle.pubkey_metadata),
        "signatures": signatures,
    }))
}

fn encode_signature(sig: &pb::Signature) -> Value {
    let mut obj = Map::new();
    obj.insert("msgHash".into(), b64(&sig.msg_hash));
    obj.insert("r".into(), b64(&sig.r));
    obj.insert("s".into(), b64(&sig.s));
    obj.insert("metadata".into(), encode_tags(&sig.metadata));
    if !sig.eddsa_nonce_hash.is_empty() {
        obj.insert("eddsaNonceHash".into(), b64(&sig.eddsa_nonce_hash));
    }
    Value::Object(obj)
}

fn encode_expected(expected: &pb::ExpectedOutcome) -> Value {
    json!({
        "terminalState": key_state_name(expected.terminal_state),
        "recoveredPrivateKey": b64(&expected.recovered_private_key),
    })
}

fn encode_tags<S>(map: &std::collections::HashMap<String, String, S>) -> Value
where
    S: std::hash::BuildHasher,
{
    let mut sorted: Vec<_> = map.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut obj = Map::new();
    for (k, v) in sorted {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

fn b64(bytes: &[u8]) -> Value {
    Value::String(STANDARD.encode(bytes))
}

fn curve_name(v: i32) -> String {
    pb::Curve::try_from(v)
        .map(|c| c.as_str_name().to_string())
        .unwrap_or_else(|_| "CURVE_UNSPECIFIED".to_string())
}

fn algo_name(v: i32) -> String {
    pb::Algo::try_from(v)
        .map(|c| c.as_str_name().to_string())
        .unwrap_or_else(|_| "ALGO_UNSPECIFIED".to_string())
}

fn key_state_name(v: i32) -> String {
    pb::KeyState::try_from(v)
        .map(|c| c.as_str_name().to_string())
        .unwrap_or_else(|_| "KEY_STATE_UNSPECIFIED".to_string())
}

fn origin_name(v: i32) -> String {
    pb::Origin::try_from(v)
        .map(|c| c.as_str_name().to_string())
        .unwrap_or_else(|_| "ORIGIN_UNSPECIFIED".to_string())
}

fn submission_path_name(v: i32) -> String {
    pb::SubmissionPath::try_from(v)
        .map(|c| c.as_str_name().to_string())
        .unwrap_or_else(|_| "SUBMISSION_PATH_UNSPECIFIED".to_string())
}
