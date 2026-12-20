use std::path::PathBuf;

use biased_nonces_schemas::biased_nonces::v1 as pb;
use prost::bytes::Bytes;
use prost::Message;

fn canon_pubkey() -> Vec<u8> {
    let mut v = vec![0x02u8];
    let gx = [
        0x79u8, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B,
        0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8,
        0x17, 0x98,
    ];
    v.extend_from_slice(&gx);
    v
}

fn canon_priv() -> Vec<u8> {
    let mut v = vec![0x00u8; 31];
    v.push(0x01u8);
    v
}

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas/testdata")
        .join(name)
}

fn canonical_result() -> pb::AttackJobResult {
    pb::AttackJobResult {
        job_id: Bytes::from(vec![0x22u8; 16]),
        pubkey: Bytes::from(canon_pubkey()),
        curve: pb::Curve::Secp256k1 as i32,
        algo: pb::Algo::Ecdsa as i32,
        source: "test".into(),
        attempts: vec![
            pb::AttemptResult {
                bias_type: pb::BiasType::Zero as i32,
                bias_position: 1,
                bias_size: 4,
                signature_count: 100,
                normalized: false,
                outcome: pb::Outcome::Failure as i32,
                wall_time_us: 12345,
                completed_at_ms: 1_700_000_000_001,
                payload: None,
                windows_tried: 1,
                ..Default::default()
            },
            pb::AttemptResult {
                bias_type: pb::BiasType::Common as i32,
                bias_position: 2,
                bias_size: 6,
                signature_count: 150,
                normalized: true,
                outcome: pb::Outcome::Success as i32,
                wall_time_us: 67890,
                completed_at_ms: 1_700_000_000_002,
                payload: Some(pb::attempt_result::Payload::RecoveredPrivateKey(
                    Bytes::from(canon_priv()),
                )),
                windows_tried: 3,
                winning_offset: 2,
                ..Default::default()
            },
        ],
        recovery_signatures: vec![],
        ..Default::default()
    }
}

#[test]
fn attack_job_result_round_trips() {
    let msg = canonical_result();
    let mut buf = Vec::new();
    msg.encode(&mut buf).expect("encode");
    let decoded = pb::AttackJobResult::decode(&buf[..]).expect("decode");
    assert_eq!(msg, decoded);
}

#[test]
fn signature_round_trips() {
    let mut metadata = std::collections::HashMap::new();
    metadata.insert("blk".to_string(), "850000".to_string());
    let msg = pb::Signature {
        msg_hash: Bytes::from(vec![0x11u8; 32]),
        r: Bytes::from(vec![0x22u8; 32]),
        s: Bytes::from(vec![0x33u8; 32]),
        metadata,
        eddsa_nonce_hash: Bytes::from(vec![0x44u8; 32]),
    };
    let mut buf = Vec::new();
    msg.encode(&mut buf).expect("encode");
    let decoded = pb::Signature::decode(&buf[..]).expect("decode");
    assert_eq!(msg, decoded);
}

#[test]
fn attack_job_from_go_golden() {
    let path = testdata("attack_job.golden.pb");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("go-produced golden missing at {path:?}: {e}"));
    let job = pb::AttackJob::decode(&bytes[..]).expect("decode go golden");
    assert_eq!(job.job_id.as_ref(), vec![0x11u8; 16].as_slice());
    assert_eq!(job.pubkey.as_ref(), canon_pubkey().as_slice());
    assert_eq!(job.curve, pb::Curve::Secp256k1 as i32);
    assert_eq!(job.algo, pb::Algo::Ecdsa as i32);
    assert_eq!(
        job.params,
        vec![
            pb::AttackParam {
                bias_type: pb::BiasType::Zero as i32,
                bias_position: 1,
                bias_size: 4,
                signature_count: 100,
                normalized: false,
                reduction: "flatter".to_string(),
                reduction_params: "{}".to_string(),
                eliminate_alpha: true,
                centering: true,
                reconcile_orientation: false,
                window_offsets: vec![0],
                window_ingest_offsets: vec![0],
            },
            pb::AttackParam {
                bias_type: pb::BiasType::Common as i32,
                bias_position: 2,
                bias_size: 6,
                signature_count: 150,
                normalized: true,
                reduction: "bkz".to_string(),
                reduction_params: "{\"block_size\":20}".to_string(),
                eliminate_alpha: true,
                centering: false,
                reconcile_orientation: true,
                window_offsets: vec![0],
                window_ingest_offsets: vec![0],
            },
        ]
    );
}

#[test]
fn attack_job_result_golden() {
    let path = testdata("attack_job_result.golden.pb");
    let mut buf = Vec::new();
    canonical_result().encode(&mut buf).expect("encode");

    if std::env::var("UPDATE_GOLDEN").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
        std::fs::write(&path, &buf).expect("write golden");
        return;
    }
    let existing = std::fs::read(&path).unwrap_or_else(|e| {
        panic!("golden missing at {path:?} (run once with UPDATE_GOLDEN=1 to create): {e}")
    });
    let decoded = pb::AttackJobResult::decode(&existing[..]).expect("decode existing golden");
    assert_eq!(decoded, canonical_result());
}
