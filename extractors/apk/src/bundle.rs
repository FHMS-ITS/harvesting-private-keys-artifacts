use std::collections::HashMap;

use crate::extract::ApkSig;
use crate::sink::pb;

pub fn assemble_bundles(sigs: Vec<ApkSig>, source: &str, apk_path: &str) -> Vec<pb::Bundle> {
    let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut bundles: Vec<pb::Bundle> = Vec::new();

    for sig in sigs {
        let signature = pb::Signature {
            msg_hash: sig.msg_hash,
            r: sig.r,
            s: sig.s,
            metadata: HashMap::from([
                ("apk_path".to_string(), apk_path.to_string()),
                ("scheme".to_string(), sig.scheme.to_string()),
                ("sig_alg_id".to_string(), format!("0x{:04x}", sig.alg_id)),
            ]),
            eddsa_nonce_hash: Default::default(),
        };
        match index.get(&sig.compressed_pubkey) {
            Some(&i) => bundles[i].signatures.push(signature),
            None => {
                index.insert(sig.compressed_pubkey.clone(), bundles.len());
                bundles.push(pb::Bundle {
                    pubkey: sig.compressed_pubkey,
                    curve: sig.curve.proto_value(),
                    algo: pb::Algo::Ecdsa as i32,
                    source: source.to_string(),
                    pubkey_metadata: HashMap::new(),
                    signatures: vec![signature],
                });
            }
        }
    }
    bundles
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::EcCurve;

    fn sig(pubkey: &[u8], hash: u8) -> ApkSig {
        ApkSig {
            compressed_pubkey: pubkey.to_vec(),
            curve: EcCurve::P256,
            msg_hash: vec![hash; 32],
            r: vec![1; 32],
            s: vec![2; 32],
            alg_id: 0x0201,
            scheme: "v2",
        }
    }

    #[test]
    fn groups_by_pubkey_preserving_order() {
        let bundles = assemble_bundles(
            vec![sig(b"AAAA", 1), sig(b"BBBB", 9), sig(b"AAAA", 2)],
            "apk",
            "/x/app.apk",
        );
        assert_eq!(bundles.len(), 2);
        assert_eq!(bundles[0].pubkey, b"AAAA");
        assert_eq!(bundles[0].signatures.len(), 2);
        assert_eq!(bundles[1].pubkey, b"BBBB");
        assert_eq!(bundles[1].signatures.len(), 1);

        let b0 = &bundles[0];
        assert_eq!(b0.curve, pb::Curve::Secp256r1 as i32);
        assert_eq!(b0.algo, pb::Algo::Ecdsa as i32);
        assert_eq!(b0.source, "apk");
        assert_eq!(b0.signatures[0].metadata["apk_path"], "/x/app.apk");
        assert_eq!(b0.signatures[0].metadata["sig_alg_id"], "0x0201");
        assert_eq!(b0.signatures[0].metadata["scheme"], "v2");
    }
}
