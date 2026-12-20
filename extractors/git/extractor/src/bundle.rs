use std::collections::HashMap;

use crate::curve::proto_value;
use crate::recover::RecoveredGroup;
use crate::sink::pb;

pub fn assemble_bundles(groups: Vec<RecoveredGroup>, source: &str) -> Vec<pb::Bundle> {
    let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut bundles: Vec<pb::Bundle> = Vec::new();

    for group in groups {
        let key_scheme = group
            .sigs
            .first()
            .expect("recover_groups emits only non-empty groups")
            .scheme
            .as_str();
        let signatures: Vec<pb::Signature> = group
            .sigs
            .iter()
            .map(|s| {
                let (repo, commit) = split_artifact(&s.artifact);
                pb::Signature {
                    msg_hash: s.msg_hash.clone(),
                    r: s.r.clone(),
                    s: s.s.clone(),
                    metadata: HashMap::from([
                        ("repo".to_string(), repo),
                        ("commit".to_string(), commit),
                        ("scheme".to_string(), s.scheme.as_str().to_string()),
                    ]),
                    eddsa_nonce_hash: Default::default(),
                }
            })
            .collect();

        match index.get(&group.compressed_pubkey) {
            Some(&i) => bundles[i].signatures.extend(signatures),
            None => {
                index.insert(group.compressed_pubkey.clone(), bundles.len());
                bundles.push(pb::Bundle {
                    pubkey: group.compressed_pubkey,
                    curve: proto_value(group.curve),
                    algo: pb::Algo::Ecdsa as i32,
                    source: source.to_string(),
                    pubkey_metadata: HashMap::from([
                        ("key_id".to_string(), group.key_id),
                        ("key_scheme".to_string(), key_scheme.to_string()),
                    ]),
                    signatures,
                });
            }
        }
    }
    bundles
}

fn split_artifact(artifact: &str) -> (String, String) {
    match artifact.rsplit_once('/') {
        Some((repo, commit)) => (repo.to_string(), commit.to_string()),
        None => (String::new(), artifact.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::Scheme;
    use crate::recover::{RecoveredGroup, RecoveredSig};
    use curve_ops::Curve;

    fn group(key_id: &str, pubkey: &[u8], artifact: &str) -> RecoveredGroup {
        RecoveredGroup {
            key_id: key_id.to_string(),
            curve: Curve::Secp256r1,
            compressed_pubkey: pubkey.to_vec(),
            sigs: vec![RecoveredSig {
                artifact: artifact.to_string(),
                scheme: Scheme::Ssh,
                msg_hash: vec![1; 32],
                r: vec![2; 32],
                s: vec![3; 32],
            }],
        }
    }

    #[test]
    fn merges_groups_sharing_a_pubkey() {
        let bundles = assemble_bundles(
            vec![
                group("ssh:a", b"KEY1", "octocat/hello/abc123"),
                group("ssh:b", b"KEY2", "octocat/world/def456"),
                group("ssh:a2", b"KEY1", "octocat/again/ff00aa"),
            ],
            "git",
        );
        assert_eq!(bundles.len(), 2);
        assert_eq!(bundles[0].pubkey, b"KEY1");
        assert_eq!(bundles[0].signatures.len(), 2);
        assert_eq!(bundles[0].curve, pb::Curve::Secp256r1 as i32);
        assert_eq!(bundles[0].algo, pb::Algo::Ecdsa as i32);
        assert_eq!(bundles[0].source, "git");
        assert_eq!(bundles[0].signatures[0].metadata["repo"], "octocat/hello");
        assert_eq!(bundles[0].signatures[0].metadata["commit"], "abc123");
        assert_eq!(bundles[0].signatures[0].metadata["scheme"], "ssh");
        assert_eq!(bundles[0].pubkey_metadata["key_scheme"], "ssh");
    }
}
