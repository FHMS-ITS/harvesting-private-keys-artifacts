use anyhow::{anyhow, Result};
use curve_ops::Curve;

use crate::pgp::parse_public_key_block;

pub trait Keyserver {
    fn fetch(&self, key_id: &str) -> Result<Option<String>>;
}

pub struct HkpKeyserver {
    servers: Vec<String>,
}

impl Default for HkpKeyserver {
    fn default() -> Self {
        Self {
            servers: vec![
                "https://keys.openpgp.org".to_string(),
                "https://keyserver.ubuntu.com".to_string(),
                "https://pgp.mit.edu".to_string(),
            ],
        }
    }
}

impl Keyserver for HkpKeyserver {
    fn fetch(&self, key_id: &str) -> Result<Option<String>> {
        let id = key_id.to_uppercase().replace("0X", "");
        for server in &self.servers {
            let url = format!("{server}/pks/lookup?op=get&search=0x{id}&options=mr");
            match ureq::get(&url).call() {
                Ok(resp) => {
                    let body = resp
                        .into_string()
                        .map_err(|e| anyhow!("read keyserver body from {server}: {e}"))?;
                    return Ok(Some(body));
                }
                Err(ureq::Error::Status(404, _)) => continue,
                Err(ureq::Error::Status(code, _)) => {
                    tracing::warn!("keyserver {server}: HTTP {code}");
                    continue;
                }
                Err(e) => {
                    tracing::warn!("keyserver {server}: {e}");
                    continue;
                }
            }
        }
        Ok(None)
    }
}

pub fn lookup_ecdsa_key(ks: &dyn Keyserver, key_id: &str) -> Result<Option<(Curve, Vec<u8>)>> {
    let Some(armor) = ks.fetch(key_id)? else {
        return Ok(None);
    };
    let keys = parse_public_key_block(&armor)?;
    let want = key_id.to_uppercase();
    if let Some(k) = keys.iter().find(|k| k.key_id == want) {
        return Ok(Some((k.curve, k.q_uncompressed.clone())));
    }
    if let Some(k) = keys
        .iter()
        .find(|k| k.key_id.ends_with(&want) || want.ends_with(&k.key_id))
    {
        return Ok(Some((k.curve, k.q_uncompressed.clone())));
    }
    Ok(None)
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::collections::HashMap;

    pub struct MockKeyserver {
        pub keys: HashMap<String, String>,
    }

    impl Keyserver for MockKeyserver {
        fn fetch(&self, key_id: &str) -> Result<Option<String>> {
            Ok(self.keys.get(&key_id.to_uppercase()).cloned())
        }
    }

    pub struct EmptyKeyserver;
    impl Keyserver for EmptyKeyserver {
        fn fetch(&self, _key_id: &str) -> Result<Option<String>> {
            Ok(None)
        }
    }
}
