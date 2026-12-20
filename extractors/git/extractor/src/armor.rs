use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub fn decode_block(armor: &str, kind: &str) -> Result<Vec<u8>> {
    let mut lines = armor.lines();
    let begin = lines
        .by_ref()
        .find(|l| l.starts_with("-----BEGIN "))
        .ok_or_else(|| anyhow!("{kind}: missing BEGIN armor line"))?;
    if !begin.contains(kind) {
        bail!("{kind}: armor header is {begin:?}");
    }

    let mut b64 = String::new();
    let mut saw_end = false;
    let mut in_headers = true;
    for line in lines {
        let line = line.trim();
        if line.starts_with("-----END ") {
            saw_end = true;
            break;
        }
        if line.is_empty() {
            in_headers = false;
            continue;
        }
        if in_headers && line.contains(':') {
            continue;
        }
        in_headers = false;
        if let Some(stripped) = line.strip_prefix('=') {
            let _ = stripped;
            continue;
        }
        b64.push_str(line);
    }
    if !saw_end {
        bail!("{kind}: missing END armor line");
    }
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| anyhow!("{kind}: base64 decode: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_payload_skipping_headers_and_checksum() {
        let armor = "-----BEGIN PGP SIGNATURE-----\n\
                     Version: GnuPG v2\n\
                     \n\
                     aGVsbG8=\n\
                     =AbCd\n\
                     -----END PGP SIGNATURE-----";
        assert_eq!(decode_block(armor, "PGP SIGNATURE").unwrap(), b"hello");
    }

    #[test]
    fn rejects_truncated_block() {
        let armor = "-----BEGIN SSH SIGNATURE-----\naGk=";
        assert!(decode_block(armor, "SSH SIGNATURE").is_err());
    }
}
