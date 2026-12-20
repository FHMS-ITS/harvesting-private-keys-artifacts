use crate::reader::{iter_len_prefixed_u32, read_len_prefixed_u32, read_u32_le};
use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    V2,
    V3,
}

#[derive(Debug)]
pub struct ParsedSigner<'a> {
    pub signed_data: &'a [u8],
    pub signatures: Vec<(u32, &'a [u8])>,
    pub spki: &'a [u8],
}

pub fn parse_signers(block_value: &[u8], scheme: Scheme) -> Result<Vec<ParsedSigner<'_>>> {
    let (signers_seq, _) = read_len_prefixed_u32(block_value, 0).context("signers sequence")?;
    let signer_blobs = iter_len_prefixed_u32(signers_seq).context("split signers")?;
    let mut signers = Vec::with_capacity(signer_blobs.len());
    for (i, blob) in signer_blobs.into_iter().enumerate() {
        signers.push(parse_one_signer(blob, scheme).with_context(|| format!("signer {i}"))?);
    }
    Ok(signers)
}

fn parse_one_signer(blob: &[u8], scheme: Scheme) -> Result<ParsedSigner<'_>> {
    let (signed_data, mut off) = read_len_prefixed_u32(blob, 0).context("signed_data")?;
    if scheme == Scheme::V3 {
        off += 8;
    }
    let (signatures_blob, off) = read_len_prefixed_u32(blob, off).context("signatures")?;
    let (spki, _) = read_len_prefixed_u32(blob, off).context("public key")?;

    let mut signatures = Vec::new();
    for sig_item in iter_len_prefixed_u32(signatures_blob).context("split signatures")? {
        let alg = read_u32_le(sig_item, 0).context("signature alg id")?;
        let (der, _) = read_len_prefixed_u32(sig_item, 4).context("signature bytes")?;
        signatures.push((alg, der));
    }
    Ok(ParsedSigner {
        signed_data,
        signatures,
        spki,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn parses_v2_signer_with_two_sigs() {
        let mut sig1 = 0x0201u32.to_le_bytes().to_vec();
        sig1.extend_from_slice(&lp(b"DER1"));
        let mut sig2 = 0x0202u32.to_le_bytes().to_vec();
        sig2.extend_from_slice(&lp(b"DER22"));
        let signatures_blob = [lp(&sig1), lp(&sig2)].concat();

        let signed_data = b"PREIMAGE";
        let spki = b"SPKIKEY";
        let signer = [lp(signed_data), lp(&signatures_blob), lp(spki)].concat();
        let block_value = lp(&lp(&signer));

        let signers = parse_signers(&block_value, Scheme::V2).unwrap();
        assert_eq!(signers.len(), 1);
        let s = &signers[0];
        assert_eq!(s.signed_data, signed_data);
        assert_eq!(s.spki, spki);
        assert_eq!(
            s.signatures,
            vec![
                (0x0201u32, b"DER1".as_ref()),
                (0x0202u32, b"DER22".as_ref())
            ]
        );
    }

    #[test]
    fn parses_v3_signer_skips_sdk_range() {
        let signed_data = b"P";
        let spki = b"K";
        let mut sig = 0x0201u32.to_le_bytes().to_vec();
        sig.extend_from_slice(&lp(b"D"));
        let signatures_blob = lp(&sig);
        let mut signer = lp(signed_data);
        signer.extend_from_slice(&1u32.to_le_bytes());
        signer.extend_from_slice(&99u32.to_le_bytes());
        signer.extend_from_slice(&lp(&signatures_blob));
        signer.extend_from_slice(&lp(spki));
        let block_value = lp(&lp(&signer));

        let signers = parse_signers(&block_value, Scheme::V3).unwrap();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].signed_data, signed_data);
        assert_eq!(signers[0].spki, spki);
        assert_eq!(signers[0].signatures, vec![(0x0201u32, b"D".as_ref())]);
    }
}
