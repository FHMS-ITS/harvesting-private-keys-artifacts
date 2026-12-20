#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByronWitnessKind {
    PkWitness,
    RedeemWitness,
}

const SIGN_TX: u8 = 0x01;
const SIGN_REDEEM_TX: u8 = 0x02;

impl ByronWitnessKind {
    fn sign_tag(self) -> u8 {
        match self {
            ByronWitnessKind::PkWitness => SIGN_TX,
            ByronWitnessKind::RedeemWitness => SIGN_REDEEM_TX,
        }
    }
}

pub fn signed_message(kind: ByronWitnessKind, protocol_magic: u64, tx_hash: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + 9 + 2 + tx_hash.len());
    m.push(kind.sign_tag());
    encode_cbor_uint(protocol_magic, &mut m);
    encode_cbor_bytes(tx_hash, &mut m);
    m
}

const SIGN_MAIN_BLOCK_HEAVY: u8 = 0x09;
const SIGN_CERTIFICATE: u8 = 0x0a;
const PROXY_BLOCK_PREFIX: [u8; 2] = [0x30, 0x31];
const CERT_OMEGA_PREFIX: [u8; 2] = [0x30, 0x30];

pub fn byron_block_signed_message(
    protocol_magic: u64,
    issuer_xpub: &[u8; 64],
    to_sign: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(2 + 64 + 1 + 9 + to_sign.len());
    m.extend_from_slice(&PROXY_BLOCK_PREFIX);
    m.extend_from_slice(issuer_xpub);
    m.push(SIGN_MAIN_BLOCK_HEAVY);
    encode_cbor_uint(protocol_magic, &mut m);
    m.extend_from_slice(to_sign);
    m
}

pub fn byron_cert_signed_message(
    protocol_magic: u64,
    delegate_xpub: &[u8; 64],
    epoch: u64,
) -> Vec<u8> {
    let mut inner = Vec::with_capacity(2 + 64 + 9);
    inner.extend_from_slice(&CERT_OMEGA_PREFIX);
    inner.extend_from_slice(delegate_xpub);
    encode_cbor_uint(epoch, &mut inner);

    let mut m = Vec::with_capacity(1 + 9 + 2 + inner.len());
    m.push(SIGN_CERTIFICATE);
    encode_cbor_uint(protocol_magic, &mut m);
    encode_cbor_bytes(&inner, &mut m);
    m
}

pub fn byron_block_to_sign(header_cbor: &[u8]) -> Result<Vec<u8>, crate::cbor::CborError> {
    use crate::cbor::nth_array_element;
    let prev_block = nth_array_element(header_cbor, 1)?;
    let body_proof = nth_array_element(header_cbor, 2)?;
    let consensus = nth_array_element(header_cbor, 3)?;
    let extra_data = nth_array_element(header_cbor, 4)?;
    let slotid = nth_array_element(consensus, 0)?;
    let difficulty = nth_array_element(consensus, 2)?;

    let mut m = Vec::with_capacity(
        1 + prev_block.len()
            + body_proof.len()
            + slotid.len()
            + difficulty.len()
            + extra_data.len(),
    );
    m.push(0x85);
    m.extend_from_slice(prev_block);
    m.extend_from_slice(body_proof);
    m.extend_from_slice(slotid);
    m.extend_from_slice(difficulty);
    m.extend_from_slice(extra_data);
    Ok(m)
}

fn encode_cbor_uint(n: u64, out: &mut Vec<u8>) {
    encode_cbor_head(0, n, out);
}

fn encode_cbor_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    encode_cbor_head(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn encode_cbor_head(major_type: u8, value: u64, out: &mut Vec<u8>) {
    let mt = major_type << 5;
    if value < 24 {
        out.push(mt | value as u8);
    } else if value < 0x100 {
        out.push(mt | 24);
        out.push(value as u8);
    } else if value < 0x1_0000 {
        out.push(mt | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value < 0x1_0000_0000 {
        out.push(mt | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET_MAGIC: u64 = 764_824_073;

    #[test]
    fn byron_cert_message_is_tag_magic_and_wrapped_payload() {
        let del = [0xABu8; 64];
        let m = byron_cert_signed_message(MAINNET_MAGIC, &del, 0);
        let mut want = vec![0x0a, 0x1a, 0x2d, 0x96, 0x4a, 0x09, 0x58, 0x43, 0x30, 0x30];
        want.extend_from_slice(&del);
        want.push(0x00);
        assert_eq!(m, want);
    }

    #[test]
    fn byron_block_message_prefix_layout() {
        let issuer = [0xCDu8; 64];
        let to_sign = [0x85, 0x00];
        let m = byron_block_signed_message(MAINNET_MAGIC, &issuer, &to_sign);
        assert_eq!(&m[..2], &[0x30, 0x31]);
        assert_eq!(&m[2..66], &issuer);
        assert_eq!(m[66], 0x09);
        assert_eq!(&m[67..72], &[0x1a, 0x2d, 0x96, 0x4a, 0x09]);
        assert_eq!(&m[72..], &to_sign);
    }

    #[test]
    fn cbor_uint_is_canonical_at_every_boundary() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 0x01, 0x00]),
            (65535, &[0x19, 0xff, 0xff]),
            (65536, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
            (764_824_073, &[0x1a, 0x2d, 0x96, 0x4a, 0x09]),
            (0xffff_ffff, &[0x1a, 0xff, 0xff, 0xff, 0xff]),
            (0x1_0000_0000, &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ];
        for (n, want) in cases {
            let mut got = Vec::new();
            encode_cbor_uint(*n, &mut got);
            assert_eq!(&got, want, "cbor uint {n}");
        }
    }

    #[test]
    fn cbor_bytes_of_a_hash_uses_the_1_byte_length_head() {
        let hash = [0xAB; 32];
        let mut got = Vec::new();
        encode_cbor_bytes(&hash, &mut got);
        assert_eq!(got[0], 0x58, "major type 2, 1-byte length");
        assert_eq!(got[1], 0x20, "length 32");
        assert_eq!(&got[2..], &hash);
        assert_eq!(got.len(), 2 + 32);
    }

    #[test]
    fn pk_witness_message_layout_is_pinned() {
        let mut tx_hash = [0u8; 32];
        for (i, b) in tx_hash.iter_mut().enumerate() {
            *b = i as u8;
        }
        let m = signed_message(ByronWitnessKind::PkWitness, MAINNET_MAGIC, &tx_hash);

        let mut want = Vec::new();
        want.push(0x01);
        want.extend_from_slice(&[0x1a, 0x2d, 0x96, 0x4a, 0x09]);
        want.extend_from_slice(&[0x58, 0x20]);
        want.extend_from_slice(&tx_hash);
        assert_eq!(m, want);
    }

    #[test]
    fn redeem_witness_differs_only_in_the_sign_tag() {
        let tx_hash = [0x11u8; 32];
        let pk = signed_message(ByronWitnessKind::PkWitness, MAINNET_MAGIC, &tx_hash);
        let redeem = signed_message(ByronWitnessKind::RedeemWitness, MAINNET_MAGIC, &tx_hash);

        assert_eq!(pk[0], 0x01);
        assert_eq!(redeem[0], 0x02);
        assert_eq!(&pk[1..], &redeem[1..], "only the sign tag differs");
    }

    #[test]
    fn constructed_message_round_trips_through_verify() {
        use ed25519_dalek::{Signer, SigningKey};
        use rand::rngs::OsRng;

        let sk = SigningKey::generate(&mut OsRng);
        let tx_hash = [0x42u8; 32];
        let m = signed_message(ByronWitnessKind::PkWitness, MAINNET_MAGIC, &tx_hash);
        let sig = sk.sign(&m);

        let a_enc = sk.verifying_key().to_bytes();
        let r_enc: [u8; 32] = sig.to_bytes()[..32].try_into().unwrap();
        let s: [u8; 32] = sig.to_bytes()[32..].try_into().unwrap();
        assert!(extractor_common::eddsa::verify(&r_enc, &a_enc, &s, &m));
    }
}
