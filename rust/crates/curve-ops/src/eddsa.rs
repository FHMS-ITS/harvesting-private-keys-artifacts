use std::sync::LazyLock;

use num_bigint::BigUint;

use crate::CurveError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EddsaCurve {
    Ed25519,
    Ed448,
}

static ED25519_ORDER: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(
        b"1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
        16,
    )
    .expect("static Ed25519 order is valid hex")
});

static ED448_ORDER: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(
        b"3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3",
        16,
    )
    .expect("static Ed448 order is valid hex")
});

impl EddsaCurve {
    pub const ALL: [EddsaCurve; 2] = [EddsaCurve::Ed25519, EddsaCurve::Ed448];

    pub fn encoding_len(&self) -> usize {
        match self {
            EddsaCurve::Ed25519 => 32,
            EddsaCurve::Ed448 => 57,
        }
    }

    pub fn order(&self) -> BigUint {
        match self {
            EddsaCurve::Ed25519 => ED25519_ORDER.clone(),
            EddsaCurve::Ed448 => ED448_ORDER.clone(),
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            EddsaCurve::Ed25519 => "edwards25519",
            EddsaCurve::Ed448 => "edwards448",
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<EddsaCurve> {
        match name {
            "edwards25519" => Some(EddsaCurve::Ed25519),
            "edwards448" => Some(EddsaCurve::Ed448),
            _ => None,
        }
    }
}

pub fn scalar_mul_base_encoded(curve: EddsaCurve, k: &BigUint) -> Vec<u8> {
    let n = curve.order();
    let reduced = k % &n;
    match curve {
        EddsaCurve::Ed25519 => {
            use curve25519_dalek::{EdwardsPoint, Scalar};
            let mut le = [0u8; 32];
            le[..].copy_from_slice(&le_fixed(&reduced, 32));
            let s = Scalar::from_bytes_mod_order(le);
            EdwardsPoint::mul_base(&s).compress().to_bytes().to_vec()
        }
        EddsaCurve::Ed448 => {
            use ed448_goldilocks_plus::{EdwardsPoint, Scalar, ScalarBytes};
            let sb = ScalarBytes::clone_from_slice(&le_fixed(&reduced, 57));
            let s = Scalar::from_bytes_mod_order(&sb);
            EdwardsPoint::GENERATOR.scalar_mul(&s).compress().0.to_vec()
        }
    }
}

pub fn challenge(curve: EddsaCurve, r_enc: &[u8], a_enc: &[u8], m: &[u8]) -> BigUint {
    match curve {
        EddsaCurve::Ed25519 => {
            use sha2::{Digest, Sha512};
            let mut h = Sha512::new();
            h.update(r_enc);
            h.update(a_enc);
            h.update(m);
            BigUint::from_bytes_le(&h.finalize()) % curve.order()
        }
        EddsaCurve::Ed448 => {
            use sha3::{
                digest::{ExtendableOutput, Update, XofReader},
                Shake256,
            };
            let mut x = Shake256::default();
            x.update(b"SigEd448");
            x.update(&[0x00u8, 0x00u8]);
            x.update(r_enc);
            x.update(a_enc);
            x.update(m);
            let mut out = [0u8; 114];
            x.finalize_xof().read(&mut out);
            BigUint::from_bytes_le(&out) % curve.order()
        }
    }
}

pub fn dropped_prefix_nonce(curve: EddsaCurve, m: &[u8]) -> BigUint {
    match curve {
        EddsaCurve::Ed25519 => {
            use sha2::{Digest, Sha512};
            BigUint::from_bytes_le(&Sha512::digest(m)) % curve.order()
        }
        EddsaCurve::Ed448 => {
            use sha3::{
                digest::{ExtendableOutput, Update, XofReader},
                Shake256,
            };
            let mut x = Shake256::default();
            x.update(m);
            let mut out = [0u8; 114];
            x.finalize_xof().read(&mut out);
            BigUint::from_bytes_le(&out) % curve.order()
        }
    }
}

pub fn recover_nonce_eddsa(
    curve: EddsaCurve,
    s: &BigUint,
    e: &BigUint,
    a: &BigUint,
) -> Result<BigUint, CurveError> {
    let n = curve.order();
    if a == &BigUint::ZERO || a >= &n {
        return Err(CurveError::ScalarOutOfRange);
    }
    let s_red = s % &n;
    let ea = ((e % &n) * a) % &n;
    Ok(((&s_red + &n) - &ea) % &n)
}

pub fn point_is_valid(curve: EddsaCurve, enc: &[u8]) -> bool {
    if enc.len() != curve.encoding_len() {
        return false;
    }
    match curve {
        EddsaCurve::Ed25519 => {
            use curve25519_dalek::edwards::CompressedEdwardsY;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(enc);
            CompressedEdwardsY(arr).decompress().is_some()
        }
        EddsaCurve::Ed448 => {
            use ed448_goldilocks_plus::{CompressedEdwardsY, EdwardsPoint};
            let mut arr = [0u8; 57];
            arr.copy_from_slice(enc);
            Option::<EdwardsPoint>::from(CompressedEdwardsY(arr).decompress()).is_some()
        }
    }
}

fn le_fixed(v: &BigUint, width: usize) -> Vec<u8> {
    let mut raw = v.to_bytes_le();
    debug_assert!(
        raw.len() <= width,
        "le_fixed: value wider than {width} bytes"
    );
    raw.resize(width, 0);
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    fn random_scalar(curve: EddsaCurve, rng: &mut ChaCha8Rng) -> BigUint {
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        let n = curve.order();
        (BigUint::from_bytes_le(&bytes) % (&n - 1u32)) + 1u32
    }

    fn synth_sign(curve: EddsaCurve, a: &BigUint, k: &BigUint, m: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let n = curve.order();
        let a_enc = scalar_mul_base_encoded(curve, a);
        let r_enc = scalar_mul_base_encoded(curve, k);
        let e = challenge(curve, &r_enc, &a_enc, m);
        let s = (k + &e * a) % &n;
        let mut sig = r_enc;
        sig.extend_from_slice(&le_fixed(&s, curve.encoding_len()));
        (a_enc, sig)
    }

    #[test]
    fn ed25519_synth_signature_verifies_under_reference() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let mut rng = ChaCha8Rng::seed_from_u64(0xED25519);
        for _ in 0..32 {
            let a = random_scalar(EddsaCurve::Ed25519, &mut rng);
            let k = random_scalar(EddsaCurve::Ed25519, &mut rng);
            let m = b"biased-nonces eddsa oracle";
            let (a_enc, sig) = synth_sign(EddsaCurve::Ed25519, &a, &k, m);
            let a_arr: [u8; 32] = a_enc.as_slice().try_into().unwrap();
            let sig_arr: [u8; 64] = sig.as_slice().try_into().unwrap();
            let vk = VerifyingKey::from_bytes(&a_arr).unwrap();
            vk.verify(m, &Signature::from_bytes(&sig_arr))
                .expect("reference must verify the planted-nonce Ed25519 signature");
        }
    }

    #[test]
    fn ed448_synth_signature_verifies_under_reference() {
        use ed448_goldilocks_plus::{Signature, VerifyingKey};
        let mut rng = ChaCha8Rng::seed_from_u64(0xED448);
        for _ in 0..32 {
            let a = random_scalar(EddsaCurve::Ed448, &mut rng);
            let k = random_scalar(EddsaCurve::Ed448, &mut rng);
            let m = b"biased-nonces eddsa oracle";
            let (a_enc, sig) = synth_sign(EddsaCurve::Ed448, &a, &k, m);
            let a_arr: [u8; 57] = a_enc.as_slice().try_into().unwrap();
            let sig_arr: [u8; 114] = sig.as_slice().try_into().unwrap();
            let vk = VerifyingKey::from_bytes(&a_arr).unwrap();
            vk.verify_raw(&Signature::from_bytes(&sig_arr).unwrap(), m)
                .expect("reference must verify the planted-nonce Ed448 signature");
        }
    }

    #[test]
    fn order_matches_backend_group_order() {
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        for curve in EddsaCurve::ALL {
            let n = curve.order();
            let a = random_scalar(curve, &mut rng);
            assert_eq!(
                scalar_mul_base_encoded(curve, &a),
                scalar_mul_base_encoded(curve, &(&a + &n)),
                "{}: (a+L)·B must equal a·B",
                curve.canonical_name()
            );
            assert_eq!(
                scalar_mul_base_encoded(curve, &n),
                scalar_mul_base_encoded(curve, &BigUint::ZERO),
                "{}: L·B must be the identity",
                curve.canonical_name()
            );
        }
    }

    #[test]
    fn recover_nonce_round_trips() {
        let mut rng = ChaCha8Rng::seed_from_u64(99);
        for curve in EddsaCurve::ALL {
            let n = curve.order();
            for _ in 0..16 {
                let a = random_scalar(curve, &mut rng);
                let k = random_scalar(curve, &mut rng);
                let a_enc = scalar_mul_base_encoded(curve, &a);
                let r_enc = scalar_mul_base_encoded(curve, &k);
                let e = challenge(curve, &r_enc, &a_enc, b"round-trip");
                let s = (&k + &e * &a) % &n;
                assert_eq!(
                    recover_nonce_eddsa(curve, &s, &e, &a).unwrap(),
                    k,
                    "{}: recovered nonce must equal the planted k",
                    curve.canonical_name()
                );
            }
        }
    }

    #[test]
    fn recover_nonce_rejects_out_of_range_secret() {
        for curve in EddsaCurve::ALL {
            let n = curve.order();
            let e = BigUint::from(5u32);
            let s = BigUint::from(7u32);
            assert_eq!(
                recover_nonce_eddsa(curve, &s, &e, &BigUint::ZERO),
                Err(CurveError::ScalarOutOfRange)
            );
            assert_eq!(
                recover_nonce_eddsa(curve, &s, &e, &n),
                Err(CurveError::ScalarOutOfRange)
            );
        }
    }

    #[test]
    fn orders_are_prime() {
        for curve in EddsaCurve::ALL {
            assert!(
                num_prime::nt_funcs::is_prime(&curve.order(), None).probably(),
                "{}: order must be prime",
                curve.canonical_name()
            );
        }
    }

    #[test]
    fn point_is_valid_accepts_real_pubkeys_rejects_garbage() {
        let mut rng = ChaCha8Rng::seed_from_u64(5);
        for curve in EddsaCurve::ALL {
            let a_enc = scalar_mul_base_encoded(curve, &random_scalar(curve, &mut rng));
            assert!(point_is_valid(curve, &a_enc));
            assert!(!point_is_valid(curve, &a_enc[..a_enc.len() - 1]));
            let mut long = a_enc.clone();
            long.push(0);
            assert!(!point_is_valid(curve, &long));
            let mut found_invalid = false;
            for seed in 0u8..64 {
                let mut enc = vec![0u8; curve.encoding_len()];
                enc[0] = seed;
                enc[1] = 0xA5;
                if !point_is_valid(curve, &enc) {
                    found_invalid = true;
                    break;
                }
            }
            assert!(
                found_invalid,
                "{}: expected some right-length non-point to be rejected",
                curve.canonical_name()
            );
        }
    }

    #[test]
    fn encoding_lengths_are_rfc8032() {
        assert_eq!(EddsaCurve::Ed25519.encoding_len(), 32);
        assert_eq!(EddsaCurve::Ed448.encoding_len(), 57);
    }

    #[test]
    fn canonical_name_round_trips() {
        for curve in EddsaCurve::ALL {
            assert_eq!(
                EddsaCurve::from_canonical_name(curve.canonical_name()),
                Some(curve)
            );
        }
        assert_eq!(EddsaCurve::from_canonical_name("secp256k1"), None);
    }
}
