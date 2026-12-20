use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::{EdwardsPoint, Scalar};
use sha2::{Digest, Sha512};

pub fn challenge(r_enc: &[u8; 32], a_enc: &[u8; 32], m: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r_enc);
    h.update(a_enc);
    h.update(m);
    let digest: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

pub fn dropped_prefix_nonce(message: &[u8]) -> Scalar {
    let digest: [u8; 64] = Sha512::digest(message).into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

pub fn scalar_to_be_bytes(s: &Scalar) -> [u8; 32] {
    let mut bytes = s.to_bytes();
    bytes.reverse();
    bytes
}

pub fn scalar_from_canonical_bytes(bytes: [u8; 32]) -> Option<Scalar> {
    Scalar::from_canonical_bytes(bytes).into()
}

pub fn verify(r_enc: &[u8; 32], a_enc: &[u8; 32], s: &[u8; 32], m: &[u8]) -> bool {
    let Some(r_point) = CompressedEdwardsY(*r_enc).decompress() else {
        return false;
    };
    let Some(a_point) = CompressedEdwardsY(*a_enc).decompress() else {
        return false;
    };
    let Some(s_scalar) = scalar_from_canonical_bytes(*s) else {
        return false;
    };
    let e = challenge(r_enc, a_enc, m);
    let lhs = EdwardsPoint::mul_base(&s_scalar);
    let rhs = r_point + e * a_point;
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn genuine_signature_verifies() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let message = b"tracer bullet message";
        let sig = signing_key.sign(message);

        let a_enc = signing_key.verifying_key().to_bytes();
        let r_enc: [u8; 32] = sig.to_bytes()[..32].try_into().unwrap();
        let s: [u8; 32] = sig.to_bytes()[32..].try_into().unwrap();

        assert!(verify(&r_enc, &a_enc, &s, message));
    }

    #[test]
    fn tampered_message_does_not_verify() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let sig = signing_key.sign(b"original message");

        let a_enc = signing_key.verifying_key().to_bytes();
        let r_enc: [u8; 32] = sig.to_bytes()[..32].try_into().unwrap();
        let s: [u8; 32] = sig.to_bytes()[32..].try_into().unwrap();

        assert!(!verify(&r_enc, &a_enc, &s, b"tampered message"));
    }

    #[test]
    fn dropped_prefix_nonce_is_sha512_of_message_mod_l() {
        let message = b"k equals h tracer bullet";
        let digest: [u8; 64] = Sha512::digest(message).into();
        let expected = Scalar::from_bytes_mod_order_wide(&digest);
        assert_eq!(dropped_prefix_nonce(message), expected);
    }

    #[test]
    fn dropped_prefix_nonce_differs_from_challenge() {
        let r_enc = [0x11u8; 32];
        let a_enc = [0x22u8; 32];
        let message = b"same message, different scalar";
        assert_ne!(
            dropped_prefix_nonce(message),
            challenge(&r_enc, &a_enc, message)
        );
    }

    #[test]
    fn scalar_to_be_bytes_reverses_native_order() {
        let mut le = [0u8; 32];
        le[0] = 0x01;
        le[31] = 0x02;
        let s = Scalar::from_bytes_mod_order(le);
        let be = scalar_to_be_bytes(&s);
        assert_eq!(be[0], 0x02);
        assert_eq!(be[31], 0x01);
    }
}
