use num_bigint::BigUint;

pub fn bits_to_int(digest: &[u8], qlen_bits: usize) -> Vec<u8> {
    let mut z = BigUint::from_bytes_be(digest);
    let digest_bits = digest.len() * 8;
    if digest_bits > qlen_bits {
        z >>= digest_bits - qlen_bits;
    }
    let out_len = qlen_bits.div_ceil(8);
    let bytes = z.to_bytes_be();
    let mut out = vec![0u8; out_len];
    let start = out_len - bytes.len();
    out[start..].copy_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ff(n: usize) -> Vec<u8> {
        vec![0xFFu8; n]
    }

    #[test]
    fn p256_exact() {
        assert_eq!(bits_to_int(&ff(32), 256), ff(32));
    }

    #[test]
    fn p384_exact() {
        assert_eq!(bits_to_int(&ff(48), 384), ff(48));
    }

    #[test]
    fn p521_sha512_leftpad() {
        let mut want = vec![0u8, 0u8];
        want.extend_from_slice(&ff(64));
        assert_eq!(bits_to_int(&ff(64), 521), want);
    }

    #[test]
    fn hash_longer_than_qlen_shifts() {
        let mut digest = ff(32);
        digest.extend_from_slice(&[0u8; 16]);
        assert_eq!(bits_to_int(&digest, 256), ff(32));
    }

    #[test]
    fn hash_shorter_leftpads() {
        let mut want = vec![0u8; 16];
        want.extend_from_slice(&ff(32));
        assert_eq!(bits_to_int(&ff(32), 384), want);
    }

    #[test]
    fn p521_shift_by_7() {
        let mut want = vec![0x01u8];
        want.extend_from_slice(&ff(65));
        assert_eq!(bits_to_int(&ff(66), 521), want);
    }
}
