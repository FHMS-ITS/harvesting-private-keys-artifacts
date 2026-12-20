use anyhow::{anyhow, bail, Result};
use const_oid::ObjectIdentifier;
use curve_ops::{AffinePoint, Curve};
use num_bigint::BigUint;

pub fn proto_value(c: Curve) -> i32 {
    match c {
        Curve::Secp256k1 => 1,
        Curve::Secp256r1 => 2,
        Curve::Secp384r1 => 3,
        Curve::Secp521r1 => 4,
        Curve::BrainpoolP256r1 => 5,
        Curve::BrainpoolP384r1 => 6,
        Curve::BrainpoolP512r1 => 7,
    }
}

pub fn qlen_bits(c: Curve) -> usize {
    c.order().bits() as usize
}

pub fn ssh_curve(name: &str) -> Option<Curve> {
    match name {
        "nistp256" => Some(Curve::Secp256r1),
        "nistp384" => Some(Curve::Secp384r1),
        "nistp521" => Some(Curve::Secp521r1),
        _ => None,
    }
}

const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_SECP256K1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.10");
const OID_BP256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
const OID_BP384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
const OID_BP512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");

pub fn curve_from_named_oid(oid: ObjectIdentifier) -> Option<Curve> {
    match oid {
        OID_P256 => Some(Curve::Secp256r1),
        OID_P384 => Some(Curve::Secp384r1),
        OID_P521 => Some(Curve::Secp521r1),
        OID_SECP256K1 => Some(Curve::Secp256k1),
        OID_BP256 => Some(Curve::BrainpoolP256r1),
        OID_BP384 => Some(Curve::BrainpoolP384r1),
        OID_BP512 => Some(Curve::BrainpoolP512r1),
        _ => None,
    }
}

pub fn curve_from_pgp_oid(body: &[u8]) -> Option<Curve> {
    const TABLE: &[(&[u8], Curve)] = &[
        (
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            Curve::Secp256r1,
        ),
        (&[0x2b, 0x81, 0x04, 0x00, 0x22], Curve::Secp384r1),
        (&[0x2b, 0x81, 0x04, 0x00, 0x23], Curve::Secp521r1),
        (&[0x2b, 0x81, 0x04, 0x00, 0x0a], Curve::Secp256k1),
        (
            &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            Curve::BrainpoolP256r1,
        ),
        (
            &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
            Curve::BrainpoolP384r1,
        ),
        (
            &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d],
            Curve::BrainpoolP512r1,
        ),
    ];
    TABLE.iter().find(|(o, _)| *o == body).map(|(_, c)| *c)
}

pub fn recovery_band(r_bits: u64) -> &'static [Curve] {
    const B256: &[Curve] = &[Curve::Secp256r1, Curve::Secp256k1, Curve::BrainpoolP256r1];
    const B384: &[Curve] = &[Curve::Secp384r1, Curve::BrainpoolP384r1];
    const B521: &[Curve] = &[Curve::Secp521r1, Curve::BrainpoolP512r1];
    if r_bits <= 256 {
        B256
    } else if r_bits <= 384 {
        B384
    } else if r_bits <= 521 {
        B521
    } else {
        &[]
    }
}

pub fn affine_from_uncompressed(c: Curve, bytes: &[u8]) -> Result<AffinePoint> {
    let fb = c.field_bytes();
    if bytes.len() != 1 + 2 * fb || bytes[0] != 0x04 {
        bail!(
            "uncompressed point: expected 0x04 + {} bytes, got {} (prefix 0x{:02x})",
            2 * fb,
            bytes.len(),
            bytes.first().copied().unwrap_or(0)
        );
    }
    let x = BigUint::from_bytes_be(&bytes[1..1 + fb]);
    let y = BigUint::from_bytes_be(&bytes[1 + fb..]);
    let point = AffinePoint::Affine { x, y };
    let recoded = c
        .sec1_decompress(&c.sec1_compress(&point))
        .map_err(|e| anyhow!("point not on {:?}: {e:?}", c))?;
    if recoded != point {
        bail!("point not on curve {:?}", c);
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_values_match_types_proto() {
        assert_eq!(proto_value(Curve::Secp256k1), 1);
        assert_eq!(proto_value(Curve::Secp256r1), 2);
        assert_eq!(proto_value(Curve::Secp521r1), 4);
        assert_eq!(proto_value(Curve::BrainpoolP512r1), 7);
    }

    #[test]
    fn qlen_bits_are_the_order_sizes() {
        assert_eq!(qlen_bits(Curve::Secp256r1), 256);
        assert_eq!(qlen_bits(Curve::Secp384r1), 384);
        assert_eq!(qlen_bits(Curve::Secp521r1), 521);
    }

    #[test]
    fn ssh_and_oid_curve_lookups() {
        assert_eq!(ssh_curve("nistp384"), Some(Curve::Secp384r1));
        assert_eq!(ssh_curve("ed25519"), None);
        assert_eq!(curve_from_named_oid(OID_P256), Some(Curve::Secp256r1));
        assert_eq!(
            curve_from_pgp_oid(&[0x2b, 0x81, 0x04, 0x00, 0x23]),
            Some(Curve::Secp521r1)
        );
        assert_eq!(curve_from_pgp_oid(&[0xde, 0xad]), None);
    }

    #[test]
    fn recovery_band_picks_by_order_size() {
        assert_eq!(recovery_band(256)[0], Curve::Secp256r1);
        assert!(recovery_band(256).contains(&Curve::Secp256k1));
        assert_eq!(recovery_band(384)[0], Curve::Secp384r1);
        assert_eq!(recovery_band(521)[0], Curve::Secp521r1);
        assert!(recovery_band(522).is_empty());
    }

    #[test]
    fn uncompressed_roundtrip_and_offcurve_rejected() {
        let c = Curve::Secp256r1;
        let g = c.generator();
        let fb = c.field_bytes();
        let (gx, gy) = match &g {
            AffinePoint::Affine { x, y } => (x.clone(), y.clone()),
            _ => unreachable!(),
        };
        let mut enc = vec![0x04u8];
        enc.extend_from_slice(&c.encode_field_be(&gx));
        enc.extend_from_slice(&c.encode_field_be(&gy));
        assert_eq!(affine_from_uncompressed(c, &enc).unwrap(), g);

        let mut bad = enc.clone();
        bad[1 + fb] ^= 0x01;
        assert!(affine_from_uncompressed(c, &bad).is_err());
        assert!(affine_from_uncompressed(c, &enc[..enc.len() - 1]).is_err());
    }
}
