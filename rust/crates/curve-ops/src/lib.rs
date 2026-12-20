use std::sync::LazyLock;

use num_bigint::BigUint;
use num_integer::Integer;

pub mod eddsa;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Secp256r1,
    Secp384r1,
    Secp521r1,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Ecdsa,
    Schnorr,
}

impl Algo {
    pub fn canonical_name(&self) -> &'static str {
        match self {
            Algo::Ecdsa => "ecdsa",
            Algo::Schnorr => "schnorr",
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<Algo> {
        match name {
            "ecdsa" => Some(Algo::Ecdsa),
            "schnorr" => Some(Algo::Schnorr),
            _ => None,
        }
    }
}

struct Params {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
}

fn hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).expect("static curve parameter is valid hex")
}

impl Curve {
    pub const ALL: [Curve; 7] = [
        Curve::Secp256k1,
        Curve::Secp256r1,
        Curve::Secp384r1,
        Curve::Secp521r1,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
    ];

    fn params(&self) -> &'static Params {
        static PARAMS: LazyLock<[Params; 7]> =
            LazyLock::new(|| Curve::ALL.map(|c| c.build_params()));
        &PARAMS[*self as usize]
    }

    fn build_params(&self) -> Params {
        match self {
            Curve::Secp256k1 => Params {
                p: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
                a: BigUint::ZERO,
                b: BigUint::from(7u32),
                gx: hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
                gy: hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
                n: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
            },
            Curve::Secp256r1 => Params {
                p: hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
                a: hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"),
                b: hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
                gx: hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
                gy: hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
                n: hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
            },
            Curve::Secp384r1 => Params {
                p: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
                a: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC"),
                b: hex("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"),
                gx: hex("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7"),
                gy: hex("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F"),
                n: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
            },
            Curve::Secp521r1 => Params {
                p: hex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
                a: hex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC"),
                b: hex("51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00"),
                gx: hex("C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66"),
                gy: hex("11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650"),
                n: hex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
            },
            Curve::BrainpoolP256r1 => Params {
                p: hex("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377"),
                a: hex("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9"),
                b: hex("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6"),
                gx: hex("8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262"),
                gy: hex("547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997"),
                n: hex("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7"),
            },
            Curve::BrainpoolP384r1 => Params {
                p: hex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53"),
                a: hex("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826"),
                b: hex("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11"),
                gx: hex("1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E"),
                gy: hex("8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315"),
                n: hex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565"),
            },
            Curve::BrainpoolP512r1 => Params {
                p: hex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3"),
                a: hex("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
                b: hex("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723"),
                gx: hex("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822"),
                gy: hex("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"),
                n: hex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"),
            },
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            Curve::Secp256k1 => "SECP256K1",
            Curve::Secp256r1 => "SECP256R1",
            Curve::Secp384r1 => "SECP384R1",
            Curve::Secp521r1 => "SECP521R1",
            Curve::BrainpoolP256r1 => "BRAINPOOLP256R1",
            Curve::BrainpoolP384r1 => "BRAINPOOLP384R1",
            Curve::BrainpoolP512r1 => "BRAINPOOLP512R1",
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<Curve> {
        Curve::ALL.into_iter().find(|c| c.canonical_name() == name)
    }

    pub fn bundle_name(&self) -> &'static str {
        match self {
            Curve::Secp256k1 => "secp256k1",
            Curve::Secp256r1 => "secp256r1",
            Curve::Secp384r1 => "secp384r1",
            Curve::Secp521r1 => "secp521r1",
            Curve::BrainpoolP256r1 => "brainpoolP256r1",
            Curve::BrainpoolP384r1 => "brainpoolP384r1",
            Curve::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }

    pub fn generator(&self) -> AffinePoint {
        let pm = self.params();
        AffinePoint::Affine {
            x: pm.gx.clone(),
            y: pm.gy.clone(),
        }
    }

    pub fn order(&self) -> BigUint {
        self.params().n.clone()
    }

    pub fn bip340_challenge(&self, r_x: &BigUint, p_x: &BigUint, h: &BigUint) -> BigUint {
        use sha2::{Digest, Sha256};
        let tag = Sha256::digest(b"BIP0340/challenge");
        let w = self.field_bytes();
        let mut hasher = Sha256::new();
        hasher.update(tag);
        hasher.update(tag);
        hasher.update(be_fixed(r_x, w));
        hasher.update(be_fixed(p_x, w));
        hasher.update(be_fixed(h, w));
        BigUint::from_bytes_be(&hasher.finalize()) % self.order()
    }

    pub fn field_bytes(&self) -> usize {
        let bits = self.params().p.bits() as usize;
        bits.div_ceil(8)
    }

    pub fn encode_field_be(&self, v: &BigUint) -> Vec<u8> {
        be_fixed(v, self.field_bytes())
    }

    pub fn sec1_compress(&self, point: &AffinePoint) -> Vec<u8> {
        match point {
            AffinePoint::Infinity => vec![0x00],
            AffinePoint::Affine { x, y } => {
                let prefix = if y.is_even() { 0x02u8 } else { 0x03u8 };
                let mut out = Vec::with_capacity(1 + self.field_bytes());
                out.push(prefix);
                out.extend_from_slice(&be_fixed(x, self.field_bytes()));
                out
            }
        }
    }

    pub fn sec1_decompress(&self, bytes: &[u8]) -> Result<AffinePoint, CurveError> {
        let pm = self.params();
        let want = 1 + self.field_bytes();
        if bytes.len() != want {
            return Err(CurveError::InvalidEncoding);
        }
        let odd = match bytes[0] {
            0x02 => false,
            0x03 => true,
            _ => return Err(CurveError::InvalidEncoding),
        };
        let x = BigUint::from_bytes_be(&bytes[1..]);
        if x >= pm.p {
            return Err(CurveError::InvalidEncoding);
        }
        let rhs = (x.modpow(&BigUint::from(3u32), &pm.p) + (&pm.a * &x) % &pm.p + &pm.b) % &pm.p;
        let mut y = mod_sqrt(&rhs, &pm.p)?;
        if (&y * &y) % &pm.p != rhs {
            return Err(CurveError::NotOnCurve);
        }
        if y.is_odd() != odd {
            y = &pm.p - &y;
        }
        Ok(AffinePoint::Affine { x, y })
    }

    pub fn scalar_mul_generator(&self, k: &BigUint) -> AffinePoint {
        let kk = k % self.order();
        if kk == BigUint::ZERO {
            return AffinePoint::Infinity;
        }
        macro_rules! rc_gen_mul {
            ($lib:ident) => {{
                use $lib::elliptic_curve::ops::MulByGenerator;
                use $lib::elliptic_curve::sec1::ToEncodedPoint;
                use $lib::elliptic_curve::PrimeField;
                let mut fb = $lib::FieldBytes::default();
                let raw = kk.to_bytes_be();
                let off = fb.len() - raw.len();
                fb[off..].copy_from_slice(&raw);
                let scalar = Option::<$lib::Scalar>::from($lib::Scalar::from_repr(fb))
                    .expect("kk ∈ [1, n) is a valid scalar");
                let enc = $lib::ProjectivePoint::mul_by_generator(&scalar)
                    .to_affine()
                    .to_encoded_point(false);
                AffinePoint::Affine {
                    x: BigUint::from_bytes_be(enc.x().expect("kk ∈ [1, n): k·G ≠ identity")),
                    y: BigUint::from_bytes_be(enc.y().expect("uncompressed encoding carries y")),
                }
            }};
        }
        match self {
            Curve::Secp256k1 => rc_gen_mul!(k256),
            Curve::Secp256r1 => rc_gen_mul!(p256),
            Curve::Secp384r1 => rc_gen_mul!(p384),
            Curve::Secp521r1 => rc_gen_mul!(p521),
            Curve::BrainpoolP256r1 | Curve::BrainpoolP384r1 | Curve::BrainpoolP512r1 => {
                self.jacobian_scalar_mul_generator(&kk)
            }
        }
    }

    fn jacobian_scalar_mul_generator(&self, kk: &BigUint) -> AffinePoint {
        let pm = self.params();
        let mut acc = Jacobian::identity();
        let g = Jacobian {
            x: pm.gx.clone(),
            y: pm.gy.clone(),
            z: BigUint::from(1u32),
        };
        for i in (0..kk.bits()).rev() {
            acc = jac_double(&acc, &pm.p, &pm.a);
            if kk.bit(i) {
                acc = jac_add(&acc, &g, &pm.p, &pm.a);
            }
        }
        jac_to_affine(&acc, &pm.p)
    }

    pub fn verify_ecdsa(
        &self,
        q: &AffinePoint,
        msg_hash: &BigUint,
        r: &BigUint,
        s: &BigUint,
    ) -> bool {
        let pm = self.params();
        let n = &pm.n;
        if r == &BigUint::ZERO || r >= n || s == &BigUint::ZERO || s >= n {
            return false;
        }
        if matches!(q, AffinePoint::Infinity) {
            return false;
        }
        let s_inv = match try_mod_inverse(s, n) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let e = msg_hash % n;
        let u1 = (&e * &s_inv) % n;
        let u2 = (r * &s_inv) % n;
        let p1 = self.scalar_mul_generator(&u1);
        let p2 = self.scalar_mul(q, &u2);
        match self.add(&p1, &p2, pm) {
            AffinePoint::Infinity => false,
            AffinePoint::Affine { x, .. } => &(x % n) == r,
        }
    }

    pub fn recover_pubkey_candidates(
        &self,
        msg_hash: &BigUint,
        r: &BigUint,
        s: &BigUint,
    ) -> Vec<AffinePoint> {
        let pm = self.params();
        let n = &pm.n;
        if r == &BigUint::ZERO || r >= n || s == &BigUint::ZERO || s >= n || r >= &pm.p {
            return Vec::new();
        }
        let rhs = (r.modpow(&BigUint::from(3u32), &pm.p) + (&pm.a * r) % &pm.p + &pm.b) % &pm.p;
        let y = match mod_sqrt(&rhs, &pm.p) {
            Ok(y) => y,
            Err(_) => return Vec::new(),
        };
        if (&y * &y) % &pm.p != rhs {
            return Vec::new();
        }
        let r_inv = match try_mod_inverse(r, n) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let e = msg_hash % n;
        let e_g = self.scalar_mul_generator(&e);
        let neg_e_g = match &e_g {
            AffinePoint::Infinity => AffinePoint::Infinity,
            AffinePoint::Affine { x, y } => AffinePoint::Affine {
                x: x.clone(),
                y: &pm.p - y,
            },
        };
        let mut out: Vec<AffinePoint> = Vec::new();
        for y_cand in [y.clone(), &pm.p - &y] {
            let big_r = AffinePoint::Affine {
                x: r.clone(),
                y: y_cand,
            };
            let s_r = self.scalar_mul(&big_r, s);
            let diff = self.add(&s_r, &neg_e_g, pm);
            let q = self.scalar_mul(&diff, &r_inv);
            if !matches!(q, AffinePoint::Infinity) && !out.contains(&q) {
                out.push(q);
            }
        }
        out
    }

    pub fn recover_nonce(
        &self,
        algo: Algo,
        r: &BigUint,
        s: &BigUint,
        msg_hash: &BigUint,
        privkey: &BigUint,
    ) -> Result<BigUint, CurveError> {
        let n = self.order();
        if privkey == &BigUint::ZERO || privkey >= &n {
            return Err(CurveError::ScalarOutOfRange);
        }
        let s_red = s % &n;
        if s_red == BigUint::ZERO {
            return Err(CurveError::NonInvertible);
        }
        match algo {
            Algo::Ecdsa => {
                if r == &BigUint::ZERO || r >= &n {
                    return Err(CurveError::ScalarOutOfRange);
                }
                let s_inv = try_mod_inverse(&s_red, &n)?;
                let rd = (r * privkey) % &n;
                let inner = ((msg_hash % &n) + rd) % &n;
                Ok((s_inv * inner) % &n)
            }
            Algo::Schnorr => {
                let (d_canon, p_x) = self.even_y_canonical(privkey, &n);
                let e = self.bip340_challenge(r, &p_x, msg_hash);
                let ed = (&e * &d_canon) % &n;
                Ok(sub_mod(&s_red, &ed, &n))
            }
        }
    }

    fn even_y_canonical(&self, d: &BigUint, n: &BigUint) -> (BigUint, BigUint) {
        match self.scalar_mul_generator(d) {
            AffinePoint::Affine { x, y } => {
                if y.is_even() {
                    (d.clone(), x)
                } else {
                    (n - d, x)
                }
            }
            AffinePoint::Infinity => {
                panic!("even_y_canonical: d ∈ [1, n) cannot give the identity")
            }
        }
    }

    fn scalar_mul(&self, point: &AffinePoint, k: &BigUint) -> AffinePoint {
        let pm = self.params();
        let mut result = AffinePoint::Infinity;
        let mut addend = point.clone();
        let mut e = k.clone();
        while e > BigUint::ZERO {
            if e.is_odd() {
                result = self.add(&result, &addend, pm);
            }
            addend = self.add(&addend, &addend, pm);
            e >>= 1;
        }
        result
    }

    fn add(&self, a: &AffinePoint, b: &AffinePoint, pm: &Params) -> AffinePoint {
        use AffinePoint::*;
        match (a, b) {
            (Infinity, _) => b.clone(),
            (_, Infinity) => a.clone(),
            (Affine { x: x1, y: y1 }, Affine { x: x2, y: y2 }) => {
                if x1 == x2 {
                    if y1 != y2 || y1 == &BigUint::ZERO {
                        return Infinity;
                    }
                    let three = BigUint::from(3u32);
                    let num = (&three * x1.modpow(&BigUint::from(2u32), &pm.p) + &pm.a) % &pm.p;
                    let den = (BigUint::from(2u32) * y1) % &pm.p;
                    let lambda = (num * mod_inverse(&den, &pm.p)) % &pm.p;
                    self.apply_lambda(&lambda, x1, x1, y1, pm)
                } else {
                    let num = sub_mod(y2, y1, &pm.p);
                    let den = sub_mod(x2, x1, &pm.p);
                    let lambda = (num * mod_inverse(&den, &pm.p)) % &pm.p;
                    self.apply_lambda(&lambda, x1, x2, y1, pm)
                }
            }
        }
    }

    fn apply_lambda(
        &self,
        lambda: &BigUint,
        x1: &BigUint,
        x2: &BigUint,
        y1: &BigUint,
        pm: &Params,
    ) -> AffinePoint {
        let l2 = lambda.modpow(&BigUint::from(2u32), &pm.p);
        let x3 = sub_mod(&sub_mod(&l2, x1, &pm.p), x2, &pm.p);
        let y3 = sub_mod(&((lambda * sub_mod(x1, &x3, &pm.p)) % &pm.p), y1, &pm.p);
        AffinePoint::Affine { x: x3, y: y3 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AffinePoint {
    Infinity,
    Affine { x: BigUint, y: BigUint },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurveError {
    InvalidEncoding,
    NotOnCurve,
    NonInvertible,
    ScalarOutOfRange,
}

fn be_fixed(x: &BigUint, width: usize) -> Vec<u8> {
    let raw = x.to_bytes_be();
    let mut out = vec![0u8; width.saturating_sub(raw.len())];
    out.extend_from_slice(&raw);
    out
}

fn mod_sqrt(a: &BigUint, p: &BigUint) -> Result<BigUint, CurveError> {
    if p % 4u32 != BigUint::from(3u32) {
        return Err(CurveError::NotOnCurve);
    }
    let exp = (p + 1u32) >> 2;
    Ok(a.modpow(&exp, p))
}

fn sub_mod(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b {
        (a - b) % p
    } else {
        (p - (b - a) % p) % p
    }
}

#[derive(Clone)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Jacobian {
    fn identity() -> Self {
        Jacobian {
            x: BigUint::from(1u32),
            y: BigUint::from(1u32),
            z: BigUint::ZERO,
        }
    }
    fn is_identity(&self) -> bool {
        self.z == BigUint::ZERO
    }
}

#[inline]
fn fmul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}
#[inline]
fn fsqr(a: &BigUint, p: &BigUint) -> BigUint {
    (a * a) % p
}
#[inline]
fn fadd(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a + b) % p
}

fn jac_double(q: &Jacobian, p: &BigUint, a: &BigUint) -> Jacobian {
    if q.is_identity() || q.y == BigUint::ZERO {
        return Jacobian::identity();
    }
    let xx = fsqr(&q.x, p);
    let yy = fsqr(&q.y, p);
    let yyyy = fsqr(&yy, p);
    let zz = fsqr(&q.z, p);
    let s = fmul(
        &BigUint::from(2u32),
        &sub_mod(&sub_mod(&fsqr(&fadd(&q.x, &yy, p), p), &xx, p), &yyyy, p),
        p,
    );
    let m = fadd(
        &fmul(&BigUint::from(3u32), &xx, p),
        &fmul(a, &fsqr(&zz, p), p),
        p,
    );
    let x3 = sub_mod(&fsqr(&m, p), &fmul(&BigUint::from(2u32), &s, p), p);
    let y3 = sub_mod(
        &fmul(&m, &sub_mod(&s, &x3, p), p),
        &fmul(&BigUint::from(8u32), &yyyy, p),
        p,
    );
    let z3 = sub_mod(&sub_mod(&fsqr(&fadd(&q.y, &q.z, p), p), &yy, p), &zz, p);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_add(a_pt: &Jacobian, b_pt: &Jacobian, p: &BigUint, a: &BigUint) -> Jacobian {
    if a_pt.is_identity() {
        return b_pt.clone();
    }
    if b_pt.is_identity() {
        return a_pt.clone();
    }
    let z1z1 = fsqr(&a_pt.z, p);
    let z2z2 = fsqr(&b_pt.z, p);
    let u1 = fmul(&a_pt.x, &z2z2, p);
    let u2 = fmul(&b_pt.x, &z1z1, p);
    let s1 = fmul(&a_pt.y, &fmul(&b_pt.z, &z2z2, p), p);
    let s2 = fmul(&b_pt.y, &fmul(&a_pt.z, &z1z1, p), p);
    if u1 == u2 {
        if s1 != s2 {
            return Jacobian::identity();
        }
        return jac_double(a_pt, p, a);
    }
    let h = sub_mod(&u2, &u1, p);
    let r = sub_mod(&s2, &s1, p);
    let hh = fsqr(&h, p);
    let hhh = fmul(&h, &hh, p);
    let u1hh = fmul(&u1, &hh, p);
    let x3 = sub_mod(
        &sub_mod(&fsqr(&r, p), &hhh, p),
        &fmul(&BigUint::from(2u32), &u1hh, p),
        p,
    );
    let y3 = sub_mod(
        &fmul(&r, &sub_mod(&u1hh, &x3, p), p),
        &fmul(&s1, &hhh, p),
        p,
    );
    let z3 = fmul(&fmul(&a_pt.z, &b_pt.z, p), &h, p);
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_to_affine(q: &Jacobian, p: &BigUint) -> AffinePoint {
    if q.is_identity() {
        return AffinePoint::Infinity;
    }
    let zinv = try_mod_inverse(&q.z, p).expect("Jacobian Z ∈ [1, p), p prime ⇒ invertible");
    let zinv2 = fsqr(&zinv, p);
    let zinv3 = fmul(&zinv2, &zinv, p);
    AffinePoint::Affine {
        x: fmul(&q.x, &zinv2, p),
        y: fmul(&q.y, &zinv3, p),
    }
}

fn try_mod_inverse(a: &BigUint, p: &BigUint) -> Result<BigUint, CurveError> {
    use num_bigint::BigInt;
    let g = BigInt::from(a.clone()).extended_gcd(&BigInt::from(p.clone()));
    if g.gcd != BigInt::from(1u32) {
        return Err(CurveError::NonInvertible);
    }
    let p_i = BigInt::from(p.clone());
    let inv = ((g.x % &p_i) + &p_i) % &p_i;
    Ok(inv
        .to_biguint()
        .expect("a normalised residue mod p is non-negative"))
}

fn mod_inverse(a: &BigUint, p: &BigUint) -> BigUint {
    try_mod_inverse(a, p)
        .expect("point-arithmetic denominator (2·y1 with y1≠0, or x2−x1 with x1≠x2) is invertible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    fn hexp(s: &str) -> BigUint {
        BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
    }

    fn differential_scalars(n: &BigUint) -> Vec<BigUint> {
        vec![
            BigUint::ZERO,
            BigUint::from(1u32),
            BigUint::from(2u32),
            n - 1u32,
            n - 2u32,
            hexp("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210") % n,
            hexp("123456789abcdef0"),
            hexp("8000000000000000000000000000000000000000000000000000000000000001") % n,
        ]
    }

    fn assert_fast_matches_generic(c: Curve) {
        let n = c.order();
        for k in differential_scalars(&n) {
            assert_eq!(
                c.scalar_mul_generator(&k),
                c.scalar_mul(&c.generator(), &k),
                "{c:?} k=0x{k:x}"
            );
        }
    }

    #[test]
    fn fast_matches_generic_secp256k1() {
        assert_fast_matches_generic(Curve::Secp256k1);
    }

    #[test]
    fn fast_matches_generic_secp256r1() {
        assert_fast_matches_generic(Curve::Secp256r1);
    }

    #[test]
    fn fast_matches_generic_secp384r1() {
        assert_fast_matches_generic(Curve::Secp384r1);
    }

    #[test]
    fn fast_matches_generic_secp521r1() {
        assert_fast_matches_generic(Curve::Secp521r1);
    }

    #[test]
    fn fast_matches_generic_brainpoolp256r1() {
        assert_fast_matches_generic(Curve::BrainpoolP256r1);
    }

    #[test]
    fn fast_matches_generic_brainpoolp384r1() {
        assert_fast_matches_generic(Curve::BrainpoolP384r1);
    }

    #[test]
    fn fast_matches_generic_brainpoolp512r1() {
        assert_fast_matches_generic(Curve::BrainpoolP512r1);
    }

    #[test]
    fn fast_matches_generic_on_random_scalars() {
        use rand::{RngCore, SeedableRng};
        use rand_chacha::ChaCha20Rng;
        let mut rng = ChaCha20Rng::seed_from_u64(0xC0FFEE);
        for c in [Curve::Secp256k1, Curve::BrainpoolP256r1] {
            let n = c.order();
            for _ in 0..20 {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                let k = BigUint::from_bytes_be(&bytes) % &n;
                assert_eq!(
                    c.scalar_mul_generator(&k),
                    c.scalar_mul(&c.generator(), &k),
                    "{c:?} k=0x{k:x}"
                );
            }
        }
    }

    #[test]
    fn canonical_name_round_trips_for_all_curves() {
        for c in Curve::ALL {
            assert_eq!(Curve::from_canonical_name(c.canonical_name()), Some(c));
        }
    }

    #[test]
    fn memoized_params_match_a_fresh_build_per_curve() {
        for c in Curve::ALL {
            let fresh = c.build_params();
            let memo = c.params();
            assert_eq!(memo.p, fresh.p, "{c:?} p");
            assert_eq!(memo.a, fresh.a, "{c:?} a");
            assert_eq!(memo.b, fresh.b, "{c:?} b");
            assert_eq!(memo.gx, fresh.gx, "{c:?} gx");
            assert_eq!(memo.gy, fresh.gy, "{c:?} gy");
            assert_eq!(memo.n, fresh.n, "{c:?} n");
        }
    }

    #[test]
    fn canonical_names_are_the_uppercase_secg_wire_names() {
        assert_eq!(Curve::Secp256k1.canonical_name(), "SECP256K1");
        assert_eq!(Curve::BrainpoolP512r1.canonical_name(), "BRAINPOOLP512R1");
    }

    #[test]
    fn bundle_names_are_the_context_spellings() {
        assert_eq!(Curve::Secp256k1.bundle_name(), "secp256k1");
        assert_eq!(Curve::Secp256r1.bundle_name(), "secp256r1");
        assert_eq!(Curve::Secp384r1.bundle_name(), "secp384r1");
        assert_eq!(Curve::Secp521r1.bundle_name(), "secp521r1");
        assert_eq!(Curve::BrainpoolP256r1.bundle_name(), "brainpoolP256r1");
        assert_eq!(Curve::BrainpoolP384r1.bundle_name(), "brainpoolP384r1");
        assert_eq!(Curve::BrainpoolP512r1.bundle_name(), "brainpoolP512r1");
    }

    #[test]
    fn bundle_names_match_the_python_consumer_schema() {
        use std::collections::BTreeSet;
        let schema_src = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../analysis/bundle/curves.py"
        ))
        .expect("read analysis/bundle/curves.py");

        let body = schema_src
            .split_once("CURVE_FIELD_BYTES: dict[str, int] = {")
            .expect("CURVE_FIELD_BYTES dict present in curves.py")
            .1
            .split_once('}')
            .expect("closing brace for CURVE_FIELD_BYTES")
            .0;

        let py_spellings: BTreeSet<String> = body
            .lines()
            .filter_map(|line| {
                let key = line.split(':').next()?.trim();
                if key.is_empty() {
                    return None;
                }
                Some(resolve_py_string_const(&schema_src, key))
            })
            .collect();

        let rust_spellings: BTreeSet<String> = Curve::ALL
            .into_iter()
            .map(|c| c.bundle_name().to_string())
            .chain(
                crate::eddsa::EddsaCurve::ALL
                    .into_iter()
                    .map(|c| c.canonical_name().to_string()),
            )
            .collect();

        assert_eq!(
            py_spellings, rust_spellings,
            "Curve::bundle_name() + EddsaCurve::canonical_name() must match \
             analysis/bundle/curves.py's CURVE_FIELD_BYTES keys"
        );
        assert_eq!(
            py_spellings.len(),
            9,
            "expected 9 curve spellings from curves.py (7 Weierstrass + 2 EdDSA)"
        );
    }

    #[cfg(test)]
    fn resolve_py_string_const(src: &str, name: &str) -> String {
        for line in src.lines() {
            let line = line.trim_start();
            if let Some(rest) = line.strip_prefix(name) {
                let rest = rest.trim_start();
                if let Some(rest) = rest.strip_prefix('=') {
                    let rest = rest.trim();
                    let inner = rest
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or_else(|| {
                            panic!("constant {name} is not a plain string literal: {rest}")
                        });
                    return inner.to_string();
                }
            }
        }
        panic!("could not resolve Python string constant {name} in curves.py");
    }

    #[test]
    fn from_canonical_name_rejects_non_canonical_spellings() {
        assert_eq!(Curve::from_canonical_name("Secp256k1"), None);
        assert_eq!(Curve::from_canonical_name("nope"), None);
    }

    #[test]
    fn algo_canonical_name_round_trips() {
        for a in [Algo::Ecdsa, Algo::Schnorr] {
            assert_eq!(Algo::from_canonical_name(a.canonical_name()), Some(a));
        }
        assert_eq!(Algo::Ecdsa.canonical_name(), "ecdsa");
        assert_eq!(Algo::Schnorr.canonical_name(), "schnorr");
    }

    #[test]
    fn algo_from_canonical_name_rejects_unknown_and_miscased() {
        assert_eq!(Algo::from_canonical_name("ECDSA"), None);
        assert_eq!(Algo::from_canonical_name("Schnorr"), None);
        assert_eq!(Algo::from_canonical_name("nope"), None);
    }

    #[test]
    fn generator_times_one_is_the_generator() {
        let c = Curve::Secp256k1;
        assert_eq!(c.scalar_mul_generator(&BigUint::from(1u32)), c.generator());
    }

    #[test]
    fn generator_times_two_matches_known_vector() {
        let c = Curve::Secp256k1;
        let expected = AffinePoint::Affine {
            x: hexp("C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5"),
            y: hexp("1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A"),
        };
        assert_eq!(c.scalar_mul_generator(&BigUint::from(2u32)), expected);
    }

    #[test]
    fn order_times_generator_is_infinity() {
        let c = Curve::Secp256k1;
        assert_eq!(c.scalar_mul_generator(&c.order()), AffinePoint::Infinity);
    }

    #[test]
    fn order_plus_one_times_generator_is_the_generator() {
        let c = Curve::Secp256k1;
        let k = c.order() + BigUint::from(1u32);
        assert_eq!(c.scalar_mul_generator(&k), c.generator());
    }

    #[test]
    fn sec1_compresses_the_generator_with_even_y_prefix() {
        let c = Curve::Secp256k1;
        let expected =
            hex_bytes("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
        assert_eq!(c.sec1_compress(&c.generator()), expected);
    }

    #[test]
    fn sec1_decompresses_back_to_the_generator() {
        let c = Curve::Secp256k1;
        let bytes = hex_bytes("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
        assert_eq!(c.sec1_decompress(&bytes).unwrap(), c.generator());
    }

    #[test]
    fn sec1_round_trips_a_scalar_multiple() {
        let c = Curve::Secp256k1;
        let q = c.scalar_mul_generator(&BigUint::from(123456789u64));
        let enc = c.sec1_compress(&q);
        assert_eq!(c.sec1_decompress(&enc).unwrap(), q);
    }

    #[test]
    fn all_curves_have_consistent_parameters() {
        for c in Curve::ALL {
            assert_eq!(
                c.scalar_mul_generator(&c.order()),
                AffinePoint::Infinity,
                "{c:?}: n*G != infinity"
            );
            let q = c.scalar_mul_generator(&BigUint::from(2u32));
            let enc = c.sec1_compress(&q);
            assert_eq!(
                c.sec1_decompress(&enc).unwrap(),
                q,
                "{c:?}: sec1 round-trip"
            );
        }
    }

    #[test]
    fn fact_n_is_prime() {
        for c in Curve::ALL {
            assert!(
                num_prime::nt_funcs::is_prime(&c.order(), None).probably(),
                "{c:?}: group order n is not prime — Fermat inverse s^(n−2) invalid"
            );
        }
    }

    #[test]
    fn fact_field_prime_is_prime() {
        for c in Curve::ALL {
            assert!(
                num_prime::nt_funcs::is_prime(&c.params().p, None).probably(),
                "{c:?}: field prime p is not prime"
            );
        }
    }

    #[test]
    fn fact_n_and_field_prime_are_distinct() {
        for c in Curve::ALL {
            assert_ne!(c.order(), c.params().p, "{c:?}: n == p");
        }
    }

    #[test]
    fn fact_field_prime_congruent_3_mod_4() {
        for c in Curve::ALL {
            assert_eq!(
                &c.params().p % 4u32,
                BigUint::from(3u32),
                "{c:?}: p ≢ 3 (mod 4) — mod_sqrt would need Tonelli–Shanks"
            );
        }
    }

    #[test]
    fn fact_cofactor_is_one() {
        for c in Curve::ALL {
            let n = c.order();
            let p = c.params().p.clone();
            assert_eq!(
                c.scalar_mul_generator(&n),
                AffinePoint::Infinity,
                "{c:?}: n·G != ∞, so n is not the order of G"
            );
            let two_sqrt_p = 2u32 * p.sqrt();
            let lo = &p + 1u32 - &two_sqrt_p;
            let hi = &p + 1u32 + &two_sqrt_p;
            assert!(n >= lo && n <= hi, "{c:?}: n outside Hasse interval");
            assert!(
                &n + &n > hi,
                "{c:?}: 2n within Hasse interval — cofactor could exceed 1"
            );
        }
    }

    #[test]
    fn curve_params_match_openssl() {
        use openssl::bn::{BigNum, BigNumContext};
        use openssl::ec::EcGroup;
        use openssl::nid::Nid;

        let to_big = |b: &BigNum| BigUint::from_bytes_be(&b.to_vec());

        for c in Curve::ALL {
            let nid = match c {
                Curve::Secp256k1 => Nid::SECP256K1,
                Curve::Secp256r1 => Nid::X9_62_PRIME256V1,
                Curve::Secp384r1 => Nid::SECP384R1,
                Curve::Secp521r1 => Nid::SECP521R1,
                Curve::BrainpoolP256r1 => Nid::BRAINPOOL_P256R1,
                Curve::BrainpoolP384r1 => Nid::BRAINPOOL_P384R1,
                Curve::BrainpoolP512r1 => Nid::BRAINPOOL_P512R1,
            };
            let group = EcGroup::from_curve_name(nid)
                .unwrap_or_else(|e| panic!("{c:?}: OpenSSL lacks {nid:?}: {e}"));
            let mut ctx = BigNumContext::new().unwrap();
            let (mut p, mut a, mut b) = (
                BigNum::new().unwrap(),
                BigNum::new().unwrap(),
                BigNum::new().unwrap(),
            );
            group
                .components_gfp(&mut p, &mut a, &mut b, &mut ctx)
                .unwrap();
            let mut n = BigNum::new().unwrap();
            group.order(&mut n, &mut ctx).unwrap();
            let (mut gx, mut gy) = (BigNum::new().unwrap(), BigNum::new().unwrap());
            group
                .generator_opt()
                .expect("named curve has a generator")
                .affine_coordinates_gfp(&group, &mut gx, &mut gy, &mut ctx)
                .unwrap();

            let ours = c.params();
            assert_eq!(to_big(&p), ours.p, "{c:?}: field prime p");
            assert_eq!(to_big(&a), ours.a, "{c:?}: curve coefficient a");
            assert_eq!(to_big(&b), ours.b, "{c:?}: curve coefficient b");
            assert_eq!(to_big(&gx), ours.gx, "{c:?}: generator x");
            assert_eq!(to_big(&gy), ours.gy, "{c:?}: generator y");
            assert_eq!(to_big(&n), ours.n, "{c:?}: group order n");
        }
    }

    #[test]
    fn bip340_challenge_matches_reference_vectors() {
        let c = Curve::Secp256k1;
        let vectors = [
            (
                "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215",
                "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341",
                "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            ),
            (
                "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B",
                "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
                "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
            ),
        ];
        for (rx_hex, px_hex, h_hex) in vectors {
            let (rx, px, h) = (hexp(rx_hex), hexp(px_hex), hexp(h_hex));
            assert_eq!(
                c.bip340_challenge(&rx, &px, &h),
                bip340_challenge_openssl(c, &rx, &px, &h),
                "BIP340 challenge mismatch for official vector rx={rx_hex}"
            );
        }
    }

    fn bip340_challenge_openssl(c: Curve, rx: &BigUint, px: &BigUint, h: &BigUint) -> BigUint {
        use openssl::hash::{hash, MessageDigest};
        let be32 = |v: &BigUint| -> Vec<u8> {
            let b = v.to_bytes_be();
            assert!(b.len() <= 32, "secp256k1 field value exceeds 32 bytes");
            let mut out = vec![0u8; 32];
            out[32 - b.len()..].copy_from_slice(&b);
            out
        };
        let tag = hash(MessageDigest::sha256(), b"BIP0340/challenge").unwrap();
        let mut buf = Vec::with_capacity(2 * tag.len() + 96);
        buf.extend_from_slice(tag.as_ref());
        buf.extend_from_slice(tag.as_ref());
        buf.extend_from_slice(&be32(rx));
        buf.extend_from_slice(&be32(px));
        buf.extend_from_slice(&be32(h));
        let digest = hash(MessageDigest::sha256(), &buf).unwrap();
        BigUint::from_bytes_be(&digest) % c.order()
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn encode_field_be_zero_pads_to_field_width() {
        let enc = Curve::Secp256k1.encode_field_be(&BigUint::from(1u32));
        assert_eq!(enc.len(), 32);
        let mut want = vec![0u8; 32];
        want[31] = 1;
        assert_eq!(enc, want);

        assert_eq!(
            Curve::Secp521r1.encode_field_be(&BigUint::from(1u32)).len(),
            66
        );

        let v = hexp("c0ffee0000000000000000000000000000000000000000000000000000beef01");
        let enc = Curve::Secp256k1.encode_field_be(&v);
        assert_eq!(enc.len(), 32);
        assert_eq!(BigUint::from_bytes_be(&enc), v);
    }

    fn sign_fixed(
        c: Curve,
        msg_hash: &BigUint,
        d: &BigUint,
        k: &BigUint,
    ) -> (AffinePoint, BigUint, BigUint) {
        let n = c.order();
        let q = c.scalar_mul_generator(d);
        let rx = match c.scalar_mul_generator(k) {
            AffinePoint::Affine { x, .. } => x,
            AffinePoint::Infinity => panic!("k·G is the identity"),
        };
        let r = &rx % &n;
        let e = msg_hash % &n;
        let k_inv = k.modpow(&(&n - 2u32), &n);
        let s = (k_inv * ((e + &r * d) % &n)) % &n;
        (q, r, s)
    }

    #[test]
    fn verify_and_recover_cross_check_openssl() {
        use openssl::bn::{BigNum, BigNumContext};
        use openssl::ec::{EcGroup, EcKey, EcPoint};
        use openssl::ecdsa::EcdsaSig;
        use openssl::nid::Nid;

        let digest: [u8; 32] = [
            0x9f, 0x86, 0xd0, 0x81, 0x88, 0x4c, 0x7d, 0x65, 0x9a, 0x2f, 0xea, 0xa0, 0xc5, 0x5a,
            0xd0, 0x15, 0xa3, 0xbf, 0x4f, 0x1b, 0x2b, 0x0b, 0x82, 0x2c, 0xd1, 0x5d, 0x6c, 0x15,
            0xb0, 0xf0, 0x0a, 0x08,
        ];
        let msg_hash = BigUint::from_bytes_be(&digest);

        for c in Curve::ALL {
            let nid = match c {
                Curve::Secp256k1 => Nid::SECP256K1,
                Curve::Secp256r1 => Nid::X9_62_PRIME256V1,
                Curve::Secp384r1 => Nid::SECP384R1,
                Curve::Secp521r1 => Nid::SECP521R1,
                Curve::BrainpoolP256r1 => Nid::BRAINPOOL_P256R1,
                Curve::BrainpoolP384r1 => Nid::BRAINPOOL_P384R1,
                Curve::BrainpoolP512r1 => Nid::BRAINPOOL_P512R1,
            };
            let n = c.order();
            let d = (BigUint::from(0x0123_4567_89ab_cdefu64) % (&n - 1u32)) + 1u32;
            let k = (BigUint::from(0xfedc_ba98_7654_3210u64) % (&n - 1u32)) + 1u32;
            let (q, r, s) = sign_fixed(c, &msg_hash, &d, &k);

            assert!(
                c.verify_ecdsa(&q, &msg_hash, &r, &s),
                "{c:?}: valid sig rejected"
            );
            assert!(
                !c.verify_ecdsa(&q, &(&msg_hash + 1u32), &r, &s),
                "{c:?}: tampered hash accepted"
            );

            let group = EcGroup::from_curve_name(nid).unwrap();
            let mut ctx = BigNumContext::new().unwrap();
            let q_sec1 = match &q {
                AffinePoint::Affine { x, y } => {
                    let w = c.field_bytes();
                    let mut b = vec![0x04u8];
                    b.extend_from_slice(&be_fixed(x, w));
                    b.extend_from_slice(&be_fixed(y, w));
                    b
                }
                AffinePoint::Infinity => unreachable!("d ∈ [1,n) ⇒ d·G ≠ ∞"),
            };
            let pub_point = EcPoint::from_bytes(&group, &q_sec1, &mut ctx).unwrap();
            let eckey = EcKey::from_public_key(&group, &pub_point).unwrap();
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(&r.to_bytes_be()).unwrap(),
                BigNum::from_slice(&s.to_bytes_be()).unwrap(),
            )
            .unwrap();
            assert!(
                sig.verify(&digest, &eckey).unwrap(),
                "{c:?}: OpenSSL rejects our sig"
            );

            let cands = c.recover_pubkey_candidates(&msg_hash, &r, &s);
            assert!(
                cands.contains(&q),
                "{c:?}: true key not recovered ({} cands)",
                cands.len()
            );
            for cand in &cands {
                assert!(
                    c.verify_ecdsa(cand, &msg_hash, &r, &s),
                    "{c:?}: candidate fails verify"
                );
            }
        }
    }

    #[test]
    fn verify_and_recover_reject_out_of_range_scalars() {
        let c = Curve::Secp256r1;
        let n = c.order();
        let h = BigUint::from(12345u32);
        let g = c.generator();
        assert!(!c.verify_ecdsa(&g, &h, &BigUint::ZERO, &BigUint::from(1u32)));
        assert!(!c.verify_ecdsa(&g, &h, &BigUint::from(1u32), &BigUint::ZERO));
        assert!(!c.verify_ecdsa(&g, &h, &n, &BigUint::from(1u32)));
        assert!(c
            .recover_pubkey_candidates(&h, &BigUint::ZERO, &BigUint::from(1u32))
            .is_empty());
        assert!(c
            .recover_pubkey_candidates(&h, &n, &BigUint::from(1u32))
            .is_empty());
        assert!(!c.verify_ecdsa(
            &AffinePoint::Infinity,
            &h,
            &BigUint::from(1u32),
            &BigUint::from(1u32)
        ));
    }
}
