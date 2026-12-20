use curve_ops::Curve;
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;

pub mod ehnp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiasPosition {
    Prefix,
    Suffix,
    Offset(u32),
}

pub const POSITION_OFFSET_BASE: i16 = 1000;

impl BiasPosition {
    pub fn from_code(code: i16) -> Option<BiasPosition> {
        match code {
            1 => Some(BiasPosition::Prefix),
            2 => Some(BiasPosition::Suffix),
            c if c > POSITION_OFFSET_BASE => {
                Some(BiasPosition::Offset((c - POSITION_OFFSET_BASE) as u32))
            }
            _ => None,
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            BiasPosition::Prefix => "prefix",
            BiasPosition::Suffix => "suffix",
            BiasPosition::Offset(_) => "offset",
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<BiasPosition> {
        match name {
            "prefix" => Some(BiasPosition::Prefix),
            "suffix" => Some(BiasPosition::Suffix),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiasType {
    Zero,
    Common,
}

impl BiasType {
    pub fn canonical_name(&self) -> &'static str {
        match self {
            BiasType::Zero => "zero",
            BiasType::Common => "common",
        }
    }

    pub fn from_canonical_name(name: &str) -> Option<BiasType> {
        match name {
            "zero" => Some(BiasType::Zero),
            "common" => Some(BiasType::Common),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Ecdsa,
    Schnorr,
}

pub fn centering_for(bias_type: BiasType, bias_position: BiasPosition, normalized: bool) -> bool {
    bias_type == BiasType::Zero
        && matches!(bias_position, BiasPosition::Prefix | BiasPosition::Suffix)
        && !normalized
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceBias {
    pub size: u32,
    pub position: BiasPosition,
    pub bias_type: BiasType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HnpOptions {
    pub centering: bool,
    pub eliminate_alpha: bool,
}

#[derive(Clone, Debug)]
pub struct EcdsaSample {
    pub h: BigUint,
    pub r: BigUint,
    pub s: BigUint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HnpError {
    TooFewSamples,
    NonInvertible,
    FlipMaskLengthMismatch,
}

pub struct HnpInstance {
    basis: Vec<Vec<BigInt>>,
    modulus: BigUint,
    tau: BigUint,
    shift: BigUint,
    eliminate_alpha: bool,
    scale_factor: BigInt,
    a_last: BigUint,
    t_last_inv: Option<BigUint>,
}

impl HnpInstance {
    pub fn basis(&self) -> &[Vec<BigInt>] {
        &self.basis
    }

    pub fn decode(&self, row: &[BigInt]) -> Option<BigUint> {
        use num_rational::BigRational;
        let d = row.len();
        if d < 2 {
            return None;
        }
        let n = &self.modulus;
        let n_int = BigInt::from(n.clone());
        let tau_i = BigInt::from(self.tau.clone());

        let k = BigRational::new(row[d - 2].clone(), self.scale_factor.clone());
        let tail = BigRational::new(row[d - 1].clone(), self.scale_factor.clone());
        let tau_q = BigRational::from(tau_i);
        if tail != tau_q && tail != -tau_q.clone() {
            return None;
        }
        let k = if tail == tau_q { -k } else { k };

        if self.eliminate_alpha {
            let inner = (BigInt::from(self.a_last.clone())
                + k.to_integer()
                + BigInt::from(self.shift.clone()))
            .mod_floor(&n_int);
            let inv_tl = self.t_last_inv.as_ref()?;
            Some(mul_mod(
                inv_tl,
                &inner.to_biguint().expect("reduced residue"),
                n,
            ))
        } else {
            let q = k * BigRational::from(n_int.clone())
                / BigRational::from(BigInt::from(self.tau.clone()));
            ratmod(&q, n)
        }
    }
}

pub trait Reducer {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReduceError(pub String);

pub struct IdentityReducer;

impl Reducer for IdentityReducer {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        Ok(basis.to_vec())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success(BigUint),
    Failure,
}

pub fn solve<R, P>(
    instance: &HnpInstance,
    reducer: &R,
    predicate: P,
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
    P: Fn(&BigUint) -> bool,
{
    let reduced = reducer.reduce(instance.basis())?;
    for row in &reduced {
        if let Some(alpha) = instance.decode(row) {
            if predicate(&alpha) {
                return Ok(Outcome::Success(alpha));
            }
        }
    }
    Ok(Outcome::Failure)
}

pub(crate) fn inv_mod(a: &BigUint, n: &BigUint) -> Result<BigUint, HnpError> {
    if n.bits() <= 256 {
        return inv_mod_u256(a, n);
    }
    let g = BigInt::from(a.clone()).extended_gcd(&BigInt::from(n.clone()));
    if g.gcd != BigInt::from(1u32) {
        return Err(HnpError::NonInvertible);
    }
    let n_int = BigInt::from(n.clone());
    let inv = ((g.x % &n_int) + &n_int) % &n_int;
    Ok(inv
        .to_biguint()
        .expect("normalised residue is non-negative"))
}

fn inv_mod_u256(a: &BigUint, n: &BigUint) -> Result<BigUint, HnpError> {
    use crypto_bigint::{Encoding, U256};
    fn to_u256(x: &BigUint) -> U256 {
        let be = x.to_bytes_be();
        debug_assert!(be.len() <= 32, "value exceeds 256 bits");
        let mut buf = [0u8; 32];
        buf[32 - be.len()..].copy_from_slice(&be);
        U256::from_be_slice(&buf)
    }
    let (inv, ok) = to_u256(a).inv_odd_mod(&to_u256(n));
    if bool::from(ok) {
        Ok(BigUint::from_bytes_be(&inv.to_be_bytes()))
    } else {
        Err(HnpError::NonInvertible)
    }
}

pub(crate) fn mul_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    (a * b) % n
}

pub(crate) fn sub_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    if a >= b {
        a - b
    } else {
        n - (b - a)
    }
}

pub(crate) fn add_mod(a: &BigUint, b: &BigUint, n: &BigUint) -> BigUint {
    (a + b) % n
}

fn ratmod(q: &num_rational::BigRational, n: &BigUint) -> Option<BigUint> {
    let n_int = BigInt::from(n.clone());
    let num = q
        .numer()
        .mod_floor(&n_int)
        .to_biguint()
        .expect("residue in [0,n)");
    let den = q
        .denom()
        .mod_floor(&n_int)
        .to_biguint()
        .expect("residue in [0,n)");
    let inv = inv_mod(&den, n).ok()?;
    Some(mul_mod(&num, &inv, n))
}

fn center_lift(x: &BigUint, n: &BigUint) -> BigInt {
    let x = x % n;
    if x > (n >> 1) {
        BigInt::from(x) - BigInt::from(n.clone())
    } else {
        BigInt::from(x)
    }
}

pub(crate) fn ecdsa_hnp_pairs(
    samples: &[EcdsaSample],
    n: &BigUint,
) -> Result<(Vec<BigUint>, Vec<BigUint>), HnpError> {
    let mut a_list = Vec::with_capacity(samples.len());
    let mut t_list = Vec::with_capacity(samples.len());
    for sig in samples {
        let s_inv = inv_mod(&(&sig.s % n), n)?;
        a_list.push(sub_mod(
            &BigUint::ZERO,
            &mul_mod(&s_inv, &(&sig.h % n), n),
            n,
        ));
        t_list.push(mul_mod(&s_inv, &(&sig.r % n), n));
    }
    Ok((a_list, t_list))
}

pub fn build_ecdsa_hnp(
    curve: Curve,
    samples: &[EcdsaSample],
    bias: &NonceBias,
    opts: HnpOptions,
) -> Result<HnpInstance, HnpError> {
    if samples.len() < 2 || (bias.bias_type == BiasType::Common && samples.len() < 3) {
        return Err(HnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = ecdsa_hnp_pairs(samples, &n)?;
    apply_bias_and_embed(a_list, t_list, n, bias, opts)
}

pub fn solve_ecdsa<R>(
    instance: &HnpInstance,
    reducer: &R,
    curve: Curve,
    pubkey: &curve_ops::AffinePoint,
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    solve(instance, reducer, |alpha| {
        &curve.scalar_mul_generator(alpha) == pubkey
    })
}

#[derive(Clone, Debug)]
pub struct SchnorrSample {
    pub h: BigUint,
    pub r: BigUint,
    pub s: BigUint,
}

pub(crate) fn schnorr_hnp_pairs(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    n: &BigUint,
) -> (Vec<BigUint>, Vec<BigUint>) {
    let mut a_list = Vec::with_capacity(samples.len());
    let mut t_list = Vec::with_capacity(samples.len());
    for sig in samples {
        let e = curve.bip340_challenge(&sig.r, pubkey_x, &sig.h);
        a_list.push(sub_mod(&BigUint::ZERO, &(&sig.s % n), n));
        t_list.push(sub_mod(&BigUint::ZERO, &(&e % n), n));
    }
    (a_list, t_list)
}

pub fn build_schnorr_hnp(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    bias: &NonceBias,
    opts: HnpOptions,
) -> Result<HnpInstance, HnpError> {
    if samples.len() < 2 || (bias.bias_type == BiasType::Common && samples.len() < 3) {
        return Err(HnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = schnorr_hnp_pairs(curve, samples, pubkey_x, &n);
    apply_bias_and_embed(a_list, t_list, n, bias, opts)
}

pub fn build_schnorr_hnp_oriented(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    bias: &NonceBias,
    opts: HnpOptions,
    flip: &[bool],
) -> Result<HnpInstance, HnpError> {
    if flip.len() != samples.len() {
        return Err(HnpError::FlipMaskLengthMismatch);
    }
    if samples.len() < 2 || (bias.bias_type == BiasType::Common && samples.len() < 3) {
        return Err(HnpError::TooFewSamples);
    }
    let n = curve.order();
    let (mut a_list, mut t_list) = schnorr_hnp_pairs(curve, samples, pubkey_x, &n);
    for (i, &f) in flip.iter().enumerate() {
        if f {
            a_list[i] = sub_mod(&BigUint::ZERO, &a_list[i], &n);
            t_list[i] = sub_mod(&BigUint::ZERO, &t_list[i], &n);
        }
    }
    apply_bias_and_embed(a_list, t_list, n, bias, opts)
}

pub(crate) fn canonicalize_even_y(curve: Curve, alpha: BigUint) -> BigUint {
    let odd_y = matches!(
        curve.scalar_mul_generator(&alpha),
        curve_ops::AffinePoint::Affine { ref y, .. } if y.is_odd()
    );
    if odd_y {
        curve.order() - &alpha
    } else {
        alpha
    }
}

pub fn solve_schnorr<R>(
    instance: &HnpInstance,
    reducer: &R,
    curve: Curve,
    pubkey_x: &BigUint,
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    let out = solve(instance, reducer, |alpha| {
        match curve.scalar_mul_generator(alpha) {
            curve_ops::AffinePoint::Affine { x, .. } => &x == pubkey_x,
            curve_ops::AffinePoint::Infinity => false,
        }
    })?;
    Ok(match out {
        Outcome::Success(alpha) => Outcome::Success(canonicalize_even_y(curve, alpha)),
        Outcome::Failure => Outcome::Failure,
    })
}

#[derive(Clone, Debug)]
pub struct EddsaSample {
    pub e: BigUint,
    pub s: BigUint,
}

pub(crate) fn eddsa_hnp_pairs(
    samples: &[EddsaSample],
    n: &BigUint,
) -> (Vec<BigUint>, Vec<BigUint>) {
    let mut a_list = Vec::with_capacity(samples.len());
    let mut t_list = Vec::with_capacity(samples.len());
    for sig in samples {
        a_list.push(sub_mod(&BigUint::ZERO, &(&sig.s % n), n));
        t_list.push(sub_mod(&BigUint::ZERO, &(&sig.e % n), n));
    }
    (a_list, t_list)
}

pub fn build_eddsa_hnp(
    curve: curve_ops::eddsa::EddsaCurve,
    samples: &[EddsaSample],
    bias: &NonceBias,
    opts: HnpOptions,
) -> Result<HnpInstance, HnpError> {
    if samples.len() < 2 || (bias.bias_type == BiasType::Common && samples.len() < 3) {
        return Err(HnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = eddsa_hnp_pairs(samples, &n);
    apply_bias_and_embed(a_list, t_list, n, bias, opts)
}

pub fn solve_eddsa<R>(
    instance: &HnpInstance,
    reducer: &R,
    curve: curve_ops::eddsa::EddsaCurve,
    a_enc: &[u8],
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    solve(instance, reducer, |alpha| {
        curve_ops::eddsa::scalar_mul_base_encoded(curve, alpha).as_slice() == a_enc
    })
}

fn apply_bias_and_embed(
    mut a_list: Vec<BigUint>,
    mut t_list: Vec<BigUint>,
    n: BigUint,
    bias: &NonceBias,
    opts: HnpOptions,
) -> Result<HnpInstance, HnpError> {
    let nbits = n.bits() as u32;
    let klen = nbits - bias.size;

    if bias.position == BiasPosition::Suffix {
        let inv2 = inv_mod(
            &BigUint::from(2u32).modpow(&BigUint::from(bias.size), &n),
            &n,
        )?;
        for a in &mut a_list {
            *a = mul_mod(a, &inv2, &n);
        }
        for t in &mut t_list {
            *t = mul_mod(t, &inv2, &n);
        }
    }

    if bias.bias_type == BiasType::Common {
        let a_m = a_list.pop().expect("checked >= 3 samples");
        let t_m = t_list.pop().expect("checked >= 3 samples");
        for a in &mut a_list {
            *a = sub_mod(a, &a_m, &n);
        }
        for t in &mut t_list {
            *t = sub_mod(t, &t_m, &n);
        }
    }

    embed(a_list, t_list, n, klen, opts)
}

fn embed(
    a_list: Vec<BigUint>,
    t_list: Vec<BigUint>,
    n: BigUint,
    klen: u32,
    opts: HnpOptions,
) -> Result<HnpInstance, HnpError> {
    let tau = embedding_factor(klen);
    let shift = if opts.centering {
        BigUint::from(1u32) << (klen - 1)
    } else {
        BigUint::ZERO
    };
    let a_last = a_list.last().expect("non-empty after guards").clone();

    let mut a = a_list;
    for ai in &mut a {
        *ai = add_mod(ai, &shift, &n);
    }
    let mut t = t_list;

    if !opts.eliminate_alpha {
        return embed_keeping_alpha(
            a,
            t,
            EmbedCtx {
                n,
                tau,
                shift,
                centering: opts.centering,
                a_last,
            },
        );
    }

    let a_m1 = a.pop().expect("non-empty");
    let t_m1 = t.pop().expect("non-empty");
    let inv_tm1 = inv_mod(&t_m1, &n)?;
    let mut final_a = Vec::with_capacity(a.len());
    let mut final_t = Vec::with_capacity(t.len());
    for (ai, ti) in a.iter().zip(t.iter()) {
        let scaled_t = mul_mod(ti, &inv_tm1, &n);
        let prod = mul_mod(&scaled_t, &a_m1, &n);
        final_a.push(center_lift(&sub_mod(ai, &prod, &n), &n));
        final_t.push(center_lift(&scaled_t, &n));
    }

    let d = final_a.len() + 2;
    let mut basis = vec![vec![BigInt::from(0u32); d]; d];
    for (idx, row) in basis.iter_mut().enumerate().take(d - 2) {
        row[idx] = BigInt::from(n.clone());
    }
    for (idx, tv) in final_t.iter().enumerate() {
        basis[d - 2][idx] = tv.clone();
    }
    basis[d - 2][d - 2] = BigInt::from(1u32);
    for (idx, av) in final_a.iter().enumerate() {
        basis[d - 1][idx] = av.clone();
    }
    basis[d - 1][d - 1] = BigInt::from(tau.clone());

    Ok(HnpInstance {
        basis,
        modulus: n,
        tau,
        shift,
        eliminate_alpha: true,
        scale_factor: BigInt::from(1u32),
        a_last,
        t_last_inv: Some(inv_tm1),
    })
}

struct EmbedCtx {
    n: BigUint,
    tau: BigUint,
    shift: BigUint,
    centering: bool,
    a_last: BigUint,
}

fn embed_keeping_alpha(
    a: Vec<BigUint>,
    t: Vec<BigUint>,
    ctx: EmbedCtx,
) -> Result<HnpInstance, HnpError> {
    use num_rational::BigRational;
    let EmbedCtx {
        n,
        tau,
        shift,
        centering,
        a_last,
    } = ctx;
    let to_q = |x: BigInt| BigRational::from(x);

    let a_entries: Vec<BigInt> = if centering {
        a.iter().map(|ai| center_lift(ai, &n)).collect()
    } else {
        a.iter().map(|ai| BigInt::from(ai.clone())).collect()
    };
    let t_entries: Vec<BigInt> = t.iter().map(|ti| BigInt::from(ti.clone())).collect();

    let d = a_entries.len() + 2;
    let n_q = to_q(BigInt::from(n.clone()));
    let tauq = to_q(BigInt::from(tau.clone()));
    let mut m = vec![vec![BigRational::from(BigInt::from(0u32)); d]; d];
    for (idx, row) in m.iter_mut().enumerate().take(d - 2) {
        row[idx] = n_q.clone();
    }
    for (idx, tv) in t_entries.iter().enumerate() {
        m[d - 2][idx] = to_q(tv.clone());
    }
    m[d - 2][d - 2] = &tauq / &n_q;
    for (idx, av) in a_entries.iter().enumerate() {
        m[d - 1][idx] = to_q(av.clone());
    }
    m[d - 1][d - 1] = tauq.clone();

    let mut scale = BigInt::from(1u32);
    for row in &m {
        for entry in row {
            scale = scale.lcm(entry.denom());
        }
    }
    let basis: Vec<Vec<BigInt>> = m
        .iter()
        .map(|row| {
            row.iter()
                .map(|e| (e * to_q(scale.clone())).to_integer())
                .collect()
        })
        .collect();

    Ok(HnpInstance {
        basis,
        modulus: n,
        tau,
        shift,
        eliminate_alpha: false,
        scale_factor: scale,
        a_last,
        t_last_inv: None,
    })
}

pub(crate) fn embedding_factor(klen: u32) -> BigUint {
    let n = BigUint::from(1u32) << (klen - 1);
    let n2 = &n * &n;
    let mut t = (&n2 / 3u32).sqrt();
    while &t * &t * 3u32 < n2 {
        t += 1u32;
    }
    while t > BigUint::ZERO && (&t - 1u32) * (&t - 1u32) * 3u32 >= n2 {
        t -= 1u32;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve_ops::Curve;
    use num_bigint::{BigInt, BigUint};

    fn u(s: &str) -> BigUint {
        s.parse().unwrap()
    }

    fn uh(s: &str) -> BigUint {
        BigUint::parse_bytes(s.trim_start_matches("0x").as_bytes(), 16).unwrap()
    }

    fn i(s: &str) -> BigInt {
        s.parse().unwrap()
    }

    #[test]
    fn bias_type_canonical_name_round_trips() {
        for t in [BiasType::Zero, BiasType::Common] {
            assert_eq!(BiasType::from_canonical_name(t.canonical_name()), Some(t));
        }
        assert_eq!(BiasType::Zero.canonical_name(), "zero");
        assert_eq!(BiasType::Common.canonical_name(), "common");
        assert_eq!(BiasType::from_canonical_name("Zero"), None);
    }

    #[test]
    fn bias_position_canonical_name_round_trips() {
        for p in [BiasPosition::Prefix, BiasPosition::Suffix] {
            assert_eq!(
                BiasPosition::from_canonical_name(p.canonical_name()),
                Some(p)
            );
        }
        assert_eq!(BiasPosition::Prefix.canonical_name(), "prefix");
        assert_eq!(BiasPosition::Suffix.canonical_name(), "suffix");
        assert_eq!(BiasPosition::from_canonical_name("PREFIX"), None);
    }

    #[test]
    fn bias_position_from_code_decodes_ends_and_interior() {
        assert_eq!(BiasPosition::from_code(1), Some(BiasPosition::Prefix));
        assert_eq!(BiasPosition::from_code(2), Some(BiasPosition::Suffix));
        assert_eq!(
            BiasPosition::from_code(POSITION_OFFSET_BASE + 1),
            Some(BiasPosition::Offset(1))
        );
        assert_eq!(
            BiasPosition::from_code(POSITION_OFFSET_BASE + 64),
            Some(BiasPosition::Offset(64))
        );
        assert_eq!(BiasPosition::from_code(POSITION_OFFSET_BASE), None);
        assert_eq!(BiasPosition::from_code(0), None);
        assert_eq!(BiasPosition::from_code(9), None);
    }

    #[test]
    fn centering_is_derived_from_bias_type_position_and_normalization() {
        use BiasPosition::{Offset, Prefix, Suffix};
        assert!(centering_for(BiasType::Zero, Prefix, false));
        assert!(centering_for(BiasType::Zero, Suffix, false));
        assert!(!centering_for(BiasType::Zero, Prefix, true));
        assert!(!centering_for(BiasType::Zero, Suffix, true));
        assert!(!centering_for(BiasType::Common, Prefix, false));
        assert!(!centering_for(BiasType::Common, Suffix, false));
        assert!(!centering_for(BiasType::Zero, Offset(64), false));
        assert!(!centering_for(BiasType::Common, Offset(64), false));
    }

    #[test]
    fn ecdsa_construction_matches_sage_basis() {
        let samples = vec![
            EcdsaSample {
                h: uh("0x66eae91d14f6ea01456b341770b835e942f549f1d1ee73f0bdb597ced9dd0c95"),
                r: uh("0x84b10a341c5ed6735e2afe37367df3719630dae15eb5ca58aea4e9188c5ee169"),
                s: uh("0x6bfad3b0ca4790747f927c3fea7cad161916853b00974787a2346aebc21d8668"),
            },
            EcdsaSample {
                h: uh("0xed2f3219361838c42866c95ac9909f3c222a7604606de307a79997fc4802edc9"),
                r: uh("0xe7926abd265bdfed3f7bbe36dbbc73989049a81740a451d73eb542c20e669864"),
                s: uh("0x386bdead28d7713bbbc57c7be1b94cc80e54e1d064dc8547ef637d1b365e8166"),
            },
            EcdsaSample {
                h: uh("0x4d8af77bfd18a69d7514ab765fad072641995e174307df2eb00ba2b6122b4a1d"),
                r: uh("0x8fbdd8fc701ab3d356be10be21d0c3aa20148718a4db138f16a65ff3e5d232b0"),
                s: uh("0xdf38b54ff75ff87ad1b391d86759d59c18b706ccc14acaf0c15b64e2392e0476"),
            },
        ];
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();

        let n = "115792089237316195423570985008687907852837564279074904382605163141518161494337";
        let tau = "98231058071143413794695818561922359106";
        let expected: Vec<Vec<BigInt>> = vec![
            vec![i(n), i("0"), i("0"), i("0")],
            vec![i("0"), i(n), i("0"), i("0")],
            vec![
                i("-28263942002773856113373184877852887805746404117836163806191648591598781107782"),
                i("15779053569624475419908825451436905585578834547331756307236512703501193072269"),
                i("1"),
                i("0"),
            ],
            vec![
                i("29483256419475381050566478414573583869602940981393718030456107273200395454881"),
                i("-47492500660813343106299235483450807057650914628034521845559548599732649171248"),
                i("0"),
                i(tau),
            ],
        ];
        assert_eq!(inst.basis(), expected.as_slice());
    }

    fn solvable_fixture() -> (
        Vec<EcdsaSample>,
        NonceBias,
        Vec<Vec<BigInt>>,
        BigUint,
        Vec<u8>,
    ) {
        let samples = vec![
            EcdsaSample {
                h: uh("0xe27136550a4a3a6d07f5c0c332f8b1224083fd22b902f8911e81818f8c99d5d"),
                r: uh("0x7c278f04e8a1d997d1bb4789cc881ce6ed6f70ecb90ba5e0d21a146dc0b4fe3e"),
                s: uh("0xe180795e64e3843e31ff4faa7e8665f83f699b8baa20d1867a5d518103c63cc0"),
            },
            EcdsaSample {
                h: uh("0x945de2e8f54ee781cc75f636d85099095aa300165a67036f9b540d6b8f0be211"),
                r: uh("0x10e309c769b6f42a845889877f0423ecba03839f170c76b03fdece838411acda"),
                s: uh("0xf729913435f51d512ee98faccec933b32bec69f8d371978a63504c01e8e36306"),
            },
            EcdsaSample {
                h: uh("0xce6e118d264aad6cb6dd210faf94acd3cf92c190237cb11f5d108cf259302639"),
                r: uh("0x4acad5c3cecaa4a70a74e86c8ff9d39734b3125b3279788c0577006646d8db39"),
                s: uh("0x9315949e39c5f961033cf1dabbc5245f112ace7cd44e865c2cc0ad96f9125f7e"),
            },
            EcdsaSample {
                h: uh("0xf1483f95a90d9df2f130d60fcf04bd93f50ae69514da8c659ce2b10cccdaebf9"),
                r: uh("0xb499fbee03f7a5b279298ae56d739a01fa3d8e16add8492f196604791e7aea3d"),
                s: uh("0x752645f0eb67a1bb8b9ae2f8bb134dcbe1fd2baeb4d91607dfb089d61da3e4f3"),
            },
        ];
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let reduced_dec = [
            [
                "31849533638862754",
                "29492238012901595",
                "-9182531118215993",
                "32672163163483759",
                "20801235657477234",
            ],
            [
                "-2010087001440988952535552889122908311141056806912429196864",
                "593348343075919361916089837407110435475592337745164856884",
                "-2967792339769300411934825944687134111322125804880691414322",
                "786092762964820380720624737521861260602067355769688526784",
                "-308348677948355191718695489608367678927258885088294881878",
            ],
            [
                "1263835590890706967492670525989081398592876025464885677795",
                "-3737027397889928734188939150650481698142883341822029812058",
                "-3554327415516305592495385793021317632108090456540342535366",
                "152000941146465825984820933826395063281255483835381384864",
                "1555523248647029100643302096242455951773972592482974603022",
            ],
            [
                "-4101316492044582840848475030675953099241449402361097810610",
                "447209781851105459967494621829939315644589326901537847605",
                "962838448292008035779404878330633612349504463344990257182",
                "1653024913416177925280619882102819625079679922120630433001",
                "3474274113700892115913703964095691916441700536481573074386",
            ],
            [
                "56729661215668543999404368647573914755124987380607245613",
                "184993236233964033366061857144468725598224332646211556738",
                "-1470744430170590563637575209452965961596804587958085763447",
                "-3511030685785690804661932741484647683045237172738507966769",
                "4516324639600712046599090618651524565070651794684228399724",
            ],
        ];
        let reduced = reduced_dec
            .iter()
            .map(|r| r.iter().map(|c| i(c)).collect())
            .collect();
        let key = u("3416163939655905283900543241973509310990035399560527914382275629620526425959");
        let pubkey = (0.."032b7fa7fdb8cabfd49394fdf3e31fedc0b9fe6ecabfd92e5d615513860ce96d1f"
            .len())
            .step_by(2)
            .map(|j| {
                let h = "032b7fa7fdb8cabfd49394fdf3e31fedc0b9fe6ecabfd92e5d615513860ce96d1f";
                u8::from_str_radix(&h[j..j + 2], 16).unwrap()
            })
            .collect();
        (samples, bias, reduced, key, pubkey)
    }

    #[test]
    fn decodes_the_winning_row_to_the_private_key() {
        let (samples, bias, reduced, key, _) = solvable_fixture();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        assert_eq!(inst.decode(&reduced[0]), Some(key));
    }

    #[test]
    fn solve_recovers_the_key_from_a_reduced_basis() {
        let (samples, bias, reduced, key, pubkey) = solvable_fixture();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let pub_pt = Curve::Secp256k1.sec1_decompress(&pubkey).unwrap();
        let out = solve(&inst, &ReplayReducer(reduced), |a| {
            Curve::Secp256k1.scalar_mul_generator(a) == pub_pt
        })
        .unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn solve_ecdsa_recovers_the_key_from_a_reduced_basis() {
        let (samples, bias, reduced, key, pubkey) = solvable_fixture();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let pub_pt = Curve::Secp256k1.sec1_decompress(&pubkey).unwrap();
        let out = solve_ecdsa(&inst, &ReplayReducer(reduced), Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn solve_ecdsa_reports_failure_with_an_unreduced_basis() {
        let (samples, bias, _reduced, _key, pubkey) = solvable_fixture();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let pub_pt = Curve::Secp256k1.sec1_decompress(&pubkey).unwrap();
        let out = solve_ecdsa(&inst, &IdentityReducer, Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Failure);
    }

    #[test]
    fn solve_reports_failure_when_no_row_recovers_the_key() {
        let (samples, bias, _reduced, _key, pubkey) = solvable_fixture();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let pub_pt = Curve::Secp256k1.sec1_decompress(&pubkey).unwrap();
        let out = solve(&inst, &IdentityReducer, |a| {
            Curve::Secp256k1.scalar_mul_generator(a) == pub_pt
        })
        .unwrap();
        assert_eq!(out, Outcome::Failure);
    }

    #[test]
    fn eddsa_hnp_pairs_negate_s_and_e() {
        let n = curve_ops::eddsa::EddsaCurve::Ed25519.order();
        let samples = vec![
            EddsaSample {
                e: BigUint::from(10u32),
                s: BigUint::from(3u32),
            },
            EddsaSample {
                e: BigUint::from(7u32),
                s: BigUint::from(5u32),
            },
        ];
        let (a, t) = eddsa_hnp_pairs(&samples, &n);
        assert_eq!(a[0], &n - 3u32);
        assert_eq!(t[0], &n - 10u32);
        assert_eq!(a[1], &n - 5u32);
        assert_eq!(t[1], &n - 7u32);
    }

    #[test]
    fn build_eddsa_hnp_rejects_too_few_samples() {
        let curve = curve_ops::eddsa::EddsaCurve::Ed25519;
        let opts = HnpOptions {
            centering: false,
            eliminate_alpha: true,
        };
        let mk = |e, s| EddsaSample {
            e: BigUint::from(e as u32),
            s: BigUint::from(s as u32),
        };
        let zero = NonceBias {
            size: 4,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        assert!(matches!(
            build_eddsa_hnp(curve, &[mk(1, 2)], &zero, opts),
            Err(HnpError::TooFewSamples)
        ));
        let common = NonceBias {
            size: 4,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        assert!(matches!(
            build_eddsa_hnp(curve, &[mk(1, 2), mk(3, 4)], &common, opts),
            Err(HnpError::TooFewSamples)
        ));
    }

    #[test]
    fn solve_eddsa_reports_failure_with_an_unreduced_basis() {
        let curve = curve_ops::eddsa::EddsaCurve::Ed25519;
        let a_enc =
            curve_ops::eddsa::scalar_mul_base_encoded(curve, &BigUint::from(123_456_789u64));
        let samples = vec![
            EddsaSample {
                e: BigUint::from(11u32),
                s: BigUint::from(22u32),
            },
            EddsaSample {
                e: BigUint::from(33u32),
                s: BigUint::from(44u32),
            },
        ];
        let bias = NonceBias {
            size: 4,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let inst = build_eddsa_hnp(
            curve,
            &samples,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let out = solve_eddsa(&inst, &IdentityReducer, curve, &a_enc).unwrap();
        assert_eq!(out, Outcome::Failure);
    }

    #[test]
    fn too_few_samples_is_a_typed_error() {
        let mk = |h, r, s| EcdsaSample {
            h: u(h),
            r: u(r),
            s: u(s),
        };
        let opts = HnpOptions {
            centering: true,
            eliminate_alpha: true,
        };
        let zero = NonceBias {
            size: 128,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let common = NonceBias {
            size: 128,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let one = vec![mk("3", "4", "5")];
        let two = vec![mk("3", "4", "5"), mk("6", "7", "8")];
        assert!(matches!(
            build_ecdsa_hnp(Curve::Secp256k1, &one, &zero, opts),
            Err(HnpError::TooFewSamples)
        ));
        assert!(matches!(
            build_ecdsa_hnp(Curve::Secp256k1, &two, &common, opts),
            Err(HnpError::TooFewSamples)
        ));
    }

    #[test]
    fn non_invertible_s_is_a_typed_error() {
        let samples = vec![
            EcdsaSample {
                h: u("1"),
                r: u("1"),
                s: u("0"),
            },
            EcdsaSample {
                h: u("2"),
                r: u("2"),
                s: u("0"),
            },
        ];
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        assert!(matches!(
            build_ecdsa_hnp(
                Curve::Secp256k1,
                &samples,
                &bias,
                HnpOptions {
                    centering: true,
                    eliminate_alpha: true
                }
            ),
            Err(HnpError::NonInvertible)
        ));
    }

    struct ReplayReducer(Vec<Vec<BigInt>>);
    impl Reducer for ReplayReducer {
        fn reduce(&self, _: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
            Ok(self.0.clone())
        }
    }

    const FIXTURES: &str = include_str!("../tests/hnp_fixtures.json");

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let s = s.trim_start_matches("0x");
        (0..s.len())
            .step_by(2)
            .map(|j| u8::from_str_radix(&s[j..j + 2], 16).unwrap())
            .collect()
    }

    fn parse_matrix(v: &serde_json::Value) -> Vec<Vec<BigInt>> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|row| {
                row.as_array()
                    .unwrap()
                    .iter()
                    .map(|c| i(c.as_str().unwrap()))
                    .collect()
            })
            .collect()
    }

    fn run_ecdsa_fixture(key_name: &str) {
        let f: serde_json::Value = serde_json::from_str(FIXTURES).unwrap();
        let f = &f[key_name];
        let samples: Vec<EcdsaSample> = f["sigs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| EcdsaSample {
                h: uh(s["h"].as_str().unwrap()),
                r: uh(s["r"].as_str().unwrap()),
                s: uh(s["s"].as_str().unwrap()),
            })
            .collect();
        let bias = NonceBias {
            size: f["size"].as_u64().unwrap() as u32,
            position: if f["pos"] == "suffix" {
                BiasPosition::Suffix
            } else {
                BiasPosition::Prefix
            },
            bias_type: if f["typ"] == "common" {
                BiasType::Common
            } else {
                BiasType::Zero
            },
        };
        let opts = HnpOptions {
            centering: f["centering"].as_bool().unwrap(),
            eliminate_alpha: f["eliminate_alpha"].as_bool().unwrap(),
        };
        let inst = build_ecdsa_hnp(Curve::Secp256k1, &samples, &bias, opts).unwrap();

        assert_eq!(
            inst.basis(),
            parse_matrix(&f["matrix"]).as_slice(),
            "{key_name}: basis"
        );

        let pubkey = hex_to_bytes(f["pub"].as_str().unwrap());
        let pub_pt = Curve::Secp256k1.sec1_decompress(&pubkey).unwrap();
        let key = u(f["key"].as_str().unwrap());
        let out = solve_ecdsa(
            &inst,
            &ReplayReducer(parse_matrix(&f["reduced"])),
            Curve::Secp256k1,
            &pub_pt,
        )
        .unwrap();
        assert_eq!(out, Outcome::Success(key), "{key_name}: recovery");
    }

    #[test]
    fn ecdsa_eliminate_alpha_false_constructs_and_recovers() {
        run_ecdsa_fixture("elim_false");
    }

    #[test]
    fn ecdsa_centering_false_constructs_and_recovers() {
        run_ecdsa_fixture("centering_false");
    }

    #[test]
    fn ecdsa_common_suffix_constructs_and_recovers() {
        run_ecdsa_fixture("common_suffix");
    }

    fn structural_instance(
        centering: bool,
        eliminate_alpha: bool,
        bias_size: u32,
        m: u32,
    ) -> HnpInstance {
        let f: serde_json::Value = serde_json::from_str(FIXTURES).unwrap();
        let f = &f["centering_false"];
        let samples: Vec<EcdsaSample> = f["sigs"]
            .as_array()
            .unwrap()
            .iter()
            .take(m as usize)
            .map(|s| EcdsaSample {
                h: uh(s["h"].as_str().unwrap()),
                r: uh(s["r"].as_str().unwrap()),
                s: uh(s["s"].as_str().unwrap()),
            })
            .collect();
        let bias = NonceBias {
            size: bias_size,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        build_ecdsa_hnp(
            Curve::Secp256k1,
            &samples,
            &bias,
            HnpOptions {
                centering,
                eliminate_alpha,
            },
        )
        .unwrap()
    }

    #[test]
    fn fact_hnp_modulus_is_the_group_order() {
        let inst = structural_instance(false, true, 128, 3);
        assert_eq!(inst.modulus, Curve::Secp256k1.order());
    }

    #[test]
    fn fact_centering_shift_is_half_the_bound() {
        let bias_size = 128u32;
        let klen = Curve::Secp256k1.order().bits() as u32 - bias_size;
        let centered = structural_instance(true, true, bias_size, 3);
        assert_eq!(centered.shift, BigUint::from(1u32) << (klen - 1));
        let uncentered = structural_instance(false, true, bias_size, 3);
        assert_eq!(uncentered.shift, BigUint::ZERO);
    }

    #[test]
    fn fact_eliminate_alpha_drops_one_dimension() {
        let m = 4u32;
        let elim = structural_instance(false, true, 128, m);
        let keep = structural_instance(false, false, 128, m);
        assert_eq!(elim.basis().len(), (m + 1) as usize);
        assert_eq!(
            elim.basis()[0].len(),
            elim.basis().len(),
            "basis not square"
        );
        assert_eq!(keep.basis().len(), elim.basis().len() + 1);
    }

    #[test]
    fn embedding_factor_matches_reference() {
        assert_eq!(embedding_factor(2), u("2"));
        assert_eq!(embedding_factor(8), u("74"));
        assert_eq!(embedding_factor(54), u("5200308914369309"));
        assert_eq!(
            embedding_factor(128),
            u("98231058071143413794695818561922359106")
        );
        assert_eq!(
            embedding_factor(200),
            u("463883056211989398206991662622926789530897666715929457454796")
        );
    }

    #[test]
    fn inv_mod_matches_fermat_oracle_for_every_curve() {
        use curve_ops::Curve;
        let two = BigUint::from(2u32);
        for c in Curve::ALL {
            let n = c.order();
            let nm2 = &n - &two;
            let mut cases = vec![
                BigUint::from(1u32),
                two.clone(),
                &n - 1u32,
                &n - 2u32,
                &n >> 1,
            ];
            let mut s: u64 = 0xD1B54A32D192ED03;
            let mut next = || {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s
            };
            for _ in 0..256 {
                let mut b = [0u8; 72];
                for ch in b.chunks_mut(8) {
                    ch.copy_from_slice(&next().to_le_bytes());
                }
                let v = BigUint::from_bytes_be(&b) % &n;
                if v != BigUint::ZERO {
                    cases.push(v);
                }
            }
            for a in &cases {
                assert_eq!(
                    inv_mod(a, &n).expect("invertible"),
                    a.modpow(&nm2, &n),
                    "{c:?} inv_mod(a) != a^(n-2) mod n for a={a}"
                );
            }
            assert_eq!(inv_mod(&BigUint::ZERO, &n), Err(HnpError::NonInvertible));
            assert_eq!(inv_mod(&n, &n), Err(HnpError::NonInvertible));
        }
    }
}
