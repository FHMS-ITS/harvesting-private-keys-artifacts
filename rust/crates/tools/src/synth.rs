use curve_ops::eddsa::{challenge, scalar_mul_base_encoded, EddsaCurve};
use curve_ops::{AffinePoint, Curve};
use hnp::{BiasPosition, BiasType, EcdsaSample, EddsaSample, NonceBias, SchnorrSample};
use num_bigint::{BigUint, RandBigInt};
use rand::Rng;

use crate::error::TuneError;

pub struct EcdsaBundle {
    pub samples: Vec<EcdsaSample>,
    pub pubkey: AffinePoint,
    pub private_key: BigUint,
    pub nonces: Vec<BigUint>,
}

pub fn synth_ecdsa_bundle(
    curve: Curve,
    bias: &NonceBias,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EcdsaBundle, TuneError> {
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let pubkey = curve.scalar_mul_generator(&d);
    let fixed_value = bias_fixed_value(bias, rng);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_ecdsa_once(curve, &n, bias, &fixed_value, &d, rng)?;
        samples.push(EcdsaSample { h, r, s });
        nonces.push(k);
    }
    Ok(EcdsaBundle {
        samples,
        pubkey,
        private_key: d,
        nonces,
    })
}

pub fn synth_ecdsa_unbiased_bundle(
    curve: Curve,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EcdsaBundle, TuneError> {
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let pubkey = curve.scalar_mul_generator(&d);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_ecdsa_unbiased_once(curve, &n, &d, rng)?;
        samples.push(EcdsaSample { h, r, s });
        nonces.push(k);
    }
    Ok(EcdsaBundle {
        samples,
        pubkey,
        private_key: d,
        nonces,
    })
}

fn sign_ecdsa_unbiased_once(
    curve: Curve,
    n: &BigUint,
    d: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x % n,
            AffinePoint::Infinity => continue,
        };
        if r == BigUint::ZERO {
            continue;
        }
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let k_inv = mod_inv_prime(&k, n)?;
        let s = (&k_inv * ((&h + d * &r) % n)) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

fn bias_fixed_value(bias: &NonceBias, rng: &mut impl Rng) -> BigUint {
    match bias.bias_type {
        BiasType::Zero => BigUint::ZERO,
        BiasType::Common => {
            let low = BigUint::from(1u32) << bias.size.saturating_sub(2) as usize;
            let high = (BigUint::from(1u32) << (bias.size - 1) as usize) + 1u32;
            rng.gen_biguint_range(&low, &high)
        }
    }
}

fn sample_biased_nonce(
    n: &BigUint,
    bias: &NonceBias,
    fixed_value: &BigUint,
    rng: &mut impl Rng,
) -> Result<BigUint, TuneError> {
    let nbits = n.bits() as u32;
    let random_bits = (nbits - bias.size) as usize;
    let one = BigUint::from(1u32);
    let two_pow_random = BigUint::from(1u32) << random_bits;
    let hi_exclusive = match bias.position {
        BiasPosition::Prefix => {
            let prefix = fixed_value << random_bits;
            if &prefix >= n {
                BigUint::ZERO
            } else {
                (n - &prefix).min(two_pow_random.clone())
            }
        }
        BiasPosition::Suffix => {
            let floor = fixed_value + &one;
            if &floor > n {
                BigUint::ZERO
            } else {
                (((n - &floor) >> bias.size as usize) + &one).min(two_pow_random.clone())
            }
        }
        BiasPosition::Offset(_) => {
            return Err(TuneError::InvalidValue(
                "offset bias must use synth_ecdsa_offset_bundle, not sample_biased_nonce".into(),
            ))
        }
    };
    if hi_exclusive <= one {
        return Err(TuneError::NonceOutOfRange);
    }
    let k_rand = rng.gen_biguint_range(&one, &hi_exclusive);
    let k = match bias.position {
        BiasPosition::Prefix => (fixed_value << random_bits) | k_rand,
        BiasPosition::Suffix => (k_rand << bias.size as usize) | fixed_value.clone(),
        BiasPosition::Offset(_) => unreachable!("offset position rejected above"),
    };
    Ok(k)
}

fn sign_ecdsa_once(
    curve: Curve,
    n: &BigUint,
    bias: &NonceBias,
    fixed_value: &BigUint,
    d: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k = sample_biased_nonce(n, bias, fixed_value, rng)?;
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x % n,
            AffinePoint::Infinity => continue,
        };
        if r == BigUint::ZERO {
            continue;
        }
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let k_inv = mod_inv_prime(&k, n)?;
        let s = (&k_inv * ((&h + d * &r) % n)) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

fn mod_inv_prime(k: &BigUint, n: &BigUint) -> Result<BigUint, TuneError> {
    if k == &BigUint::ZERO || k >= n {
        return Err(TuneError::NonceOutOfRange);
    }
    Ok(k.modpow(&(n - 2u32), n))
}

pub fn synth_ecdsa_offset_bundle(
    curve: Curve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EcdsaBundle, TuneError> {
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let pubkey = curve.scalar_mul_generator(&d);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_ecdsa_offset_once(curve, &n, offset, bias_size, &d, rng)?;
        samples.push(EcdsaSample { h, r, s });
        nonces.push(k);
    }
    Ok(EcdsaBundle {
        samples,
        pubkey,
        private_key: d,
        nonces,
    })
}

fn sign_ecdsa_offset_once(
    curve: Curve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    d: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bits = offset as usize;
    let high_bits = (nbits - offset - bias_size) as usize;
    let low_bound = BigUint::from(1u32) << low_bits;
    let high_bound = BigUint::from(1u32) << high_bits;

    for _ in 0..10 {
        let k = assemble_offset_nonce(n, offset, bias_size, &low_bound, &high_bound, None, rng)?;
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x % n,
            AffinePoint::Infinity => continue,
        };
        if r == BigUint::ZERO {
            continue;
        }
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let k_inv = mod_inv_prime(&k, n)?;
        let s = (&k_inv * ((&h + d * &r) % n)) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

pub fn synth_ecdsa_offset_common_bundle(
    curve: Curve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EcdsaBundle, TuneError> {
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let pubkey = curve.scalar_mul_generator(&d);
    let fixed_middle =
        rng.gen_biguint_range(&BigUint::ZERO, &(BigUint::from(1u32) << bias_size as usize));

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) =
            sign_ecdsa_offset_common_once(curve, &n, offset, bias_size, &fixed_middle, &d, rng)?;
        samples.push(EcdsaSample { h, r, s });
        nonces.push(k);
    }
    Ok(EcdsaBundle {
        samples,
        pubkey,
        private_key: d,
        nonces,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_ecdsa_offset_common_once(
    curve: Curve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    fixed_middle: &BigUint,
    d: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bits = offset as usize;
    let high_bits = (nbits - offset - bias_size) as usize;
    let low_bound = BigUint::from(1u32) << low_bits;
    let high_bound = BigUint::from(1u32) << high_bits;
    let middle_term = fixed_middle << offset as usize;

    for _ in 0..10 {
        let k = assemble_offset_nonce(
            n,
            offset,
            bias_size,
            &low_bound,
            &high_bound,
            Some(&middle_term),
            rng,
        )?;
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x % n,
            AffinePoint::Infinity => continue,
        };
        if r == BigUint::ZERO {
            continue;
        }
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let k_inv = mod_inv_prime(&k, n)?;
        let s = (&k_inv * ((&h + d * &r) % n)) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

pub struct SchnorrBundle {
    pub samples: Vec<SchnorrSample>,
    pub pubkey_x: BigUint,
    pub private_key: BigUint,
    pub nonces: Vec<BigUint>,
}

pub fn synth_schnorr_bundle(
    curve: Curve,
    bias: &NonceBias,
    count: usize,
    normalized: bool,
    rng: &mut impl Rng,
) -> Result<SchnorrBundle, TuneError> {
    let n = curve.order();
    let d_raw = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let (d_even, pubkey_x) = canonical_even_y(curve, &d_raw, &n);
    let fixed_value = bias_fixed_value(bias, rng);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_schnorr_once(
            curve,
            &n,
            bias,
            &fixed_value,
            &d_even,
            &pubkey_x,
            normalized,
            rng,
        )?;
        samples.push(SchnorrSample { h, r, s });
        nonces.push(k);
    }
    Ok(SchnorrBundle {
        samples,
        pubkey_x,
        private_key: d_even,
        nonces,
    })
}

pub fn synth_schnorr_unbiased_bundle(
    curve: Curve,
    count: usize,
    rng: &mut impl Rng,
) -> Result<SchnorrBundle, TuneError> {
    let n = curve.order();
    let d_raw = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let (d_even, pubkey_x) = canonical_even_y(curve, &d_raw, &n);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_schnorr_unbiased_once(curve, &n, &d_even, &pubkey_x, rng)?;
        samples.push(SchnorrSample { h, r, s });
        nonces.push(k);
    }
    Ok(SchnorrBundle {
        samples,
        pubkey_x,
        private_key: d_even,
        nonces,
    })
}

fn sign_schnorr_unbiased_once(
    curve: Curve,
    n: &BigUint,
    d_even: &BigUint,
    pubkey_x: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x,
            AffinePoint::Infinity => continue,
        };
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let e = curve.bip340_challenge(&r, pubkey_x, &h);
        let s = (&k + &e * d_even) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

fn canonical_even_y(curve: Curve, d: &BigUint, n: &BigUint) -> (BigUint, BigUint) {
    match curve.scalar_mul_generator(d) {
        AffinePoint::Affine { x, y } => {
            if &y % 2u32 == BigUint::ZERO {
                (d.clone(), x)
            } else {
                (n - d, x)
            }
        }
        AffinePoint::Infinity => unreachable!("d in [1, n) cannot give the identity"),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_schnorr_once(
    curve: Curve,
    n: &BigUint,
    bias: &NonceBias,
    fixed_value: &BigUint,
    d_even: &BigUint,
    pubkey_x: &BigUint,
    normalized: bool,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k_raw = sample_biased_nonce(n, bias, fixed_value, rng)?;
        let (r, r_odd_y) = match curve.scalar_mul_generator(&k_raw) {
            AffinePoint::Affine { x, y } => (x, &y % 2u32 == BigUint::from(1u32)),
            AffinePoint::Infinity => continue,
        };
        let k = if normalized && r_odd_y {
            n - &k_raw
        } else {
            k_raw
        };
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let e = curve.bip340_challenge(&r, pubkey_x, &h);
        let s = (&k + &e * d_even) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

pub fn synth_schnorr_offset_bundle(
    curve: Curve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<SchnorrBundle, TuneError> {
    let n = curve.order();
    let d_raw = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let (d_even, pubkey_x) = canonical_even_y(curve, &d_raw, &n);

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) =
            sign_schnorr_offset_once(curve, &n, offset, bias_size, &d_even, &pubkey_x, rng)?;
        samples.push(SchnorrSample { h, r, s });
        nonces.push(k);
    }
    Ok(SchnorrBundle {
        samples,
        pubkey_x,
        private_key: d_even,
        nonces,
    })
}

fn sign_schnorr_offset_once(
    curve: Curve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    d_even: &BigUint,
    pubkey_x: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bits = offset as usize;
    let high_bits = (nbits - offset - bias_size) as usize;
    let low_bound = BigUint::from(1u32) << low_bits;
    let high_bound = BigUint::from(1u32) << high_bits;

    for _ in 0..10 {
        let k = assemble_offset_nonce(n, offset, bias_size, &low_bound, &high_bound, None, rng)?;
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x,
            AffinePoint::Infinity => continue,
        };
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let e = curve.bip340_challenge(&r, pubkey_x, &h);
        let s = (&k + &e * d_even) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

pub fn synth_schnorr_offset_common_bundle(
    curve: Curve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<SchnorrBundle, TuneError> {
    let n = curve.order();
    let d_raw = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let (d_even, pubkey_x) = canonical_even_y(curve, &d_raw, &n);
    let fixed_middle =
        rng.gen_biguint_range(&BigUint::ZERO, &(BigUint::from(1u32) << bias_size as usize));

    let mut samples = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (h, r, s, k) = sign_schnorr_offset_common_once(
            curve,
            &n,
            offset,
            bias_size,
            &fixed_middle,
            &d_even,
            &pubkey_x,
            rng,
        )?;
        samples.push(SchnorrSample { h, r, s });
        nonces.push(k);
    }
    Ok(SchnorrBundle {
        samples,
        pubkey_x,
        private_key: d_even,
        nonces,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_schnorr_offset_common_once(
    curve: Curve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    fixed_middle: &BigUint,
    d_even: &BigUint,
    pubkey_x: &BigUint,
    rng: &mut impl Rng,
) -> Result<(BigUint, BigUint, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bits = offset as usize;
    let high_bits = (nbits - offset - bias_size) as usize;
    let low_bound = BigUint::from(1u32) << low_bits;
    let high_bound = BigUint::from(1u32) << high_bits;
    let middle_term = fixed_middle << offset as usize;

    for _ in 0..10 {
        let k = assemble_offset_nonce(
            n,
            offset,
            bias_size,
            &low_bound,
            &high_bound,
            Some(&middle_term),
            rng,
        )?;
        let r = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x,
            AffinePoint::Infinity => continue,
        };
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let e = curve.bip340_challenge(&r, pubkey_x, &h);
        let s = (&k + &e * d_even) % n;
        if s == BigUint::ZERO {
            continue;
        }
        return Ok((h, r, s, k));
    }
    Err(TuneError::DegenerateSignature)
}

pub(crate) fn apply_normalization(
    curve: Curve,
    bundle: &mut EcdsaBundle,
    normalized: bool,
    _bias_type: BiasType,
) -> usize {
    if normalized {
        return canonicalise_low_s(curve, bundle);
    }
    0
}

pub fn canonicalise_low_s(curve: Curve, bundle: &mut EcdsaBundle) -> usize {
    let n = curve.order();
    let mut flipped = 0;
    for sample in &mut bundle.samples {
        if &sample.s * 2u32 > n {
            sample.s = &n - &sample.s;
            flipped += 1;
        }
    }
    flipped
}

pub struct EddsaBundle {
    pub samples: Vec<EddsaSample>,
    pub r_encs: Vec<Vec<u8>>,
    pub pubkey_enc: Vec<u8>,
    pub secret_scalar: BigUint,
    pub nonces: Vec<BigUint>,
}

fn eddsa_sign_tail(
    curve: EddsaCurve,
    n: &BigUint,
    k: &BigUint,
    secret: &BigUint,
    a_enc: &[u8],
    rng: &mut impl Rng,
) -> (BigUint, Vec<u8>, BigUint) {
    let r_enc = scalar_mul_base_encoded(curve, k);
    let m: [u8; 16] = rng.gen();
    let e = challenge(curve, &r_enc, a_enc, &m);
    let s = (k + &e * secret) % n;
    (e, r_enc, s)
}

fn eddsa_keypair(curve: EddsaCurve, n: &BigUint, rng: &mut impl Rng) -> (BigUint, Vec<u8>) {
    let secret = rng.gen_biguint_range(&BigUint::from(1u32), n);
    let a_enc = scalar_mul_base_encoded(curve, &secret);
    (secret, a_enc)
}

pub fn synth_eddsa_bundle(
    curve: EddsaCurve,
    bias: &NonceBias,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EddsaBundle, TuneError> {
    let n = curve.order();
    let (secret, a_enc) = eddsa_keypair(curve, &n, rng);
    let fixed_value = bias_fixed_value(bias, rng);

    let mut samples = Vec::with_capacity(count);
    let mut r_encs = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (e, r_enc, s, k) =
            sign_eddsa_once(curve, &n, bias, &fixed_value, &secret, &a_enc, rng)?;
        samples.push(EddsaSample { e, s });
        r_encs.push(r_enc);
        nonces.push(k);
    }
    Ok(EddsaBundle {
        samples,
        r_encs,
        pubkey_enc: a_enc,
        secret_scalar: secret,
        nonces,
    })
}

pub fn synth_eddsa_unbiased_bundle(
    curve: EddsaCurve,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EddsaBundle, TuneError> {
    let n = curve.order();
    let (secret, a_enc) = eddsa_keypair(curve, &n, rng);

    let mut samples = Vec::with_capacity(count);
    let mut r_encs = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (e, r_enc, s, k) = sign_eddsa_unbiased_once(curve, &n, &secret, &a_enc, rng)?;
        samples.push(EddsaSample { e, s });
        r_encs.push(r_enc);
        nonces.push(k);
    }
    Ok(EddsaBundle {
        samples,
        r_encs,
        pubkey_enc: a_enc,
        secret_scalar: secret,
        nonces,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_eddsa_once(
    curve: EddsaCurve,
    n: &BigUint,
    bias: &NonceBias,
    fixed_value: &BigUint,
    secret: &BigUint,
    a_enc: &[u8],
    rng: &mut impl Rng,
) -> Result<(BigUint, Vec<u8>, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k = sample_biased_nonce(n, bias, fixed_value, rng)?;
        let (e, r_enc, s) = eddsa_sign_tail(curve, n, &k, secret, a_enc, rng);
        if s != BigUint::ZERO {
            return Ok((e, r_enc, s, k));
        }
    }
    Err(TuneError::DegenerateSignature)
}

fn sign_eddsa_unbiased_once(
    curve: EddsaCurve,
    n: &BigUint,
    secret: &BigUint,
    a_enc: &[u8],
    rng: &mut impl Rng,
) -> Result<(BigUint, Vec<u8>, BigUint, BigUint), TuneError> {
    for _ in 0..10 {
        let k = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let (e, r_enc, s) = eddsa_sign_tail(curve, n, &k, secret, a_enc, rng);
        if s != BigUint::ZERO {
            return Ok((e, r_enc, s, k));
        }
    }
    Err(TuneError::DegenerateSignature)
}

pub fn synth_eddsa_offset_bundle(
    curve: EddsaCurve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EddsaBundle, TuneError> {
    let n = curve.order();
    let (secret, a_enc) = eddsa_keypair(curve, &n, rng);

    let mut samples = Vec::with_capacity(count);
    let mut r_encs = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (e, r_enc, s, k) =
            sign_eddsa_offset_once(curve, &n, offset, bias_size, &secret, &a_enc, rng)?;
        samples.push(EddsaSample { e, s });
        r_encs.push(r_enc);
        nonces.push(k);
    }
    Ok(EddsaBundle {
        samples,
        r_encs,
        pubkey_enc: a_enc,
        secret_scalar: secret,
        nonces,
    })
}

pub fn synth_eddsa_offset_common_bundle(
    curve: EddsaCurve,
    offset: u32,
    bias_size: u32,
    count: usize,
    rng: &mut impl Rng,
) -> Result<EddsaBundle, TuneError> {
    let n = curve.order();
    let (secret, a_enc) = eddsa_keypair(curve, &n, rng);
    let fixed_middle =
        rng.gen_biguint_range(&BigUint::ZERO, &(BigUint::from(1u32) << bias_size as usize));

    let mut samples = Vec::with_capacity(count);
    let mut r_encs = Vec::with_capacity(count);
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        let (e, r_enc, s, k) = sign_eddsa_offset_common_once(
            curve,
            &n,
            offset,
            bias_size,
            &fixed_middle,
            &secret,
            &a_enc,
            rng,
        )?;
        samples.push(EddsaSample { e, s });
        r_encs.push(r_enc);
        nonces.push(k);
    }
    Ok(EddsaBundle {
        samples,
        r_encs,
        pubkey_enc: a_enc,
        secret_scalar: secret,
        nonces,
    })
}

fn sign_eddsa_offset_once(
    curve: EddsaCurve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    secret: &BigUint,
    a_enc: &[u8],
    rng: &mut impl Rng,
) -> Result<(BigUint, Vec<u8>, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bound = BigUint::from(1u32) << offset as usize;
    let high_bound = BigUint::from(1u32) << (nbits - offset - bias_size) as usize;
    for _ in 0..10 {
        let k = assemble_offset_nonce(n, offset, bias_size, &low_bound, &high_bound, None, rng)?;
        let (e, r_enc, s) = eddsa_sign_tail(curve, n, &k, secret, a_enc, rng);
        if s != BigUint::ZERO {
            return Ok((e, r_enc, s, k));
        }
    }
    Err(TuneError::DegenerateSignature)
}

#[allow(clippy::too_many_arguments)]
fn sign_eddsa_offset_common_once(
    curve: EddsaCurve,
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    fixed_middle: &BigUint,
    secret: &BigUint,
    a_enc: &[u8],
    rng: &mut impl Rng,
) -> Result<(BigUint, Vec<u8>, BigUint, BigUint), TuneError> {
    let nbits = n.bits() as u32;
    let low_bound = BigUint::from(1u32) << offset as usize;
    let high_bound = BigUint::from(1u32) << (nbits - offset - bias_size) as usize;
    let middle_term = fixed_middle << offset as usize;
    for _ in 0..10 {
        let k = assemble_offset_nonce(
            n,
            offset,
            bias_size,
            &low_bound,
            &high_bound,
            Some(&middle_term),
            rng,
        )?;
        let (e, r_enc, s) = eddsa_sign_tail(curve, n, &k, secret, a_enc, rng);
        if s != BigUint::ZERO {
            return Ok((e, r_enc, s, k));
        }
    }
    Err(TuneError::DegenerateSignature)
}

const OFFSET_NONCE_RETRIES: usize = 64;

fn assemble_offset_nonce(
    n: &BigUint,
    offset: u32,
    bias_size: u32,
    low_bound: &BigUint,
    high_bound: &BigUint,
    middle_term: Option<&BigUint>,
    rng: &mut impl Rng,
) -> Result<BigUint, TuneError> {
    for _ in 0..OFFSET_NONCE_RETRIES {
        let k_low = rng.gen_biguint_range(&BigUint::ZERO, low_bound);
        let k_high = rng.gen_biguint_range(&BigUint::ZERO, high_bound);
        let mut cand = &k_low + (&k_high << (offset + bias_size) as usize);
        if let Some(mid) = middle_term {
            cand += mid;
        }
        if cand != BigUint::ZERO && &cand < n {
            return Ok(cand);
        }
    }
    Err(TuneError::NonceOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::{
        build_ecdsa_hnp, build_eddsa_hnp, build_schnorr_hnp, solve_ecdsa, solve_eddsa,
        solve_schnorr, HnpOptions, Outcome,
    };
    use lattice_ffi::FlatterReducer;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn assert_recovers(bias_type: BiasType, position: BiasPosition, centering: bool) {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position,
            bias_type,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);

        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();

        let inst = build_ecdsa_hnp(
            curve,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_ecdsa(&inst, &reducer, curve, &bundle.pubkey).unwrap();

        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn apply_normalization_canonicalises_low_s_for_any_type() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let mk = |bias_type, rng: &mut ChaCha20Rng| {
            let bias = NonceBias {
                size: 64,
                position: BiasPosition::Prefix,
                bias_type,
            };
            synth_ecdsa_bundle(curve, &bias, 12, rng).unwrap()
        };

        let mut b = mk(BiasType::Zero, &mut rng);
        let flipped = apply_normalization(curve, &mut b, true, BiasType::Zero);
        assert!(
            flipped > 0 && flipped < b.samples.len(),
            "normalized+zero must flip some but not all, flipped={flipped}/{}",
            b.samples.len(),
        );

        let mut b = mk(BiasType::Common, &mut rng);
        let flipped = apply_normalization(curve, &mut b, true, BiasType::Common);
        assert!(
            flipped > 0 && flipped < b.samples.len(),
            "normalized+common must now canonicalise, flipped={flipped}/{}",
            b.samples.len(),
        );

        let mut b = mk(BiasType::Zero, &mut rng);
        assert_eq!(
            apply_normalization(curve, &mut b, false, BiasType::Zero),
            0,
            "raw must not canonicalise",
        );
    }

    #[test]
    fn synth_ecdsa_bundle_recovers_planted_key() {
        assert_recovers(BiasType::Zero, BiasPosition::Prefix, true);
    }

    #[test]
    fn synth_ecdsa_unbiased_bundle_does_not_recover() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);

        let bundle = synth_ecdsa_unbiased_bundle(curve, 4, &mut rng).unwrap();

        let inst = build_ecdsa_hnp(
            curve,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_ecdsa(&inst, &reducer, curve, &bundle.pubkey).unwrap();

        assert!(
            !matches!(out, Outcome::Success(_)),
            "an unbiased bundle must not recover under a 200-bit bias claim, got {out:?}",
        );
    }

    #[test]
    fn synth_schnorr_unbiased_bundle_does_not_recover() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);

        let bundle = synth_schnorr_unbiased_bundle(curve, 4, &mut rng).unwrap();

        let inst = build_schnorr_hnp(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();

        assert!(
            !matches!(out, Outcome::Success(_)),
            "an unbiased Schnorr bundle must not recover under a 200-bit bias claim, got {out:?}",
        );
    }

    #[test]
    fn sample_biased_nonce_stays_in_range_on_brainpool_suffix() {
        let n = Curve::BrainpoolP384r1.order();
        let size = 16u32;
        let two_pow_size = BigUint::from(1u32) << size;
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        for (bias_type, fixed) in [
            (BiasType::Zero, BigUint::ZERO),
            (BiasType::Common, BigUint::from(0x6abcu32)),
        ] {
            let bias = NonceBias {
                size,
                position: BiasPosition::Suffix,
                bias_type,
            };
            for _ in 0..20_000 {
                let k = sample_biased_nonce(&n, &bias, &fixed, &mut rng).unwrap();
                assert!(k >= BigUint::from(1u32) && k < n, "nonce escaped [1, n)");
                assert_eq!(
                    &k % &two_pow_size,
                    fixed,
                    "suffix bits must equal the fixed value"
                );
            }
        }
    }

    #[test]
    fn offset_synth_stays_in_range_on_brainpool() {
        let curve = Curve::BrainpoolP384r1;
        let (offset, bias_size, count) = (8u32, 16u32, 2_000usize);
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        synth_ecdsa_offset_bundle(curve, offset, bias_size, count, &mut rng)
            .expect("ecdsa zero-offset bundle overflowed n on brainpool");
        synth_ecdsa_offset_common_bundle(curve, offset, bias_size, count, &mut rng)
            .expect("ecdsa common-offset bundle overflowed n on brainpool");
        synth_schnorr_offset_bundle(curve, offset, bias_size, count, &mut rng)
            .expect("schnorr zero-offset bundle overflowed n on brainpool");
        synth_schnorr_offset_common_bundle(curve, offset, bias_size, count, &mut rng)
            .expect("schnorr common-offset bundle overflowed n on brainpool");
    }

    #[test]
    fn recovers_zero_suffix() {
        assert_recovers(BiasType::Zero, BiasPosition::Suffix, true);
    }

    #[test]
    fn recovers_common_prefix() {
        assert_recovers(BiasType::Common, BiasPosition::Prefix, false);
    }

    #[test]
    fn recovers_common_suffix() {
        assert_recovers(BiasType::Common, BiasPosition::Suffix, false);
    }

    #[test]
    fn low_s_zero_bias_border_requires_centering_false() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 12,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let mut bundle = synth_ecdsa_bundle(curve, &bias, 24, &mut rng).unwrap();
        let flipped = canonicalise_low_s(curve, &mut bundle);
        assert!(
            flipped > 0 && flipped < bundle.samples.len(),
            "bundle must be mixed-orientation, flipped={flipped}",
        );
        let reducer = FlatterReducer { rhf: None };
        let solve = |centering| {
            let opts = HnpOptions {
                centering,
                eliminate_alpha: true,
            };
            let inst = build_ecdsa_hnp(curve, &bundle.samples, &bias, opts).unwrap();
            solve_ecdsa(&inst, &reducer, curve, &bundle.pubkey).unwrap()
        };
        assert_eq!(
            solve(false),
            Outcome::Success(bundle.private_key.clone()),
            "centering=false must recover at the border",
        );
        assert_eq!(
            solve(true),
            Outcome::Failure,
            "centering=true must fail at the border (degraded by the B/2 shift)",
        );
    }

    #[test]
    fn raw_schnorr_zero_recovers_at_lower_count_with_centering() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 8,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_schnorr_bundle(curve, &bias, 38, false, &mut rng).unwrap();

        let klen = curve.order().bits() as u32 - bias.size;
        for k in &bundle.nonces {
            assert!(
                k.bits() as u32 <= klen,
                "raw zero nonce must be one-sided (< 2^klen), not a ±k mix",
            );
        }

        let reducer = FlatterReducer { rhf: None };
        let solve = |centering| {
            let inst = build_schnorr_hnp(
                curve,
                &bundle.samples,
                &bundle.pubkey_x,
                &bias,
                HnpOptions {
                    centering,
                    eliminate_alpha: true,
                },
            )
            .unwrap();
            solve_schnorr(&inst, &reducer, curve, &bundle.pubkey_x).unwrap()
        };
        assert_eq!(
            solve(true),
            Outcome::Success(bundle.private_key.clone()),
            "centering=true must recover the one-sided raw Schnorr zero at the border",
        );
        assert_eq!(
            solve(false),
            Outcome::Failure,
            "centering=false must fail at this count (no B/2 gain)",
        );
    }

    #[test]
    fn synth_schnorr_bundle_recovers_even_y_key() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);

        let bundle = synth_schnorr_bundle(curve, &bias, 4, true, &mut rng).unwrap();

        let inst = build_schnorr_hnp(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();

        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn synth_schnorr_zero_bias_is_even_y_and_mixed() {
        let curve = Curve::Secp256k1;
        let n = curve.order();
        let nbits = n.bits() as u32;
        let bias = NonceBias {
            size: 64,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_schnorr_bundle(curve, &bias, 16, true, &mut rng).unwrap();

        for k in &bundle.nonces {
            match curve.scalar_mul_generator(k) {
                AffinePoint::Affine { y, .. } => assert_eq!(
                    &y % 2u32,
                    BigUint::ZERO,
                    "every signing nonce's R = k·G must have even Y (BIP340)"
                ),
                AffinePoint::Infinity => panic!("k·G is infinity"),
            }
        }

        let klen = nbits - bias.size;
        let negated = bundle
            .nonces
            .iter()
            .filter(|k| k.bits() as u32 > klen)
            .count();
        assert!(
            negated > 0 && negated < bundle.nonces.len(),
            "bundle must be mixed ±k, negated={negated}/{}",
            bundle.nonces.len(),
        );

        let inst = build_schnorr_hnp(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();
        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn synth_schnorr_common_raw_stays_one_sided() {
        let curve = Curve::Secp256k1;
        let n = curve.order();
        let nbits = n.bits() as u32;
        let bias = NonceBias {
            size: 64,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_schnorr_bundle(curve, &bias, 16, false, &mut rng).unwrap();

        let klen = nbits - bias.size;
        let shared = &bundle.nonces[0] >> klen as usize;
        for k in &bundle.nonces {
            assert_eq!(
                k >> klen as usize,
                shared,
                "every common nonce must keep the shared high-bit constant (one-sided)"
            );
        }

        let inst = build_schnorr_hnp(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();
        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn synth_schnorr_offset_bundle_recovers_planted_key() {
        use hnp::ehnp::{build_schnorr_ehnp_zero_offset, solve_schnorr_ehnp};
        let curve = Curve::Secp256k1;
        let (offset, bias_size) = (64, 128);
        let mut rng = ChaCha20Rng::seed_from_u64(0x5c4_0ff5e7);

        let bundle = synth_schnorr_offset_bundle(curve, offset, bias_size, 4, &mut rng).unwrap();

        let inst = build_schnorr_ehnp_zero_offset(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            offset,
            bias_size,
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr_ehnp(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();

        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn synth_schnorr_offset_common_bundle_recovers_planted_key() {
        use hnp::ehnp::{build_schnorr_ehnp_common_offset, solve_schnorr_ehnp};
        let curve = Curve::Secp256k1;
        let (offset, bias_size) = (64, 128);
        let mut rng = ChaCha20Rng::seed_from_u64(0x5c4_c0ff5e7);

        let bundle =
            synth_schnorr_offset_common_bundle(curve, offset, bias_size, 5, &mut rng).unwrap();

        let inst = build_schnorr_ehnp_common_offset(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            offset,
            bias_size,
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_schnorr_ehnp(&inst, &reducer, curve, &bundle.pubkey_x).unwrap();

        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn synth_ecdsa_bundle_exposes_planted_nonces() {
        let curve = Curve::Secp256k1;
        let n = curve.order();
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();

        assert_eq!(bundle.nonces.len(), bundle.samples.len());
        for (k, sample) in bundle.nonces.iter().zip(&bundle.samples) {
            let rx = match curve.scalar_mul_generator(k) {
                AffinePoint::Affine { x, .. } => x % &n,
                AffinePoint::Infinity => panic!("k·G is infinity"),
            };
            assert_eq!(
                rx, sample.r,
                "planted nonce must reproduce r = (k·G).x mod n"
            );
        }
    }

    #[test]
    fn synth_schnorr_bundle_exposes_planted_nonces() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let bundle = synth_schnorr_bundle(curve, &bias, 4, true, &mut rng).unwrap();

        assert_eq!(bundle.nonces.len(), bundle.samples.len());
        for (k, sample) in bundle.nonces.iter().zip(&bundle.samples) {
            let rx = match curve.scalar_mul_generator(k) {
                AffinePoint::Affine { x, .. } => x,
                AffinePoint::Infinity => panic!("k·G is infinity"),
            };
            assert_eq!(rx, sample.r, "planted nonce must reproduce the field x = r");
        }
    }

    #[test]
    fn synth_eddsa_bundle_recovers_planted_key() {
        for (curve, bias_size) in [(EddsaCurve::Ed25519, 200u32), (EddsaCurve::Ed448, 393u32)] {
            let bias = NonceBias {
                size: bias_size,
                position: BiasPosition::Prefix,
                bias_type: BiasType::Zero,
            };
            let mut rng = ChaCha20Rng::seed_from_u64(0xedd5a);
            let bundle = synth_eddsa_bundle(curve, &bias, 4, &mut rng).unwrap();
            let inst = build_eddsa_hnp(
                curve,
                &bundle.samples,
                &bias,
                HnpOptions {
                    centering: false,
                    eliminate_alpha: true,
                },
            )
            .unwrap();
            let reducer = FlatterReducer { rhf: None };
            let out = solve_eddsa(&inst, &reducer, curve, &bundle.pubkey_enc).unwrap();
            assert_eq!(
                out,
                Outcome::Success(bundle.secret_scalar),
                "{} prefix-zero bundle must recover",
                curve.canonical_name()
            );
        }
    }

    #[test]
    fn synth_eddsa_unbiased_bundle_does_not_recover() {
        let curve = EddsaCurve::Ed25519;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0xfa11);
        let bundle = synth_eddsa_unbiased_bundle(curve, 4, &mut rng).unwrap();
        let inst = build_eddsa_hnp(
            curve,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: false,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let reducer = FlatterReducer { rhf: None };
        let out = solve_eddsa(&inst, &reducer, curve, &bundle.pubkey_enc).unwrap();
        assert_eq!(out, Outcome::Failure);
    }

    #[test]
    fn synth_eddsa_offset_bundles_recover_planted_key() {
        use hnp::ehnp::{
            build_eddsa_ehnp_common_offset, build_eddsa_ehnp_zero_offset, solve_eddsa_ehnp,
        };
        for (curve, offset, bias_size) in [
            (EddsaCurve::Ed25519, 40u32, 160u32),
            (EddsaCurve::Ed448, 64u32, 320u32),
        ] {
            let reducer = FlatterReducer { rhf: None };
            let mut rng = ChaCha20Rng::seed_from_u64(0x0ff_5e7);
            let bundle = synth_eddsa_offset_bundle(curve, offset, bias_size, 4, &mut rng).unwrap();
            let inst =
                build_eddsa_ehnp_zero_offset(curve, &bundle.samples, offset, bias_size).unwrap();
            assert_eq!(
                solve_eddsa_ehnp(&inst, &reducer, curve, &bundle.pubkey_enc).unwrap(),
                Outcome::Success(bundle.secret_scalar),
                "{} zero-offset bundle must recover",
                curve.canonical_name()
            );
            let mut rng = ChaCha20Rng::seed_from_u64(0xc0ff5e7);
            let bundle =
                synth_eddsa_offset_common_bundle(curve, offset, bias_size, 5, &mut rng).unwrap();
            let inst =
                build_eddsa_ehnp_common_offset(curve, &bundle.samples, offset, bias_size).unwrap();
            assert_eq!(
                solve_eddsa_ehnp(&inst, &reducer, curve, &bundle.pubkey_enc).unwrap(),
                Outcome::Success(bundle.secret_scalar),
                "{} common-offset bundle must recover",
                curve.canonical_name()
            );
        }
    }

    #[test]
    fn synth_eddsa_offset_is_robust_for_near_power_of_two_order() {
        for seed in 0..2000u64 {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            synth_eddsa_offset_bundle(EddsaCurve::Ed25519, 64, 16, 4, &mut rng)
                .unwrap_or_else(|e| panic!("zero-offset seed {seed}: {e:?}"));
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0xabc);
            synth_eddsa_offset_common_bundle(EddsaCurve::Ed25519, 64, 16, 5, &mut rng)
                .unwrap_or_else(|e| panic!("common-offset seed {seed}: {e:?}"));
        }
    }

    #[test]
    fn synth_eddsa_bundle_exposes_planted_nonces() {
        use curve_ops::eddsa::recover_nonce_eddsa;
        for curve in [EddsaCurve::Ed25519, EddsaCurve::Ed448] {
            let bias = NonceBias {
                size: 16,
                position: BiasPosition::Prefix,
                bias_type: BiasType::Zero,
            };
            let mut rng = ChaCha20Rng::seed_from_u64(1);
            let bundle = synth_eddsa_bundle(curve, &bias, 4, &mut rng).unwrap();

            assert_eq!(
                bundle.pubkey_enc,
                scalar_mul_base_encoded(curve, &bundle.secret_scalar)
            );
            assert_eq!(bundle.nonces.len(), bundle.samples.len());
            assert_eq!(bundle.r_encs.len(), bundle.samples.len());
            for i in 0..bundle.samples.len() {
                let k = &bundle.nonces[i];
                assert_eq!(
                    scalar_mul_base_encoded(curve, k),
                    bundle.r_encs[i],
                    "planted nonce must reproduce R_enc = encode(k·B)"
                );
                let recovered = recover_nonce_eddsa(
                    curve,
                    &bundle.samples[i].s,
                    &bundle.samples[i].e,
                    &bundle.secret_scalar,
                )
                .unwrap();
                assert_eq!(recovered, *k, "s = k + e·a must invert to the planted k");
            }
        }
    }
}
