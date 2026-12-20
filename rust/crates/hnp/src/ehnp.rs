use crate::{
    canonicalize_even_y, ecdsa_hnp_pairs, eddsa_hnp_pairs, embedding_factor, schnorr_hnp_pairs,
    sub_mod, EcdsaSample, EddsaSample, HnpError, Outcome, ReduceError, Reducer, SchnorrSample,
};
use curve_ops::eddsa::{scalar_mul_base_encoded, EddsaCurve};
use curve_ops::{AffinePoint, Curve};
use num_bigint::{BigInt, BigUint};
use num_integer::Integer;

#[derive(Debug)]
pub struct EhnpInstance {
    basis: Vec<Vec<BigInt>>,
    modulus: BigUint,
    tau: BigUint,
    n_signatures: usize,
}

impl EhnpInstance {
    pub fn basis(&self) -> &[Vec<BigInt>] {
        &self.basis
    }

    pub fn decode(&self, row: &[BigInt]) -> Option<BigUint> {
        let dim = 2 * self.n_signatures + 2;
        if row.len() != dim {
            return None;
        }
        let n_int = BigInt::from(self.modulus.clone());
        let tau_int = BigInt::from(self.tau.clone());
        let n_tau = &n_int * &tau_int;

        let alpha_col = &row[dim - 2];
        let tail = &row[dim - 1];

        let alpha_scaled = if tail == &n_tau {
            -alpha_col.clone()
        } else if tail == &(-&n_tau) {
            alpha_col.clone()
        } else {
            return None;
        };

        let (quot, rem) = alpha_scaled.div_rem(&tau_int);
        if rem != BigInt::from(0u32) {
            return None;
        }
        let reduced = ((quot % &n_int) + &n_int) % &n_int;
        reduced.to_biguint()
    }
}

pub fn build_ecdsa_ehnp_zero_offset(
    curve: Curve,
    samples: &[EcdsaSample],
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = ecdsa_hnp_pairs(samples, &n)?;
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

pub fn build_ecdsa_ehnp_common_offset(
    curve: Curve,
    samples: &[EcdsaSample],
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (mut a_list, mut t_list) = ecdsa_hnp_pairs(samples, &n)?;
    let a_m = a_list.pop().expect("checked >= 2 samples");
    let t_m = t_list.pop().expect("checked >= 2 samples");
    for a in &mut a_list {
        *a = sub_mod(a, &a_m, &n);
    }
    for t in &mut t_list {
        *t = sub_mod(t, &t_m, &n);
    }
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

pub fn build_schnorr_ehnp_zero_offset(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = schnorr_hnp_pairs(curve, samples, pubkey_x, &n);
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

pub fn build_schnorr_ehnp_common_offset(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (mut a_list, mut t_list) = schnorr_hnp_pairs(curve, samples, pubkey_x, &n);
    let a_m = a_list.pop().expect("checked >= 2 samples");
    let t_m = t_list.pop().expect("checked >= 2 samples");
    for a in &mut a_list {
        *a = sub_mod(a, &a_m, &n);
    }
    for t in &mut t_list {
        *t = sub_mod(t, &t_m, &n);
    }
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

pub fn build_eddsa_ehnp_zero_offset(
    curve: EddsaCurve,
    samples: &[EddsaSample],
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (a_list, t_list) = eddsa_hnp_pairs(samples, &n);
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

pub fn build_eddsa_ehnp_common_offset(
    curve: EddsaCurve,
    samples: &[EddsaSample],
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    if samples.len() < 2 {
        return Err(EhnpError::TooFewSamples);
    }
    let n = curve.order();
    let (mut a_list, mut t_list) = eddsa_hnp_pairs(samples, &n);
    let a_m = a_list.pop().expect("checked >= 2 samples");
    let t_m = t_list.pop().expect("checked >= 2 samples");
    for a in &mut a_list {
        *a = sub_mod(a, &a_m, &n);
    }
    for t in &mut t_list {
        *t = sub_mod(t, &t_m, &n);
    }
    build_ehnp_core(n, a_list, t_list, offset, bias_size)
}

fn build_ehnp_core(
    n: BigUint,
    a_list: Vec<BigUint>,
    t_list: Vec<BigUint>,
    offset: u32,
    bias_size: u32,
) -> Result<EhnpInstance, EhnpError> {
    let nbits = n.bits() as u32;
    if bias_size == 0 || bias_size >= nbits {
        return Err(EhnpError::InvalidEhnpOffset {
            offset,
            bias_size,
            nbits,
        });
    }
    if offset == 0 || offset + bias_size >= nbits {
        return Err(EhnpError::InvalidEhnpOffset {
            offset,
            bias_size,
            nbits,
        });
    }

    let m = a_list.len();

    let tau = embedding_factor(nbits - bias_size);

    let w_low_shift = (nbits - bias_size - offset) as usize;
    let w_high_shift = offset as usize;
    let w_low = BigInt::from(1u32) << w_low_shift;
    let w_high = BigInt::from(1u32) << w_high_shift;
    let pow_o_plus_l = BigInt::from(1u32) << (offset + bias_size) as usize;

    let n_int = BigInt::from(n.clone());
    let tau_int = BigInt::from(tau.clone());

    let n_w_low = &n_int * &w_low;
    let n_w_high = &n_int * &w_high;
    let n_sq_w_low = &n_int * &n_w_low;
    let n_pow_w_low = &pow_o_plus_l * &n_w_low;
    let n_tau = &n_int * &tau_int;

    let dim = 2 * m + 2;
    let mut basis = vec![vec![BigInt::from(0u32); dim]; dim];

    for (i, row) in basis.iter_mut().take(m).enumerate() {
        row[i] = n_sq_w_low.clone();
    }
    for (i, row) in basis.iter_mut().skip(m).take(m).enumerate() {
        row[i] = -n_pow_w_low.clone();
        row[m + i] = n_w_high.clone();
    }
    {
        let alpha_row = &mut basis[2 * m];
        for (i, t_i) in t_list.iter().enumerate() {
            alpha_row[i] = BigInt::from(t_i.clone()) * &n_w_low;
        }
        alpha_row[2 * m] = tau_int.clone();
    }
    {
        let tau_row = &mut basis[2 * m + 1];
        for (i, a_i) in a_list.iter().enumerate() {
            tau_row[i] = BigInt::from(a_i.clone()) * &n_w_low;
        }
        tau_row[2 * m + 1] = n_tau;
    }

    Ok(EhnpInstance {
        basis,
        modulus: n,
        tau,
        n_signatures: m,
    })
}

fn solve_ehnp_with<R, P>(
    instance: &EhnpInstance,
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

pub fn solve_ecdsa_ehnp<R>(
    instance: &EhnpInstance,
    reducer: &R,
    curve: Curve,
    pubkey: &AffinePoint,
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    solve_ehnp_with(instance, reducer, |alpha| {
        &curve.scalar_mul_generator(alpha) == pubkey
    })
}

pub fn solve_schnorr_ehnp<R>(
    instance: &EhnpInstance,
    reducer: &R,
    curve: Curve,
    pubkey_x: &BigUint,
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    let out = solve_ehnp_with(instance, reducer, |alpha| {
        match curve.scalar_mul_generator(alpha) {
            AffinePoint::Affine { x, .. } => &x == pubkey_x,
            AffinePoint::Infinity => false,
        }
    })?;
    Ok(match out {
        Outcome::Success(alpha) => Outcome::Success(canonicalize_even_y(curve, alpha)),
        Outcome::Failure => Outcome::Failure,
    })
}

pub fn solve_eddsa_ehnp<R>(
    instance: &EhnpInstance,
    reducer: &R,
    curve: EddsaCurve,
    a_enc: &[u8],
) -> Result<Outcome, ReduceError>
where
    R: Reducer + ?Sized,
{
    solve_ehnp_with(instance, reducer, |alpha| {
        scalar_mul_base_encoded(curve, alpha).as_slice() == a_enc
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EhnpError {
    TooFewSamples,
    InvalidEhnpOffset {
        offset: u32,
        bias_size: u32,
        nbits: u32,
    },
    Hnp(HnpError),
}

impl From<HnpError> for EhnpError {
    fn from(e: HnpError) -> Self {
        EhnpError::Hnp(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_samples(count: usize) -> Vec<EcdsaSample> {
        (0..count)
            .map(|i| EcdsaSample {
                h: BigUint::from((i as u32) * 7 + 3),
                r: BigUint::from((i as u32) * 11 + 5),
                s: BigUint::from((i as u32) * 13 + 17),
            })
            .collect()
    }

    #[test]
    fn rejects_degenerate_endpoints_and_zero_size() {
        let curve = Curve::Secp256k1;
        let nbits = curve.order().bits() as u32;
        let samples = dummy_samples(2);

        let err = build_ecdsa_ehnp_zero_offset(curve, &samples, 0, 128).unwrap_err();
        assert!(matches!(err, EhnpError::InvalidEhnpOffset { .. }));

        let err = build_ecdsa_ehnp_zero_offset(curve, &samples, nbits - 128, 128).unwrap_err();
        assert!(matches!(err, EhnpError::InvalidEhnpOffset { .. }));

        let err = build_ecdsa_ehnp_zero_offset(curve, &samples, 100, 0).unwrap_err();
        assert!(matches!(err, EhnpError::InvalidEhnpOffset { .. }));
    }

    #[test]
    fn too_few_samples_is_typed_error() {
        let curve = Curve::Secp256k1;
        let samples = dummy_samples(1);
        let err = build_ecdsa_ehnp_zero_offset(curve, &samples, 64, 128).unwrap_err();
        assert_eq!(err, EhnpError::TooFewSamples);
        let err = build_ecdsa_ehnp_common_offset(curve, &samples, 64, 128).unwrap_err();
        assert_eq!(err, EhnpError::TooFewSamples);
    }

    #[test]
    fn common_offset_drops_one_sample_to_difference() {
        let curve = Curve::Secp256k1;
        let inputs = 5usize;
        let samples = dummy_samples(inputs);
        let inst = build_ecdsa_ehnp_common_offset(curve, &samples, 80, 64).unwrap();
        let expected_dim = 2 * (inputs - 1) + 2;
        assert_eq!(inst.basis().len(), expected_dim);
        for row in inst.basis() {
            assert_eq!(row.len(), expected_dim);
        }
        let err = build_ecdsa_ehnp_common_offset(curve, &samples, 0, 64).unwrap_err();
        assert!(matches!(err, EhnpError::InvalidEhnpOffset { .. }));
    }

    fn dummy_schnorr_samples(count: usize) -> (Vec<SchnorrSample>, BigUint) {
        let samples = (0..count)
            .map(|i| SchnorrSample {
                h: BigUint::from((i as u32) * 7 + 3),
                r: BigUint::from((i as u32) * 11 + 5),
                s: BigUint::from((i as u32) * 13 + 17),
            })
            .collect();
        (samples, BigUint::from(0x1234_5678u32))
    }

    #[test]
    fn schnorr_ehnp_too_few_samples_is_typed_error() {
        let curve = Curve::Secp256k1;
        let (samples, px) = dummy_schnorr_samples(1);
        let err = build_schnorr_ehnp_zero_offset(curve, &samples, &px, 64, 128).unwrap_err();
        assert_eq!(err, EhnpError::TooFewSamples);
        let err = build_schnorr_ehnp_common_offset(curve, &samples, &px, 64, 128).unwrap_err();
        assert_eq!(err, EhnpError::TooFewSamples);
    }

    #[test]
    fn schnorr_ehnp_rejects_degenerate_endpoints() {
        let curve = Curve::Secp256k1;
        let nbits = curve.order().bits() as u32;
        let (samples, px) = dummy_schnorr_samples(2);

        for (offset, bias_size) in [(0, 128), (nbits - 128, 128), (100, 0)] {
            let err = build_schnorr_ehnp_zero_offset(curve, &samples, &px, offset, bias_size)
                .unwrap_err();
            assert!(matches!(err, EhnpError::InvalidEhnpOffset { .. }));
        }
    }

    #[test]
    fn schnorr_common_offset_drops_one_sample_to_difference() {
        let curve = Curve::Secp256k1;
        let inputs = 5usize;
        let (samples, px) = dummy_schnorr_samples(inputs);
        let inst = build_schnorr_ehnp_common_offset(curve, &samples, &px, 80, 64).unwrap();
        let expected_dim = 2 * (inputs - 1) + 2;
        assert_eq!(inst.basis().len(), expected_dim);
        for row in inst.basis() {
            assert_eq!(row.len(), expected_dim);
        }
    }

    #[test]
    fn basis_has_expected_dimension_and_corner_entries() {
        let curve = Curve::Secp256k1;
        let n = curve.order();
        let nbits = n.bits() as u32;
        let m = 3usize;
        let offset = 80u32;
        let bias_size = 64u32;
        assert_ne!(
            nbits - bias_size - offset,
            offset,
            "test corner must be asymmetric"
        );

        let samples = dummy_samples(m);
        let inst = build_ecdsa_ehnp_zero_offset(curve, &samples, offset, bias_size).unwrap();
        let dim = 2 * m + 2;
        assert_eq!(inst.basis().len(), dim);
        for row in inst.basis() {
            assert_eq!(row.len(), dim);
        }

        let n_int = BigInt::from(n.clone());
        let tau_int = BigInt::from(inst.tau.clone());
        let w_low = BigInt::from(1u32) << (nbits - bias_size - offset) as usize;
        let w_high = BigInt::from(1u32) << offset as usize;
        let pow_o_plus_l = BigInt::from(1u32) << (offset + bias_size) as usize;

        assert_eq!(inst.basis()[0][0], &n_int * &n_int * &w_low, "low_0_diag");

        assert_eq!(
            inst.basis()[m][0],
            -(&n_int * &pow_o_plus_l * &w_low),
            "high_0_rel c_low_0 entry"
        );

        assert_eq!(
            inst.basis()[m][m],
            &n_int * &w_high,
            "high_0_rel c_high_0 entry"
        );

        let s0_inv = (&samples[0].s % &n).modpow(&(&n - 2u32), &n);
        let t_0 = (s0_inv * (&samples[0].r % &n)) % &n;
        assert_eq!(
            inst.basis()[2 * m][0],
            &n_int * BigInt::from(t_0) * &w_low,
            "α_coupling c_low_0 entry"
        );

        let s1_inv = (&samples[1].s % &n).modpow(&(&n - 2u32), &n);
        let t_1 = (&s1_inv * (&samples[1].r % &n)) % &n;
        assert_eq!(
            inst.basis()[2 * m][1],
            &n_int * BigInt::from(t_1) * &w_low,
            "α_coupling c_low_1 entry"
        );

        let neg_s1_h1 = (&n - ((&s1_inv * (&samples[1].h % &n)) % &n)) % &n;
        assert_eq!(
            inst.basis()[2 * m + 1][1],
            &n_int * BigInt::from(neg_s1_h1) * &w_low,
            "τ_embedding c_low_1 entry"
        );

        assert_eq!(
            inst.basis()[dim - 2][dim - 2],
            tau_int,
            "α_coupling c_α corner"
        );
        assert_eq!(
            inst.basis()[dim - 1][dim - 1],
            &n_int * &tau_int,
            "τ_embedding c_τ corner"
        );

        let mut t_list = Vec::with_capacity(m);
        let mut a_list = Vec::with_capacity(m);
        for sig in &samples {
            let s_inv = (&sig.s % &n).modpow(&(&n - 2u32), &n);
            t_list.push((&s_inv * (&sig.r % &n)) % &n);
            a_list.push((&n - ((&s_inv * (&sig.h % &n)) % &n)) % &n);
        }
        let mut old = vec![vec![BigInt::from(0u32); dim]; dim];
        for i in 0..m {
            old[i][2 * i] = &n_int * &n_int * &w_low;
            old[m + i][2 * i] = -(&n_int * &pow_o_plus_l * &w_low);
            old[m + i][2 * i + 1] = &n_int * &w_high;
            old[2 * m][2 * i] = &n_int * BigInt::from(t_list[i].clone()) * &w_low;
            old[2 * m + 1][2 * i] = &n_int * BigInt::from(a_list[i].clone()) * &w_low;
        }
        old[2 * m][2 * m] = tau_int.clone();
        old[2 * m + 1][2 * m + 1] = &n_int * &tau_int;

        let pi = |c: usize| -> usize {
            if c >= 2 * m {
                c
            } else if c.is_multiple_of(2) {
                c / 2
            } else {
                m + c / 2
            }
        };
        for (r, old_row) in old.iter().enumerate() {
            for (c, old_entry) in old_row.iter().enumerate() {
                assert_eq!(
                    &inst.basis()[r][pi(c)],
                    old_entry,
                    "π-equivalence: built[{r}][{}] must equal interleaved old[{r}][{c}]",
                    pi(c)
                );
            }
        }
    }

    #[test]
    fn decode_recovers_key_from_planted_short_vector() {
        let curve = Curve::Secp256k1;
        let n = curve.order();
        let m = 3usize;
        let samples = dummy_samples(m);
        let offset = 64u32;
        let bias_size = 128u32;

        let d = BigUint::from(12345678901234567890u128);
        let inst = build_ecdsa_ehnp_zero_offset(curve, &samples, offset, bias_size).unwrap();
        let dim = 2 * m + 2;

        let tau_int = BigInt::from(inst.tau.clone());
        let n_int = BigInt::from(n.clone());
        let mut row = vec![BigInt::from(0u32); dim];
        row[dim - 2] = BigInt::from(d.clone()) * &tau_int;
        row[dim - 1] = -(&n_int * &tau_int);
        assert_eq!(inst.decode(&row), Some(d.clone()));

        let mut row = vec![BigInt::from(0u32); dim];
        row[dim - 2] = -BigInt::from(d.clone()) * &tau_int;
        row[dim - 1] = &n_int * &tau_int;
        assert_eq!(inst.decode(&row), Some(d.clone()));

        let mut row = vec![BigInt::from(0u32); dim];
        row[dim - 2] = BigInt::from(d.clone()) * &tau_int;
        row[dim - 1] = BigInt::from(42u32);
        assert_eq!(inst.decode(&row), None);

        let mut row = vec![BigInt::from(0u32); dim];
        row[dim - 2] = &tau_int + BigInt::from(1u32);
        row[dim - 1] = -(&n_int * &tau_int);
        assert_eq!(inst.decode(&row), None);
    }
}
