use criterion::{criterion_group, criterion_main, Criterion};
use curve_ops::Curve;
use hnp::{
    build_ecdsa_hnp, solve_ecdsa, BiasPosition, BiasType, EcdsaSample, HnpOptions, NonceBias,
};
use lattice_ffi::{FlatterReducer, LllReducer};
use num_bigint::BigUint;
use std::hint::black_box;

fn uh(s: &str) -> BigUint {
    BigUint::parse_bytes(s.trim_start_matches("0x").as_bytes(), 16).unwrap()
}

fn cell() -> (Vec<EcdsaSample>, NonceBias, curve_ops::AffinePoint) {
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
    let pub_pt = Curve::Secp256k1
        .sec1_decompress(&{
            let h = "032b7fa7fdb8cabfd49394fdf3e31fedc0b9fe6ecabfd92e5d615513860ce96d1f";
            (0..h.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&h[j..j + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        })
        .unwrap();
    (samples, bias, pub_pt)
}

fn bench_reductions(c: &mut Criterion) {
    let (samples, bias, pub_pt) = cell();
    let opts = HnpOptions {
        centering: true,
        eliminate_alpha: true,
    };
    let mut group = c.benchmark_group("secp256k1_n4_bias200");
    group.bench_function("flatter", |b| {
        b.iter(|| {
            let inst = build_ecdsa_hnp(Curve::Secp256k1, &samples, &bias, opts).unwrap();
            solve_ecdsa(
                &inst,
                &FlatterReducer { rhf: None },
                Curve::Secp256k1,
                &pub_pt,
            )
            .unwrap()
        });
        let _ = black_box(&pub_pt);
    });
    group.bench_function("lll", |b| {
        b.iter(|| {
            let inst = build_ecdsa_hnp(Curve::Secp256k1, &samples, &bias, opts).unwrap();
            solve_ecdsa(
                &inst,
                &LllReducer {
                    delta: Some(0.99),
                    eta: Some(0.501),
                },
                Curve::Secp256k1,
                &pub_pt,
            )
            .unwrap()
        });
    });
    group.finish();
}

criterion_group!(benches, bench_reductions);
criterion_main!(benches);
