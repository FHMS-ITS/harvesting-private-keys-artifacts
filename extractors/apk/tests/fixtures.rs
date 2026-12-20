use std::path::PathBuf;

use apk_extractor::extract::{extract_apk, ExtractStats};
use apk_extractor::verify::EcCurve;

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from("tests/fixtures").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read fixture {}: {e}", p.display()))
}

#[test]
fn ecdsa_signed_apk_yields_verified_signatures() {
    let (sigs, stats) = extract_apk(&fixture("app-ecdsa-signed.apk")).expect("extract");
    assert!(
        stats.verified >= 1,
        "expected >=1 verified ECDSA signature, stats={stats:?}"
    );
    assert_eq!(
        stats.dropped, 0,
        "no signature should drop on the happy fixture: {stats:?}"
    );
    assert_eq!(sigs.len(), stats.verified);

    for s in &sigs {
        let (field, sec1) = match s.curve {
            EcCurve::P256 => (32, 33),
            EcCurve::P384 => (48, 49),
            EcCurve::P521 => (66, 67),
        };
        assert_eq!(s.msg_hash.len(), field, "msg_hash width");
        assert_eq!(s.r.len(), field, "r width");
        assert_eq!(s.s.len(), field, "s width");
        assert_eq!(s.compressed_pubkey.len(), sec1, "compressed pubkey width");
        assert!(
            matches!(s.compressed_pubkey[0], 0x02 | 0x03),
            "SEC1 parity prefix"
        );
    }
}

#[test]
fn rsa_signed_apk_yields_no_ecdsa() {
    let (sigs, stats) = extract_apk(&fixture("app-rsa-signed.apk")).expect("extract");
    assert_eq!(
        stats.verified, 0,
        "RSA-only APK must yield no ECDSA signatures: {stats:?}"
    );
    assert!(sigs.is_empty());
    assert!(
        stats.skipped_non_ecdsa >= 1,
        "RSA signatures should be counted as skipped: {stats:?}"
    );
    assert_eq!(stats.dropped, 0, "skips are not drops: {stats:?}");
}

#[test]
fn mixed_signed_apk_extracts_only_ecdsa() {
    let (sigs, stats) = extract_apk(&fixture("app-mixed-signed.apk")).expect("extract");
    assert!(
        stats.verified >= 1,
        "expected ECDSA signatures from the mixed APK: {stats:?}"
    );
    assert!(
        stats.skipped_non_ecdsa >= 1,
        "expected RSA skips from the mixed APK: {stats:?}"
    );
    assert_eq!(stats.verified, sigs.len());
    assert_eq!(stats.dropped, 0);
}

#[test]
fn v1_ecdsa_signature_verifies() {
    let (sigs, stats) = extract_apk(&fixture("app-ecdsa-signed.apk")).expect("extract");
    assert_eq!(stats.dropped, 0, "v1 + v2/v3 must all verify: {stats:?}");
    let v1_count = sigs.iter().filter(|s| s.scheme == "v1").count();
    assert!(
        v1_count >= 1,
        "expected >=1 verified v1 signature, got {v1_count}; stats={stats:?}; schemes={:?}",
        sigs.iter().map(|s| s.scheme).collect::<Vec<_>>()
    );
}

#[test]
fn v1_rsa_block_is_skipped_not_dropped() {
    let mut out = Vec::new();
    let mut stats = ExtractStats::default();
    apk_extractor::v1::extract_v1(&fixture("app-rsa-signed.apk"), &mut out, &mut stats)
        .expect("extract_v1");
    assert!(
        stats.skipped_non_ecdsa >= 1,
        "v1 RSA block must be a skip: {stats:?}"
    );
    assert_eq!(stats.dropped, 0, "a skip is not a drop: {stats:?}");
    assert_eq!(stats.verified, 0);
    assert!(out.is_empty());
}

#[test]
fn error_fixtures_fail_loud_not_silently() {
    for name in ["v1-error.apk", "v2-asn1-error.apk", "v2-invalid.apk"] {
        match extract_apk(&fixture(name)) {
            Err(_) => {}
            Ok((_, stats)) => assert!(
                stats.dropped >= 1,
                "{name}: corrupt signature produced neither an error nor a counted drop: {stats:?}"
            ),
        }
    }
}

#[test]
fn trash_apk_fails_loud() {
    assert!(
        extract_apk(&fixture("trash.apk")).is_err(),
        "trash.apk must fail loud"
    );
}
