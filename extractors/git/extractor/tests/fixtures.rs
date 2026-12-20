use git_extractor::extract::{extract_commit, ExtractStats, Scheme};
use git_extractor::framing::{pgp_signed_digest, ssh_signed_digest};
use git_extractor::keyserver::Keyserver;
use git_extractor::pgp::{parse_signature, PgpParse};
use git_extractor::recover::{recover_groups, RecoverStats};

struct EmptyKeyserver;
impl Keyserver for EmptyKeyserver {
    fn fetch(&self, _key_id: &str) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
}

struct MapKeyserver {
    keys: std::collections::HashMap<String, String>,
}
impl Keyserver for MapKeyserver {
    fn fetch(&self, key_id: &str) -> anyhow::Result<Option<String>> {
        Ok(self.keys.get(&key_id.to_uppercase()).cloned())
    }
}

use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::x509::{X509Builder, X509NameBuilder, X509};

struct TestKey {
    eckey: EcKey<openssl::pkey::Private>,
    uncompressed: Vec<u8>,
    group: EcGroup,
    nid: Nid,
}

fn gen_key() -> TestKey {
    gen_key_for(Nid::X9_62_PRIME256V1)
}

fn gen_key_for(nid: Nid) -> TestKey {
    let group = EcGroup::from_curve_name(nid).unwrap();
    let eckey = EcKey::generate(&group).unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let uncompressed = eckey
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .unwrap();
    TestKey {
        eckey,
        uncompressed,
        group,
        nid,
    }
}

fn ssh_curve_id(nid: Nid) -> &'static str {
    match nid {
        Nid::X9_62_PRIME256V1 => "nistp256",
        Nid::SECP384R1 => "nistp384",
        Nid::SECP521R1 => "nistp521",
        other => panic!("unsupported test curve {other:?}"),
    }
}

fn ssh_outer_md(nid: Nid) -> MessageDigest {
    match nid {
        Nid::X9_62_PRIME256V1 => MessageDigest::sha256(),
        Nid::SECP384R1 => MessageDigest::sha384(),
        Nid::SECP521R1 => MessageDigest::sha512(),
        other => panic!("unsupported test curve {other:?}"),
    }
}

fn sign(key: &TestKey, digest: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sig = EcdsaSig::sign(digest, &key.eckey).unwrap();
    (sig.r().to_vec(), sig.s().to_vec())
}

fn unsigned_commit(subject: &str) -> Vec<u8> {
    format!(
        "tree 1111111111111111111111111111111111111111\n\
         author A U Thor <a@example.com> 1700000000 +0000\n\
         committer A U Thor <a@example.com> 1700000000 +0000\n\
         \n{subject}\n"
    )
    .into_bytes()
}

fn wrap_gpgsig(pre_image: &[u8], armor: &str) -> Vec<u8> {
    let text = String::from_utf8(pre_image.to_vec()).unwrap();
    let (headers, body) = text
        .split_once("\n\n")
        .expect("commit has a header/body split");
    let folded = armor.replace('\n', "\n ");
    format!("{headers}\ngpgsig {folded}\n\n{body}").into_bytes()
}

fn armor_block(kind: &str, der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let b64 = STANDARD.encode(der);
    let wrapped: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {kind}-----\n\n{}\n-----END {kind}-----",
        wrapped.join("\n")
    )
}

fn ssh_string(s: &[u8]) -> Vec<u8> {
    let mut v = (s.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(s);
    v
}

fn ssh_mpint(be: &[u8]) -> Vec<u8> {
    let mut b: &[u8] = be;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let mut out = Vec::new();
    if !b.is_empty() && b[0] & 0x80 != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(b);
    ssh_string(&out)
}

fn pgp_mpi(be: &[u8]) -> Vec<u8> {
    let mut b: &[u8] = be;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let bits = if b.is_empty() || b == [0] {
        0
    } else {
        (b.len() * 8) - (b[0].leading_zeros() as usize)
    };
    let mut out = vec![(bits >> 8) as u8, bits as u8];
    out.extend_from_slice(b);
    out
}

fn build_pgp_commit(key: &TestKey, subject: &str, issuer: [u8; 8]) -> Vec<u8> {
    let pre = unsigned_commit(subject);

    let mut hashed = Vec::new();
    {
        let body = [2u8, 0x65, 0x00, 0x00, 0x00];
        hashed.push(body.len() as u8);
        hashed.extend_from_slice(&body);
    }
    let sig_type = 0x00u8;
    let pub_algo = 19u8;
    let hash_algo = 8u8;

    let mut suffix = vec![4u8, sig_type, pub_algo, hash_algo];
    suffix.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
    suffix.extend_from_slice(&hashed);
    let trailer_len = suffix.len() as u32;
    suffix.push(0x04);
    suffix.push(0xFF);
    suffix.extend_from_slice(&trailer_len.to_be_bytes());

    let mut buf = pre.clone();
    buf.extend_from_slice(&suffix);
    let digest = openssl::hash::hash(MessageDigest::sha256(), &buf).unwrap();
    let (r, s) = sign(key, &digest);

    let mut unhashed = Vec::new();
    {
        let mut body = vec![16u8];
        body.extend_from_slice(&issuer);
        unhashed.push(body.len() as u8);
        unhashed.extend_from_slice(&body);
    }

    let mut pbody = vec![4u8, sig_type, pub_algo, hash_algo];
    pbody.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
    pbody.extend_from_slice(&hashed);
    pbody.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
    pbody.extend_from_slice(&unhashed);
    pbody.push(digest[0]);
    pbody.push(digest[1]);
    pbody.extend_from_slice(&pgp_mpi(&r));
    pbody.extend_from_slice(&pgp_mpi(&s));

    let mut packet = vec![0xC0 | 2u8, 0xFF];
    packet.extend_from_slice(&(pbody.len() as u32).to_be_bytes());
    packet.extend_from_slice(&pbody);

    let armor = armor_block("PGP SIGNATURE", &packet);
    wrap_gpgsig(&pre, &armor)
}

#[test]
fn pgp_two_commits_recover_and_verify() {
    let key = gen_key();
    let issuer = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let commits = [
        build_pgp_commit(&key, "first signed commit", issuer),
        build_pgp_commit(&key, "second signed commit", issuer),
    ];

    let mut estats = ExtractStats::default();
    let mut sigs = Vec::new();
    for (i, raw) in commits.iter().enumerate() {
        let sig = extract_commit("octocat/repo", &format!("sha{i}"), raw, &mut estats)
            .expect("pgp commit extracts");
        assert_eq!(sig.scheme, Scheme::Pgp);
        assert!(sig.embedded.is_none(), "PGP key is recovered, not embedded");
        sigs.push(sig);
    }
    assert_eq!(estats.pgp_ecdsa, 2);
    assert_eq!(estats.tag_mismatch, 0);

    let mut rstats = RecoverStats::default();
    let groups = recover_groups(sigs, &EmptyKeyserver, false, &mut rstats);
    assert_eq!(groups.len(), 1, "both commits group under one issuer key");
    assert_eq!(rstats.resolved_recovered, 1);
    assert_eq!(rstats.sigs_emitted, 2);
    assert_eq!(rstats.sigs_dropped, 0);

    let mut ctx = BigNumContext::new().unwrap();
    let want = key
        .eckey
        .public_key()
        .to_bytes(&key.group, PointConversionForm::COMPRESSED, &mut ctx)
        .unwrap();
    assert_eq!(groups[0].compressed_pubkey, want);
    for s in &groups[0].sigs {
        assert_eq!(s.msg_hash.len(), 32);
        assert_eq!(s.r.len(), 32);
        assert_eq!(s.s.len(), 32);
    }
}

#[test]
fn pgp_tampered_hash_tag_is_dropped() {
    let key = gen_key();
    let mut raw = build_pgp_commit(&key, "commit", [1, 2, 3, 4, 5, 6, 7, 8]);
    let pos = raw.windows(6).position(|w| w == b"commit").unwrap();
    raw[pos] = b'X';
    let mut estats = ExtractStats::default();
    assert!(extract_commit("o/r", "sha", &raw, &mut estats).is_none());
    assert_eq!(estats.tag_mismatch, 1);
    assert_eq!(estats.pgp_ecdsa, 0);
}

#[test]
fn pgp_non_ecdsa_is_skipped_not_errored() {
    let mut pbody = vec![4u8, 0x00, 1u8, 8u8];
    pbody.extend_from_slice(&0u16.to_be_bytes());
    pbody.extend_from_slice(&0u16.to_be_bytes());
    pbody.extend_from_slice(&[0xAB, 0xCD]);
    pbody.extend_from_slice(&pgp_mpi(&[0x01]));
    let mut packet = vec![0xC0 | 2u8, 0xFF];
    packet.extend_from_slice(&(pbody.len() as u32).to_be_bytes());
    packet.extend_from_slice(&pbody);
    let armor = armor_block("PGP SIGNATURE", &packet);
    match parse_signature(&armor).unwrap() {
        PgpParse::SkipNonEcdsa(1) => {}
        other => panic!(
            "expected SkipNonEcdsa(1), got {:?}",
            matches!(other, PgpParse::Ecdsa(_))
        ),
    }
}

fn build_ssh_commit(key: &TestKey, subject: &str) -> Vec<u8> {
    let pre = unsigned_commit(subject);
    let cid = ssh_curve_id(key.nid);
    let key_type = format!("ecdsa-sha2-{cid}");

    let publickey = {
        let mut v = ssh_string(key_type.as_bytes());
        v.extend_from_slice(&ssh_string(cid.as_bytes()));
        v.extend_from_slice(&ssh_string(&key.uncompressed));
        v
    };

    let inner = openssl::hash::hash(MessageDigest::sha512(), &pre).unwrap();
    let mut frame = b"SSHSIG".to_vec();
    frame.extend_from_slice(&ssh_string(b"git"));
    frame.extend_from_slice(&ssh_string(b""));
    frame.extend_from_slice(&ssh_string(b"sha512"));
    frame.extend_from_slice(&ssh_string(&inner));
    let digest = openssl::hash::hash(ssh_outer_md(key.nid), &frame).unwrap();
    let (r, s) = sign(key, &digest);

    let sig_blob = {
        let mut inner = ssh_mpint(&r);
        inner.extend_from_slice(&ssh_mpint(&s));
        let mut v = ssh_string(key_type.as_bytes());
        v.extend_from_slice(&ssh_string(&inner));
        v
    };

    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend_from_slice(&ssh_string(&publickey));
    blob.extend_from_slice(&ssh_string(b"git"));
    blob.extend_from_slice(&ssh_string(b""));
    blob.extend_from_slice(&ssh_string(b"sha512"));
    blob.extend_from_slice(&ssh_string(&sig_blob));

    let armor = armor_block("SSH SIGNATURE", &blob);
    wrap_gpgsig(&pre, &armor)
}

#[test]
fn ssh_commits_verify_with_embedded_key_across_curves() {
    for nid in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
        let key = gen_key_for(nid);
        let raw = build_ssh_commit(&key, "ssh signed commit");
        let mut estats = ExtractStats::default();
        let sig = extract_commit("octocat/repo", "deadbeef", &raw, &mut estats)
            .unwrap_or_else(|| panic!("ssh extracts for {nid:?}"));
        assert_eq!(sig.scheme, Scheme::Ssh);

        let mut rstats = RecoverStats::default();
        let groups = recover_groups(vec![sig], &EmptyKeyserver, false, &mut rstats);
        assert_eq!(groups.len(), 1, "{nid:?}");
        assert_eq!(rstats.resolved_embedded, 1, "{nid:?}");
        assert_eq!(rstats.sigs_emitted, 1, "{nid:?}");

        let mut ctx = BigNumContext::new().unwrap();
        let want = key
            .eckey
            .public_key()
            .to_bytes(&key.group, PointConversionForm::COMPRESSED, &mut ctx)
            .unwrap();
        assert_eq!(groups[0].compressed_pubkey, want, "{nid:?}");
    }
}

fn self_signed_cert(key: &TestKey) -> (X509, PKey<openssl::pkey::Private>) {
    let pkey = PKey::from_ec_key(key.eckey.clone()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "git-extractor test")
        .unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    let serial = openssl::bn::BigNum::from_u32(1)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    b.set_serial_number(&serial).unwrap();
    b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    (b.build(), pkey)
}

fn build_x509_commit(key: &TestKey, subject: &str) -> Vec<u8> {
    use openssl::cms::{CMSOptions, CmsContentInfo};
    let pre = unsigned_commit(subject);
    let (cert, pkey) = self_signed_cert(key);
    let mut certs = Stack::new().unwrap();
    certs.push(cert.clone()).unwrap();
    let cms = CmsContentInfo::sign(
        Some(&cert),
        Some(&pkey),
        Some(&certs),
        Some(&pre),
        CMSOptions::BINARY,
    )
    .unwrap();
    let der = cms.to_der().unwrap();
    let armor = armor_block("SIGNED MESSAGE", &der);
    wrap_gpgsig(&pre, &armor)
}

#[test]
fn x509_cms_commit_verifies_against_signed_attrs() {
    let key = gen_key();
    let raw = build_x509_commit(&key, "x509 signed commit");
    let mut estats = ExtractStats::default();
    let sig = extract_commit("octocat/repo", "cafebabe", &raw, &mut estats).expect("x509 extracts");
    assert_eq!(sig.scheme, Scheme::X509);
    assert!(sig.embedded.is_some());
    assert_eq!(estats.x509_ecdsa, 1);

    let mut rstats = RecoverStats::default();
    let groups = recover_groups(vec![sig], &EmptyKeyserver, false, &mut rstats);
    assert_eq!(groups.len(), 1, "x509 group resolves and verifies");
    assert_eq!(rstats.resolved_embedded, 1);
    assert_eq!(rstats.sigs_emitted, 1);
    assert_eq!(rstats.sigs_dropped, 0);

    let mut ctx = BigNumContext::new().unwrap();
    let want = key
        .eckey
        .public_key()
        .to_bytes(&key.group, PointConversionForm::COMPRESSED, &mut ctx)
        .unwrap();
    assert_eq!(groups[0].compressed_pubkey, want);
}

#[test]
fn pgp_framing_digest_matches_independent_recompute() {
    let key = gen_key();
    let raw = build_pgp_commit(&key, "frame check", [9, 9, 9, 9, 9, 9, 9, 9]);
    let stripped = git_extractor::commit::strip_gpgsig(&raw).unwrap();
    let parsed = match parse_signature(&stripped.sig_armor).unwrap() {
        PgpParse::Ecdsa(sig) => sig,
        _ => panic!("expected ECDSA"),
    };
    let got = pgp_signed_digest(&parsed, &stripped.pre_image).unwrap();
    let mut buf = stripped.pre_image.clone();
    buf.extend_from_slice(&parsed.hash_suffix);
    let want = openssl::hash::hash(MessageDigest::sha256(), &buf)
        .unwrap()
        .to_vec();
    assert_eq!(got, want);
}

#[test]
fn ssh_framing_matches_independent_recompute() {
    for nid in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
        let key = gen_key_for(nid);
        let raw = build_ssh_commit(&key, "ssh frame check");
        let stripped = git_extractor::commit::strip_gpgsig(&raw).unwrap();
        let parsed = match git_extractor::ssh::parse_signature(&stripped.sig_armor).unwrap() {
            git_extractor::ssh::SshParse::Ecdsa(sig) => sig,
            _ => panic!("expected ECDSA"),
        };
        let got = ssh_signed_digest(&parsed, &stripped.pre_image).unwrap();
        let inner = openssl::hash::hash(MessageDigest::sha512(), &stripped.pre_image).unwrap();
        let mut frame = b"SSHSIG".to_vec();
        frame.extend_from_slice(&ssh_string(b"git"));
        frame.extend_from_slice(&ssh_string(b""));
        frame.extend_from_slice(&ssh_string(b"sha512"));
        frame.extend_from_slice(&ssh_string(&inner));
        let want = openssl::hash::hash(ssh_outer_md(nid), &frame)
            .unwrap()
            .to_vec();
        assert_eq!(got, want, "{nid:?}");
    }
}

#[test]
fn x509_framing_matches_independent_recompute() {
    use cms::content_info::ContentInfo;
    use cms::signed_data::SignedData;
    use der::{Decode, Encode};

    let key = gen_key();
    let raw = build_x509_commit(&key, "x509 frame check");
    let stripped = git_extractor::commit::strip_gpgsig(&raw).unwrap();
    let parsed = match git_extractor::x509::parse_signature(&stripped.sig_armor).unwrap() {
        git_extractor::x509::X509Parse::Ecdsa(sig) => sig,
        _ => panic!("expected ECDSA"),
    };
    let got = git_extractor::framing::x509_signed_digest(&parsed);

    let der = git_extractor::armor::decode_block(&stripped.sig_armor, "SIGNED MESSAGE").unwrap();
    let ci = ContentInfo::from_der(&der).unwrap();
    let sd: SignedData = ci.content.decode_as().unwrap();
    let signer = sd.signer_infos.0.as_slice().first().unwrap();
    let attrs = signer.signed_attrs.as_ref().unwrap().to_der().unwrap();
    assert_eq!(
        attrs.first(),
        Some(&0x31),
        "signedAttrs must be the universal SET OF (0x31), not the implicit [0] (0xA0)"
    );
    assert_eq!(
        parsed.signed_attrs, attrs,
        "extractor signed_attrs must equal a fresh SET-OF decode"
    );
    let want = openssl::hash::hash(MessageDigest::sha256(), &attrs)
        .unwrap()
        .to_vec();
    assert_eq!(got, want);
}

fn build_pgp_pubkey_block(key: &TestKey) -> (String, String) {
    let mut body = vec![4u8];
    body.extend_from_slice(&[0x65, 0x00, 0x00, 0x00]);
    body.push(19u8);
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    body.push(oid.len() as u8);
    body.extend_from_slice(&oid);
    body.extend_from_slice(&pgp_mpi(&key.uncompressed));

    let mut fp_input = vec![0x99u8, (body.len() >> 8) as u8, body.len() as u8];
    fp_input.extend_from_slice(&body);
    let fp = openssl::hash::hash(MessageDigest::sha1(), &fp_input).unwrap();
    let key_id: String = fp[fp.len() - 8..]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    let mut packet = vec![0xC0u8 | 6, 0xFF];
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    (key_id, armor_block("PGP PUBLIC KEY BLOCK", &packet))
}

fn key_id_bytes(key_id_hex: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = u8::from_str_radix(&key_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn pgp_keyserver_happy_path_resolves_and_verifies() {
    let key = gen_key();
    let (key_id_hex, armor) = build_pgp_pubkey_block(&key);
    let issuer = key_id_bytes(&key_id_hex);
    let commits = [
        build_pgp_commit(&key, "c1", issuer),
        build_pgp_commit(&key, "c2", issuer),
    ];
    let mut es = ExtractStats::default();
    let mut sigs = Vec::new();
    for (i, raw) in commits.iter().enumerate() {
        sigs.push(extract_commit("o/r", &format!("s{i}"), raw, &mut es).unwrap());
    }
    let ks = MapKeyserver {
        keys: std::collections::HashMap::from([(key_id_hex.clone(), armor)]),
    };
    let mut rs = RecoverStats::default();
    let groups = recover_groups(sigs, &ks, true, &mut rs);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        rs.resolved_keyserver, 1,
        "Q came from the keyserver, not SEC1 recovery"
    );
    assert_eq!(rs.resolved_recovered, 0);
    assert_eq!(rs.sigs_emitted, 2);

    let mut ctx = BigNumContext::new().unwrap();
    let want = key
        .eckey
        .public_key()
        .to_bytes(&key.group, PointConversionForm::COMPRESSED, &mut ctx)
        .unwrap();
    assert_eq!(groups[0].compressed_pubkey, want);
}

#[test]
fn pgp_wrong_keyserver_key_drops_the_group() {
    let signer = gen_key();
    let other = gen_key();
    let (other_id_hex, other_armor) = build_pgp_pubkey_block(&other);
    let issuer = key_id_bytes(&other_id_hex);
    let commits = [
        build_pgp_commit(&signer, "c1", issuer),
        build_pgp_commit(&signer, "c2", issuer),
    ];
    let mut es = ExtractStats::default();
    let mut sigs = Vec::new();
    for (i, raw) in commits.iter().enumerate() {
        sigs.push(extract_commit("o/r", &format!("s{i}"), raw, &mut es).unwrap());
    }
    let ks = MapKeyserver {
        keys: std::collections::HashMap::from([(other_id_hex, other_armor)]),
    };
    let mut rs = RecoverStats::default();
    let groups = recover_groups(sigs, &ks, true, &mut rs);
    assert!(
        groups.is_empty(),
        "a wrong keyserver key must not be emitted"
    );
    assert_eq!(rs.dropped_bad_key, 1);
    assert_eq!(rs.resolved_keyserver, 0);
    assert_eq!(rs.sigs_emitted, 0);
}

#[test]
fn embedded_group_drops_only_the_corrupt_signature() {
    let key = gen_key();
    let raw1 = build_ssh_commit(&key, "good one");
    let raw2 = build_ssh_commit(&key, "good two");
    let mut es = ExtractStats::default();
    let mut sigs = vec![
        extract_commit("o/r", "s1", &raw1, &mut es).unwrap(),
        extract_commit("o/r", "s2", &raw2, &mut es).unwrap(),
    ];
    assert_eq!(sigs[0].key_id, sigs[1].key_id);
    sigs[1].r = &sigs[1].r + 1u32;

    let mut rs = RecoverStats::default();
    let groups = recover_groups(sigs, &EmptyKeyserver, false, &mut rs);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].sigs.len(),
        1,
        "only the good signature is emitted"
    );
    assert_eq!(rs.sigs_dropped, 1);
    assert_eq!(rs.sigs_emitted, 1);
}
