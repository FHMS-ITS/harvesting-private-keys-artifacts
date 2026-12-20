use anyhow::{bail, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedCommit {
    pub sig_armor: String,
    pub pre_image: Vec<u8>,
}

const END_MARKERS: &[&[u8]] = &[
    b"-----END PGP SIGNATURE-----",
    b"-----END PGP MESSAGE-----",
    b"-----END SSH SIGNATURE-----",
    b"-----END SIGNED MESSAGE-----",
];

fn has_end_marker(line: &[u8]) -> bool {
    END_MARKERS.iter().any(|m| contains(line, m))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn dedent(line: &[u8]) -> String {
    let body = line.strip_prefix(b" ").unwrap_or(line);
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    String::from_utf8_lossy(body).into_owned()
}

pub fn strip_gpgsig(raw: &[u8]) -> Result<StrippedCommit> {
    let mut sig_lines: Vec<String> = Vec::new();
    let mut pre_lines: Vec<&[u8]> = Vec::new();
    let mut in_gpgsig = false;
    let mut complete = false;
    let mut trailing = false;

    for line in raw.split(|&b| b == b'\n') {
        if line.starts_with(b"gpgsig ") || line.starts_with(b"gpgsig-sha256 ") {
            in_gpgsig = true;
            trailing = false;
            let sp = line
                .iter()
                .position(|&b| b == b' ')
                .expect("matched a space prefix");
            sig_lines.push(dedent(&line[sp + 1..]));
        } else if in_gpgsig {
            sig_lines.push(dedent(line));
            if has_end_marker(line) {
                complete = true;
                in_gpgsig = false;
                trailing = true;
            }
        } else if trailing && line.first() == Some(&b' ') {
            sig_lines.push(dedent(line));
        } else {
            trailing = false;
            pre_lines.push(line);
        }
    }

    if sig_lines.is_empty() || !complete {
        bail!("commit object has no complete gpgsig signature block");
    }

    let mut pre_image = Vec::new();
    for (i, line) in pre_lines.iter().enumerate() {
        if i > 0 {
            pre_image.push(b'\n');
        }
        pre_image.extend_from_slice(line);
    }

    Ok(StrippedCommit {
        sig_armor: sig_lines.join("\n"),
        pre_image,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_gpgsig_to_signed_preimage() {
        let raw = b"tree 1111111111111111111111111111111111111111\n\
                    parent 2222222222222222222222222222222222222222\n\
                    author A U Thor <a@example.com> 1700000000 +0000\n\
                    committer A U Thor <a@example.com> 1700000000 +0000\n\
                    gpgsig -----BEGIN PGP SIGNATURE-----\n\
                    \x20\n\
                    \x20iHUEABYKAB0\n\
                    \x20-----END PGP SIGNATURE-----\n\
                    \n\
                    the commit subject\n";
        let s = strip_gpgsig(raw).unwrap();
        let want = b"tree 1111111111111111111111111111111111111111\n\
                     parent 2222222222222222222222222222222222222222\n\
                     author A U Thor <a@example.com> 1700000000 +0000\n\
                     committer A U Thor <a@example.com> 1700000000 +0000\n\
                     \n\
                     the commit subject\n";
        assert_eq!(s.pre_image, want);
        assert!(s.sig_armor.starts_with("-----BEGIN PGP SIGNATURE-----\n"));
        assert!(s.sig_armor.ends_with("-----END PGP SIGNATURE-----"));
        assert!(s.sig_armor.contains("iHUEABYKAB0"));
    }

    #[test]
    fn non_utf8_commit_body_survives_byte_for_byte() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"tree 1111111111111111111111111111111111111111\n");
        raw.extend_from_slice(b"author Jos\xe9 <j@example.com> 1 +0000\n");
        raw.extend_from_slice(b"committer Jos\xe9 <j@example.com> 1 +0000\n");
        raw.extend_from_slice(b"gpgsig -----BEGIN SSH SIGNATURE-----\n");
        raw.extend_from_slice(b" QQ\n");
        raw.extend_from_slice(b" -----END SSH SIGNATURE-----\n");
        raw.extend_from_slice(b"\nm\xe9ssage\n");
        let s = strip_gpgsig(&raw).unwrap();
        assert!(
            s.pre_image.windows(2).any(|w| w == b"\xe9 "),
            "0xe9 in author preserved"
        );
        assert!(
            s.pre_image.ends_with(b"m\xe9ssage\n"),
            "0xe9 in message preserved"
        );
        assert!(!contains(&s.pre_image, b"gpgsig"));
    }

    #[test]
    fn unsigned_commit_errors() {
        let raw = b"tree 1\nauthor a\ncommitter c\n\nmsg\n";
        assert!(strip_gpgsig(raw).is_err());
    }
}
