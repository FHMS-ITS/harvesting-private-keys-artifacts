# APK extractor

> **Excluded (deprecated for now):** `apk` is not an active signature
> source — not seeded, registered (`bn register-source`), or reported, and it does
> not feed the live pipeline. The extractor code and this design doc are retained
> (they still build), but the source is out of scope for now; its non-ECDSA skips
> are not pipeline coverage gaps. The description below is a point-in-time record.

Extracts ECDSA signatures from Android APK signing blocks and submits them to
`bn api` as Bundles (the shared producer contract is in
[extractors/overview.md](overview.md)). An offline batch over a corpus of `.apk`
files, so it uses the unary **`SubmitBatch`** RPC.

| | |
|---|---|
| Source | `apk`, `normalized = false` (Android signing uses Java/BouncyCastle ECDSA — DER, not low-S) |
| Code | [`extractors/apk/`](../../extractors/apk/) — a standalone Rust crate (mirrors the ethereum extractor) |
| Algo / curves | ECDSA / P-256, P-384, P-521 |
| Input | `.apk` files on disk (a `--input` glob) |
| Cadence | offline batch → `SubmitBatch` |

Coverage: the **v1 (JAR / PKCS#7 CMS)** and **APK Signature Scheme v2 / v3 /
v3.1** paths are all handled.

## Quick start

```sh
bn register-source --name apk --no-normalized \
  --description "ECDSA from Android APK signing blocks (v2/v3)"

cd extractors/apk && cargo build --release
./target/release/apk-extractor --input 'apks/**/*.apk' --api-addr http://bn-api:50051
```

## How it works

1. **Locate the signing block** ([`block.rs`](../../extractors/apk/src/block.rs)):
   anchor on the ZIP End-Of-Central-Directory record — the signing block sits
   immediately before the central directory, so the CD offset pins the block end
   exactly. Both redundant size fields are cross-checked. A v1-only APK has no
   signing block (`Ok(None)`, not an error).
2. **Iterate id-value pairs**: v2 = `0x7109871A`, v3 = `0xF05368C0`, v3.1 =
   `0x1B93AD61`. Padding / source-stamp / rotation blocks are ignored. A
   truncated or malformed pair is a loud error, not a silent skip.
3. **Parse signers** ([`signers.rs`](../../extractors/apk/src/signers.rs)): the
   block value is `LP(sequence of LP(signer))`. Per signer the pre-image is the
   raw `signed_data` chunk; each signature is `alg_id (u32) || len32(DER)`; the
   public key is a DER SPKI.
4. **Verify + emit** ([`verify.rs`](../../extractors/apk/src/verify.rs),
   [`extract.rs`](../../extractors/apk/src/extract.rs)): for each ECDSA
   signature (alg `0x0201`→SHA-256, `0x0202`→SHA-512, `0x0423`→verity SHA-256),
   compute `digest = H_alg(signed_data)`, parse the SPKI EC key, **verify** the
   DER `(r, s)` against the digest, and emit `msg_hash = bits2int(digest)` at the
   fixed curve width with the SEC1-compressed pubkey (see
   [the math facts](../math.md) for `bits2int` and the hash-width-vs-curve rule).

Each `(digest, signature)` pair is its own record — a signer may carry several
signatures over the same pre-image with different hash algorithms, which are
genuinely distinct ECDSA signatures, **not** nonce reuse (see
[the math facts](../math.md)). Records are grouped by pubkey into Bundles and
submitted per pubkey.

Three distinct per-signature outcomes are counted separately: a non-ECDSA
(RSA/DSA) signer is a clean **skip**; a malformed or verify-failing ECDSA
signature is a counted **drop** (logged with its reason); a verified signature is
**emitted**. The APK as a whole only fails loud on a structural error (non-ZIP,
malformed block, bad length prefix).

## Schemes

| Scheme | Pre-image | Notes |
|---|---|---|
| v2 (`0x7109871A`) | `signed_data` | length-prefixed signers |
| v3 / v3.1 (`0xF05368C0` / `0x1B93AD61`) | `signed_data` | adds min/max SDK between `signed_data` and signatures |
| v1 (JAR / PKCS#7 CMS) | see below | `META-INF/*.EC`; apksigner's SignerInfo carries the `id-ecPublicKey` OID as the signatureAlgorithm (the `ecdsa-with-*` OIDs are also accepted) |

**v1 pre-image** ([`v1.rs`](../../extractors/apk/src/v1.rs)) depends on whether
the SignerInfo carries `signedAttrs`:

- **with `signedAttrs`**: the digest is over the attributes re-encoded with the
  universal `SET OF` tag (`0x31`) rather than the implicit `[0]` (`0xA0`) form
  they carry inside the SignerInfo. The `cms` crate models `signed_attrs` as the
  `SetOfVec` value, so `to_der()` emits the `0x31` form directly.
- **without `signedAttrs`**: the signature is over the detached content — the
  sibling `META-INF/*.SF` file bytes.

## Mapping to the Bundle

| Bundle field | Source |
|---|---|
| `pubkey` | signer SPKI EC key → **compressed SEC1** |
| `curve` | from the key → `CURVE_SECP256R1/384R1/521R1` |
| `algo` | `ALGO_ECDSA` |
| `source` | `apk` |
| `signatures[].msg_hash` | `bits2int(H_alg(signed_data))` at fixed curve width |
| `signatures[].r` / `.s` | DER-decoded `(r, s)` → fixed curve width |
| `signatures[].metadata` | `{apk_path, scheme, sig_alg_id}` |

## Test coverage

The committed `app-ecdsa-signed.apk` fixture carries a `META-INF/ECDSA.EC` v1
PKCS#7 signature (with `signedAttrs`, exercising the `0x31` SET-OF re-tag) plus
its v2/v3 blocks; `app-rsa-signed.apk` checks that an RSA block is a skip, not a
drop; and the `v1-error` / `v2-asn1-error` / `v2-invalid` / `trash` fixtures
check that corrupt input fails loud. The P-384/P-521 verify paths and the
`bits2int` math are pinned by unit tests.
