# Git extractor

> **Deprecated:** `git` is dropped as an active signature source — no longer
> seeded, registered (`bn register-source`), or reported. The collector/extractor code
> and this design doc are retained (they still build and their tests still run), but the
> source does not feed the live pipeline. The description below is the point-in-time
> record of that extractor.

> Two-stage offline batch producer. A **Go collector**
> ([`extractors/git/collector/`](../../extractors/git/collector/)) scrapes the
> **raw bytes** of every signed commit on GitHub into PostgreSQL; a **Rust
> extract+recover stage**
> ([`extractors/git/extractor/`](../../extractors/git/extractor/)) recovers and
> verifies the ECDSA signatures across three signing schemes and submits them via
> the unary **`SubmitBatch`** RPC. Source `git`, raw; all EC math via
> `rust/crates/curve-ops`. See the [extractors overview](overview.md) for the
> shared `IngestService` / `Bundle` contract and source-registration model.

Covers the three commit-signing schemes Git supports — **PGP**, **SSH
(`sshsig`)**, and **X.509 / S-MIME (CMS)**. Each scheme hashes a completely
different pre-image, so `h` is recomputed per scheme and **every signature is
verified before submit** (a wrong byte in any framing would otherwise poison `h`
invisibly).

## Source & nonce orientation

One source, `git`, with the signing `{scheme}` recorded in per-signature
metadata: the schemes share `normalized` and downstream handling, so they are not
split into `git-pgp` / `git-ssh` / `git-x509`.

`normalized = false` (**raw**): GnuPG, OpenSSH, and OpenSSL/gpgsm all emit
non-low-S ECDSA, so both `s` and `n − s` may appear. Register once:

```sh
bn register-source --name git --no-normalized \
  --description "ECDSA from signed Git commits (PGP / SSH / X.509)"
```

## Architecture

```
GitHub /repositories ─► mirror clone (--filter=tree:0) ─► scrape signed commits
                                                                │ raw bytes
                                                                ▼
   PostgreSQL  gh_repos / gh_sig_commits   ◄──── Go collector (extractors/git/collector)
        │
        ▼
   Rust extract+recover (extractors/git/extractor)
   strip gpgsig ─► parse scheme ─► recompute h (§A) ─► resolve Q (§B)
                                                ─► verify-and-drop ─► SubmitBatch
```

### Stage 1 — collector (Go)

Paginates the public `https://api.github.com/repositories?since=<id>` id-cursor
endpoint, mirror-clones each repo commits-only (`git clone --mirror
--filter=tree:0 --no-checkout`), enumerates commit objects
(`git cat-file --batch --batch-all-objects --filter=object:type=commit`), keeps
those whose header carries `gpgsig` or `gpgsig-sha256` (all three schemes live in
`gpgsig`), and persists them to two tables:

| Table | Holds |
|---|---|
| `gh_repos` | discovered repos + clone/scrape bookkeeping (id-cursor resume) |
| `gh_sig_commits` | `(repo_id, commit_sha, commit_raw BYTEA)` — the **raw** `git cat-file commit` bytes, deduped by SHA |

Storing the raw commit object lets the recover stage rebuild the signed
pre-image **byte-for-byte offline** — no live re-clone, no UTF-8 round-trip that
could corrupt a non-UTF-8 commit body. The crawl honours GitHub rate limits
(`Retry-After` / `X-RateLimit-Reset`, retries transient 5xx) and re-enqueues
`HTTP/2 stream` clone failures.

### Stage 2 — extract + recover (Rust)

For each `gh_sig_commits` row: strip the `gpgsig` header from `commit_raw` (giving
the de-indented signature armor and the signed pre-image), detect the scheme,
parse, recompute `h` (§A), resolve `Q` (§B), verify, and assemble Bundles grouped
by pubkey.

## §A — Per-scheme `h` framing (the silent-failure surface)

Each pre-image is isolated in
[`framing.rs`](../../extractors/git/extractor/src/framing.rs) and pinned by
end-to-end tests that sign it with OpenSSL and assert the pipeline reproduces it.

- **commit bytes**: PGP and SSH hash the commit object with the `gpgsig` header
  block removed (the `gpgsig` line + its space-folded continuations, through the
  armor END marker). X.509 does **not** hash the commit.
- **PGP**: `h = H_hashalgo(commit_pre_image ‖ hash_suffix)`, where `hash_suffix`
  is the OpenPGP v4/v5 signature trailer (`version, sig_type, pub_algo,
  hash_algo, hashed-subpacket-len, hashed subpackets, 0x04/0x05, 0xFF,
  trailer-length`). The recomputed digest's first two bytes must equal the
  signature's `hash_tag` (OpenPGP's built-in mis-hash guard); a mismatch is
  dropped (counted), never emitted. `h` is then `bits2int`-truncated to the curve
  order.
- **SSH** (`sshsig`): a **double** hash. The inner hash uses the signature's
  `hash_algorithm` (`sha256`/`sha512`); the result is framed as `SSHSIG ‖
  string(namespace) ‖ string(reserved) ‖ string(hash_algorithm) ‖ string(inner)`,
  and the **outer** hash is chosen by the **curve** (P-256→SHA-256, P-384→SHA-384,
  P-521→SHA-512), *not* by `hash_algorithm`.
- **X.509** (CMS): `h = H_digestalg(signedAttrs)` over the `signedAttrs`
  re-encoded with the universal `SET OF` tag (`0x31`), not the implicit `[0]`
  (`0xA0`) form they carry inside the SignerInfo (the `cms` crate's `SetOfVec`
  `to_der()` emits the `0x31` form directly, as on the apk v1 path). The commit
  bytes are unused.

## §B — Obtaining the public key `Q`

- **SSH / X.509**: `Q` is embedded (the SSH public-key blob / the signer
  certificate's SPKI), decoded to an on-curve point and used directly.
- **PGP**: no embedded key. Signatures are grouped by issuer key id, then:
  1. **Keyserver lookup** (HKP across keys.openpgp.org / keyserver.ubuntu.com /
     pgp.mit.edu), accepting only an **exact or short-key-id match**.
  2. **SEC1 §4.1.6 recovery** otherwise: each signature yields up to two candidate
     keys (`j = 0`, i.e. `x = r`, valid because every supported curve has cofactor
     1); the true key is the candidate common to **every** signature, so candidate
     sets are intersected across the group (capped at 50). The curve is tried
     across the bit-length band of `r` (NIST + secp256k1 + Brainpool).

  A single-signature group with no keyserver hit is inherently ambiguous (both
  recovered candidates verify); the first is taken. A wrong `Q` cannot produce a
  false recovery downstream — signatures grouped under it share no private key, so
  the lattice attack finds nothing.

## Verify-and-drop gate

Whatever the source of `Q`, **every** signature in the group is re-verified
against it with [`curve_ops::Curve::verify_ecdsa`], and only verifying signatures
are emitted. An individual non-verifying signature is dropped (counted); a `Q`
that verifies *none* of its group (a wrong keyserver key) drops the whole group.
This filters provably-wrong keys that would otherwise poison the dataset.

## Mapping to the Bundle

| Bundle field | Source |
|---|---|
| `pubkey` | recovered/embedded `Q` → **compressed SEC1** (`curve-ops`) |
| `curve` | resolved curve → `CURVE_*` (secp256r1/384r1/521r1, and in principle secp256k1/Brainpool for PGP) |
| `algo` | `ALGO_ECDSA` |
| `source` | `git` |
| `pubkey_metadata` | `{key_id, key_scheme}` |
| `signatures[].msg_hash` | recomputed `h` → `bits2int`, fixed curve width |
| `signatures[].r` / `s` | `(r, s)` → fixed curve width |
| `signatures[].metadata` | `{repo, commit, scheme}` |

Bundles are merged by compressed pubkey: distinct key ids resolving to the same
key collapse into one Bundle.

## Running it

See [`extractors/git/README.md`](../../extractors/git/README.md) for the full
flag tables.

```sh
# 1. collect (GITHUB_TOKEN + a PostgreSQL DSN for the gh_* tables)
go -C extractors/git/collector build -o git-collector ./...
DATABASE_URL=… GITHUB_TOKEN=… ./extractors/git/collector/git-collector

# 2. extract + recover + submit
cargo build --release --manifest-path extractors/git/extractor/Cargo.toml
./extractors/git/extractor/target/release/git-extractor \
  --database-url "$DATABASE_URL" --api-addr http://bn-api:50051
```

The PGP keyserver lookup is on by default (it reaches the network); pass
`--no-keyserver` for a fully offline run, recovering PGP keys from the signatures
alone. The crawl, mirror-clones, and live keyserver are operational concerns,
**not** run by the build.

## Tests

Correctness is pinned by **synthetic ground-truth** fixtures
([`extractors/git/extractor/tests/fixtures.rs`](../../extractors/git/extractor/tests/fixtures.rs)):
each builds a real ECDSA signature with OpenSSL (an independent stack) over the
exact pre-image, wraps it in the scheme's armor + a `gpgsig` commit header, and
asserts the whole strip → parse → frame → recover → verify pipeline reproduces it
and recovers the signing key. Coverage includes the PGP SEC1 recovery (keyserver
disabled), the PGP `hash_tag` drop, a non-ECDSA skip, the SSH double-hash, and the
X.509 `signedAttrs` `0x31` framing. The `curve-ops` verify/recover primitives are
independently cross-checked against OpenSSL across all seven curves.
