# TLS extractor

Extracts ECDSA signatures from TLS handshakes captured by a `zgrab2` scan — the
server's `ServerKeyExchange` (TLS 1.2) or `CertificateVerify` (TLS 1.3) — and
submits them to `bn api` as Bundles over the unary **`SubmitBatch`** RPC (an
offline batch producer over static scan files).

| | |
|---|---|
| Source | `tls`, `normalized = false` (TLS ECDSA is X9.62 DER, not low-S) |
| Code | [`extractors/tls/`](../../extractors/tls/) — its own Go module, depending on the shared [`extractors/producer`](../../extractors/producer/) plumbing via a `replace` directive |
| Algo / curves | ECDSA / P-256, P-384, P-521 |
| Input | `zgrab2` TLS scan JSONL (one handshake per line); a `--input` glob |
| Cadence | offline batch → `SubmitBatch` |

The shared producer contract — the `IngestService` surface, the `Bundle` shape,
`bits2int` `msg_hash` normalisation, compressed-SEC1 pubkeys, and structural
dedup via the `bn.signatures` PK — lives in the
[extractors overview](overview.md). This page covers only what is
TLS-specific.

## Quick start

Register the source once per controller deployment:

```sh
bn register-source --name tls --no-normalized \
  --description "ECDSA over P-256/P-384/P-521 from TLS handshakes"
```

Build and run:

```sh
cd extractors/tls && go build -o tls_extractor ./...
./tls_extractor --input 'scan-*.jsonl' --api-addr bn-api:50051 --state-dir ./state
```

`--input` is a repeatable `filepath.Glob` pattern; `--state-dir` (optional)
enables resume. Run `./tls_extractor -h` for the full flag set
(`--max-sigs`, `--submit-deadline`, `--max-retries`).

## How it works

Per JSONL line ([`zgrab.go`](../../extractors/tls/zgrab.go)):

1. **Route 1.2 vs 1.3.** `server_hello.version.name` is always `TLSv1.2` in
   zgrab2; 1.3 is signalled by `supported_versions.selected_version.name ==
   "TLSv1.3"`. 1.2 reads `server_key_exchange`, 1.3 reads
   `server_certificate_verify`.
2. **Pull the cert key.** From
   `server_certificates.certificate.parsed.subject_key_info`: skip non-ECDSA
   certs; read the curve (`P-256`/`P-384`/`P-521`) and the uncompressed
   `ecdsa_public_key.pub`.
3. **Pull the signature + digest.** 1.2: `server_key_exchange.signature.raw` +
   `.digest`. 1.3: `server_certificate_verify.signature` + `.signed_message`.

Then ([`convert.go`](../../extractors/tls/convert.go)):

4. **Width guard.** The digest length must be a known ECDSA hash width
   (20/28/32/48/64); anything else is rejected loudly (see
   [TLS 1.3 `signed_message`](#tls-13-signed-message)).
5. **Compress** the pubkey to SEC1 ([`pubkey.go`](../../extractors/tls/pubkey.go),
   on-curve checked), **DER-decode** `(r, s)` (range-checked into `[1, n)`), and
   **verify** the signature against the digest. A signature that does not verify
   is dropped with a counted, logged reason — never submitted.
6. **Normalise** `msg_hash` to `bits2int(digest)` (the shared
   [`producer.BitsToInt`](../../extractors/producer/msghash.go))
   and left-pad `r`/`s` to the fixed curve width.

TLS scan output is not grouped by pubkey, so the buffer holds every distinct
pubkey until end of input, then emits one Bundle per pubkey (the shared
[`producer.PubkeyBuffer`](../../extractors/producer/buffer.go) with `idle = 0`,
never idle-flushed).

## Mapping to the Bundle

| Bundle field | Source |
|---|---|
| `pubkey` | cert SKI uncompressed point → **compressed SEC1** |
| `curve` | `P-256/384/521` → `CURVE_SECP256R1/384R1/521R1` |
| `algo` | `ALGO_ECDSA` |
| `source` | `tls` |
| `signatures[].msg_hash` | digest → **`bits2int` at fixed curve width** ([math](../math.md)) |
| `signatures[].r` / `.s` | DER-decoded `(r, s)` → fixed curve width |
| `signatures[].metadata` | `{domain, ip, tls_version, ts}` |

## TLS-specific handling

<a id="tls-13-signed-message"></a>**TLS 1.3 `signed_message` is treated as the
digest.** The 1.3 `CertificateVerify` field is fed into verification with no
re-hash, which is correct only if zgrab2 emits the digest rather than the
pre-hash `CertificateVerify` message. The width guard (step 4) plus the
mandatory verify mean a contract change surfaces as a loud, counted failure
rather than a silent wrong hash. Re-confirm against a real zgrab2 1.3 sample
before large-scale production ingest.

**Three distinct line outcomes.** A line with no ECDSA signature is skipped; a
malformed or structurally-surprising line (bad JSON, an ECDSA cert with no key
object, an unparseable field) is a counted parse error; a signature that fails
to verify is a counted drop. Each is logged with its specific reason and tallied
separately so a systematic input-shape change is legible.

**IP is a metadata string** (no `inet_aton`, which crashes on IPv6 targets).
