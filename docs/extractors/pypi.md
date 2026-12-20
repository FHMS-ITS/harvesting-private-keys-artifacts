# PyPI extractor

> **Excluded (deprecated for now):** `pypi` is not an active signature
> source — not seeded, registered (`bn register-source`), or reported, and it does
> not feed the live pipeline. The extractor code and this design doc are retained
> (they still build), but the source is out of scope for now; its non-ECDSA skips
> are not pipeline coverage gaps. The description below is a point-in-time record.

Harvests ECDSA signatures from PyPI **PEP 740 publish attestations** (Sigstore
DSSE bundles) and submits them to `bn api` as Bundles. An offline registry
crawl, so it uses the unary **`SubmitBatch`** RPC. See the
[extractors overview](overview.md) for the shared `IngestService` contract and
Bundle shape.

| | |
|---|---|
| Source | `pypi`, `normalized = false` (Sigstore signs DER via python-cryptography, not low-S) |
| Code | [`extractors/pypi/`](../../extractors/pypi/) — its own Go module, depending on the shared [`extractors/producer`](../../extractors/producer/) plumbing via a `replace` directive |
| Algo / curves | ECDSA / P-256 (P-384, P-521 supported) |
| Input | PyPI Simple API (PEP 691) → per-file `provenance` URL → inline Sigstore bundle |
| Cadence | offline registry crawl → `SubmitBatch` |

## Quick start

```sh
bn register-source --name pypi --no-normalized \
  --description "ECDSA from PyPI PEP 740 Sigstore attestations"

cd extractors/pypi && go build -o pypi_extractor ./...
./pypi_extractor --index-url https://pypi.org --api-addr bn-api:50051 --state-dir ./state
```

`--state-dir` checkpoints at project granularity for resume; `--rate-limit`
(default 100ms) throttles the crawl. Run `./pypi_extractor -h` for all flags.

## How it works

1. **Crawl** ([`crawl.go`](../../extractors/pypi/crawl.go)): GET `/simple/`
   (PEP 691 JSON) for the project list; per project GET `/simple/{project}/`;
   only files with a `provenance` field carry an attestation (the rest are
   skipped — no 404 probing). GET each `provenance` URL — the **entire Sigstore
   bundle (cert + DSSE envelope + transparency entries) is inline** in that JSON.
2. **Extract + verify** ([`convert.go`](../../extractors/pypi/convert.go)), per
   attestation:
   - parse the leaf certificate; skip non-ECDSA keys (RSA/Ed25519) cleanly
     (counted, not emitted);
   - DER-decode `(r, s)` from `envelope.signature` (range-checked into `[1, n)`);
   - **re-derive** `h` from the statement: `H_curve(PAE("application/vnd.in-toto+json",
     b64decode(envelope.statement)))`, where the digest algorithm is derived from
     the leaf EC key (P-256→SHA-256, P-384→SHA-384, P-521→SHA-512), and **verify**
     the signature against that digest before keeping it;
   - normalise `msg_hash` to [`bits2int(h)`](../math.md) at the fixed curve width,
     compress the pubkey to SEC1.
3. Group by pubkey into Bundles and submit per pubkey.

Because `h` is re-derived from the statement and the signature is verified
pre-submit, a tampered statement fails verification rather than slipping through.
This couples the cert pubkey and the envelope `(r,s)` over the re-derived `h`;
full Sigstore bundle verification (Fulcio root / SCT / Rekor inclusion) is out
of scope.

## The PAE invariant (correctness-critical)

The DSSE Pre-Authentication Encoding is the byte-exact pre-image the envelope
signature is computed over:

```text
PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body
  type = "application/vnd.in-toto+json"   (28 bytes)
  body = b64decode(envelope.statement)    (the RAW in-toto Statement, not its base64 text)
  lengths are DECIMAL ASCII
```

Feeding the base64 text instead of the decoded bytes, binary lengths, or
dropping a space token silently yields a wrong `h`. This is pinned by a golden
test ([`pae_test.go`](../../extractors/pypi/pae_test.go)).

## Mapping to the Bundle

| Bundle field | Source |
|---|---|
| `pubkey` | leaf cert public key → **compressed SEC1** |
| `curve` | from the cert key (`CURVE_SECP256R1` typically) |
| `algo` | `ALGO_ECDSA` |
| `source` | `pypi` |
| `signatures[].msg_hash` | SHA-curve of PAE → [`bits2int`](../math.md) at fixed width |
| `signatures[].r` / `.s` | envelope `(r, s)` → fixed width |
| `signatures[].metadata` | `{artifact: "project/version/filename", ts, transparency_log_index}` |

The version is parsed from the provenance URL and a non-matching shape is a loud
error; an unparseable `upload-time` is surfaced and the field omitted rather than
stored as a fabricated `0`; an extraction failure is a counted drop with its
reason logged.
