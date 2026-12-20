"""CLI: how many stored signatures used a given nonce (bn.signatures scan).

    python -m analysis.nonce_lookup --curve secp256k1 --r <HEX>
    python -m analysis.nonce_lookup --curve secp256k1 --nonce '(n-1)/2'
    # via pixi:  pixi run nonce-lookup --curve secp256k1 --nonce '(n-1)/2'

Scans ``bn.signatures`` for EVERY signature whose ``r`` matches — single occurrences
included — and reports the exact on-curve count, the distinct-key count, and a capped
per-key breakdown (heaviest keys first). For a KNOWN nonce each match is a recoverable key
(``d = (s·k − h)·r⁻¹ mod n``). Either give the stored signature ``--r`` (hex) or a nonce
scalar ``--nonce`` (an integer, ``0x`` hex, or an arithmetic expression over ``n`` = the
curve order, e.g. ``(n-1)/2``), from which ``r = (k·G).x mod n`` is derived.

Read-only, but HEAVY: ``WHERE r = X`` is served by the ``(key_id, r, msg_hash)`` PK as a
full index scan over the 64 hash partitions of the ~10^10-row heap — a full read of a
~1 TB index that competes with the live fleet for I/O. Run it deliberately.
``--pg-url`` layers flag > ``$BN_PG_URL`` > the compose stack's default DSN.
"""

from __future__ import annotations

import argparse
import sys

import psycopg

from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, env_default
from analysis.bundle.curves import CURVE_ORDER
from analysis.nonce_lookup import lookup
from analysis.writeback.codes import SeedDecodeError, curve_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.nonce_lookup", description=__doc__)
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument("--curve", required=True, help="canonical curve name, e.g. secp256k1")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--r", help="stored signature r as hex (optional 0x, any case/length)")
    target.add_argument(
        "--nonce",
        help="nonce scalar k: int, 0x hex, or an expression over n (the order), e.g. '(n-1)/2'",
    )
    parser.add_argument(
        "--details-limit",
        type=int,
        default=50,
        help="cap the heaviest keys shown (default: 50); counts are exact regardless",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if args.details_limit < 1:
        raise SystemExit("error: --details-limit must be >= 1")

    try:
        code = curve_code(args.curve)
        nonce_note: str | None = None
        if args.r is not None:
            r = lookup.normalize_r_hex(args.curve, args.r)
        else:
            n = CURVE_ORDER[args.curve]
            k = lookup.parse_nonce_expr(args.nonce, n)
            r = lookup.nonce_to_r(args.curve, k)
            nonce_note = f"{args.nonce} = {hex(k)}"
    except (lookup.NonceLookupError, SeedDecodeError) as exc:
        raise SystemExit(f"error: {exc}") from exc

    print(
        f"scanning bn.signatures for r={r.hex()} on {args.curve} (code {code}) — "
        f"full index scan, may take minutes...",
        file=sys.stderr,
        flush=True,
    )
    with psycopg.connect(args.pg_url) as conn:
        conn.read_only = True
        result = lookup.scan_signatures(conn, args.curve, r, details_limit=args.details_limit)

    print(lookup.format_scan(result, nonce_note=nonce_note))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
