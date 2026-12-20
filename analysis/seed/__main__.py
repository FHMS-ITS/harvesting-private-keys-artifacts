"""CLI for the seed generator: ``python -m analysis.seed {seed,self-test}``.

* ``seed`` — TRUNCATE + insert the full catalog into ``$BN_PG_URL`` (or ``--pg-url``),
  then run the DB round-trip self-test; exits non-zero unless every planted key recovers.
* ``self-test`` — the fast, DB-free check: sign each catalog scenario and reconstruct its
  planted key algebraically (no Postgres, no Docker).
"""

from __future__ import annotations

import argparse
import sys

import psycopg

from analysis.seed import catalog, config, pg


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.seed", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    seed_cmd = sub.add_parser(
        "seed", help="TRUNCATE + insert the catalog into Postgres, then self-test"
    )
    seed_cmd.add_argument(
        "--pg-url",
        default=None,
        help=f"target Postgres DSN (no default — the seeder TRUNCATEs; else ${config.PG_URL_ENV})",
    )
    sub.add_parser("self-test", help="DB-free: reconstruct every planted key from its signatures")
    return parser


def _run_seed(pg_url: str) -> int:
    with psycopg.connect(pg_url) as conn:
        planted = pg.seed(conn)
        conn.commit()
        verified = pg.self_test(conn)
    sys.stdout.write(f"seeded {planted} scenarios; self-test recovered {verified} keys\n")
    return 0


def _run_self_test() -> int:
    for scenario in catalog.CATALOG:
        primary, partner = catalog.sign_scenario(scenario)
        want = catalog.planted_key(primary)
        got = catalog.recover_key(scenario, primary, partner)
        if got != want:
            sys.stderr.write(f"FAIL {scenario.name}: recovered {got:#x} != planted {want:#x}\n")
            return 1
    sys.stdout.write(f"self-test: {len(catalog.CATALOG)} scenarios recovered\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv if argv is not None else sys.argv[1:])
    if args.command == "seed":
        try:
            pg_url = config.require_pg_url(args.pg_url)
        except config.MissingPgUrlError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2
        return _run_seed(pg_url)
    return _run_self_test()


if __name__ == "__main__":
    sys.exit(main())
