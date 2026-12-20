# Biased Nonces

ECDSA / Schnorr / EdDSA biased-nonce attack tooling — recover private keys from
biased or reused signing nonces (the Hidden Number Problem via lattice
reduction), at scale across a worker fleet.

A polyglot pipeline — Go I/O plane, Rust attack worker, PostgreSQL as the primary
store (plus a ClickHouse attempts ledger), RabbitMQ — ingests signatures from many extractors, recovers keys from
duplicate or low-entropy nonces, and runs the lattice attack across ~1000 CPUs.

## Where to start

- **[Architecture overview](architecture/overview.md)** — the system map, the
  technology stack, and the cross-cutting design decisions.
- **[Glossary](glossary.md)** — the canonical vocabulary (bias, signature,
  bundle, HNP instance, attempt, …). The tiebreaker when a term feels overloaded.
- **Reference** — component-level docs:
    - [Constants](reference/constants.md) — the wire/DB enum values.
    - [Schemas](reference/schemas.md) — the protobuf contracts every service speaks.
    - [Database](reference/database.md) — the PostgreSQL schema.
    - [CLI](reference/cli.md) — the `bn` binary's subcommands.
