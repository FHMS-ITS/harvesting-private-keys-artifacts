from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from analysis.eval_viewer import review
from analysis.eval_viewer.review import FindingKey, SigKey
from analysis.seed import replay

_ZERO_PREFIX_NONCE = b"\x00" * 32
_PLAIN_NONCE = b"\x7f" + b"\x00" * 31

_DASHBOARD_SCHEMA = """
CREATE TABLE build_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    built_at TEXT NOT NULL,
    floor_bits INTEGER NOT NULL,
    key_count INTEGER NOT NULL
);
CREATE TABLE key_scope (
    scope_id INTEGER PRIMARY KEY,
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    curve TEXT NOT NULL,
    algo INTEGER NOT NULL,
    recovered_private_key BLOB NOT NULL,
    signature_count INTEGER NOT NULL,
    analyzed_at_signature_count INTEGER NOT NULL,
    exhibits_reuse INTEGER NOT NULL,
    reuse_r BLOB,
    reuse_kind INTEGER,
    first_seen_time INTEGER,
    first_seen_height INTEGER,
    UNIQUE (pubkey, source)
);
CREATE TABLE finding (
    finding_id INTEGER PRIMARY KEY,
    scope_id INTEGER NOT NULL,
    class INTEGER NOT NULL,
    bias_class TEXT NOT NULL,
    bias_size INTEGER,
    position TEXT,
    bias_offset INTEGER,
    shared_pattern BLOB,
    needs_review INTEGER NOT NULL,
    review_reason TEXT,
    window_offset INTEGER
);
CREATE TABLE signature (
    sig_id INTEGER PRIMARY KEY,
    scope_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    r BLOB NOT NULL,
    s BLOB NOT NULL,
    msg_hash BLOB NOT NULL,
    source TEXT NOT NULL,
    nonce BLOB NOT NULL,
    block_time INTEGER,
    block_height INTEGER
);
CREATE TABLE signature_finding (
    finding_id INTEGER NOT NULL,
    sig_id INTEGER NOT NULL,
    biased INTEGER NOT NULL,
    orientation TEXT NOT NULL,
    PRIMARY KEY (finding_id, sig_id)
);
"""


@dataclass(frozen=True)
class DashInfo:
    path: str
    pubkey_a: bytes
    pubkey_b: bytes
    finding_id_a: int
    finding_id_b: int
    sig_ids_a: tuple[int, ...]
    sig_ids_b: tuple[int, ...]
    source: str
    _sig_owner: dict[int, bytes]
    sig_content: dict[int, tuple[bytes, bytes, bytes]]

    @property
    def finding_key_a(self) -> FindingKey:
        return FindingKey(self.pubkey_a, self.source, replay.CLASS_HNP)

    @property
    def finding_key_b(self) -> FindingKey:
        return FindingKey(self.pubkey_b, self.source, replay.CLASS_HNP)

    def sig_key(self, sig_id: int) -> SigKey:
        r, s, h = self.sig_content[sig_id]
        return SigKey(self._sig_owner[sig_id], self.source, replay.CLASS_HNP, r, s, h)


def build_dashboard(path: str) -> DashInfo:
    conn = sqlite3.connect(path)
    conn.executescript(_DASHBOARD_SCHEMA)
    conn.execute(
        "INSERT INTO build_meta (id, built_at, floor_bits, key_count) VALUES (1, 'test', 16, 2)"
    )
    pubkey_a = b"\x02" + b"\x11" * 32
    pubkey_b = b"\x02" + b"\x22" * 32
    priv = bytes(range(32))
    conn.executemany(
        "INSERT INTO key_scope (scope_id, pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse, first_seen_time, "
        "first_seen_height) VALUES (?, ?, 'bitcoin', 'secp256k1', 0, ?, ?, ?, 0, ?, ?)",
        [
            (1, pubkey_a, priv, 2, 2, 1000, 500),
            (2, pubkey_b, priv, 1, 1, 2000, 600),
        ],
    )
    conn.executemany(
        "INSERT INTO finding (finding_id, scope_id, class, bias_class, bias_size, position, "
        "bias_offset, window_offset, needs_review) "
        "VALUES (?, ?, ?, 'zero-prefix', ?, 'prefix', ?, ?, 0)",
        [
            (1, 1, replay.CLASS_HNP, 8, 42, 7),
            (2, 2, replay.CLASS_HNP, 10, None, None),
        ],
    )
    r = bytes(range(32))
    s = bytes(range(32, 64))
    sig_content = {
        1: (r, s, bytes([1]) + bytes(range(65, 96))),
        2: (r, s, bytes([2]) + bytes(range(65, 96))),
        3: (r, s, bytes([3]) + bytes(range(65, 96))),
    }
    conn.executemany(
        "INSERT INTO signature (sig_id, scope_id, ordinal, r, s, msg_hash, source, nonce, "
        "block_time, block_height) VALUES (?, ?, ?, ?, ?, ?, 'bitcoin', ?, ?, ?)",
        [
            (1, 1, 1, *sig_content[1], _ZERO_PREFIX_NONCE, 1001, 501),
            (2, 1, 2, *sig_content[2], _PLAIN_NONCE, 1002, 502),
            (3, 2, 1, *sig_content[3], _ZERO_PREFIX_NONCE, 2001, 601),
        ],
    )
    conn.executemany(
        "INSERT INTO signature_finding (finding_id, sig_id, biased, orientation) "
        "VALUES (?, ?, ?, ?)",
        [
            (1, 1, 1, "as_is"),
            (1, 2, 0, "as_is"),
            (2, 3, 1, "as_is"),
        ],
    )
    conn.commit()
    conn.close()
    return DashInfo(
        path=path,
        pubkey_a=pubkey_a,
        pubkey_b=pubkey_b,
        finding_id_a=1,
        finding_id_b=2,
        sig_ids_a=(1, 2),
        sig_ids_b=(3,),
        source="bitcoin",
        _sig_owner={1: pubkey_a, 2: pubkey_a, 3: pubkey_b},
        sig_content=sig_content,
    )


@pytest.fixture
def dash(tmp_path: pytest.TempPath) -> DashInfo:
    return build_dashboard(str(tmp_path / "dashboard.sqlite"))


@pytest.fixture
def review_conn(tmp_path: pytest.TempPath) -> Iterator[tuple[sqlite3.Connection, str]]:
    path = str(tmp_path / "manual-eval.sqlite")
    conn = review.connect(path)
    review.ensure_schema(conn)
    try:
        yield conn, path
    finally:
        conn.close()
