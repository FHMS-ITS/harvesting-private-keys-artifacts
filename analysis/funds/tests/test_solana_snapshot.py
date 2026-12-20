from __future__ import annotations

import datetime
import sqlite3
from pathlib import Path

import pytest

from analysis.funds.errors import SolanaSnapshotError
from analysis.funds.solana_snapshot import SolanaSnapshotBalances

_SYSTEM = "11111111111111111111111111111111"
_STAKE = "Stake11111111111111111111111111111111111111"


def _make_artifact(
    tmp: Path,
    balances: dict[str, tuple[int, str]],
    *,
    slot: int = 123_456_789,
    as_of_date: str = "2026-08-13",
    write_meta: bool = True,
) -> Path:
    path = tmp / f"solana-balances-{slot}.sqlite"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE balance (address TEXT PRIMARY KEY, lamports INTEGER NOT NULL, "
        "owner TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), slot INTEGER NOT NULL, "
        "as_of_date TEXT NOT NULL, snapshot_hash TEXT NOT NULL, produced_at TEXT NOT NULL, "
        "extractor TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO balance (address, lamports, owner) VALUES (?, ?, ?)",
        [(addr, lam, owner) for addr, (lam, owner) in balances.items()],
    )
    if write_meta:
        conn.execute(
            "INSERT INTO meta (id, slot, as_of_date, snapshot_hash, produced_at, extractor) "
            "VALUES (1, ?, ?, ?, ?, ?)",
            (slot, as_of_date, "deadbeef", "2026-08-13T16:00:00Z", "solana-snapshot-gpa"),
        )
    conn.commit()
    conn.close()
    return path


def test_reads_present_account_lamports_and_owner(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {"Alice": (5_000_000_000, _SYSTEM)})
    snap = SolanaSnapshotBalances(path)
    assert snap.current_lamports("Alice") == 5_000_000_000
    assert snap.owner("Alice") == _SYSTEM


def test_absent_account_returns_none(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {"Alice": (1, _SYSTEM)})
    snap = SolanaSnapshotBalances(path)
    assert snap.current_lamports("Bob") is None
    assert snap.owner("Bob") is None


def test_non_system_owner_is_returned_verbatim(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {"Stakey": (9_000_000_000, _STAKE)})
    snap = SolanaSnapshotBalances(path)
    assert snap.owner("Stakey") == _STAKE
    assert snap.current_lamports("Stakey") == 9_000_000_000


def test_as_of_returns_slot_and_date(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {}, slot=987_654_321, as_of_date="2026-07-01")
    snap = SolanaSnapshotBalances(path)
    slot, date = snap.as_of()
    assert slot == 987_654_321
    assert date == datetime.date(2026, 7, 1)


def test_missing_file_fails_loud(tmp_path: Path) -> None:
    with pytest.raises(SolanaSnapshotError):
        SolanaSnapshotBalances(tmp_path / "does-not-exist.sqlite")


def test_missing_meta_row_fails_loud(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {"Alice": (1, _SYSTEM)}, write_meta=False)
    with pytest.raises(SolanaSnapshotError):
        SolanaSnapshotBalances(path)


def test_non_system_summary_counts_and_sums_only_funded_non_system(tmp_path: Path) -> None:
    path = _make_artifact(
        tmp_path,
        {
            "sysA": (1_000, _SYSTEM),
            "stake1": (5_000, _STAKE),
            "stake2": (7_000, _STAKE),
            "stakeZero": (0, _STAKE),
        },
    )
    snap = SolanaSnapshotBalances(path)
    count, total = snap.non_system_summary(_SYSTEM)
    assert count == 2
    assert total == 12_000


def test_non_system_summary_zero_when_all_system_owned(tmp_path: Path) -> None:
    path = _make_artifact(tmp_path, {"a": (1, _SYSTEM), "b": (2, _SYSTEM)})
    assert SolanaSnapshotBalances(path).non_system_summary(_SYSTEM) == (0, 0)


def test_wrong_schema_fails_loud(tmp_path: Path) -> None:
    path = tmp_path / "bad.sqlite"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE nope (x INTEGER)")
    conn.commit()
    conn.close()
    with pytest.raises(SolanaSnapshotError):
        SolanaSnapshotBalances(path)
