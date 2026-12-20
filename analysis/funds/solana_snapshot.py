from __future__ import annotations

import datetime
import sqlite3
from pathlib import Path

from analysis.funds.errors import SolanaSnapshotError


class SolanaSnapshotBalances:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        try:
            self._conn = sqlite3.connect(f"file:{self._path}?mode=ro", uri=True)
        except sqlite3.OperationalError as exc:
            raise SolanaSnapshotError(
                f"cannot open Solana snapshot artifact {self._path} (read-only): {exc}"
            ) from exc
        self._conn.row_factory = sqlite3.Row
        self._validate_schema()
        self._slot, self._as_of_date = self._read_meta()

    def _validate_schema(self) -> None:
        names = {
            r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        missing = {"balance", "meta"} - names
        if missing:
            raise SolanaSnapshotError(
                f"Solana snapshot artifact {self._path} is missing table(s) "
                f"{sorted(missing)} — not a valid balances artifact (refusing to read it as "
                "an empty snapshot)"
            )

    def _read_meta(self) -> tuple[int, datetime.date]:
        rows = self._conn.execute("SELECT slot, as_of_date FROM meta WHERE id = 1").fetchall()
        if len(rows) != 1:
            raise SolanaSnapshotError(
                f"Solana snapshot artifact {self._path} has {len(rows)} meta rows (expected "
                "exactly 1): its as-of slot/date is unknowable"
            )
        slot = rows[0]["slot"]
        raw_date = rows[0]["as_of_date"]
        try:
            as_of_date = datetime.date.fromisoformat(raw_date)
        except (TypeError, ValueError) as exc:
            raise SolanaSnapshotError(
                f"Solana snapshot artifact {self._path} has an unparseable as_of_date "
                f"{raw_date!r}: {exc}"
            ) from exc
        return slot, as_of_date

    def current_lamports(self, address: str) -> int | None:
        row = self._conn.execute(
            "SELECT lamports FROM balance WHERE address = ?", (address,)
        ).fetchone()
        return None if row is None else int(row["lamports"])

    def owner(self, address: str) -> str | None:
        row = self._conn.execute(
            "SELECT owner FROM balance WHERE address = ?", (address,)
        ).fetchone()
        return None if row is None else str(row["owner"])

    def as_of(self) -> tuple[int, datetime.date]:
        return self._slot, self._as_of_date

    def non_system_summary(self, system_program: str) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(lamports), 0) FROM balance "
            "WHERE owner != ? AND lamports > 0",
            (system_program,),
        ).fetchone()
        return int(row[0]), int(row[1])
