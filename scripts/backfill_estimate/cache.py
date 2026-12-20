from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from pathlib import Path

SCHEMA_VERSION = "1"


class CacheError(Exception):
    pass


def _canon_params(params: dict) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"))


class Cache:
    def __init__(self, cache_dir: str | Path):
        self.dir = Path(cache_dir)
        (self.dir / "histograms").mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.dir / "cells.db")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS cells (
                 curve TEXT, algo TEXT, reduction TEXT, reduction_params TEXT,
                 canonical TEXT, reps INTEGER, basis TEXT,
                 t_full_seconds REAL NOT NULL,
                 PRIMARY KEY (curve, algo, reduction, reduction_params,
                              canonical, reps, basis))"""
        )
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS overhead (
                 curve TEXT, algo TEXT, snapshot_size INTEGER, reps INTEGER, basis TEXT,
                 t_overhead_seconds REAL NOT NULL,
                 PRIMARY KEY (curve, algo, snapshot_size, reps, basis))"""
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._check_version()
        self.db.commit()

    def _check_version(self) -> None:
        row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is None:
            self.db.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,)
            )
        elif row[0] != SCHEMA_VERSION:
            raise CacheError(
                f"cache schema_version {row[0]!r} != {SCHEMA_VERSION!r}; delete {self.dir} to reset"
            )

    def cell_lookup(
        self, *, curve, algo, reduction, reduction_params, canonical, reps, basis
    ) -> float | None:
        row = self.db.execute(
            """SELECT t_full_seconds FROM cells WHERE curve=? AND algo=? AND reduction=?
                 AND reduction_params=? AND canonical=? AND reps=? AND basis=?""",
            (curve, algo, reduction, _canon_params(reduction_params), canonical, reps, basis),
        ).fetchone()
        return row[0] if row else None

    def cell_upsert_many(self, rows: list[dict]) -> None:
        self.db.executemany(
            """INSERT OR REPLACE INTO cells (curve, algo, reduction, reduction_params,
                 canonical, reps, basis, t_full_seconds)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    r["curve"],
                    r["algo"],
                    r["reduction"],
                    _canon_params(r["reduction_params"]),
                    r["canonical"],
                    r["reps"],
                    r["basis"],
                    r["t_full_seconds"],
                )
                for r in rows
            ],
        )
        self.db.commit()

    def overhead_lookup(self, *, curve, algo, snapshot_size, reps, basis) -> float | None:
        row = self.db.execute(
            """SELECT t_overhead_seconds FROM overhead
                 WHERE curve=? AND algo=? AND snapshot_size=? AND reps=? AND basis=?""",
            (curve, algo, snapshot_size, reps, basis),
        ).fetchone()
        return row[0] if row else None

    def overhead_upsert_many(self, rows: list[dict]) -> None:
        self.db.executemany(
            """INSERT OR REPLACE INTO overhead (curve, algo, snapshot_size, reps, basis,
                 t_overhead_seconds) VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (
                    r["curve"],
                    r["algo"],
                    r["snapshot_size"],
                    r["reps"],
                    r["basis"],
                    r["t_overhead_seconds"],
                )
                for r in rows
            ],
        )
        self.db.commit()

    def _hist_path(self, key: dict) -> Path:
        digest = hashlib.sha256(
            json.dumps(key, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return self.dir / "histograms" / f"{digest}.json"

    def histogram_lookup(self, key: dict) -> Path | None:
        p = self._hist_path(key)
        return p if p.exists() else None

    def histogram_store(self, key: dict, src: str | Path) -> Path:
        dst = self._hist_path(key)
        shutil.copyfile(src, dst)
        return dst

    def close(self) -> None:
        self.db.close()
