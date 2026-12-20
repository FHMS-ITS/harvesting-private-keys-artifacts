from __future__ import annotations

import datetime
from dataclasses import dataclass

import psycopg
from psycopg.rows import dict_row

from analysis.funds.errors import CardanoDbSyncError, CutoffResolutionError

_PRUNE_BOOTSTRAP_TOKENS = frozenset({
    "PruneTxOutFlagPreviouslySet",
    "BootstrapStarted",
    "BootstrapFinished",
})
_CONSUME_TOKEN = "ConsumeTxOutPreviouslySet"


@dataclass(frozen=True)
class Capabilities:
    spend_mode: str
    has_address_table: bool
    has_reward_rest: bool


class CardanoDbSyncClient:
    def __init__(self, dsn: str, *, connection: object | None = None) -> None:
        self._dsn = dsn
        self._capabilities: Capabilities | None = None
        self._epoch_cache: dict[int, int] = {}
        self._owns_conn = connection is None
        self._conn = connection if connection is not None else psycopg.connect(dsn)

    def close(self) -> None:
        if self._owns_conn:
            self._conn.close()

    def capabilities(self) -> Capabilities:
        if self._capabilities is None:
            spend_mode = self.assert_spend_mode()
            has_address_table = self.has_address_table()
            has_reward_rest = self.has_reward_rest()
            self.verify_credential_index(
                has_address_table=has_address_table, has_reward_rest=has_reward_rest
            )
            self._capabilities = Capabilities(spend_mode, has_address_table, has_reward_rest)
        return self._capabilities

    def epoch_of_block(self, block_id: int) -> int:
        if block_id not in self._epoch_cache:
            row = self._one("SELECT epoch_no FROM block WHERE id = %s", (block_id,))
            if row is None or row["epoch_no"] is None:
                raise CardanoDbSyncError(
                    f"cardano-db-sync at {self._dsn} has no epoch for block {block_id} "
                    "(absent, or a Byron epoch-boundary block with NULL epoch_no): refusing to "
                    "guess the reward cutoff epoch",
                )
            self._epoch_cache[block_id] = row["epoch_no"]
        return self._epoch_cache[block_id]

    def _rows(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params)
            return cur.fetchall()

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self._rows(sql, params)
        return rows[0] if rows else None

    def _table_exists(self, name: str) -> bool:
        row = self._one("SELECT to_regclass(%s) AS reg", (name,))
        return row is not None and row["reg"] is not None

    def assert_spend_mode(self) -> str:
        if not self._table_exists("extra_migrations"):
            return "tx_in"
        tokens = {row["token"] for row in self._rows("SELECT token FROM extra_migrations")}
        blocked = tokens & _PRUNE_BOOTSTRAP_TOKENS
        if blocked:
            reason = "pruned" if "PruneTxOutFlagPreviouslySet" in blocked else "bootstrap-synced"
            raise CardanoDbSyncError(
                f"cardano-db-sync at {self._dsn} is {reason} (extra_migrations token(s) "
                f"{sorted(blocked)}): spent tx_out rows are deleted or never inserted, so the "
                "vulnerable-funds volume/peak fold would silently under-count — refusing to "
                "measure. Point the report at a full (non-pruned, non-bootstrap) db-sync.",
            )
        return "consumed" if _CONSUME_TOKEN in tokens else "tx_in"

    def _column_exists(self, table: str, column: str) -> bool:
        return (
            self._one(
                "SELECT 1 AS one FROM information_schema.columns "
                "WHERE table_name = %s AND column_name = %s LIMIT 1",
                (table, column),
            )
            is not None
        )

    def has_address_table(self) -> bool:
        return self._column_exists("tx_out", "address_id")

    def has_reward_rest(self) -> bool:
        return self._table_exists("reward_rest")

    def _has_index(self, table: str, column: str) -> bool:
        return (
            self._one(
                "SELECT 1 AS one FROM pg_index i "
                "JOIN pg_class c ON c.oid = i.indrelid "
                "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) "
                "WHERE c.relname = %s AND a.attname = %s LIMIT 1",
                (table, column),
            )
            is not None
        )

    def verify_credential_index(self, *, has_address_table: bool, has_reward_rest: bool) -> None:
        cred_table = "address" if has_address_table else "tx_out"
        required = [(cred_table, "payment_cred"), ("reward", "addr_id"), ("withdrawal", "addr_id")]
        if has_reward_rest:
            required.append(("reward_rest", "addr_id"))
        missing = [(table, col) for table, col in required if not self._has_index(table, col)]
        if missing:
            names = ", ".join(f"{table}.{col}" for table, col in missing)
            raise CardanoDbSyncError(
                f"cardano-db-sync at {self._dsn} has no index on the per-key lookup column(s): "
                f"{names}. An unindexed credential/addr_id filter seq-scans a huge table per "
                "recovered key (O(K·N)) — refusing to start. Create the index(es) "
                "(e.g. CREATE INDEX ON tx_out (payment_cred);) and re-run; do NOT reduce the key "
                "set to work around a missing index.",
            )

    def schema_version(self) -> str:
        row = self._one("SELECT stage_one, stage_two, stage_three FROM schema_version LIMIT 1")
        if row is None:
            raise CardanoDbSyncError(
                f"cardano-db-sync at {self._dsn} has no schema_version row: not an initialised "
                "db-sync database — refusing to measure against an unknown schema",
            )
        return f"{row['stage_one']}.{row['stage_two']}.{row['stage_three']}"

    def tip_block(self) -> dict:
        row = self._one("SELECT id, time FROM block ORDER BY id DESC LIMIT 1")
        if row is None:
            raise CardanoDbSyncError(
                f"cardano-db-sync at {self._dsn} holds no block: refusing to invent a chain tip",
            )
        return row

    def resolve_cutoff(self, as_of: datetime.date | None) -> tuple[int, datetime.date]:
        tip = self.tip_block()
        if as_of is None:
            return tip["id"], tip["time"].date()
        end_of_day = datetime.datetime(as_of.year, as_of.month, as_of.day, 23, 59, 59)
        if end_of_day > tip["time"]:
            raise CutoffResolutionError(
                f"cutoff {as_of.isoformat()} is after the cardano-db-sync tip block "
                f"({tip['id']} at {tip['time']}): refusing to clamp to the chain tip",
            )
        row = self._one(
            "SELECT b.id AS id, b.time AS time FROM block b WHERE b.time <= %s "
            "ORDER BY b.id DESC LIMIT 1",
            (end_of_day,),
        )
        if row is None:
            raise CutoffResolutionError(
                f"cutoff {as_of.isoformat()} is before the cardano-db-sync's earliest block: "
                "no block exists at or before the cutoff",
            )
        return row["id"], as_of

    def resolve_block_date(self, slot_no: int) -> tuple[int, datetime.date]:
        row = self._one("SELECT id, time FROM block WHERE slot_no = %s LIMIT 1", (slot_no,))
        if row is None:
            raise CardanoDbSyncError(
                f"cardano-db-sync at {self._dsn} has no block with slot_no={slot_no}: not "
                "found (the slot was not synced, or it is skipped on this chain) — refusing "
                "to snap to a neighbouring block",
            )
        return row["id"], row["time"].date()

    @staticmethod
    def _cred_filter(has_address_table: bool) -> tuple[str, str]:
        if has_address_table:
            return "JOIN address addr ON addr.id = o.address_id", "addr.payment_cred = %s"
        return "", "o.payment_cred = %s"

    def payment_deltas(
        self,
        cred: bytes,
        cutoff_block_id: int,
        spend_mode: str,
        *,
        has_address_table: bool = False,
    ) -> list[tuple[int, int, datetime.date, int]]:
        join, where = self._cred_filter(has_address_table)
        credits = self._rows(
            f"SELECT b.id AS block_id, t.block_index AS tx_block_index, b.time AS time, "
            f"o.value AS value "
            f"FROM tx_out o {join} "
            f"JOIN tx t ON t.id = o.tx_id "
            f"JOIN block b ON b.id = t.block_id "
            f"WHERE {where} AND b.id <= %s",
            (cred, cutoff_block_id),
        )
        if spend_mode == "consumed":
            debit_sql = (
                f"SELECT sb.id AS block_id, st.block_index AS tx_block_index, sb.time AS time, "
                f"o.value AS value "
                f"FROM tx_out o {join} "
                f"JOIN tx st ON st.id = o.consumed_by_tx_id "
                f"JOIN block sb ON sb.id = st.block_id "
                f"WHERE {where} AND o.consumed_by_tx_id IS NOT NULL AND sb.id <= %s"
            )
        else:
            debit_sql = (
                f"SELECT sb.id AS block_id, st.block_index AS tx_block_index, sb.time AS time, "
                f"o.value AS value "
                f"FROM tx_out o {join} "
                f"JOIN tx_in i ON i.tx_out_id = o.tx_id AND i.tx_out_index = o.index "
                f"JOIN tx st ON st.id = i.tx_in_id "
                f"JOIN block sb ON sb.id = st.block_id "
                f"WHERE {where} AND sb.id <= %s"
            )
        debits = self._rows(debit_sql, (cred, cutoff_block_id))
        deltas = [
            (r["block_id"], r["tx_block_index"], r["time"].date(), int(r["value"])) for r in credits
        ]
        deltas += [
            (r["block_id"], r["tx_block_index"], r["time"].date(), -int(r["value"])) for r in debits
        ]
        return deltas

    def payment_unspent_sum(
        self,
        cred: bytes,
        cutoff_block_id: int,
        spend_mode: str,
        *,
        has_address_table: bool = False,
    ) -> int:
        join, where = self._cred_filter(has_address_table)
        if spend_mode == "consumed":
            spent_predicate = (
                "AND NOT (o.consumed_by_tx_id IS NOT NULL AND EXISTS ("
                "SELECT 1 FROM tx st WHERE st.id = o.consumed_by_tx_id AND st.block_id <= %s ))"
            )
        else:
            spent_predicate = (
                "AND NOT EXISTS ("
                "SELECT 1 FROM tx_in i JOIN tx st ON st.id = i.tx_in_id "
                "WHERE i.tx_out_id = o.tx_id AND i.tx_out_index = o.index AND st.block_id <= %s )"
            )
        row = self._one(
            f"SELECT COALESCE(SUM(o.value), 0) AS total "
            f"FROM tx_out o {join} "
            f"JOIN tx t ON t.id = o.tx_id "
            f"JOIN block b ON b.id = t.block_id "
            f"WHERE {where} AND b.id <= %s {spent_predicate}",
            (cred, cutoff_block_id, cutoff_block_id),
        )
        return int(row["total"])

    def payment_touched(
        self,
        cred: bytes,
        low_block_id: int,
        high_block_id: int,
        spend_mode: str,
        *,
        has_address_table: bool = False,
    ) -> bool:
        join, where = self._cred_filter(has_address_table)
        credit = self._one(
            f"SELECT 1 AS one FROM tx_out o {join} "
            f"JOIN tx t ON t.id = o.tx_id "
            f"JOIN block b ON b.id = t.block_id "
            f"WHERE {where} AND b.id > %s AND b.id <= %s LIMIT 1",
            (cred, low_block_id, high_block_id),
        )
        if credit is not None:
            return True
        if spend_mode == "consumed":
            debit_sql = (
                f"SELECT 1 AS one FROM tx_out o {join} "
                f"JOIN tx st ON st.id = o.consumed_by_tx_id "
                f"JOIN block sb ON sb.id = st.block_id "
                f"WHERE {where} AND o.consumed_by_tx_id IS NOT NULL "
                f"AND sb.id > %s AND sb.id <= %s LIMIT 1"
            )
        else:
            debit_sql = (
                f"SELECT 1 AS one FROM tx_out o {join} "
                f"JOIN tx_in i ON i.tx_out_id = o.tx_id AND i.tx_out_index = o.index "
                f"JOIN tx st ON st.id = i.tx_in_id "
                f"JOIN block sb ON sb.id = st.block_id "
                f"WHERE {where} AND sb.id > %s AND sb.id <= %s LIMIT 1"
            )
        return self._one(debit_sql, (cred, low_block_id, high_block_id)) is not None

    def stake_address_row(self, hash_raw: bytes) -> dict | None:
        return self._one(
            "SELECT id, view FROM stake_address WHERE hash_raw = %s LIMIT 1", (hash_raw,)
        )

    def reward_deltas(
        self,
        addr_id: int,
        cutoff_epoch: int,
        cutoff_block_id: int,
        *,
        has_reward_rest: bool,
    ) -> list[tuple[datetime.date, int]]:
        credits = self._rows(
            "SELECT e.start_time AS ts, r.amount AS amount FROM reward r "
            "JOIN epoch e ON e.no = r.spendable_epoch "
            "WHERE r.addr_id = %s AND r.spendable_epoch <= %s",
            (addr_id, cutoff_epoch),
        )
        if has_reward_rest:
            credits += self._rows(
                "SELECT e.start_time AS ts, rr.amount AS amount FROM reward_rest rr "
                "JOIN epoch e ON e.no = rr.spendable_epoch "
                "WHERE rr.addr_id = %s AND rr.spendable_epoch <= %s",
                (addr_id, cutoff_epoch),
            )
        withdrawals = self._rows(
            "SELECT b.time AS ts, w.amount AS amount FROM withdrawal w "
            "JOIN tx t ON t.id = w.tx_id "
            "JOIN block b ON b.id = t.block_id "
            "WHERE w.addr_id = %s AND b.id <= %s",
            (addr_id, cutoff_block_id),
        )
        events = [(r["ts"], int(r["amount"])) for r in credits]
        events += [(r["ts"], -int(r["amount"])) for r in withdrawals]
        events.sort(key=lambda e: (e[0], e[1] < 0))
        return [(ts.date(), delta) for ts, delta in events]

    def reward_balance(
        self,
        addr_id: int,
        cutoff_epoch: int,
        cutoff_block_id: int,
        *,
        has_reward_rest: bool,
    ) -> int:
        credited = int(
            self._one(
                "SELECT COALESCE(SUM(r.amount), 0) AS total FROM reward r "
                "WHERE r.addr_id = %s AND r.spendable_epoch <= %s",
                (addr_id, cutoff_epoch),
            )["total"]
        )
        if has_reward_rest:
            credited += int(
                self._one(
                    "SELECT COALESCE(SUM(rr.amount), 0) AS total FROM reward_rest rr "
                    "WHERE rr.addr_id = %s AND rr.spendable_epoch <= %s",
                    (addr_id, cutoff_epoch),
                )["total"]
            )
        withdrawn = int(
            self._one(
                "SELECT COALESCE(SUM(w.amount), 0) AS total FROM withdrawal w "
                "JOIN tx t ON t.id = w.tx_id "
                "JOIN block b ON b.id = t.block_id "
                "WHERE w.addr_id = %s AND b.id <= %s",
                (addr_id, cutoff_block_id),
            )["total"]
        )
        return credited - withdrawn
