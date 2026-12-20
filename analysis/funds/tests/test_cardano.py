from __future__ import annotations

import datetime

import pytest

from analysis.funds.cardano import CardanoDbSyncClient
from analysis.funds.errors import CardanoDbSyncError, CutoffResolutionError


class _FakeCursor:
    def __init__(self, routes, log) -> None:
        self._routes = routes
        self._log = log
        self._rows: list | None = None

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *_exc) -> bool:
        return False

    def execute(self, sql: str, params=()) -> None:
        normalised = " ".join(sql.split())
        self._log.append((normalised, params))
        for key, rows in self._routes:
            if key in normalised:
                self._rows = rows(params) if callable(rows) else rows
                return
        raise AssertionError(f"unexpected cardano query: {normalised}")

    def fetchall(self) -> list:
        return list(self._rows or [])

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeConn:
    def __init__(self, routes) -> None:
        self._routes = routes
        self.queries: list = []

    def cursor(self, **_kw) -> _FakeCursor:
        return _FakeCursor(self._routes, self.queries)


def _client(routes) -> CardanoDbSyncClient:
    return CardanoDbSyncClient("dbsync-dsn", connection=_FakeConn(routes))


def test_spend_mode_default_full_db_is_tx_in() -> None:
    client = _client([
        ("to_regclass", [{"reg": "extra_migrations"}]),
        ("FROM extra_migrations", []),
    ])
    assert client.assert_spend_mode() == "tx_in"


def test_spend_mode_consume_only_reads_consumed_column() -> None:
    client = _client([
        ("to_regclass", [{"reg": "extra_migrations"}]),
        ("FROM extra_migrations", [{"token": "ConsumeTxOutPreviouslySet"}]),
    ])
    assert client.assert_spend_mode() == "consumed"


def test_spend_mode_pruned_db_fails_loud() -> None:
    client = _client([
        ("to_regclass", [{"reg": "extra_migrations"}]),
        ("FROM extra_migrations", [{"token": "PruneTxOutFlagPreviouslySet"}]),
    ])
    with pytest.raises(CardanoDbSyncError, match="prune"):
        client.assert_spend_mode()


def test_spend_mode_bootstrap_db_fails_loud() -> None:
    client = _client([
        ("to_regclass", [{"reg": "extra_migrations"}]),
        ("FROM extra_migrations", [{"token": "BootstrapFinished"}]),
    ])
    with pytest.raises(CardanoDbSyncError, match="bootstrap"):
        client.assert_spend_mode()


def test_spend_mode_absent_extra_migrations_table_is_tx_in() -> None:
    client = _client([("to_regclass", [{"reg": None}])])
    assert client.assert_spend_mode() == "tx_in"


_TIP_ROUTE = "FROM block ORDER BY id DESC"
_CUTOFF_ROUTE = "WHERE b.time <="


def test_tip_block_returns_highest_block() -> None:
    tip = {"id": 500, "time": datetime.datetime(2024, 6, 1, 12, 0, 0)}
    assert _client([(_TIP_ROUTE, [tip])]).tip_block() == tip


def test_tip_block_empty_db_fails_loud() -> None:
    with pytest.raises(CardanoDbSyncError, match="no block|empty"):
        _client([(_TIP_ROUTE, [])]).tip_block()


def test_resolve_cutoff_head_run_reports_tip_date() -> None:
    tip = {"id": 500, "time": datetime.datetime(2024, 6, 1, 12, 0, 0)}
    assert _client([(_TIP_ROUTE, [tip])]).resolve_cutoff(None) == (500, datetime.date(2024, 6, 1))


def test_resolve_cutoff_as_of_searches_by_block_time() -> None:
    tip = {"id": 900, "time": datetime.datetime(2024, 6, 10, 0, 0, 0)}
    routes = [
        (_TIP_ROUTE, [tip]),
        (_CUTOFF_ROUTE, [{"id": 420, "time": datetime.datetime(2024, 6, 2, 22, 0, 0)}]),
    ]
    assert _client(routes).resolve_cutoff(datetime.date(2024, 6, 2)) == (
        420,
        datetime.date(2024, 6, 2),
    )


def test_resolve_cutoff_after_tip_fails_loud() -> None:
    tip = {"id": 5, "time": datetime.datetime(2020, 1, 1, 0, 0, 0)}
    with pytest.raises(CutoffResolutionError, match="after"):
        _client([(_TIP_ROUTE, [tip])]).resolve_cutoff(datetime.date(2026, 6, 30))


def test_resolve_cutoff_before_genesis_fails_loud() -> None:
    tip = {"id": 500, "time": datetime.datetime(2024, 6, 1, 0, 0, 0)}
    routes = [(_TIP_ROUTE, [tip]), (_CUTOFF_ROUTE, [])]
    with pytest.raises(CutoffResolutionError, match="before|genesis"):
        _client(routes).resolve_cutoff(datetime.date(2017, 1, 1))


_SLOT_ROUTE = "WHERE slot_no ="


def test_resolve_block_date_returns_block_id_and_date_for_chain_slot() -> None:
    routes = [(_SLOT_ROUTE, [{"id": 777, "time": datetime.datetime(2024, 6, 2, 22, 0, 0)}])]
    assert _client(routes).resolve_block_date(195_380_806) == (777, datetime.date(2024, 6, 2))


def test_resolve_block_date_absent_slot_fails_loud() -> None:
    with pytest.raises(CardanoDbSyncError, match="slot_no=|not found"):
        _client([(_SLOT_ROUTE, [])]).resolve_block_date(195_380_806)


_CRED = bytes(range(28))
_CREDIT_ROUTE = "JOIN tx t ON t.id = o.tx_id"
_DEBIT_TX_IN_ROUTE = "JOIN tx_in i ON"
_DEBIT_CONSUMED_ROUTE = "JOIN tx st ON st.id = o.consumed_by_tx_id"
_UNSPENT_ROUTE = "COALESCE(SUM(o.value)"


def _dt(y, m, d) -> datetime.datetime:
    return datetime.datetime(y, m, d, 12, 0, 0)


def test_payment_deltas_folds_regular_credits_and_debits_tx_in_mode() -> None:
    routes = [
        (
            _CREDIT_ROUTE,
            [{"block_id": 10, "tx_block_index": 0, "time": _dt(2024, 1, 1), "value": 100}],
        ),
        (
            _DEBIT_TX_IN_ROUTE,
            [{"block_id": 20, "tx_block_index": 1, "time": _dt(2024, 1, 2), "value": 100}],
        ),
    ]
    deltas = _client(routes).payment_deltas(_CRED, 1000, "tx_in")
    assert set(deltas) == {
        (10, 0, datetime.date(2024, 1, 1), 100),
        (20, 1, datetime.date(2024, 1, 2), -100),
    }


def test_payment_deltas_consumed_mode_reads_consumed_by_tx_id() -> None:
    routes = [
        (
            _CREDIT_ROUTE,
            [{"block_id": 10, "tx_block_index": 0, "time": _dt(2024, 1, 1), "value": 50}],
        ),
        (
            _DEBIT_CONSUMED_ROUTE,
            [{"block_id": 30, "tx_block_index": 2, "time": _dt(2024, 1, 3), "value": 50}],
        ),
    ]
    deltas = _client(routes).payment_deltas(_CRED, 1000, "consumed")
    assert set(deltas) == {
        (10, 0, datetime.date(2024, 1, 1), 50),
        (30, 2, datetime.date(2024, 1, 3), -50),
    }


def test_payment_deltas_failed_plutus_uses_regular_tables_never_collateral() -> None:
    routes = [
        (
            _CREDIT_ROUTE,
            [{"block_id": 5, "tx_block_index": 0, "time": _dt(2024, 2, 1), "value": 7}],
        ),
        (
            _DEBIT_TX_IN_ROUTE,
            [{"block_id": 5, "tx_block_index": 0, "time": _dt(2024, 2, 1), "value": 40}],
        ),
    ]
    deltas = _client(routes).payment_deltas(_CRED, 1000, "tx_in")
    assert set(deltas) == {
        (5, 0, datetime.date(2024, 2, 1), 7),
        (5, 0, datetime.date(2024, 2, 1), -40),
    }


def test_payment_unspent_sum_is_cutoff_bounded_tx_in_mode() -> None:
    conn = _FakeConn([(_UNSPENT_ROUTE, [{"total": 100}])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_unspent_sum(_CRED, 777, "tx_in") == 100
    sql, params = conn.queries[-1]
    assert "st.block_id <= %s" in sql
    assert params == (_CRED, 777, 777)


def test_payment_unspent_sum_consumed_mode_bounded() -> None:
    conn = _FakeConn([(_UNSPENT_ROUTE, [{"total": 250}])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_unspent_sum(_CRED, 500, "consumed") == 250
    sql, _params = conn.queries[-1]
    assert "consumed_by_tx_id" in sql and "st.block_id <= %s" in sql


def test_payment_deltas_address_table_variant_joins_address() -> None:
    conn = _FakeConn([
        (
            _CREDIT_ROUTE,
            [{"block_id": 1, "tx_block_index": 0, "time": _dt(2024, 1, 1), "value": 9}],
        ),
        (_DEBIT_TX_IN_ROUTE, []),
    ])
    client = CardanoDbSyncClient("dsn", connection=conn)
    client.payment_deltas(_CRED, 1000, "tx_in", has_address_table=True)
    credit_sql = next(sql for sql, _ in conn.queries if _CREDIT_ROUTE in sql)
    assert "JOIN address" in credit_sql and "addr.payment_cred = %s" in credit_sql


def test_payment_touched_true_on_a_windowed_credit_short_circuits_the_debit() -> None:
    conn = _FakeConn([(_CREDIT_ROUTE, [{"one": 1}])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_touched(_CRED, 100, 200, "tx_in") is True
    assert len(conn.queries) == 1
    sql, params = conn.queries[0]
    assert "b.id > %s AND b.id <= %s" in sql
    assert params == (_CRED, 100, 200)


def test_payment_touched_true_on_a_windowed_debit_tx_in_mode() -> None:
    conn = _FakeConn([(_CREDIT_ROUTE, []), (_DEBIT_TX_IN_ROUTE, [{"one": 1}])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_touched(_CRED, 100, 200, "tx_in") is True
    debit_sql, debit_params = next(q for q in conn.queries if _DEBIT_TX_IN_ROUTE in q[0])
    assert "sb.id > %s AND sb.id <= %s" in debit_sql
    assert debit_params == (_CRED, 100, 200)


def test_payment_touched_true_on_a_windowed_debit_consumed_mode() -> None:
    conn = _FakeConn([(_CREDIT_ROUTE, []), (_DEBIT_CONSUMED_ROUTE, [{"one": 1}])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_touched(_CRED, 100, 200, "consumed") is True
    debit_sql = next(sql for sql, _ in conn.queries if _DEBIT_CONSUMED_ROUTE in sql)
    assert (
        "consumed_by_tx_id IS NOT NULL" in debit_sql and "sb.id > %s AND sb.id <= %s" in debit_sql
    )


def test_payment_touched_false_when_neither_credit_nor_debit_in_window() -> None:
    conn = _FakeConn([(_CREDIT_ROUTE, []), (_DEBIT_TX_IN_ROUTE, [])])
    client = CardanoDbSyncClient("dsn", connection=conn)
    assert client.payment_touched(_CRED, 100, 200, "tx_in") is False


_STAKE_ROUTE = "FROM stake_address"
_REWARD_ROUTE = "FROM reward r"
_REWARD_REST_ROUTE = "FROM reward_rest rr"
_WITHDRAWAL_ROUTE = "FROM withdrawal w"
_REWARD_SUM_ROUTE = "SUM(r.amount)"
_REWARD_REST_SUM_ROUTE = "SUM(rr.amount)"
_WITHDRAWAL_SUM_ROUTE = "SUM(w.amount)"


def test_stake_address_row_present_and_absent() -> None:
    hash_raw = bytes([0xE1]) + _CRED
    present = _client([(_STAKE_ROUTE, [{"id": 42, "view": "stake1abc"}])])
    assert present.stake_address_row(hash_raw) == {"id": 42, "view": "stake1abc"}
    absent = _client([(_STAKE_ROUTE, [])])
    assert absent.stake_address_row(hash_raw) is None


def test_reward_deltas_folds_reward_and_reward_rest_credits_plus_withdrawals() -> None:
    routes = [
        (_REWARD_ROUTE, [{"ts": _dt(2024, 1, 1), "amount": 100}]),
        (_REWARD_REST_ROUTE, [{"ts": _dt(2024, 1, 6), "amount": 20}]),
        (_WITHDRAWAL_ROUTE, [{"ts": _dt(2024, 1, 10), "amount": 50}]),
    ]
    deltas = _client(routes).reward_deltas(1, 300, 9999, has_reward_rest=True)
    assert deltas == [
        (datetime.date(2024, 1, 1), 100),
        (datetime.date(2024, 1, 6), 20),
        (datetime.date(2024, 1, 10), -50),
    ]


def test_reward_deltas_without_reward_rest_skips_that_table() -> None:
    routes = [
        (_REWARD_ROUTE, [{"ts": _dt(2024, 1, 1), "amount": 70}]),
        (_WITHDRAWAL_ROUTE, []),
    ]
    deltas = _client(routes).reward_deltas(1, 300, 9999, has_reward_rest=False)
    assert deltas == [(datetime.date(2024, 1, 1), 70)]


def test_reward_deltas_credit_bounded_by_spendable_epoch() -> None:
    conn = _FakeConn([
        (_REWARD_ROUTE, [{"ts": _dt(2024, 1, 1), "amount": 5}]),
        (_REWARD_REST_ROUTE, []),
        (_WITHDRAWAL_ROUTE, []),
    ])
    client = CardanoDbSyncClient("dsn", connection=conn)
    client.reward_deltas(7, 250, 8888, has_reward_rest=True)
    reward_sql, reward_params = next((s, p) for s, p in conn.queries if _REWARD_ROUTE in s)
    assert "r.spendable_epoch <= %s" in reward_sql and reward_params == (7, 250)


def test_reward_balance_sums_reward_reward_rest_minus_withdrawals() -> None:
    routes = [
        (_REWARD_SUM_ROUTE, [{"total": 100}]),
        (_REWARD_REST_SUM_ROUTE, [{"total": 20}]),
        (_WITHDRAWAL_SUM_ROUTE, [{"total": 50}]),
    ]
    assert _client(routes).reward_balance(1, 300, 9999, has_reward_rest=True) == 70


def test_reward_deltas_withdrawal_is_cutoff_bounded() -> None:
    conn = _FakeConn([
        (_REWARD_ROUTE, [{"ts": _dt(2024, 1, 1), "amount": 5}]),
        (_REWARD_REST_ROUTE, []),
        (_WITHDRAWAL_ROUTE, []),
    ])
    client = CardanoDbSyncClient("dsn", connection=conn)
    client.reward_deltas(7, 250, 8888, has_reward_rest=True)
    w_sql, w_params = next((s, p) for s, p in conn.queries if _WITHDRAWAL_ROUTE in s)
    assert "b.id <= %s" in w_sql and w_params == (7, 8888)


def test_reward_balance_bounds_credits_by_epoch_and_withdrawals_by_block() -> None:
    conn = _FakeConn([
        (_REWARD_SUM_ROUTE, [{"total": 100}]),
        (_REWARD_REST_SUM_ROUTE, [{"total": 0}]),
        (_WITHDRAWAL_SUM_ROUTE, [{"total": 0}]),
    ])
    client = CardanoDbSyncClient("dsn", connection=conn)
    client.reward_balance(7, 250, 8888, has_reward_rest=True)
    r_sql, r_params = next((s, p) for s, p in conn.queries if _REWARD_SUM_ROUTE in s)
    assert "r.spendable_epoch <= %s" in r_sql and r_params == (7, 250)
    w_sql, w_params = next((s, p) for s, p in conn.queries if _WITHDRAWAL_SUM_ROUTE in s)
    assert "b.id <= %s" in w_sql and w_params == (7, 8888)


def test_has_address_table_detects_the_variant() -> None:
    present = _client([
        (
            "information_schema.columns",
            lambda p: [{"one": 1}] if p == ("tx_out", "address_id") else [],
        ),
    ])
    assert present.has_address_table() is True
    absent = _client([("information_schema.columns", lambda _p: [])])
    assert absent.has_address_table() is False


def test_has_reward_rest_detects_the_table() -> None:
    assert _client([("to_regclass", [{"reg": "reward_rest"}])]).has_reward_rest() is True
    assert _client([("to_regclass", [{"reg": None}])]).has_reward_rest() is False


def _index_route(indexed_pairs):
    def rows(params):
        return [{"one": 1}] if tuple(params) in indexed_pairs else []

    return ("pg_index", rows)


def test_verify_credential_index_passes_when_all_present() -> None:
    indexed = {
        ("tx_out", "payment_cred"),
        ("reward", "addr_id"),
        ("reward_rest", "addr_id"),
        ("withdrawal", "addr_id"),
    }
    _client([_index_route(indexed)]).verify_credential_index(
        has_address_table=False, has_reward_rest=True
    )


def test_verify_credential_index_missing_payment_cred_fails_loud() -> None:
    indexed = {("reward", "addr_id"), ("withdrawal", "addr_id")}
    with pytest.raises(CardanoDbSyncError, match="index"):
        _client([_index_route(indexed)]).verify_credential_index(
            has_address_table=False, has_reward_rest=False
        )


def test_verify_credential_index_variant_checks_address_table_column() -> None:
    indexed = {("address", "payment_cred"), ("reward", "addr_id"), ("withdrawal", "addr_id")}
    _client([_index_route(indexed)]).verify_credential_index(
        has_address_table=True, has_reward_rest=False
    )


def test_schema_version_formats_the_three_stages() -> None:
    routes = [("FROM schema_version", [{"stage_one": 1, "stage_two": 13, "stage_three": 2}])]
    assert _client(routes).schema_version() == "1.13.2"


def test_epoch_of_block_returns_the_epoch() -> None:
    assert _client([("epoch_no FROM block", [{"epoch_no": 250}])]).epoch_of_block(500) == 250


def test_epoch_of_block_null_epoch_fails_loud() -> None:
    with pytest.raises(CardanoDbSyncError, match="epoch"):
        _client([("epoch_no FROM block", [{"epoch_no": None}])]).epoch_of_block(1)


def test_epoch_of_block_missing_block_fails_loud() -> None:
    with pytest.raises(CardanoDbSyncError):
        _client([("epoch_no FROM block", [])]).epoch_of_block(999)


def _regclass(present_tables):
    return ("to_regclass", lambda p: [{"reg": p[0] if p[0] in present_tables else None}])


def test_capabilities_bundles_probes_and_passes_the_index_guard() -> None:
    routes = [
        _regclass({"extra_migrations", "reward_rest"}),
        ("FROM extra_migrations", []),
        ("information_schema.columns", []),
        _index_route({
            ("tx_out", "payment_cred"),
            ("reward", "addr_id"),
            ("reward_rest", "addr_id"),
            ("withdrawal", "addr_id"),
        }),
    ]
    caps = _client(routes).capabilities()
    assert caps.spend_mode == "tx_in"
    assert caps.has_address_table is False
    assert caps.has_reward_rest is True


def test_capabilities_fails_loud_on_a_missing_index() -> None:
    routes = [
        _regclass({"extra_migrations", "reward_rest"}),
        ("FROM extra_migrations", []),
        ("information_schema.columns", []),
        _index_route(set()),
    ]
    with pytest.raises(CardanoDbSyncError, match="index"):
        _client(routes).capabilities()
