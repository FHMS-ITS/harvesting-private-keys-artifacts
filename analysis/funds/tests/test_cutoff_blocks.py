import datetime

import pytest

from analysis.funds.__main__ import resolve_cutoff, resolve_cutoff_block
from analysis.funds.cutoff_blocks import (
    _first_block_at_or_after,
    _last_block_at_or_before,
    resolve_block_date,
    resolve_block_date_bitcoin,
    resolve_block_date_solana,
    resolve_cutoff_height,
    resolve_cutoff_height_bitcoin,
    resolve_cutoff_slot,
    resolve_head_block,
    resolve_head_block_bitcoin,
    resolve_head_slot,
)
from analysis.funds.errors import CutoffResolutionError, EsploraError, NodeRpcError, SolanaRpcError


class _FakeChain:
    def __init__(self, timestamps: list[int]) -> None:
        self._timestamps = timestamps
        self.calls = 0

    def block_number(self) -> int:
        return len(self._timestamps) - 1

    def get_block_by_number(self, n: int) -> dict:
        self.calls += 1
        if not 0 <= n < len(self._timestamps):
            raise NodeRpcError(f"fake chain has no block {n}", code=None)
        return {"number": hex(n), "timestamp": hex(self._timestamps[n])}


def test_resolves_exact_boundary_block_monotonic():
    chain = _FakeChain([100, 200, 300, 400, 500])
    assert resolve_cutoff_height(chain, 350) == 2


def test_timestamp_equal_to_cutoff_is_inclusive():
    chain = _FakeChain([100, 200, 300, 400, 500])
    assert resolve_cutoff_height(chain, 300) == 2


def test_cutoff_equal_to_head_timestamp_resolves_to_head():
    chain = _FakeChain([100, 200, 300, 400, 500])
    assert resolve_cutoff_height(chain, 500) == 4


def test_cutoff_equal_to_genesis_timestamp_resolves_to_genesis():
    chain = _FakeChain([100, 200, 300])
    assert resolve_cutoff_height(chain, 100) == 0


def test_equal_consecutive_timestamps_resolves_to_highest_qualifying_block():
    chain = _FakeChain([100, 200, 200, 300])
    assert resolve_cutoff_height(chain, 200) == 2


def test_cutoff_before_genesis_fails_loud():
    chain = _FakeChain([100, 200, 300])
    with pytest.raises(CutoffResolutionError, match="before the genesis"):
        resolve_cutoff_height(chain, 50)


def test_cutoff_after_head_fails_loud():
    chain = _FakeChain([100, 200, 300])
    with pytest.raises(CutoffResolutionError, match="after the head"):
        resolve_cutoff_height(chain, 500)


class _FakeBitcoinNode:
    def __init__(self, timestamps: list[int]) -> None:
        self._timestamps = timestamps

    def tip_height(self) -> int:
        return len(self._timestamps) - 1

    def block_header(self, height: int) -> dict:
        if not 0 <= height < len(self._timestamps):
            raise EsploraError(f"fake esplora has no block {height}")
        return {"height": height, "timestamp": self._timestamps[height]}


def test_bitcoin_resolves_exact_boundary_block():
    chain = _FakeBitcoinNode([100, 200, 300, 400, 500])
    assert resolve_cutoff_height_bitcoin(chain, 350) == 2


def test_bitcoin_timestamp_equal_to_cutoff_is_inclusive():
    chain = _FakeBitcoinNode([100, 200, 300, 400, 500])
    assert resolve_cutoff_height_bitcoin(chain, 300) == 2


def test_bitcoin_cutoff_equal_to_tip_resolves_to_tip():
    chain = _FakeBitcoinNode([100, 200, 300, 400, 500])
    assert resolve_cutoff_height_bitcoin(chain, 500) == 4


def test_bitcoin_cutoff_before_genesis_fails_loud():
    chain = _FakeBitcoinNode([100, 200, 300])
    with pytest.raises(CutoffResolutionError, match="before the genesis"):
        resolve_cutoff_height_bitcoin(chain, 50)


def test_bitcoin_cutoff_after_tip_fails_loud():
    chain = _FakeBitcoinNode([100, 200, 300])
    with pytest.raises(CutoffResolutionError, match="after the head"):
        resolve_cutoff_height_bitcoin(chain, 500)


def test_bitcoin_head_block_returns_tip_height_and_timestamp():
    chain = _FakeBitcoinNode([100, 200, 300])
    assert resolve_head_block_bitcoin(chain) == (2, 300)


def test_head_block_returns_head_height_and_timestamp():
    chain = _FakeChain([100, 200, 300, 400])
    assert resolve_head_block(chain) == (3, 400)


def test_head_resolution_needs_no_timestamp_search():
    chain = _FakeChain([100, 200, 300, 400])
    resolve_head_block(chain)
    assert chain.calls == 1


_BACKENDS = [("bitcoin", _FakeBitcoinNode), ("ethereum", _FakeChain)]


def _healthy_chain(fake, head_age_seconds: int = 240):
    now = int(datetime.datetime.now(tz=datetime.UTC).timestamp())
    head_ts = now - head_age_seconds
    return fake([head_ts - 1200, head_ts - 600, head_ts]), head_ts


@pytest.mark.parametrize(("chain", "fake"), _BACKENDS)
def test_default_run_resolves_to_head_against_a_healthy_node(chain, fake):
    client, _ = _healthy_chain(fake)
    block, _date = resolve_cutoff(client, chain, None)
    assert block == 2


@pytest.mark.parametrize(("chain", "fake"), _BACKENDS)
def test_default_run_reports_the_heads_own_date_not_today(chain, fake):
    stale_ts = int(datetime.datetime.now(tz=datetime.UTC).timestamp()) - 3 * 86400
    client = fake([stale_ts - 600, stale_ts])
    _block, date = resolve_cutoff(client, chain, None)
    assert date == datetime.datetime.fromtimestamp(stale_ts, tz=datetime.UTC).date()
    assert date != datetime.datetime.now(tz=datetime.UTC).date()


@pytest.mark.parametrize(("chain", "fake"), _BACKENDS)
def test_explicit_as_of_still_searches_by_timestamp(chain, fake):
    def ts(iso: str) -> int:
        return int(datetime.datetime.fromisoformat(iso).timestamp())

    client = fake([
        ts("2020-01-01T00:00:00+00:00"),
        ts("2020-01-02T10:00:00+00:00"),
        ts("2020-01-05T00:00:00+00:00"),
    ])
    block, date = resolve_cutoff(client, chain, datetime.date(2020, 1, 2))
    assert block == 1
    assert date == datetime.date(2020, 1, 2)


@pytest.mark.parametrize(("chain", "fake"), _BACKENDS)
def test_explicit_as_of_past_a_lagging_node_still_fails_loud(chain, fake):
    client = fake([100, 200, 300])
    with pytest.raises(CutoffResolutionError, match="after the head"):
        resolve_cutoff(client, chain, datetime.date(2026, 6, 30))


class _FakeSolanaChain:
    def __init__(self, block_times: dict[int, int], *, head_slot: int | None = None) -> None:
        self._times = dict(block_times)
        self._slots = sorted(self._times)
        self._head = head_slot if head_slot is not None else self._slots[-1]
        self.block_time_calls: list[int] = []

    def get_first_available_block(self) -> int:
        return self._slots[0]

    def get_slot(self) -> int:
        return self._head

    def get_blocks(self, start: int, end: int) -> list[int]:
        return [s for s in self._slots if start <= s <= end]

    def get_block_time(self, slot: int) -> int:
        self.block_time_calls.append(slot)
        if slot not in self._times:
            raise SolanaRpcError(f"fake: slot {slot} was skipped (no block time)")
        return self._times[slot]


def test_solana_resolves_boundary_block_dense():
    chain = _FakeSolanaChain({10: 100, 11: 200, 12: 300, 13: 400})
    assert resolve_cutoff_slot(chain, 350) == 12


def test_solana_boundary_inclusive():
    chain = _FakeSolanaChain({10: 100, 11: 200, 12: 300, 13: 400})
    assert resolve_cutoff_slot(chain, 300) == 12


def test_solana_cutoff_in_gap_snaps_to_highest_real_block():
    chain = _FakeSolanaChain({10: 100, 20: 200, 30: 300})
    assert resolve_cutoff_slot(chain, 250) == 20
    assert all(s in (10, 20, 30) for s in chain.block_time_calls)


def test_solana_cutoff_at_head_resolves_head():
    chain = _FakeSolanaChain({10: 100, 20: 200, 30: 300})
    assert resolve_cutoff_slot(chain, 300) == 30


def test_solana_cutoff_before_first_available_fails_loud():
    chain = _FakeSolanaChain({10: 100, 20: 200, 30: 300})
    with pytest.raises(CutoffResolutionError, match="before the first available"):
        resolve_cutoff_slot(chain, 50)


def test_solana_cutoff_after_head_fails_loud():
    chain = _FakeSolanaChain({10: 100, 20: 200, 30: 300})
    with pytest.raises(CutoffResolutionError, match="after the head"):
        resolve_cutoff_slot(chain, 999)


def test_solana_head_slot_snaps_down_past_a_skipped_head():
    chain = _FakeSolanaChain({10: 100, 20: 200}, head_slot=25)
    assert resolve_head_slot(chain) == (20, 200)
    assert 25 not in chain.block_time_calls


def test_solana_head_slot_dense_returns_head_and_its_time():
    chain = _FakeSolanaChain({10: 100, 11: 200, 12: 300})
    assert resolve_head_slot(chain) == (12, 300)


def test_first_block_at_or_after_scans_multiple_windows_across_a_dead_zone():
    chain = _FakeSolanaChain({1: 10, 9: 90})
    assert _first_block_at_or_after(chain, 2, 9, window=2) == 9


def test_last_block_at_or_before_scans_multiple_windows_across_a_dead_zone():
    chain = _FakeSolanaChain({1: 10, 9: 90})
    assert _last_block_at_or_before(chain, 8, 1, window=2) == 1


def test_solana_default_run_resolves_to_head_slot_and_its_date():
    head_ts = int(datetime.datetime(2024, 6, 1, tzinfo=datetime.UTC).timestamp())
    chain = _FakeSolanaChain({10: head_ts - 1200, 20: head_ts - 600, 30: head_ts})
    slot, date = resolve_cutoff(chain, "solana", None)
    assert slot == 30
    assert date == datetime.datetime.fromtimestamp(head_ts, tz=datetime.UTC).date()


def test_solana_explicit_as_of_searches_by_block_time():
    def ts(iso: str) -> int:
        return int(datetime.datetime.fromisoformat(iso).timestamp())

    chain = _FakeSolanaChain({
        10: ts("2020-01-01T00:00:00+00:00"),
        20: ts("2020-01-02T10:00:00+00:00"),
        30: ts("2020-01-05T00:00:00+00:00"),
    })
    slot, date = resolve_cutoff(chain, "solana", datetime.date(2020, 1, 2))
    assert slot == 20
    assert date == datetime.date(2020, 1, 2)


def test_resolve_block_date_reads_that_blocks_own_timestamp() -> None:
    chain = _FakeChain([
        int(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC).timestamp()),
        int(datetime.datetime(2020, 1, 2, tzinfo=datetime.UTC).timestamp()),
        int(datetime.datetime(2020, 1, 3, tzinfo=datetime.UTC).timestamp()),
        int(datetime.datetime(2020, 1, 5, tzinfo=datetime.UTC).timestamp()),
    ])
    assert resolve_block_date(chain, 3) == datetime.date(2020, 1, 5)
    assert chain.calls == 1


def test_resolve_block_date_genesis_returns_genesis_date() -> None:
    chain = _FakeChain([int(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC).timestamp())])
    assert resolve_block_date(chain, 0) == datetime.date(2020, 1, 1)


def test_resolve_block_date_nonexistent_propagates_node_error() -> None:
    chain = _FakeChain([100, 200, 300])
    with pytest.raises(NodeRpcError):
        resolve_block_date(chain, 999)


def test_resolve_block_date_bitcoin_reads_that_blocks_own_timestamp() -> None:
    chain = _FakeBitcoinNode([
        int(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC).timestamp()),
        int(datetime.datetime(2020, 1, 2, 12, 0, 0, tzinfo=datetime.UTC).timestamp()),
    ])
    assert resolve_block_date_bitcoin(chain, 1) == datetime.date(2020, 1, 2)


def test_resolve_block_date_bitcoin_nonexistent_propagates_esplora_error() -> None:
    chain = _FakeBitcoinNode([100, 200, 300])
    with pytest.raises(EsploraError):
        resolve_block_date_bitcoin(chain, 999)


def test_resolve_block_date_solana_reads_that_slots_own_block_time() -> None:
    chain = _FakeSolanaChain({
        10: int(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC).timestamp()),
        20: int(datetime.datetime(2020, 1, 2, 12, 0, 0, tzinfo=datetime.UTC).timestamp()),
    })
    assert resolve_block_date_solana(chain, 20) == datetime.date(2020, 1, 2)


def test_resolve_block_date_solana_skipped_slot_fails_loud() -> None:
    chain = _FakeSolanaChain({10: 100, 20: 200})
    with pytest.raises(SolanaRpcError):
        resolve_block_date_solana(chain, 15)


@pytest.mark.parametrize(("chain", "fake"), _BACKENDS)
def test_resolve_cutoff_block_returns_named_block_and_its_date(chain, fake) -> None:
    chain_client = fake([
        int(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC).timestamp()),
        int(datetime.datetime(2020, 1, 2, 12, 0, 0, tzinfo=datetime.UTC).timestamp()),
    ])
    block, date = resolve_cutoff_block(chain_client, chain, 1)
    assert block == 1
    assert date == datetime.date(2020, 1, 2)


def test_resolve_cutoff_block_solana_returns_named_slot_and_its_date() -> None:
    chain = _FakeSolanaChain({
        20: int(datetime.datetime(2020, 1, 2, 12, 0, 0, tzinfo=datetime.UTC).timestamp()),
    })
    slot, date = resolve_cutoff_block(chain, "solana", 20)
    assert slot == 20
    assert date == datetime.date(2020, 1, 2)


def test_resolve_cutoff_block_cardano_returns_block_id_and_date() -> None:
    class _FakeCardano:
        def resolve_block_date(self, slot_no: int) -> tuple[int, datetime.date]:
            return 777, datetime.date(2024, 6, 2)

    block_id, date = resolve_cutoff_block(_FakeCardano(), "cardano", 195_380_806)
    assert block_id == 777
    assert date == datetime.date(2024, 6, 2)
