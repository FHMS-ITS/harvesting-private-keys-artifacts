from __future__ import annotations

import logging

import pytest

from analysis.analyze import temporal


def test_bitcoin_reads_unix_time_and_block_height() -> None:
    assert temporal.signature_temporal(
        "bitcoin", {"t": "1727465875", "blk": "863113", "tx": "ab", "sp": "0", "ht": "0"}
    ) == (1727465875, 863113)


def test_eth_has_block_height_but_no_time() -> None:
    assert temporal.signature_temporal("eth-mainnet", {"blk": "9522739", "id": "de"}) == (
        None,
        9522739,
    )
    assert temporal.signature_temporal("eth-gnosis", {"blk": "10", "id": "de"}) == (None, 10)


def test_solana_slot_is_height_and_t_is_never_a_timestamp() -> None:
    assert temporal.signature_temporal("solana", {"t": "deadbeef" * 8, "s": "250000000"}) == (
        None,
        250000000,
    )


def test_cardano_derives_the_slot_from_its_timestamp() -> None:
    bt, bh = temporal.signature_temporal("cardano", {"ts": "1507032931", "txid": "ab"})
    assert bt == 1507032931
    assert bh == (1507032931 - 1506203091) // 20 == 41492
    bt2, bh2 = temporal.signature_temporal("cardano", {"ts": "1596059100"})
    assert (bt2, bh2) == (1596059100, 4492800 + 9)


def test_dnssec_has_no_temporal_metadata() -> None:
    assert temporal.signature_temporal("dnssec", {}) == (None, None)
    assert temporal.signature_temporal("dnssec", None) == (None, None)


def test_absent_key_is_none_present_but_nonnumeric_fails_loud() -> None:
    assert temporal.signature_temporal("bitcoin", {"blk": "863113"}) == (None, 863113)
    with pytest.raises(temporal.TemporalError, match="not an integer"):
        temporal.signature_temporal("bitcoin", {"t": "1727465875", "blk": "not-a-number"})


def test_pooled_sentinel_degrades_quietly(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="analysis.analyze.temporal"):
        assert temporal.signature_temporal("@pooled", None) == (None, None)
    assert not caplog.records, f"@pooled must not warn: {[r.getMessage() for r in caplog.records]}"


def test_unspecced_source_warns_once_but_never_guesses(caplog) -> None:
    temporal._warned_missing_temporal_spec.discard("unregistered-chain")
    with caplog.at_level(logging.WARNING, logger="analysis.analyze.temporal"):
        assert temporal.signature_temporal("unregistered-chain", {"blk": "5"}) == (None, None)
        assert temporal.signature_temporal("unregistered-chain", {"blk": "6"}) == (None, None)
    hits = [r for r in caplog.records if "unregistered-chain" in r.getMessage()]
    assert len(hits) == 1, "expected exactly one dedup'd warning per unspecced source"
    assert hits[0].levelno == logging.WARNING
