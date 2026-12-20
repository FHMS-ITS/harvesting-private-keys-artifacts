import datetime
import logging
from decimal import Decimal

import psycopg
import pytest

from analysis.funds import addresses, report
from analysis.funds.__main__ import _cutoff_epoch, main
from analysis.funds.cardano import Capabilities
from analysis.funds.emit import render_summary
from analysis.funds.errors import NodeRpcError, ReconciliationError
from analysis.funds.measures import Measures
from analysis.funds.ord import RuneHolding
from analysis.funds.report import (
    RecoveredKey,
    Report,
    WalletRow,
    _PriceCache,
    _ProgressLog,
    gather_key,
    population_for_chain,
    recovered_keys,
    report_chain,
)
from analysis.writeback.tests import _crypto

_CUTOFF_DATE = datetime.date(2026, 6, 30)
_CUTOFF_BLOCK = 22_000_000
_TOKEN = "0x" + "ab" * 20


def _seed_key(
    conn: psycopg.Connection,
    pubkey: bytes,
    *,
    curve: int = 1,
    algo: int = 1,
    recovered: bool = True,
    source: str = "ethereum",
) -> int:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES (%s, %s, %s) RETURNING key_id",
            (pubkey, curve, algo),
        )
        key_id = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO bn.keys (pubkey, source, curve, algo, recovered_private_key) "
            "VALUES (%s, %s, %s, %s, %s)",
            (pubkey, source, curve, algo, b"\x11" * 32 if recovered else None),
        )
    conn.commit()
    return key_id


def _pubkeys(*seeds: int) -> list[bytes]:
    return [_crypto.pubkey_sec1(_crypto.gen_privkey(_crypto.seeded_rng(s))) for s in seeds]


def _xonly(seed: int) -> bytes:
    return _pubkeys(seed)[0][1:]


def _evm_addr(pubkey: bytes) -> str:
    return addresses.addresses_for_chain(pubkey, "secp256k1", "ecdsa", "ethereum")[None]


class _FakeErigon:
    def __init__(self, wallets: dict, tokens: dict) -> None:
        self.wallets = wallets
        self.tokens = tokens
        self.native_calls: list[str] = []
        self.discover_calls: list[tuple[str, int, int]] = []

    def _w(self, address: str) -> dict:
        return self.wallets.get(address, {})

    def get_transaction_count(self, address: str, block: int) -> int:
        w = self._w(address)
        if "nonce_by_block" in w:
            return w["nonce_by_block"][block]
        return w.get("nonce", 0)

    def get_balance(self, address: str, block: int) -> int:
        w = self._w(address)
        if "balance_by_block" in w:
            return w["balance_by_block"][block]
        return w.get("balance", 0)

    def discover_token_contracts(self, address: str, from_block: int, to_block: int) -> set:
        self.discover_calls.append((address, from_block, to_block))
        if from_block > 0:
            return set(self._w(address).get("window_tokens", set()))
        return set(self._w(address).get("token_balances", {}))

    def native_measures(
        self, address: str, block: int, *, trace_namespace_override=None
    ) -> Measures:
        return self._w(address)["native"]

    def native_measures_with_series(
        self, address: str, block: int, *, trace_namespace_override=None
    ):
        self.native_calls.append(address)
        w = self._w(address)
        native = w["native"]
        if isinstance(native, Exception):
            raise native
        return native, w.get("series", [])

    def balance_of_or_reverted(self, contract: str, address: str, block: int) -> int | None:
        v = self._w(address).get("token_balances", {}).get(contract)
        if isinstance(v, Exception):
            raise v
        return v

    def token_decimals(self, contract: str, block: int) -> int:
        d = self.tokens[contract]["decimals"]
        if isinstance(d, Exception):
            raise d
        return d

    def token_symbol(self, contract: str, block: int) -> str:
        s = self.tokens[contract]["symbol"]
        if isinstance(s, Exception):
            raise s
        return s


class _FakeCoinGecko:
    def __init__(self, rates: dict, token_ids: dict, rune_ids: dict | None = None) -> None:
        self._rates = rates
        self._token_ids = token_ids
        self._rune_ids = rune_ids or {}

    def price(self, cutoff_date, coin_id):
        return self._rates[coin_id]

    def token_coin_id(self, chain, contract):
        return self._token_ids.get(contract)

    def rune_coin_id(self, rune_id, spaced_name):
        return self._rune_ids.get(rune_id)

    def cache_hash(self) -> str:
        return "fake-cache-hash"


def test_recovered_keys_includes_ecdsa_and_schnorr(conn: psycopg.Connection) -> None:
    pub_ecdsa, pub_unrec = _pubkeys(1, 2)
    q_schnorr = _xonly(3)
    k_ecdsa = _seed_key(conn, pub_ecdsa, algo=1, recovered=True)
    _seed_key(conn, pub_unrec, algo=1, recovered=False)
    k_schnorr = _seed_key(conn, q_schnorr, algo=2, recovered=True)

    by_id = {k.key_id: k for k in recovered_keys(conn)}

    assert set(by_id) == {k_ecdsa, k_schnorr}
    assert by_id[k_ecdsa].algo == "ecdsa"
    assert by_id[k_schnorr].algo == "schnorr"
    assert by_id[k_ecdsa].curve == "secp256k1"
    assert by_id[k_schnorr].curve == "secp256k1"


def test_recovered_keys_includes_ed25519_with_curve(conn: psycopg.Connection) -> None:
    pub_secp = _pubkeys(10)[0]
    pub_ed = bytes([0xED]) + b"\x07" * 31
    pub_ed_unrec = bytes([0xED]) + b"\x08" * 31
    k_secp = _seed_key(conn, pub_secp, curve=1, algo=1, recovered=True)
    k_ed = _seed_key(conn, pub_ed, curve=8, algo=3, recovered=True)
    _seed_key(conn, pub_ed_unrec, curve=8, algo=3, recovered=False)

    by_id = {k.key_id: k for k in recovered_keys(conn)}

    assert set(by_id) == {k_secp, k_ed}
    assert by_id[k_secp].curve == "secp256k1"
    assert by_id[k_ed].curve == "edwards25519"
    assert by_id[k_ed].algo == "eddsa"


def test_evm_active_key_emits_native_and_token(conn: psycopg.Connection) -> None:
    pub_active, pub_inactive = _pubkeys(10, 11)
    k_active = _seed_key(conn, pub_active, recovered=True)
    _seed_key(conn, pub_inactive, recovered=True)
    addr = _evm_addr(pub_active)

    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce": 3,
                "native": Measures(3 * 10**18, 5 * 10**18, 4 * 10**18),
                "token_balances": {_TOKEN: 1000 * 10**6},
            }
        },
        tokens={_TOKEN: {"decimals": 6, "symbol": "USDC"}},
    )
    coingecko = _FakeCoinGecko(
        rates={"ethereum": Decimal(2000), "tk": Decimal(1)}, token_ids={_TOKEN: "tk"}
    )

    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
        price_tokens=True,
    )

    assert result.n_recovered_keys == 2
    assert {r.key_id for r in result.rows} == {k_active}
    native = next(r for r in result.rows if r.asset_kind == "native")
    token = next(r for r in result.rows if r.asset_id == _TOKEN)
    assert native.symbol == "eth" and native.decimals == 18
    assert native.balance_base == 3 * 10**18
    assert native.usd_balance == Decimal(6000)
    assert native.usd_max == Decimal(8000)
    assert token.symbol == "USDC" and token.decimals == 6
    assert token.usd_balance == Decimal(1000)
    assert token.balance_base == token.volume_base == token.max_base == 1000 * 10**6
    assert token.measures_complete is False


def test_evm_held_token_reports_balance_as_lower_bounds(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(22)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: 250 * 10**18})},
        tokens={_TOKEN: {"decimals": 18, "symbol": "WBNB"}},
    )
    coingecko = _FakeCoinGecko(
        rates={"ethereum": Decimal(2000), "tk": Decimal(1)}, token_ids={_TOKEN: "tk"}
    )

    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
        price_tokens=True,
    )

    token = next(r for r in result.rows if r.asset_id == _TOKEN)
    assert token.symbol == "WBNB"
    assert token.balance_base == 250 * 10**18
    assert token.volume_base == 250 * 10**18 and token.max_base == 250 * 10**18
    assert token.measures_complete is False


def _active_wallet(token_balances: dict) -> dict:
    return {"nonce": 1, "native": Measures(0, 0, 0), "token_balances": token_balances}


def test_evm_zero_balance_token_is_dropped(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(23)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: 0})},
        tokens={_TOKEN: {"decimals": 18, "symbol": "WBNB"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})
    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )
    assert [r.asset_kind for r in result.rows] == ["native"]


def test_evm_token_balanceof_revert_is_skipped(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(24)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: None})},
        tokens={_TOKEN: {"decimals": 18, "symbol": "WBNB"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})
    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )
    assert [r.asset_kind for r in result.rows] == ["native"]


def test_evm_token_metadata_revert_is_skipped(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(25)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: 5})},
        tokens={_TOKEN: {"decimals": NodeRpcError("execution reverted", code=3), "symbol": "X"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={_TOKEN: None})
    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )
    assert [r.asset_kind for r in result.rows] == ["native"]


def test_evm_token_balanceof_transport_error_is_skipped(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(26)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: NodeRpcError("empty 0x / transport", code=None)})},
        tokens={_TOKEN: {"decimals": 18, "symbol": "X"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})
    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )
    assert [r.asset_kind for r in result.rows] == ["native"]


def test_evm_token_arbitrary_error_is_skipped(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(28)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: 5})},
        tokens={_TOKEN: {"decimals": 18, "symbol": ValueError("malformed token response")}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})
    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )
    assert [r.asset_kind for r in result.rows] == ["native"]


def test_evm_native_error_still_aborts(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(29)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: {"nonce": 1, "native": NodeRpcError("erigon down", code=None)}},
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})
    with pytest.raises(NodeRpcError):
        report_chain(
            conn,
            "ethereum",
            client=erigon,
            coingecko=coingecko,
            cutoff_block=100,
            cutoff_date=_CUTOFF_DATE,
        )


def test_evm_unpriced_token_has_null_usd(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(20)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce": 1,
                "native": Measures(0, 0, 0),
                "token_balances": {_TOKEN: 5},
            }
        },
        tokens={_TOKEN: {"decimals": 0, "symbol": "MEME"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={_TOKEN: None})

    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
        price_tokens=True,
    )

    token = next(r for r in result.rows if r.asset_id == _TOKEN)
    assert token.usd_rate is None
    assert token.usd_balance is None


def test_token_priced_via_coingecko_platform_id(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(40)
    _seed_key(conn, pub, source="polygon", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce": 1,
                "native": Measures(0, 0, 0),
                "token_balances": {_TOKEN: 100},
            }
        },
        tokens={_TOKEN: {"decimals": 0, "symbol": "TOK"}},
    )
    seen_platforms: list[str] = []

    class _RecordingCoinGecko:
        def price(self, cutoff_date, coin_id):
            return Decimal(2)

        def token_coin_id(self, platform, contract):
            seen_platforms.append(platform)
            return "tok" if platform == "polygon-pos" else None

    result = report_chain(
        conn,
        "polygon",
        client=erigon,
        coingecko=_RecordingCoinGecko(),
        cutoff_block=1,
        cutoff_date=_CUTOFF_DATE,
        price_tokens=True,
    )

    token = next(r for r in result.rows if r.asset_id == _TOKEN)
    assert seen_platforms == ["polygon-pos"]
    assert token.usd_rate == Decimal(2)


def test_price_tokens_off_by_default_makes_no_coingecko_token_call(
    conn: psycopg.Connection,
) -> None:
    (pub,) = _pubkeys(41)
    _seed_key(conn, pub, recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={addr: _active_wallet({_TOKEN: 100})},
        tokens={_TOKEN: {"decimals": 6, "symbol": "USDC"}},
    )

    class _RecordingCoinGecko:
        def __init__(self) -> None:
            self.token_coin_id_calls = 0
            self.token_price_calls = 0

        def price(self, cutoff_date, coin_id):
            if coin_id == "tk":
                self.token_price_calls += 1
                return Decimal(1)
            return Decimal(2000)

        def token_coin_id(self, platform, contract):
            self.token_coin_id_calls += 1
            return "tk"

    coingecko = _RecordingCoinGecko()

    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )

    token = next(r for r in result.rows if r.asset_id == _TOKEN)
    assert token.usd_rate is None and token.usd_balance is None
    assert coingecko.token_coin_id_calls == 0
    assert coingecko.token_price_calls == 0
    native = next(r for r in result.rows if r.asset_kind == "native")
    assert native.usd_rate == Decimal(2000)


def test_bitcoin_emits_only_active_address_types(conn: psycopg.Connection, monkeypatch) -> None:
    (pub,) = _pubkeys(30)
    k = _seed_key(conn, pub, source="bitcoin", recovered=True)
    scripts = addresses.bitcoin_script_pubkeys(pub)
    active_script = scripts["p2wpkh"]

    def fake_reconstruct(client, script_pubkey, cutoff_height):
        if script_pubkey == active_script:
            return (Measures(50_000_000, 120_000_000, 90_000_000), [])
        return None

    monkeypatch.setattr(report, "reconstruct_measures_with_series", fake_reconstruct)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})

    result = report_chain(
        conn,
        "bitcoin",
        client=None,
        coingecko=coingecko,
        cutoff_block=800_000,
        cutoff_date=_CUTOFF_DATE,
    )

    assert len(result.rows) == 1
    row = result.rows[0]
    assert row.key_id == k
    assert row.address_type == "p2wpkh" and row.symbol == "btc" and row.decimals == 8
    assert row.balance_base == 50_000_000
    assert row.usd_balance == Decimal(30000)


def test_bitcoin_schnorr_emits_taproot_wallet(conn: psycopg.Connection, monkeypatch) -> None:
    q = _xonly(50)
    k = _seed_key(conn, q, algo=2, source="bitcoin", recovered=True)
    expected_address, expected_script = addresses.taproot_from_output_key(q)

    def fake_reconstruct(client, script_pubkey, cutoff_height):
        if script_pubkey == expected_script:
            return (Measures(70_000_000, 70_000_000, 70_000_000), [])
        return None

    monkeypatch.setattr(report, "reconstruct_measures_with_series", fake_reconstruct)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})

    result = report_chain(
        conn,
        "bitcoin",
        client=None,
        coingecko=coingecko,
        cutoff_block=800_000,
        cutoff_date=_CUTOFF_DATE,
    )

    assert len(result.rows) == 1
    row = result.rows[0]
    assert row.key_id == k
    assert row.address_type == "p2tr"
    assert row.address == expected_address
    assert row.balance_base == 70_000_000
    assert row.usd_balance == Decimal(42000)


def test_taproot_from_output_key_matches_p2tr_encoder() -> None:
    (pub,) = _pubkeys(70)
    output_key_x = addresses.bitcoin_script_pubkeys(pub)["p2tr"][2:]
    address, script = addresses.taproot_from_output_key(output_key_x)
    assert address == addresses.bitcoin_addresses(pub)["p2tr"]
    assert script == addresses.bitcoin_script_pubkeys(pub)["p2tr"]


def test_report_chain_excludes_ed25519_keys_by_curve_family(
    conn: psycopg.Connection, monkeypatch
) -> None:
    (secp_pub,) = _pubkeys(41)
    ed_pub = bytes([0xED]) + b"\x11" * 31
    k_secp = _seed_key(conn, secp_pub, curve=1, algo=1, source="bitcoin", recovered=True)
    k_ed = _seed_key(conn, ed_pub, curve=8, algo=3, source="solana", recovered=True)
    assert k_secp != k_ed

    monkeypatch.setattr(report, "reconstruct_measures_with_series", lambda *a, **k: None)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})

    btc = report_chain(
        conn,
        "bitcoin",
        client=None,
        coingecko=coingecko,
        cutoff_block=800_000,
        cutoff_date=_CUTOFF_DATE,
    )
    assert btc.n_recovered_keys == 1
    assert all(r.key_id != k_ed for r in btc.rows)

    eth = report_chain(
        conn,
        "ethereum",
        client=_FakeErigon(wallets={}, tokens={}),
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_CUTOFF_DATE,
    )
    assert eth.n_recovered_keys == 1
    assert all(r.key_id != k_ed for r in eth.rows)


def test_taproot_from_output_key_rejects_wrong_length() -> None:
    with pytest.raises(addresses.AddressDerivationError, match="32 x-only bytes"):
        addresses.taproot_from_output_key(b"\x00" * 31)


def test_evm_excludes_schnorr_keys(conn: psycopg.Connection) -> None:
    (pub_ecdsa,) = _pubkeys(60)
    q_schnorr = _xonly(61)
    k_ecdsa = _seed_key(conn, pub_ecdsa, algo=1, source="ethereum", recovered=True)
    _seed_key(conn, q_schnorr, algo=2, source="bitcoin", recovered=True)
    addr = _evm_addr(pub_ecdsa)
    erigon = _FakeErigon(
        wallets={addr: {"nonce": 1, "native": Measures(10**18, 10**18, 10**18)}},
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={})

    result = report_chain(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_CUTOFF_DATE,
    )

    assert result.n_recovered_keys == 1
    assert {r.key_id for r in result.rows} == {k_ecdsa}


def test_unknown_chain_fails_loud(conn: psycopg.Connection) -> None:
    with pytest.raises(ValueError, match="unknown chain"):
        report_chain(
            conn, "dogecoin", client=None, coingecko=None, cutoff_block=1, cutoff_date=_CUTOFF_DATE
        )


def _row(**kw) -> WalletRow:
    base = {
        "key_id": 1,
        "chain": "ethereum",
        "address": "0xabc",
        "address_type": None,
        "symbol": "eth",
        "asset_kind": "native",
        "asset_id": None,
        "decimals": 18,
        "balance_base": 3 * 10**18,
        "volume_base": 5 * 10**18,
        "max_base": 4 * 10**18,
        "usd_rate": Decimal(2000),
    }
    base.update(kw)
    return WalletRow(**base)


def test_summary_reports_totals_and_unpriced(tmp_path) -> None:
    priced = _row()
    unpriced = _row(key_id=2, asset_kind="erc20", asset_id=_TOKEN, usd_rate=None)
    rep = Report(
        "ethereum", _CUTOFF_DATE, _CUTOFF_BLOCK, n_recovered_keys=5, rows=[priced, unpriced]
    )

    text = render_summary(rep)

    assert "2 active wallets across 5 recovered keys" in text
    assert "$6,000.00" in text
    assert "1 unpriced wallet" in text


def test_cli_parser_has_sqlite_and_rebuild_and_no_out() -> None:
    from analysis.funds.__main__ import build_parser

    args = build_parser().parse_args([
        "bitcoin",
        "--sqlite",
        "/tmp/x.sqlite",
        "--rebuild",
        "--figures-dir",
        "/tmp/figs",
        "--tail-share",
        "0.95",
    ])
    assert args.sqlite == "/tmp/x.sqlite" and args.rebuild is True
    assert args.figures_dir == "/tmp/figs" and args.tail_share == 0.95
    default = build_parser().parse_args(["bitcoin"])
    assert default.sqlite is None and default.rebuild is False
    assert default.figures_dir is None and default.tail_share == 0.99
    with pytest.raises(SystemExit):
        build_parser().parse_args(["bitcoin", "--out", "x.jsonl"])


def test_cli_accepts_solana_chain_and_rpc_url() -> None:
    from analysis.funds.__main__ import build_parser

    args = build_parser().parse_args(["solana", "--solana-rpc-url", "http://node:8899"])
    assert args.chain == "solana" and args.solana_rpc_url == "http://node:8899"


def test_cli_accepts_cardano_chain_and_dbsync_url() -> None:
    from analysis.funds.__main__ import build_parser

    args = build_parser().parse_args(["cardano", "--cardano-dbsync-url", "postgresql://x/dbsync"])
    assert args.chain == "cardano" and args.cardano_dbsync_url == "postgresql://x/dbsync"


def test_cli_accepts_solana_snapshot_flag() -> None:
    from analysis.funds.__main__ import build_parser

    args = build_parser().parse_args([
        "solana",
        "--solana-snapshot",
        "/tmp/solana-balances-5.sqlite",
    ])
    assert args.chain == "solana" and args.solana_snapshot == "/tmp/solana-balances-5.sqlite"


def test_cli_accepts_cutoff_block_pin() -> None:
    from analysis.funds.__main__ import build_parser

    args = build_parser().parse_args(["bitcoin", "--cutoff-block", "800000"])
    assert args.cutoff_block == 800_000 and args.as_of is None

    args_cardano = build_parser().parse_args(["cardano", "--cutoff-block", "195380806"])
    assert args_cardano.cutoff_block == 195_380_806


def test_cli_rejects_cutoff_block_with_as_of() -> None:
    from analysis.funds.__main__ import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["bitcoin", "--cutoff-block", "800000", "--as-of", "2026-06-30"])


def test_cli_rejects_cutoff_block_with_solana_snapshot() -> None:
    from analysis.funds.__main__ import main

    with pytest.raises(SystemExit, match="cutoff-block is not supported with --solana-snapshot"):
        main([
            "solana",
            "--pg-url",
            "postgresql://x",
            "--solana-snapshot",
            "/tmp/solana-balances-5.sqlite",
            "--cutoff-block",
            "250000000",
        ])


def test_solana_caveat_surfaces_current_only_and_quantified_skip() -> None:
    from analysis.funds.emit import render_solana_caveat

    text = render_solana_caveat(
        250_000_000, "2026-08-13", skipped_count=2, skipped_lamports=3_000_000_000
    )
    assert "CURRENT balance only" in text and "slot 250000000" in text
    assert "3.000000000 SOL" in text
    assert "2 non-System-owned" in text

    none_skipped = render_solana_caveat(1, "2026-08-13", skipped_count=0, skipped_lamports=0)
    assert "No non-System-owned accounts were excluded" in none_skipped


def test_cardano_caveat_surfaces_reconcile_weakness_and_byron_exclusion() -> None:
    from analysis.funds.emit import render_cardano_caveat

    text = render_cardano_caveat()
    assert "Byron" in text
    assert "within" in text.lower() and "cardano-node" in text


def test_cli_rejects_tail_share_out_of_range() -> None:
    with pytest.raises(SystemExit, match="tail-share"):
        main(["bitcoin", "--pg-url", "postgresql://x", "--tail-share", "2"])


def test_cli_rejects_blank_pg_url() -> None:
    with pytest.raises(SystemExit, match="blank"):
        main(["ethereum", "--pg-url", ""])


def test_cli_rejects_future_as_of() -> None:
    future = (
        datetime.datetime.now(tz=datetime.UTC).date() + datetime.timedelta(days=5)
    ).isoformat()
    with pytest.raises(SystemExit, match="in the future"):
        main(["ethereum", "--pg-url", "postgresql://x", "--as-of", future])


def test_cli_rejects_as_of_with_solana_snapshot(tmp_path) -> None:
    from analysis.funds.tests.test_solana_snapshot import _SYSTEM, _make_artifact

    artifact = _make_artifact(
        tmp_path, {"x": (1, _SYSTEM)}, slot=250_000_000, as_of_date="2026-08-13"
    )
    with pytest.raises(SystemExit, match="as-of is not supported"):
        main([
            "solana",
            "--pg-url",
            "postgresql://x",
            "--solana-snapshot",
            str(artifact),
            "--as-of",
            "2026-01-01",
        ])


def test_cutoff_epoch_is_end_of_the_requested_day() -> None:
    past = _cutoff_epoch(datetime.date(2020, 1, 1))
    assert past == int(datetime.datetime(2020, 1, 1, 23, 59, 59, tzinfo=datetime.UTC).timestamp())
    today = datetime.datetime.now(tz=datetime.UTC).date()
    assert _cutoff_epoch(today) == int(
        datetime.datetime(
            today.year, today.month, today.day, 23, 59, 59, tzinfo=datetime.UTC
        ).timestamp()
    )


def _report(**kw) -> Report:
    base = {
        "chain": "ethereum",
        "cutoff_date": _CUTOFF_DATE,
        "cutoff_block": _CUTOFF_BLOCK,
        "n_recovered_keys": 1,
        "rows": [_row()],
    }
    base.update(kw)
    return Report(**base)


def test_report_carries_the_cutoff_block(conn: psycopg.Connection) -> None:
    (pub,) = _pubkeys(30)
    _seed_key(conn, pub, recovered=True)
    result = report_chain(
        conn,
        "ethereum",
        client=_FakeErigon(wallets={}, tokens={}),
        coingecko=_FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={}),
        cutoff_block=_CUTOFF_BLOCK,
        cutoff_date=_CUTOFF_DATE,
    )
    assert result.cutoff_block == _CUTOFF_BLOCK


def test_summary_names_the_cutoff_block(tmp_path) -> None:
    text = render_summary(_report())
    assert "22000000" in text or "22,000,000" in text


def test_progress_logs_on_the_interval_not_every_key():
    ticks = iter([0.0, 1.0, 2.0, 30.0])
    progress = _ProgressLog("bitcoin", 3, interval_seconds=10.0, clock=lambda: next(ticks))

    assert progress.key_done(wallets=0) is False
    assert progress.key_done(wallets=1) is False
    assert progress.key_done(wallets=2) is True


def test_progress_always_logs_the_final_key():
    ticks = iter([0.0, 0.1, 0.2])
    progress = _ProgressLog("bitcoin", 2, interval_seconds=10.0, clock=lambda: next(ticks))

    assert progress.key_done(wallets=0) is False
    assert progress.key_done(wallets=0) is True


def test_progress_line_names_the_counts(caplog):
    ticks = iter([0.0, 30.0])
    progress = _ProgressLog("bitcoin", 10, interval_seconds=10.0, clock=lambda: next(ticks))
    with caplog.at_level(logging.INFO, logger="analysis.funds.report"):
        progress.key_done(wallets=7)
    text = caplog.text
    assert "1/10" in text
    assert "7 active wallets" in text
    assert "bitcoin" in text


def test_report_chain_logs_progress(conn: psycopg.Connection, caplog) -> None:
    (pub,) = _pubkeys(40)
    _seed_key(conn, pub, recovered=True)
    with caplog.at_level(logging.INFO, logger="analysis.funds.report"):
        report_chain(
            conn,
            "ethereum",
            client=_FakeErigon(wallets={}, tokens={}),
            coingecko=_FakeCoinGecko(rates={"ethereum": Decimal(2000)}, token_ids={}),
            cutoff_block=_CUTOFF_BLOCK,
            cutoff_date=_CUTOFF_DATE,
        )
    assert "1/1" in caplog.text


_ED_SLOT = 250_000_000


def _ed_pubkey(marker: int) -> bytes:
    return bytes([0xED, marker]) + b"\x07" * 30


class _FakeSolana:
    def __init__(self, wallets: dict) -> None:
        self.wallets = wallets
        self.balance_calls: list[str] = []

    def _w(self, address: str) -> dict:
        return self.wallets.get(address, {})

    def has_signature(self, address: str) -> bool:
        return self._w(address).get("active", False)

    def get_balance(self, address: str) -> int:
        self.balance_calls.append(address)
        return self._w(address).get("balance", 0)

    def native_measures_with_series(self, address: str, cutoff_slot: int):
        w = self._w(address)
        return w["native"], w.get("series", [])


_SOL_SYSTEM = "11111111111111111111111111111111"
_SOL_STAKE = "Stake11111111111111111111111111111111111111"


class _FakeSolanaSnapshot:
    def __init__(self, balances: dict, *, slot: int = 111, date: datetime.date | None = None):
        self._balances = balances
        self._slot = slot
        self._date = date or datetime.date(2026, 8, 13)

    def current_lamports(self, address: str) -> int | None:
        entry = self._balances.get(address)
        return None if entry is None else entry[0]

    def owner(self, address: str) -> str | None:
        entry = self._balances.get(address)
        return None if entry is None else entry[1]

    def as_of(self) -> tuple[int, datetime.date]:
        return self._slot, self._date


def test_population_for_chain_solana_is_every_ed25519_key(conn: psycopg.Connection) -> None:
    secp_pub = _pubkeys(70)[0]
    ed_solana, ed_cardano = _ed_pubkey(1), _ed_pubkey(2)
    _seed_key(conn, secp_pub, curve=1, algo=1, source="ethereum", recovered=True)
    k_sol = _seed_key(conn, ed_solana, curve=8, algo=3, source="solana", recovered=True)
    k_car = _seed_key(conn, ed_cardano, curve=8, algo=3, source="cardano", recovered=True)

    pop = population_for_chain(recovered_keys(conn), "solana")

    assert {k.key_id for k in pop} == {k_sol, k_car}
    assert all(k.curve == "edwards25519" for k in pop)


def test_gather_key_solana_active_emits_native_sol_row_and_series(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(3)
    key = RecoveredKey(key_id=1, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    address = addresses.solana_address(ed_pub)
    d1, d2 = datetime.date(2024, 1, 1), datetime.date(2024, 1, 2)
    client = _FakeSolana({
        address: {
            "active": True,
            "native": Measures(3 * 10**9, 9 * 10**9, 5 * 10**9),
            "series": [(d1, 3 * 10**9), (d2, 3 * 10**9)],
        }
    })
    prices = _PriceCache(_FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={}), "solana", d2)

    bundles = gather_key(key, "solana", client=client, cutoff_block=_ED_SLOT, prices=prices)

    assert len(bundles) == 1
    row, series = bundles[0]
    assert row.chain == "solana" and row.symbol == "sol" and row.decimals == 9
    assert row.asset_kind == "native" and row.address_type is None and row.address == address
    assert row.balance_base == 3 * 10**9 and row.max_base == 5 * 10**9
    assert row.usd_rate == Decimal(150)
    assert series == [(d1, 3 * 10**9), (d2, 3 * 10**9)]


def test_gather_key_solana_inactive_emits_nothing(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(4)
    key = RecoveredKey(key_id=2, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeSolana({})
    prices = _PriceCache(
        _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={}),
        "solana",
        datetime.date(2024, 1, 2),
    )

    assert gather_key(key, "solana", client=client, cutoff_block=_ED_SLOT, prices=prices) == []


def test_gather_key_solana_funded_but_unsigned_still_measured(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(5)
    key = RecoveredKey(key_id=3, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    address = addresses.solana_address(ed_pub)
    client = _FakeSolana({
        address: {"active": False, "balance": 7, "native": Measures(7, 7, 7), "series": []}
    })
    prices = _PriceCache(
        _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={}),
        "solana",
        datetime.date(2024, 1, 2),
    )

    bundles = gather_key(key, "solana", client=client, cutoff_block=_ED_SLOT, prices=prices)

    assert len(bundles) == 1 and bundles[0][0].balance_base == 7
    assert client.balance_calls == [address]


def _sol_prices() -> _PriceCache:
    return _PriceCache(
        _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={}),
        "solana",
        datetime.date(2026, 8, 13),
    )


def test_gather_key_solana_snapshot_present_system_owned_emits_current_balance(
    conn: psycopg.Connection,
) -> None:
    ed_pub = _ed_pubkey(6)
    key = RecoveredKey(key_id=10, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    address = addresses.solana_address(ed_pub)
    snap = _FakeSolanaSnapshot({address: (4_000_000_000, _SOL_SYSTEM)})

    bundles = gather_key(key, "solana", client=snap, cutoff_block=_ED_SLOT, prices=_sol_prices())

    assert len(bundles) == 1
    row, series = bundles[0]
    assert row.chain == "solana" and row.symbol == "sol" and row.decimals == 9
    assert row.asset_kind == "native" and row.address_type is None and row.address == address
    assert row.balance_base == 4_000_000_000
    assert row.volume_base == 4_000_000_000 and row.max_base == 4_000_000_000
    assert row.measures_complete is False
    assert row.usd_rate == Decimal(150)
    assert series == []


def test_gather_key_solana_snapshot_absent_emits_nothing(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(7)
    key = RecoveredKey(key_id=11, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    snap = _FakeSolanaSnapshot({})

    assert gather_key(key, "solana", client=snap, cutoff_block=_ED_SLOT, prices=_sol_prices()) == []


def test_gather_key_solana_snapshot_zero_balance_emits_nothing(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(8)
    key = RecoveredKey(key_id=12, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    address = addresses.solana_address(ed_pub)
    snap = _FakeSolanaSnapshot({address: (0, _SOL_SYSTEM)})

    assert gather_key(key, "solana", client=snap, cutoff_block=_ED_SLOT, prices=_sol_prices()) == []


def test_gather_key_solana_snapshot_non_system_owner_skipped(conn: psycopg.Connection) -> None:
    ed_pub = _ed_pubkey(9)
    key = RecoveredKey(key_id=13, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    address = addresses.solana_address(ed_pub)
    snap = _FakeSolanaSnapshot({address: (9_000_000_000, _SOL_STAKE)})

    assert gather_key(key, "solana", client=snap, cutoff_block=_ED_SLOT, prices=_sol_prices()) == []


_CARDANO_CAPS = Capabilities(spend_mode="tx_in", has_address_table=False, has_reward_rest=True)
_D1 = datetime.date(2024, 1, 1)
_D2 = datetime.date(2024, 1, 2)


class _FakeCardano:
    def __init__(
        self,
        *,
        payment=None,
        unspent=0,
        stake_row=None,
        rewards=None,
        reward_bal=0,
        payment_touched=False,
    ):
        self._payment = payment or []
        self._unspent = unspent
        self._stake_row = stake_row
        self._rewards = rewards or []
        self._reward_bal = reward_bal
        self._payment_touched = payment_touched
        self.payment_deltas_calls = 0

    def capabilities(self):
        return _CARDANO_CAPS

    def payment_touched(self, cred, low_block_id, high_block_id, spend_mode, *, has_address_table):
        return self._payment_touched

    def epoch_of_block(self, block_id):
        return 300

    def payment_deltas(self, cred, cutoff_block_id, spend_mode, *, has_address_table):
        self.payment_deltas_calls += 1
        return list(self._payment)

    def payment_unspent_sum(self, cred, cutoff_block_id, spend_mode, *, has_address_table):
        return self._unspent

    def stake_address_row(self, hash_raw):
        return self._stake_row

    def reward_deltas(self, addr_id, cutoff_epoch, cutoff_block_id, *, has_reward_rest):
        return list(self._rewards)

    def reward_balance(self, addr_id, cutoff_epoch, cutoff_block_id, *, has_reward_rest):
        return self._reward_bal


def _cardano_prices():
    return _PriceCache(
        _FakeCoinGecko(rates={"cardano": Decimal("0.5")}, token_ids={}), "cardano", _D2
    )


def test_population_for_chain_cardano_is_every_ed25519_key(conn: psycopg.Connection) -> None:
    secp_pub = _pubkeys(80)[0]
    ed_a, ed_b = _ed_pubkey(11), _ed_pubkey(12)
    _seed_key(conn, secp_pub, curve=1, algo=1, source="ethereum", recovered=True)
    k_a = _seed_key(conn, ed_a, curve=8, algo=3, source="solana", recovered=True)
    k_b = _seed_key(conn, ed_b, curve=8, algo=3, source="cardano", recovered=True)

    pop = population_for_chain(recovered_keys(conn), "cardano")
    assert {k.key_id for k in pop} == {k_a, k_b}
    assert all(k.curve == "edwards25519" for k in pop)


def test_gather_key_cardano_payment_wallet_emits_ada_row_and_series() -> None:
    ed_pub = _ed_pubkey(13)
    key = RecoveredKey(key_id=1, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(
        payment=[(10, 0, _D1, 100), (20, 1, _D2, -30)], unspent=70, stake_row=None
    )

    bundles = gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())

    assert len(bundles) == 1
    row, series = bundles[0]
    assert row.chain == "cardano" and row.symbol == "ada" and row.decimals == 6
    assert row.address_type == "payment" and row.asset_kind == "native"
    expected_addr = addresses.cardano_enterprise_addr(addresses.cardano_payment_credential(ed_pub))
    assert row.address == expected_addr
    assert row.balance_base == 70 and row.max_base == 100 and row.volume_base == 100
    assert row.usd_rate == Decimal("0.5")
    assert series == [(_D1, 100), (_D2, 70)]


def test_gather_key_cardano_stake_wallet_emits_reward_row() -> None:
    ed_pub = _ed_pubkey(14)
    key = RecoveredKey(key_id=2, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(
        payment=[],
        stake_row={"id": 42, "view": "stake1xyz"},
        rewards=[(_D1, 100), (_D2, -40)],
        reward_bal=60,
    )

    bundles = gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())

    assert len(bundles) == 1
    row, series = bundles[0]
    assert row.address_type == "reward" and row.address == "stake1xyz"
    assert row.balance_base == 60 and series == [(_D1, 100), (_D2, 60)]


def test_gather_key_cardano_both_wallets_when_both_active() -> None:
    ed_pub = _ed_pubkey(15)
    key = RecoveredKey(key_id=3, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(
        payment=[(5, 0, _D1, 200)],
        unspent=200,
        stake_row={"id": 7, "view": "stake1abc"},
        rewards=[(_D2, 50)],
        reward_bal=50,
    )

    bundles = gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())

    kinds = sorted(row.address_type for row, _ in bundles)
    assert kinds == ["payment", "reward"]


def test_gather_key_cardano_inactive_emits_nothing() -> None:
    ed_pub = _ed_pubkey(16)
    key = RecoveredKey(key_id=4, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(payment=[], stake_row=None)
    assert (
        gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices()) == []
    )


def test_gather_key_cardano_payment_reconcile_mismatch_fails_loud() -> None:
    ed_pub = _ed_pubkey(17)
    key = RecoveredKey(key_id=5, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(payment=[(10, 0, _D1, 100)], unspent=999, stake_row=None)
    with pytest.raises(ReconciliationError):
        gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())


def test_gather_key_cardano_stake_reconcile_mismatch_fails_loud() -> None:
    ed_pub = _ed_pubkey(18)
    key = RecoveredKey(key_id=6, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(
        payment=[], stake_row={"id": 9, "view": "stake1q"}, rewards=[(_D1, 100)], reward_bal=999
    )
    with pytest.raises(ReconciliationError):
        gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())


def test_gather_key_cardano_payment_debit_settles_before_credit_within_a_tx() -> None:
    ed_pub = _ed_pubkey(19)
    key = RecoveredKey(key_id=7, pubkey=ed_pub, curve="edwards25519", algo="eddsa")
    client = _FakeCardano(
        payment=[
            (5, 0, _D1, 100),
            (10, 0, _D2, 40),
            (10, 0, _D2, -100),
        ],
        unspent=40,
        stake_row=None,
    )

    bundles = gather_key(key, "cardano", client=client, cutoff_block=999, prices=_cardano_prices())

    row, _series = bundles[0]
    assert row.balance_base == 40
    assert row.max_base == 100


class _FakeOrd:
    def __init__(self, by_address: dict) -> None:
        self._by_address = by_address

    def current_runes(self, address: str) -> dict:
        return self._by_address.get(address, {})


def _dog(amount_base: int) -> RuneHolding:
    return RuneHolding(
        rune_id="840000:3",
        amount_base=amount_base,
        divisibility=5,
        spaced_name="DOG•GO•TO•THE•MOON",
        symbol="🐕",
    )


def _rune_prices(**over) -> _PriceCache:
    kw = {"rates": {}, "token_ids": {}}
    kw.update(over.pop("coingecko_kw", {}))
    coingecko = _FakeCoinGecko(**kw)
    return _PriceCache(coingecko, report.BITCOIN_RUNES, _CUTOFF_DATE, **over)


def test_gather_btc_runes_snapshot_emits_row_per_script_and_rune() -> None:
    (pub,) = _pubkeys(70)
    addrs = addresses.bitcoin_addresses(pub)
    ord_client = _FakeOrd({
        addrs["p2tr"]: {"840000:3": _dog(80_000_000_000)},
        addrs["p2wpkh"]: {"840000:3": _dog(5_000_000)},
        addrs["p2pkh"]: {"840000:3": _dog(0)},
    })
    key = RecoveredKey(1, pub, "secp256k1", "ecdsa")
    bundles = report._gather_btc_runes_snapshot(key, ord_client=ord_client, prices=_rune_prices())

    rows = {r.address_type: r for r, _ in bundles}
    assert set(rows) == {"p2tr", "p2wpkh"}
    assert all(s == [] for _, s in bundles)
    p2tr = rows["p2tr"]
    assert p2tr.chain == report.BITCOIN_RUNES
    assert p2tr.asset_kind == "rune" and p2tr.asset_id == "840000:3"
    assert p2tr.symbol == "DOG•GO•TO•THE•MOON"
    assert p2tr.decimals == 5 and p2tr.balance_base == 80_000_000_000
    assert p2tr.volume_base == 80_000_000_000 and p2tr.max_base == 80_000_000_000
    assert p2tr.measures_complete is False and p2tr.usd_rate is None


def test_gather_btc_runes_snapshot_skips_bare_p2pk() -> None:
    (pub,) = _pubkeys(71)
    addrs = addresses.bitcoin_addresses(pub)
    queried: list[str] = []

    class _RecordingOrd(_FakeOrd):
        def current_runes(self, address: str) -> dict:
            queried.append(address)
            return {}

    report._gather_btc_runes_snapshot(
        RecoveredKey(1, pub, "secp256k1", "ecdsa"),
        ord_client=_RecordingOrd({}),
        prices=_rune_prices(),
    )
    assert addrs["p2pk"] not in queried and addrs["p2pk-uncompressed"] not in queried
    assert addrs["p2tr"] in queried


def test_gather_btc_runes_snapshot_schnorr_queries_only_p2tr() -> None:
    q = _xonly(72)
    address, _spk = addresses.taproot_from_output_key(q)
    ord_client = _FakeOrd({address: {"840000:3": _dog(1_234)}})
    bundles = report._gather_btc_runes_snapshot(
        RecoveredKey(2, q, "secp256k1", "schnorr"), ord_client=ord_client, prices=_rune_prices()
    )
    ((row, series),) = bundles
    assert row.address_type == "p2tr" and row.address == address and row.balance_base == 1_234


class _FakeInscriptionOrd:
    def __init__(self, by_address: dict[str, list[str]]) -> None:
        self._by_address = by_address

    def current_inscriptions(self, address: str) -> list[str]:
        return self._by_address.get(address, [])


def test_gather_btc_inscriptions_snapshot_emits_row_per_inscription() -> None:
    (pub,) = _pubkeys(73)
    addrs = addresses.bitcoin_addresses(pub)
    ord_client = _FakeInscriptionOrd({
        addrs["p2tr"]: ["aaaai0", "bbbbi0"],
        addrs["p2wpkh"]: ["cccci0"],
    })
    key = RecoveredKey(1, pub, "secp256k1", "ecdsa")
    bundles = report._gather_btc_inscriptions_snapshot(key, ord_client=ord_client)

    by_id = {r.asset_id: r for r, _ in bundles}
    assert set(by_id) == {"aaaai0", "bbbbi0", "cccci0"}
    assert all(s == [] for _, s in bundles)
    r = by_id["aaaai0"]
    assert r.chain == report.BITCOIN_INSCRIPTIONS and r.asset_kind == "inscription"
    assert r.address_type == "p2tr" and r.balance_base == 1 and r.decimals == 0
    assert r.volume_base == 1 and r.max_base == 1
    assert r.symbol is None and r.usd_rate is None
    assert r.measures_complete is False


def test_gather_btc_inscriptions_snapshot_schnorr_queries_only_p2tr() -> None:
    q = _xonly(74)
    address, _spk = addresses.taproot_from_output_key(q)
    ord_client = _FakeInscriptionOrd({address: ["zzzzi0"]})
    bundles = report._gather_btc_inscriptions_snapshot(
        RecoveredKey(2, q, "secp256k1", "schnorr"), ord_client=ord_client
    )
    ((row, _series),) = bundles
    assert row.address_type == "p2tr" and row.address == address and row.asset_id == "zzzzi0"


def test_price_cache_rune_off_returns_none() -> None:
    prices = _rune_prices()
    assert prices.rune("840000:3", "DOG•GO•TO•THE•MOON") is None


def test_price_cache_rune_on_resolves_and_prices() -> None:
    prices = _rune_prices(
        price_runes=True,
        coingecko_kw={
            "rates": {"dog-go-to-the-moon-rune": Decimal("0.004")},
            "token_ids": {},
            "rune_ids": {"840000:3": "dog-go-to-the-moon-rune"},
        },
    )
    assert prices.rune("840000:3", "DOG•GO•TO•THE•MOON") == Decimal("0.004")


def test_price_cache_rune_on_unlisted_is_unpriced_not_guessed() -> None:
    prices = _rune_prices(
        price_runes=True,
        coingecko_kw={"rates": {}, "token_ids": {}, "rune_ids": {"999999:1": None}},
    )
    assert prices.rune("999999:1", "SOME•OBSCURE•RUNE") is None
