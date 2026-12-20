import datetime
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal

import psycopg

from analysis.funds import addresses
from analysis.funds.coingecko import NATIVE_COIN_IDS, TOKEN_PLATFORM_IDS
from analysis.funds.esplora import reconstruct_measures_with_series
from analysis.funds.measures import fold_deltas, reconcile, running_balance_series
from analysis.funds.solana import _SYSTEM_PROGRAM
from analysis.writeback import codes

log = logging.getLogger(__name__)

_PROGRESS_INTERVAL_SECONDS = 10.0

BITCOIN = "bitcoin"
EVM_CHAINS: tuple[str, ...] = ("ethereum", "gnosis", "polygon", "bsc")
CHAINS: tuple[str, ...] = (BITCOIN, *EVM_CHAINS)

SOLANA = "solana"
CARDANO = "cardano"
BUILDABLE_CHAINS: tuple[str, ...] = (*CHAINS, SOLANA, CARDANO)

BITCOIN_RUNES = "bitcoin-runes"
BITCOIN_INSCRIPTIONS = "bitcoin-inscriptions"

_CURVE = "secp256k1"
_EDWARDS = "edwards25519"
_ECDSA = "ecdsa"
_SCHNORR = "schnorr"
_EDDSA = "eddsa"
_CURVE_CODES: tuple[int, ...] = (1, 8)
_ALGO_BY_CODE: dict[int, str] = {1: _ECDSA, 2: _SCHNORR, 3: _EDDSA}

_NATIVE_SYMBOLS: dict[str, str] = {
    BITCOIN: "btc",
    "ethereum": "eth",
    "gnosis": "xdai",
    "polygon": "matic",
    "bsc": "bnb",
    SOLANA: "sol",
    CARDANO: "ada",
}
_BITCOIN_DECIMALS = 8
_EVM_NATIVE_DECIMALS = 18
_SOLANA_DECIMALS = 9
_CARDANO_DECIMALS = 6

_NATIVE_DECIMALS: dict[str, int] = {
    BITCOIN: _BITCOIN_DECIMALS,
    "ethereum": _EVM_NATIVE_DECIMALS,
    "gnosis": _EVM_NATIVE_DECIMALS,
    "polygon": _EVM_NATIVE_DECIMALS,
    "bsc": _EVM_NATIVE_DECIMALS,
    SOLANA: _SOLANA_DECIMALS,
    CARDANO: _CARDANO_DECIMALS,
}


def native_unit(chain: str) -> tuple[str, int]:
    try:
        return _NATIVE_SYMBOLS[chain], _NATIVE_DECIMALS[chain]
    except KeyError:
        raise ValueError(
            f"unknown chain {chain!r}; known chains: {', '.join(BUILDABLE_CHAINS)}"
        ) from None


_CARDANO_REWARD_HEADER = 0xE1


@dataclass(frozen=True)
class RecoveredKey:
    key_id: int
    pubkey: bytes
    curve: str
    algo: str


@dataclass(frozen=True)
class WalletRow:
    key_id: int
    chain: str
    address: str
    address_type: str | None
    symbol: str | None
    asset_kind: str
    asset_id: str | None
    decimals: int
    balance_base: int
    volume_base: int
    max_base: int
    usd_rate: Decimal | None
    measures_complete: bool = True

    def _usd(self, base: int) -> Decimal | None:
        if self.usd_rate is None:
            return None
        return self.usd_rate * Decimal(base) / (Decimal(10) ** self.decimals)

    @property
    def usd_balance(self) -> Decimal | None:
        return self._usd(self.balance_base)

    @property
    def usd_volume(self) -> Decimal | None:
        return self._usd(self.volume_base)

    @property
    def usd_max(self) -> Decimal | None:
        return self._usd(self.max_base)


@dataclass(frozen=True)
class Report:
    chain: str
    cutoff_date: datetime.date
    cutoff_block: int
    n_recovered_keys: int
    rows: list[WalletRow]


_Bundle = tuple[WalletRow, list[tuple[datetime.date, int]]]


def recovered_keys(conn: psycopg.Connection) -> list[RecoveredKey]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT p.key_id, p.pubkey, p.curve, p.algo "
            "FROM bn.pubkeys p "
            "WHERE p.curve = ANY(%s) AND p.algo = ANY(%s) "
            "  AND EXISTS (SELECT 1 FROM bn.keys k "
            "              WHERE k.pubkey = p.pubkey "
            "                AND k.recovered_private_key IS NOT NULL) "
            "ORDER BY p.key_id",
            (list(_CURVE_CODES), list(_ALGO_BY_CODE)),
        )
        rows = cur.fetchall()
    keys: list[RecoveredKey] = []
    for key_id, pubkey, curve, algo in rows:
        keys.append(
            RecoveredKey(key_id, bytes(pubkey), codes.curve_name(curve), _ALGO_BY_CODE[algo])
        )
    return keys


class _PriceCache:
    def __init__(
        self,
        coingecko: object,
        chain: str,
        cutoff_date: datetime.date,
        *,
        price_tokens: bool = False,
        price_runes: bool = False,
    ) -> None:
        self._coingecko = coingecko
        self._chain = chain
        self._cutoff_date = cutoff_date
        self._price_tokens = price_tokens
        self._price_runes = price_runes
        self._cache: dict[str | None, Decimal | None] = {}
        self._lock = threading.Lock()

    def native(self) -> Decimal | None:
        with self._lock:
            if None not in self._cache:
                self._cache[None] = self._coingecko.price(
                    self._cutoff_date, NATIVE_COIN_IDS[self._chain]
                )
            return self._cache[None]

    def prewarm(self) -> None:
        if self._chain in NATIVE_COIN_IDS:
            self.native()

    def rune(self, rune_id: str, spaced_name: str) -> Decimal | None:
        if not self._price_runes:
            return None
        cache_key = f"rune:{rune_id}"
        with self._lock:
            if cache_key not in self._cache:
                coin_id = self._coingecko.rune_coin_id(rune_id, spaced_name)
                self._cache[cache_key] = (
                    None if coin_id is None else self._coingecko.price(self._cutoff_date, coin_id)
                )
            return self._cache[cache_key]

    def token(self, contract: str) -> Decimal | None:
        if not self._price_tokens:
            return None
        with self._lock:
            if contract not in self._cache:
                platform = TOKEN_PLATFORM_IDS[self._chain]
                coin_id = self._coingecko.token_coin_id(platform, contract)
                self._cache[contract] = (
                    None if coin_id is None else self._coingecko.price(self._cutoff_date, coin_id)
                )
            return self._cache[contract]


def _evm_is_active(erigon: object, address: str, cutoff_block: int) -> bool:
    if erigon.get_transaction_count(address, cutoff_block) > 0:
        return True
    if erigon.get_balance(address, cutoff_block) > 0:
        return True
    return bool(erigon.discover_token_contracts(address, 0, cutoff_block))


def evm_address(key: RecoveredKey, chain: str) -> str:
    return addresses.addresses_for_chain(key.pubkey, _CURVE, _ECDSA, chain)[None]


def evm_native_bundle(
    key: RecoveredKey,
    chain: str,
    address: str,
    cutoff_block: int,
    *,
    erigon: object,
    prices: _PriceCache,
    trace_namespace_override: str | None,
) -> _Bundle:
    native, native_series = erigon.native_measures_with_series(
        address, cutoff_block, trace_namespace_override=trace_namespace_override
    )
    return (
        WalletRow(
            key_id=key.key_id,
            chain=chain,
            address=address,
            address_type=None,
            symbol=_NATIVE_SYMBOLS[chain],
            asset_kind="native",
            asset_id=None,
            decimals=_EVM_NATIVE_DECIMALS,
            balance_base=native.balance_at_cutoff,
            volume_base=native.total_volume,
            max_base=native.max_balance,
            usd_rate=prices.native(),
        ),
        native_series,
    )


def _gather_evm(
    key: RecoveredKey,
    chain: str,
    *,
    erigon: object,
    cutoff_block: int,
    prices: _PriceCache,
    trace_namespace_override: str | None,
) -> list[_Bundle]:
    address = evm_address(key, chain)
    if not _evm_is_active(erigon, address, cutoff_block):
        return []
    bundles: list[_Bundle] = [
        evm_native_bundle(
            key,
            chain,
            address,
            cutoff_block,
            erigon=erigon,
            prices=prices,
            trace_namespace_override=trace_namespace_override,
        )
    ]
    discovered = sorted(erigon.discover_token_contracts(address, 0, cutoff_block))
    held = 0
    for contract in discovered:
        bundle = _evm_token_bundle(
            key, chain, address, contract, cutoff_block, erigon=erigon, prices=prices
        )
        if bundle is not None:
            bundles.append(bundle)
            held += 1
    skipped = len(discovered) - held
    if skipped:
        log.info(
            "holder %s: %d of %d discovered ERC-20 token(s) held a current balance; "
            "%d skipped (empty / balanceOf-revert / unmeasurable, see per-token warnings)",
            address,
            held,
            len(discovered),
            skipped,
        )
    return bundles


def _evm_token_bundle(
    key: RecoveredKey,
    chain: str,
    address: str,
    contract: str,
    cutoff_block: int,
    *,
    erigon: object,
    prices: _PriceCache,
) -> _Bundle | None:
    try:
        balance = erigon.balance_of_or_reverted(contract, address, cutoff_block)
        if balance is None or balance == 0:
            return None
        symbol = erigon.token_symbol(contract, cutoff_block)
        decimals = erigon.token_decimals(contract, cutoff_block)
        usd_rate = prices.token(contract)
    except Exception as exc:
        log.warning(
            "token %s holder %s: unmeasurable (%s: %s) — skipping",
            contract,
            address,
            type(exc).__name__,
            exc,
        )
        return None
    return (
        WalletRow(
            key_id=key.key_id,
            chain=chain,
            address=address,
            address_type=None,
            symbol=symbol,
            asset_kind="erc20",
            asset_id=contract,
            decimals=decimals,
            balance_base=balance,
            volume_base=balance,
            max_base=balance,
            usd_rate=usd_rate,
            measures_complete=False,
        ),
        [],
    )


def _gather_btc(
    key: RecoveredKey,
    *,
    client: object,
    cutoff_height: int,
    prices: _PriceCache,
) -> list[_Bundle]:
    btc_addresses = addresses.addresses_for_chain(key.pubkey, _CURVE, _ECDSA, BITCOIN)
    script_pubkeys = addresses.bitcoin_script_pubkeys(key.pubkey)
    bundles: list[_Bundle] = []
    for address_type, address in btc_addresses.items():
        result = reconstruct_measures_with_series(
            client, script_pubkeys[address_type], cutoff_height
        )
        if result is None:
            continue
        measures, series = result
        bundles.append((
            WalletRow(
                key_id=key.key_id,
                chain=BITCOIN,
                address=address,
                address_type=address_type,
                symbol=_NATIVE_SYMBOLS[BITCOIN],
                asset_kind="native",
                asset_id=None,
                decimals=_BITCOIN_DECIMALS,
                balance_base=measures.balance_at_cutoff,
                volume_base=measures.total_volume,
                max_base=measures.max_balance,
                usd_rate=prices.native(),
            ),
            series,
        ))
    return bundles


def _gather_btc_taproot(
    key: RecoveredKey,
    *,
    client: object,
    cutoff_height: int,
    prices: _PriceCache,
) -> list[_Bundle]:
    address, script_pubkey = addresses.taproot_from_output_key(key.pubkey)
    result = reconstruct_measures_with_series(client, script_pubkey, cutoff_height)
    if result is None:
        return []
    measures, series = result
    return [
        (
            WalletRow(
                key_id=key.key_id,
                chain=BITCOIN,
                address=address,
                address_type="p2tr",
                symbol=_NATIVE_SYMBOLS[BITCOIN],
                asset_kind="native",
                asset_id=None,
                decimals=_BITCOIN_DECIMALS,
                balance_base=measures.balance_at_cutoff,
                volume_base=measures.total_volume,
                max_base=measures.max_balance,
                usd_rate=prices.native(),
            ),
            series,
        )
    ]


_RUNE_QUERYABLE_BTC_TYPES = ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr", "p2pkh-uncompressed")


def _gather_btc_runes_snapshot(
    key: RecoveredKey,
    *,
    ord_client: object,
    prices: _PriceCache,
) -> list[_Bundle]:
    if key.algo == _SCHNORR:
        address, _spk = addresses.taproot_from_output_key(key.pubkey)
        addrs = {"p2tr": address}
    else:
        all_addrs = addresses.bitcoin_addresses(key.pubkey)
        addrs = {t: all_addrs[t] for t in _RUNE_QUERYABLE_BTC_TYPES}
    bundles: list[_Bundle] = []
    for address_type, address in addrs.items():
        for rune_id, holding in ord_client.current_runes(address).items():
            if holding.amount_base == 0:
                continue
            bundles.append((
                WalletRow(
                    key_id=key.key_id,
                    chain=BITCOIN_RUNES,
                    address=address,
                    address_type=address_type,
                    symbol=holding.spaced_name,
                    asset_kind="rune",
                    asset_id=rune_id,
                    decimals=holding.divisibility,
                    balance_base=holding.amount_base,
                    volume_base=holding.amount_base,
                    max_base=holding.amount_base,
                    usd_rate=prices.rune(rune_id, holding.spaced_name),
                    measures_complete=False,
                ),
                [],
            ))
    return bundles


def _gather_btc_inscriptions_snapshot(
    key: RecoveredKey,
    *,
    ord_client: object,
) -> list[_Bundle]:
    if key.algo == _SCHNORR:
        address, _spk = addresses.taproot_from_output_key(key.pubkey)
        addrs = {"p2tr": address}
    else:
        all_addrs = addresses.bitcoin_addresses(key.pubkey)
        addrs = {t: all_addrs[t] for t in _RUNE_QUERYABLE_BTC_TYPES}
    bundles: list[_Bundle] = []
    for address_type, address in addrs.items():
        for inscription_id in ord_client.current_inscriptions(address):
            bundles.append((
                WalletRow(
                    key_id=key.key_id,
                    chain=BITCOIN_INSCRIPTIONS,
                    address=address,
                    address_type=address_type,
                    symbol=None,
                    asset_kind="inscription",
                    asset_id=inscription_id,
                    decimals=0,
                    balance_base=1,
                    volume_base=1,
                    max_base=1,
                    usd_rate=None,
                    measures_complete=False,
                ),
                [],
            ))
    return bundles


def _solana_is_active(client: object, address: str) -> bool:
    if client.has_signature(address):
        return True
    return client.get_balance(address) > 0


def _gather_solana(
    key: RecoveredKey,
    *,
    client: object,
    cutoff_slot: int,
    prices: "_PriceCache",
) -> list[_Bundle]:
    address = addresses.solana_address(key.pubkey)
    if not _solana_is_active(client, address):
        return []
    measures, series = client.native_measures_with_series(address, cutoff_slot)
    return [
        (
            WalletRow(
                key_id=key.key_id,
                chain=SOLANA,
                address=address,
                address_type=None,
                symbol=_NATIVE_SYMBOLS[SOLANA],
                asset_kind="native",
                asset_id=None,
                decimals=_SOLANA_DECIMALS,
                balance_base=measures.balance_at_cutoff,
                volume_base=measures.total_volume,
                max_base=measures.max_balance,
                usd_rate=prices.native(),
            ),
            series,
        )
    ]


def _gather_solana_snapshot(
    key: RecoveredKey,
    *,
    snap: object,
    prices: "_PriceCache",
) -> list[_Bundle]:
    address = addresses.solana_address(key.pubkey)
    lamports = snap.current_lamports(address)
    if lamports is None or lamports == 0:
        return []
    if snap.owner(address) != _SYSTEM_PROGRAM:
        return []
    return [
        (
            WalletRow(
                key_id=key.key_id,
                chain=SOLANA,
                address=address,
                address_type=None,
                symbol=_NATIVE_SYMBOLS[SOLANA],
                asset_kind="native",
                asset_id=None,
                decimals=_SOLANA_DECIMALS,
                balance_base=lamports,
                volume_base=lamports,
                max_base=lamports,
                usd_rate=prices.native(),
                measures_complete=False,
            ),
            [],
        )
    ]


def _gather_cardano_payment(
    key: RecoveredKey,
    *,
    client: object,
    cutoff_block_id: int,
    prices: "_PriceCache",
) -> list[_Bundle]:
    caps = client.capabilities()
    cred = addresses.cardano_payment_credential(key.pubkey)
    deltas = client.payment_deltas(
        cred, cutoff_block_id, caps.spend_mode, has_address_table=caps.has_address_table
    )
    if not deltas:
        return []
    deltas.sort(key=lambda d: (d[0], d[1], d[3] > 0))
    measures = fold_deltas([delta for _b, _i, _d, delta in deltas])
    series = running_balance_series([(date, delta) for _b, _i, date, delta in deltas])
    unspent = client.payment_unspent_sum(
        cred, cutoff_block_id, caps.spend_mode, has_address_table=caps.has_address_table
    )
    reconcile(measures.balance_at_cutoff, unspent, context=f"cardano payment {cred.hex()}")
    return [
        (
            WalletRow(
                key_id=key.key_id,
                chain=CARDANO,
                address=addresses.cardano_enterprise_addr(cred),
                address_type="payment",
                symbol=_NATIVE_SYMBOLS[CARDANO],
                asset_kind="native",
                asset_id=None,
                decimals=_CARDANO_DECIMALS,
                balance_base=measures.balance_at_cutoff,
                volume_base=measures.total_volume,
                max_base=measures.max_balance,
                usd_rate=prices.native(),
            ),
            series,
        )
    ]


def _gather_cardano_stake(
    key: RecoveredKey,
    *,
    client: object,
    cutoff_block_id: int,
    prices: "_PriceCache",
) -> list[_Bundle]:
    caps = client.capabilities()
    cred = addresses.cardano_stake_credential(key.pubkey)
    stake_row = client.stake_address_row(bytes([_CARDANO_REWARD_HEADER]) + cred)
    if stake_row is None:
        return []
    cutoff_epoch = client.epoch_of_block(cutoff_block_id)
    deltas = client.reward_deltas(
        stake_row["id"], cutoff_epoch, cutoff_block_id, has_reward_rest=caps.has_reward_rest
    )
    if not deltas:
        return []
    measures = fold_deltas([delta for _date, delta in deltas])
    series = running_balance_series(deltas)
    balance = client.reward_balance(
        stake_row["id"], cutoff_epoch, cutoff_block_id, has_reward_rest=caps.has_reward_rest
    )
    reconcile(measures.balance_at_cutoff, balance, context=f"cardano reward {stake_row['view']}")
    return [
        (
            WalletRow(
                key_id=key.key_id,
                chain=CARDANO,
                address=stake_row["view"],
                address_type="reward",
                symbol=_NATIVE_SYMBOLS[CARDANO],
                asset_kind="native",
                asset_id=None,
                decimals=_CARDANO_DECIMALS,
                balance_base=measures.balance_at_cutoff,
                volume_base=measures.total_volume,
                max_base=measures.max_balance,
                usd_rate=prices.native(),
            ),
            series,
        )
    ]


class _ProgressLog:
    def __init__(
        self,
        chain: str,
        total: int,
        *,
        interval_seconds: float = _PROGRESS_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._chain = chain
        self._total = total
        self._interval = interval_seconds
        self._clock = clock
        self._started = clock()
        self._last_emit = self._started
        self._done = 0
        self._wallets = 0

    def key_done(self, *, wallets: int) -> bool:
        self._done += 1
        self._wallets = wallets
        now = self._clock()
        is_last = self._done >= self._total
        if not is_last and now - self._last_emit < self._interval:
            return False
        self._last_emit = now
        elapsed = now - self._started
        rate = self._done / elapsed if elapsed > 0 else 0.0
        eta = ""
        if not is_last and rate > 0:
            eta = f", eta {_fmt_duration((self._total - self._done) / rate)}"
        log.info(
            "%s: %d/%d keys (%.0f%%), %d active wallets, %.1f keys/s, %s elapsed%s",
            self._chain,
            self._done,
            self._total,
            100.0 * self._done / self._total if self._total else 100.0,
            self._wallets,
            rate,
            _fmt_duration(elapsed),
            eta,
        )
        return True


def _fmt_duration(seconds: float) -> str:
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def population_for_chain(all_keys: list[RecoveredKey], chain: str) -> list[RecoveredKey]:
    if chain in (BITCOIN, BITCOIN_RUNES, BITCOIN_INSCRIPTIONS):
        return [k for k in all_keys if k.curve == _CURVE]
    if chain in EVM_CHAINS:
        return [k for k in all_keys if k.curve == _CURVE and k.algo == _ECDSA]
    if chain in (SOLANA, CARDANO):
        return [k for k in all_keys if k.curve == _EDWARDS]
    raise ValueError(f"unknown chain {chain!r}; known chains: {', '.join(BUILDABLE_CHAINS)}")


def gather_key(
    key: RecoveredKey,
    chain: str,
    *,
    client: object,
    cutoff_block: int,
    prices: "_PriceCache",
    trace_namespace_override: str | None = None,
) -> list[_Bundle]:
    if chain in EVM_CHAINS:
        return _gather_evm(
            key,
            chain,
            erigon=client,
            cutoff_block=cutoff_block,
            prices=prices,
            trace_namespace_override=trace_namespace_override,
        )
    if chain == BITCOIN:
        if key.algo == _SCHNORR:
            return _gather_btc_taproot(
                key, client=client, cutoff_height=cutoff_block, prices=prices
            )
        return _gather_btc(key, client=client, cutoff_height=cutoff_block, prices=prices)
    if chain == BITCOIN_RUNES:
        return _gather_btc_runes_snapshot(key, ord_client=client, prices=prices)
    if chain == BITCOIN_INSCRIPTIONS:
        return _gather_btc_inscriptions_snapshot(key, ord_client=client)
    if chain == SOLANA:
        if hasattr(client, "current_lamports"):
            return _gather_solana_snapshot(key, snap=client, prices=prices)
        return _gather_solana(key, client=client, cutoff_slot=cutoff_block, prices=prices)
    if chain == CARDANO:
        return [
            *_gather_cardano_payment(
                key, client=client, cutoff_block_id=cutoff_block, prices=prices
            ),
            *_gather_cardano_stake(key, client=client, cutoff_block_id=cutoff_block, prices=prices),
        ]
    raise ValueError(f"unknown chain {chain!r}; known chains: {', '.join(BUILDABLE_CHAINS)}")


def report_chain(
    conn: psycopg.Connection,
    chain: str,
    *,
    client: object,
    coingecko: object,
    cutoff_block: int,
    cutoff_date: datetime.date,
    price_tokens: bool = False,
    trace_namespace_override: str | None = None,
) -> Report:
    if chain not in CHAINS:
        raise ValueError(f"unknown chain {chain!r}; known chains: {', '.join(CHAINS)}")
    keys = population_for_chain(recovered_keys(conn), chain)
    prices = _PriceCache(coingecko, chain, cutoff_date, price_tokens=price_tokens)
    rows: list[WalletRow] = []
    log.info(
        "%s: walking %d recovered keys at block %d (as of %s)",
        chain,
        len(keys),
        cutoff_block,
        cutoff_date.isoformat(),
    )
    progress = _ProgressLog(chain, len(keys))
    for key in keys:
        rows.extend(
            row
            for row, _series in gather_key(
                key,
                chain,
                client=client,
                cutoff_block=cutoff_block,
                prices=prices,
                trace_namespace_override=trace_namespace_override,
            )
        )
        progress.key_done(wallets=len(rows))
    return Report(
        chain=chain,
        cutoff_date=cutoff_date,
        cutoff_block=cutoff_block,
        n_recovered_keys=len(keys),
        rows=rows,
    )
