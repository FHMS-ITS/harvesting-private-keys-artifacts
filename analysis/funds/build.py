from __future__ import annotations

import concurrent.futures as cf
import contextlib
import dataclasses
import datetime
import logging
import pathlib
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

import psycopg

from analysis.funds import addresses, report, store
from analysis.funds.report import (
    WalletRow,
    _PriceCache,
    gather_key,
    population_for_chain,
    recovered_keys,
)

log = logging.getLogger(__name__)

_PROGRESS_MIN_INTERVAL_SECONDS = 30.0


def _fmt_duration(seconds: float) -> str:
    total = int(seconds)
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m{total % 60:02d}s"
    return f"{total // 3600}h{(total % 3600) // 60:02d}m"


def _format_build_progress(
    chain: str, *, done_total: int, total: int, processed_this_run: int, elapsed_seconds: float
) -> str:
    pct = (100.0 * done_total / total) if total else 100.0
    if processed_this_run > 0 and elapsed_seconds > 0:
        rate = processed_this_run / elapsed_seconds
        eta = _fmt_duration((total - done_total) / rate)
    else:
        eta = "?"
    return (
        f"{chain}: {done_total:,}/{total:,} keys ({pct:.1f}%) · "
        f"elapsed {_fmt_duration(elapsed_seconds)} · ETA {eta}"
    )


def _make_progress_reporter(chain: str, total: int, already_done: int):
    start = time.monotonic()
    state = {"processed": 0, "last": start}

    def report() -> None:
        state["processed"] += 1
        now = time.monotonic()
        done_total = already_done + state["processed"]
        if done_total < total and now - state["last"] < _PROGRESS_MIN_INTERVAL_SECONDS:
            return
        state["last"] = now
        log.info(
            "%s",
            _format_build_progress(
                chain,
                done_total=done_total,
                total=total,
                processed_this_run=state["processed"],
                elapsed_seconds=now - start,
            ),
        )

    return report


_EXTEND_CHAINS: tuple[str, ...] = (*report.EVM_CHAINS, report.BITCOIN, report.CARDANO)

_Bundle = tuple[WalletRow, list]


@dataclass(frozen=True)
class BuildSummary:
    chain: str
    n_recovered_keys: int
    n_wallets: int
    cutoff_block: int
    cutoff_date: datetime.date
    sqlite_path: str


_COMMIT_BATCH = 500


def _persist_key(conn, chain: str, key_id: int, bundles: list[_Bundle]) -> None:
    store.delete_key(conn, key_id)
    for row, series in bundles:
        store.insert_wallet(conn, row, series, measures_complete=row.measures_complete)
    store.mark_key_done(conn, key_id, len(bundles))


def _bounded_gather(
    keys: Iterable,
    gather_one: Callable[[object], tuple[int, list[_Bundle]]],
    *,
    jobs: int,
) -> Iterator[tuple[int, list[_Bundle]]]:
    window = max(2 * jobs, jobs + 1)
    with cf.ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="funds-gather") as pool:
        in_flight: set[cf.Future] = set()
        for key in keys:
            in_flight.add(pool.submit(gather_one, key))
            if len(in_flight) < window:
                continue
            done, in_flight = cf.wait(in_flight, return_when=cf.FIRST_COMPLETED)
            for fut in done:
                yield fut.result()
        while in_flight:
            done, in_flight = cf.wait(in_flight, return_when=cf.FIRST_COMPLETED)
            for fut in done:
                yield fut.result()


@contextlib.contextmanager
def _worker_clients(client_factory: Callable[[], object]) -> Iterator[Callable[[], object]]:
    tls = threading.local()
    created: list = []
    created_lock = threading.Lock()

    def get_client() -> object:
        client = getattr(tls, "client", None)
        if client is None:
            client = client_factory()
            tls.client = client
            with created_lock:
                created.append(client)
        return client

    try:
        yield get_client
    finally:
        for client in created:
            close = getattr(client, "close", None)
            if not callable(close):
                continue
            try:
                close()
            except Exception as exc:  # noqa: BLE001
                log.warning("funds build: closing a worker client failed during teardown: %s", exc)


def _fresh_build_parallel(
    conn,
    chain: str,
    todo: list,
    *,
    client_factory: Callable[[], object],
    prices: _PriceCache,
    cutoff_block: int,
    trace_namespace_override: str | None,
    jobs: int,
    report_progress: Callable[[], None],
) -> None:
    prices.prewarm()
    with _worker_clients(client_factory) as get_client:

        def gather_one(key) -> tuple[int, list[_Bundle]]:
            return key.key_id, gather_key(
                key,
                chain,
                client=get_client(),
                cutoff_block=cutoff_block,
                prices=prices,
                trace_namespace_override=trace_namespace_override,
            )

        pending = 0
        for key_id, bundles in _bounded_gather(todo, gather_one, jobs=jobs):
            _persist_key(conn, chain, key_id, bundles)
            pending += 1
            if pending >= _COMMIT_BATCH:
                conn.commit()
                pending = 0
            report_progress()
        if pending:
            conn.commit()


def run(
    pg: psycopg.Connection,
    chain: str,
    *,
    client: object,
    client_factory: Callable[[], object] | None = None,
    jobs: int = 1,
    coingecko: object,
    cutoff_block: int,
    cutoff_date: datetime.date,
    as_of: str | None,
    sqlite_path: str,
    built_at: str,
    rebuild: bool = False,
    price_tokens: bool = False,
    price_runes: bool = False,
    trace_namespace_override: str | None = None,
    schema_provenance: str | None = None,
) -> BuildSummary:
    if rebuild:
        pathlib.Path(sqlite_path).unlink(missing_ok=True)
    conn = store.connect(sqlite_path)
    rebuild_reason = store.needs_rebuild(conn)
    if rebuild_reason is not None:
        raise ValueError(
            f"existing funds SQLite {sqlite_path!r} {rebuild_reason}; "
            "re-run with --rebuild to build it fresh",
        )
    store.ensure_schema(conn, chain)

    keys = population_for_chain(recovered_keys(pg), chain)
    store.upsert_keys(conn, keys)
    conn.commit()
    prices = _PriceCache(
        coingecko, chain, cutoff_date, price_tokens=price_tokens, price_runes=price_runes
    )
    prior = store.read_build_meta(conn)
    if prior is not None:
        return _extend_or_carry(
            conn,
            chain,
            prior=prior,
            keys=keys,
            client=client,
            client_factory=client_factory,
            jobs=jobs,
            coingecko=coingecko,
            prices=prices,
            cutoff_block=cutoff_block,
            cutoff_date=cutoff_date,
            as_of=as_of,
            sqlite_path=sqlite_path,
            built_at=built_at,
            trace_namespace_override=trace_namespace_override,
            schema_provenance=schema_provenance,
        )

    done = store.done_key_ids(conn)
    log.info(
        "%s: building %s — %d recovered keys at block %d (as of %s); %d already done",
        chain,
        sqlite_path,
        len(keys),
        cutoff_block,
        cutoff_date.isoformat(),
        len(done),
    )
    report_progress = _make_progress_reporter(chain, len(keys), len(done))
    todo = [key for key in keys if key.key_id not in done]
    if jobs > 1 and todo:
        if client_factory is None:
            raise ValueError("jobs > 1 requires client_factory (one client per worker)")
        _fresh_build_parallel(
            conn,
            chain,
            todo,
            client_factory=client_factory,
            prices=prices,
            cutoff_block=cutoff_block,
            trace_namespace_override=trace_namespace_override,
            jobs=jobs,
            report_progress=report_progress,
        )
    else:
        for key in todo:
            _persist_key(
                conn,
                chain,
                key.key_id,
                gather_key(
                    key,
                    chain,
                    client=client,
                    cutoff_block=cutoff_block,
                    prices=prices,
                    trace_namespace_override=trace_namespace_override,
                ),
            )
            conn.commit()
            report_progress()

    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain=chain,
            built_at=built_at,
            as_of=as_of,
            cutoff_block=cutoff_block,
            cutoff_date=cutoff_date.isoformat(),
            n_recovered_keys=len(keys),
            coingecko_cache_hash=coingecko.cache_hash(),
            schema_provenance=schema_provenance,
        ),
    )
    conn.commit()
    n_wallets = conn.execute("SELECT count(*) AS c FROM wallet").fetchone()["c"]
    return BuildSummary(
        chain=chain,
        n_recovered_keys=len(keys),
        n_wallets=n_wallets,
        cutoff_block=cutoff_block,
        cutoff_date=cutoff_date,
        sqlite_path=sqlite_path,
    )


def _extend_or_carry(
    conn,
    chain: str,
    *,
    prior: store.BuildMeta,
    keys: list,
    client: object,
    client_factory: Callable[[], object] | None,
    jobs: int,
    coingecko: object,
    prices: _PriceCache,
    cutoff_block: int,
    cutoff_date: datetime.date,
    as_of: str | None,
    sqlite_path: str,
    built_at: str,
    trace_namespace_override: str | None,
    schema_provenance: str | None,
) -> BuildSummary:
    b_old = prior.cutoff_block
    if prior.chain != chain:
        raise ValueError(
            f"funds SQLite {sqlite_path!r} was built for chain {prior.chain!r}, not {chain!r}; "
            "re-run with --rebuild (or a different --sqlite)",
        )
    if prior.schema_provenance != schema_provenance:
        raise ValueError(
            f"funds SQLite {sqlite_path!r} was built with coverage/schema provenance "
            f"{prior.schema_provenance!r}, but this build's is {schema_provenance!r} "
            "(the derivation or indexer coverage changed) — re-run with --rebuild",
        )
    if cutoff_block < b_old:
        raise ValueError(
            f"funds SQLite {sqlite_path!r} is at block {b_old}; the requested cutoff "
            f"{cutoff_block} is EARLIER — cannot extend backward. Re-run with --rebuild "
            "(or a fresh --sqlite)",
        )
    reprice = cutoff_date.isoformat() != prior.cutoff_date
    if cutoff_block == b_old:
        return _carry_all(
            conn,
            chain,
            keys=keys,
            coingecko=coingecko,
            prices=prices,
            cutoff_block=cutoff_block,
            cutoff_date=cutoff_date,
            as_of=as_of,
            built_at=built_at,
            schema_provenance=schema_provenance,
            reprice=reprice,
            sqlite_path=sqlite_path,
        )
    if chain not in _EXTEND_CHAINS:
        raise ValueError(
            f"head-advance extend is not supported for chain {chain!r} "
            f"(the {chain!r} artifact is point-in-time); re-run with --rebuild",
        )
    return _extend(
        conn,
        chain,
        prior=prior,
        keys=keys,
        client=client,
        client_factory=client_factory,
        jobs=jobs,
        coingecko=coingecko,
        prices=prices,
        cutoff_block=cutoff_block,
        cutoff_date=cutoff_date,
        as_of=as_of,
        sqlite_path=sqlite_path,
        built_at=built_at,
        reprice=reprice,
        trace_namespace_override=trace_namespace_override,
        schema_provenance=schema_provenance,
    )


def _carry_all(
    conn,
    chain: str,
    *,
    keys: list,
    coingecko: object,
    prices: _PriceCache,
    cutoff_block: int,
    cutoff_date: datetime.date,
    as_of: str | None,
    built_at: str,
    schema_provenance: str | None,
    reprice: bool,
    sqlite_path: str,
) -> BuildSummary:
    if reprice:
        _reprice_all(conn, chain, prices)
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain=chain,
            built_at=built_at,
            as_of=as_of,
            cutoff_block=cutoff_block,
            cutoff_date=cutoff_date.isoformat(),
            n_recovered_keys=len(keys),
            coingecko_cache_hash=coingecko.cache_hash(),
            schema_provenance=schema_provenance,
        ),
    )
    conn.commit()
    n_wallets = conn.execute("SELECT count(*) AS c FROM wallet").fetchone()["c"]
    return BuildSummary(
        chain=chain,
        n_recovered_keys=len(keys),
        n_wallets=n_wallets,
        cutoff_block=cutoff_block,
        cutoff_date=cutoff_date,
        sqlite_path=sqlite_path,
    )


def _extend(
    conn,
    chain: str,
    *,
    prior: store.BuildMeta,
    keys: list,
    client: object,
    client_factory: Callable[[], object] | None,
    jobs: int,
    coingecko: object,
    prices: _PriceCache,
    cutoff_block: int,
    cutoff_date: datetime.date,
    as_of: str | None,
    sqlite_path: str,
    built_at: str,
    reprice: bool,
    trace_namespace_override: str | None,
    schema_provenance: str | None,
) -> BuildSummary:
    b_old = prior.cutoff_block
    b_new = cutoff_block
    old_done = store.done_key_ids(conn)
    current_ids = {k.key_id for k in keys}
    log.info(
        "%s: head-advance extend %s from block %d to %d — %d keys (reprice=%s, jobs=%d)",
        chain,
        sqlite_path,
        b_old,
        b_new,
        len(keys),
        reprice,
        jobs,
    )

    report_progress = _make_progress_reporter(chain, len(keys), 0)

    def stored_for(key) -> list | None:
        if key.key_id not in old_done:
            return None
        return store.wallet_rows_for_key(conn, chain, key.key_id)

    if jobs > 1:
        if client_factory is None:
            raise ValueError("jobs > 1 requires client_factory (one client per worker)")
        plans = _extend_gather_parallel(
            chain,
            keys,
            stored_for=stored_for,
            client_factory=client_factory,
            prices=prices,
            b_old=b_old,
            b_new=b_new,
            reprice=reprice,
            trace_namespace_override=trace_namespace_override,
            jobs=jobs,
            report_progress=report_progress,
        )
    else:
        plans = []
        for key in keys:
            rows = _extend_gather_one(
                key,
                chain,
                stored=stored_for(key),
                client=client,
                prices=prices,
                b_old=b_old,
                b_new=b_new,
                reprice=reprice,
                trace_namespace_override=trace_namespace_override,
            )
            plans.append((key.key_id, rows))
            report_progress()

    for key_id in old_done - current_ids:
        store.delete_key(conn, key_id)
    for key_id, rows in plans:
        store.delete_key(conn, key_id)
        for row, series in rows:
            store.insert_wallet(conn, row, series, measures_complete=row.measures_complete)
        store.mark_key_done(conn, key_id, len(rows))
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain=chain,
            built_at=built_at,
            as_of=as_of,
            cutoff_block=b_new,
            cutoff_date=cutoff_date.isoformat(),
            n_recovered_keys=len(keys),
            coingecko_cache_hash=coingecko.cache_hash(),
            schema_provenance=schema_provenance,
        ),
    )
    conn.commit()
    n_wallets = conn.execute("SELECT count(*) AS c FROM wallet").fetchone()["c"]
    return BuildSummary(
        chain=chain,
        n_recovered_keys=len(keys),
        n_wallets=n_wallets,
        cutoff_block=b_new,
        cutoff_date=cutoff_date,
        sqlite_path=sqlite_path,
    )


def _extend_gather_one(
    key,
    chain: str,
    *,
    stored: list | None,
    client: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
    trace_namespace_override: str | None,
) -> list[_Bundle]:
    if stored is None:
        return gather_key(
            key,
            chain,
            client=client,
            cutoff_block=b_new,
            prices=prices,
            trace_namespace_override=trace_namespace_override,
        )
    return _extend_key_rows(
        key,
        chain,
        stored=stored,
        client=client,
        prices=prices,
        b_old=b_old,
        b_new=b_new,
        reprice=reprice,
        trace_namespace_override=trace_namespace_override,
    )


def _extend_gather_parallel(
    chain: str,
    keys: list,
    *,
    stored_for: Callable[[object], list | None],
    client_factory: Callable[[], object],
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
    trace_namespace_override: str | None,
    jobs: int,
    report_progress: Callable[[], None],
) -> list[tuple[int, list[_Bundle]]]:
    prices.prewarm()
    plans: list[tuple[int, list[_Bundle]]] = []
    with _worker_clients(client_factory) as get_client:

        def gather_one(pair) -> tuple[int, list[_Bundle]]:
            key, stored = pair
            return key.key_id, _extend_gather_one(
                key,
                chain,
                stored=stored,
                client=get_client(),
                prices=prices,
                b_old=b_old,
                b_new=b_new,
                reprice=reprice,
                trace_namespace_override=trace_namespace_override,
            )

        inputs = ((key, stored_for(key)) for key in keys)
        for key_id, rows in _bounded_gather(inputs, gather_one, jobs=jobs):
            plans.append((key_id, rows))
            report_progress()
    return plans


def _extend_key_rows(
    key,
    chain: str,
    *,
    stored: list,
    client: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
    trace_namespace_override: str | None,
) -> list[_Bundle]:
    if chain in report.EVM_CHAINS:
        return _extend_evm(
            key,
            chain,
            stored=stored,
            erigon=client,
            prices=prices,
            b_old=b_old,
            b_new=b_new,
            reprice=reprice,
            trace_namespace_override=trace_namespace_override,
        )
    if chain == report.BITCOIN:
        return _extend_bitcoin(
            key,
            stored=stored,
            client=client,
            prices=prices,
            b_old=b_old,
            b_new=b_new,
            reprice=reprice,
        )
    if chain == report.CARDANO:
        return _extend_cardano(
            key,
            stored=stored,
            client=client,
            prices=prices,
            b_old=b_old,
            b_new=b_new,
            reprice=reprice,
        )
    raise ValueError(f"head-advance extend not implemented for chain {chain!r}")


def _repriced(row: WalletRow, rate, *, reprice: bool):
    if not reprice:
        return row
    return dataclasses.replace(row, usd_rate=rate)


def _extend_evm(
    key,
    chain: str,
    *,
    stored: list,
    erigon: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
    trace_namespace_override: str | None,
) -> list[_Bundle]:
    address = report.evm_address(key, chain)
    if not stored:
        return _extend_evm_activated(
            key,
            chain,
            address,
            erigon=erigon,
            prices=prices,
            b_old=b_old,
            b_new=b_new,
            trace_namespace_override=trace_namespace_override,
        )
    native_row, native_series = next((r, s) for r, s in stored if r.asset_kind == "native")
    held = {r.asset_id: r for r, _ in stored if r.asset_kind == "erc20"}

    on_chain_old = erigon.get_balance(address, b_old)
    if on_chain_old != native_row.balance_base:
        raise ValueError(
            f"funds extend: eth_getBalance({address}, {b_old}) = {on_chain_old} != stored "
            f"balance {native_row.balance_base} — a reorg below B_old or a corrupt artifact; "
            "re-run with --rebuild",
        )
    native_changed = (
        erigon.get_transaction_count(address, b_old) != erigon.get_transaction_count(address, b_new)
        or erigon.get_balance(address, b_new) != native_row.balance_base
    )
    if native_changed:
        native_bundle = report.evm_native_bundle(
            key,
            chain,
            address,
            b_new,
            erigon=erigon,
            prices=prices,
            trace_namespace_override=trace_namespace_override,
        )
    else:
        native_bundle = (_repriced(native_row, prices.native(), reprice=reprice), native_series)

    bundles: list[_Bundle] = [native_bundle]
    window = erigon.discover_token_contracts(address, b_old + 1, b_new)
    for contract in sorted(set(held) | set(window)):
        if contract in held:
            bundle = _refresh_held_token(
                key,
                chain,
                address,
                held[contract],
                erigon=erigon,
                prices=prices,
                b_new=b_new,
                reprice=reprice,
            )
        else:
            bundle = report._evm_token_bundle(
                key, chain, address, contract, b_new, erigon=erigon, prices=prices
            )
        if bundle is not None:
            bundles.append(bundle)
    return bundles


def _extend_evm_activated(
    key,
    chain: str,
    address: str,
    *,
    erigon: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    trace_namespace_override: str | None,
) -> list[_Bundle]:
    window = erigon.discover_token_contracts(address, b_old + 1, b_new)
    active = (
        erigon.get_transaction_count(address, b_new) > 0
        or erigon.get_balance(address, b_new) > 0
        or bool(window)
    )
    if not active:
        return []
    bundles: list[_Bundle] = [
        report.evm_native_bundle(
            key,
            chain,
            address,
            b_new,
            erigon=erigon,
            prices=prices,
            trace_namespace_override=trace_namespace_override,
        )
    ]
    for contract in sorted(window):
        bundle = report._evm_token_bundle(
            key, chain, address, contract, b_new, erigon=erigon, prices=prices
        )
        if bundle is not None:
            bundles.append(bundle)
    return bundles


def _refresh_held_token(
    key,
    chain: str,
    address: str,
    stored_row: WalletRow,
    *,
    erigon: object,
    prices: _PriceCache,
    b_new: int,
    reprice: bool,
) -> _Bundle | None:
    contract = stored_row.asset_id
    try:
        balance = erigon.balance_of_or_reverted(contract, address, b_new)
        if balance is None or balance == 0:
            return None
        symbol = erigon.token_symbol(contract, b_new)
        decimals = erigon.token_decimals(contract, b_new)
        usd_rate = prices.token(contract) if reprice else stored_row.usd_rate
    except Exception as exc:
        log.warning(
            "token %s holder %s: unmeasurable on extend (%s: %s) — skipping",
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


def _extend_bitcoin(
    key,
    *,
    stored: list,
    client: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
) -> list[_Bundle]:
    if key.algo == report._SCHNORR:
        _addr, script_pubkey = addresses.taproot_from_output_key(key.pubkey)
        script_pubkeys = {"p2tr": script_pubkey}
    else:
        script_pubkeys = addresses.bitcoin_script_pubkeys(key.pubkey)
    stored_balance = {r.address_type: r.balance_base for r, _ in stored}
    touched = False
    for address_type, script_pubkey in script_pubkeys.items():
        scripthash = client.scripthash(script_pubkey)
        if client.touched_since(scripthash, b_old, b_new) or client.get_balance(
            scripthash
        ) != stored_balance.get(address_type, 0):
            touched = True
            break
    if touched:
        return gather_key(key, report.BITCOIN, client=client, cutoff_block=b_new, prices=prices)
    return [(_repriced(r, prices.native(), reprice=reprice), s) for r, s in stored]


def _extend_cardano(
    key,
    *,
    stored: list,
    client: object,
    prices: _PriceCache,
    b_old: int,
    b_new: int,
    reprice: bool,
) -> list[_Bundle]:
    caps = client.capabilities()
    cred = addresses.cardano_payment_credential(key.pubkey)
    stored_payment = [(r, s) for r, s in stored if r.address_type == "payment"]
    if stored_payment and not client.payment_touched(
        cred, b_old, b_new, caps.spend_mode, has_address_table=caps.has_address_table
    ):
        payment = [(_repriced(r, prices.native(), reprice=reprice), s) for r, s in stored_payment]
    else:
        payment = report._gather_cardano_payment(
            key, client=client, cutoff_block_id=b_new, prices=prices
        )
    stake = report._gather_cardano_stake(key, client=client, cutoff_block_id=b_new, prices=prices)
    return payment + stake


def _reprice_all(conn, chain: str, prices: _PriceCache) -> None:
    native_rate = prices.native()
    native_str = None if native_rate is None else str(native_rate)
    conn.execute("UPDATE wallet SET usd_rate = ? WHERE asset_kind = 'native'", (native_str,))
    contracts = [
        row["asset_id"]
        for row in conn.execute("SELECT DISTINCT asset_id FROM wallet WHERE asset_kind = 'erc20'")
    ]
    for contract in contracts:
        try:
            rate = prices.token(contract)
        except Exception as exc:  # noqa: BLE001
            log.warning("token %s: unmeasurable on re-price (%s) — NULL", contract, exc)
            rate = None
        conn.execute(
            "UPDATE wallet SET usd_rate = ? WHERE asset_kind = 'erc20' AND asset_id = ?",
            (None if rate is None else str(rate), contract),
        )
