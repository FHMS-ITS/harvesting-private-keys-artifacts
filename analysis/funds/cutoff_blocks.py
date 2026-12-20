import datetime
from collections.abc import Callable

from analysis.funds.erigon import ErigonClient
from analysis.funds.errors import CutoffResolutionError
from analysis.funds.esplora import EsploraClient
from analysis.funds.solana import SolanaClient

_SOLANA_BLOCKS_RANGE = 500_000


def _resolve_cutoff(
    get_timestamp: Callable[[int], int], head_height: int, cutoff_epoch: int
) -> int:
    genesis_ts = get_timestamp(0)
    if genesis_ts > cutoff_epoch:
        raise CutoffResolutionError(
            f"cutoff epoch {cutoff_epoch} is before the genesis block timestamp "
            f"{genesis_ts}: no block exists at or before the cutoff",
        )

    head_ts = get_timestamp(head_height)
    if cutoff_epoch > head_ts:
        raise CutoffResolutionError(
            f"cutoff epoch {cutoff_epoch} is after the head block ({head_height}) "
            f"timestamp {head_ts}: refusing to clamp to the chain head",
        )

    lo, hi = 0, head_height
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if get_timestamp(mid) <= cutoff_epoch:
            lo = mid
        else:
            hi = mid - 1
    return lo


def resolve_head_block(client: ErigonClient) -> tuple[int, int]:
    height = client.block_number()
    return height, int(client.get_block_by_number(height)["timestamp"], 16)


def resolve_head_block_bitcoin(client: EsploraClient) -> tuple[int, int]:
    height = client.tip_height()
    return height, client.block_header(height)["timestamp"]


def resolve_cutoff_height(client: ErigonClient, cutoff_epoch: int) -> int:
    return _resolve_cutoff(
        lambda n: int(client.get_block_by_number(n)["timestamp"], 16),
        client.block_number(),
        cutoff_epoch,
    )


def resolve_cutoff_height_bitcoin(client: EsploraClient, cutoff_epoch: int) -> int:
    return _resolve_cutoff(
        lambda n: client.block_header(n)["timestamp"],
        client.tip_height(),
        cutoff_epoch,
    )


def _first_block_at_or_after(
    client: SolanaClient, start: int, hi: int, *, window: int = _SOLANA_BLOCKS_RANGE
) -> int | None:
    lo = start
    while lo <= hi:
        end = min(lo + window - 1, hi)
        blocks = client.get_blocks(lo, end)
        if blocks:
            return blocks[0]
        lo = end + 1
    return None


def _last_block_at_or_before(
    client: SolanaClient, target: int, floor: int, *, window: int = _SOLANA_BLOCKS_RANGE
) -> int | None:
    hi = target
    while hi >= floor:
        start = max(floor, hi - window + 1)
        blocks = client.get_blocks(start, hi)
        if blocks:
            return blocks[-1]
        hi = start - 1
    return None


def _solana_head_block(client: SolanaClient, floor: int) -> int:
    head = client.get_slot()
    slot = _last_block_at_or_before(client, head, floor)
    if slot is None:
        raise CutoffResolutionError(
            f"solana archive has no block at or below the finalized head {head} "
            f"(first available {floor}): refusing to invent a head slot",
        )
    return slot


def resolve_head_slot(client: SolanaClient) -> tuple[int, int]:
    floor = client.get_first_available_block()
    slot = _solana_head_block(client, floor)
    return slot, client.get_block_time(slot)


def resolve_cutoff_slot(client: SolanaClient, cutoff_epoch: int) -> int:
    floor = client.get_first_available_block()
    head_slot = _solana_head_block(client, floor)

    floor_ts = client.get_block_time(floor)
    if floor_ts > cutoff_epoch:
        raise CutoffResolutionError(
            f"cutoff epoch {cutoff_epoch} is before the first available block ({floor}) "
            f"timestamp {floor_ts}: the archive does not reach back to the cutoff",
        )
    head_ts = client.get_block_time(head_slot)
    if cutoff_epoch > head_ts:
        raise CutoffResolutionError(
            f"cutoff epoch {cutoff_epoch} is after the head block ({head_slot}) timestamp "
            f"{head_ts}: refusing to clamp to the chain head",
        )

    lo, hi = floor, head_slot
    while lo < hi:
        mid = (lo + hi + 1) // 2
        s = _first_block_at_or_after(client, mid, hi)
        if s is None:
            hi = mid - 1
            continue
        if client.get_block_time(s) <= cutoff_epoch:
            lo = s
        else:
            hi = s - 1
    return lo


def resolve_block_date(client: ErigonClient, block_number: int) -> datetime.date:
    ts = int(client.get_block_by_number(block_number)["timestamp"], 16)
    return datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).date()


def resolve_block_date_bitcoin(client: EsploraClient, height: int) -> datetime.date:
    ts = client.block_header(height)["timestamp"]
    return datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).date()


def resolve_block_date_solana(client: SolanaClient, slot: int) -> datetime.date:
    ts = client.get_block_time(slot)
    return datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).date()
