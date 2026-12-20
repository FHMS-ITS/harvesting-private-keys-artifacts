import datetime
from collections.abc import Sequence
from dataclasses import dataclass

from analysis.funds.errors import IncompleteHistoryError, ReconciliationError


@dataclass(frozen=True)
class Measures:
    balance_at_cutoff: int
    total_volume: int
    max_balance: int


def fold_deltas(deltas: Sequence[int]) -> Measures:
    running = 0
    total_volume = 0
    max_balance = 0
    for index, delta in enumerate(deltas):
        if delta > 0:
            total_volume += delta
        running += delta
        if running < 0:
            raise IncompleteHistoryError(
                f"running balance went negative ({running}) at delta index {index} "
                f"(value {delta}): the value-delta history is incomplete or "
                "misordered — a complete, time-ordered history cannot spend more "
                "than it holds",
            )
        max_balance = max(max_balance, running)
    return Measures(
        balance_at_cutoff=running,
        total_volume=total_volume,
        max_balance=max_balance,
    )


def running_balance_series(
    dated_deltas: Sequence[tuple[datetime.date, int]],
) -> list[tuple[datetime.date, int]]:
    by_day: dict[datetime.date, int] = {}
    running = 0
    for index, (day, delta) in enumerate(dated_deltas):
        running += delta
        if running < 0:
            raise IncompleteHistoryError(
                f"running balance went negative ({running}) at delta index {index} "
                f"(value {delta}, day {day.isoformat()}): the value-delta history is "
                "incomplete or misordered — a complete, time-ordered history cannot "
                "spend more than it holds",
            )
        by_day[day] = running
    return sorted(by_day.items())


def encode_base_unit(value: int) -> bytes:
    if value < 0:
        raise ValueError(
            f"base units are non-negative; cannot encode {value} as a minimal big-endian BLOB",
        )
    return value.to_bytes((value.bit_length() + 7) // 8, byteorder="big")


def reconcile(folded_balance: int, authoritative_balance: int, *, context: str) -> None:
    if folded_balance != authoritative_balance:
        raise ReconciliationError(
            f"folded balance {folded_balance} != authoritative balance "
            f"{authoritative_balance} for {context}: the value-flow set is "
            "incomplete; refusing to emit the (smaller) folded number",
        )
