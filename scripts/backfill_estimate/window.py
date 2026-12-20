from __future__ import annotations

NONE = "none"
STEP = "step"
TILE = "tile"
SLIDE = "slide"
TILE2 = "tile2"
TILEHALF = "tilehalf"
MODES = (NONE, STEP, TILE, SLIDE, TILE2, TILEHALF)

STEP_MIN_STRIDE = 2


class WindowError(Exception):
    pass


def validate_traversal(mode: str, stride: int) -> None:
    if mode == STEP:
        if stride < STEP_MIN_STRIDE:
            raise WindowError(f"window-mode step requires --stride >= 2, got {stride}")
    elif mode in {NONE, TILE, SLIDE, TILE2, TILEHALF}:
        if stride != 0:
            raise WindowError(f"window-mode {mode} takes no --stride (got {stride})")
    else:
        raise WindowError(f"unknown window mode {mode!r} (want {'|'.join(MODES)})")


def count_windows(mode: str, count: int, n: int, stride: int) -> int:
    if n < 1:
        raise WindowError(f"window size n must be >= 1, got {n}")
    if count < n:
        raise WindowError(f"count {count} is below window size {n} (no window fits)")
    validate_traversal(mode, stride)
    if mode in {TILE2, TILEHALF} and n < 2:
        raise WindowError(
            f"window mode {mode} requires n >= 2 (n={n}: half-offset phase "
            "would collapse onto the base tiling)"
        )

    max_offset = count - n
    if mode == NONE:
        return 1
    if mode == SLIDE:
        return max_offset + 1
    if mode == STEP:
        return max_offset // stride + 1
    if mode == TILE:
        return max_offset // n + 1
    p = n // 2
    half = 0 if max_offset < p else (max_offset - p) // n + 1
    if mode == TILEHALF:
        return half
    return max_offset // n + 1 + half
