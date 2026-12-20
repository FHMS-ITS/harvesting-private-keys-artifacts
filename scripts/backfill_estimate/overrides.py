from __future__ import annotations

import copy
import json


class OverrideError(Exception):
    pass


def _parse_value(raw: str):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def apply_set(d: dict, dotted: str) -> None:
    key, sep, raw = dotted.partition("=")
    if sep != "=":
        raise OverrideError(f"--set must be key=value, got {dotted!r}")
    parts = key.split(".")
    if not all(parts):
        raise OverrideError(f"--set has an empty path segment: {dotted!r}")
    node = d
    for p in parts[:-1]:
        child = node.get(p)
        if child is None:
            child = {}
            node[p] = child
        elif not isinstance(child, dict):
            raise OverrideError(f"--set {key}: {p!r} is not an object")
        node = child
    node[parts[-1]] = _parse_value(raw)


def apply_sets(raw: dict, sets: list[str]) -> dict:
    out = copy.deepcopy(raw)
    for s in sets:
        apply_set(out, s)
    return out
