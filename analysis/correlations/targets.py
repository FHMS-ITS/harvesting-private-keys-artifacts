from dataclasses import dataclass

from analysis.correlations import bip340, hashes, rfc6979
from analysis.nspace import nonce_value_nspace

CROSS_FIELD = "cross-field"


@dataclass(frozen=True)
class Target:
    name: str
    input_name: str | None
    value: bytes
    width_bits: int
    tail_value: bytes | None = None
    tail_width_bits: int | None = None


def _byte_target(name: str, input_name: str | None, raw: bytes) -> Target:
    return Target(name=name, input_name=input_name, value=raw, width_bits=len(raw) * 8)


def _hash_and_cross_field(value: bytes, input_name: str) -> list[Target]:
    out = [_byte_target(algo, input_name, digest(value)) for algo, digest in hashes.MENU.items()]
    out.append(_byte_target(CROSS_FIELD, input_name, value))
    return out


def per_key_targets(*, pubkey: bytes, d: bytes) -> list[Target]:
    return _hash_and_cross_field(pubkey, "pubkey") + _hash_and_cross_field(d, "d")


def per_sig_targets(
    *, msg_hash: bytes, r: bytes, s: bytes, d: bytes, pubkey: bytes, curve: str
) -> list[Target]:
    out: list[Target] = []
    out += _hash_and_cross_field(msg_hash, "msg_hash")
    for value, input_name in ((r, "r"), (s, "s")):
        out += [
            _byte_target(algo, input_name, digest(value)) for algo, digest in hashes.MENU.items()
        ]
    for candidate in rfc6979.candidates(d, msg_hash, curve):
        value, width = nonce_value_nspace(candidate.nonce.to_bytes(len(d), "big"), curve)
        out.append(Target(name=candidate.target, input_name=None, value=value, width_bits=width))
    for candidate in bip340.candidates(d, pubkey, msg_hash, curve):
        value, width = nonce_value_nspace(candidate.nonce.to_bytes(len(d), "big"), curve)
        out.append(
            Target(
                name=candidate.target,
                input_name=candidate.input_name,
                value=value,
                width_bits=width,
            )
        )
    return out
