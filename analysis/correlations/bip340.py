from dataclasses import dataclass
from hashlib import sha256

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER, SECP256K1


@dataclass(frozen=True)
class Candidate:
    target: str
    input_name: str | None
    nonce: int


def _tagged_hash(tag: bytes, msg: bytes) -> bytes:
    t = sha256(tag).digest()
    return sha256(t + t + msg).digest()


def candidates(d_blob: bytes, pubkey: bytes, msg_hash: bytes, curve: str) -> list[Candidate]:
    if curve not in CURVE_ORDER:
        raise ValueError(f"unknown curve {curve!r}: not in the frozen curve maps")
    if curve != SECP256K1:
        return []

    n = CURVE_ORDER[SECP256K1]
    field_bytes = CURVE_FIELD_BYTES[SECP256K1]
    if len(d_blob) != field_bytes:
        raise ValueError(
            f"d blob length {len(d_blob)} != field_bytes {field_bytes} for {curve!r}: "
            f"violates the fixed-width big-int contract",
        )
    if len(msg_hash) != field_bytes:
        raise ValueError(
            f"msg_hash blob length {len(msg_hash)} != field_bytes {field_bytes} for {curve!r}: "
            f"violates the fixed-width big-int contract",
        )

    if len(pubkey) == field_bytes:
        px = pubkey
        d_even = int.from_bytes(d_blob, "big")
    elif len(pubkey) == field_bytes + 1:
        px = pubkey[1:]
        d0 = int.from_bytes(d_blob, "big")
        if pubkey[0] == 0x02:
            d_even = d0
        elif pubkey[0] == 0x03:
            d_even = (n - d0) % n
        else:
            raise ValueError(
                f"unexpected SEC1 prefix {pubkey[0]:#04x} on a 33-byte pubkey (expected 0x02/0x03)",
            )
    else:
        raise ValueError(
            f"unexpected pubkey width {len(pubkey)} (expected {field_bytes} x-only "
            f"or {field_bytes + 1} compressed)",
        )

    d_eb = d_even.to_bytes(field_bytes, "big")
    m = msg_hash

    out: list[Candidate] = []

    def emit(name: str, input_name: str | None, k: int) -> None:
        k %= n
        if 1 <= k < n:
            out.append(Candidate(target=name, input_name=input_name, nonce=k))

    auxes = (("aux=0", bytes(field_bytes)), ("aux=1", (1).to_bytes(field_bytes, "big")))
    for aux_name, aux in auxes:
        aux_hash = _tagged_hash(b"BIP0340/aux", aux)
        t = bytes(a ^ b for a, b in zip(d_eb, aux_hash, strict=True))
        emit(
            "bip340:proper",
            aux_name,
            int.from_bytes(_tagged_hash(b"BIP0340/nonce", t + px + m), "big"),
        )
    no_aux = _tagged_hash(b"BIP0340/nonce", d_eb + px + m)
    emit("bip340:no-aux", None, int.from_bytes(no_aux, "big"))
    emit("bip340:untagged", None, int.from_bytes(sha256(d_eb + px + m).digest(), "big"))
    return out
