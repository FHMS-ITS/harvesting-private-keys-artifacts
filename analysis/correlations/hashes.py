import hashlib
from collections.abc import Callable

from Crypto.Hash import keccak  # noqa: S413

Digest = Callable[[bytes], bytes]

_HASHLIB_ALGORITHMS = (
    "md5",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "sha3_512",
    "ripemd160",
    "blake2b",
    "blake2s",
)


def build_hashlib_digest(algorithm: str) -> Digest:
    try:
        hashlib.new(algorithm)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"hash algorithm {algorithm!r} is unavailable in this environment; "
            "refusing to silently drop the correlation target",
        ) from exc

    def digest(data: bytes, _algorithm: str = algorithm) -> bytes:
        h = hashlib.new(_algorithm)
        h.update(data)
        return h.digest()

    return digest


def _keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def _build_menu() -> dict[str, Digest]:
    menu: dict[str, Digest] = {alg: build_hashlib_digest(alg) for alg in _HASHLIB_ALGORITHMS}
    menu["keccak256"] = _keccak256
    sha256 = menu["sha256"]
    ripemd160 = menu["ripemd160"]
    menu["hash160"] = lambda data: ripemd160(sha256(data))
    menu["hash256"] = lambda data: sha256(sha256(data))
    return menu


MENU: dict[str, Digest] = _build_menu()
