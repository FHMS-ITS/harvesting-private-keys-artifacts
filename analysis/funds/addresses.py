import base58
import bech32
import bech32m
from coincurve import PublicKey, PublicKeyXOnly
from Crypto.Hash import RIPEMD160, SHA256, BLAKE2b, keccak  # noqa: S413

from analysis.funds.errors import AddressDerivationError

_ED25519_KEY_LEN = 32
_BLAKE2B_224_BYTES = 28
_CARDANO_ENTERPRISE_HEADER = 0x61
_CARDANO_REWARD_HEADER = 0xE1
_CARDANO_ADDR_HRP = "addr"
_CARDANO_STAKE_HRP = "stake"

_EVM_CHAINS = frozenset({"ethereum", "gnosis", "polygon", "bsc"})
_BITCOIN_CHAIN = "bitcoin"

BITCOIN_SCRIPT_COVERAGE = "btc-scripts/v2+p2pk+uncompressed-p2pkh"

_REQUIRED_CURVE = "secp256k1"
_REQUIRED_ALGO = "ecdsa"

_EVM_ADDRESS_HEX_LEN = 40
_EIP55_UPPERCASE_THRESHOLD = 8


def _parse_pubkey(pubkey_sec1: bytes) -> PublicKey:
    try:
        return PublicKey(pubkey_sec1)
    except ValueError as exc:
        raise AddressDerivationError(
            f"malformed SEC1 public key (length {len(pubkey_sec1)}): {exc}",
        ) from exc


def eip55_checksum(lowercase_hex_address: str) -> str:
    if not lowercase_hex_address.startswith("0x"):
        raise ValueError(
            f"EIP-55 input must start with '0x', got {lowercase_hex_address!r}",
        )
    body = lowercase_hex_address[2:]
    if len(body) != _EVM_ADDRESS_HEX_LEN or any(c not in "0123456789abcdef" for c in body):
        raise ValueError(
            f"EIP-55 input must be '0x' + 40 lowercase hex digits, got {lowercase_hex_address!r}",
        )
    digest = keccak.new(digest_bits=256)
    digest.update(body.encode("ascii"))
    hash_hex = digest.hexdigest()[:_EVM_ADDRESS_HEX_LEN]
    out = ["0x"]
    for nibble, hash_nibble in zip(body, hash_hex, strict=True):
        upper = int(hash_nibble, 16) >= _EIP55_UPPERCASE_THRESHOLD
        out.append(nibble.upper() if upper else nibble)
    return "".join(out)


def _keccak256(data: bytes) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return digest.digest()


def evm_address(pubkey_sec1: bytes) -> str:
    uncompressed = _parse_pubkey(pubkey_sec1).format(compressed=False)
    xy = uncompressed[1:]
    address_bytes = _keccak256(xy)[-20:]
    return eip55_checksum("0x" + address_bytes.hex())


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    try:
        return bech32m.encode(hrp, witver, witprog)
    except bech32m.DecodeError as exc:
        raise AddressDerivationError(
            f"bech32m segwit encode failed for hrp={hrp!r} witver={witver} "
            f"witprog_len={len(witprog)}: {exc}",
        ) from exc


def _sha256(data: bytes) -> bytes:
    return SHA256.new(data).digest()


def _hash160(data: bytes) -> bytes:
    return RIPEMD160.new(_sha256(data)).digest()


def _base58check(payload: bytes) -> str:
    return base58.b58encode_check(payload).decode("ascii")


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = _sha256(tag.encode("ascii"))
    return _sha256(tag_hash + tag_hash + msg)


def _taproot_output_key(compressed_pubkey: bytes) -> bytes:
    internal_x = compressed_pubkey[1:]
    output_key = PublicKeyXOnly(internal_x)
    output_key.tweak_add(_tagged_hash("TapTweak", internal_x))
    return output_key.format()


class _BitcoinKeyMaterial:
    def __init__(self, compressed: bytes, uncompressed: bytes) -> None:
        self.compressed = compressed
        self.uncompressed = uncompressed
        self.keyhash = _hash160(compressed)
        self.uncompressed_keyhash = _hash160(uncompressed)
        self.redeem_scripthash = _hash160(b"\x00\x14" + self.keyhash)
        self.output_key_x = _taproot_output_key(compressed)


def _bitcoin_key_material(pubkey_sec1: bytes) -> _BitcoinKeyMaterial:
    pubkey = _parse_pubkey(pubkey_sec1)
    return _BitcoinKeyMaterial(pubkey.format(compressed=True), pubkey.format(compressed=False))


def bitcoin_addresses(pubkey_sec1: bytes) -> dict[str, str]:
    material = _bitcoin_key_material(pubkey_sec1)
    return {
        "p2pkh": _base58check(b"\x00" + material.keyhash),
        "p2sh-p2wpkh": _base58check(b"\x05" + material.redeem_scripthash),
        "p2wpkh": bech32_encode("bc", 0, material.keyhash),
        "p2tr": bech32_encode("bc", 1, material.output_key_x),
        "p2pk": material.compressed.hex(),
        "p2pk-uncompressed": material.uncompressed.hex(),
        "p2pkh-uncompressed": _base58check(b"\x00" + material.uncompressed_keyhash),
    }


def bitcoin_script_pubkeys(pubkey_sec1: bytes) -> dict[str, bytes]:
    material = _bitcoin_key_material(pubkey_sec1)
    return {
        "p2pkh": b"\x76\xa9\x14" + material.keyhash + b"\x88\xac",
        "p2sh-p2wpkh": b"\xa9\x14" + material.redeem_scripthash + b"\x87",
        "p2wpkh": b"\x00\x14" + material.keyhash,
        "p2tr": b"\x51\x20" + material.output_key_x,
        "p2pk": b"\x21" + material.compressed + b"\xac",
        "p2pk-uncompressed": b"\x41" + material.uncompressed + b"\xac",
        "p2pkh-uncompressed": b"\x76\xa9\x14" + material.uncompressed_keyhash + b"\x88\xac",
    }


_XONLY_KEY_LEN = 32


def taproot_from_output_key(output_key_x: bytes) -> tuple[str, bytes]:
    if len(output_key_x) != _XONLY_KEY_LEN:
        raise AddressDerivationError(
            f"taproot output key must be {_XONLY_KEY_LEN} x-only bytes, got {len(output_key_x)}",
        )
    return bech32_encode("bc", 1, output_key_x), b"\x51\x20" + output_key_x


def solana_address(pubkey: bytes) -> str:
    if len(pubkey) != _ED25519_KEY_LEN:
        raise AddressDerivationError(
            f"solana address needs a {_ED25519_KEY_LEN}-byte ed25519 key, got {len(pubkey)}",
        )
    return base58.b58encode(pubkey).decode("ascii")


def _blake2b_224(data: bytes) -> bytes:
    return BLAKE2b.new(digest_bits=224, data=data).digest()


def cardano_payment_credential(pubkey: bytes) -> bytes:
    if len(pubkey) != _ED25519_KEY_LEN:
        raise AddressDerivationError(
            f"cardano payment credential needs a {_ED25519_KEY_LEN}-byte key, got {len(pubkey)}",
        )
    return _blake2b_224(pubkey)


def cardano_stake_credential(pubkey: bytes) -> bytes:
    if len(pubkey) != _ED25519_KEY_LEN:
        raise AddressDerivationError(
            f"cardano stake credential needs a {_ED25519_KEY_LEN}-byte key, got {len(pubkey)}",
        )
    return _blake2b_224(pubkey)


def _cardano_bech32(hrp: str, header: int, credential: bytes) -> str:
    data = bech32.convertbits(bytes([header]) + credential, 8, 5)
    if data is None:
        raise AddressDerivationError(
            f"bech32 convertbits failed for cardano {hrp!r} address (header {header:#04x})",
        )
    return bech32.bech32_encode(hrp, data)


def cardano_enterprise_addr(payment_cred: bytes) -> str:
    if len(payment_cred) != _BLAKE2B_224_BYTES:
        raise AddressDerivationError(
            f"cardano enterprise address needs a {_BLAKE2B_224_BYTES}-byte credential, "
            f"got {len(payment_cred)}",
        )
    return _cardano_bech32(_CARDANO_ADDR_HRP, _CARDANO_ENTERPRISE_HEADER, payment_cred)


def cardano_stake_addr(stake_cred: bytes) -> str:
    if len(stake_cred) != _BLAKE2B_224_BYTES:
        raise AddressDerivationError(
            f"cardano reward address needs a {_BLAKE2B_224_BYTES}-byte credential, "
            f"got {len(stake_cred)}",
        )
    return _cardano_bech32(_CARDANO_STAKE_HRP, _CARDANO_REWARD_HEADER, stake_cred)


def addresses_for_chain(
    pubkey_sec1: bytes,
    curve: str,
    algo: str,
    chain: str,
) -> dict[str | None, str]:
    if curve != _REQUIRED_CURVE:
        raise AddressDerivationError(
            f"chain {chain!r} is secp256k1-only; cannot derive an address for "
            f"curve {curve!r} (expected {_REQUIRED_CURVE!r})",
        )
    if algo != _REQUIRED_ALGO:
        raise AddressDerivationError(
            f"chain {chain!r} is ECDSA-only; cannot derive an address for algo "
            f"{algo!r} (expected {_REQUIRED_ALGO!r})",
        )
    if chain in _EVM_CHAINS:
        return {None: evm_address(pubkey_sec1)}
    if chain == _BITCOIN_CHAIN:
        return dict(bitcoin_addresses(pubkey_sec1))
    known = ", ".join([*sorted(_EVM_CHAINS), _BITCOIN_CHAIN])
    raise AddressDerivationError(
        f"unknown chain {chain!r}; known funds chains: {known}",
    )
