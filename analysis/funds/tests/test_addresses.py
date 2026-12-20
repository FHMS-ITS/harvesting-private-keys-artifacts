import hashlib
from enum import Enum

import pytest
from Crypto.Hash import RIPEMD160, SHA256  # noqa: S413

from analysis.funds import addresses
from analysis.funds.errors import AddressDerivationError


class _RefEncoding(Enum):
    BECH32 = 1
    BECH32M = 2


_REF_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_REF_BECH32M_CONST = 0x2BC830A3


def _ref_bech32_polymod(values):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _ref_bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _ref_bech32_verify_checksum(hrp, data):
    const = _ref_bech32_polymod(_ref_bech32_hrp_expand(hrp) + data)
    if const == 1:
        return _RefEncoding.BECH32
    if const == _REF_BECH32M_CONST:
        return _RefEncoding.BECH32M
    return None


def _ref_bech32_create_checksum(hrp, data, spec):
    values = _ref_bech32_hrp_expand(hrp) + data
    const = _REF_BECH32M_CONST if spec == _RefEncoding.BECH32M else 1
    polymod = _ref_bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _ref_bech32_encode(hrp, data, spec):
    combined = data + _ref_bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join([_REF_CHARSET[d] for d in combined])


def _ref_bech32_decode(bech):
    if (any(ord(x) < 33 or ord(x) > 126 for x in bech)) or (
        bech.lower() != bech and bech.upper() != bech
    ):
        return (None, None, None)
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech) or len(bech) > 90:
        return (None, None, None)
    if not all(x in _REF_CHARSET for x in bech[pos + 1 :]):
        return (None, None, None)
    hrp = bech[:pos]
    data = [_REF_CHARSET.find(x) for x in bech[pos + 1 :]]
    spec = _ref_bech32_verify_checksum(hrp, data)
    if spec is None:
        return (None, None, None)
    return (hrp, data[:-6], spec)


def _ref_convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _ref_decode(hrp, addr):
    hrpgot, data, spec = _ref_bech32_decode(addr)
    if hrpgot != hrp:
        return (None, None)
    decoded = _ref_convertbits(data[1:], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return (None, None)
    if data[0] > 16:
        return (None, None)
    if data[0] == 0 and len(decoded) != 20 and len(decoded) != 32:
        return (None, None)
    if (data[0] == 0 and spec != _RefEncoding.BECH32) or (
        data[0] != 0 and spec != _RefEncoding.BECH32M
    ):
        return (None, None)
    return (data[0], decoded)


def _ref_encode(hrp, witver, witprog):
    spec = _RefEncoding.BECH32 if witver == 0 else _RefEncoding.BECH32M
    ret = _ref_bech32_encode(hrp, [witver] + _ref_convertbits(witprog, 8, 5), spec)
    if _ref_decode(hrp, ret) == (None, None):
        return None
    return ret


EIP55_EXAMPLES = (
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
)


G_COMPRESSED = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
)
G_UNCOMPRESSED = bytes.fromhex(
    "04"
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
)
G_EVM_ADDRESS = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
G_P2PKH = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
G_P2PKH_UNCOMPRESSED = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"


@pytest.mark.parametrize("checksummed", EIP55_EXAMPLES)
def test_eip55_checksum_reproduces_each_spec_example(checksummed):
    lowercased = checksummed.lower()
    assert addresses.eip55_checksum(lowercased) == checksummed


def test_evm_address_from_compressed_pubkey_matches_published_vector():
    assert addresses.evm_address(G_COMPRESSED) == G_EVM_ADDRESS


def test_evm_address_accepts_uncompressed_sec1_too():
    assert addresses.evm_address(G_UNCOMPRESSED) == G_EVM_ADDRESS


BIP173_P2WPKH_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BIP173_P2WPKH_PROGRAM = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")


def test_bech32_p2wpkh_matches_bip173_vector():
    got = addresses.bech32_encode("bc", 0, BIP173_P2WPKH_PROGRAM)
    assert got == BIP173_P2WPKH_ADDRESS


def test_bech32_p2wpkh_matches_reference_oracle():
    expected = _ref_encode("bc", 0, list(BIP173_P2WPKH_PROGRAM))
    assert addresses.bech32_encode("bc", 0, BIP173_P2WPKH_PROGRAM) == expected


def test_bitcoin_p2pkh_matches_published_privkey1_vector():
    assert addresses.bitcoin_addresses(G_COMPRESSED)["p2pkh"] == G_P2PKH


def test_bitcoin_p2wpkh_via_dict_matches_bip173_vector():
    assert addresses.bitcoin_addresses(G_COMPRESSED)["p2wpkh"] == BIP173_P2WPKH_ADDRESS


BIP341_INTERNAL_X = bytes.fromhex(
    "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d",
)
BIP341_TWEAK = bytes.fromhex(
    "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70",
)
BIP341_OUTPUT_KEY = bytes.fromhex(
    "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
)
BIP341_ADDRESS = "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5"


def test_taproot_tweak_matches_bip341_tweak_vector():
    assert addresses._tagged_hash("TapTweak", BIP341_INTERNAL_X) == BIP341_TWEAK


def test_taproot_output_key_matches_bip341_vector():
    compressed = b"\x02" + BIP341_INTERNAL_X
    assert addresses._taproot_output_key(compressed) == BIP341_OUTPUT_KEY


def test_bitcoin_p2tr_matches_bip341_address_vector():
    compressed = b"\x02" + BIP341_INTERNAL_X
    assert addresses.bitcoin_addresses(compressed)["p2tr"] == BIP341_ADDRESS


BIP143_PUBKEY = bytes.fromhex(
    "03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873",
)
BIP143_KEYHASH = bytes.fromhex("79091972186c449eb1ded22b78e40d009bdf0089")
BIP143_REDEEM_SCRIPTHASH = bytes.fromhex("4733f37cf4db86fbc2efed2500b4f4e49f312023")


def _base58check_decode(address: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in address:
        number = number * 58 + alphabet.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_ones = len(address) - len(address.lstrip("1"))
    full = b"\x00" * leading_ones + body
    payload, checksum = full[:-4], full[-4:]
    expected = SHA256.new(SHA256.new(payload).digest()).digest()[:4]
    assert checksum == expected, "base58check checksum mismatch"
    return payload


def test_p2sh_p2wpkh_hash160_layers_match_bip143():
    addr = addresses.bitcoin_addresses(BIP143_PUBKEY)["p2sh-p2wpkh"]
    payload = _base58check_decode(addr)
    assert payload[0] == 0x05
    assert payload[1:] == BIP143_REDEEM_SCRIPTHASH
    keyhash = RIPEMD160.new(SHA256.new(BIP143_PUBKEY).digest()).digest()
    assert keyhash == BIP143_KEYHASH


def test_p2pkh_decodes_to_version0_and_known_keyhash():
    payload = _base58check_decode(G_P2PKH)
    assert payload[0] == 0x00
    assert payload[1:] == BIP173_P2WPKH_PROGRAM


def test_bitcoin_p2pkh_uncompressed_matches_published_privkey1_vector():
    assert addresses.bitcoin_addresses(G_COMPRESSED)["p2pkh-uncompressed"] == G_P2PKH_UNCOMPRESSED


def test_bitcoin_p2pkh_uncompressed_decodes_to_version0_and_uncompressed_keyhash():
    payload = _base58check_decode(G_P2PKH_UNCOMPRESSED)
    assert payload[0] == 0x00
    uncompressed_keyhash = RIPEMD160.new(SHA256.new(G_UNCOMPRESSED).digest()).digest()
    assert payload[1:] == uncompressed_keyhash
    assert uncompressed_keyhash != BIP173_P2WPKH_PROGRAM


def test_bitcoin_p2pk_address_is_the_pubkey_hex():
    result = addresses.bitcoin_addresses(G_COMPRESSED)
    assert result["p2pk"] == G_COMPRESSED.hex()
    assert result["p2pk-uncompressed"] == G_UNCOMPRESSED.hex()


def test_bitcoin_p2pk_script_pubkeys_frame_the_pubkey_and_checksig():
    spk = addresses.bitcoin_script_pubkeys(G_COMPRESSED)
    assert spk["p2pk"] == b"\x21" + G_COMPRESSED + b"\xac"
    assert spk["p2pk-uncompressed"] == b"\x41" + G_UNCOMPRESSED + b"\xac"


def test_bitcoin_p2pkh_uncompressed_script_pubkey_frames_the_uncompressed_keyhash():
    spk = addresses.bitcoin_script_pubkeys(G_COMPRESSED)["p2pkh-uncompressed"]
    uncompressed_keyhash = RIPEMD160.new(SHA256.new(G_UNCOMPRESSED).digest()).digest()
    assert spk == b"\x76\xa9\x14" + uncompressed_keyhash + b"\x88\xac"
    assert spk[3:23] == _base58check_decode(G_P2PKH_UNCOMPRESSED)[1:]


def test_bitcoin_addresses_and_script_pubkeys_have_identical_keys():
    a = addresses.bitcoin_addresses(G_COMPRESSED)
    s = addresses.bitcoin_script_pubkeys(G_COMPRESSED)
    assert set(a) == set(s)


def test_no_uncompressed_segwit_or_taproot_is_derived():
    keys = set(addresses.bitcoin_script_pubkeys(G_COMPRESSED))
    assert keys == {
        "p2pkh",
        "p2sh-p2wpkh",
        "p2wpkh",
        "p2tr",
        "p2pk",
        "p2pk-uncompressed",
        "p2pkh-uncompressed",
    }
    assert not any("wpkh-uncompressed" in k or "wsh-uncompressed" in k for k in keys)
    assert "p2tr-uncompressed" not in keys


BIP350_P2TR_ADDRESS = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
BIP350_P2TR_PROGRAM = bytes.fromhex(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
)


def test_bech32m_p2tr_matches_bip350_vector():
    assert addresses.bech32_encode("bc", 1, BIP350_P2TR_PROGRAM) == BIP350_P2TR_ADDRESS


def test_bech32m_p2tr_matches_reference_oracle():
    expected = _ref_encode("bc", 1, list(BIP350_P2TR_PROGRAM))
    assert addresses.bech32_encode("bc", 1, BIP350_P2TR_PROGRAM) == expected


def test_v1_program_uses_bech32m_not_bech32_checksum():
    bech32m = _ref_encode("bc", 1, list(BIP350_P2TR_PROGRAM))
    data = [1, *_ref_convertbits(list(BIP350_P2TR_PROGRAM), 8, 5)]
    bech32_wrong = _ref_bech32_encode("bc", data, _RefEncoding.BECH32)
    assert bech32m != bech32_wrong
    assert addresses.bech32_encode("bc", 1, BIP350_P2TR_PROGRAM) == bech32m


BIP350_INVALID_BECH32_FOR_V1 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd"


def test_bip350_invalid_bech32_for_v1_fails_bech32m_validation():
    witver, _ = _ref_decode("bc", BIP350_INVALID_BECH32_FOR_V1)
    assert witver is None


@pytest.mark.parametrize("chain", ["ethereum", "gnosis", "polygon", "bsc"])
def test_addresses_for_chain_evm_returns_single_address_typed_none(chain):
    result = addresses.addresses_for_chain(G_COMPRESSED, "secp256k1", "ecdsa", chain)
    assert result == {None: G_EVM_ADDRESS}


def test_addresses_for_chain_bitcoin_returns_all_seven_typed():
    result = addresses.addresses_for_chain(G_COMPRESSED, "secp256k1", "ecdsa", "bitcoin")
    assert set(result) == {
        "p2pkh",
        "p2sh-p2wpkh",
        "p2wpkh",
        "p2tr",
        "p2pk",
        "p2pk-uncompressed",
        "p2pkh-uncompressed",
    }
    assert result["p2pkh"] == G_P2PKH
    assert result["p2wpkh"] == BIP173_P2WPKH_ADDRESS
    assert result["p2pkh-uncompressed"] == G_P2PKH_UNCOMPRESSED


def test_addresses_for_chain_unknown_curve_fails_loud():
    with pytest.raises(AddressDerivationError, match=r"secp256k1|curve"):
        addresses.addresses_for_chain(G_COMPRESSED, "secp256r1", "ecdsa", "ethereum")


def test_addresses_for_chain_unknown_algo_fails_loud():
    with pytest.raises(AddressDerivationError, match=r"ecdsa|algo"):
        addresses.addresses_for_chain(G_COMPRESSED, "secp256k1", "schnorr", "ethereum")


def test_addresses_for_chain_unknown_chain_fails_loud():
    with pytest.raises(AddressDerivationError, match=r"chain|solana"):
        addresses.addresses_for_chain(G_COMPRESSED, "secp256k1", "ecdsa", "solana")


def test_addresses_for_chain_malformed_pubkey_fails_loud():
    bad = b"\x02" + b"\x00" * 10
    with pytest.raises(AddressDerivationError):
        addresses.addresses_for_chain(bad, "secp256k1", "ecdsa", "ethereum")


def test_evm_address_malformed_pubkey_fails_loud():
    with pytest.raises(AddressDerivationError):
        addresses.evm_address(b"\x09" * 33)


def test_bitcoin_addresses_malformed_pubkey_fails_loud():
    with pytest.raises(AddressDerivationError):
        addresses.bitcoin_addresses(b"")


def _bech32_program(hrp: str, addr: str) -> bytes:
    _witver, program = _ref_decode(hrp, addr)
    assert program is not None, f"{addr!r} did not decode under {hrp!r}"
    return bytes(program)


def test_bitcoin_script_pubkeys_p2pkh_bytes_and_embedded_hash():
    spk = addresses.bitcoin_script_pubkeys(G_COMPRESSED)["p2pkh"]
    embedded = _base58check_decode(addresses.bitcoin_addresses(G_COMPRESSED)["p2pkh"])[1:]
    assert spk == b"\x76\xa9\x14" + embedded + b"\x88\xac"
    assert embedded == BIP173_P2WPKH_PROGRAM


def test_bitcoin_script_pubkeys_p2sh_p2wpkh_bytes_and_embedded_hash():
    spk = addresses.bitcoin_script_pubkeys(G_COMPRESSED)["p2sh-p2wpkh"]
    embedded = _base58check_decode(addresses.bitcoin_addresses(G_COMPRESSED)["p2sh-p2wpkh"])[1:]
    assert spk == b"\xa9\x14" + embedded + b"\x87"
    keyhash_g = RIPEMD160.new(SHA256.new(G_COMPRESSED).digest()).digest()
    redeem_scripthash = RIPEMD160.new(SHA256.new(b"\x00\x14" + keyhash_g).digest()).digest()
    assert embedded == redeem_scripthash


def test_bitcoin_script_pubkeys_p2wpkh_bytes_and_embedded_program():
    spk = addresses.bitcoin_script_pubkeys(G_COMPRESSED)["p2wpkh"]
    program = _bech32_program("bc", addresses.bitcoin_addresses(G_COMPRESSED)["p2wpkh"])
    assert spk == b"\x00\x14" + program
    assert program == BIP173_P2WPKH_PROGRAM


def test_bitcoin_script_pubkeys_p2tr_bytes_and_embedded_program():
    internal = b"\x02" + BIP341_INTERNAL_X
    spk = addresses.bitcoin_script_pubkeys(internal)["p2tr"]
    program = _bech32_program("bc", addresses.bitcoin_addresses(internal)["p2tr"])
    assert spk == b"\x51\x20" + program
    assert program == BIP341_OUTPUT_KEY


def test_bitcoin_script_pubkeys_keys_match_bitcoin_addresses_keys():
    assert set(addresses.bitcoin_script_pubkeys(G_COMPRESSED)) == set(
        addresses.bitcoin_addresses(G_COMPRESSED),
    )


def test_bitcoin_script_pubkeys_malformed_pubkey_fails_loud():
    with pytest.raises(AddressDerivationError):
        addresses.bitcoin_script_pubkeys(b"\x02" + b"\x00" * 10)


_CIP19_PAYMENT_CRED = bytes.fromhex("9493315cd92eb5d8c4304e67b7e16ae36d61d34502694657811a2c8e")
_CIP19_STAKE_CRED = bytes.fromhex("337b62cfff6403a06a3acbc34f8c46003c69fe79a3628cefa9c47251")
_CIP19_ENTERPRISE_ADDR = "addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl8"
_CIP19_REWARD_ADDR = "stake1uyehkck0lajq8gr28t9uxnuvgcqrc6070x3k9r8048z8y5gh6ffgw"

_SPL_TOKEN_PUBKEY = bytes.fromhex(
    "06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9"
)
_SPL_TOKEN_ADDRESS = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"


def test_solana_address_system_program_all_zero_key():
    assert addresses.solana_address(bytes(32)) == "1" * 32


def test_solana_address_matches_spl_token_program_vector():
    assert addresses.solana_address(_SPL_TOKEN_PUBKEY) == _SPL_TOKEN_ADDRESS


def test_solana_address_wrong_length_fails_loud():
    with pytest.raises(AddressDerivationError):
        addresses.solana_address(bytes(31))


def test_cardano_payment_credential_matches_independent_blake2b224():
    pk = bytes(range(32))
    got = addresses.cardano_payment_credential(pk)
    assert got == hashlib.blake2b(pk, digest_size=28).digest()
    assert len(got) == addresses._BLAKE2B_224_BYTES == 28


def test_cardano_stake_credential_equals_payment_credential_for_same_key():
    pk = bytes(range(1, 33))
    assert addresses.cardano_stake_credential(pk) == addresses.cardano_payment_credential(pk)


@pytest.mark.parametrize("fn", ["cardano_payment_credential", "cardano_stake_credential"])
def test_cardano_credential_wrong_length_fails_loud(fn):
    with pytest.raises(AddressDerivationError):
        getattr(addresses, fn)(bytes(31))


def test_cardano_enterprise_address_matches_cip19_vector():
    assert addresses.cardano_enterprise_addr(_CIP19_PAYMENT_CRED) == _CIP19_ENTERPRISE_ADDR


def test_cardano_reward_address_matches_cip19_vector():
    assert addresses.cardano_stake_addr(_CIP19_STAKE_CRED) == _CIP19_REWARD_ADDR


@pytest.mark.parametrize("fn", ["cardano_enterprise_addr", "cardano_stake_addr"])
def test_cardano_address_wrong_credential_length_fails_loud(fn):
    with pytest.raises(AddressDerivationError):
        getattr(addresses, fn)(bytes(27))


def test_ed25519_key_derives_both_solana_and_cardano_addresses():
    pk = _SPL_TOKEN_PUBKEY
    assert addresses.solana_address(pk) == _SPL_TOKEN_ADDRESS
    payment = addresses.cardano_payment_credential(pk)
    stake = addresses.cardano_stake_credential(pk)
    assert payment == stake
    assert addresses.cardano_enterprise_addr(payment).startswith("addr1")
    assert addresses.cardano_stake_addr(stake).startswith("stake1")
