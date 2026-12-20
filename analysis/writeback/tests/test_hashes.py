import pytest

from analysis.correlations import hashes


def test_keccak256_known_vector_is_genuine_keccak_not_nist_sha3():
    digest = hashes.MENU["keccak256"](b"")
    assert digest.hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def test_sha256_known_vector():
    digest = hashes.MENU["sha256"](b"")
    assert digest.hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha3_256_is_present_and_distinct_from_keccak256():
    nist = hashes.MENU["sha3_256"](b"")
    keccak = hashes.MENU["keccak256"](b"")
    assert nist.hex() == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert nist != keccak


def test_ripemd160_known_vector():
    digest = hashes.MENU["ripemd160"](b"")
    assert digest.hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"


def test_hash160_is_ripemd160_of_sha256_bitcoin_composite():
    data = b"hello"
    expected = hashes.MENU["ripemd160"](hashes.MENU["sha256"](data))
    assert hashes.MENU["hash160"](data) == expected
    assert len(hashes.MENU["hash160"](data)) == 20


def test_hash256_is_double_sha256_bitcoin_composite():
    data = b"hello"
    expected = hashes.MENU["sha256"](hashes.MENU["sha256"](data))
    assert hashes.MENU["hash256"](data) == expected
    assert len(hashes.MENU["hash256"](data)) == 32


def test_menu_covers_the_documented_family_a_algorithms():
    expected = {
        "md5",
        "sha1",
        "sha256",
        "sha384",
        "sha512",
        "sha3_256",
        "sha3_512",
        "keccak256",
        "ripemd160",
        "blake2b",
        "blake2s",
        "hash160",
        "hash256",
    }
    assert set(hashes.MENU) == expected


def test_unconstructible_algorithm_fails_loud_at_build():
    with pytest.raises(ValueError, match=r"unavailable|not available|construct"):
        hashes.build_hashlib_digest("not_a_real_hash_algorithm")
