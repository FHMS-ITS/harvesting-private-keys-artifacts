import re
from pathlib import Path

from analysis.bundle import curves as schema

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CURVE_GO = _REPO_ROOT / "internal" / "curve" / "curve.go"
_EDDSA_GO = _REPO_ROOT / "internal" / "eddsa" / "eddsa.go"

_GO_BLOCK_BY_CURVE = {
    schema.SECP256K1: "Secp256k1",
    schema.SECP256R1: "Secp256r1",
    schema.SECP384R1: "Secp384r1",
    schema.SECP521R1: "Secp521r1",
    schema.BRAINPOOL_P256R1: "BrainpoolP256r1",
    schema.BRAINPOOL_P384R1: "BrainpoolP384r1",
    schema.BRAINPOOL_P512R1: "BrainpoolP512r1",
}

_EDDSA_GO_VAR_BY_CURVE = {
    schema.EDWARDS25519: "ed25519Order",
    schema.EDWARDS448: "ed448Order",
}


def _read_order_from_go(block_name: str) -> int:
    text = _CURVE_GO.read_text()
    block = re.search(rf"{block_name}:\s*\{{(.+?)\}}", text, re.DOTALL)
    if block is None:
        raise AssertionError(f"could not locate the {block_name} block in curve.go")
    n_match = re.search(r'n:\s*mustHex\("([0-9A-Fa-f]+)"\)', block.group(1))
    if n_match is None:
        raise AssertionError(f"could not locate n: in the {block_name} block")
    return int(n_match.group(1), 16)


def _read_eddsa_order_from_go(var_name: str) -> int:
    text = _EDDSA_GO.read_text()
    m = re.search(rf'{var_name}\s*=\s*mustHex\(\s*"([0-9A-Fa-f]+)"', text, re.DOTALL)
    if m is None:
        raise AssertionError(f"could not locate {var_name} mustHex literal in eddsa.go")
    return int(m.group(1), 16)


def test_all_curve_orders_match_go_source():
    for curve, block in _GO_BLOCK_BY_CURVE.items():
        assert schema.CURVE_ORDER[curve] == _read_order_from_go(block), (
            f"curve->n[{curve}] disagrees with curve.go's {block} order"
        )


def test_all_eddsa_orders_match_go_source():
    for curve, var in _EDDSA_GO_VAR_BY_CURVE.items():
        assert schema.CURVE_ORDER[curve] == _read_eddsa_order_from_go(var), (
            f"curve->L[{curve}] disagrees with eddsa.go's {var}"
        )


def test_field_bytes_map_is_the_canonical_values():
    assert schema.CURVE_FIELD_BYTES == {
        "secp256k1": 32,
        "secp256r1": 32,
        "secp384r1": 48,
        "secp521r1": 66,
        "brainpoolP256r1": 32,
        "brainpoolP384r1": 48,
        "brainpoolP512r1": 64,
        "edwards25519": 32,
        "edwards448": 57,
    }


def test_field_bytes_and_order_maps_cover_the_same_curves():
    assert set(schema.CURVE_FIELD_BYTES) == set(schema.CURVE_ORDER)
