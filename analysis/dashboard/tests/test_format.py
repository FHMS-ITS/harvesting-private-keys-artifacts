from __future__ import annotations

import pytest

from analysis.dashboard import format as fmt


def test_cause_names_cover_all_nine_classes() -> None:
    assert {fmt.cause_name(c) for c in range(1, 10)} == {
        "hnp",
        "duplicate-nonce",
        "k-equal-d",
        "shared-nonce",
        "small-nonce",
        "nonce-is-hash",
        "k-equal-qx",
        "k-equal-qy",
        "small-private-key",
    }


def test_class_six_is_nonce_is_hash_not_unknown() -> None:
    assert fmt.cause_name(6) == "nonce-is-hash"


def test_classes_seven_eight_are_k_equal_qx_qy() -> None:
    assert fmt.cause_name(7) == "k-equal-qx"
    assert fmt.cause_name(8) == "k-equal-qy"


def test_class_nine_is_small_private_key() -> None:
    assert fmt.cause_name(9) == "small-private-key"


def test_cause_name_unknown_code_fails_loud() -> None:
    with pytest.raises(ValueError, match="break-class"):
        fmt.cause_name(10)


def test_algo_names() -> None:
    assert (fmt.algo_name(1), fmt.algo_name(2), fmt.algo_name(3)) == ("ecdsa", "schnorr", "eddsa")
    with pytest.raises(ValueError, match="algo"):
        fmt.algo_name(0)


def test_truncate_hex_keeps_head_and_tail() -> None:
    long = bytes(range(32))
    trunc = fmt.truncate_hex(long, keep=6)
    assert trunc == long.hex()[:6] + "…" + long.hex()[-6:]
    assert fmt.truncate_hex(b"\x01\x02") == "0102"
    assert fmt.truncate_hex(None) == ""


def test_badge_tokens_are_stable() -> None:
    assert fmt.cause_badge(6) == "badge-cause-nonce-is-hash"
    assert fmt.bias_badge("zero-prefix") == "badge-bias-zero-prefix"


def test_cause_tag_humanizes_a_known_bias_class() -> None:
    assert fmt.cause_tag("common-offset") == "common offset"
    assert fmt.cause_tag("small-nonce") == "small nonce"
    assert fmt.cause_tag("nonce-is-hash") == "nonce is hash"


def test_cause_tag_unknown_slug_fails_loud() -> None:
    with pytest.raises(ValueError, match="BIAS_CLASSES"):
        fmt.cause_tag("made-up-slug")


def test_bias_size_label() -> None:
    assert fmt.bias_size_label(12) == "12b"
    assert fmt.bias_size_label(None) == ""


from analysis.bundle.curves import CURVE_ORDER  # noqa: E402
from analysis.nspace import nonce_bits_nspace  # noqa: E402


def _marked(av) -> str:
    html = str(av.nonce_hex)
    return html[html.index("<mark>") + len("<mark>") : html.index("</mark>")]


def test_align_view_marks_a_leading_run() -> None:
    nonce = bytes.fromhex("0123456789abcdef" + "00" * 24)
    av = fmt.align_view(
        nonce=nonce, curve="secp256k1", flipped=False, nonce_offset_bits=0, length_bits=16
    )
    assert str(av.nonce_hex) == "<mark>0123</mark>" + "456789abcdef" + "0" * 48
    assert _marked(av) == "0123"


def test_align_view_mid_byte_tail_nibble_is_highlighted() -> None:
    nonce = bytes.fromhex("0123456789abcdef" + "00" * 24)
    av = fmt.align_view(
        nonce=nonce, curve="secp256k1", flipped=False, nonce_offset_bits=8, length_bits=10
    )
    assert _marked(av) == "234"
    assert str(av.nonce_hex).startswith("01<mark>234</mark>")


def test_align_view_flipped_renders_n_minus_k() -> None:
    nonce = bytes.fromhex("00" + "ab" * 31)
    k = int.from_bytes(nonce, "big")
    n = CURVE_ORDER["secp256k1"]
    expected_bits = nonce_bits_nspace(((n - k) % n).to_bytes(32, "big"), "secp256k1")
    expected_hex = "".join(f"{int(expected_bits[i : i + 4], 2):x}" for i in range(0, 256, 4))
    av = fmt.align_view(
        nonce=nonce, curve="secp256k1", flipped=True, nonce_offset_bits=0, length_bits=24
    )
    assert str(av.nonce_hex).replace("<mark>", "").replace("</mark>", "") == expected_hex


def test_align_view_edwards25519_non_byte_multiple_nspace() -> None:
    nonce = b"\x00" * 31 + b"\x01"
    av = fmt.align_view(
        nonce=nonce, curve="edwards25519", flipped=False, nonce_offset_bits=248, length_bits=5
    )
    html = str(av.nonce_hex)
    plain = html.replace("<mark>", "").replace("</mark>", "")
    assert len(plain) == 64
    assert html.endswith("<mark>08</mark>")


def test_align_view_marked_nibbles_round_trip_to_the_run_bits() -> None:
    nonce = bytes.fromhex("00" + "5c" * 31)
    off, length = 16, 22
    av = fmt.align_view(
        nonce=nonce, curve="secp256k1", flipped=False, nonce_offset_bits=off, length_bits=length
    )
    bits = nonce_bits_nspace(nonce, "secp256k1")
    marked = _marked(av)
    marked_bits = "".join(f"{int(c, 16):04b}" for c in marked)
    assert marked_bits[: off % 4 + length][off % 4 :] == bits[off : off + length]


def _marked_of(html: str) -> str:
    return html[html.index("<mark>") + len("<mark>") : html.index("</mark>")]


def test_align_view_two_sided_renders_the_target_hex() -> None:
    nonce = bytes.fromhex("00" + "5c" * 31)
    target_bits = "1010" * 16
    av = fmt.align_view(
        nonce=nonce,
        curve="secp256k1",
        flipped=False,
        nonce_offset_bits=0,
        length_bits=16,
        target_offset_bits=0,
        target_bits=target_bits,
    )
    assert av.target_hex is not None
    assert _marked_of(str(av.target_hex)) == "aaaa"


def test_align_view_shifts_to_align_the_run_starts() -> None:
    nonce = bytes.fromhex("00" + "5c" * 31)
    av = fmt.align_view(
        nonce=nonce,
        curve="secp256k1",
        flipped=False,
        nonce_offset_bits=16,
        length_bits=16,
        target_offset_bits=0,
        target_bits="1010" * 16,
    )
    assert str(av.nonce_hex)[4:].startswith("<mark>")
    assert str(av.target_hex).startswith("    ")
    assert str(av.target_hex)[4:].startswith("<mark>")


def test_align_view_target_absent_stays_nonce_only() -> None:
    av = fmt.align_view(
        nonce=bytes.fromhex("00" + "5c" * 31),
        curve="secp256k1",
        flipped=False,
        nonce_offset_bits=0,
        length_bits=16,
    )
    assert av.target_hex is None
