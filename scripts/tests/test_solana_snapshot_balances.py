import importlib.util
import pathlib
import struct
import sys

import pytest

_MOD_PATH = pathlib.Path(__file__).resolve().parents[1] / "solana-snapshot-balances.py"
_spec = importlib.util.spec_from_file_location("solana_snapshot_balances", _MOD_PATH)
ssb = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ssb
_spec.loader.exec_module(ssb)


def test_parse_snapshot_filename_extracts_slot_and_hash():
    slot, bank_hash = ssb.parse_snapshot_filename(
        "snapshot-439048421-Gtkv5KCsKdAPTd6Nw4c7cUW4y3fQgA4nD87QHhLEtHZc.tar.zst"
    )
    assert slot == 439048421
    assert bank_hash == "Gtkv5KCsKdAPTd6Nw4c7cUW4y3fQgA4nD87QHhLEtHZc"


def test_parse_snapshot_filename_rejects_non_snapshot():
    with pytest.raises(ValueError):
        ssb.parse_snapshot_filename("incremental-snapshot-100-200-hash.tar.zst")


def test_lamports_from_sol_exact():
    assert ssb.lamports_from_sol("1.5", "addr") == 1_500_000_000
    assert ssb.lamports_from_sol("0", "addr") == 0
    assert ssb.lamports_from_sol("0.000000001", "addr") == 1


def test_lamports_from_sol_rejects_sub_lamport_precision():
    with pytest.raises(ValueError):
        ssb.lamports_from_sol("0.0000000001", "addr")


def test_lamports_from_sol_rejects_above_f64_exact_range():
    with pytest.raises(ValueError):
        ssb.lamports_from_sol("4600000", "addr")


_DUMP = """\
Public Key: AAA
Balance: 1.5 SOL
Owner: 11111111111111111111111111111111
Executable: false
Rent Epoch: 18446744073709551615
Public Key: BBB
Balance: 0.000000002 SOL
Owner: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
Executable: false
Rent Epoch: 361
Public Key: CCC
Balance: 9.0 SOL
Owner: 11111111111111111111111111111111
Executable: false
Rent Epoch: 0
"""


def test_parse_and_filter_keeps_only_wanted():
    found = ssb.parse_and_filter(_DUMP.splitlines(keepends=True), {"AAA", "CCC"})
    assert found == {
        "AAA": (1_500_000_000, "11111111111111111111111111111111"),
        "CCC": (9_000_000_000, "11111111111111111111111111111111"),
    }
    assert "BBB" not in found


def test_parse_and_filter_records_owner_of_wanted_non_system_account():
    found = ssb.parse_and_filter(_DUMP.splitlines(keepends=True), {"BBB"})
    assert found == {"BBB": (2, "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")}


def test_parse_and_filter_rejects_duplicate_block():
    dup = _DUMP + "Public Key: AAA\nBalance: 2.0 SOL\nOwner: 11111111111111111111111111111111\n"
    with pytest.raises(ValueError):
        ssb.parse_and_filter(dup.splitlines(keepends=True), {"AAA"})


def test_parse_and_filter_rejects_truncated_final_block():
    truncated = "Public Key: DDD\nBalance: 3.0 SOL\n"
    with pytest.raises(ValueError):
        ssb.parse_and_filter(truncated.splitlines(keepends=True), {"DDD"})


def test_parse_and_filter_rejects_owner_before_balance():
    malformed = "Public Key: EEE\nOwner: 11111111111111111111111111111111\n"
    with pytest.raises(ValueError):
        ssb.parse_and_filter(malformed.splitlines(keepends=True), {"EEE"})


_CLOCK_PK = bytes.fromhex("06a7d51718c774c928566398691d5eb68b5eb8a39b4b6d5c73555b2100000000")
_SYSVAR_OWNER = bytes.fromhex("06a7d5171875f729c73d93408f216120067ed88c76e08c287fc1946000000000")


def _clock_appendvec(slot: int, unix_ts: int, *, inline_hash: bool, prefix: int = 7):
    sm = struct.pack("<QQ", 0, 40) + _CLOCK_PK
    am = struct.pack("<QQ", 1_169_280, 361) + _SYSVAR_OWNER + b"\x00"
    am += b"\x00" * (56 - len(am))
    hsh = b"\x00" * 32 if inline_hash else b""
    data = struct.pack("<qQq", slot, 0, 0) + struct.pack("<Qq", 0, unix_ts)
    block = sm + am + hsh + data
    buf = b"\xab" * prefix + block
    pk_pos = prefix + 16
    return buf, pk_pos


def test_decode_clock_unix_ts_no_inline_hash():
    buf, pk_pos = _clock_appendvec(439048421, 1_755_000_000, inline_hash=False)
    assert ssb.decode_clock_unix_ts(buf, pk_pos, 439048421) == 1_755_000_000


def test_decode_clock_unix_ts_inline_hash_variant():
    buf, pk_pos = _clock_appendvec(439048421, 1_700_000_123, inline_hash=True)
    assert ssb.decode_clock_unix_ts(buf, pk_pos, 439048421) == 1_700_000_123


def test_decode_clock_unix_ts_wrong_slot_returns_none():
    buf, pk_pos = _clock_appendvec(111, 1_755_000_000, inline_hash=False)
    assert ssb.decode_clock_unix_ts(buf, pk_pos, 439048421) is None


def test_decode_clock_unix_ts_wrong_owner_returns_none():
    buf, pk_pos = _clock_appendvec(439048421, 1_755_000_000, inline_hash=False)
    sm_start = pk_pos - 16
    bad = bytearray(buf)
    bad[sm_start + 64] ^= 0xFF
    assert ssb.decode_clock_unix_ts(bytes(bad), pk_pos, 439048421) is None


def test_decode_clock_unix_ts_wrong_data_len_returns_none():
    buf, pk_pos = _clock_appendvec(439048421, 1_755_000_000, inline_hash=False)
    bad = bytearray(buf)
    struct.pack_into("<Q", bad, (pk_pos - 16) + 8, 41)
    assert ssb.decode_clock_unix_ts(bytes(bad), pk_pos, 439048421) is None


def test_decode_clock_unix_ts_wrong_lamports_returns_none():
    buf, pk_pos = _clock_appendvec(439048421, 1_755_000_000, inline_hash=False)
    bad = bytearray(buf)
    struct.pack_into("<Q", bad, (pk_pos - 16) + 48, 1)
    assert ssb.decode_clock_unix_ts(bytes(bad), pk_pos, 439048421) is None


def test_needs_refresh_when_no_existing_artifact():
    assert ssb.needs_refresh(439048421, None) is True


def test_needs_refresh_when_newest_is_newer():
    assert ssb.needs_refresh(439048422, 439048421) is True


def test_no_refresh_when_newest_equals_existing():
    assert ssb.needs_refresh(439048421, 439048421) is False


def test_no_refresh_when_existing_is_newer():
    assert ssb.needs_refresh(439048420, 439048421) is False


def test_artifact_for_slot_name(tmp_path):
    assert ssb.artifact_for_slot(tmp_path, 439048421).name == "solana-balances-439048421.sqlite"


def test_latest_local_slot_none_when_no_slot_suffixed_artifacts(tmp_path):
    (tmp_path / "solana-balances.sqlite").touch()
    (tmp_path / "unrelated.sqlite").touch()
    assert ssb.latest_local_slot(tmp_path) is None


def test_latest_local_slot_picks_max_ignoring_alias_and_nonnumeric(tmp_path):
    for name in (
        "solana-balances-439048421.sqlite",
        "solana-balances-440149735.sqlite",
        "solana-balances.sqlite",
        "solana-balances-foo.sqlite",
        "solana-balances-439048421.sqlite-wal",
    ):
        (tmp_path / name).touch()
    assert ssb.latest_local_slot(tmp_path) == 440149735


def test_refresh_stable_alias_points_at_canonical_and_repoints(tmp_path):
    a = tmp_path / "solana-balances-439048421.sqlite"
    a.write_bytes(b"a")
    alias = ssb.refresh_stable_alias(tmp_path, a)
    assert alias == tmp_path / "solana-balances.sqlite"
    assert alias.is_symlink() and alias.resolve() == a.resolve()
    b = tmp_path / "solana-balances-440149735.sqlite"
    b.write_bytes(b"b")
    ssb.refresh_stable_alias(tmp_path, b)
    assert (tmp_path / "solana-balances.sqlite").resolve() == b.resolve()


def test_select_pinned_uses_local_artifact_never_downloads(tmp_path):
    art = tmp_path / "solana-balances-439048421.sqlite"
    art.write_bytes(b"x")
    assert ssb._select_pinned(tmp_path, 439048421) == art


def test_select_pinned_fails_loud_when_absent(tmp_path):
    with pytest.raises(RuntimeError):
        ssb._select_pinned(tmp_path, 439048421)


def test_select_latest_local_returns_newest(tmp_path):
    (tmp_path / "solana-balances-439048421.sqlite").touch()
    (tmp_path / "solana-balances-440149735.sqlite").touch()
    assert ssb._select_latest_local(tmp_path).name == "solana-balances-440149735.sqlite"


def test_select_latest_local_fails_loud_when_none(tmp_path):
    with pytest.raises(RuntimeError):
        ssb._select_latest_local(tmp_path)
