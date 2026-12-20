from __future__ import annotations

import glob
import logging
import os
import sqlite3
from dataclasses import dataclass

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.eval_viewer import resolve
from analysis.eval_viewer.review import (
    FINDING_OVERRIDE_COLUMNS,
    FindingKey,
    SigKey,
    all_finding_overrides,
    all_signature_overrides,
    apply_override,
)
from analysis.fingerprint import rules
from analysis.fingerprint.catalog import Catalog, load_catalog
from analysis.fingerprint.evidence import KeyEvidence, assign_size_groups
from analysis.fingerprint.report import ALGO_NAME
from analysis.fingerprint.rollup import curve_by_pubkey
from analysis.fingerprint.structures import StructureEvidence, load_structures
from analysis.funds import store as funds_store
from analysis.seed import replay

log = logging.getLogger("analysis.eval_viewer")

_EMPTY_STRUCT = StructureEvidence(tags=frozenset(), switched_deterministic=False)


@dataclass(frozen=True)
class GroupInfo:
    finding_id: int
    pubkey: bytes
    source: str
    group_label: str
    bias_class: str
    position: str
    bias_size: int
    bias_offset: int | None
    size_group: str
    window_offset: int | None
    structures: tuple[str, ...]
    catalog_hits: tuple[str, ...]
    switched_to_deterministic: bool
    biased_sigs: int
    unbiased_sigs: int
    overrides: dict | None


@dataclass(frozen=True)
class NonceRow:
    sig_id: int
    source: str
    block_time: int | None
    block_height: int | None
    ordinal: int
    biased: bool
    orientation: str
    nonce_hex: str
    nonce_raw: bytes
    r_hex: str
    s_hex: str
    msg_hash_hex: str
    correlations: tuple[LeadRow, ...]


@dataclass(frozen=True)
class LeadRow:
    source: str
    target: str
    target_input: str | None
    length_bits: int
    flipped: bool
    nonce_offset_bits: int
    target_offset_bits: int


@dataclass(frozen=True)
class WalletInfo:
    chain: str
    symbol: str
    address: str
    balance_base: int
    decimals: int
    usd: float | None


@dataclass(frozen=True)
class KeyListItem:
    pubkey: bytes
    sources: tuple[str, ...]
    primary_group: str
    algo: int
    signature_count: int
    biased_sigs: int
    unbiased_sigs: int
    funds_usd: float


@dataclass(frozen=True)
class KeyDetail:
    pubkey: bytes
    sources: tuple[str, ...]
    curve: str
    algo: int
    recovered_private_key: bytes
    signature_count: int
    first_seen_time: int | None
    first_seen_height: int | None
    groups: tuple[GroupInfo, ...]
    nonces: tuple[NonceRow, ...]
    biased_sigs: int
    unbiased_sigs: int
    funds_usd: float
    wallets: tuple[WalletInfo, ...]


class _Funds:
    def __init__(self, funds_dir: str | None) -> None:
        self._chains: list[tuple[str, sqlite3.Connection, dict[bytes, int]]] = []
        if not funds_dir:
            return
        for path in sorted(glob.glob(os.path.join(funds_dir, "funds-*.sqlite"))):
            conn = funds_store.connect(path)
            meta = funds_store.read_build_meta(conn)
            if meta is None:
                conn.close()
                continue
            key_ids = funds_store.key_id_by_pubkey(conn)
            self._chains.append((meta.chain, conn, key_ids))

    @property
    def available(self) -> bool:
        return bool(self._chains)

    def for_pubkey(self, pubkey: bytes) -> tuple[float, list[WalletInfo]]:
        total, rows = 0.0, []
        for chain, conn, key_ids in self._chains:
            key_id = key_ids.get(pubkey)
            if key_id is None:
                continue
            for wallet, _series in funds_store.wallet_rows_for_key(conn, chain, key_id):
                usd = None if wallet.usd_balance is None else float(wallet.usd_balance)
                if usd is not None:
                    total += usd
                rows.append(
                    WalletInfo(
                        chain=chain,
                        symbol=wallet.symbol,
                        address=wallet.address,
                        balance_base=wallet.balance_base,
                        decimals=wallet.decimals,
                        usd=usd,
                    )
                )
        return total, rows

    def close(self) -> None:
        for _chain, conn, _key_ids in self._chains:
            conn.close()


def _ro(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{os.path.abspath(path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT 1")
    return conn


class Dataset:
    def __init__(
        self,
        sqlite_path: str,
        *,
        review_conn: sqlite3.Connection,
        correlations_path: str | None,
        funds_dir: str | None,
        catalog_path: str | None,
    ) -> None:
        self._dash = _ro(sqlite_path)
        self._review_conn = review_conn
        self._sqlite_path = sqlite_path
        self._corr = _ro(correlations_path) if correlations_path else None
        self._funds = _Funds(funds_dir)
        self._catalog: Catalog | None = load_catalog(catalog_path) if catalog_path else None
        self._finding_overrides: dict[int, dict] = {}
        self._sig_overrides: dict[tuple[int, int], dict] = {}
        self._groups_by_pubkey: dict[bytes, list[GroupInfo]] = {}
        self.rebuild()

    @property
    def sqlite_path(self) -> str:
        return self._sqlite_path

    def _load_overrides(self) -> tuple[dict[int, dict], dict[tuple[int, int], dict]]:
        finding: dict[int, dict] = {}
        for fkey, ov in all_finding_overrides(self._review_conn).items():
            fid = resolve.resolve_finding_id(self._dash, fkey)
            if fid is None:
                log.warning(
                    "finding_override for %s is an orphan (not in dashboard); skipping",
                    resolve.finding_key_repr(fkey),
                )
                continue
            finding[fid] = ov
        sig: dict[tuple[int, int], dict] = {}
        for skey, ov in all_signature_overrides(self._review_conn).items():
            fid = resolve.resolve_finding_id(
                self._dash, FindingKey(skey.pubkey, skey.source, skey.klass)
            )
            if fid is None:
                log.warning(
                    "signature_override for %s is an orphan (finding not in dashboard); skipping",
                    resolve.sig_key_repr(skey),
                )
                continue
            sig_ids = resolve.resolve_sig_ids(self._dash, fid, skey)
            if not sig_ids:
                log.warning(
                    "signature_override for %s is an orphan (no matching signature); skipping",
                    resolve.sig_key_repr(skey),
                )
                continue
            for sid in sig_ids:
                sig[(fid, sid)] = ov
        return finding, sig

    def _hnp_scope_rows(self) -> list[sqlite3.Row]:
        return self._dash.execute(
            "SELECT ks.scope_id, ks.pubkey, ks.source, ks.algo, ks.curve, "
            "f.finding_id, f.bias_class, f.position, f.bias_size, f.bias_offset, "
            "f.window_offset "
            "FROM key_scope ks JOIN finding f ON f.scope_id = ks.scope_id "
            f"WHERE f.class = {replay.CLASS_HNP} "  # noqa: S608
            "ORDER BY ks.pubkey, ks.source"
        ).fetchall()

    def _counts(self, finding_id: int) -> tuple[int, int]:
        biased = unbiased = 0
        for r in self._dash.execute(
            "SELECT sig_id, biased FROM signature_finding WHERE finding_id = ?",
            (finding_id,),
        ):
            ov = self._sig_overrides.get((finding_id, r["sig_id"]), {})
            if bool(ov.get("biased", r["biased"])):
                biased += 1
            else:
                unbiased += 1
        return biased, unbiased

    def _biased_nonce_ints(self, finding_id: int) -> list[int]:
        out: list[int] = []
        for r in self._dash.execute(
            "SELECT sf.sig_id, sf.biased, s.nonce FROM signature_finding sf "
            "JOIN signature s ON s.sig_id = sf.sig_id "
            "WHERE sf.finding_id = ?",
            (finding_id,),
        ):
            ov = self._sig_overrides.get((finding_id, r["sig_id"]), {})
            if bool(ov.get("biased", r["biased"])):
                out.append(int.from_bytes(bytes(r["nonce"]), "big"))
        return out

    def _height_range(self, scope_id: int) -> tuple[int | None, int | None]:
        row = self._dash.execute(
            "SELECT min(block_height) AS lo, max(block_height) AS hi FROM signature "
            "WHERE scope_id = ?",
            (scope_id,),
        ).fetchone()
        return row["lo"], row["hi"]

    def _build_index(self) -> tuple[list[KeyListItem], dict[tuple[bytes, str], GroupInfo]]:
        rows = self._hnp_scope_rows()
        structs: dict[str, dict[bytes, StructureEvidence]] = {}
        evidences: list[KeyEvidence] = []
        meta: list[tuple[dict, dict | None]] = []
        for r in rows:
            source, pk = r["source"], bytes(r["pubkey"])
            fid = r["finding_id"]
            finding_ov = self._finding_overrides.get(fid)
            row_applied = apply_override(r, finding_ov or {}, FINDING_OVERRIDE_COLUMNS)
            if source not in structs:
                structs[source] = (
                    load_structures(self._corr, source, curve_by_pubkey(self._dash, source))
                    if self._corr
                    else {}
                )
            struct = structs[source].get(pk, _EMPTY_STRUCT)
            biased, unbiased = self._counts(fid)
            hits = (
                self._catalog.match_key(self._biased_nonce_ints(fid), r["curve"])
                if self._catalog
                else frozenset()
            )
            first_h, last_h = self._height_range(r["scope_id"])
            funds_usd, _wallets = self._funds.for_pubkey(pk)
            evidences.append(
                KeyEvidence(
                    pubkey=pk,
                    source=source,
                    algo=r["algo"],
                    curve=r["curve"],
                    bias_class=row_applied["bias_class"],
                    position=row_applied["position"],
                    bias_size=row_applied["bias_size"],
                    biased_sigs=biased,
                    unbiased_sigs=unbiased,
                    first_height=first_h,
                    last_height=last_h,
                    structures=struct.tags,
                    switched_deterministic=struct.switched_deterministic,
                    switched_target=struct.switched_target,
                    catalog_hits=hits,
                    funds_usd=funds_usd or None,
                )
            )
            meta.append((row_applied, finding_ov))

        evidences = assign_size_groups(evidences)
        self._groups_by_pubkey = {}
        label_of: dict[tuple[bytes, str], GroupInfo] = {}
        for ev, (row_applied, finding_ov) in zip(evidences, meta, strict=True):
            label_of[(ev.pubkey, ev.source)] = GroupInfo(
                finding_id=row_applied["finding_id"],
                pubkey=ev.pubkey,
                source=ev.source,
                group_label=rules.primary_group(ev),
                bias_class=ev.bias_class,
                position=ev.position,
                bias_size=ev.bias_size,
                bias_offset=row_applied["bias_offset"],
                size_group=ev.size_group,
                window_offset=row_applied["window_offset"],
                structures=tuple(sorted(ev.structures)),
                catalog_hits=tuple(sorted(ev.catalog_hits)),
                switched_to_deterministic=ev.switched_deterministic,
                biased_sigs=ev.biased_sigs,
                unbiased_sigs=ev.unbiased_sigs,
                overrides=finding_ov,
            )
            self._groups_by_pubkey.setdefault(ev.pubkey, []).append(
                label_of[(ev.pubkey, ev.source)]
            )
        return self._assemble_items(label_of), label_of

    def _assemble_items(self, label_of: dict[tuple[bytes, str], GroupInfo]) -> list[KeyListItem]:
        by_pubkey: dict[bytes, list[GroupInfo]] = {}
        for (pk, _source), gi in label_of.items():
            by_pubkey.setdefault(pk, []).append(gi)
        items = []
        for pk, groups in by_pubkey.items():
            groups.sort(key=lambda g: g.source)
            scope = self._dash.execute(
                "SELECT algo, signature_count FROM key_scope WHERE pubkey = ? LIMIT 1", (pk,)
            ).fetchone()
            funds_usd, _wallets = self._funds.for_pubkey(pk)
            items.append(
                KeyListItem(
                    pubkey=pk,
                    sources=tuple(g.source for g in groups),
                    primary_group=groups[0].group_label,
                    algo=scope["algo"],
                    signature_count=scope["signature_count"],
                    biased_sigs=sum(g.biased_sigs for g in groups),
                    unbiased_sigs=groups[0].unbiased_sigs,
                    funds_usd=funds_usd,
                )
            )
        items.sort(key=lambda it: (it.primary_group, it.pubkey.hex()))
        return items

    def rebuild(self) -> None:
        self._finding_overrides, self._sig_overrides = self._load_overrides()
        self._items, self._label_of = self._build_index()

    def reload_overrides(self) -> None:
        self._finding_overrides, self._sig_overrides = self._load_overrides()

    @property
    def items(self) -> list[KeyListItem]:
        return self._items

    def groups_for(self, pubkey: bytes) -> tuple[GroupInfo, ...]:
        return tuple(self._groups_by_pubkey.get(pubkey, ()))

    @property
    def funds_available(self) -> bool:
        return self._funds.available

    def algo_name(self, algo: int) -> str:
        return ALGO_NAME.get(algo, f"algo {algo}")

    def sig_overrides_for_finding(self, finding_id: int) -> dict[tuple[int, int], dict]:
        return {k: v for k, v in self._sig_overrides.items() if k[0] == finding_id}

    def raw_finding_values(self, finding_id: int) -> dict:
        row = self._dash.execute(
            "SELECT bias_class, position, bias_size, bias_offset, window_offset "
            "FROM finding WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"finding_id {finding_id} not in dashboard")
        return dict(row)

    def raw_sig_values(self, finding_id: int) -> dict[int, tuple[bool, str]]:
        return {
            row["sig_id"]: (bool(row["biased"]), row["orientation"])
            for row in self._dash.execute(
                "SELECT sig_id, biased, orientation FROM signature_finding WHERE finding_id = ?",
                (finding_id,),
            )
        }

    def hnp_findings_raw(self) -> list[dict]:
        return [
            {
                "finding_id": r["finding_id"],
                "pubkey": bytes(r["pubkey"]),
                "source": r["source"],
                "curve": r["curve"],
                "bias_class": r["bias_class"],
                "position": r["position"],
                "bias_size": r["bias_size"],
            }
            for r in self._hnp_scope_rows()
        ]

    def finding_key(self, finding_id: int) -> FindingKey:
        row = self._dash.execute(
            "SELECT ks.pubkey, ks.source, f.class FROM finding f "
            "JOIN key_scope ks ON ks.scope_id = f.scope_id WHERE f.finding_id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"finding_id {finding_id} not in dashboard")
        return FindingKey(bytes(row["pubkey"]), row["source"], row["class"])

    def sig_key(self, finding_id: int, sig_id: int) -> SigKey:
        fkey = self.finding_key(finding_id)
        row = self._dash.execute(
            "SELECT s.r, s.s, s.msg_hash FROM signature s "
            "JOIN signature_finding sf ON sf.sig_id = s.sig_id "
            "WHERE sf.finding_id = ? AND s.sig_id = ?",
            (finding_id, sig_id),
        ).fetchone()
        if row is None:
            raise KeyError(f"(finding_id={finding_id}, sig_id={sig_id}) not in dashboard")
        return SigKey(
            fkey.pubkey,
            fkey.source,
            fkey.klass,
            bytes(row["r"]),
            bytes(row["s"]),
            bytes(row["msg_hash"]),
        )

    def finding_sig_nonces(
        self, finding_id: int
    ) -> list[tuple[int, bytes, bytes, bytes, bytes, str, bool]]:
        return [
            (
                r["sig_id"],
                bytes(r["r"]),
                bytes(r["s"]),
                bytes(r["msg_hash"]),
                bytes(r["nonce"]),
                r["orientation"],
                bool(r["biased"]),
            )
            for r in self._dash.execute(
                "SELECT sf.sig_id, s.r, s.s, s.msg_hash, s.nonce, sf.orientation, sf.biased "
                "FROM signature_finding sf JOIN signature s ON s.sig_id = sf.sig_id "
                "WHERE sf.finding_id = ?",
                (finding_id,),
            )
        ]

    def detail(self, pubkey: bytes) -> KeyDetail:
        groups = tuple(gi for (pk, _s), gi in self._label_of.items() if pk == pubkey)
        if not groups:
            raise KeyError(f"no HNP scope for pubkey {pubkey.hex()}")
        groups = tuple(sorted(groups, key=lambda g: g.source))
        primary = groups[0]
        scope = self._dash.execute(
            "SELECT scope_id, curve, algo, recovered_private_key, signature_count, "
            "first_seen_time, first_seen_height FROM key_scope WHERE pubkey = ? AND source = ?",
            (pubkey, primary.source),
        ).fetchone()
        lead_map = self._sig_lead_map(pubkey)
        nonces = self._nonce_rows(scope["scope_id"], primary.finding_id, scope["curve"], lead_map)
        funds_usd, wallets = self._funds.for_pubkey(pubkey)
        return KeyDetail(
            pubkey=pubkey,
            sources=tuple(g.source for g in groups),
            curve=scope["curve"],
            algo=scope["algo"],
            recovered_private_key=bytes(scope["recovered_private_key"]),
            signature_count=scope["signature_count"],
            first_seen_time=scope["first_seen_time"],
            first_seen_height=scope["first_seen_height"],
            groups=groups,
            nonces=nonces,
            biased_sigs=primary.biased_sigs,
            unbiased_sigs=primary.unbiased_sigs,
            funds_usd=funds_usd,
            wallets=tuple(wallets),
        )

    def _nonce_rows(
        self,
        scope_id: int,
        finding_id: int,
        curve: str,
        lead_map: dict[tuple[str, bytes, bytes], tuple[LeadRow, ...]],
    ) -> tuple[NonceRow, ...]:
        rows = self._dash.execute(
            "SELECT s.sig_id, s.source, s.block_time, s.block_height, s.ordinal, s.nonce, s.r, "
            "s.s, s.msg_hash, sf.biased, sf.orientation "
            "FROM signature s JOIN signature_finding sf ON sf.sig_id = s.sig_id "
            "WHERE s.scope_id = ? AND sf.finding_id = ? "
            "ORDER BY (s.block_time IS NULL), s.block_time, (s.block_height IS NULL), "
            "s.block_height, s.ordinal",
            (scope_id, finding_id),
        ).fetchall()
        out = []
        for r in rows:
            ov = self._sig_overrides.get((finding_id, r["sig_id"]), {})
            biased = bool(ov.get("biased", r["biased"]))
            orientation = ov.get("orientation", r["orientation"])
            nonce = bytes(r["nonce"])
            r_bytes, h_bytes = bytes(r["r"]), bytes(r["msg_hash"])
            out.append(
                NonceRow(
                    sig_id=r["sig_id"],
                    source=r["source"],
                    block_time=r["block_time"],
                    block_height=r["block_height"],
                    ordinal=r["ordinal"],
                    biased=biased,
                    orientation=orientation,
                    nonce_hex=_oriented_nonce_hex(nonce, curve, orientation),
                    nonce_raw=nonce,
                    r_hex=r_bytes.hex(),
                    s_hex=bytes(r["s"]).hex(),
                    msg_hash_hex=h_bytes.hex(),
                    correlations=lead_map.get((r["source"], r_bytes, h_bytes), ()),
                )
            )
        return tuple(out)

    def _sig_lead_map(self, pubkey: bytes) -> dict[tuple[str, bytes, bytes], tuple[LeadRow, ...]]:
        if self._corr is None:
            return {}
        grouped: dict[tuple[str, bytes, bytes], list[LeadRow]] = {}
        for r in self._corr.execute(
            "SELECT source, r, msg_hash, target, target_input, length_bits, flipped, "
            "nonce_offset_bits, target_offset_bits FROM correlation_lead WHERE pubkey = ? "
            "ORDER BY length_bits DESC",
            (pubkey,),
        ):
            key = (r["source"], bytes(r["r"]), bytes(r["msg_hash"]))
            grouped.setdefault(key, []).append(
                LeadRow(
                    source=r["source"],
                    target=r["target"],
                    target_input=r["target_input"],
                    length_bits=r["length_bits"],
                    flipped=bool(r["flipped"]),
                    nonce_offset_bits=r["nonce_offset_bits"],
                    target_offset_bits=r["target_offset_bits"],
                )
            )
        return {k: tuple(v) for k, v in grouped.items()}

    def close(self) -> None:
        self._dash.close()
        if self._corr is not None:
            self._corr.close()
        self._funds.close()


def _oriented_nonce_hex(nonce: bytes, curve: str, orientation: str) -> str:
    if orientation != "negated":
        return nonce.hex()
    n = CURVE_ORDER[curve]
    value = (n - int.from_bytes(nonce, "big")) % n
    return value.to_bytes(CURVE_FIELD_BYTES[curve], "big").hex()
