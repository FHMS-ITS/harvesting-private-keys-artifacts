from __future__ import annotations

from analysis.correlate import store as corr_store
from analysis.eval_viewer.data import Dataset


def _dataset(dash, review_conn, correlations_path):
    return Dataset(
        dash.path,
        review_conn=review_conn[0],
        correlations_path=correlations_path,
        funds_dir=None,
        catalog_path=None,
    )


def _write_lead(path: str, pubkey: bytes, sig_keys: list[tuple[bytes, bytes]]) -> None:
    conn = corr_store.connect(path)
    corr_store.ensure_schema(conn)
    corr_store.write_scope_leads(
        conn,
        pubkey=pubkey,
        source="bitcoin",
        signature_count=len(sig_keys),
        sig_keys=sig_keys,
        per_sig_leads=[
            [
                corr_store.LeadResult(
                    flipped=False,
                    target="sha256",
                    target_input="d",
                    nonce_offset_bits=0,
                    target_offset_bits=0,
                    length_bits=132,
                )
            ]
            for _ in sig_keys
        ],
    )
    conn.commit()
    conn.close()


def _scope_a_sig_keys(dash) -> list[tuple[bytes, bytes]]:
    return [(dash.sig_content[sid][0], dash.sig_content[sid][2]) for sid in dash.sig_ids_a]


def test_nonce_row_carries_its_own_leads(dash, review_conn, tmp_path) -> None:
    corr_path = str(tmp_path / "correlations.sqlite")
    _write_lead(corr_path, dash.pubkey_a, _scope_a_sig_keys(dash))
    ds = _dataset(dash, review_conn, corr_path)
    try:
        nonces = ds.detail(dash.pubkey_a).nonces
        assert nonces
        for nz in nonces:
            assert len(nz.correlations) == 1
            lead = nz.correlations[0]
            assert lead.target == "sha256"
            assert lead.target_input == "d"
            assert lead.length_bits == 132
            assert lead.flipped is False
    finally:
        ds.close()


def test_nonce_row_without_a_matching_lead_is_empty(dash, review_conn, tmp_path) -> None:
    corr_path = str(tmp_path / "correlations.sqlite")
    _write_lead(corr_path, dash.pubkey_a, _scope_a_sig_keys(dash))
    ds = _dataset(dash, review_conn, corr_path)
    try:
        for nz in ds.detail(dash.pubkey_b).nonces:
            assert nz.correlations == ()
    finally:
        ds.close()


def test_nonce_correlations_empty_without_correlations_file(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn, None)
    try:
        for nz in ds.detail(dash.pubkey_a).nonces:
            assert nz.correlations == ()
    finally:
        ds.close()
