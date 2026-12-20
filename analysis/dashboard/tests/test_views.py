from __future__ import annotations

import pathlib

from flask.testing import FlaskClient

from analysis.dashboard.app import create_app


def _html(client: FlaskClient, url: str, status: int = 200) -> str:
    resp = client.get(url)
    assert resp.status_code == status, f"{url} -> {resp.status_code}"
    return resp.get_data(as_text=True)


_OFFSET_HNP = "02" + "a1" * 32
_K_EQUAL_H = "03" + "b2" * 32
_BIG = "02" + "c3" * 32


def test_list_renders_with_banner(client: FlaskClient) -> None:
    body = _html(client, "/")
    assert "built 2026-07-25" in body
    assert "3 pubkeys" in body
    assert "nonce is hash" in body


def test_list_shows_full_pubkey_and_drops_reuse_column(client: FlaskClient) -> None:
    body = _html(client, "/")
    assert _OFFSET_HNP in body
    assert "…" not in body
    assert "badge-reuse" not in body


def test_list_shows_per_source_cause_tags_with_bias_size(client: FlaskClient) -> None:
    body = _html(client, "/")
    assert "zero offset" in body
    assert "6b" in body
    assert "bitcoin" in body


def test_require_cause_narrows_to_keys_with_that_cause(client: FlaskClient) -> None:
    body = _html(client, "/?c_nonce-is-hash=req")
    assert _K_EQUAL_H in body
    assert _OFFSET_HNP not in body


def test_exclude_cause_drops_keys_with_that_cause(client: FlaskClient) -> None:
    body = _html(client, "/?c_zero-prefix=exc")
    assert _OFFSET_HNP in body and _K_EQUAL_H in body
    assert _BIG not in body


def test_filter_by_source(client: FlaskClient) -> None:
    body = _html(client, "/?source=ethereum")
    assert _K_EQUAL_H in body
    assert _OFFSET_HNP not in body


def test_filter_by_curve(client: FlaskClient) -> None:
    body = _html(client, "/?curve=edwards25519")
    assert _K_EQUAL_H in body
    assert _OFFSET_HNP not in body


def test_filter_by_algo(client: FlaskClient) -> None:
    body = _html(client, "/?algo=1")
    assert _OFFSET_HNP in body and _BIG in body
    assert _K_EQUAL_H not in body


def test_review_only_filter(client: FlaskClient) -> None:
    body = _html(client, "/?review=1")
    assert _K_EQUAL_H in body
    assert _OFFSET_HNP not in body


def test_pubkey_prefix_search(client: FlaskClient) -> None:
    body = _html(client, "/?q=03b2")
    assert _K_EQUAL_H in body
    assert _OFFSET_HNP not in body


def test_sort_by_sig_total_is_honored(client: FlaskClient) -> None:
    desc = _html(client, "/?sort=sig_total&order=desc")
    assert desc.index(_BIG) < desc.index(_OFFSET_HNP)
    asc = _html(client, "/?sort=sig_total&order=asc")
    assert asc.index(_OFFSET_HNP) < asc.index(_BIG)


def test_correlation_rfc6979_last_nonce(client: FlaskClient) -> None:
    body = _html(client, "/?corr=rfc6979-last-nonce")
    assert _OFFSET_HNP in body and _K_EQUAL_H in body
    assert _BIG not in body


def test_correlation_private_key(client: FlaskClient) -> None:
    body = _html(client, "/?corr=privkey&bits=16")
    assert _OFFSET_HNP in body
    assert _K_EQUAL_H not in body


def test_correlation_mode_composes_with_a_facet(client: FlaskClient) -> None:
    both = _html(client, "/?corr=rfc6979-last-nonce&source=ethereum")
    assert _K_EQUAL_H in both
    assert _OFFSET_HNP not in both


def test_exact_toggle_marker_governs_default_on_vs_unchecked(client: FlaskClient) -> None:
    fresh = _html(client, "/?c_zero-offset=req")
    assert _OFFSET_HNP not in fresh
    unchecked = _html(client, "/?c_zero-offset=req&f=1")
    assert _OFFSET_HNP in unchecked
    checked = _html(client, "/?c_zero-offset=req&f=1&exact=1")
    assert _OFFSET_HNP not in checked


def test_list_shows_inline_largest_correlation(client: FlaskClient) -> None:
    body = _html(client, "/")
    assert "40b" in body
    assert "cross-field" in body
    assert "all leads" in body


def test_list_shows_two_sided_alignment_when_target_bits_stored(client: FlaskClient) -> None:
    body = _html(client, "/")
    assert ">target</span>" in body
    assert "target bytes pending rebuild" in body


def test_expand_endpoint_lists_ranked_leads(client: FlaskClient) -> None:
    body = _html(client, f"/pubkey/{_OFFSET_HNP}/leads")
    assert "target off" in body
    assert "40" in body and "cross-field" in body


def test_expand_endpoint_bad_hex_is_404(client: FlaskClient) -> None:
    _html(client, "/pubkey/nothex/leads", status=404)


def test_without_correlations_file_pages_render_and_corr_views_are_empty(
    client_no_corr: FlaskClient,
) -> None:
    body = _html(client_no_corr, "/")
    assert _OFFSET_HNP in body
    assert "all leads" not in body
    filtered = _html(client_no_corr, "/?corr=rfc6979-last-nonce")
    for pk in (_OFFSET_HNP, _K_EQUAL_H, _BIG):
        assert pk not in filtered
    leads = _html(client_no_corr, f"/pubkey/{_OFFSET_HNP}/leads")
    assert "cross-field" not in leads


def test_missing_correlations_shows_the_not_loaded_badge(client_no_corr: FlaskClient) -> None:
    assert "correlations not loaded" in _html(client_no_corr, "/")


def test_loaded_correlations_show_no_not_loaded_badge(client: FlaskClient) -> None:
    assert "correlations not loaded" not in _html(client, "/")


def test_detail_route_renders_without_correlations_file(
    client_no_corr: FlaskClient, scope_ids: dict[str, int]
) -> None:
    body = _html(client_no_corr, f"/key/{scope_ids['zero-offset']}")
    assert "correlations not loaded" in body


def test_detail_resolves_k_equal_h(client: FlaskClient, scope_ids: dict[str, int]) -> None:
    body = _html(client, f"/key/{scope_ids['nonce-is-hash']}")
    assert "nonce-is-hash" in body
    assert "unknown" not in body
    assert "edwards25519" in body
    assert "curve(8)" not in body
    assert "needs review" in body
    assert "k==h identity does not hold" in body


def test_detail_resolves_offset_bias(client: FlaskClient, scope_ids: dict[str, int]) -> None:
    body = _html(client, f"/key/{scope_ids['zero-offset']}")
    assert "offset 32" in body
    assert "6 bits" in body
    assert "negated" in body


def test_detail_shows_secret_and_copy_control(
    client: FlaskClient, scope_ids: dict[str, int]
) -> None:
    body = _html(client, f"/key/{scope_ids['zero-offset']}")
    assert 'class="copy"' in body
    assert "c1c1c1" in body


def test_detail_signature_pagination(client: FlaskClient, scope_ids: dict[str, int]) -> None:
    key = scope_ids["zero-prefix"]
    page0 = _html(client, f"/key/{key}")
    assert "of 2" in page0
    assert ">124</td>" not in page0
    page1 = _html(client, f"/key/{key}?spage=1")
    assert ">124</td>" in page1


def test_sql_console_renders_schema_infobox(client: FlaskClient) -> None:
    body = _html(client, "/sql")
    assert "Read-only SQL console" in body
    assert "CREATE TABLE" in body
    assert "key_scope" in body


def test_sql_console_runs_a_select(client: FlaskClient) -> None:
    resp = client.get("/sql", query_string={"q": "SELECT DISTINCT source FROM key_scope"})
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "bitcoin" in body and "ethereum" in body


def test_sql_console_rejects_a_write_with_a_friendly_error(client: FlaskClient) -> None:
    resp = client.get("/sql", query_string={"q": "DROP TABLE key_scope"})
    assert resp.status_code == 200
    assert "SELECT / WITH" in resp.get_data(as_text=True)


def test_stats_breakdowns_with_bars(client: FlaskClient) -> None:
    body = _html(client, "/stats")
    assert "recovery cause" in body
    assert "bias class" in body
    assert "secp256k1" in body
    assert "eddsa" in body
    assert 'class="bar"' in body


def test_unknown_key_is_404_error_page(client: FlaskClient) -> None:
    assert "Nothing to show" in _html(client, "/key/999999", status=404)


def test_missing_sqlite_renders_error_page(tmp_path: pathlib.Path) -> None:
    app = create_app(str(tmp_path / "does-not-exist.sqlite"))
    app.testing = True
    body = app.test_client().get("/").get_data(as_text=True)
    assert "Nothing to show" in body
