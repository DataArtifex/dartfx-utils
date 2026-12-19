"""Unit tests for dartfx.utils.network diagnostics and TLS helpers."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from dartfx.utils.health import ProbeCheck, derive_status_from_checks
from dartfx.utils.network import (
    classify_availability,
    classify_ssl_error,
    diagnose_http_response,
    get_ca_bundle_for_host,
    resolve_aia_intermediate_ca,
)


def test_diagnose_cloudflare_challenge_header() -> None:
    diag = diagnose_http_response(
        "data.example.org",
        403,
        {"Server": "cloudflare", "cf-mitigated": "challenge"},
        "<html>Just a moment...</html>",
    )
    assert diag is not None
    assert diag.error_category == "cloudflare_challenge"
    assert diag.blocking_provider == "cloudflare"
    assert diag.availability == "restricted"


def test_diagnose_waf_anubis_and_aws() -> None:
    d_anubis = diagnose_http_response("dv.example.org", 200, {}, "<html><body>Anubis proof of work</body></html>")
    assert d_anubis is not None
    assert d_anubis.error_category == "waf_blocked"
    assert d_anubis.blocking_provider == "anubis"
    assert d_anubis.availability == "restricted"

    d_aws = diagnose_http_response(
        "api.example.org",
        403,
        {"Server": "awselb/2.0", "x-amzn-waf-action": "block"},
        "Forbidden",
    )
    assert d_aws is not None
    assert d_aws.error_category == "waf_blocked"
    assert d_aws.blocking_provider == "aws_waf"


def test_diagnose_geo_ip_retired_and_php_fatal() -> None:
    d_geo = diagnose_http_response("geo.example.org", 403, {}, "Access denied from your location")
    assert d_geo is not None
    assert d_geo.error_category == "geo_ip_blocked"
    assert d_geo.blocking_provider == "perimeter"
    assert d_geo.availability == "restricted"

    d_ret = diagnose_http_response("old.example.org", 410, {}, "Gone")
    assert d_ret is not None
    assert d_ret.error_category == "retired"
    assert d_ret.availability == "offline"

    d_php = diagnose_http_response("nada.example.org", 200, {}, "<b>Fatal error</b>: Uncaught Error in index.php")
    assert d_php is not None
    assert d_php.error_category == "server_error"
    assert d_php.availability == "offline"


@pytest.mark.parametrize(
    ("msg", "expected"),
    [
        ("unable to get local issuer certificate", "incomplete_chain"),
        ("certificate has expired", "expired"),
        ("self-signed certificate in certificate chain", "self_signed"),
        ("hostname 'a.org' doesn't match 'b.org'", "hostname_mismatch"),
        ("SSL handshake failure", "invalid"),
    ],
)
def test_classify_ssl_error(msg: str, expected: str) -> None:
    assert classify_ssl_error(msg) == expected


def test_classify_availability_and_repaired_aia_status() -> None:
    assert classify_availability(reachable=True, status="pass") == "accessible"
    assert classify_availability(reachable=True, status="warn") == "accessible"
    assert classify_availability(reachable=True, status="fail", error_category="cloudflare_challenge") == "restricted"
    assert classify_availability(reachable=True, status="warn", requires_auth=True) == "restricted"
    assert classify_availability(reachable=False, status="fail", error_category="timeout") == "offline"
    assert classify_availability(reachable=False, status="unknown") == "unknown"

    # Missing intermediate CA repaired via AIA: status='warn', healthy=True, availability='accessible'
    status = derive_status_from_checks(
        {"api": ProbeCheck(status="pass")},
        reachable=True,
        tls_valid=True,
        tls_status="repaired_aia",
    )
    assert status == "warn"
    assert classify_availability(reachable=True, status=status) == "accessible"


def test_resolve_aia_intermediate_ca_and_cache(tmp_path: Path) -> None:
    fake_der = b"prefix http://ca.example.org/inter.crt suffix"
    fake_pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = fake_der
    mock_ssock.__enter__.return_value = mock_ssock

    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssock

    with (
        patch("dartfx.utils.network.tls.ssl.create_default_context", return_value=mock_ctx),
        patch("dartfx.utils.network.tls.socket.create_connection", return_value=mock_sock),
        patch("dartfx.utils.network.tls._fetch_bytes", return_value=fake_pem),
        patch("dartfx.utils.network.tls._base_ca_bundle_text", return_value="BASE"),
    ):
        bundle = resolve_aia_intermediate_ca("aia.example.org", cache_dir=tmp_path)

    assert bundle is not None
    assert bundle.exists()
    content = bundle.read_text(encoding="utf-8")
    assert "BASE" in content
    assert "BEGIN CERTIFICATE" in content
    assert get_ca_bundle_for_host("aia.example.org", cache_dir=tmp_path) == str(bundle)
