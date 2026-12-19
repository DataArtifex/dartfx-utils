"""Unit tests for dartfx.utils.health models and helpers."""

from __future__ import annotations

import socket
from datetime import UTC, datetime

import pytest

from dartfx.utils.health import (
    FleetHealthSummary,
    ProbeCheck,
    ServerHealthHistoryPoint,
    ServerHealthReport,
    bypass_requests_cache,
    classify_exception,
    derive_status_from_checks,
    detect_parked_domain,
    detect_waf_interstitial,
)


class _DummySSLError(Exception):
    pass


class _DummyReadTimeout(Exception):
    pass


class _DummyConnectionError(Exception):
    pass


def test_server_health_report_defaults_and_roundtrip() -> None:
    report = ServerHealthReport(
        server_id="data.cityofchicago.org",
        host="data.cityofchicago.org",
        url="https://data.cityofchicago.org",
        platform="socrata",
        status="pass",
        healthy=True,
        reachable=True,
        http_status=200,
        latency_ms=42.5,
        dataset_count=1200,
        checks={"discovery_api": ProbeCheck(status="pass", http_status=200, latency_ms=42.5)},
        extended={"asset_count": 1500},
    )
    assert report.checked_at.tzinfo is not None
    dumped = report.model_dump(mode="json")
    restored = ServerHealthReport.model_validate(dumped)
    assert restored.server_id == "data.cityofchicago.org"
    assert restored.checks["discovery_api"].status == "pass"
    assert restored.extended["asset_count"] == 1500


def test_fleet_summary_and_history_point() -> None:
    point = ServerHealthHistoryPoint(
        checked_at=datetime(2026, 1, 1, tzinfo=UTC),
        status="pass",
        healthy=True,
        http_status=200,
        latency_ms=15.0,
    )
    assert point.healthy is True
    summary = FleetHealthSummary(
        status="pass",
        total=1,
        matched=1,
        limit=50,
        offset=0,
        counts={"pass": 1},
        by_platform={"socrata": {"pass": 1}},
        servers=[],
    )
    assert summary.counts["pass"] == 1


@pytest.mark.parametrize(
    ("exc", "expected_cat", "expected_ssl"),
    [
        (_DummySSLError("certificate verify failed"), "ssl_error", True),
        (_DummyReadTimeout("Read timed out"), "timeout", False),
        (socket.gaierror("nodename nor servname provided"), "dns_error", False),
        (_DummyConnectionError("Connection refused"), "connection_error", False),
        (ValueError("boom"), "unknown", False),
    ],
)
def test_classify_exception(exc: Exception, expected_cat: str, expected_ssl: bool) -> None:
    category, msg, is_ssl = classify_exception(exc)
    assert category == expected_cat
    assert is_ssl is expected_ssl
    assert msg


def test_detect_waf_and_parked() -> None:
    assert detect_waf_interstitial("<html>Just a moment... Cloudflare security check</html>") is True
    assert detect_waf_interstitial('{"results": []}') is False
    assert detect_parked_domain("example.org", 200, "<title>example.org is for sale</title>") is True
    assert (
        detect_parked_domain("example.org", 200, "<html></html>", final_url="https://sedoparking.com/example.org")
        is True
    )
    assert detect_parked_domain("data.cdc.gov", 200, '{"results": []}', final_url="https://data.cdc.gov/api") is False


def test_derive_status_from_checks() -> None:
    ok_check = {"api": ProbeCheck(status="pass")}
    assert derive_status_from_checks(ok_check, reachable=True) == "pass"
    assert derive_status_from_checks(ok_check, reachable=True, requires_auth=True) == "warn"
    assert derive_status_from_checks(ok_check, reachable=True, tls_valid=False) == "warn"
    assert derive_status_from_checks(ok_check, reachable=False) == "fail"
    assert derive_status_from_checks({"api": ProbeCheck(status="fail")}, reachable=True) == "fail"
    assert derive_status_from_checks({"api": ProbeCheck(status="warn")}, reachable=True) == "warn"
    assert derive_status_from_checks({}, reachable=True) == "unknown"


def test_bypass_requests_cache_runs_cleanly() -> None:
    with bypass_requests_cache():
        assert True
