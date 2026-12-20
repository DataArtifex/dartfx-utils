"""Harmonized backend server health and status models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from .network import (
    AvailabilityState,
    HealthErrorCategory,
    ResponseDiagnosis,
    TlsStatus,
    bypass_requests_cache,
    classify_availability,
    classify_exception,
    classify_ssl_error,
    create_uncached_session,
    detect_parked_domain,
    detect_waf_interstitial,
    diagnose_http_response,
    get_ca_bundle_for_host,
    resolve_aia_intermediate_ca,
)

HealthStatus = Literal["pass", "warn", "fail", "unknown"]
ProbeLevel = Literal["liveness", "health", "status"]
ProbeSource = Literal["live", "cached", "scheduled"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ProbeCheck(BaseModel):
    """Result of an individual sub-check within a server health probe."""

    status: HealthStatus
    endpoint: str | None = Field(default=None)
    http_status: int | None = Field(default=None)
    latency_ms: float | None = Field(default=None)
    observed_value: Any = Field(default=None)
    observed_unit: str | None = Field(default=None)
    message: str | None = Field(default=None)


class ServerHealthReport(BaseModel):
    """Harmonized health and operational status report for a backend data server."""

    # Identity
    server_id: str
    host: str
    url: str
    platform: str
    country_code: str | None = Field(default=None)

    # Verdict
    status: HealthStatus
    healthy: bool
    availability: AvailabilityState = Field(default="unknown")
    checked_at: datetime = Field(default_factory=_utc_now)
    level: ProbeLevel = Field(default="health")
    source: ProbeSource = Field(default="live")

    # Transport & diagnostics
    reachable: bool = Field(default=False)
    http_status: int | None = Field(default=None)
    latency_ms: float | None = Field(default=None)
    tls_valid: bool | None = Field(default=None)
    tls_status: TlsStatus = Field(default="unknown")
    tls_error: str | None = Field(default=None)
    http_fallback_used: bool = Field(default=False)
    requires_auth: bool = Field(default=False)
    blocking_provider: str | None = Field(default=None)
    error_category: HealthErrorCategory | None = Field(default=None)
    error: str | None = Field(default=None)

    # Harmonized operational summary
    software_version: str | None = Field(default=None)
    dataset_count: int | None = Field(default=None)
    collection_count: int | None = Field(default=None)

    # Sub-checks & platform-specific extensions
    checks: dict[str, ProbeCheck] = Field(default_factory=dict)
    extended: dict[str, Any] = Field(default_factory=dict)

    # Monitoring metadata (populated by store/poller)
    freshness_seconds: float | None = Field(default=None)
    consecutive_failures: int | None = Field(default=None)
    last_ok_at: datetime | None = Field(default=None)
    last_fail_at: datetime | None = Field(default=None)
    next_check_at: datetime | None = Field(default=None)
    uptime_24h: float | None = Field(default=None)
    uptime_7d: float | None = Field(default=None)


class ServerHealthHistoryPoint(BaseModel):
    """Single historical observation for a backend server."""

    checked_at: datetime
    status: HealthStatus
    healthy: bool
    http_status: int | None = Field(default=None)
    latency_ms: float | None = Field(default=None)
    error_category: HealthErrorCategory | None = Field(default=None)


class FleetHealthSummary(BaseModel):
    """Aggregated health summary across multiple backend servers."""

    status: HealthStatus
    checked_at: datetime = Field(default_factory=_utc_now)
    total: int
    matched: int
    limit: int
    offset: int
    counts: dict[str, int] = Field(default_factory=dict)
    by_availability: dict[str, int] = Field(default_factory=dict)
    by_error_category: dict[str, int] = Field(default_factory=dict)
    by_platform: dict[str, dict[str, int]] = Field(default_factory=dict)
    servers: list[ServerHealthReport] = Field(default_factory=list)


def derive_status_from_checks(
    checks: dict[str, ProbeCheck],
    *,
    reachable: bool,
    requires_auth: bool = False,
    tls_valid: bool | None = None,
    tls_status: TlsStatus = "unknown",
) -> HealthStatus:
    """Compute an aggregate ``HealthStatus`` from reachability, auth, TLS, and sub-checks."""
    if not reachable:
        return "fail"
    if any(check.status == "fail" for check in checks.values()):
        return "fail"
    if requires_auth or tls_valid is False or tls_status == "repaired_aia":
        return "warn"
    if any(check.status == "warn" for check in checks.values()):
        return "warn"
    if checks and all(check.status == "pass" for check in checks.values()):
        return "pass"
    return "unknown"


__all__ = [
    "AvailabilityState",
    "FleetHealthSummary",
    "HealthErrorCategory",
    "HealthStatus",
    "ProbeCheck",
    "ProbeLevel",
    "ProbeSource",
    "ResponseDiagnosis",
    "ServerHealthHistoryPoint",
    "ServerHealthReport",
    "TlsStatus",
    "bypass_requests_cache",
    "classify_availability",
    "classify_exception",
    "classify_ssl_error",
    "create_uncached_session",
    "derive_status_from_checks",
    "detect_parked_domain",
    "detect_waf_interstitial",
    "diagnose_http_response",
    "get_ca_bundle_for_host",
    "resolve_aia_intermediate_ca",
]
