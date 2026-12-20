"""Networking, reachability, WAF/anti-bot, and TLS diagnostics utilities."""

from .diagnostics import (
    AvailabilityState,
    HealthErrorCategory,
    ResponseDiagnosis,
    bypass_requests_cache,
    classify_availability,
    classify_exception,
    create_uncached_session,
    detect_parked_domain,
    detect_waf_interstitial,
    diagnose_http_response,
)
from .tls import (
    TlsStatus,
    classify_ssl_error,
    get_ca_bundle_for_host,
    resolve_aia_intermediate_ca,
)

__all__ = [
    "AvailabilityState",
    "HealthErrorCategory",
    "ResponseDiagnosis",
    "TlsStatus",
    "bypass_requests_cache",
    "classify_availability",
    "classify_exception",
    "classify_ssl_error",
    "create_uncached_session",
    "detect_parked_domain",
    "detect_waf_interstitial",
    "diagnose_http_response",
    "get_ca_bundle_for_host",
    "resolve_aia_intermediate_ca",
]
