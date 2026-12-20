# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-19

### Added
- Added thread-safe `create_uncached_session(max_redirects=5, max_response_bytes=262_144)` in `dartfx.utils.network.diagnostics` (re-exported from `dartfx.utils.network`, `dartfx.utils.health`, and `dartfx.utils`) returning an uncached `requests_cache.OriginalSession` with bounded redirects and response body reads without mutating global `requests.Session`.
- Added `_is_safe_public_url()` SSRF guard and `128 KB` download cap to `_fetch_bytes()` in `dartfx.utils.network.tls` to block non-HTTP(S) schemes and loopback/private/link-local/reserved IPs during AIA intermediate CA chasing.

## [0.2.0] - 2026-12-19

### Added
- Added `dartfx.utils.health` with harmonized server health models and helpers (`ProbeCheck`, `ServerHealthReport` with `country_code`, `availability`, `tls_status`, `blocking_provider`, `http_fallback_used`, and `next_check_at`; `ServerHealthHistoryPoint`, `FleetHealthSummary` with `by_availability` and `by_error_category`, and `derive_status_from_checks()`).
- Added `dartfx.utils.network.tls` with TLS diagnostics and AIA intermediate CA repair (`TlsStatus`, `classify_ssl_error()`, `get_ca_bundle_for_host()`, `resolve_aia_intermediate_ca()`).
- Added `dartfx.utils.network.diagnostics` with network/HTTP diagnostics (`AvailabilityState`, `HealthErrorCategory`, `ResponseDiagnosis`, `bypass_requests_cache()`, `classify_exception()`, `detect_waf_interstitial()`, `detect_parked_domain()`, `diagnose_http_response()`, `classify_availability()`).
- Re-exported the new health and network symbols from `dartfx.utils`.
- Added unit tests in `tests/test_health.py` and `tests/test_network.py`.

## [0.1.0] - 2026-12-12

### Added
- Added `dartfx.utils.validation` with unified two-level (`schema` + `profile`) metadata validation models (`ValidationReport`, `MultiSpecValidationReport`, `ValidationIssue`, `DimensionScore`, `ValidationSummary`, `ValidationSeverity`, `ValidationLevel`).
- Added `calculate_quality_grade()`, `dimension_status_from_score()`, `cap_and_group_issues()`, and lazy `parse_shacl_results_graph()`.
- Added unit tests in `tests/test_validation.py`.
