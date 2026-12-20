"""HTTP reachability, WAF/anti-bot, Cloudflare, Geo/IP, and availability diagnostics."""

from __future__ import annotations

import contextlib
import importlib
import re
from collections.abc import Iterator, Mapping
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field

AvailabilityState = Literal["accessible", "restricted", "offline", "unknown"]

HealthErrorCategory = Literal[
    "timeout",
    "connection_error",
    "dns_error",
    "ssl_error",
    "auth_required",
    "cloudflare_challenge",
    "waf_blocked",
    "geo_ip_blocked",
    "retired",
    "parked_domain",
    "server_error",
    "http_error",
    "invalid_response",
    "unknown",
]

_RESTRICTED_CATEGORIES: frozenset[str] = frozenset(
    {"cloudflare_challenge", "waf_blocked", "geo_ip_blocked", "auth_required"}
)

_GEO_IP_MARKERS = (
    "perimeter url block",
    "perimeter block",
    "access denied from your location",
    "geographic restriction",
    "geographically restricted",
    "country block",
    "access from your country is blocked",
    "blocked by ip",
    "ip not allowed",
    "access denied by security policy",
)

_CLOUDFLARE_CHALLENGE_MARKERS = (
    "just a moment",
    "challenge-platform",
    "turnstile",
    "challenges.cloudflare.com",
    "cf-browser-verification",
    "attention required! | cloudflare",
)

_WAF_MARKERS = (
    "security check",
    "not a bot",
    "cloudflare",
    "cf-browser-verification",
    "challenge-platform",
    "just a moment...",
    "anubis",
    "checking your browser",
    "ddos protection",
    "ddos-guard",
    "incapsula",
    "imperva",
    "awswaf",
    "bot protection",
    "web application firewall",
    "mod_security",
    "attention required!",
    "captcha",
)

_RETIRED_MARKERS = (
    "410 gone",
    "catalog retired",
    "survey catalog retired",
    "service decommissioned",
    "archive retired",
)

_PHP_FATAL_MARKERS = (
    "fatal error",
    "uncaught error",
    "parse error",
    "failed opening required",
)

_AUTH_BODY_MARKERS = (
    "api token required",
    "authentication required",
    "unauthorized access",
)

_PARKED_MARKERS = (
    "domain is for sale",
    "buy this domain",
    "domain for sale",
    "this domain is parked",
    "parked free",
    "sedoparking",
    "dan.com",
    "afternic",
    "hugedomains",
    "godaddy.com/domainsearch",
    "inquire about this domain",
    "make an offer on this domain",
)

_PARKED_REDIRECT_HOSTS = (
    "sedoparking.com",
    "dan.com",
    "afternic.com",
    "hugedomains.com",
    "bodis.com",
    "parkingcrew.net",
)


class ResponseDiagnosis(BaseModel):
    """Structured diagnosis produced by inspecting an HTTP response."""

    error_category: HealthErrorCategory
    blocking_provider: str | None = Field(default=None)
    message: str
    availability: AvailabilityState


def create_uncached_session(
    *,
    max_redirects: int = 5,
    max_response_bytes: int | None = 262_144,
) -> Any:
    """Return a fresh, uncached ``requests.Session`` without mutating global state.

    Safe to call concurrently from multiple worker threads even when
    ``requests_cache.install_cache()`` is active. Caps redirects and response body
    downloads so hostile or misconfigured servers cannot stall or OOM a worker.
    """
    session: Any
    try:
        requests_cache = importlib.import_module("requests_cache")

        original_session = getattr(requests_cache, "OriginalSession", None)
        if original_session is not None:
            session = original_session()
        else:
            requests = importlib.import_module("requests")
            session = requests.Session()
    except ImportError:
        requests = importlib.import_module("requests")
        session = requests.Session()

    session.max_redirects = max(0, int(max_redirects))
    if max_response_bytes is not None and max_response_bytes > 0:
        orig_request = session.request
        cap = int(max_response_bytes)

        def _bounded_request(method: Any, url: Any, *args: Any, **kwargs: Any) -> Any:
            if kwargs.get("stream") is True:
                return orig_request(method, url, *args, **kwargs)
            kwargs["stream"] = True
            resp = orig_request(method, url, *args, **kwargs)
            chunks: list[bytes] = []
            read = 0
            try:
                for chunk in resp.iter_content(chunk_size=16_384):
                    if not chunk:
                        continue
                    remaining = cap - read
                    if remaining <= 0:
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        read += remaining
                        break
                    chunks.append(chunk)
                    read += len(chunk)
                resp._content = b"".join(chunks)
                resp._content_consumed = True
            finally:
                resp.close()
            return resp

        session.request = _bounded_request
    return session


@contextlib.contextmanager
def bypass_requests_cache() -> Iterator[None]:
    """Temporarily disable ``requests-cache`` if installed so probes hit the network live.

    Note: ``requests_cache.disabled()`` monkey-patches ``requests.Session`` globally
    and is not thread-safe. Prefer ``create_uncached_session()`` in multi-threaded code.
    """
    try:
        import requests_cache
    except ImportError:
        with contextlib.nullcontext():
            yield
        return

    disabled = getattr(requests_cache, "disabled", None)
    if callable(disabled):
        with disabled():
            yield
    else:
        with contextlib.nullcontext():
            yield


def classify_exception(exc: BaseException) -> tuple[HealthErrorCategory, str, bool]:
    """Classify a network/HTTP exception into ``(error_category, message, is_ssl_error)``."""
    cls_name = type(exc).__name__.lower()
    msg = str(exc).strip() or type(exc).__name__
    msg_low = msg.lower()

    if (
        "sslerror" in cls_name
        or "ssl:" in msg_low
        or "certificate" in msg_low
        or "tlsv1" in msg_low
        or "self-signed" in msg_low
        or "unable to get local issuer" in msg_low
    ):
        return ("ssl_error", msg, True)

    if "timeout" in cls_name or "timed out" in msg_low or "read timeout" in msg_low or "connect timeout" in msg_low:
        return ("timeout", msg, False)

    if (
        "nameresolutionerror" in cls_name
        or "gaierror" in cls_name
        or "failed to resolve" in msg_low
        or "name or service not known" in msg_low
        or "nodename nor servname" in msg_low
        or "getaddrinfo failed" in msg_low
    ):
        return ("dns_error", msg, False)

    if "connectionerror" in cls_name or "connection refused" in msg_low or "connection reset" in msg_low:
        return ("connection_error", msg, False)

    return ("unknown", msg, False)


def detect_waf_interstitial(body: str) -> bool:
    """Return True if the response body looks like a WAF/bot-protection interstitial page."""
    if not body:
        return False
    low = body[:20000].lower()
    return any(marker in low for marker in _WAF_MARKERS)


def detect_parked_domain(
    host: str,
    status_code: int,
    body: str,
    final_url: str | None = None,
) -> bool:
    """Return True if a response appears to come from a parked or for-sale domain."""
    if final_url:
        parsed_host = (urlparse(final_url).hostname or "").lower().strip()
        clean_host = host.lower().strip()
        if parsed_host and parsed_host != clean_host and any(p in parsed_host for p in _PARKED_REDIRECT_HOSTS):
            return True

    if status_code not in (200, 301, 302, 403, 404, 410):
        return False
    if not body:
        return False
    low = body[:20000].lower()
    if any(marker in low for marker in _PARKED_MARKERS):
        return True
    if re.search(r"<title[^>]*>[^<]*(for sale|parked)[^<]*</title>", low):
        return True
    return False


def _header_get(headers: Mapping[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return str(v)
    return ""


def _detect_waf_provider(hdr_server: str, headers: Mapping[str, str] | None, low_body: str) -> str | None:
    if _header_get(headers, "x-amzn-waf-action") or "awselb" in hdr_server or "awswaf" in low_body:
        return "aws_waf"
    if "anubis" in low_body:
        return "anubis"
    if "imperva" in low_body or "incapsula" in low_body:
        return "imperva"
    if "ddos-guard" in low_body:
        return "ddos_guard"
    if "mod_security" in low_body:
        return "mod_security"
    if "cloudflare" in hdr_server or "cloudflare" in low_body:
        return "cloudflare"
    if any(
        k in low_body
        for k in ("waf", "bot protection", "web application firewall", "captcha", "not a bot", "security check")
    ):
        return "waf"
    return None


def diagnose_http_response(
    host: str,
    status_code: int,
    headers: Mapping[str, str] | None,
    body: str,
    final_url: str | None = None,
) -> ResponseDiagnosis | None:
    """Inspect an HTTP response and return a :class:`ResponseDiagnosis` if an issue is detected."""
    low = (body or "")[:20000].lower()
    hdr_server = _header_get(headers, "server").lower()
    cf_mitigated = _header_get(headers, "cf-mitigated").lower()

    # 1. Parked / domain for sale
    if detect_parked_domain(host, status_code, body, final_url=final_url):
        return ResponseDiagnosis(
            error_category="parked_domain",
            message="Domain appears parked or for sale",
            availability="offline",
        )

    # 2. Perimeter / Geo / IP block
    if any(m in low for m in _GEO_IP_MARKERS):
        return ResponseDiagnosis(
            error_category="geo_ip_blocked",
            blocking_provider="perimeter",
            message=f"HTTP {status_code} perimeter/geo/IP restriction",
            availability="restricted",
        )

    # 3. Cloudflare challenge / Turnstile
    is_cf_challenge = (
        cf_mitigated == "challenge"
        or ("cloudflare" in hdr_server and any(m in low for m in _CLOUDFLARE_CHALLENGE_MARKERS))
        or any(m in low for m in ("just a moment...", "challenges.cloudflare.com", "turnstile", "challenge-platform"))
    )
    if is_cf_challenge:
        return ResponseDiagnosis(
            error_category="cloudflare_challenge",
            blocking_provider="cloudflare",
            message=f"HTTP {status_code} Cloudflare challenge / Turnstile interstitial",
            availability="restricted",
        )

    # 4. WAF / Anti-bot mitigation on 403 or HTML challenge pages
    if status_code in (401, 403, 503) or ("<html" in low and status_code == 200):
        provider = _detect_waf_provider(hdr_server, headers, low)
        if provider and (status_code == 403 or provider == "anubis" or detect_waf_interstitial(body)):
            if status_code == 403 or provider in ("anubis", "aws_waf", "imperva", "ddos_guard") or "<html" in low:
                return ResponseDiagnosis(
                    error_category="waf_blocked",
                    blocking_provider=provider,
                    message=f"HTTP {status_code} blocked by {provider} anti-bot/WAF protection",
                    availability="restricted",
                )

    # 5. Authentication required
    if status_code == 401 or (status_code == 403 and any(m in low for m in _AUTH_BODY_MARKERS)):
        return ResponseDiagnosis(
            error_category="auth_required",
            message=f"HTTP {status_code} authentication required",
            availability="restricted",
        )

    # 6. Retired / Decommissioned
    if status_code == 410 or any(m in low for m in _RETIRED_MARKERS):
        return ResponseDiagnosis(
            error_category="retired",
            message=f"HTTP {status_code} catalog retired or decommissioned",
            availability="offline",
        )

    # 7. Server errors (5xx or PHP fatal error on 200)
    if 500 <= status_code < 600:
        return ResponseDiagnosis(
            error_category="server_error",
            message=f"HTTP {status_code} upstream server error",
            availability="offline",
        )
    if status_code == 200 and any(m in low for m in _PHP_FATAL_MARKERS):
        return ResponseDiagnosis(
            error_category="server_error",
            message="Upstream returned HTTP 200 with fatal PHP error",
            availability="offline",
        )

    # 8. Standard 403 Forbidden
    if status_code == 403:
        return ResponseDiagnosis(
            error_category="auth_required",
            message="HTTP 403 Forbidden",
            availability="restricted",
        )

    # 9. Other 4xx HTTP errors
    if status_code >= 400:
        return ResponseDiagnosis(
            error_category="http_error",
            message=f"HTTP {status_code}",
            availability="offline",
        )

    return None


def classify_availability(
    *,
    reachable: bool,
    status: str,
    error_category: HealthErrorCategory | None = None,
    requires_auth: bool = False,
) -> AvailabilityState:
    """Classify harmonized server availability into accessible, restricted, offline, or unknown."""
    if status == "unknown":
        return "unknown"
    if requires_auth or (error_category is not None and error_category in _RESTRICTED_CATEGORIES):
        return "restricted"
    if reachable and status in ("pass", "warn"):
        return "accessible"
    return "offline"
