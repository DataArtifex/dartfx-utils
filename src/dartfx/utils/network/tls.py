"""TLS certificate chain classification and Authority Information Access (AIA) repair helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.request
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

TlsStatus = Literal[
    "valid",
    "repaired_aia",
    "incomplete_chain",
    "expired",
    "self_signed",
    "hostname_mismatch",
    "invalid",
    "not_applicable",
    "unknown",
]

_AIA_CERT_URL_RE = re.compile(rb"https?://[^\x00-\x20\x7f-\xff]+\.(?:crt|cer)")


def classify_ssl_error(exc_or_msg: BaseException | str) -> TlsStatus:
    """Classify a TLS/SSL exception or message into a harmonized :data:`TlsStatus`."""
    msg = str(exc_or_msg).lower()
    if (
        "unable to get local issuer" in msg
        or "missing intermediate" in msg
        or "incomplete" in msg
        or "unable to verify the first certificate" in msg
    ):
        return "incomplete_chain"
    if "expired" in msg or "not yet valid" in msg:
        return "expired"
    if "self-signed" in msg or "self signed" in msg or "depth zero" in msg:
        return "self_signed"
    if "hostname" in msg or "doesn't match" in msg or "does not match" in msg or "ip address mismatch" in msg:
        return "hostname_mismatch"
    return "invalid"


def _default_ca_bundle_dir() -> Path:
    return Path.home() / ".cache" / "dartfx" / "ca_bundles"


def get_ca_bundle_for_host(host: str, cache_dir: Path | None = None) -> str | None:
    """Return path to a cached AIA-repaired CA bundle for ``host`` if present."""
    clean_host = host.split(":")[0].strip()
    target_cache = cache_dir or _default_ca_bundle_dir()
    bundle_path = target_cache / f"{clean_host}.pem"
    if bundle_path.exists() and bundle_path.stat().st_size > 0:
        return str(bundle_path)
    return None


def _base_ca_bundle_text() -> str:
    try:
        import certifi

        cafile = str(certifi.where())
        return Path(cafile).read_text(encoding="utf-8")
    except Exception:
        pass

    default_cafile = ssl.get_default_verify_paths().cafile
    if default_cafile and Path(default_cafile).is_file():
        return Path(default_cafile).read_text(encoding="utf-8")
    return ""


def _is_safe_public_url(url: str) -> bool:
    """Reject non-HTTP(S) schemes and URLs resolving to loopback/private/link-local/reserved IPs."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        raw_ip = info[4][0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            return False
    return True


def _fetch_bytes(url: str, timeout: float, max_bytes: int = 131_072) -> bytes:
    if not _is_safe_public_url(url):
        raise ValueError(f"Blocked unsafe AIA URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "dartfx-utils/network-aia"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        data = bytes(resp.read(max_bytes + 1))
    if len(data) > max_bytes:
        raise ValueError(f"AIA certificate response exceeded {max_bytes} bytes: {url}")
    return data


def resolve_aia_intermediate_ca(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    cache_dir: Path | None = None,
) -> Path | None:
    """Attempt Authority Information Access (AIA) intermediate CA certificate fetching.

    When a server presents an incomplete TLS certificate chain, this connects with
    ``CERT_NONE`` solely to inspect the leaf certificate's DER payload, extracts AIA
    CA Issuers URLs (``.crt`` / ``.cer``), downloads any missing intermediate(s),
    combines them with the base CA bundle, caches the result, and returns its path.
    """
    clean_host = host.split(":")[0].strip()
    target_cache = cache_dir or _default_ca_bundle_dir()
    bundle_path = target_cache / f"{clean_host}.pem"

    if bundle_path.exists() and bundle_path.stat().st_size > 0:
        return bundle_path

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        if not der_cert:
            return None

        matches = _AIA_CERT_URL_RE.findall(der_cert)
        if not matches:
            return None

        urls_to_fetch = [m.decode("ascii", errors="ignore") for m in matches]
        seen_urls = set(urls_to_fetch)
        fetched_pems: list[str] = []

        while urls_to_fetch:
            url = urls_to_fetch.pop(0)
            try:
                content = _fetch_bytes(url, timeout=timeout)
                if not content:
                    continue
                if b"-----BEGIN CERTIFICATE-----" in content:
                    pem_cert = content.decode("utf-8", errors="ignore")
                else:
                    pem_cert = ssl.DER_cert_to_PEM_cert(content)
                fetched_pems.append(pem_cert)

                for pm in _AIA_CERT_URL_RE.findall(content):
                    purl = pm.decode("ascii", errors="ignore")
                    if purl not in seen_urls:
                        seen_urls.add(purl)
                        urls_to_fetch.append(purl)
            except Exception:
                continue

        if not fetched_pems:
            return None

        base_pem = _base_ca_bundle_text()
        combined = f"{base_pem}\n" + "\n".join(fetched_pems) if base_pem else "\n".join(fetched_pems)
        target_cache.mkdir(parents=True, exist_ok=True)
        bundle_path.write_text(combined, encoding="utf-8")
        return bundle_path
    except Exception:
        return None
