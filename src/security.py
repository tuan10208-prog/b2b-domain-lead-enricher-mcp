#!/usr/bin/env python3
"""Security, IDN Punycode/RFC 1035 validation, SSRF public-IP pinning, 3-label suffix isolation, and opt-out."""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
import socket
from typing import Any
import urllib.parse

ResolvedTarget = tuple[int, int, int, tuple[Any, ...]]
DNS_RESOLVER: Any = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OPTOUT_PATH = PROJECT_ROOT / "data" / "domain_optout_list.txt"

MAX_REDIRECT_HOPS = 3

_URL_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_URL_QUERY_SAFE = "=&/:?@!$'()*+,;-._~%"


def quote_url_path(path: str) -> str:
    """Percent-encode non-ASCII or whitespace characters in URL path while preserving % escapes."""
    return urllib.parse.quote(path or "/", safe=_URL_PATH_SAFE)


def quote_url_query(query: str) -> str:
    """Percent-encode non-ASCII or whitespace characters in URL query while preserving % escapes."""
    return urllib.parse.quote(query or "", safe=_URL_QUERY_SAFE)

SHARED_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "github.io",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "webflow.io",
        "herokuapp.com",
        "onrender.com",
        "myshopify.com",
        "substack.com",
    }
)

_CCTLD_SECOND_LEVEL_LABELS: frozenset[str] = frozenset(
    {
        "ac",
        "biz",
        "co",
        "com",
        "edu",
        "go",
        "gov",
        "gr",
        "id",
        "info",
        "lg",
        "me",
        "mil",
        "ne",
        "net",
        "nic",
        "or",
        "org",
        "sch",
    }
)

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".localdomain",
)

_RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RFC1035_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_CGNAT_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")


class DomainSecurityError(ValueError):
    """Base validation/security error distinguishing SSRF vs invalid domain syntax."""


class SSRFBlockedError(DomainSecurityError):
    """Raised when input targets non-global IPs, local hosts, unsafe schemes, ports, or cross-tenant redirects."""


class InvalidDomainError(DomainSecurityError):
    """Raised when input fails IDN Punycode normalization or RFC 1035 syntax."""


def _is_global_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff IP is globally routable public unicast (blocking loopback/RFC1918/metadata/CGNAT/mapped/6to4/teredo)."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_V4_NET:
            return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and not _is_global_public_ip(ip_obj.ipv4_mapped):
            return False
        if ip_obj.sixtofour is not None and not _is_global_public_ip(ip_obj.sixtofour):
            return False
        if ip_obj.teredo is not None:
            for peer in ip_obj.teredo:
                if not _is_global_public_ip(peer):
                    return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_multicast
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _strip_leading_www(host: str) -> str:
    if host.startswith("www.") and len(host) > 4:
        remainder = host[4:]
        if "." in remainder and remainder not in SHARED_PUBLIC_SUFFIXES:
            return remainder
    return host


def to_punycode_ascii(raw_host: str) -> str:
    """Normalize a Unicode or ASCII hostname to Punycode ASCII lowercase per IDNA."""
    cleaned = (raw_host or "").strip().rstrip(".").lower()
    if not cleaned:
        raise InvalidDomainError("Empty hostname")
    if any(ch.isspace() for ch in cleaned) or any(ord(ch) < 32 for ch in cleaned):
        raise InvalidDomainError(f"Hostname contains whitespace or control characters: {raw_host!r}")
    if ".." in cleaned:
        raise InvalidDomainError(f"Invalid empty label in hostname: {raw_host!r}")
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidDomainError(f"Invalid IDN hostname {raw_host!r}: {exc}") from exc
    return ascii_host


def is_valid_rfc1035_domain(ascii_host: str) -> bool:
    """Return True iff ascii_host obeys RFC 1035/1123 multi-label FQDN rules."""
    if not ascii_host or len(ascii_host) > 253 or "." not in ascii_host:
        return False
    labels = ascii_host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not _RFC1035_LABEL_RE.match(label):
            return False
    return bool(_RFC1035_TLD_RE.match(labels[-1]))


def _parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = (host or "").strip().strip("[]").split("%", 1)[0]
    if not stripped:
        return None
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def extract_tenant_domain(raw_url_or_host: str) -> str:
    """Extract canonical tenant / registrable domain, locking SHARED_PUBLIC_SUFFIXES at 3 labels."""
    text = (raw_url_or_host or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"https://{text}"
    try:
        parsed = urllib.parse.urlparse(text)
    except ValueError:
        return ""
    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        return ""
    try:
        host = to_punycode_ascii(raw_host)
    except InvalidDomainError:
        host = raw_host
    host = _strip_leading_www(host)
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        suffix2 = ".".join(parts[-2:])
        if suffix2 in SHARED_PUBLIC_SUFFIXES:
            if len(parts) == 2:
                return suffix2
            return ".".join(parts[-3:])
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _CCTLD_SECOND_LEVEL_LABELS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def extract_registrable_domain(raw_url_or_host: str) -> str:
    """Alias for extract_tenant_domain enforcing 3-label shared public suffix boundaries."""
    return extract_tenant_domain(raw_url_or_host)


def load_optout_domains(optout_path: Path | None = None) -> frozenset[str]:
    """Load lowercase Punycode-normalized opt-out domains from data/domain_optout_list.txt."""
    path = optout_path or DEFAULT_OPTOUT_PATH
    if not path.is_file():
        return frozenset()
    domains: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip().lower().rstrip(".")
        if not line:
            continue
        if "://" in line:
            try:
                parsed_opt = urllib.parse.urlparse(line)
            except ValueError:
                continue
            line = (parsed_opt.hostname or "").strip().lower().rstrip(".")
        if not line:
            continue
        try:
            domains.add(to_punycode_ascii(line))
        except InvalidDomainError:
            domains.add(line)
    return frozenset(domains)


def is_domain_opted_out(url_or_host: str, *, optout_path: Path | None = None) -> bool:
    """Return True if host or its parent/tenant domain is listed in data/domain_optout_list.txt."""
    raw = (url_or_host or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlparse(raw if "://" in raw else f"https://{raw}")
    except ValueError:
        return False
    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        return False
    try:
        host = to_punycode_ascii(raw_host)
    except InvalidDomainError:
        host = raw_host
    optouts = load_optout_domains(optout_path)
    if not optouts:
        return False
    host_no_www = _strip_leading_www(host)
    for entry in optouts:
        entry_no_www = _strip_leading_www(entry)
        if host == entry or (host.endswith("." + entry) and entry not in SHARED_PUBLIC_SUFFIXES):
            return True
        if host_no_www == entry_no_www or (
            host_no_www.endswith("." + entry_no_www) and entry_no_www not in SHARED_PUBLIC_SUFFIXES
        ):
            return True
    return False


def normalize_domain_target(raw_input: str) -> tuple[str, str, str]:
    """Normalize raw domain or URL into (primary_https_url, canonical_ascii_host, tenant_domain).

    Upgrades bare domains and http:// URLs to https://; rejects unsafe schemes, non-standard ports,
    embedded credentials, non-global literal IPs, local/internal hostnames, and invalid RFC 1035 syntax.
    """
    cleaned = (raw_input or "").strip()
    if not cleaned:
        raise InvalidDomainError("Empty domain input")
    if any(ch.isspace() for ch in cleaned) or any(ord(ch) < 32 for ch in cleaned):
        raise InvalidDomainError(f"Domain input contains whitespace or control chars: {raw_input!r}")

    if "://" in cleaned:
        try:
            parsed = urllib.parse.urlparse(cleaned)
        except ValueError as exc:
            raise InvalidDomainError(f"Malformed URL {raw_input!r}: {exc}") from exc
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Blocked URL scheme {scheme!r}: {raw_input!r}")
    else:
        prefix_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", cleaned)
        if prefix_match:
            raise SSRFBlockedError(f"Blocked URL scheme {prefix_match.group(1)!r}: {raw_input!r}")
        scheme = "https"
        try:
            parsed = urllib.parse.urlparse(f"https://{cleaned}")
        except ValueError as exc:
            raise InvalidDomainError(f"Malformed domain {raw_input!r}: {exc}") from exc

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded URL credentials are forbidden")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise InvalidDomainError(f"Invalid port in {raw_input!r}: {exc}") from exc
    if explicit_port is not None:
        allowed_port = 80 if scheme == "http" else 443
        if explicit_port != allowed_port:
            raise SSRFBlockedError(f"Non-standard port {explicit_port} is blocked")

    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise InvalidDomainError(f"Missing hostname in {raw_input!r}")

    lit_ip = _parse_literal_ip(raw_host)
    if lit_ip is not None:
        if not _is_global_public_ip(lit_ip):
            raise SSRFBlockedError(f"Blocked non-global literal IP {raw_host}")
        raise InvalidDomainError(f"Literal IP address is not a domain name: {raw_host}")

    if raw_host == "localhost" or any(raw_host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/local hostname: {raw_host!r}")

    ascii_host = to_punycode_ascii(raw_host)
    if ascii_host == "localhost" or any(ascii_host.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/local hostname: {ascii_host!r}")

    if not is_valid_rfc1035_domain(ascii_host):
        raise InvalidDomainError(f"Invalid RFC 1035 domain: {ascii_host!r}")

    tenant = extract_tenant_domain(ascii_host)
    return f"https://{ascii_host}", ascii_host, tenant


def build_www_fallback_url(primary_url: str) -> str | None:
    """Return https://www.<host> fallback URL if primary host is an apex/tenant without www."""
    try:
        parsed = urllib.parse.urlparse(primary_url)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host.startswith("www.") or host in SHARED_PUBLIC_SUFFIXES:
        return None
    if host != extract_tenant_domain(host):
        return None
    return f"https://www.{host}"


def canonical_domain_dedup_key(raw_input: str) -> str:
    """Return lowercase canonical host key (stripping redundant leading www.) for batch/MCP deduplication."""
    try:
        _, canon_host, _ = normalize_domain_target(raw_input)
        return _strip_leading_www(canon_host)
    except DomainSecurityError:
        return (raw_input or "").strip().lower()


def resolve_and_pin_host(host: str, port: int = 443) -> tuple[bool, str, tuple[ResolvedTarget, ...], bool]:
    """Resolve hostname via DNS_RESOLVER/socket.getaddrinfo and pin only public IPs.

    Returns (ok, reason, pinned_targets, is_ssrf_block).
    """
    raw = (host or "").strip().lower().rstrip(".")
    if not raw or "\n" in raw or "\r" in raw:
        return False, "Missing hostname", (), False

    lit_ip = _parse_literal_ip(raw)
    if lit_ip is not None:
        if not _is_global_public_ip(lit_ip):
            return False, f"Blocked non-global literal IP {raw}", (), True
        return False, f"Literal IP address {raw} is not a domain", (), True

    try:
        norm = to_punycode_ascii(raw)
    except InvalidDomainError as exc:
        return False, str(exc), (), False

    if norm == "localhost" or any(norm.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        return False, f"Blocked internal/local hostname: {norm!r}", (), True

    try:
        infos = (DNS_RESOLVER or socket.getaddrinfo)(norm, port, 0, socket.SOCK_STREAM)
    except Exception as exc:
        return False, f"DNS resolution failed for {norm}: {exc}", (), False

    if not infos:
        return False, f"DNS resolution returned no addresses for {norm}", (), False

    validated: list[ResolvedTarget] = []
    seen: set[tuple[int, str, int]] = set()
    for family, socktype, proto, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Invalid resolved IP: {ip_str}", (), True
        if not _is_global_public_ip(ip_obj):
            return False, f"Blocked non-public IP {ip_str} for {norm}", (), True
        dedup_key = (family, ip_str, int(sockaddr[1]) if len(sockaddr) > 1 else port)
        if dedup_key not in seen:
            seen.add(dedup_key)
            validated.append((family, socktype, proto, sockaddr))

    validated.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return True, "", tuple(validated), False


def validate_and_resolve_url(
    url: str,
    *,
    optout_path: Path | None = None,
) -> tuple[bool, str, tuple[ResolvedTarget, ...], bool]:
    """Validate HTTPS (port 443), opt-out, and DNS public-IP resolution.

    Returns (ok, reason, pinned_targets, is_ssrf_block).
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception as exc:
        return False, f"Invalid URL: {exc}", (), False

    if parsed.scheme.lower() != "https":
        return False, f"Only HTTPS is permitted, got scheme={parsed.scheme!r}", (), True
    if parsed.username is not None or parsed.password is not None:
        return False, "Embedded URL credentials are forbidden", (), True

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "URL missing hostname", (), False

    if is_domain_opted_out(host, optout_path=optout_path):
        return False, f"Domain {host!r} is in opt-out list", (), False

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        return False, f"Invalid port: {exc}", (), False
    port = explicit_port if explicit_port is not None else 443
    if port != 443:
        return False, f"Non-443 port {port} blocked", (), True

    return resolve_and_pin_host(host, port)


def validate_redirect_hop(
    initial_host: str,
    current_url: str,
    location: str,
    *,
    optout_path: Path | None = None,
) -> tuple[bool, str, str, tuple[ResolvedTarget, ...]]:
    """Validate and re-pin a redirect target enforcing 3-label SHARED_PUBLIC_SUFFIXES isolation."""
    loc = (location or "").strip()
    if not loc:
        return False, "Empty Location header on redirect", "", ()
    if any(ord(ch) < 32 for ch in loc):
        return False, "Control characters in redirect Location header blocked", loc, ()
    try:
        next_url = urllib.parse.urljoin(current_url, loc)
        parsed = urllib.parse.urlparse(next_url)
    except ValueError as exc:
        return False, f"Invalid redirect URL: {exc}", loc, ()

    if parsed.scheme.lower() != "https":
        return False, f"Redirect to non-HTTPS scheme {parsed.scheme!r} blocked", next_url, ()
    if parsed.username is not None or parsed.password is not None:
        return False, "Redirect with embedded credentials blocked", next_url, ()

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        return False, f"Invalid redirect port: {exc}", next_url, ()
    if explicit_port is not None and explicit_port != 443:
        return False, f"Redirect to non-443 port {explicit_port} blocked", next_url, ()

    raw_target = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_target:
        return False, "Redirect target missing hostname", next_url, ()

    if _parse_literal_ip(raw_target) is not None:
        return False, f"Redirect to literal IP {raw_target!r} blocked", next_url, ()

    try:
        target_host = to_punycode_ascii(raw_target)
    except InvalidDomainError as exc:
        return False, f"Invalid redirect host: {exc}", next_url, ()
    if not is_valid_rfc1035_domain(target_host):
        return False, f"Invalid RFC 1035 redirect host: {target_host!r}", next_url, ()

    try:
        init_ascii = to_punycode_ascii(initial_host)
    except InvalidDomainError:
        init_ascii = (initial_host or "").strip().lower().rstrip(".")

    if init_ascii in SHARED_PUBLIC_SUFFIXES and target_host != init_ascii:
        return (
            False,
            f"Redirect from shared public suffix {init_ascii!r} to child tenant {target_host!r} blocked",
            next_url,
            (),
        )

    init_tenant = extract_tenant_domain(init_ascii)
    target_tenant = extract_tenant_domain(target_host)
    if target_tenant != init_tenant:
        return (
            False,
            f"Redirect cross-tenant target {target_host!r} ({target_tenant!r}) != {init_tenant!r} blocked",
            next_url,
            (),
        )

    safe_path = quote_url_path(parsed.path or "/")
    safe_params = urllib.parse.quote(parsed.params or "", safe=_URL_PATH_SAFE)
    safe_query = quote_url_query(parsed.query)
    canonical_next = urllib.parse.urlunparse(
        ("https", target_host, safe_path, safe_params, safe_query, "")
    )
    ok, reason, pinned, _ = validate_and_resolve_url(canonical_next, optout_path=optout_path)
    if not ok:
        return False, reason, canonical_next, ()
    return True, "", canonical_next, pinned
