#!/usr/bin/env python3
"""Plane 1 Link-Guided Crawler, Email/Phone/Social/ATS Extractor, 3-Layer Anti-Noise & GDPR Filter."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import html
from html.parser import HTMLParser
import json
import re
import time
from typing import Any
import urllib.parse

from .doh_client import DnsSignals, DoHClient
from .http_client import (
    B2BHttpClient,
    DnsResolutionError,
    HttpClientError,
    HttpResponse,
    RateLimitedError,
    SecurityBlockedError,
    WAFBlockedError,
)
from .robots import RobotsPolicy
from .security import (
    DEFAULT_OPTOUT_PATH,
    InvalidDomainError,
    SSRFBlockedError,
    build_www_fallback_url,
    extract_tenant_domain,
    is_domain_opted_out,
    is_valid_rfc1035_domain,
    normalize_domain_target,
    quote_url_path,
    quote_url_query,
    to_punycode_ascii,
)
from .tech_fingerprints import detect_tech_stack

MAX_HTTP_REQUESTS_PER_DOMAIN = 5
MAX_DISCOVERED_SUBPATHS = 3
PER_DOMAIN_DEADLINE_SECS = 10.0
BATCH_MAX_WORKERS = 4

# --- Email anti-noise & GDPR Art. 6/14 vocabulary ---

DENYLIST_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.edu",
        "acme.com",
        "resend.dev",
        "test.com",
        "yourdomain.com",
        "domain.com",
        "company.com",
        "email.com",
        "yourcompany.com",
        "website.com",
        "yoursite.com",
        "sentry.io",
        "wixpress.com",
    }
)

DENYLIST_DOMAIN_TLDS: frozenset[str] = frozenset({"example", "invalid", "localhost", "test", "local", "internal"})

ASSET_EXTENSIONS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".js",
    ".css",
    ".woff",
    ".woff2",
    ".map",
    ".pdf",
    ".avif",
)

RETINA_TOKENS: tuple[str, ...] = ("@2x.", "@3x.", "@4x.")

DENYLIST_LOCAL_PARTS: frozenset[str] = frozenset(
    {
        "you",
        "user",
        "name",
        "yourname",
        "your-name",
        "your.name",
        "placeholder",
        "noreply",
        "no-reply",
        "donotreply",
        "do-not-reply",
        "do_not_reply",
        "nobody",
        "bounce",
        "bounces",
    }
)

ROLE_HEAD_NOUNS: frozenset[str] = frozenset(
    {
        "abuse",
        "account",
        "accounting",
        "accounts",
        "admin",
        "administrators",
        "ads",
        "advertising",
        "affiliate",
        "affiliates",
        "alert",
        "alerts",
        "api",
        "apps",
        "billing",
        "bizdev",
        "board",
        "booking",
        "bookings",
        "brand",
        "bugs",
        "bounty",
        "business",
        "career",
        "careers",
        "channel",
        "community",
        "compliance",
        "concierge",
        "contact",
        "contacts",
        "corp",
        "counsel",
        "cs",
        "customer",
        "customers",
        "data",
        "deals",
        "demo",
        "demos",
        "desk",
        "dev",
        "developer",
        "developers",
        "devops",
        "devrel",
        "distribution",
        "docs",
        "domain",
        "domains",
        "dpo",
        "editorial",
        "enterprise",
        "events",
        "feedback",
        "finance",
        "founders",
        "gdpr",
        "general",
        "grants",
        "growth",
        "hello",
        "help",
        "helpdesk",
        "hey",
        "hi",
        "hiring",
        "hostmaster",
        "hr",
        "info",
        "information",
        "infra",
        "inquiries",
        "inquiry",
        "invest",
        "investor",
        "investors",
        "invoice",
        "invoices",
        "ir",
        "it",
        "jobs",
        "legal",
        "licensing",
        "mail",
        "marketing",
        "media",
        "membership",
        "news",
        "noc",
        "office",
        "onboarding",
        "ops",
        "operations",
        "order",
        "orders",
        "outreach",
        "partner",
        "partners",
        "partnerships",
        "pay",
        "payments",
        "people",
        "pr",
        "press",
        "privacy",
        "procurement",
        "product",
        "products",
        "purchasing",
        "recruiting",
        "recruitment",
        "relations",
        "report",
        "reports",
        "research",
        "reseller",
        "returns",
        "revenue",
        "rfp",
        "sales",
        "sec",
        "security",
        "service",
        "services",
        "shipping",
        "shop",
        "social",
        "solutions",
        "sponsorship",
        "sponsorships",
        "staffing",
        "store",
        "success",
        "support",
        "sysadmin",
        "talent",
        "team",
        "tech",
        "tickets",
        "training",
        "trust",
        "vendor",
        "vendors",
        "ventures",
        "vip",
        "web",
        "webmaster",
        "wholesale",
    }
)

ALLOWED_ROLE_VOCAB: frozenset[str] = ROLE_HEAD_NOUNS | frozenset(
    {
        "all",
        "b2b",
        "care",
        "center",
        "cloud",
        "core",
        "corporate",
        "custom",
        "direct",
        "emea",
        "en",
        "eu",
        "global",
        "hq",
        "in",
        "inbound",
        "internal",
        "intl",
        "na",
        "new",
        "online",
        "open",
        "pro",
        "public",
        "request",
        "requests",
        "response",
        "safety",
        "self",
        "serve",
        "site",
        "uk",
        "us",
        "usa",
        "world",
    }
)

_SUBPATH_PRIORITY: tuple[tuple[str, int], ...] = (
    ("contact", 0),
    ("impressum", 1),
    ("about", 2),
    ("security", 3),
    ("legal", 4),
    ("privacy", 5),
    ("careers", 6),
    ("jobs", 7),
)

_SUBPATH_KEYWORD_RE = re.compile(
    r"(?:^|[/\-_])(contact|impressum|about|security|legal|privacy|careers|jobs)(?:s|es|-us)?(?:$|[/\-_.])",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-/])([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})(?![A-Za-z0-9._%+\-])"
)
_CF_EMAIL_HREF_RE = re.compile(r"/cdn-cgi/l/email-protection#([0-9a-fA-F]{4,})")
_PHONE_BODY_RE = re.compile(
    r"(?:(?<=\s)|^|(?<=[>:(\"']))(\+\d{1,3}[\s.\-]?\(?\d{1,4}\)?(?:[\s.\-]?\d{2,5}){2,4})(?=$|[\s<,;|)\"'])"
)
_SECURITY_TXT_DIRECTIVE_RE = re.compile(
    r"(?im)^\s*(?:Contact|Encryption|Acknowledgments|Preferred-Languages|Canonical|Policy|Hiring|Expires)\s*:\s*\S+"
)
_SECURITY_TXT_CONTACT_RE = re.compile(r"(?im)^\s*Contact\s*:\s*(.+)$")

_SKIP_STATIC_EXTS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".css",
    ".js",
    ".mjs",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".webm",
    ".mp3",
    ".xml",
)

_JSONLD_TYPES: frozenset[str] = frozenset(
    {
        "organization",
        "corporation",
        "localbusiness",
        "onlinebusiness",
        "store",
        "softwareapplication",
        "website",
        "contactpoint",
        "professionalservice",
    }
)


def decode_cfemail(hex_payload: str) -> str | None:
    """Decode Cloudflare Email Protection XOR hex string (data-cfemail / #hex)."""
    cleaned = (hex_payload or "").strip()
    if len(cleaned) < 4 or len(cleaned) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return None
    try:
        key = int(cleaned[:2], 16)
        raw_bytes = bytes(int(cleaned[i : i + 2], 16) ^ key for i in range(2, len(cleaned), 2))
        decoded = raw_bytes.decode("utf-8", errors="strict").strip()
    except (ValueError, UnicodeDecodeError):
        return None
    if not decoded or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
        return None
    return decoded


def looks_like_html(text: str) -> bool:
    """Return True if payload looks like HTML markup rather than plain-text security.txt/llms.txt."""
    head = (text or "").lstrip()[:600].lower()
    return (
        head.startswith("<!doctype html")
        or head.startswith("<html")
        or "<html" in head
        or "<head" in head
        or "<body" in head
    )


def _is_valid_email_candidate(email: str) -> bool:
    low = (email or "").strip().lower()
    if not low or "@" not in low or len(low) > 254:
        return False
    if any(tok in low for tok in RETINA_TOKENS):
        return False
    if any(low.endswith(ext) for ext in ASSET_EXTENSIONS):
        return False

    local, domain = low.rsplit("@", 1)
    if not local or not domain or "." not in domain:
        return False
    if local in DENYLIST_LOCAL_PARTS:
        return False
    if any(local.endswith(ext) for ext in ASSET_EXTENSIONS):
        return False

    try:
        ascii_dom = to_punycode_ascii(domain)
    except InvalidDomainError:
        return False
    if ascii_dom in DENYLIST_DOMAINS or any(ascii_dom.endswith("." + d) for d in DENYLIST_DOMAINS):
        return False
    tld = ascii_dom.rsplit(".", 1)[-1]
    if tld in DENYLIST_DOMAIN_TLDS:
        return False
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+", ascii_dom):
        return False
    return True


def is_role_email(email: str) -> bool:
    """Classify role emails by 1..3 [-._]+ token split: ALL in ALLOWED_ROLE_VOCAB and ANY in ROLE_HEAD_NOUNS."""
    low = (email or "").strip().lower()
    if "@" not in low:
        return False
    local = low.split("@", 1)[0]
    if "+" in local:
        local = local.split("+", 1)[0]
    if not local or re.search(r"[-._]{2,}", local):
        return False
    tokens = re.split(r"[-._]+", local)
    if not tokens or any(not tok for tok in tokens) or len(tokens) > 3:
        return False
    return all(tok in ALLOWED_ROLE_VOCAB for tok in tokens) and any(tok in ROLE_HEAD_NOUNS for tok in tokens)


def _normalize_phone(raw_phone: str) -> str | None:
    cleaned = html.unescape(raw_phone or "").strip()
    if cleaned.lower().startswith("tel:"):
        cleaned = cleaned[4:].strip()
    cleaned = urllib.parse.unquote(cleaned).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    digits = re.sub(r"\D", "", cleaned)
    if len(digits) < 7 or len(digits) > 15:
        return None
    # Reject ISO dates (YYYY-MM-DD) or dotted IPv4-like strings
    if re.fullmatch(r"\d{4}[-/]\d{2}[-/]\d{2}", cleaned) or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", cleaned):
        return None
    return cleaned


def _classify_social_url(raw_url: str) -> tuple[str, str] | None:
    text = (raw_url or "").strip()
    if not text:
        return None
    if text.startswith("//"):
        text = "https:" + text
    try:
        parsed = urllib.parse.urlparse(text)
        explicit_port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if explicit_port not in (None, 80, 443):
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = (parsed.path or "").strip()
    path_low = path.lower().rstrip("/")
    if not path_low or path_low == "/":
        return None

    platform: str | None = None
    if host == "linkedin.com" or host.endswith(".linkedin.com"):
        if any(seg in path_low for seg in ("/share", "/sharing", "/feed", "/login", "/signup")):
            return None
        if not (path_low.startswith("/company/") or path_low.startswith("/in/") or path_low.startswith("/school/")):
            return None
        platform = "linkedin"
    elif host == "github.com":
        first_seg = path_low.strip("/").split("/", 1)[0]
        if first_seg in {"", "login", "signup", "features", "pricing", "marketplace", "explore", "topics", "sponsors", "orgs"}:
            if first_seg == "orgs" and len(path_low.strip("/").split("/")) >= 2:
                pass
            else:
                return None
        platform = "github"
    elif host in ("x.com", "twitter.com"):
        first_seg = path_low.strip("/").split("/", 1)[0]
        if first_seg in {"", "intent", "share", "home", "explore", "search", "i", "login", "signup", "hashtag"}:
            return None
        host = "x.com"
        platform = "x"
    elif host in ("youtube.com", "youtu.be") or host.endswith(".youtube.com"):
        if any(path_low.startswith(p) for p in ("/embed", "/watch", "/results", "/feed")):
            return None
        platform = "youtube"

    if platform is None:
        return None

    clean_url = urllib.parse.urlunparse(("https", host, path.rstrip("/") or "/", "", "", ""))
    return platform, clean_url


def detect_ats_board(raw_url: str) -> tuple[str, str] | None:
    """Detect supported external ATS board URLs without ever crawling them."""
    text = (raw_url or "").strip()
    if not text:
        return None
    if text.startswith("//"):
        text = "https:" + text
    try:
        parsed = urllib.parse.urlparse(text)
        explicit_port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if explicit_port not in (None, 80, 443):
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = (parsed.path or "").strip()

    provider: str | None = None
    if host in ("boards.greenhouse.io", "job-boards.greenhouse.io", "boards.eu.greenhouse.io", "job-boards.eu.greenhouse.io"):
        if path and path != "/":
            provider = "greenhouse"
    elif host in ("jobs.lever.co", "jobs.eu.lever.co"):
        if path and path != "/":
            provider = "lever"
    elif host == "jobs.ashbyhq.com":
        if path and path != "/":
            provider = "ashby"
    elif host.endswith(".myworkdayjobs.com") and len(host.split(".")) >= 3:
        provider = "workday"
    elif host == "apply.workable.com":
        if path and path != "/":
            provider = "workable"
    elif host == "jobs.smartrecruiters.com":
        if path and path != "/":
            provider = "smartrecruiters"

    if provider is None:
        return None

    clean_url = urllib.parse.urlunparse(("https", host, path or "/", "", "", ""))
    return provider, clean_url


class _PageSignalsParser(HTMLParser):
    """Single-pass streaming HTML parser extracting links, CF emails, meta, scripts, JSON-LD, and text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.title_parts: list[str] = []
        self.meta_generators: list[str] = []
        self.script_srcs: list[str] = []
        self.link_hrefs: list[str] = []
        self.iframe_srcs: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self.cf_hex_tokens: list[str] = []
        self.jsonld_blocks: list[str] = []
        self.body_text_chunks: list[str] = []

        self._in_title = False
        self._skip_text_depth = 0
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._current_anchor_href: str | None = None
        self._current_anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}
        if self._skip_text_depth == 0:
            self.body_text_chunks.append(" ")

        cf_hex = attr_map.get("data-cfemail", "").strip()
        if cf_hex:
            self.cf_hex_tokens.append(cf_hex)

        if t == "title":
            self._in_title = True
        elif t == "meta":
            name_val = attr_map.get("name", "").strip().lower()
            if name_val == "generator":
                content_val = html.unescape(attr_map.get("content", "")).strip()
                if content_val:
                    self.meta_generators.append(content_val)
        elif t == "script":
            src = html.unescape(attr_map.get("src", "")).strip()
            if src:
                self.script_srcs.append(src)
            stype = attr_map.get("type", "").strip().lower()
            if "application/ld+json" in stype:
                self._in_jsonld = True
                self._jsonld_buf = []
            else:
                self._skip_text_depth += 1
        elif t in ("style", "noscript", "template"):
            self._skip_text_depth += 1
        elif t == "link":
            href = html.unescape(attr_map.get("href", "")).strip()
            if href:
                self.link_hrefs.append(href)
        elif t == "iframe":
            src = html.unescape(attr_map.get("src", "")).strip()
            if src:
                self.iframe_srcs.append(src)
        elif t == "a":
            href = html.unescape(attr_map.get("href", "")).strip()
            if href:
                m_cf = _CF_EMAIL_HREF_RE.search(href)
                if m_cf:
                    self.cf_hex_tokens.append(m_cf.group(1))
                self._current_anchor_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script":
            if self._in_jsonld:
                raw_json = "".join(self._jsonld_buf).strip()
                if raw_json:
                    self.jsonld_blocks.append(raw_json)
                self._in_jsonld = False
                self._jsonld_buf = []
            elif self._skip_text_depth > 0:
                self._skip_text_depth -= 1
        elif t in ("style", "noscript", "template"):
            if self._skip_text_depth > 0:
                self._skip_text_depth -= 1
        elif t == "a" and self._current_anchor_href is not None:
            self.anchors.append((self._current_anchor_href, "".join(self._current_anchor_text).strip()))
            self._current_anchor_href = None
            self._current_anchor_text = []
        if self._skip_text_depth == 0:
            self.body_text_chunks.append(" ")

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._current_anchor_href is not None:
            self._current_anchor_text.append(data)
        if self._skip_text_depth == 0:
            self.body_text_chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        self.handle_data(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.handle_data(f"&#{name};")


def _extract_jsonld_items(raw_blocks: list[str]) -> tuple[str | None, list[str], list[str], list[str]]:
    """Extract (company_name, emails, phones, same_as_urls) from JSON-LD Organization/ContactPoint blocks."""
    company_name: str | None = None
    emails: list[str] = []
    phones: list[str] = []
    same_as: list[str] = []

    MAX_JSONLD_DEPTH = 48

    def _visit(node: Any, depth: int = 0) -> None:
        nonlocal company_name
        if depth > MAX_JSONLD_DEPTH:
            return
        if isinstance(node, list):
            for item in node:
                _visit(item, depth + 1)
            return
        if not isinstance(node, dict):
            return

        if "@graph" in node:
            _visit(node["@graph"], depth + 1)

        raw_type = node.get("@type")
        types = [raw_type] if isinstance(raw_type, str) else (list(raw_type) if isinstance(raw_type, list) else [])
        norm_types = {str(t).strip().lower() for t in types}
        is_target_type = bool(norm_types & _JSONLD_TYPES)

        if is_target_type:
            if company_name is None and isinstance(node.get("name"), str) and node["name"].strip():
                if "contactpoint" not in norm_types:
                    company_name = html.unescape(node["name"].strip())

            raw_email = node.get("email")
            email_vals = [raw_email] if isinstance(raw_email, str) else (list(raw_email) if isinstance(raw_email, list) else [])
            for ev in email_vals:
                if isinstance(ev, str) and ev.strip():
                    clean_ev = html.unescape(ev.strip())
                    if clean_ev.lower().startswith("mailto:"):
                        clean_ev = clean_ev[7:].split("?", 1)[0].strip()
                    emails.append(clean_ev)

            raw_tel = node.get("telephone")
            tel_vals = [raw_tel] if isinstance(raw_tel, str) else (list(raw_tel) if isinstance(raw_tel, list) else [])
            for tv in tel_vals:
                if isinstance(tv, str) and tv.strip():
                    phones.append(tv.strip())

            raw_same = node.get("sameAs")
            same_vals = [raw_same] if isinstance(raw_same, str) else (list(raw_same) if isinstance(raw_same, list) else [])
            for sv in same_vals:
                if isinstance(sv, str) and sv.strip():
                    same_as.append(sv.strip())

        for key in ("contactPoint", "publisher", "mainEntity", "author", "parentOrganization"):
            if key in node:
                _visit(node[key], depth + 1)

    for raw in raw_blocks:
        cleaned = html.unescape(raw).strip()
        if not cleaned:
            continue
        try:
            parsed = json.loads(cleaned)
        except (json.JSONDecodeError, RecursionError, ValueError):
            continue
        _visit(parsed, 0)

    return company_name, emails, phones, same_as


def _subpath_rank(path: str) -> tuple[int, int, str]:
    low = path.lower()
    best_prio = 99
    for kw, prio in _SUBPATH_PRIORITY:
        if kw in low:
            best_prio = min(best_prio, prio)
    return best_prio, len(low), low


def select_internal_subpaths(
    anchors: list[tuple[str, str]],
    *,
    base_url: str,
    target_tenant_domain: str,
    max_subpaths: int = MAX_DISCOVERED_SUBPATHS,
) -> list[str]:
    """Select up to 3 same-tenant internal contact/about/impressum/legal/privacy/security/careers/jobs paths."""
    candidates: dict[str, str] = {}
    for raw_href, _anchor_text in anchors:
        href = (raw_href or "").strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        if any(ord(ch) < 32 for ch in href):
            continue
        try:
            joined = urllib.parse.urljoin(base_url, href)
            parsed = urllib.parse.urlparse(joined)
            explicit_port = parsed.port
        except ValueError:
            continue
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        if explicit_port not in (None, 80, 443):
            continue
        if parsed.username is not None or parsed.password is not None:
            continue
        raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not raw_host:
            continue
        try:
            host = to_punycode_ascii(raw_host)
        except InvalidDomainError:
            continue
        if not is_valid_rfc1035_domain(host) or extract_tenant_domain(host) != target_tenant_domain:
            continue

        path = parsed.path or "/"
        path_low = path.lower()
        if path_low in ("", "/", "/robots.txt", "/llms.txt", "/.well-known/security.txt"):
            continue
        if "/cdn-cgi/l/email-protection" in path_low:
            continue
        if any(path_low.endswith(ext) for ext in _SKIP_STATIC_EXTS):
            continue
        if not _SUBPATH_KEYWORD_RE.search(path_low):
            continue

        safe_path = quote_url_path((path.rstrip("/") or "/"))
        safe_query = quote_url_query(parsed.query)
        norm_path = f"{safe_path}?{safe_query}" if safe_query else safe_path
        canonical_url = urllib.parse.urlunparse(("https", host, safe_path, "", safe_query, ""))
        candidates.setdefault(canonical_url, norm_path)

    ranked = sorted(candidates.keys(), key=lambda u: _subpath_rank(candidates[u]))
    return ranked[:max_subpaths]


@dataclass
class _ExtractionAccumulator:
    target_tenant_domain: str
    include_personal_emails: bool
    email_sources: dict[str, str] = field(default_factory=dict)  # email_lower -> source provenance
    phones: dict[str, None] = field(default_factory=dict)
    social_links: dict[str, list[str]] = field(default_factory=dict)
    ats_provider: str | None = None
    ats_board_url: str | None = None
    company_name: str | None = None
    headers_list: list[dict[str, str]] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)
    meta_generators: list[str] = field(default_factory=list)
    asset_urls: list[str] = field(default_factory=list)
    html_bodies: list[str] = field(default_factory=list)
    has_llms_txt: bool = False
    has_security_txt: bool = False
    is_shopify_store: bool = False

    def add_email(self, raw_email: str, *, source: str) -> None:
        cleaned = html.unescape(raw_email or "").strip()
        if cleaned.lower().startswith("mailto:"):
            cleaned = cleaned[7:].split("?", 1)[0].strip()
        cleaned = urllib.parse.unquote(cleaned).strip().rstrip(".,;:)")
        low = cleaned.lower()
        if not _is_valid_email_candidate(low):
            return

        email_domain = low.rsplit("@", 1)[1]
        if source == "body":
            if extract_tenant_domain(email_domain) != self.target_tenant_domain:
                return
        elif source not in ("mailto", "jsonld", "security_txt"):
            return

        # Upgrade provenance priority if later seen in structured/explicit source
        prev = self.email_sources.get(low)
        prio = {"mailto": 3, "security_txt": 3, "jsonld": 2, "body": 1}
        if prev is None or prio.get(source, 0) > prio.get(prev, 0):
            self.email_sources[low] = source

    def add_phone(self, raw_phone: str) -> None:
        norm = _normalize_phone(raw_phone)
        if norm:
            self.phones.setdefault(norm, None)

    def add_social(self, raw_url: str) -> None:
        res = _classify_social_url(raw_url)
        if not res:
            return
        platform, clean_url = res
        bucket = self.social_links.setdefault(platform, [])
        if clean_url not in bucket:
            bucket.append(clean_url)

    def add_ats_candidate(self, raw_url: str) -> None:
        if self.ats_board_url is not None:
            return
        res = detect_ats_board(raw_url)
        if res:
            self.ats_provider, self.ats_board_url = res

    def ingest_html_page(self, resp: HttpResponse, text: str) -> _PageSignalsParser:
        parser = _PageSignalsParser()
        parser.feed(text)
        parser.close()

        self.headers_list.append(resp.headers)
        self.set_cookies.extend(resp.set_cookies)
        self.meta_generators.extend(parser.meta_generators)
        self.asset_urls.extend(parser.script_srcs)
        self.asset_urls.extend(parser.link_hrefs)
        self.asset_urls.extend(parser.iframe_srcs)
        self.html_bodies.append(text[:131072])

        # Shopify cross-ecosystem detection (Actor #4)
        if (
            self.target_tenant_domain.endswith(".myshopify.com")
            or "x-shopify-stage" in resp.headers
            or "x-shopid" in resp.headers
            or any(sc.lower().startswith(("_shopify_s=", "_shopify_y=")) for sc in resp.set_cookies)
            or any("cdn.shopify.com" in s.lower() for s in parser.script_srcs + parser.link_hrefs)
            or "shopify.theme" in text[:131072].lower()
        ):
            self.is_shopify_store = True

        # JSON-LD structured extraction
        j_name, j_emails, j_phones, j_same_as = _extract_jsonld_items(parser.jsonld_blocks)
        if self.company_name is None and j_name:
            self.company_name = j_name
        if self.company_name is None and parser.title_parts:
            raw_title = html.unescape("".join(parser.title_parts)).strip()
            raw_title = re.sub(r"\s+", " ", raw_title)
            if raw_title and len(raw_title) <= 120:
                self.company_name = raw_title
        for em in j_emails:
            self.add_email(em, source="jsonld")
        for ph in j_phones:
            self.add_phone(ph)
        for sa in j_same_as:
            self.add_social(sa)
            self.add_ats_candidate(sa)

        # Cloudflare XOR protected emails (explicit contact points)
        for hex_tok in parser.cf_hex_tokens:
            decoded_cf = decode_cfemail(hex_tok)
            if decoded_cf:
                for m in _EMAIL_RE.finditer(decoded_cf):
                    self.add_email(m.group(1), source="mailto")

        # Anchor links (mailto, tel, social, ATS)
        for href, _anchor_txt in parser.anchors:
            h_low = href.lower()
            if h_low.startswith("mailto:"):
                raw_addr = href[7:].split("?", 1)[0].strip()
                for part in re.split(r"[,;]", raw_addr):
                    self.add_email(part, source="mailto")
            elif h_low.startswith("tel:"):
                self.add_phone(href)
            else:
                self.add_social(href)
                self.add_ats_candidate(href)

        # Free body scan (subject to Filter 1 Denylist + Filter 2 Domain-Affinity)
        visible_text = html.unescape("".join(parser.body_text_chunks))
        for m in _EMAIL_RE.finditer(visible_text):
            self.add_email(m.group(1), source="body")
        for pm in _PHONE_BODY_RE.finditer(visible_text):
            self.add_phone(pm.group(1))

        return parser

    def ingest_security_txt(self, text: str) -> bool:
        if not text or looks_like_html(text):
            return False
        if not _SECURITY_TXT_DIRECTIVE_RE.search(text):
            return False
        self.has_security_txt = True
        for m in _SECURITY_TXT_CONTACT_RE.finditer(text):
            val = m.group(1).strip()
            if val.lower().startswith("mailto:"):
                self.add_email(val[7:].split("?", 1)[0], source="security_txt")
            elif "@" in val and not val.lower().startswith(("http://", "https://")):
                self.add_email(val, source="security_txt")
        return True

    def finalize_contacts(self) -> tuple[list[str], list[str], int]:
        role_emails: list[str] = []
        personal_emails: list[str] = []
        for email_addr in self.email_sources:
            if is_role_email(email_addr):
                role_emails.append(email_addr)
            else:
                personal_emails.append(email_addr)
        role_emails.sort()
        personal_emails.sort()
        redacted_count = len(personal_emails)
        exposed_personal = personal_emails if self.include_personal_emails else []
        return role_emails, exposed_personal, redacted_count


def redact_for_charge_limit(record: dict[str, Any]) -> dict[str, Any]:
    """Wipe all paid enrichment fields when an enriched domain exceeds charge cap."""
    out = dict(record)
    out["status"] = "charge_limit_reached"
    out["charged"] = False
    out["charge_limit_reached"] = True
    out["companyName"] = None
    out["roleEmails"] = []
    out["personalEmails"] = []
    out["redactedPersonalEmailCount"] = 0
    out["phones"] = []
    out["socialLinks"] = {}
    out["techStack"] = []
    out["buyingSignals"] = {}
    out["pagesCrawled"] = 0
    out["crawledUrls"] = []
    out["error"] = "Charge limit reached before delivery"
    return out


def _empty_result(
    *,
    domain: str,
    input_domain: str,
    status: str,
    dns_signals: DnsSignals | None = None,
    error: str | None = None,
    elapsed_secs: float = 0.0,
) -> dict[str, Any]:
    return {
        "domain": domain,
        "inputDomain": input_domain,
        "finalUrl": None,
        "status": status,
        "charged": False,
        "charge_limit_reached": False,
        "companyName": None,
        "roleEmails": [],
        "personalEmails": [],
        "redactedPersonalEmailCount": 0,
        "phones": [],
        "socialLinks": {},
        "techStack": [],
        "dnsSignals": dns_signals.to_dict() if dns_signals is not None else {},
        "buyingSignals": {},
        "pagesCrawled": 0,
        "crawledUrls": [],
        "robotsSkippedUrls": [],
        "elapsedSecs": round(elapsed_secs, 3),
        "error": error,
    }


def enrich_domain(
    raw_domain: str,
    *,
    http_client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
    include_personal_emails: bool = False,
    optout_path: Any = DEFAULT_OPTOUT_PATH,
    clock: Callable[[], float] | None = None,
    outer_deadline: float | None = None,
) -> dict[str, Any]:
    """Enrich a single B2B domain across Plane 1 (HTTP Crawler) and Plane 2 (DoH Verifier)."""
    clk = clock or time.monotonic
    started = clk()
    domain_deadline = started + PER_DOMAIN_DEADLINE_SECS
    if outer_deadline is not None:
        domain_deadline = min(domain_deadline, outer_deadline)

    client = http_client or B2BHttpClient(optout_path=optout_path, clock=clk)
    doh = doh_client or DoHClient(clock=clk)

    try:
        primary_url, canonical_host, tenant_domain = normalize_domain_target(raw_domain)
    except SSRFBlockedError as exc:
        return _empty_result(
            domain=(raw_domain or "").strip(),
            input_domain=raw_domain,
            status="ssrf_blocked",
            error=str(exc),
            elapsed_secs=clk() - started,
        )
    except InvalidDomainError as exc:
        return _empty_result(
            domain=(raw_domain or "").strip(),
            input_domain=raw_domain,
            status="invalid_domain",
            error=str(exc),
            elapsed_secs=clk() - started,
        )

    if is_domain_opted_out(canonical_host, optout_path=optout_path):
        return _empty_result(
            domain=tenant_domain,
            input_domain=raw_domain,
            status="opted_out",
            error=f"Domain {tenant_domain!r} is in domain opt-out list",
            elapsed_secs=clk() - started,
        )

    acc = _ExtractionAccumulator(
        target_tenant_domain=tenant_domain,
        include_personal_emails=bool(include_personal_emails),
    )

    requests_made = 0
    valid_pages_read = 0
    crawled_urls: list[str] = []
    robots_skipped_urls: list[str] = []
    final_home_url: str | None = None
    plane1_error: str | None = None
    plane1_dns_failed = False
    plane1_waf_or_timeout = False

    def _fetch_root(url: str) -> HttpResponse | None:
        nonlocal requests_made, plane1_error, plane1_dns_failed, plane1_waf_or_timeout
        if requests_made >= MAX_HTTP_REQUESTS_PER_DOMAIN or clk() >= domain_deadline:
            plane1_waf_or_timeout = True
            return None
        try:
            requests_made += 1
            return client.get_bytes(url, deadline=domain_deadline)
        except SecurityBlockedError as exc:
            plane1_error = str(exc)
            raise
        except DnsResolutionError as exc:
            plane1_dns_failed = True
            plane1_error = str(exc)
            return None
        except (WAFBlockedError, RateLimitedError, HttpClientError) as exc:
            plane1_waf_or_timeout = True
            plane1_error = str(exc)
            return None

    try:
        home_resp = _fetch_root(f"{primary_url}/")
    except SecurityBlockedError as exc:
        return _empty_result(
            domain=tenant_domain,
            input_domain=raw_domain,
            status="ssrf_blocked",
            error=str(exc),
            elapsed_secs=clk() - started,
        )

    if home_resp is None and (plane1_dns_failed or plane1_waf_or_timeout):
        # Do not retry www. on explicit HTTP 403/429 WAF blocks; do retry on DNS/connect failures.
        if plane1_dns_failed or (plane1_error and "Network error" in plane1_error):
            www_url = build_www_fallback_url(primary_url)
            if www_url and not is_domain_opted_out(www_url, optout_path=optout_path):
                plane1_dns_failed = False
                plane1_waf_or_timeout = False
                plane1_error = None
                try:
                    home_resp = _fetch_root(f"{www_url}/")
                except SecurityBlockedError as exc:
                    return _empty_result(
                        domain=tenant_domain,
                        input_domain=raw_domain,
                        status="ssrf_blocked",
                        error=str(exc),
                        elapsed_secs=clk() - started,
                    )

    if home_resp is not None:
        home_ctype = home_resp.headers.get("content-type", "").lower()
        home_text = home_resp.body.decode("utf-8", errors="replace")
        is_html_or_text = ("html" in home_ctype or not home_ctype or looks_like_html(home_text)) and bool(
            home_text.strip()
        )
        if is_html_or_text:
            valid_pages_read += 1
            final_home_url = home_resp.final_url
            crawled_urls.append(home_resp.final_url)
            home_parser = acc.ingest_html_page(home_resp, home_text)

            parsed_home = urllib.parse.urlparse(home_resp.final_url)
            active_origin = f"https://{(parsed_home.hostname or canonical_host).lower()}"
            subpaths = select_internal_subpaths(
                home_parser.anchors,
                base_url=home_resp.final_url,
                target_tenant_domain=tenant_domain,
                max_subpaths=MAX_DISCOVERED_SUBPATHS,
            )

            # Respect robots.txt on secondary pages (reserve ~2.5s before deadline for DoH)
            crawl_cutoff = max(started, domain_deadline - 2.0)
            robots_policy = RobotsPolicy.allow_everyone()
            if requests_made < MAX_HTTP_REQUESTS_PER_DOMAIN and clk() < crawl_cutoff:
                try:
                    requests_made += 1
                    r_resp = client.get_bytes(
                        f"{active_origin}/robots.txt",
                        accept="text/plain,*/*;q=0.5",
                        accept_404=True,
                        accept_403=True,
                        deadline=crawl_cutoff,
                    )
                    if r_resp.status == 200:
                        robots_policy = RobotsPolicy.parse(r_resp.body.decode("utf-8", errors="replace"))
                except SecurityBlockedError:
                    pass
                except HttpClientError:
                    pass

            security_txt_url = f"{active_origin}/.well-known/security.txt"
            llms_txt_url = f"{active_origin}/llms.txt"

            secondary_queue: list[tuple[str, str]] = []
            if subpaths:
                secondary_queue.append(("html", subpaths[0]))
            secondary_queue.append(("security_txt", security_txt_url))
            secondary_queue.append(("llms_txt", llms_txt_url))
            for extra_sub in subpaths[1:]:
                secondary_queue.append(("html", extra_sub))

            seen_secondary: set[str] = {home_resp.final_url.rstrip("/")}
            for kind, sec_url in secondary_queue:
                if requests_made >= MAX_HTTP_REQUESTS_PER_DOMAIN or clk() >= crawl_cutoff:
                    break
                norm_sec = sec_url.rstrip("/")
                if norm_sec in seen_secondary:
                    continue
                seen_secondary.add(norm_sec)

                if not robots_policy.is_allowed(sec_url):
                    robots_skipped_urls.append(sec_url)
                    continue

                try:
                    requests_made += 1
                    accept_hdr = (
                        "text/plain,text/markdown,*/*;q=0.5"
                        if kind in ("security_txt", "llms_txt")
                        else "text/html,application/xhtml+xml,text/plain;q=0.8"
                    )
                    s_resp = client.get_bytes(
                        sec_url,
                        accept=accept_hdr,
                        accept_404=True,
                        accept_403=True,
                        deadline=crawl_cutoff,
                    )
                except (SecurityBlockedError, HttpClientError):
                    continue

                if s_resp.status != 200:
                    continue
                s_text = s_resp.body.decode("utf-8", errors="replace")
                if not s_text.strip():
                    continue

                if kind == "security_txt":
                    if acc.ingest_security_txt(s_text):
                        valid_pages_read += 1
                        crawled_urls.append(s_resp.final_url)
                elif kind == "llms_txt":
                    s_ctype = s_resp.headers.get("content-type", "").lower()
                    if "text/html" not in s_ctype and not looks_like_html(s_text) and len(s_text.strip()) >= 5:
                        acc.has_llms_txt = True
                        valid_pages_read += 1
                        crawled_urls.append(s_resp.final_url)
                else:
                    s_ctype = s_resp.headers.get("content-type", "").lower()
                    if "html" in s_ctype or not s_ctype or looks_like_html(s_text):
                        valid_pages_read += 1
                        crawled_urls.append(s_resp.final_url)
                        acc.ingest_html_page(s_resp, s_text)
    elif (
        not plane1_dns_failed
        and plane1_error
        and ("403" in plane1_error or "404" in plane1_error)
        and requests_made < MAX_HTTP_REQUESTS_PER_DOMAIN
        and clk() < max(started, domain_deadline - 2.0)
    ):
        # Fallback RFC 9116 security.txt probe when root HTML returned 403/404.
        sec_url = f"{primary_url}/.well-known/security.txt"
        try:
            requests_made += 1
            s_resp = client.get_bytes(
                sec_url,
                accept="text/plain,text/markdown,*/*;q=0.5",
                accept_404=True,
                accept_403=True,
                deadline=max(started, domain_deadline - 2.0),
            )
            if s_resp.status == 200:
                s_text = s_resp.body.decode("utf-8", errors="replace")
                if acc.ingest_security_txt(s_text):
                    valid_pages_read += 1
                    crawled_urls.append(s_resp.final_url)
        except (SecurityBlockedError, HttpClientError):
            pass

    # Plane 2: DoH Authority Verification (bounded by per-domain & outer deadline)
    dns_signals = doh.verify_domain(tenant_domain, deadline=domain_deadline, clock=clk)

    # Determine status & billing boundary
    if valid_pages_read >= 1:
        role_emails, personal_emails, redacted_count = acc.finalize_contacts()
        tech_stack = detect_tech_stack(
            headers_list=acc.headers_list,
            set_cookies=acc.set_cookies,
            meta_generators=acc.meta_generators,
            asset_urls=acc.asset_urls,
            html_bodies=acc.html_bodies,
            dns_signals=dns_signals,
            ats_provider=acc.ats_provider,
        )
        buying_signals = {
            "isHiring": bool(acc.ats_board_url is not None),
            "detectedAtsBoardUrl": acc.ats_board_url,
            "atsProvider": acc.ats_provider,
            "isShopifyStore": bool(acc.is_shopify_store),
            "hasLlmsTxt": bool(acc.has_llms_txt),
            "hasSecurityTxt": bool(acc.has_security_txt),
            "hasSpf": bool(dns_signals.spfRecord),
            "hasDmarc": dns_signals.dmarcPolicy in ("none", "quarantine", "reject"),
        }
        return {
            "domain": tenant_domain,
            "inputDomain": raw_domain,
            "finalUrl": final_home_url,
            "status": "enriched",
            "charged": False,
            "charge_limit_reached": False,
            "companyName": acc.company_name,
            "roleEmails": role_emails,
            "personalEmails": personal_emails,
            "redactedPersonalEmailCount": redacted_count,
            "phones": list(acc.phones.keys()),
            "socialLinks": acc.social_links,
            "techStack": tech_stack,
            "dnsSignals": dns_signals.to_dict(),
            "buyingSignals": buying_signals,
            "pagesCrawled": valid_pages_read,
            "crawledUrls": crawled_urls,
            "robotsSkippedUrls": robots_skipped_urls,
            "elapsedSecs": round(clk() - started, 3),
            "error": None,
        }

    # Plane 1 failed to read any valid HTML or security.txt
    if plane1_dns_failed and (dns_signals.nxdomain or (not dns_signals.hasMx and not dns_signals.spfRecord and dns_signals.txtRecordsCount == 0)):
        return _empty_result(
            domain=tenant_domain,
            input_domain=raw_domain,
            status="dns_not_found",
            dns_signals=dns_signals,
            error=plane1_error or "Domain failed DNS resolution",
            elapsed_secs=clk() - started,
        )

    # WAF 403/429/timeout or web unreachable with Plane 2 DoH fallback ($0.00 partial_dns_only)
    tech_from_dns = detect_tech_stack(dns_signals=dns_signals)
    buying_dns = {
        "isHiring": False,
        "detectedAtsBoardUrl": None,
        "atsProvider": None,
        "isShopifyStore": tenant_domain.endswith(".myshopify.com"),
        "hasLlmsTxt": False,
        "hasSecurityTxt": False,
        "hasSpf": bool(dns_signals.spfRecord),
        "hasDmarc": dns_signals.dmarcPolicy in ("none", "quarantine", "reject"),
    }
    return {
        "domain": tenant_domain,
        "inputDomain": raw_domain,
        "finalUrl": None,
        "status": "partial_dns_only",
        "charged": False,
        "charge_limit_reached": False,
        "companyName": None,
        "roleEmails": [],
        "personalEmails": [],
        "redactedPersonalEmailCount": 0,
        "phones": [],
        "socialLinks": {},
        "techStack": tech_from_dns,
        "dnsSignals": dns_signals.to_dict(),
        "buyingSignals": buying_dns,
        "pagesCrawled": 0,
        "crawledUrls": [],
        "robotsSkippedUrls": robots_skipped_urls,
        "elapsedSecs": round(clk() - started, 3),
        "error": plane1_error or "Website content unavailable or WAF blocked; DNS signals only (0.00 USD).",
    }


def enrich_domains(
    raw_domains: list[str],
    *,
    http_client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
    include_personal_emails: bool = False,
    optout_path: Any = DEFAULT_OPTOUT_PATH,
    max_workers: int = BATCH_MAX_WORKERS,
    clock: Callable[[], float] | None = None,
    outer_deadline: float | None = None,
) -> list[dict[str, Any]]:
    """Enrich multiple domains concurrently across distinct domains via ThreadPoolExecutor(max_workers=4)."""
    if not raw_domains:
        return []
    shared_http = http_client or B2BHttpClient(optout_path=optout_path, clock=clock)
    shared_doh = doh_client or DoHClient(clock=clock)
    workers = max(1, min(int(max_workers), len(raw_domains)))
    clk = clock or time.monotonic

    def _run_one(dom: str) -> dict[str, Any]:
        t0 = clk()
        try:
            return enrich_domain(
                dom,
                http_client=shared_http,
                doh_client=shared_doh,
                include_personal_emails=include_personal_emails,
                optout_path=optout_path,
                clock=clock,
                outer_deadline=outer_deadline,
            )
        except Exception as exc:  # noqa: BLE001
            safe_dom = extract_tenant_domain(dom) or str(dom or "").strip()
            return _empty_result(
                domain=safe_dom,
                input_domain=str(dom or ""),
                status="invalid_domain",
                error=f"Unhandled domain enrichment error ({type(exc).__name__}): {exc}",
                elapsed_secs=max(0.0, clk() - t0),
            )

    if workers == 1:
        return [_run_one(d) for d in raw_domains]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_run_one, raw_domains))
