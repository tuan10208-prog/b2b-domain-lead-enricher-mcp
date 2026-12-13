#!/usr/bin/env python3
"""Plane 2 DNS-over-HTTPS (DoH) Authority Verifier locked to dns.google & cloudflare-dns.com."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import http.client
import json
import re
import ssl
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .http_client import USER_AGENT, _SSL_CTX

ALLOWED_DOH_HOSTS: frozenset[str] = frozenset({"dns.google", "cloudflare-dns.com"})

DOH_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("dns.google", "https://dns.google/resolve"),
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
)

DOH_QUERY_TIMEOUT_SECS = 2.5

_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b", re.IGNORECASE)

_TXT_TECH_SIGNAL_PREFIXES: tuple[tuple[str, str], ...] = (
    ("slack-domain-verification=", "slack-domain-verification"),
    ("stripe-verification=", "stripe-verification"),
    ("atlassian-domain-verification=", "atlassian-domain-verification"),
    ("hubspot-developer-verification=", "hubspot-developer-verification"),
    ("google-site-verification=", "google-site-verification"),
    ("ms=", "microsoft-domain-verification"),
    ("facebook-domain-verification=", "facebook-domain-verification"),
    ("apple-domain-verification=", "apple-domain-verification"),
    ("docusign=", "docusign-verification"),
    ("notion-domain-verification=", "notion-domain-verification"),
    ("figma-domain-verification=", "figma-domain-verification"),
    ("miro-verification=", "miro-verification"),
    ("openai-domain-verification=", "openai-domain-verification"),
    ("anthropic-domain-verification=", "anthropic-domain-verification"),
    ("zoom_verify", "zoom-domain-verification"),
    ("1password-domain-verification=", "1password-domain-verification"),
    ("linear-domain-verification=", "linear-domain-verification"),
    ("vercel-domain-verification=", "vercel-domain-verification"),
    ("netlify-verification=", "netlify-verification"),
    ("zoho-verification=", "zoho-verification"),
    ("postman-domain-verification=", "postman-domain-verification"),
    ("brevo-code:", "brevo-verification"),
    ("klaviyo-site-verification=", "klaviyo-site-verification"),
)


@dataclass(frozen=True)
class DnsSignals:
    """Authoritative MX, SPF, DMARC, and TXT tech verification signals from Plane 2 DoH."""

    dohVerified: bool = False
    dohProvider: str | None = None
    nxdomain: bool = False
    hasMx: bool = False
    mxHosts: tuple[str, ...] = ()
    emailProvider: str = "none"
    spfRecord: str | None = None
    dmarcPolicy: str = "missing"
    dnsTxtTechSignals: tuple[str, ...] = ()
    txtRecordsCount: int = 0
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dohVerified": self.dohVerified,
            "dohProvider": self.dohProvider,
            "nxdomain": self.nxdomain,
            "hasMx": self.hasMx,
            "mxHosts": list(self.mxHosts),
            "emailProvider": self.emailProvider,
            "spfRecord": self.spfRecord,
            "dmarcPolicy": self.dmarcPolicy,
            "dnsTxtTechSignals": list(self.dnsTxtTechSignals),
        }


def unquote_txt_record(raw_data: Any) -> str:
    """Unquote and join split DNS JSON TXT chunks such as '\"v=spf1 \" \"include:...\"'."""
    text = str(raw_data or "").strip()
    if not text:
        return ""
    unquoted = text.strip('"').replace('" "', "")
    unquoted = re.sub(r'"\s+"', "", unquoted)
    return unquoted.strip()


def classify_email_provider(mx_hosts: list[str] | tuple[str, ...]) -> str:
    """Classify MX target hosts into canonical B2B email provider identifiers."""
    if not mx_hosts:
        return "none"
    joined = [h.strip().lower().rstrip(".") for h in mx_hosts if h.strip()]
    if not joined:
        return "none"
    for host in joined:
        if host.endswith(".google.com") or host.endswith(".googlemail.com") or host == "aspmx.l.google.com":
            return "google_workspace"
    for host in joined:
        if host.endswith(".protection.outlook.com") or host.endswith(".outlook.com"):
            return "microsoft_365"
    for host in joined:
        if host.endswith(".protonmail.ch") or host.endswith(".proton.ch"):
            return "protonmail"
    for host in joined:
        if host.endswith(".messagingengine.com") or host.endswith(".fastmail.com"):
            return "fastmail"
    for host in joined:
        if (
            host.endswith(".zoho.com")
            or host.endswith(".zoho.eu")
            or host.endswith(".zoho.in")
            or host.endswith(".zoho.com.au")
        ):
            return "zoho"
    for host in joined:
        if host.endswith(".amazonses.com") or (
            (host.startswith("inbound-smtp.") or ".inbound-smtp." in host) and host.endswith(".amazonaws.com")
        ):
            return "aws_ses"
    for host in joined:
        if host.endswith(".mx.cloudflare.net"):
            return "cloudflare_email"
    return "custom_mx"


def parse_mx_answers(answers: list[dict[str, Any]]) -> tuple[str, ...]:
    """Parse MX records (Answer[].type == 15) sorted by preference, excluding null MX '.'."""
    records: list[tuple[int, str]] = []
    for ans in answers:
        if not isinstance(ans, dict) or ans.get("type") != 15:
            continue
        data = str(ans.get("data") or "").strip()
        if not data:
            continue
        parts = data.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            prio = int(parts[0])
            host = parts[1].strip().lower().rstrip(".")
        else:
            prio = 9999
            host = parts[-1].strip().lower().rstrip(".")
        if not host or host == ".":
            continue
        records.append((prio, host))
    records.sort(key=lambda item: (item[0], item[1]))
    deduped: list[str] = []
    seen: set[str] = set()
    for _, host in records:
        if host not in seen:
            seen.add(host)
            deduped.append(host)
    return tuple(deduped)


def parse_txt_answers(answers: list[dict[str, Any]]) -> tuple[str | None, tuple[str, ...], int]:
    """Parse TXT records (Answer[].type == 16) for SPF and non-secret SaaS verification signals."""
    spf_record: str | None = None
    signals: list[str] = []
    seen_signals: set[str] = set()
    txt_count = 0

    for ans in answers:
        if not isinstance(ans, dict) or ans.get("type") != 16:
            continue
        txt = unquote_txt_record(ans.get("data"))
        if not txt:
            continue
        txt_count += 1
        low = txt.lower()
        if spf_record is None and (low == "v=spf1" or low.startswith("v=spf1 ")):
            spf_record = txt
        for prefix, signal_name in _TXT_TECH_SIGNAL_PREFIXES:
            if prefix in low and signal_name not in seen_signals:
                seen_signals.add(signal_name)
                signals.append(signal_name)

    return spf_record, tuple(signals), txt_count


def parse_dmarc_policy(answers: list[dict[str, Any]]) -> str:
    """Parse _dmarc TXT policy tag (none, quarantine, reject, or missing)."""
    for ans in answers:
        if not isinstance(ans, dict) or ans.get("type") != 16:
            continue
        txt = unquote_txt_record(ans.get("data"))
        if not txt:
            continue
        if not txt.lower().startswith("v=dmarc1"):
            continue
        match = _DMARC_POLICY_RE.search(txt)
        if match:
            return match.group(1).lower()
    return "missing"


def _default_doh_fetch(url: str, timeout: float) -> tuple[int, dict[str, Any]]:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme.lower() != "https" or host not in ALLOWED_DOH_HOSTS:
        raise ValueError(f"Disallowed DoH host: {host!r}")
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:  # noqa: S310
        raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
        return int(resp.status), json.loads(raw)


class DoHClient:
    """Hard-allowlisted DNS-over-HTTPS client with automatic dns.google <-> cloudflare-dns.com fallback."""

    def __init__(
        self,
        *,
        timeout: float = DOH_QUERY_TIMEOUT_SECS,
        fetcher: Callable[[str, float], tuple[int, dict[str, Any]]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.timeout = float(timeout)
        self._fetcher = fetcher or _default_doh_fetch
        self._clock = clock or time.monotonic

    def query_record(
        self,
        name: str,
        rrtype: str,
        *,
        preferred_index: int = 0,
        deadline: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> tuple[bool, int, str, list[dict[str, Any]], str | None]:
        """Query one DNS RR type via DoH allowlist with automatic fallback.

        Returns (ok, dns_status_code, provider_host, answers, error_msg).
        """
        clk = clock or self._clock
        if deadline is not None and clk() >= deadline:
            return False, -1, "", [], "DoH deadline exceeded"

        providers = DOH_PROVIDERS[preferred_index:] + DOH_PROVIDERS[:preferred_index]
        last_err: str | None = None

        for provider_host, base_url in providers:
            if provider_host not in ALLOWED_DOH_HOSTS:
                continue
            eff_timeout = self.timeout
            if deadline is not None:
                remaining = deadline - clk()
                if remaining <= 0:
                    last_err = last_err or "DoH deadline exceeded"
                    break
                eff_timeout = min(self.timeout, remaining)
            qs = urllib.parse.urlencode({"name": name, "type": rrtype})
            full_url = f"{base_url}?{qs}"
            try:
                http_status, payload = self._fetcher(full_url, eff_timeout)
            except (
                urllib.error.URLError,
                TimeoutError,
                http.client.HTTPException,
                ssl.SSLError,
                OSError,
                ValueError,
                json.JSONDecodeError,
            ) as exc:
                last_err = f"{provider_host}: {type(exc).__name__}: {exc}"
                continue

            if http_status != 200 or not isinstance(payload, dict):
                last_err = f"{provider_host}: HTTP {http_status}"
                continue

            dns_status = payload.get("Status")
            if isinstance(dns_status, bool) or not isinstance(dns_status, int):
                dns_status = 0
            if dns_status == 2:
                last_err = f"{provider_host}: DoH SERVFAIL (Status=2)"
                continue

            raw_answers = payload.get("Answer")
            answers = [a for a in raw_answers if isinstance(a, dict)] if isinstance(raw_answers, list) else []
            return True, dns_status, provider_host, answers, None

        return False, -1, "", [], last_err

    def verify_domain(
        self,
        tenant_domain: str,
        *,
        deadline: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> DnsSignals:
        """Query MX, TXT, and _dmarc.<tenant_domain> TXT and return structured DnsSignals."""
        clean_domain = (tenant_domain or "").strip().lower().rstrip(".")
        if not clean_domain:
            return DnsSignals(errors=("empty_domain",))

        clk = clock or self._clock
        if deadline is not None and clk() >= deadline:
            return DnsSignals(errors=("doh_deadline_exceeded",))

        errors: list[str] = []
        used_provider: str | None = None
        preferred_idx = 0

        ok_mx, st_mx, prov_mx, ans_mx, err_mx = self.query_record(
            clean_domain,
            "MX",
            preferred_index=preferred_idx,
            deadline=deadline,
            clock=clk,
        )
        if ok_mx:
            used_provider = prov_mx
            if prov_mx == "cloudflare-dns.com":
                preferred_idx = 1
        elif err_mx:
            errors.append(f"MX: {err_mx}")

        ok_txt, st_txt, prov_txt, ans_txt, err_txt = self.query_record(
            clean_domain,
            "TXT",
            preferred_index=preferred_idx,
            deadline=deadline,
            clock=clk,
        )
        if ok_txt:
            used_provider = used_provider or prov_txt
            if prov_txt == "cloudflare-dns.com":
                preferred_idx = 1
        elif err_txt:
            errors.append(f"TXT: {err_txt}")

        ok_dmarc, _st_dmarc, prov_dmarc, ans_dmarc, err_dmarc = self.query_record(
            f"_dmarc.{clean_domain}",
            "TXT",
            preferred_index=preferred_idx,
            deadline=deadline,
            clock=clk,
        )
        if ok_dmarc:
            used_provider = used_provider or prov_dmarc
        elif err_dmarc:
            errors.append(f"DMARC: {err_dmarc}")

        doh_verified = ok_mx or ok_txt or ok_dmarc
        nxdomain = (ok_mx and st_mx == 3) or (ok_txt and st_txt == 3)

        mx_hosts = parse_mx_answers(ans_mx) if ok_mx else ()
        email_provider = classify_email_provider(mx_hosts)
        spf_record, txt_signals, txt_count = parse_txt_answers(ans_txt) if ok_txt else (None, (), 0)
        dmarc_policy = parse_dmarc_policy(ans_dmarc) if ok_dmarc else "missing"

        return DnsSignals(
            dohVerified=doh_verified,
            dohProvider=used_provider,
            nxdomain=bool(nxdomain and not mx_hosts and not spf_record and not txt_signals),
            hasMx=len(mx_hosts) > 0,
            mxHosts=mx_hosts,
            emailProvider=email_provider,
            spfRecord=spf_record,
            dmarcPolicy=dmarc_policy,
            dnsTxtTechSignals=txt_signals,
            txtRecordsCount=txt_count,
            errors=tuple(errors),
        )
