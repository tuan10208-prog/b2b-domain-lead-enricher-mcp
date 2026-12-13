#!/usr/bin/env python3
"""Offline tests for Plane 2 DoH, Link-Guided extraction, CF XOR, JSON-LD, 3 email filters, GDPR & 150+ tech stack."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import security
from src.doh_client import (
    ALLOWED_DOH_HOSTS,
    DoHClient,
    classify_email_provider,
    parse_dmarc_policy,
    parse_mx_answers,
    parse_txt_answers,
    unquote_txt_record,
)
from src.extractor import decode_cfemail, enrich_domain, enrich_domains, is_role_email
from src.http_client import B2BHttpClient, PerHostRateLimiter
from src.tech_fingerprints import TECH_FINGERPRINT_CATALOG


def _encode_cfemail(email: str, key: int = 0x5B) -> str:
    return f"{key:02x}" + "".join(f"{ord(ch) ^ key:02x}" for ch in email)


def _make_mock_http_transport(routes: dict[str, tuple[int, dict[str, str], bytes]], seen_urls: list[str]):
    def _transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
        seen_urls.append(url)
        if url not in routes:
            return 404, {"content-type": "text/plain"}, (), lambda n: b"", lambda: None
        status, hdrs, body = routes[url]
        pos = 0

        def _read(n: int) -> bytes:
            nonlocal pos
            chunk = body[pos : pos + n]
            pos += len(chunk)
            return chunk

        return status, hdrs, (), _read, lambda: None

    return _transport


class DohAndExtractorTests(unittest.TestCase):
    def test_doh_allowlist_and_txt_unquote_and_provider_mapping(self) -> None:
        self.assertEqual(ALLOWED_DOH_HOSTS, frozenset({"dns.google", "cloudflare-dns.com"}))
        self.assertEqual(
            unquote_txt_record('"v=spf1 " "include:_spf.google.com ~all"'),
            "v=spf1 include:_spf.google.com ~all",
        )
        self.assertEqual(classify_email_provider(["aspmx.l.google.com"]), "google_workspace")
        self.assertEqual(classify_email_provider(["acme-com.mail.protection.outlook.com"]), "microsoft_365")
        self.assertEqual(classify_email_provider(["mail.protonmail.ch"]), "protonmail")
        self.assertEqual(classify_email_provider(["in1-smtp.messagingengine.com"]), "fastmail")
        self.assertEqual(classify_email_provider(["mx.zoho.com"]), "zoho")
        self.assertEqual(classify_email_provider(["inbound-smtp.us-east-1.amazonaws.com"]), "aws_ses")
        self.assertEqual(classify_email_provider(["route1.mx.cloudflare.net"]), "cloudflare_email")
        self.assertEqual(classify_email_provider(["mail.customcorp.org"]), "custom_mx")
        self.assertEqual(classify_email_provider([]), "none")

        mx = parse_mx_answers([{"type": 15, "data": "20 alt2.aspmx.l.google.com."}, {"type": 15, "data": "0 ."}, {"type": 15, "data": "1 aspmx.l.google.com."}])
        self.assertEqual(mx, ("aspmx.l.google.com", "alt2.aspmx.l.google.com"))

        spf, sigs, cnt = parse_txt_answers(
            [
                {"type": 16, "data": '"v=spf1 " "include:_spf.google.com ~all"'},
                {"type": 16, "data": '"slack-domain-verification=secret-abc"'},
                {"type": 16, "data": '"stripe-verification=secret-xyz"'},
                {"type": 16, "data": '"atlassian-domain-verification=secret-123"'},
                {"type": 16, "data": '"hubspot-developer-verification=secret-456"'},
            ]
        )
        self.assertEqual(cnt, 5)
        self.assertEqual(spf, "v=spf1 include:_spf.google.com ~all")
        self.assertEqual(
            sigs,
            (
                "slack-domain-verification",
                "stripe-verification",
                "atlassian-domain-verification",
                "hubspot-developer-verification",
            ),
        )
        self.assertEqual(parse_dmarc_policy([{"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:dmarc@posthog.com"'}]), "reject")
        self.assertEqual(parse_dmarc_policy([{"type": 16, "data": '"v=DMARC1; p=quarantine"'}]), "quarantine")
        self.assertEqual(parse_dmarc_policy([]), "missing")

    def test_doh_automatic_fallback_to_cloudflare(self) -> None:
        called_hosts: list[str] = []

        def _fetcher(url: str, timeout: float):
            called_hosts.append(url)
            if "dns.google" in url:
                raise TimeoutError("simulated timeout")
            if "type=MX" in url:
                return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 mail.protonmail.ch."}]}
            if "_dmarc." in url:
                return 200, {"Status": 0, "Answer": [{"type": 16, "data": '"v=DMARC1; p=quarantine"'}]}
            return 200, {"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 include:_spf.protonmail.ch ~all"'}]}

        doh = DoHClient(fetcher=_fetcher)
        sigs = doh.verify_domain("linear.app")
        self.assertTrue(sigs.dohVerified)
        self.assertEqual(sigs.dohProvider, "cloudflare-dns.com")
        self.assertEqual(sigs.emailProvider, "protonmail")
        self.assertEqual(sigs.dmarcPolicy, "quarantine")
        # Once dns.google failed on MX, TXT and DMARC went straight to cloudflare-dns.com
        self.assertEqual(sum(1 for u in called_hosts if "dns.google" in u), 1)

    def test_role_email_token_classifier(self) -> None:
        self.assertTrue(is_role_email("security-reports@posthog.com"))
        self.assertTrue(is_role_email("customer-support@acme.com"))
        self.assertTrue(is_role_email("investor-relations@acme.com"))
        self.assertTrue(is_role_email("sales@acme.com"))
        self.assertTrue(is_role_email("dpo@acme.com"))
        self.assertFalse(is_role_email("sales.john@company.com"))
        self.assertFalse(is_role_email("john.doe@company.com"))
        self.assertFalse(is_role_email("alice@company.com"))
        self.assertFalse(is_role_email("a-b-c-d@company.com"))

    def test_tech_fingerprint_catalog_exceeds_80(self) -> None:
        self.assertGreaterEqual(len(TECH_FINGERPRINT_CATALOG), 80)

    def test_full_link_guided_extraction_filters_and_gdpr(self) -> None:
        cf_hex = _encode_cfemail("press@posthog.com")
        home_html = f"""<!doctype html>
        <html>
          <head>
            <title>PostHog</title>
            <meta name="generator" content="Next.js" />
            <script src="https://cdn.shopify.com/s/files/1/store.js"></script>
            <script src="https://js.stripe.com/v3/"></script>
            <script type="application/ld+json">
              {{
                "@context": "https://schema.org",
                "@type": "Organization",
                "name": "PostHog Inc.",
                "email": "mailto:enterprise@external-partner.io",
                "telephone": "+1-415-555-0199",
                "sameAs": [
                  "https://www.linkedin.com/company/posthog",
                  "https://github.com/PostHog"
                ]
              }}
            </script>
          </head>
          <body>
            <a href="/contact">Contact</a>
            <a href="/private-secret">Blocked By Robots</a>
            <a href="/about">About</a>
            <a href="/careers">Careers</a>
            <a href="https://boards.greenhouse.io/posthog">Jobs at Greenhouse</a>
            <a href="https://twitter.com/posthog">X</a>
            <a href="https://twitter.com/intent/tweet?text=hi">Share Noise</a>
            <a href="/cdn-cgi/l/email-protection#{cf_hex}">Press</a>
            <p>Noise: dev@thirdparty.com hello@example.com logo@2x.png noreply@posthog.com you@posthog.com</p>
            <p>Obfuscated: customer-support&#64;posthog.com</p>
            <p>Person: sales.john@posthog.com</p>
          </body>
        </html>""".encode("utf-8")

        contact_html = b"""<!doctype html><html><body>
          <a href="mailto:alice@posthog.com">Alice</a>
          <p>Reach us at investor-relations@posthog.com</p>
        </body></html>"""

        robots_txt = b"User-agent: *\nDisallow: /private-secret\n"
        security_txt = b"Contact: mailto:security-reports@posthog.com\nPreferred-Languages: en\n"
        llms_txt = b"# PostHog\n> Open-source product analytics.\n"

        routes = {
            "https://posthog.com/": (200, {"content-type": "text/html", "cf-ray": "123", "x-vercel-id": "iad1"}, home_html),
            "https://posthog.com/robots.txt": (200, {"content-type": "text/plain"}, robots_txt),
            "https://posthog.com/contact": (200, {"content-type": "text/html"}, contact_html),
            "https://posthog.com/.well-known/security.txt": (200, {"content-type": "text/plain"}, security_txt),
            "https://posthog.com/llms.txt": (200, {"content-type": "text/plain"}, llms_txt),
            "https://posthog.com/private-secret": (200, {"content-type": "text/html"}, b"should never be fetched"),
            "https://boards.greenhouse.io/posthog": (200, {"content-type": "text/html"}, b"external ats never crawled"),
        }
        seen_urls: list[str] = []

        def _doh_fetcher(url: str, timeout: float):
            if "type=MX" in url:
                return 200, {"Status": 0, "Answer": [{"type": 15, "data": "1 aspmx.l.google.com."}]}
            if "_dmarc." in url:
                return 200, {"Status": 0, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject"'}]}
            return 200, {
                "Status": 0,
                "Answer": [
                    {"type": 16, "data": '"v=spf1 " "include:_spf.google.com ~all"'},
                    {"type": 16, "data": '"slack-domain-verification=tok1"'},
                ],
            }

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("104.18.0.1", p))]):
            http_client = B2BHttpClient(
                rate_limiter=PerHostRateLimiter(0.0),
                transport=_make_mock_http_transport(routes, seen_urls),
            )
            doh_client = DoHClient(fetcher=_doh_fetcher)
            res = enrich_domain("posthog.com", http_client=http_client, doh_client=doh_client, include_personal_emails=False)

        self.assertEqual(res["status"], "enriched")
        self.assertFalse(res["charged"])
        self.assertEqual(res["pagesCrawled"], len(res["crawledUrls"]))
        self.assertEqual(res["pagesCrawled"], 4)
        # Max 5 HTTP requests per domain; never crawled /private-secret or external ATS boards.greenhouse.io
        self.assertLessEqual(len(seen_urls), 5)
        self.assertNotIn("https://posthog.com/private-secret", seen_urls)
        self.assertNotIn("https://boards.greenhouse.io/posthog", seen_urls)

        # Role emails & filters
        self.assertEqual(
            res["roleEmails"],
            [
                "customer-support@posthog.com",
                "enterprise@external-partner.io",
                "investor-relations@posthog.com",
                "press@posthog.com",
                "security-reports@posthog.com",
            ],
        )
        # Personal emails redacted by default (sales.john@posthog.com and alice@posthog.com)
        self.assertEqual(res["personalEmails"], [])
        self.assertEqual(res["redactedPersonalEmailCount"], 2)

        # Noise dropped (dev@thirdparty.com body third-party, example.com, @2x.png, noreply, you)
        all_found = set(res["roleEmails"]) | set(res["personalEmails"])
        for noise in ("dev@thirdparty.com", "hello@example.com", "logo@2x.png", "noreply@posthog.com", "you@posthog.com"):
            self.assertNotIn(noise, all_found)

        # Phones, Social, Tech Stack & Cross-Ecosystem Buying Signals
        self.assertEqual(res["phones"], ["+1-415-555-0199"])
        self.assertEqual(res["socialLinks"]["linkedin"], ["https://linkedin.com/company/posthog"])
        self.assertEqual(res["socialLinks"]["github"], ["https://github.com/PostHog"])
        self.assertEqual(res["socialLinks"]["x"], ["https://x.com/posthog"])
        self.assertIn("Cloudflare", res["techStack"])
        self.assertIn("Vercel", res["techStack"])
        self.assertIn("Next.js", res["techStack"])
        self.assertIn("Stripe", res["techStack"])
        self.assertIn("Slack", res["techStack"])
        self.assertIn("Google Workspace", res["techStack"])
        self.assertTrue(res["buyingSignals"]["isHiring"])
        self.assertEqual(res["buyingSignals"]["atsProvider"], "greenhouse")
        self.assertEqual(res["buyingSignals"]["detectedAtsBoardUrl"], "https://boards.greenhouse.io/posthog")
        self.assertTrue(res["buyingSignals"]["isShopifyStore"])
        self.assertTrue(res["buyingSignals"]["hasLlmsTxt"])
        self.assertTrue(res["buyingSignals"]["hasSecurityTxt"])

        # With includePersonalEmails=True, verbatim public personal emails appear
        seen_urls.clear()
        res_opt_in = enrich_domain("posthog.com", http_client=http_client, doh_client=doh_client, include_personal_emails=True)
        self.assertEqual(res_opt_in["personalEmails"], ["alice@posthog.com", "sales.john@posthog.com"])
        self.assertEqual(res_opt_in["redactedPersonalEmailCount"], 2)

    def test_www_fallback_on_apex_dns_failure_and_concurrent_batch(self) -> None:
        def _dns(host: str, port: int, family: int, socktype: int):
            if host == "linear.app":
                raise socket.gaierror("no A record on apex")
            return [(socket.AF_INET, socktype, 6, "", ("93.184.216.34", port))]

        routes = {
            "https://www.linear.app/": (200, {"content-type": "text/html"}, b"<html><body><a href='mailto:hello@linear.app'>Hi</a></body></html>"),
            "https://fly.io/": (200, {"content-type": "text/html", "fly-request-id": "req1"}, b"<html><body><p>support@fly.io</p></body></html>"),
        }
        seen: list[str] = []

        def _doh_ok(url: str, timeout: float):
            if "type=MX" in url:
                return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]}
            return 200, {"Status": 0, "Answer": []}

        with tempfile.TemporaryDirectory() as tmpdir:
            opt_path = Path(tmpdir) / "domain_optout_list.txt"
            opt_path.write_text("optedout.io\n", encoding="utf-8")

            with patch.object(security, "DNS_RESOLVER", _dns):
                http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), optout_path=opt_path, transport=_make_mock_http_transport(routes, seen))
                doh_client = DoHClient(fetcher=_doh_ok)
                results = enrich_domains(
                    ["linear.app", "fly.io", "optedout.io", "http://127.0.0.1"],
                    http_client=http_client,
                    doh_client=doh_client,
                    optout_path=opt_path,
                    max_workers=4,
                )

        self.assertEqual([r["status"] for r in results], ["enriched", "enriched", "opted_out", "ssrf_blocked"])
        self.assertEqual(results[0]["roleEmails"], ["hello@linear.app"])
        self.assertIn("Fly.io", results[1]["techStack"])

    def test_decode_cfemail_helper(self) -> None:
        self.assertEqual(decode_cfemail(_encode_cfemail("security@linear.app", 0x42)), "security@linear.app")
        self.assertIsNone(decode_cfemail("xyz"))


if __name__ == "__main__":
    unittest.main()
