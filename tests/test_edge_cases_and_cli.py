#!/usr/bin/env python3
"""Additional granular offline tests for edge cases, concurrency, billing caps, BrokenPipe, and CLI."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import gzip
import http.client
import io
import json
import os
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from src import security
from src.doh_client import DoHClient, _default_doh_fetch
from src.extractor import (
    _extract_jsonld_items,
    detect_ats_board,
    enrich_domain,
    select_internal_subpaths,
)
from src.http_client import (
    B2BHttpClient,
    MAX_COMPRESSED_BYTES,
    PayloadTooLargeError,
    PerHostRateLimiter,
    RateLimitedError,
    parse_retry_after,
)
from src.main import build_standby_http_server, run_local_cli
from src.mcp_server import handle_mcp_request
from src.robots import RobotsPolicy
from src.security import (
    SHARED_PUBLIC_SUFFIXES,
    extract_tenant_domain,
    resolve_and_pin_host,
)
from src.standby_billing import BillingError, StandbyBilling
from src.tech_fingerprints import detect_tech_stack


class EdgeCasesAndCliTests(unittest.TestCase):
    def test_all_shared_public_suffixes_isolated_at_3_labels(self) -> None:
        for sfx in SHARED_PUBLIC_SUFFIXES:
            self.assertEqual(extract_tenant_domain(f"alpha.{sfx}"), f"alpha.{sfx}")
            self.assertEqual(extract_tenant_domain(f"sub.alpha.{sfx}"), f"alpha.{sfx}")
            self.assertNotEqual(extract_tenant_domain(f"alpha.{sfx}"), extract_tenant_domain(f"beta.{sfx}"))
            self.assertEqual(extract_tenant_domain(sfx), sfx)

    def test_cctld_domain_boundaries(self) -> None:
        self.assertEqual(extract_tenant_domain("www.acme.co.uk"), "acme.co.uk")
        self.assertEqual(extract_tenant_domain("app.acme.co.uk"), "acme.co.uk")
        self.assertEqual(extract_tenant_domain("fpt.com.vn"), "fpt.com.vn")

    def test_teredo_and_6to4_private_ipv6_blocked(self) -> None:
        for bad_ip in ("2002:0a00:0001::1", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"):
            fake_dns = lambda h, p, f, s, ip=bad_ip: [(socket.AF_INET6, s, 6, "", (ip, p, 0, 0))]
            with patch.object(security, "DNS_RESOLVER", fake_dns):
                ok, _reason, _targets, is_ssrf = resolve_and_pin_host("tunnel.example.org", 443)
                self.assertFalse(ok)
                self.assertTrue(is_ssrf)

    def test_dns_empty_result_fails_cleanly(self) -> None:
        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: []):
            ok, reason, _targets, is_ssrf = resolve_and_pin_host("empty.example.org", 443)
            self.assertFalse(ok)
            self.assertFalse(is_ssrf)
            self.assertIn("no addresses", reason)

    def test_parse_retry_after_and_rate_limit_budget_halt(self) -> None:
        self.assertEqual(parse_retry_after("1.5"), 1.5)
        self.assertIsNotNone(parse_retry_after("Wed, 21 Oct 2037 07:28:00 GMT", now_epoch=1700000000.0))

        def _rate_limited(url: str, headers: dict[str, str], timeout: float, **kwargs):
            return 429, {"retry-after": "10"}, (), lambda n: b"", lambda: None

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_rate_limited)
            with self.assertRaises(RateLimitedError):
                client.get_bytes("https://linear.app/")

    def test_compressed_stream_wire_cap_4mb(self) -> None:
        raw_random = os.urandom(MAX_COMPRESSED_BYTES + 4096)
        oversized = gzip.compress(raw_random, compresslevel=1)
        self.assertGreater(len(oversized), MAX_COMPRESSED_BYTES)
        pos = 0

        def _transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            def _read(n: int) -> bytes:
                nonlocal pos
                c = oversized[pos : pos + n]
                pos += len(c)
                return c

            return 200, {"content-encoding": "gzip"}, (), _read, lambda: None

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_transport)
            with self.assertRaises(PayloadTooLargeError):
                client.get_bytes("https://linear.app/")

    def test_robots_exact_product_token_precedence(self) -> None:
        txt = "\n".join(
            [
                "User-agent: enricher",
                "Disallow: /",
                "User-agent: *",
                "Disallow: /admin",
                "User-agent: aureliab2benricher",
                "Allow: /admin/public",
                "Disallow: /secret",
            ]
        )
        pol = RobotsPolicy.parse(txt)
        # Specific aureliab2benricher group overrides wildcard; substring 'enricher' ignored
        self.assertTrue(pol.is_allowed("/admin/public"))
        self.assertFalse(pol.is_allowed("/secret"))
        self.assertTrue(pol.is_allowed("/contact"))

    def test_doh_rejects_disallowed_host_and_falls_back_on_servfail(self) -> None:
        with self.assertRaises(ValueError):
            _default_doh_fetch("https://evil-dns.attacker/resolve?name=a.com&type=MX", 1.0)

        seen_providers: list[str] = []

        def _servfail_fetcher(url: str, timeout: float):
            seen_providers.append(url)
            if "dns.google" in url:
                return 200, {"Status": 2}
            return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 route1.mx.cloudflare.net."}]}

        sigs = DoHClient(fetcher=_servfail_fetcher).verify_domain("fly.io")
        self.assertTrue(sigs.dohVerified)
        self.assertEqual(sigs.dohProvider, "cloudflare-dns.com")
        self.assertEqual(sigs.emailProvider, "cloudflare_email")
        self.assertTrue(any("dns.google" in u for u in seen_providers))

    def test_ats_detection_all_providers(self) -> None:
        cases = [
            ("https://boards.greenhouse.io/linear", "greenhouse"),
            ("https://job-boards.greenhouse.io/posthog", "greenhouse"),
            ("https://jobs.lever.co/fly", "lever"),
            ("https://jobs.ashbyhq.com/ramp", "ashby"),
            ("https://acme.wd5.myworkdayjobs.com/External", "workday"),
            ("https://apply.workable.com/acme/", "workable"),
            ("https://jobs.smartrecruiters.com/Acme", "smartrecruiters"),
        ]
        for url, expected in cases:
            res = detect_ats_board(url)
            self.assertIsNotNone(res, msg=url)
            self.assertEqual(res[0], expected)
        self.assertIsNone(detect_ats_board("https://linear.app/careers"))

    def test_llms_txt_and_security_txt_reject_html_soft_404(self) -> None:
        def _soft404_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            if url.endswith("/"):
                body = b"<html><body><p>hello@soft.io</p></body></html>"
                ctype = "text/html"
            elif url.endswith("/llms.txt") or url.endswith("/.well-known/security.txt"):
                body = b"<!DOCTYPE html><html><body>Not found</body></html>"
                ctype = "text/html"
            else:
                return 404, {}, (), lambda n: b"", lambda: None
            pos = 0

            def _read(n: int) -> bytes:
                nonlocal pos
                c = body[pos : pos + n]
                pos += len(c)
                return c

            return 200, {"content-type": ctype}, (), _read, lambda: None

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            res = enrich_domain(
                "soft.io",
                http_client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_soft404_transport),
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": []})),
            )
        self.assertFalse(res["buyingSignals"]["hasLlmsTxt"])
        self.assertFalse(res["buyingSignals"]["hasSecurityTxt"])

    def test_security_txt_recovers_when_root_html_returns_403(self) -> None:
        def _sec_only_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            if url.endswith("/.well-known/security.txt"):
                body = b"Contact: mailto:security-reports@hardened.io\n"
                pos = 0

                def _read(n: int) -> bytes:
                    nonlocal pos
                    c = body[pos : pos + n]
                    pos += len(c)
                    return c

                return 200, {"content-type": "text/plain"}, (), _read, lambda: None
            return 403, {}, (), lambda n: b"Blocked", lambda: None

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            res = enrich_domain(
                "hardened.io",
                http_client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_sec_only_transport),
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": []})),
            )
        self.assertEqual(res["status"], "enriched")
        self.assertEqual(res["roleEmails"], ["security-reports@hardened.io"])
        self.assertTrue(res["buyingSignals"]["hasSecurityTxt"])

    def test_jsonld_graph_and_contactpoint_extraction(self) -> None:
        blocks = [
            json.dumps(
                {
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "Organization",
                            "name": "Acme Cloud",
                            "sameAs": ["https://youtube.com/@acmecloud"],
                            "contactPoint": {
                                "@type": "ContactPoint",
                                "email": "support@acme-partner.org",
                                "telephone": "+44 20 7946 0958",
                            },
                        }
                    ],
                }
            )
        ]
        name, emails, phones, same_as = _extract_jsonld_items(blocks)
        self.assertEqual(name, "Acme Cloud")
        self.assertEqual(emails, ["support@acme-partner.org"])
        self.assertEqual(phones, ["+44 20 7946 0958"])
        self.assertEqual(same_as, ["https://youtube.com/@acmecloud"])

    def test_domain_affinity_across_shared_public_suffix_tenants(self) -> None:
        html_body = (
            b"<html><body>"
            b"<p>Owner: team@acme.vercel.app</p>"
            b"<p>Leak: evil@evil.vercel.app</p>"
            b"<a href='mailto:contact@partner.io'>Partner</a>"
            b"<a href='mailto:alice@partner.io'>Alice</a>"
            b"</body></html>"
        )

        def _tenant_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            if url == "https://acme.vercel.app/":
                pos = 0

                def _read(n: int) -> bytes:
                    nonlocal pos
                    c = html_body[pos : pos + n]
                    pos += len(c)
                    return c

                return 200, {"content-type": "text/html"}, (), _read, lambda: None
            return 404, {}, (), lambda n: b"", lambda: None

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("76.76.21.21", p))]):
            res = enrich_domain(
                "acme.vercel.app",
                http_client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_tenant_transport),
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": []})),
            )
        self.assertEqual(res["domain"], "acme.vercel.app")
        self.assertIn("team@acme.vercel.app", res["roleEmails"])
        self.assertIn("contact@partner.io", res["roleEmails"])
        self.assertNotIn("evil@evil.vercel.app", res["roleEmails"])
        self.assertEqual(res["redactedPersonalEmailCount"], 1)

    def test_select_internal_subpaths_respects_tenant_and_cap_3(self) -> None:
        anchors = [
            ("https://evil.vercel.app/contact", "Evil Contact"),
            ("/privacy", "Privacy"),
            ("/about", "About"),
            ("/contact", "Contact"),
            ("/careers", "Careers"),
            ("/impressum", "Impressum"),
            ("/logo.png", "Asset"),
        ]
        chosen = select_internal_subpaths(anchors, base_url="https://acme.vercel.app/", target_tenant_domain="acme.vercel.app")
        self.assertEqual(
            chosen,
            [
                "https://acme.vercel.app/contact",
                "https://acme.vercel.app/impressum",
                "https://acme.vercel.app/about",
            ],
        )

    def test_tech_stack_cookies_and_meta_generator_detection(self) -> None:
        detected = detect_tech_stack(
            headers_list=[{"server": "cloudflare", "x-powered-by": "Express"}],
            set_cookies=["ph_phc_123=abc; Path=/", "hubspotutk=xyz; HttpOnly", "_shopify_s=1"],
            meta_generators=["WordPress 6.5"],
            asset_urls=["https://cdn.segment.com/analytics.js/v1/key/analytics.min.js"],
        )
        for expected in ("Cloudflare", "Express.js", "PostHog", "HubSpot", "Shopify", "WordPress", "Segment"):
            self.assertIn(expected, detected)

    def test_per_domain_10s_deadline_enforced(self) -> None:
        now = 0.0

        def _clock() -> float:
            return now

        def _slow_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            nonlocal now
            now += 9.5
            body = b"<html><body><a href='/contact'>Contact</a><p>info@slow.io</p></body></html>"
            pos = 0

            def _read(n: int) -> bytes:
                nonlocal pos
                c = body[pos : pos + n]
                pos += len(c)
                return c

            return 200, {"content-type": "text/html"}, (), _read, lambda: None

        seen_urls: list[str] = []

        def _wrapped(url: str, headers: dict[str, str], timeout: float, **kwargs):
            seen_urls.append(url)
            return _slow_transport(url, headers, timeout, **kwargs)

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            res = enrich_domain(
                "slow.io",
                http_client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0, clock=_clock), clock=_clock, transport=_wrapped),
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": []})),
                clock=_clock,
            )
        self.assertEqual(res["status"], "enriched")
        # Stopped secondary fetches before exceeding 10s budget
        self.assertEqual(seen_urls, ["https://slow.io/"])

    def test_standby_http_routes_semaphore_and_broken_pipe_safety(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        lock = threading.Lock()
        inflight = 0

        def _blocking_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            nonlocal inflight
            with lock:
                inflight += 1
                if inflight >= 4:
                    entered.set()
            release.wait(timeout=3.0)
            body = b"<html><body><p>sales@sem.io</p></body></html>"
            pos = 0

            def _read(n: int) -> bytes:
                nonlocal pos
                c = body[pos : pos + n]
                pos += len(c)
                return c

            return 200, {"content-type": "text/html"}, (), _read, lambda: None

        class _FreeActor:
            pass

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            srv = build_standby_http_server(
                _FreeActor(),
                host="127.0.0.1",
                port=0,
                client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_blocking_transport),
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": []})),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Readiness probe, GET /mcp -> 405, DELETE -> 204
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/", headers={"X-Apify-Container-Server-Readiness-Probe": "1"})
                r_probe = conn.getresponse()
                self.assertEqual(r_probe.status, 200)
                self.assertEqual(r_probe.read(), b"ok")

                conn.request("GET", "/mcp")
                r_mcp_get = conn.getresponse()
                self.assertEqual(r_mcp_get.status, 405)
                r_mcp_get.read()

                conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn2.request("DELETE", "/mcp")
                self.assertEqual(conn2.getresponse().status, 204)
                conn.close()
                conn2.close()

                # Saturate BoundedSemaphore(4) and assert 5th gets HTTP 503 + Retry-After
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {"name": "enrich_b2b_domains", "arguments": {"domains": ["sem.io"]}},
                    }
                ).encode("utf-8")

                def _worker():
                    try:
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/mcp",
                            data=payload,
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            resp.read()
                    except Exception:
                        pass

                workers = [threading.Thread(target=_worker, daemon=True) for _ in range(4)]
                for w in workers:
                    w.start()
                self.assertTrue(entered.wait(timeout=3.0))

                req5 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/mcp",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req5, timeout=3)
                self.assertEqual(ctx.exception.code, 503)
                self.assertEqual(ctx.exception.headers.get("Retry-After"), "2")
                ctx.exception.close()

                # Also simulate abrupt client disconnect (BrokenPipe/ConnectionReset) cleanly
                import socket as raw_socket

                raw_s = raw_socket.create_connection(("127.0.0.1", port), timeout=2)
                raw_s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                raw_s.close()

                release.set()
                for w in workers:
                    w.join(timeout=3.0)
            finally:
                release.set()
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2.0)

    def test_standby_billing_single_tenant_cap_and_synthetic_event_guard(self) -> None:
        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            class _SingleTenantActor:
                async def charge(self, event_name: str, count: int = 1, idempotency_key: str | None = None):
                    return {"charged_count": count, "event_charge_limit_reached": False}

            billing = StandbyBilling(
                _SingleTenantActor(),
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=Decimal("0.004"),
            )
            with self.assertRaises(BillingError) as ctx:
                billing.charge("apify-actor-start", 1, "r1")
            self.assertEqual(ctx.exception.code, "forbidden_event")

            sess = billing.session("r1")
            self.assertEqual(sess.charge_domains(3), 1)
            self.assertTrue(sess.budget_exhausted)
            self.assertEqual(sess.charge_domains(1), 0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()

    def test_local_cli_runs_zero_credits_cleanly(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            code = run_local_cli(["http://127.0.0.1", "invalid_domain"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["items_count"], 2)
        self.assertEqual([r["status"] for r in parsed["results"]], ["ssrf_blocked", "invalid_domain"])

    def test_corrupt_gzip_and_xgzip_handled_without_crashing_batch(self) -> None:
        valid_xgz = gzip.compress(b"<html><body><a href='mailto:sales@xgzip.io'>Sales</a></body></html>")
        corrupt_gz = b"\x1f\x8b\x08\x00not-a-valid-gzip-stream-bad-crc"

        def _transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            if "xgzip.io" in url and url.endswith("/"):
                body, enc = valid_xgz, "x-gzip"
            elif "badgzip.io" in url:
                body, enc = corrupt_gz, "gzip"
            elif "partialbad.io" in url and url.endswith("/"):
                body = b"<html><body><a href='/contact'>Contact</a><p>info@partialbad.io</p></body></html>"
                enc = ""
            elif "partialbad.io" in url and url.endswith("/contact"):
                body, enc = corrupt_gz, "deflate"
            else:
                return 404, {}, (), lambda n: b"", lambda: None

            pos = 0

            def _read(n: int) -> bytes:
                nonlocal pos
                c = body[pos : pos + n]
                pos += len(c)
                return c

            hdrs = {"content-type": "text/html"}
            if enc:
                hdrs["content-encoding"] = enc
            return 200, hdrs, (), _read, lambda: None

        from src.extractor import enrich_domains
        from src.http_client import HttpClientError

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_transport)
            with self.assertRaises(HttpClientError) as ctx:
                http_client.get_bytes("https://badgzip.io/")
            self.assertIn("Decompression error", str(ctx.exception))

            results = enrich_domains(
                ["xgzip.io", "badgzip.io", "partialbad.io"],
                http_client=http_client,
                doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]})),
                max_workers=3,
            )

        self.assertEqual([r["status"] for r in results], ["enriched", "partial_dns_only", "enriched"])
        self.assertEqual(results[0]["roleEmails"], ["sales@xgzip.io"])
        self.assertFalse(results[1]["charged"])
        self.assertEqual(results[2]["roleEmails"], ["info@partialbad.io"])

    def test_malformed_ipv6_hrefs_non443_redirects_optout_robots_and_per_domain_guard(self) -> None:
        from pathlib import Path
        import tempfile
        from src.extractor import enrich_domains
        from src.http_client import SecurityBlockedError
        from src.security import load_optout_domains, validate_redirect_hop

        # 1. Bracketed <a href="http://[invalid"> and non-standard port links skipped cleanly
        anchors = [
            ("http://[invalid", "Broken Docs Link"),
            ("https://[invalid/contact", "Broken Contact"),
            ("https://acme.io:8443/contact", "Non-443 Contact"),
            ("https://acme.io:99999/about", "Out-of-range Port"),
            ("/contact", "Valid Contact"),
        ]
        subpaths = select_internal_subpaths(anchors, base_url="https://acme.io/", target_tenant_domain="acme.io")
        self.assertEqual(subpaths, ["https://acme.io/contact"])

        # 2. Malformed IPv6 & non-443 port in redirect Location blocked
        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            ok_ipv6, reason_ipv6, _, _ = validate_redirect_hop("linear.app", "https://linear.app/", "https://[invalid/path")
            self.assertFalse(ok_ipv6)
            self.assertIn("Invalid redirect URL", reason_ipv6)

            ok_port, reason_port, _, _ = validate_redirect_hop("linear.app", "https://linear.app/", "https://linear.app:8443/path")
            self.assertFalse(ok_port)
            self.assertIn("8443", reason_port)

            ok_badport, _, _, _ = validate_redirect_hop("linear.app", "https://linear.app/", "https://linear.app:99999/path")
            self.assertFalse(ok_badport)

            def _port_redirect_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
                return 302, {"location": "https://linear.app:8443/login"}, (), lambda n: b"", lambda: None

            client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_port_redirect_transport)
            with self.assertRaises(SecurityBlockedError):
                client.get_bytes("https://linear.app/")

        # 3. RobotsPolicy and load_optout_domains tolerate malformed bracketed URLs
        pol = RobotsPolicy.parse("User-agent: *\nDisallow: /secret\n")
        self.assertTrue(pol.is_allowed("http://[invalid/contact"))
        with tempfile.TemporaryDirectory() as tmpdir:
            opt_file = Path(tmpdir) / "optout.txt"
            opt_file.write_text("http://[invalid\nhttps://opted-out-example.org/path\n", encoding="utf-8")
            loaded = load_optout_domains(opt_file)
            self.assertIn("opted-out-example.org", loaded)

        # 4. Per-domain guard in enrich_domains isolates unexpected domain exceptions
        def _exploding_enrich(dom: str, **kwargs):
            if dom == "explode.io":
                raise RuntimeError("synthetic parser explosion")
            return {
                "domain": dom,
                "inputDomain": dom,
                "status": "enriched",
                "charged": False,
                "charge_limit_reached": False,
                "roleEmails": [f"info@{dom}"],
            }

        with patch("src.extractor.enrich_domain", side_effect=_exploding_enrich):
            batch_res = enrich_domains(["good1.io", "explode.io", "good2.io"], max_workers=3)
        self.assertEqual([r["status"] for r in batch_res], ["enriched", "invalid_domain", "enriched"])
        self.assertIn("synthetic parser explosion", batch_res[1]["error"])

    def test_mcp_deduplicates_canonical_domains_single_charge_and_literal_tool_name(self) -> None:
        from pathlib import Path
        from tests.test_billing_mcp_and_manifests import _FakeActor

        mcp_src = (Path(__file__).resolve().parent.parent / "src" / "mcp_server.py").read_text(encoding="utf-8")
        self.assertIn('"name": "enrich_b2b_domains"', mcp_src)

        crawl_hits: list[str] = []

        def _transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            crawl_hits.append(url)
            if url.endswith("/"):
                body = b"<html><body><a href='mailto:hello@linear.app'>Hi</a></body></html>"
                pos = 0

                def _read(n: int) -> bytes:
                    nonlocal pos
                    c = body[pos : pos + n]
                    pos += len(c)
                    return c

                return 200, {"content-type": "text/html"}, (), _read, lambda: None
            return 404, {}, (), lambda n: b"", lambda: None

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            actor = _FakeActor(multi_tenant=True)
            billing = StandbyBilling(
                actor,
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=None,
            )
            with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
                resp = handle_mcp_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 77,
                        "method": "tools/call",
                        "params": {
                            "name": "enrich_b2b_domains",
                            "arguments": {
                                "domains": [
                                    "linear.app",
                                    "https://linear.app/about",
                                    "https://www.linear.app/contact",
                                ]
                            },
                        },
                    },
                    client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_transport),
                    doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]})),
                    billing=billing.session("req-dedup-1"),
                )
            self.assertFalse(resp["result"]["isError"])
            payload = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(payload["items_count"], 1)
            self.assertEqual(len(payload["results"]), 1)
            self.assertEqual(actor.charges, [("domain_enriched", 1, "req-dedup-1")])
            self.assertEqual(sum(1 for u in crawl_hits if u == "https://linear.app/"), 1)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_doh_deadline_bounding_caps_timeout_and_skips_when_expired(self) -> None:
        now = 100.0
        observed_timeouts: list[float] = []

        def _clock() -> float:
            return now

        def _slow_doh_fetcher(url: str, timeout: float):
            nonlocal now
            observed_timeouts.append(timeout)
            now += 0.5
            return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]}

        doh = DoHClient(timeout=2.5, fetcher=_slow_doh_fetcher, clock=_clock)
        # Only 0.4s left until deadline -> MX query gets timeout=0.4s, advances clock by 0.5s (>= 100.4), TXT & DMARC skipped!
        sigs = doh.verify_domain("linear.app", deadline=100.4, clock=_clock)
        self.assertEqual(len(observed_timeouts), 1)
        self.assertAlmostEqual(observed_timeouts[0], 0.4, places=6)
        self.assertTrue(sigs.hasMx)
        self.assertTrue(any("DoH deadline exceeded" in e for e in sigs.errors))

        # Already expired deadline -> zero DoH network calls
        observed_timeouts.clear()
        sigs_expired = doh.verify_domain("linear.app", deadline=now, clock=_clock)
        self.assertEqual(observed_timeouts, [])
        self.assertFalse(sigs_expired.dohVerified)

    def test_utf8_and_space_paths_percent_encoded_without_unicode_encode_error(self) -> None:
        from src.security import validate_redirect_hop

        anchors = [("/contact/münchen?team=b2b sales", "Munich Contact")]
        subpaths = select_internal_subpaths(anchors, base_url="https://acme.de/", target_tenant_domain="acme.de")
        self.assertEqual(subpaths, ["https://acme.de/contact/m%C3%BCnchen?team=b2b%20sales"])

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            ok, _reason, next_url, _pinned = validate_redirect_hop(
                "acme.de",
                "https://acme.de/",
                "/über-uns/kontakt formular?city=münchen",
            )
            self.assertTrue(ok)
            self.assertEqual(next_url, "https://acme.de/%C3%BCber-uns/kontakt%20formular?city=m%C3%BCnchen")

            # Verify _open_pinned_connection sends pure ASCII request target to HTTPSConnection.request
            captured_paths: list[str] = []

            class _FakeResp:
                status = 200

                def getheaders(self):
                    return [("Content-Type", "text/html")]

                def read(self, n: int = -1) -> bytes:
                    return b""

            class _FakePinnedConn:
                def __init__(self, host: str, port: int, **kwargs) -> None:
                    self.host = host

                def request(self, method: str, path_query: str, body=None, headers=None) -> None:
                    path_query.encode("ascii")  # Would raise UnicodeEncodeError if raw UTF-8 leaked
                    captured_paths.append(path_query)

                def getresponse(self):
                    return _FakeResp()

                def close(self) -> None:
                    pass

            with patch("src.http_client._PinnedHTTPSConnection", _FakePinnedConn):
                client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0))
                resp = client.get_bytes("https://acme.de/contact/münchen?dept=sales team")
                self.assertEqual(resp.status, 200)
                self.assertEqual(captured_paths, ["/contact/m%C3%BCnchen?dept=sales%20team"])

    def test_deeply_nested_jsonld_does_not_raise_recursion_error(self) -> None:
        deep_brackets = "[" * 1500 + "]" * 1500
        deep_dicts: dict = {"@type": "Organization", "name": "Leaf Corp", "email": "sales@leaf.io"}
        for _ in range(120):
            deep_dicts = {"parentOrganization": deep_dicts}
        name, emails, phones, same_as = _extract_jsonld_items([deep_brackets, json.dumps(deep_dicts)])
        self.assertIsNone(name)
        self.assertEqual(emails, [])
        self.assertEqual(phones, [])
        self.assertEqual(same_as, [])

    def test_robots_redos_wildcard_immunity_and_query_matching(self) -> None:
        adversarial_robots = "User-agent: *\nDisallow: /" + ("a*" * 35) + "b\nDisallow: /page?section=private*\n"
        t0 = time.monotonic()
        pol = RobotsPolicy.parse(adversarial_robots)
        allowed = pol.is_allowed("/" + ("a" * 500) + "c")
        elapsed = time.monotonic() - t0
        self.assertTrue(allowed)
        self.assertLess(elapsed, 0.2)
        self.assertFalse(pol.is_allowed("https://acme.io/page?section=private-docs"))
        self.assertTrue(pol.is_allowed("https://acme.io/page?section=contact"))

    def test_standby_billing_detects_multi_tenant_without_cm_attribute(self) -> None:
        class _SdkV4ChargingManagerNoAttr:
            def get_pricing_info(self):
                return {"is_pay_per_event": True, "per_event_prices": {"domain_enriched": Decimal("0.003")}}

        class _SdkV4Actor:
            def get_charging_manager(self):
                return _SdkV4ChargingManagerNoAttr()

            async def charge(self, event_name: str, count: int = 1, request_id: str | None = None):
                return None  # Unreadable result must raise BillingError in multi-tenant mode

        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        try:
            billing = StandbyBilling(
                _SdkV4Actor(),
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=None,
                tenancy_getter=lambda: "MULTI_TENANT",
            )
            self.assertTrue(billing.is_multi_tenant)
            with self.assertRaises(BillingError):
                billing.charge("domain_enriched", 1, "")
            with self.assertRaises(BillingError):
                billing.charge("domain_enriched", 1, "req-mt-sdk4")
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=2.0)
            loop.close()


if __name__ == "__main__":
    unittest.main()
