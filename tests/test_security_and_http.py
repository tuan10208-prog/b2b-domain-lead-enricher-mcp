#!/usr/bin/env python3
"""Offline tests for security, IDN Punycode, SSRF IP pinning, 3-label public suffix isolation, 4MB cap, and robots."""

from __future__ import annotations

import gzip
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import security
from src.http_client import (
    B2BHttpClient,
    MAX_DECOMPRESSED_BYTES,
    PayloadTooLargeError,
    PerHostRateLimiter,
    SecurityBlockedError,
    decompress_and_read_stream,
)
from src.robots import RobotsPolicy
from src.security import (
    InvalidDomainError,
    SSRFBlockedError,
    build_www_fallback_url,
    extract_tenant_domain,
    is_domain_opted_out,
    is_valid_rfc1035_domain,
    normalize_domain_target,
    resolve_and_pin_host,
    validate_redirect_hop,
)


def _public_dns(host: str, port: int, family: int = 0, socktype: int = socket.SOCK_STREAM):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))]


class SecurityAndHttpTests(unittest.TestCase):
    def test_idn_punycode_and_https_upgrade(self) -> None:
        url, host, tenant = normalize_domain_target("http://MÜNCHEN.de/contact")
        self.assertEqual(url, "https://xn--mnchen-3ya.de")
        self.assertEqual(host, "xn--mnchen-3ya.de")
        self.assertEqual(tenant, "xn--mnchen-3ya.de")
        self.assertTrue(is_valid_rfc1035_domain(host))
        self.assertEqual(build_www_fallback_url(url), "https://www.xn--mnchen-3ya.de")

    def test_invalid_rfc1035_domains_rejected(self) -> None:
        for bad in ("", "localhost_only", "foo..bar.com", "-bad.com", "bad-.com", "a" * 64 + ".com", "1.2.3.4", "bad_host.com"):
            with self.assertRaises(InvalidDomainError, msg=bad):
                normalize_domain_target(bad)

    def test_ssrf_blocks_non_global_ips_schemes_ports_and_creds(self) -> None:
        blocked_inputs = [
            "127.0.0.1",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1",
            "http://172.16.5.4",
            "http://192.168.1.50",
            "http://100.64.0.1",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[2002:7f00:0001::1]/",
            "localhost",
            "metadata.internal",
            "printer.local",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "https://user:pass@linear.app",
            "https://linear.app:8443",
            "http://linear.app:8080",
        ]
        for target in blocked_inputs:
            with self.assertRaises(SSRFBlockedError, msg=target):
                normalize_domain_target(target)

    def test_dns_resolution_blocks_private_and_cgnat_ips(self) -> None:
        for bad_ip in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.10.20", "::ffff:192.168.1.1"):
            fake_dns = lambda h, p, f, s, ip=bad_ip: [(socket.AF_INET6 if ":" in ip else socket.AF_INET, s, 6, "", (ip, p, 0, 0) if ":" in ip else (ip, p))]
            with patch.object(security, "DNS_RESOLVER", fake_dns):
                ok, _reason, _targets, is_ssrf = resolve_and_pin_host("evil.example.org", 443)
                self.assertFalse(ok, msg=bad_ip)
                self.assertTrue(is_ssrf, msg=bad_ip)

    def test_shared_public_suffixes_3_label_isolation_and_redirects(self) -> None:
        self.assertEqual(extract_tenant_domain("acme.vercel.app"), "acme.vercel.app")
        self.assertEqual(extract_tenant_domain("docs.acme.vercel.app"), "acme.vercel.app")
        self.assertEqual(extract_tenant_domain("evil.vercel.app"), "evil.vercel.app")
        self.assertNotEqual(extract_tenant_domain("acme.vercel.app"), extract_tenant_domain("evil.vercel.app"))
        self.assertEqual(extract_tenant_domain("vercel.app"), "vercel.app")

        with patch.object(security, "DNS_RESOLVER", _public_dns):
            ok_same, _, next_u, _ = validate_redirect_hop(
                "acme.vercel.app",
                "https://acme.vercel.app/",
                "https://docs.acme.vercel.app/contact",
            )
            self.assertTrue(ok_same)
            self.assertEqual(next_u, "https://docs.acme.vercel.app/contact")

            ok_cross, _, _, _ = validate_redirect_hop(
                "acme.vercel.app",
                "https://acme.vercel.app/",
                "https://evil.vercel.app/contact",
            )
            self.assertFalse(ok_cross)

            ok_root_to_child, _, _, _ = validate_redirect_hop(
                "vercel.app",
                "https://vercel.app/",
                "https://evil.vercel.app/phish",
            )
            self.assertFalse(ok_root_to_child)

            ok_root_to_www, _, _, _ = validate_redirect_hop(
                "github.io",
                "https://github.io/",
                "https://www.github.io/",
            )
            self.assertFalse(ok_root_to_www)

    def test_max_3_redirect_hops_enforced(self) -> None:
        call_count = 0

        def _redirect_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            nonlocal call_count
            call_count += 1
            return 302, {"location": f"https://linear.app/step-{call_count}"}, (), lambda n: b"", lambda: None

        with patch.object(security, "DNS_RESOLVER", _public_dns):
            client = B2BHttpClient(
                rate_limiter=PerHostRateLimiter(0.0),
                transport=_redirect_transport,
            )
            with self.assertRaises(SecurityBlockedError):
                client.get_bytes("https://linear.app/")
            self.assertEqual(call_count, 4)

    def test_optout_list_blocks_before_dns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            opt_path = Path(tmpdir) / "domain_optout_list.txt"
            opt_path.write_text("# test optout\nblockedcorp.com\n", encoding="utf-8")
            self.assertTrue(is_domain_opted_out("www.blockedcorp.com", optout_path=opt_path))
            self.assertFalse(is_domain_opted_out("othercorp.com", optout_path=opt_path))

    def test_streaming_4mb_cap_plain_and_gzip(self) -> None:
        oversized = b"A" * (MAX_DECOMPRESSED_BYTES + 1024)
        pos = 0

        def _read_plain(n: int) -> bytes:
            nonlocal pos
            chunk = oversized[pos : pos + n]
            pos += len(chunk)
            return chunk

        with self.assertRaises(PayloadTooLargeError):
            decompress_and_read_stream(_read_plain, content_encoding="")

        gz_bomb = gzip.compress(oversized)
        gz_pos = 0

        def _read_gz(n: int) -> bytes:
            nonlocal gz_pos
            chunk = gz_bomb[gz_pos : gz_pos + n]
            gz_pos += len(chunk)
            return chunk

        with self.assertRaises(PayloadTooLargeError):
            decompress_and_read_stream(_read_gz, content_encoding="gzip")

    def test_polite_delay_0_25s_per_host(self) -> None:
        now = 100.0
        slept_calls: list[float] = []

        def _clock() -> float:
            return now

        def _sleeper(secs: float) -> None:
            nonlocal now
            slept_calls.append(secs)
            now += secs

        limiter = PerHostRateLimiter(0.25, clock=_clock, sleeper=_sleeper)
        self.assertEqual(limiter.acquire("linear.app"), 0.0)
        waited = limiter.acquire("linear.app")
        self.assertAlmostEqual(waited, 0.25, places=6)
        self.assertEqual(len(slept_calls), 1)
        # Distinct host does not wait on linear.app's timer
        self.assertEqual(limiter.acquire("posthog.com"), 0.0)

    def test_robots_rfc9309_longest_match_and_allow_wins_ties(self) -> None:
        robots_txt = "\n".join(
            [
                "User-agent: *",
                "Disallow: /private",
                "Allow: /private/contact$",
                "Disallow: /admin/*",
            ]
        )
        policy = RobotsPolicy.parse(robots_txt)
        self.assertTrue(policy.is_allowed("/contact"))
        self.assertFalse(policy.is_allowed("/private/team"))
        self.assertTrue(policy.is_allowed("/private/contact"))
        self.assertFalse(policy.is_allowed("/admin/users"))


if __name__ == "__main__":
    unittest.main()
