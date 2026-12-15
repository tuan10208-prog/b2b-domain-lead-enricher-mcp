#!/usr/bin/env python3
"""Offline tests for WAF 403 $0.00 boundary, Charge-Before-Deliver mixed batches, Standby MCP & manifests."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
import urllib.request
from unittest.mock import AsyncMock, MagicMock, patch

from src import security
from src.doh_client import DoHClient
from src.extractor import enrich_domain
from src.http_client import B2BHttpClient, PerHostRateLimiter
from src.main import _extract_pricing_state, build_standby_http_server, run_apify_actor
from src.mcp_server import MCP_TOOLS, handle_mcp_request, process_line
from src.standby_billing import BillingError, StandbyBilling, settle_mixed_results


class _FakeChargingManager:
    def __init__(self, *, is_multi_tenant: bool = True, max_total: Decimal | None = None, per_event_price: Decimal = Decimal("0.003")) -> None:
        self.is_multi_tenant = is_multi_tenant
        self._max_total = max_total
        self._price = per_event_price

    def get_pricing_info(self):
        return {
            "is_pay_per_event": True,
            "per_event_prices": {"domain_enriched": self._price},
            "max_total_charge_usd": self._max_total,
        }


class _FakeActor:
    def __init__(self, *, multi_tenant: bool = True, charge_cap: int | None = None, raise_on_charge: bool = False, batch_input: dict | None = None) -> None:
        self.cm = _FakeChargingManager(is_multi_tenant=multi_tenant)
        self.charge_cap = charge_cap
        self.raise_on_charge = raise_on_charge
        self.batch_input = batch_input or {"domains": ["linear.app"]}
        self.charges: list[tuple[str, int, str | None]] = []
        self.pushed_items: list[dict] = []
        self.kv_store: dict[str, str] = {}

    def get_charging_manager(self):
        return self.cm

    async def get_input(self):
        return self.batch_input

    async def set_value(self, key: str, value: str, content_type: str = ""):
        self.kv_store[key] = value

    async def push_data(self, items):
        if isinstance(items, list):
            self.pushed_items.extend(items)
        else:
            self.pushed_items.append(items)

    async def charge(self, event_name: str, count: int = 1, request_id: str | None = None, idempotency_key: str | None = None):
        self.charges.append((event_name, count, request_id))
        if self.raise_on_charge:
            raise RuntimeError("Apify charge failure")
        if self.charge_cap is not None and count > self.charge_cap:
            return {"charged_count": self.charge_cap, "event_charge_limit_reached": True}
        return {"charged_count": count, "event_charge_limit_reached": False}


class BillingMcpAndManifestsTests(unittest.TestCase):
    def test_waf_403_returns_partial_dns_only_zero_charge_and_dns_not_found(self) -> None:
        def _waf_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            return 403, {"content-type": "text/html"}, (), lambda n: b"Forbidden", lambda: None

        def _doh_ok(url: str, timeout: float):
            if "type=MX" in url:
                return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 mail.zoho.com."}]}
            return 200, {"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 include:zoho.com ~all"'}]}

        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_waf_transport)
            res_waf = enrich_domain("wafblocked.com", http_client=http_client, doh_client=DoHClient(fetcher=_doh_ok))

        self.assertEqual(res_waf["status"], "partial_dns_only")
        self.assertFalse(res_waf["charged"])
        self.assertEqual(res_waf["dnsSignals"]["emailProvider"], "zoho")

        def _dns_fail(host: str, port: int, family: int, socktype: int):
            raise socket.gaierror("NXDOMAIN")

        def _doh_nx(url: str, timeout: float):
            return 200, {"Status": 3, "Answer": []}

        with patch.object(security, "DNS_RESOLVER", _dns_fail):
            http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0))
            res_nx = enrich_domain("nonexistent-domain-xyz.invalid", http_client=http_client, doh_client=DoHClient(fetcher=_doh_nx))
        self.assertEqual(res_nx["status"], "dns_not_found")
        self.assertFalse(res_nx["charged"])

    def test_mixed_batch_charge_before_deliver_and_partial_redaction(self) -> None:
        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            actor = _FakeActor(multi_tenant=True, charge_cap=1)
            billing = StandbyBilling(
                actor,
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=None,
            )
            session = billing.session("req-123")

            sample_results = [
                {
                    "domain": "one.com",
                    "status": "enriched",
                    "charged": False,
                    "charge_limit_reached": False,
                    "roleEmails": ["sales@one.com"],
                    "personalEmails": [],
                    "redactedPersonalEmailCount": 0,
                    "phones": ["+1-555-0100"],
                    "socialLinks": {"linkedin": ["https://linkedin.com/company/one"]},
                    "techStack": ["Cloudflare"],
                    "buyingSignals": {"isHiring": True},
                    "dnsSignals": {"emailProvider": "google_workspace"},
                },
                {
                    "domain": "waf.com",
                    "status": "partial_dns_only",
                    "charged": False,
                    "charge_limit_reached": False,
                    "roleEmails": [],
                    "personalEmails": [],
                    "redactedPersonalEmailCount": 0,
                    "phones": [],
                    "socialLinks": {},
                    "techStack": [],
                    "buyingSignals": {"hasSpf": True},
                    "dnsSignals": {"emailProvider": "microsoft_365"},
                },
                {
                    "domain": "two.com",
                    "status": "enriched",
                    "charged": False,
                    "charge_limit_reached": False,
                    "roleEmails": ["support@two.com"],
                    "personalEmails": ["bob@two.com"],
                    "redactedPersonalEmailCount": 1,
                    "phones": ["+1-555-0200"],
                    "socialLinks": {"github": ["https://github.com/two"]},
                    "techStack": ["Vercel"],
                    "buyingSignals": {"hasLlmsTxt": True},
                    "dnsSignals": {"emailProvider": "google_workspace"},
                },
            ]

            settled, limit_reached = settle_mixed_results(sample_results, session)
            self.assertTrue(limit_reached)
            self.assertEqual(actor.charges, [("domain_enriched", 2, "req-123")])

            # 1st enriched delivered full
            self.assertEqual(settled[0]["status"], "enriched")
            self.assertTrue(settled[0]["charged"])
            self.assertEqual(settled[0]["roleEmails"], ["sales@one.com"])

            # $0.00 partial_dns_only kept intact
            self.assertEqual(settled[1]["status"], "partial_dns_only")
            self.assertFalse(settled[1]["charged"])
            self.assertEqual(settled[1]["dnsSignals"]["emailProvider"], "microsoft_365")

            # 2nd enriched exceeded charge cap -> completely redacted
            self.assertEqual(settled[2]["status"], "charge_limit_reached")
            self.assertFalse(settled[2]["charged"])
            self.assertTrue(settled[2]["charge_limit_reached"])
            self.assertEqual(settled[2]["roleEmails"], [])
            self.assertEqual(settled[2]["personalEmails"], [])
            self.assertEqual(settled[2]["phones"], [])
            self.assertEqual(settled[2]["socialLinks"], {})
            self.assertEqual(settled[2]["techStack"], [])
            self.assertEqual(settled[2]["buyingSignals"], {})

            # BillingError in multi-tenant mode fails closed
            failing_actor = _FakeActor(multi_tenant=True, raise_on_charge=True)
            failing_billing = StandbyBilling(
                failing_actor,
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=None,
            )
            with self.assertRaises(BillingError):
                settle_mixed_results(sample_results, failing_billing.session("req-fail"))
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_mcp_exposes_exactly_one_tool_and_standby_http_contract(self) -> None:
        self.assertEqual(len(MCP_TOOLS), 1)
        self.assertEqual(MCP_TOOLS[0]["name"], "enrich_b2b_domains")

        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual([t["name"] for t in list_resp["result"]["tools"]], ["enrich_b2b_domains"])

        # Exceeding 5 domains per Standby call rejected
        too_many = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "enrich_b2b_domains", "arguments": {"domains": ["a.com", "b.com", "c.com", "d.com", "e.com", "f.com"]}},
            }
        )
        self.assertEqual(too_many["error"]["code"], -32602)

        # Stdio process_line JSON-RPC check
        parsed_init = json.loads(process_line('{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}'))
        self.assertEqual(parsed_init["result"]["serverInfo"]["name"], "b2b-domain-lead-enricher-mcp")

        # HTTP Standby Server health + /mcp tools/call + missing X-Actor-Request-ID refusal
        def _ok_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            body = b"<html><body><a href='mailto:hello@linear.app'>Email</a></body></html>" if url.endswith("/") else b""
            status = 200 if url.endswith("/") else 404
            pos = 0

            def _read(n: int) -> bytes:
                nonlocal pos
                c = body[pos : pos + n]
                pos += len(c)
                return c

            return status, {"content-type": "text/html"}, (), _read, lambda: None

        def _doh_ok(url: str, timeout: float):
            return 200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]}

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            actor = _FakeActor(multi_tenant=True)
            with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
                http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_ok_transport)
                doh_client = DoHClient(fetcher=_doh_ok)
                srv = build_standby_http_server(
                    actor,
                    host="127.0.0.1",
                    port=0,
                    client=http_client,
                    doh_client=doh_client,
                    loop=loop,
                )
                port = srv.server_address[1]
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as hresp:
                        hdata = json.loads(hresp.read().decode("utf-8"))
                    self.assertEqual(hresp.status, 200)
                    self.assertTrue(hdata["billing_ready"])

                    # Missing X-Actor-Request-ID refused without charging
                    req_missing = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "enrich_b2b_domains", "arguments": {"domains": ["linear.app"]}},
                            }
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_missing, timeout=5) as mresp:
                        mdata = json.loads(mresp.read().decode("utf-8"))
                    self.assertTrue(mdata["result"]["isError"])
                    self.assertEqual(actor.charges, [])

                    # Valid X-Actor-Request-ID charges 1 domain_enriched and returns results + items_count
                    req_ok = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 4,
                                "method": "tools/call",
                                "params": {"name": "enrich_b2b_domains", "arguments": {"domains": ["linear.app"]}},
                            }
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-Actor-Request-ID": "standby-req-1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_ok, timeout=5) as okresp:
                        okdata = json.loads(okresp.read().decode("utf-8"))
                    self.assertFalse(okdata["result"]["isError"])
                    inner = json.loads(okdata["result"]["content"][0]["text"])
                    self.assertEqual(inner["items_count"], 1)
                    self.assertEqual(len(inner["results"]), 1)
                    self.assertTrue(inner["results"][0]["charged"])
                    self.assertEqual(actor.charges, [("domain_enriched", 1, "standby-req-1")])
                finally:
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=2.0)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_batch_actor_mixed_charge_and_kv_outputs(self) -> None:
        def _batch_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
            if "waf.com" in url:
                return 403, {}, (), lambda n: b"Blocked", lambda: None
            if url.endswith("/"):
                body = b"<html><body><a href='mailto:team@ok1.com'>Team</a></body></html>"
                pos = 0

                def _read(n: int) -> bytes:
                    nonlocal pos
                    c = body[pos : pos + n]
                    pos += len(c)
                    return c

                return 200, {"content-type": "text/html"}, (), _read, lambda: None
            return 404, {}, (), lambda n: b"", lambda: None

        def _doh_ok(url: str, timeout: float):
            return 200, {"Status": 0, "Answer": [{"type": 15, "data": "1 aspmx.l.google.com."}]}

        actor = _FakeActor(
            multi_tenant=False,
            charge_cap=1,
            batch_input={"domains": ["ok1.com", "waf.com", "ok2.com", "http://127.0.0.1"], "includePersonalEmails": False},
        )
        with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
            http_client = B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_batch_transport)
            diag = asyncio.run(run_apify_actor(actor=actor, client=http_client, doh_client=DoHClient(fetcher=_doh_ok)))

        self.assertIsNotNone(diag)
        # 2 enriched (ok1.com, ok2.com) charged in one batch call before push; cap=1 redacts ok2.com
        self.assertEqual(actor.charges, [("domain_enriched", 2, None)])
        statuses = [item["status"] for item in actor.pushed_items]
        self.assertEqual(statuses, ["enriched", "partial_dns_only", "charge_limit_reached", "ssrf_blocked"])
        self.assertTrue(actor.pushed_items[0]["charged"])
        self.assertFalse(actor.pushed_items[1]["charged"])
        self.assertFalse(actor.pushed_items[2]["charged"])
        self.assertEqual(actor.pushed_items[2]["roleEmails"], [])
        self.assertIn("RUN_DIAGNOSTICS.json", actor.kv_store)
        self.assertIn("ENRICHMENT_REPORT.md", actor.kv_store)

    def test_publish_dry_run_passes(self) -> None:
        from pathlib import Path

        proj_root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, str(proj_root / "scripts" / "publish_apify_ppe.py"), "--dry-run"],
            cwd=str(proj_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["memory_mbytes"], 256)
        self.assertEqual(data["categories"], ["LEAD_GENERATION", "DEVELOPER_TOOLS", "MCP_SERVERS"])
        self.assertLessEqual(data["title_length"], 63)
        events = data["pricing_info"]["pricingPerEvent"]["actorChargeEvents"]
        self.assertIn("apify-actor-start", events)
        self.assertEqual(events["apify-actor-start"]["eventPriceUsd"], 0.00005)
        self.assertNotIn("eventPriceUsd", events["domain_enriched"])
        self.assertEqual(
            events["domain_enriched"]["eventTieredPricingUsd"],
            {
                "FREE": {"tieredEventPriceUsd": 0.003},
                "BRONZE": {"tieredEventPriceUsd": 0.0025},
                "SILVER": {"tieredEventPriceUsd": 0.002},
                "GOLD": {"tieredEventPriceUsd": 0.0015},
            },
        )

    def test_standby_billing_v2_tiered_ppe_and_instant_multi_tenant_probe(self) -> None:
        class _TieredChargingManager:
            def __init__(self, *, is_multi_tenant: bool = True, per_event_prices: dict | None = None) -> None:
                self.is_multi_tenant = is_multi_tenant
                self._tier_priced_events = {"domain_enriched"}
                self._per_event_prices = {} if per_event_prices is None else dict(per_event_prices)

            def get_pricing_info(self):
                return {
                    "is_pay_per_event": True,
                    "per_event_prices": self._per_event_prices,
                    "max_total_charge_usd": None,
                }

        class _TieredActor(_FakeActor):
            def __init__(self, *, multi_tenant: bool = True, per_event_prices: dict | None = None) -> None:
                super().__init__(multi_tenant=multi_tenant)
                self.cm = _TieredChargingManager(is_multi_tenant=multi_tenant, per_event_prices=per_event_prices)

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            # 1. Direct StandbyBilling reads cm._tier_priced_events even when per_event_prices={}
            mt_actor = _TieredActor(multi_tenant=True, per_event_prices={})
            billing_from_cm = StandbyBilling(
                mt_actor,
                loop,
                required=True,
                configured_events=set(),
                event_prices={},
                max_total_charge_usd=None,
            )
            self.assertTrue(billing_from_cm.is_ready())
            self.assertTrue(billing_from_cm.is_event_billable("domain_enriched"))

            # 2. Explicit tier_priced_events works in multi-tenant and stays unready in single-tenant without flat price
            st_actor = _TieredActor(multi_tenant=False, per_event_prices={})
            st_billing = StandbyBilling(
                st_actor,
                loop,
                required=True,
                configured_events=set(),
                event_prices={},
                max_total_charge_usd=None,
                tier_priced_events={"domain_enriched"},
            )
            self.assertFalse(st_billing.is_ready())

            # 3. _extract_pricing_state detects _tier_priced_events and raw eventTieredPricingUsd payloads
            is_ppe, cfg_events, ev_prices, _max_usd, tier_events = _extract_pricing_state(mt_actor)
            self.assertTrue(is_ppe)
            self.assertEqual(ev_prices, {})
            self.assertEqual(tier_events, {"domain_enriched"})
            self.assertIn("domain_enriched", cfg_events)

            class _RawTieredActor:
                def get_charging_manager(self):
                    class _RawCm:
                        is_multi_tenant = True

                        def get_pricing_info(self):
                            return {
                                "pricingModel": "PAY_PER_EVENT",
                                "pricingPerEvent": {
                                    "actorChargeEvents": {
                                        "apify-actor-start": {"eventPriceUsd": 0.00005},
                                        "domain_enriched": {
                                            "eventTieredPricingUsd": {"FREE": {"tieredEventPriceUsd": 0.003}}
                                        },
                                    }
                                },
                            }

                    return _RawCm()

            raw_ppe, raw_cfg, raw_prices, _raw_max, raw_tier = _extract_pricing_state(_RawTieredActor())
            self.assertTrue(raw_ppe)
            self.assertEqual(raw_prices, {"apify-actor-start": Decimal("0.00005")})
            self.assertEqual(raw_tier, {"domain_enriched"})
            self.assertEqual(raw_cfg, {"apify-actor-start", "domain_enriched"})

            # 4. Standby server with tenancy_probe=None initializes MULTI_TENANT at t=0 and bills tiered events
            def _ok_transport(url: str, headers: dict[str, str], timeout: float, **kwargs):
                body = b"<html><body><a href='mailto:hello@linear.app'>Email</a></body></html>" if url.endswith("/") else b""
                status = 200 if url.endswith("/") else 404
                pos = 0

                def _read(n: int) -> bytes:
                    nonlocal pos
                    c = body[pos : pos + n]
                    pos += len(c)
                    return c

                return status, {"content-type": "text/html"}, (), _read, lambda: None

            with (
                patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]),
                patch("src.main._fetch_run_tenancy", side_effect=AssertionError("must not call _fetch_run_tenancy at t=0")),
            ):
                srv = build_standby_http_server(
                    mt_actor,
                    host="127.0.0.1",
                    port=0,
                    client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_ok_transport),
                    doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]})),
                    loop=loop,
                )
                port = srv.server_address[1]
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as hresp:
                        hdata = json.loads(hresp.read().decode("utf-8"))
                    self.assertEqual(hresp.status, 200)
                    self.assertTrue(hdata["billing_ready"])
                    self.assertEqual(hdata["tenancy"], "MULTI_TENANT")

                    req_ok = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 11,
                                "method": "tools/call",
                                "params": {"name": "enrich_b2b_domains", "arguments": {"domains": ["linear.app"]}},
                            }
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-Actor-Request-ID": "standby-tiered-1"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_ok, timeout=5) as okresp:
                        okdata = json.loads(okresp.read().decode("utf-8"))
                    self.assertFalse(okdata["result"]["isError"])
                    inner = json.loads(okdata["result"]["content"][0]["text"])
                    self.assertTrue(inner["results"][0]["charged"])
                    self.assertEqual(mt_actor.charges, [("domain_enriched", 1, "standby-tiered-1")])
                finally:
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=2.0)

            # 5. Batch run with per_event_prices={"apify-actor-start": ...} and _tier_priced_events={"domain_enriched"}
            batch_actor = _TieredActor(multi_tenant=False, per_event_prices={"apify-actor-start": Decimal("0.00005")})
            batch_actor.batch_input = {"domains": ["linear.app"], "includePersonalEmails": False}
            with patch.object(security, "DNS_RESOLVER", lambda h, p, f, s: [(socket.AF_INET, s, 6, "", ("93.184.216.34", p))]):
                diag = asyncio.run(
                    run_apify_actor(
                        actor=batch_actor,
                        client=B2BHttpClient(rate_limiter=PerHostRateLimiter(0.0), transport=_ok_transport),
                        doh_client=DoHClient(fetcher=lambda u, t: (200, {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]})),
                    )
                )
            self.assertEqual(diag["totals"]["charged_count"], 1)
            self.assertEqual(batch_actor.charges, [("domain_enriched", 1, None)])
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

    def test_deterministic_mcpb_build_allowlist_and_server_json_sha256(self) -> None:
        import io
        from pathlib import Path
        import zipfile
        from scripts.build_mcpb import FIXED_TIMESTAMP, build_mcpb_bytes

        proj_root = Path(__file__).resolve().parents[1]
        bytes_a, files_a, sha_a = build_mcpb_bytes(proj_root)
        bytes_b, files_b, sha_b = build_mcpb_bytes(proj_root)
        self.assertEqual(sha_a, sha_b)
        self.assertEqual(bytes_a, bytes_b)
        self.assertEqual(files_a, files_b)

        with zipfile.ZipFile(io.BytesIO(bytes_a), "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            self.assertTrue(all(info.date_time == FIXED_TIMESTAMP for info in infos))
            self.assertIn("manifest.json", names)
            self.assertIn("data/domain_optout_list.txt", names)
            self.assertIn("assets/icon.png", names)
            self.assertIn("src/mcp_server.py", names)
            for forbidden in (".env", "server.json", "WAR_ROOM_SPEC", ".git/", ".venv/", "tests/", "dist/"):
                self.assertFalse(any(forbidden in n for n in names), msg=f"Unexpected {forbidden} in .mcpb: {names}")
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["manifest_version"], "0.4")
            self.assertEqual(manifest["version"], "1.1.0")
            self.assertEqual(manifest["server"]["type"], "uv")
            self.assertEqual(manifest["server"]["entry_point"], "src/mcp_server.py")

        server_cfg = json.loads((proj_root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_cfg["version"], "1.1.0")
        self.assertEqual(server_cfg["packages"][0]["registryType"], "mcpb")
        self.assertEqual(server_cfg["packages"][0]["fileSha256"], sha_a)
        self.assertEqual(server_cfg["icons"][0]["sizes"], ["512x512"])

    def test_standby_billing_magicmock_bool_nan_and_direct_mcp_entrypoint(self) -> None:
        from pathlib import Path

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        try:
            # 1. MagicMock actor in single-tenant mode must not short-circuit via MagicMock truthiness
            st_mock_actor = MagicMock()
            st_mock_actor.get_charging_manager().is_multi_tenant = False
            st_mock_actor.get_charging_manager().get_max_total_charge_usd.return_value = Decimal("1.00")
            st_mock_actor.get_charging_manager().calculate_total_charged_amount.return_value = Decimal("0.00")
            st_mock_actor.charge = AsyncMock(return_value={"charged_count": 2, "event_charge_limit_reached": False})
            st_billing = StandbyBilling(
                st_mock_actor,
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=Decimal("1.00"),
                tier_priced_events="domain_enriched",  # bare str must not split into char set
            )
            self.assertEqual(st_billing._tier_priced, set())
            self.assertEqual(st_billing.charge("domain_enriched", 2, "req-mm-1"), 2)
            st_mock_actor.charge.assert_awaited_once()

            # 2. Bare MagicMock charge result in multi-tenant mode fails closed
            mt_mock_actor = MagicMock()
            mt_mock_actor.get_charging_manager().is_multi_tenant = True
            mt_mock_actor.charge = AsyncMock(return_value=MagicMock())
            mt_billing = StandbyBilling(
                mt_mock_actor,
                loop,
                required=True,
                configured_events={"domain_enriched"},
                event_prices={"domain_enriched": Decimal("0.003")},
                max_total_charge_usd=None,
            )
            with self.assertRaises(BillingError):
                mt_billing.charge("domain_enriched", 1, "req-mm-2")
        finally:
            loop.call_soon_threadsafe(loop.stop)
            loop_thread.join(timeout=2.0)
            loop.close()

        # 3. ACTOR_MAX_TOTAL_CHARGE_USD=NaN must not crash _extract_pricing_state
        with patch.dict(os.environ, {"ACTOR_MAX_TOTAL_CHARGE_USD": "NaN"}):
            is_ppe, _cfg, _prices, max_usd, _tier = _extract_pricing_state(_FakeActor(multi_tenant=True))
        self.assertTrue(is_ppe)
        self.assertIsNone(max_usd)

        # 4. Direct execution of src/mcp_server.py succeeds cleanly
        proj_root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, str(proj_root / "src" / "mcp_server.py")],
            input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n',
            cwd=str(proj_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        init_resp = json.loads(proc.stdout.strip())
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "1.1.0")

    def test_dataset_schema_overview_matches_real_domain_keys(self) -> None:
        from pathlib import Path
        from src.extractor import _empty_result

        proj_root = Path(__file__).resolve().parents[1]
        actor_json = json.loads((proj_root / ".actor" / "actor.json").read_text(encoding="utf-8"))
        self.assertEqual((actor_json.get("storages") or {}).get("dataset"), "./dataset_schema.json")
        ds_path = proj_root / ".actor" / "dataset_schema.json"
        self.assertTrue(ds_path.is_file())
        ds = json.loads(ds_path.read_text(encoding="utf-8"))
        self.assertEqual(ds.get("actorSpecification"), 1)

        overview = (ds.get("views") or {}).get("overview") or {}
        fields = (overview.get("transformation") or {}).get("fields") or []
        self.assertTrue(6 <= len(fields) <= 8)
        display = overview.get("display") or {}
        self.assertEqual(display.get("component"), "table")
        props = display.get("properties") or {}
        schema_props = (ds.get("fields") or {}).get("properties") or {}

        sample_rec = _empty_result(domain="linear.app", input_domain="linear.app", status="enriched")
        for col in fields:
            self.assertIn(col, sample_rec)
            self.assertIn(col, schema_props)
            self.assertIn(col, props)
            self.assertTrue(props[col].get("label"))
            self.assertIn(props[col].get("format"), {"text", "link", "number", "boolean", "array"})


if __name__ == "__main__":
    unittest.main()
