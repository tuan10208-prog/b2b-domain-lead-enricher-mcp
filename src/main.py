#!/usr/bin/env python3
"""Apify Pay-Per-Event Actor, Multi-Tenant Standby HTTP MCP server, and free 0-credit CLI entrypoint."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import os
import signal
import sys
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

from .doh_client import DoHClient
from .extractor import BATCH_MAX_WORKERS, enrich_domains, redact_for_charge_limit
from .http_client import B2BHttpClient, _SSL_CTX
from .mcp_server import TOOL_NAME, _text_result as _mcp_text_result, handle_mcp_request
from .security import canonical_domain_dedup_key
from .standby_billing import DOMAIN_EVENT, StandbyBilling

MAX_HTTP_BODY_BYTES = 1 * 1024 * 1024
DEFAULT_SMOKE_DOMAINS: tuple[str, ...] = ("linear.app", "posthog.com", "fly.io")
BATCH_MAX_DOMAINS = 1000
BATCH_CHUNK_SIZE = 20


def _supports_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if name == kwarg_name or param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _extract_pricing_state(actor: Any) -> tuple[bool | None, set[str], dict[str, Decimal], Decimal | None, set[str]]:
    """Inspect active pricing & max_total_charge_usd via Actor.get_charging_manager().get_pricing_info()."""
    env_max: Decimal | None = None
    raw_env_max = (os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD") or "").strip()
    if raw_env_max:
        try:
            parsed_env = Decimal(raw_env_max)
            if parsed_env.is_finite() and parsed_env >= 0:
                env_max = parsed_env
        except InvalidOperation:
            env_max = None

    get_cm = getattr(actor, "get_charging_manager", None)
    if not callable(get_cm):
        return None, set(), {}, env_max, set()
    try:
        cm = get_cm()
        get_info = getattr(cm, "get_pricing_info", None)
        if not callable(get_info):
            return None, set(), {}, env_max, set()
        pricing_info = get_info()
    except Exception:
        return None, set(), {}, env_max, set()

    if pricing_info is None:
        return None, set(), {}, env_max, set()

    if isinstance(pricing_info, Mapping):
        raw_is_ppe = pricing_info.get("is_pay_per_event")
        if raw_is_ppe is None and "pricingModel" in pricing_info:
            raw_is_ppe = pricing_info.get("pricingModel") == "PAY_PER_EVENT"
        elif raw_is_ppe is None and "pricing_model" in pricing_info:
            raw_is_ppe = pricing_info.get("pricing_model") == "PAY_PER_EVENT"
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = pricing_info.get("per_event_prices")
        if not isinstance(events_map, Mapping):
            ppe_block = pricing_info.get("pricingPerEvent") or pricing_info.get("pricing_per_event")
            if isinstance(ppe_block, Mapping):
                events_map = ppe_block.get("actorChargeEvents") or ppe_block.get("actor_charge_events")
        raw_max = pricing_info.get("max_total_charge_usd")
    else:
        raw_is_ppe = getattr(pricing_info, "is_pay_per_event", None)
        if not isinstance(raw_is_ppe, bool):
            pm = getattr(pricing_info, "pricing_model", None)
            raw_is_ppe = (pm == "PAY_PER_EVENT") if isinstance(pm, str) else None
        is_ppe = raw_is_ppe if isinstance(raw_is_ppe, bool) else None

        events_map = getattr(pricing_info, "per_event_prices", None)
        if not isinstance(events_map, Mapping):
            ppe_block = getattr(pricing_info, "pricing_per_event", None)
            events_map = getattr(ppe_block, "actor_charge_events", None) if ppe_block is not None else None
        raw_max = getattr(pricing_info, "max_total_charge_usd", None)

    max_usd = env_max
    if isinstance(raw_max, Decimal) and raw_max.is_finite():
        max_usd = raw_max if max_usd is None else min(max_usd, raw_max)
    elif isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool):
        d_raw = Decimal(str(raw_max))
        if d_raw.is_finite():
            max_usd = d_raw if max_usd is None else min(max_usd, d_raw)

    configured_events: set[str] = set()
    event_prices: dict[str, Decimal] = {}
    tier_priced_events: set[str] = set()
    raw_cm_tier = getattr(cm, "_tier_priced_events", None) or set()
    if not isinstance(raw_cm_tier, (str, bytes)):
        try:
            tier_priced_events.update(ev for ev in raw_cm_tier if isinstance(ev, str) and ev)
        except TypeError:
            pass

    if isinstance(events_map, Mapping):
        for name, val in events_map.items():
            if isinstance(name, str) and val is not None:
                configured_events.add(name)
                if isinstance(val, Decimal) and val.is_finite():
                    event_prices[name] = val
                elif isinstance(val, (int, float)) and not isinstance(val, bool):
                    d_val = Decimal(str(val))
                    if d_val.is_finite():
                        event_prices[name] = d_val
                elif isinstance(val, Mapping):
                    raw_ev_price = val.get("eventPriceUsd")
                    if raw_ev_price is None:
                        raw_ev_price = val.get("event_price_usd")
                    if raw_ev_price is not None and not isinstance(raw_ev_price, bool):
                        try:
                            d_val = Decimal(str(raw_ev_price))
                            if d_val.is_finite():
                                event_prices[name] = d_val
                        except InvalidOperation:
                            pass
                    tiered_block = val.get("eventTieredPricingUsd")
                    if tiered_block is None:
                        tiered_block = val.get("event_tiered_pricing_usd")
                    if isinstance(tiered_block, Mapping) and tiered_block:
                        tier_priced_events.add(name)
                else:
                    raw_ev_price = getattr(val, "event_price_usd", None)
                    if raw_ev_price is None:
                        raw_ev_price = getattr(val, "eventPriceUsd", None)
                    if raw_ev_price is not None and not isinstance(raw_ev_price, bool):
                        try:
                            d_val = Decimal(str(raw_ev_price))
                            if d_val.is_finite():
                                event_prices[name] = d_val
                        except (InvalidOperation, ValueError):
                            pass
                    tiered_block = getattr(val, "event_tiered_pricing_usd", None)
                    if tiered_block is None:
                        tiered_block = getattr(val, "eventTieredPricingUsd", None)
                    if isinstance(tiered_block, Mapping) and tiered_block:
                        tier_priced_events.add(name)

    configured_events.update(tier_priced_events)
    return is_ppe, configured_events, event_prices, max_usd, tier_priced_events


def _parse_charge_result(charge_res: Any, *, requested_count: int) -> tuple[int, bool]:
    if charge_res is None:
        return requested_count, False
    if isinstance(charge_res, Mapping):
        raw_count = charge_res.get("charged_count", 0)
        raw_limit = charge_res.get("event_charge_limit_reached", False)
    else:
        raw_count = getattr(charge_res, "charged_count", 0)
        raw_limit = getattr(charge_res, "event_charge_limit_reached", False)
    try:
        charged_count = max(0, min(requested_count, int(raw_count)))
    except (TypeError, ValueError):
        charged_count = 0
    return charged_count, bool(raw_limit)


async def _write_default_kv(
    actor_obj: Any,
    default_kvs: Any,
    key: str,
    value: str,
    content_type: str,
) -> None:
    set_fn = getattr(actor_obj, "set_value", None)
    if callable(set_fn):
        if _supports_kwarg(set_fn, "content_type"):
            await set_fn(key, value, content_type=content_type)
        else:
            await set_fn(key, value)
        return
    if default_kvs is not None:
        kvs_set = getattr(default_kvs, "set_value", None)
        if callable(kvs_set):
            if _supports_kwarg(kvs_set, "content_type"):
                await kvs_set(key, value, content_type=content_type)
            else:
                await kvs_set(key, value)


def _actor_deadline_monotonic(safety_secs: float = 30.0) -> float | None:
    raw = os.environ.get("ACTOR_TIMEOUT_AT")
    if not raw:
        return None
    try:
        timeout_at = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if timeout_at.tzinfo is None:
            timeout_at = timeout_at.replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    remaining = (timeout_at - datetime.now(timezone.utc)).total_seconds() - safety_secs
    return time.monotonic() + max(0.0, remaining)


def _is_at_home() -> bool:
    return (os.environ.get("APIFY_IS_AT_HOME") or "").strip().lower() in ("1", "true", "yes")


def _is_standby_handler_context(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin:
        return env_origin == "STANDBY"
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin in ("STANDBY", "")


def _is_standby_mode(actor_obj: Any) -> bool:
    env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
    if env_origin == "STANDBY":
        return True
    cfg = getattr(actor_obj, "configuration", None)
    meta_origin = str(getattr(cfg, "meta_origin", "") or "").strip().upper()
    return meta_origin == "STANDBY"


def _standby_port(actor_obj: Any) -> int:
    raw_port = (os.environ.get("ACTOR_WEB_SERVER_PORT") or "").strip()
    if raw_port.isdigit():
        return int(raw_port)
    cfg = getattr(actor_obj, "configuration", None)
    cfg_port = getattr(cfg, "web_server_port", None)
    if isinstance(cfg_port, int) and cfg_port > 0:
        return cfg_port
    return 4321


def _normalize_tenancy(deployment: Any) -> str:
    txt = str(deployment or "").strip().upper()
    for label in ("MULTI_TENANT", "SINGLE_TENANT"):
        if txt.startswith(label):
            return label
    return "UNKNOWN"


def _fetch_run_tenancy() -> str:
    run_id = (os.environ.get("ACTOR_RUN_ID") or "").strip()
    token = (os.environ.get("APIFY_TOKEN") or "").strip()
    if not run_id or not token:
        return "UNKNOWN"
    base = (os.environ.get("APIFY_API_PUBLIC_BASE_URL") or "https://api.apify.com").strip().rstrip("/")
    req = urllib.request.Request(
        f"{base}/v2/actor-runs/{urllib.parse.quote(run_id, safe='')}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=_SSL_CTX) as resp:  # noqa: S310
            doc = json.loads(resp.read().decode("utf-8", errors="replace"))
        standby = ((doc or {}).get("data") or {}).get("standby")
        return _normalize_tenancy(standby.get("deployment") if isinstance(standby, Mapping) else "")
    except Exception:  # noqa: BLE001
        return "UNKNOWN"


class _TenancyProbe:
    """Resolve run tenancy OFF the request path so /health stays O(1)."""

    def __init__(
        self,
        fetcher: Callable[[], str] | None = None,
        *,
        retry_secs: float = 20.0,
        initial_value: str = "UNKNOWN",
    ) -> None:
        self._fetcher = fetcher or _fetch_run_tenancy
        self._retry_secs = retry_secs
        self._value = _normalize_tenancy(initial_value)
        self._last_attempt = float("-inf")
        self._inflight = False
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        try:
            value = _normalize_tenancy(self._fetcher())
        except Exception:  # noqa: BLE001
            value = "UNKNOWN"
        with self._lock:
            if value != "UNKNOWN":
                self._value = value
            self._inflight = False

    def get(self) -> str:
        with self._lock:
            if self._value != "UNKNOWN":
                return self._value
            now = time.monotonic()
            if self._inflight or now - self._last_attempt < self._retry_secs:
                return self._value
            self._inflight = True
            self._last_attempt = now
        threading.Thread(target=self._refresh, name="tenancy-probe", daemon=True).start()
        return "UNKNOWN"


def build_standby_http_server(
    actor_obj: Any,
    *,
    host: str = "0.0.0.0",
    port: int = 4321,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
    loop: asyncio.AbstractEventLoop | None = None,
    tenancy_probe: _TenancyProbe | None = None,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer serving readiness probes and stateless /mcp Streamable HTTP."""
    shared_client = client or B2BHttpClient()
    shared_doh = doh_client or DoHClient()
    is_ppe, configured_events, event_prices, max_total_charge_usd, tier_priced_events = _extract_pricing_state(
        actor_obj
    )
    if tenancy_probe is not None:
        probe = tenancy_probe
    else:
        cm = None
        get_cm = getattr(actor_obj, "get_charging_manager", None)
        if callable(get_cm):
            try:
                cm = get_cm()
            except Exception:  # noqa: BLE001
                cm = None
        initial_tenancy = "MULTI_TENANT" if getattr(cm, "is_multi_tenant", None) is True else "UNKNOWN"
        probe = _TenancyProbe(initial_value=initial_tenancy)
    billing = StandbyBilling(
        actor_obj,
        loop,
        required=hasattr(actor_obj, "charge") and is_ppe is True,
        configured_events=configured_events,
        event_prices=event_prices,
        max_total_charge_usd=max_total_charge_usd,
        tier_priced_events=tier_priced_events,
        tenancy_getter=probe.get,
    )
    tools_semaphore = threading.BoundedSemaphore(4)

    class _StandbyMCPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def handle_one_request(self) -> None:
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
                self.close_connection = True

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            data: bytes,
            *,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if data:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if "x-apify-container-server-readiness-probe" in {k.lower(): v for k, v in self.headers.items()}:
                self._send_bytes(200, "text/plain; charset=utf-8", b"ok")
                return
            if path in ("/", "/health", "/healthz"):
                health = {
                    "status": "ok",
                    "mcp_path": "/mcp",
                    "billing_ready": bool(billing.is_ready()),
                    "billing_required": bool(billing.required),
                    "required": bool(billing.required),
                    "tenancy": probe.get(),
                }
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(health).encode("utf-8"))
                return
            if path == "/mcp":
                self._send_bytes(405, "application/json; charset=utf-8", b'{"error":"Method Not Allowed: POST /mcp"}')
                return
            self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_bytes(204, "text/plain; charset=utf-8", b"")

        def do_POST(self) -> None:  # noqa: N802
            try:
                path = urllib.parse.urlparse(self.path).path
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Bad Request"}')
                return
            if path not in ("/mcp", "/"):
                self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"Not Found"}')
                return

            try:
                content_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_bytes(400, "application/json; charset=utf-8", b'{"error":"Invalid Content-Length"}')
                return
            if content_len < 0 or content_len > MAX_HTTP_BODY_BYTES:
                self._send_bytes(413, "application/json; charset=utf-8", b'{"error":"Payload Too Large"}')
                return

            raw = self.rfile.read(content_len) if content_len > 0 else b""
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            if isinstance(req_obj, list):
                err = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: batches unsupported"}}
                )
                self._send_bytes(200, "application/json; charset=utf-8", err.encode("utf-8"))
                return

            is_tools_call = isinstance(req_obj, dict) and req_obj.get("method") == "tools/call"
            if not is_tools_call:
                resp_obj = handle_mcp_request(req_obj, client=shared_client, doh_client=shared_doh, billing=None)
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
                return

            if not tools_semaphore.acquire(blocking=False):
                busy_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_obj.get("id"),
                        "error": {"code": -32000, "message": "Server busy: concurrency limit (4) reached"},
                    }
                ).encode("utf-8")
                self._send_bytes(
                    503,
                    "application/json; charset=utf-8",
                    busy_body,
                    extra_headers={"Retry-After": "2"},
                )
                return

            try:
                session = None
                if "id" in req_obj:
                    params = req_obj.get("params")
                    tname = str(params.get("name") or "") if isinstance(params, dict) else ""
                    if tname == TOOL_NAME:
                        if _is_at_home() and _is_standby_handler_context(actor_obj) and (
                            is_ppe is not True or not billing.is_ready()
                        ):
                            misconfigured = {
                                "error": "billing_misconfigured",
                                "message": "Pay-per-event billing is not properly configured for this Standby run; no data was fetched or delivered.",
                            }
                            body = json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_obj.get("id"),
                                    "result": _mcp_text_result(misconfigured, is_error=True),
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            self._send_bytes(200, "application/json; charset=utf-8", body)
                            return

                        if billing.required or billing.is_multi_tenant:
                            actor_request_id = (self.headers.get("X-Actor-Request-ID") or "").strip()
                            if not actor_request_id:
                                refusal = {
                                    "error": "missing_request_id",
                                    "message": "This pay-per-event tool requires the X-Actor-Request-ID header; no data was fetched or charged.",
                                }
                                body = json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_obj.get("id"),
                                        "result": _mcp_text_result(refusal, is_error=True),
                                    },
                                    ensure_ascii=False,
                                ).encode("utf-8")
                                self._send_bytes(200, "application/json; charset=utf-8", body)
                                return
                            session = billing.session(actor_request_id)

                resp_obj = handle_mcp_request(
                    req_obj,
                    client=shared_client,
                    doh_client=shared_doh,
                    billing=session,
                )
                if resp_obj is None:
                    self._send_bytes(202, "application/json; charset=utf-8", b"")
                    return
                self._send_bytes(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(resp_obj, ensure_ascii=False).encode("utf-8"),
                )
            finally:
                tools_semaphore.release()

    server = ThreadingHTTPServer((host, port), _StandbyMCPHandler)
    server.daemon_threads = True
    return server


async def _run_standby_session(
    actor_obj: Any,
    *,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
) -> None:
    port = _standby_port(actor_obj)
    loop = asyncio.get_running_loop()
    server = build_standby_http_server(
        actor_obj,
        host="0.0.0.0",
        port=port,
        client=client,
        doh_client=doh_client,
        loop=loop,
    )
    log = getattr(actor_obj, "log", None)
    if log and hasattr(log, "info"):
        log.info(f"Starting Standby MCP Streamable HTTP server on 0.0.0.0:{port} (/mcp)")

    stop_event = asyncio.Event()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        await stop_event.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _normalize_domains_input(actor_input: Mapping[str, Any]) -> list[str]:
    raw_items: list[str] = []
    raw_list = actor_input.get("domains")
    if isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, str) and item.strip():
                raw_items.append(item.strip())
    elif isinstance(raw_list, str) and raw_list.strip():
        raw_items.append(raw_list.strip())

    single = actor_input.get("domain")
    if isinstance(single, str) and single.strip():
        raw_items.append(single.strip())

    if not raw_items:
        return list(DEFAULT_SMOKE_DOMAINS)

    deduped: list[str] = []
    seen_keys: set[str] = set()
    for raw in raw_items:
        key = canonical_domain_dedup_key(raw)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(raw)
        if len(deduped) >= BATCH_MAX_DOMAINS:
            break
    return deduped


def _render_enrichment_report_md(diagnostics: dict[str, Any]) -> str:
    lines = [
        "# B2B Domain Lead, Contact & Tech Stack Enrichment Report",
        "",
        f"- **Generated At:** `{diagnostics.get('generated_at')}`",
        f"- **Domains Processed:** `{diagnostics.get('totals', {}).get('domains_processed', 0)}`",
        f"- **Enriched ($0.003/domain):** `{diagnostics.get('totals', {}).get('enriched_count', 0)}`",
        f"- **Charged Count:** `{diagnostics.get('totals', {}).get('charged_count', 0)}`",
        f"- **Zero-Charge Partial DNS / Blocked / Opted-Out:** `{diagnostics.get('totals', {}).get('zero_charge_count', 0)}`",
        "",
        "| Domain | Status | Charged | Role Emails | Email Provider | Tech Stack Count |",
        "|---|---|---|---:|---|---:|",
    ]
    for rec in diagnostics.get("domains", []):
        lines.append(
            f"| {rec.get('domain')} | {rec.get('status')} | {rec.get('charged', False)} | "
            f"{rec.get('role_email_count', 0)} | {rec.get('email_provider', 'none')} | {rec.get('tech_stack_count', 0)} |"
        )
    lines.append("")
    lines.append(
        "> *GDPR & PPE Transparency: `includePersonalEmails` defaults to `false`; "
        "`partial_dns_only`, `ssrf_blocked`, `opted_out`, `invalid_domain`, `dns_not_found`, "
        "and `charge_limit_reached` incur `$0.00` domain enrichment charges.*"
    )
    return "\n".join(lines) + "\n"


async def _run_actor_session(
    actor_obj: Any,
    *,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
) -> dict[str, Any] | None:
    if _is_standby_mode(actor_obj):
        await _run_standby_session(actor_obj, client=client, doh_client=doh_client)
        return None

    actor_input: dict[str, Any] = await actor_obj.get_input() or {}
    domains = _normalize_domains_input(actor_input)
    include_personal = bool(actor_input.get("includePersonalEmails", False))

    log = getattr(actor_obj, "log", None)
    default_kvs = None
    if not callable(getattr(actor_obj, "set_value", None)):
        default_kvs = await actor_obj.open_key_value_store()

    http_client = client or B2BHttpClient()
    doh = doh_client or DoHClient()
    run_deadline = _actor_deadline_monotonic()

    is_ppe, configured_events, _event_prices, _max_total, _tier_priced_events = _extract_pricing_state(actor_obj)
    charging_enabled = hasattr(actor_obj, "charge") and (is_ppe is not False)
    charge_domain_event = (not configured_events) or (DOMAIN_EVENT in configured_events)

    loop = asyncio.get_running_loop()
    all_settled: list[dict[str, Any]] = []
    stop_due_to_limit = False

    for start in range(0, len(domains), BATCH_CHUNK_SIZE):
        if stop_due_to_limit:
            break
        if run_deadline is not None and time.monotonic() >= run_deadline:
            if log and hasattr(log, "warning"):
                log.warning("Actor run deadline approaching; stopping remaining domain chunks.")
            break

        chunk = domains[start : start + BATCH_CHUNK_SIZE]
        raw_chunk_results = await loop.run_in_executor(
            None,
            lambda c=chunk: enrich_domains(
                c,
                http_client=http_client,
                doh_client=doh,
                include_personal_emails=include_personal,
                max_workers=BATCH_MAX_WORKERS,
                outer_deadline=run_deadline,
            ),
        )

        settled_chunk = [dict(r) for r in raw_chunk_results]
        enriched_indices = [idx for idx, rec in enumerate(settled_chunk) if rec.get("status") == "enriched"]
        m_enriched = len(enriched_indices)

        if m_enriched > 0 and charging_enabled and charge_domain_event:
            charge_res = await actor_obj.charge(event_name=DOMAIN_EVENT, count=m_enriched)
            charged_count, limit_reached = _parse_charge_result(charge_res, requested_count=m_enriched)
            if limit_reached or charged_count < m_enriched:
                stop_due_to_limit = True
            for idx, rec in enumerate(settled_chunk):
                if rec.get("status") != "enriched":
                    rec["charged"] = False
                    rec["charge_limit_reached"] = False
            for rank, idx in enumerate(enriched_indices):
                if rank < charged_count:
                    settled_chunk[idx]["charged"] = True
                    settled_chunk[idx]["charge_limit_reached"] = False
                else:
                    settled_chunk[idx] = redact_for_charge_limit(settled_chunk[idx])
        else:
            for rec in settled_chunk:
                rec["charged"] = False
                rec["charge_limit_reached"] = False

        if settled_chunk:
            await actor_obj.push_data(settled_chunk)
            all_settled.extend(settled_chunk)

    diag_rows = [
        {
            "domain": r.get("domain"),
            "input_domain": r.get("inputDomain"),
            "status": r.get("status"),
            "charged": bool(r.get("charged", False)),
            "charge_limit_reached": bool(r.get("charge_limit_reached", False)),
            "role_email_count": len(r.get("roleEmails") or []),
            "redacted_personal_email_count": int(r.get("redactedPersonalEmailCount") or 0),
            "email_provider": (r.get("dnsSignals") or {}).get("emailProvider", "none"),
            "tech_stack_count": len(r.get("techStack") or []),
            "pages_crawled": int(r.get("pagesCrawled") or 0),
            "elapsed_secs": r.get("elapsedSecs", 0.0),
            "error": r.get("error"),
        }
        for r in all_settled
    ]
    diagnostics_doc = {
        "schema_version": "1.0",
        "include_personal_emails": include_personal,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domains": diag_rows,
        "totals": {
            "domains_processed": len(all_settled),
            "enriched_count": sum(1 for r in all_settled if r.get("status") == "enriched"),
            "charged_count": sum(1 for r in all_settled if r.get("charged") is True),
            "zero_charge_count": sum(1 for r in all_settled if not r.get("charged")),
            "charge_limit_reached_count": sum(1 for r in all_settled if r.get("status") == "charge_limit_reached"),
        },
    }
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "RUN_DIAGNOSTICS.json",
        json.dumps(diagnostics_doc, indent=2, ensure_ascii=False),
        "application/json; charset=utf-8",
    )
    await _write_default_kv(
        actor_obj,
        default_kvs,
        "ENRICHMENT_REPORT.md",
        _render_enrichment_report_md(diagnostics_doc),
        "text/markdown; charset=utf-8",
    )
    return diagnostics_doc


async def run_apify_actor(
    *,
    actor: Any | None = None,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
) -> dict[str, Any] | None:
    if actor is None:
        from apify import Actor as _default_actor  # type: ignore[import-not-found]

        async with _default_actor:
            return await _run_actor_session(_default_actor, client=client, doh_client=doh_client)

    if hasattr(actor, "__aenter__"):
        async with actor:
            return await _run_actor_session(actor, client=client, doh_client=doh_client)
    return await _run_actor_session(actor, client=client, doh_client=doh_client)


def run_local_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Free 0-credit local CLI for B2B Domain Lead, Contact & Tech Stack Enricher MCP"
    )
    parser.add_argument("domains", nargs="*", default=list(DEFAULT_SMOKE_DOMAINS))
    parser.add_argument(
        "--include-personal-emails",
        action="store_true",
        help="GDPR opt-in: include verbatim publicly published personal emails found on crawled pages",
    )
    parser.add_argument("--standby", action="store_true", help="Run local Standby HTTP MCP server")
    parser.add_argument("--port", type=int, default=4321)
    args = parser.parse_args(argv)

    if args.standby:
        class _LocalActor:
            pass

        srv = build_standby_http_server(_LocalActor(), host="127.0.0.1", port=args.port)
        print(f"Standby MCP listening on http://127.0.0.1:{args.port}/mcp", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
            srv.server_close()
        return 0

    deduped = _normalize_domains_input({"domains": args.domains})
    results = enrich_domains(
        deduped,
        include_personal_emails=bool(args.include_personal_emails),
        max_workers=BATCH_MAX_WORKERS,
    )
    print(
        json.dumps(
            {
                "results": results,
                "items_count": len(results),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        import apify  # noqa: F401

        run_as_actor = len(sys.argv) <= 1 and (
            os.environ.get("APIFY_IS_AT_HOME") == "1"
            or (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper() == "STANDBY"
            or bool(os.environ.get("APIFY_LOCAL_STORAGE_DIR"))
            or bool(os.environ.get("ACTOR_TEST_PAY_PER_EVENT"))
        )
        if run_as_actor:
            asyncio.run(run_apify_actor())
        else:
            raise SystemExit(run_local_cli())
    except ImportError:
        raise SystemExit(run_local_cli())
