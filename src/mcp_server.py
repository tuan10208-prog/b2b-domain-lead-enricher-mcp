#!/usr/bin/env python3
"""JSON-RPC 2.0 MCP Server (Stdio + shared stateless handler for Apify Standby Streamable HTTP).

Exposes ONLY 1 tool (`enrich_b2b_domains`), capping each call at 1..5 domains and 45s budget.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

if __package__ in (None, ""):
    _pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _pkg_root not in sys.path:
        sys.path.insert(0, _pkg_root)
    __package__ = "src"

from . import __version__
from .doh_client import DoHClient
from .extractor import enrich_domains
from .http_client import B2BHttpClient
from .security import canonical_domain_dedup_key
from .standby_billing import BillingError, BillingSession, settle_mixed_results

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
STANDBY_MAX_DOMAINS_PER_CALL = 5
MCP_TIME_BUDGET_SECS = 45.0

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "enrich_b2b_domains",
        "description": (
            "Enrich 1 to 5 B2B company domains via pure HTTP + DNS-over-HTTPS (DoH): extracts verified role emails "
            "(GDPR Art. 6/14 safe by default; personal emails redacted unless includePersonalEmails=true), phones, "
            "social profiles, 150+ tech stack fingerprints, MX/SPF/DMARC DNS authority signals, and cross-ecosystem "
            "buying signals (ATS hiring boards, Shopify storefront, /llms.txt, /.well-known/security.txt). "
            "WAF-blocked sites with DoH fallback return partial_dns_only at $0.00."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": STANDBY_MAX_DOMAINS_PER_CALL,
                    "description": "1 to 5 public B2B company domains or URLs (e.g. ['linear.app', 'posthog.com']).",
                },
                "includePersonalEmails": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "GDPR Art. 6/14 opt-in: false (default) returns only roleEmails + redactedPersonalEmailCount; "
                        "true also includes verbatim publicly published personal emails found on crawled pages."
                    ),
                },
            },
            "required": ["domains"],
        },
    }
]

TOOL_NAME = MCP_TOOLS[0]["name"]


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _ok_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": is_error,
    }


def _validate_domains_arg(raw_domains: Any) -> list[str]:
    if not isinstance(raw_domains, list):
        raise _RpcError(-32602, "Invalid argument domains: expected array of 1..5 domain strings")
    cleaned: list[str] = []
    for item in raw_domains:
        if not isinstance(item, str) or not item.strip():
            raise _RpcError(-32602, "Invalid argument domains: every element must be a non-empty string")
        cleaned.append(item.strip())
    if not cleaned:
        raise _RpcError(-32602, "Invalid argument domains: must provide 1..5 domains")
    if len(cleaned) > STANDBY_MAX_DOMAINS_PER_CALL:
        raise _RpcError(
            -32602,
            f"Invalid argument domains: Standby MCP supports at most {STANDBY_MAX_DOMAINS_PER_CALL} domains per call; use batch runs for up to 1,000 domains.",
        )
    deduped: list[str] = []
    seen_keys: set[str] = set()
    for raw in cleaned:
        key = canonical_domain_dedup_key(raw)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(raw)
    return deduped


def _call_enrich_b2b_domains(
    args: dict[str, Any],
    http_client: B2BHttpClient,
    doh_client: DoHClient,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    domains = _validate_domains_arg(args.get("domains"))
    raw_personal = args.get("includePersonalEmails")
    if raw_personal is not None and not isinstance(raw_personal, bool):
        raise _RpcError(-32602, "Invalid argument includePersonalEmails: expected boolean")
    include_personal = bool(raw_personal) if raw_personal is not None else False

    deadline = time.monotonic() + MCP_TIME_BUDGET_SECS
    raw_results = enrich_domains(
        domains,
        http_client=http_client,
        doh_client=doh_client,
        include_personal_emails=include_personal,
        max_workers=4,
        outer_deadline=deadline,
    )

    try:
        settled_results, charge_limit_reached = settle_mixed_results(raw_results, billing)
    except BillingError as exc:
        payload = {
            "status": "billing_error",
            "error": exc.code,
            "error_detail": str(exc),
            "results": [],
            "items_count": 0,
        }
        return _text_result(payload, is_error=True)

    summary = {
        "total": len(settled_results),
        "enriched": sum(1 for r in settled_results if r.get("status") == "enriched"),
        "charged_count": sum(1 for r in settled_results if r.get("charged") is True),
        "partial_dns_only": sum(1 for r in settled_results if r.get("status") == "partial_dns_only"),
        "zero_charge_statuses": {
            st: sum(1 for r in settled_results if r.get("status") == st)
            for st in ("partial_dns_only", "ssrf_blocked", "opted_out", "invalid_domain", "dns_not_found", "charge_limit_reached")
            if any(r.get("status") == st for r in settled_results)
        },
        "charge_limit_reached": charge_limit_reached,
    }
    payload = {
        "results": settled_results,
        "items_count": len(settled_results),
        "summary": summary,
    }
    if charge_limit_reached:
        payload["charge_limit_reached"] = True
    if billing is not None:
        payload["billing"] = {"charge_limit_reached": charge_limit_reached}
    return _text_result(payload, is_error=False)


def _dispatch(
    method: str,
    params: Any,
    client: B2BHttpClient | None,
    doh_client: DoHClient | None,
    billing: BillingSession | None = None,
) -> dict[str, Any]:
    if method == "initialize":
        req_ver = params.get("protocolVersion") if isinstance(params, dict) else None
        proto_ver = req_ver if isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS else "2024-11-05"
        return {
            "protocolVersion": proto_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "b2b-domain-lead-enricher-mcp", "version": __version__},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": MCP_TOOLS}
    if method == "tools/call":
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise _RpcError(-32602, "Invalid params: expected object")
        tname = params.get("name")
        if not isinstance(tname, str) or not tname:
            raise _RpcError(-32602, "Invalid params: missing tool name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise _RpcError(-32602, "Invalid params: arguments must be an object")
        if tname != TOOL_NAME:
            raise _RpcError(-32602, f"Unknown tool: {tname}")
        http_client = client or B2BHttpClient()
        doh = doh_client or DoHClient()
        return _call_enrich_b2b_domains(args, http_client, doh, billing)
    raise _RpcError(-32601, f"Method not found: {method}")


def handle_mcp_request(
    req: Any,
    *,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
    billing: BillingSession | None = None,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC message; returns None for notifications (without `id`)."""
    if not isinstance(req, dict):
        return _error_response(None, -32600, "Invalid Request")
    if "id" not in req:
        return None
    req_id = req.get("id")
    method = req.get("method")

    try:
        if not isinstance(method, str) or not method:
            raise _RpcError(-32600, "Invalid Request: missing method")
        return _ok_response(req_id, _dispatch(method, req.get("params"), client, doh_client, billing))
    except _RpcError as exc:
        return _error_response(req_id, exc.code, exc.message)
    except Exception as exc:  # noqa: BLE001
        return _error_response(req_id, -32603, f"Internal error: {type(exc).__name__}: {exc}")


def process_line(
    line: str,
    *,
    client: B2BHttpClient | None = None,
    doh_client: DoHClient | None = None,
) -> str | None:
    try:
        req = json.loads(line)
    except json.JSONDecodeError:
        return json.dumps(_error_response(None, -32700, "Parse error"))
    if isinstance(req, list):
        return json.dumps(_error_response(None, -32600, "Invalid Request: batches are not supported"))
    resp = handle_mcp_request(req, client=client, doh_client=doh_client)
    return None if resp is None else json.dumps(resp, ensure_ascii=False)


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")
    shared_client = B2BHttpClient()
    shared_doh = DoHClient()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        out = process_line(line, client=shared_client, doh_client=shared_doh)
        if out is not None:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
