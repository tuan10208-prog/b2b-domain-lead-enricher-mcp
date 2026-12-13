#!/usr/bin/env python3
"""Polite, SSRF-pinned, 3-hop redirect-safe HTTP client with 0.25s host delay & 4MB streaming cap."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
import http.client
import inspect
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from typing import Any
import urllib.parse
import zlib

from .security import (
    MAX_REDIRECT_HOPS,
    ResolvedTarget,
    is_domain_opted_out,
    quote_url_path,
    quote_url_query,
    validate_and_resolve_url,
    validate_redirect_hop,
)

try:
    import certifi  # type: ignore[import-not-found]

    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:
    _SSL_CTX = ssl.create_default_context()

USER_AGENT = "AureliaB2BEnricher/1.0 (+https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp)"

POLITE_DELAY_SECS = 0.25
MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MB hard decompressed ceiling
MAX_COMPRESSED_BYTES = 4 * 1024 * 1024    # 4 MB wire ceiling
STREAM_CHUNK_BYTES = 64 * 1024            # 64 KB chunks
MAX_RETRY_AFTER_SECS = 2.0
MAX_429_RETRIES = 1
MAX_429_SLEEP_BUDGET_SECS = 1.5
DEFAULT_REQUEST_TIMEOUT_SECS = 4.0


class HttpClientError(RuntimeError):
    """Base HTTP/transport error for B2B domain fetches."""

    def __init__(self, message: str, *, status: int = 0, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


class SecurityBlockedError(HttpClientError):
    """Raised when SSRF, unsafe scheme, opt-out domain, or cross-tenant redirect is blocked."""


class DnsResolutionError(HttpClientError):
    """Raised when DNS resolution fails for a target domain."""


class PayloadTooLargeError(HttpClientError):
    """Raised mid-stream if compressed or decompressed response exceeds 4MB."""


class WAFBlockedError(HttpClientError):
    """Raised when site returns HTTP 403/WAF block."""


class RateLimitedError(HttpClientError):
    """Raised when HTTP 429 persists or exceeds polite retry budget."""


@dataclass(frozen=True)
class HttpResponse:
    """Decoded streaming HTTP response including raw Set-Cookie headers."""

    status: int
    headers: dict[str, str]
    set_cookies: tuple[str, ...]
    final_url: str
    body: bytes
    compressed_bytes: int
    decompressed_bytes: int


def parse_retry_after(raw_value: str | None, *, now_epoch: float | None = None) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or RFC 7231 HTTP-date)."""
    if not raw_value:
        return None
    text = raw_value.strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return max(0.0, float(text))
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = now_epoch if now_epoch is not None else time.time()
        return max(0.0, dt.timestamp() - now_ts)
    except Exception:
        return None


class PerHostRateLimiter:
    """Thread-safe polite per-host delay limiter (default >= 0.25s between requests to the same host)."""

    def __init__(
        self,
        min_interval_secs: float = POLITE_DELAY_SECS,
        *,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        if min_interval_secs < 0:
            raise ValueError("min_interval_secs must be non-negative")
        self._min_interval = float(min_interval_secs)
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}

    def acquire(self, host: str, *, deadline: float | None = None) -> float:
        """Wait until `host` is eligible for a request; returns seconds slept."""
        slept = 0.0
        norm_host = (host or "").strip().lower()
        if self._min_interval <= 0:
            return 0.0
        while True:
            with self._lock:
                now = self._clock()
                ready_at = self._next_allowed.get(norm_host, now)
                if now >= ready_at:
                    self._next_allowed[norm_host] = now + self._min_interval
                    return slept
                wait_for = ready_at - now
                if deadline is not None and now + wait_for > deadline:
                    raise HttpClientError(f"Per-domain deadline exceeded before contacting {norm_host}", status=0)
            self._sleeper(wait_for)
            slept += wait_for

    def apply_backoff(self, host: str, delay_seconds: float) -> None:
        if delay_seconds <= 0:
            return
        norm_host = (host or "").strip().lower()
        with self._lock:
            now = self._clock()
            target = now + delay_seconds
            current = self._next_allowed.get(norm_host, 0.0)
            if target > current:
                self._next_allowed[norm_host] = target


def _connect_pinned(targets: tuple[ResolvedTarget, ...], timeout: float) -> socket.socket:
    last_err: OSError | None = None
    for af, socktype, proto, sockaddr in targets:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_err is not None:
        raise last_err
    raise OSError("No validated public IP targets available")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to SSRF-validated IP targets with SNI + certifi SSL context."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_targets: tuple[ResolvedTarget, ...],
        timeout: float,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=_SSL_CTX)
        self._pinned_targets = pinned_targets

    def connect(self) -> None:
        raw_sock = _connect_pinned(self._pinned_targets, float(self.timeout or DEFAULT_REQUEST_TIMEOUT_SECS))
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def decompress_and_read_stream(
    read_chunk: Callable[[int], bytes],
    *,
    content_encoding: str,
    max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
    max_compressed_bytes: int = MAX_COMPRESSED_BYTES,
) -> tuple[bytes, int, int]:
    """Stream-read and decompress response body via zlib.decompressobj with strict 4MB ceiling."""
    enc = (content_encoding or "").strip().lower()
    decomp: Any = None
    if enc in ("gzip", "x-gzip"):
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        decomp = zlib.decompressobj(zlib.MAX_WBITS)

    chunks: list[bytes] = []
    compressed_total = 0
    decompressed_total = 0

    while True:
        chunk = read_chunk(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        compressed_total += len(chunk)
        if compressed_total > max_compressed_bytes:
            raise PayloadTooLargeError(
                f"Compressed stream exceeded {max_compressed_bytes} byte cap",
                status=413,
            )

        if decomp is None:
            remaining = max_decompressed_bytes - decompressed_total
            if len(chunk) > remaining:
                raise PayloadTooLargeError(
                    f"Response body exceeded {max_decompressed_bytes} byte cap",
                    status=413,
                )
            chunks.append(chunk)
            decompressed_total += len(chunk)
        else:
            remaining = max_decompressed_bytes - decompressed_total
            if remaining <= 0:
                raise PayloadTooLargeError(
                    f"Decompressed payload exceeded {max_decompressed_bytes} byte cap",
                    status=413,
                )
            try:
                out = decomp.decompress(chunk, remaining)
            except zlib.error:
                if enc == "deflate" and compressed_total == len(chunk):
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    out = decomp.decompress(chunk, remaining)
                else:
                    raise
            if out:
                chunks.append(out)
                decompressed_total += len(out)
            if decomp.unconsumed_tail:
                raise PayloadTooLargeError(
                    f"Decompressed payload exceeded {max_decompressed_bytes} byte cap",
                    status=413,
                )

    if decomp is not None:
        remaining = max_decompressed_bytes - decompressed_total
        tail = decomp.flush(remaining) if remaining > 0 else b""
        if tail:
            chunks.append(tail)
            decompressed_total += len(tail)
        if decompressed_total > max_decompressed_bytes:
            raise PayloadTooLargeError(
                f"Decompressed payload exceeded {max_decompressed_bytes} byte cap",
                status=413,
            )

    raw_payload = b"".join(chunks)
    chunks.clear()
    del chunks
    return raw_payload, compressed_total, decompressed_total


class B2BHttpClient:
    """SSRF-pinned, 3-hop validated-redirect, 0.25s polite rate-limited HTTP client (4MB cap)."""

    def __init__(
        self,
        *,
        rate_limiter: PerHostRateLimiter | None = None,
        timeout: float = DEFAULT_REQUEST_TIMEOUT_SECS,
        user_agent: str = USER_AGENT,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
        optout_path: Path | None = None,
        transport: Callable[..., Any] | None = None,
    ) -> None:
        self._clock = clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        self.rate_limiter = rate_limiter or PerHostRateLimiter(
            POLITE_DELAY_SECS,
            clock=self._clock,
            sleeper=self._sleeper,
        )
        self.timeout = timeout
        self.user_agent = user_agent
        self._optout_path = optout_path
        self._transport = transport

    @staticmethod
    def _transport_supports_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return False
        for name, param in sig.parameters.items():
            if name == kwarg_name or param.kind == inspect.Parameter.VAR_KEYWORD:
                return True
        return False

    def _open_pinned_connection(
        self,
        url: str,
        headers: dict[str, str],
        timeout: float,
        *,
        pinned_targets: tuple[ResolvedTarget, ...],
        method: str = "GET",
    ) -> tuple[int, dict[str, str], tuple[str, ...], Callable[[int], bytes], Callable[[], None]]:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        safe_path = quote_url_path(parsed.path or "/")
        safe_query = quote_url_query(parsed.query)
        path_query = safe_path + (f"?{safe_query}" if safe_query else "")
        conn = _PinnedHTTPSConnection(host, 443, pinned_targets=pinned_targets, timeout=timeout)
        try:
            conn.request(method, path_query, body=None, headers=headers)
            resp = conn.getresponse()
        except Exception:
            conn.close()
            raise
        raw_pairs = resp.getheaders()
        resp_headers = {k.lower(): v for k, v in raw_pairs}
        set_cookies = tuple(v for k, v in raw_pairs if k.lower() == "set-cookie")
        return int(resp.status), resp_headers, set_cookies, resp.read, conn.close

    def _call_hop(
        self,
        url: str,
        req_headers: dict[str, str],
        timeout: float,
        pinned_targets: tuple[ResolvedTarget, ...],
    ) -> tuple[int, dict[str, str], tuple[str, ...], Callable[[int], bytes], Callable[[], None]]:
        if self._transport is None:
            return self._open_pinned_connection(
                url,
                req_headers,
                timeout,
                pinned_targets=pinned_targets,
                method="GET",
            )
        kwargs: dict[str, Any] = {}
        if self._transport_supports_kwarg(self._transport, "pinned_targets"):
            kwargs["pinned_targets"] = pinned_targets
        if self._transport_supports_kwarg(self._transport, "method"):
            kwargs["method"] = "GET"
        raw_res = self._transport(url, req_headers, timeout, **kwargs) if kwargs else self._transport(url, req_headers, timeout)
        if len(raw_res) == 5:
            status, hdrs, set_cookies, reader, closer = raw_res
            return int(status), {str(k).lower(): str(v) for k, v in hdrs.items()}, tuple(set_cookies), reader, closer
        status, hdrs, reader, closer = raw_res
        norm_hdrs = {str(k).lower(): str(v) for k, v in hdrs.items()}
        sc_raw = norm_hdrs.get("set-cookie", "")
        sc_tup = (sc_raw,) if sc_raw else ()
        return int(status), norm_hdrs, sc_tup, reader, closer

    def get_bytes(
        self,
        url: str,
        *,
        accept: str = "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
        accept_404: bool = False,
        accept_403: bool = False,
        deadline: float | None = None,
    ) -> HttpResponse:
        """Fetch URL with SSRF IP pinning, <= 3 validated redirects, 0.25s host delay, and 4MB cap."""
        if is_domain_opted_out(url, optout_path=self._optout_path):
            raise SecurityBlockedError(f"Domain opted out: {url}", status=0)

        ok, reason, pinned, is_ssrf = validate_and_resolve_url(url, optout_path=self._optout_path)
        if not ok:
            if is_ssrf:
                raise SecurityBlockedError(f"SSRF blocked for {url}: {reason}", status=0)
            if "DNS resolution" in reason:
                raise DnsResolutionError(reason, status=0)
            raise SecurityBlockedError(f"URL validation blocked for {url}: {reason}", status=0)

        initial_parsed = urllib.parse.urlparse(url)
        initial_host = (initial_parsed.hostname or "").strip().lower()

        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": accept,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }

        current_url = url
        current_pinned = pinned
        redirects_used = 0
        retry_429_count = 0
        slept_429_secs = 0.0

        while True:
            if deadline is not None and self._clock() >= deadline:
                raise HttpClientError(f"Per-domain deadline reached before {current_url}", status=0)

            cur_host = (urllib.parse.urlparse(current_url).hostname or "").strip().lower()
            self.rate_limiter.acquire(cur_host, deadline=deadline)

            req_timeout = self.timeout
            if deadline is not None:
                rem = max(0.2, deadline - self._clock())
                req_timeout = min(self.timeout, rem)

            status = 0
            close_fn: Callable[[], None] = lambda: None
            try:
                status, resp_headers, set_cookies, read_chunk, close_fn = self._call_hop(
                    current_url,
                    req_headers,
                    req_timeout,
                    current_pinned,
                )

                if status in (301, 302, 303, 307, 308):
                    if redirects_used >= MAX_REDIRECT_HOPS:
                        raise SecurityBlockedError(
                            f"Exceeded max redirect hops ({MAX_REDIRECT_HOPS}) starting from {url}",
                            status=status,
                        )
                    loc = resp_headers.get("location", "")
                    hop_ok, hop_reason, next_url, next_pinned = validate_redirect_hop(
                        initial_host,
                        current_url,
                        loc,
                        optout_path=self._optout_path,
                    )
                    if not hop_ok:
                        raise SecurityBlockedError(
                            f"Blocked redirect from {current_url}: {hop_reason}",
                            status=status,
                        )
                    redirects_used += 1
                    current_url = next_url
                    current_pinned = next_pinned
                    continue

                if status == 429 or (status == 503 and "retry-after" in resp_headers):
                    retry_after = parse_retry_after(resp_headers.get("retry-after"))
                    delay = retry_after if retry_after is not None else 0.5
                    rem_deadline = (deadline - self._clock()) if deadline is not None else MAX_429_SLEEP_BUDGET_SECS
                    if (
                        delay > MAX_RETRY_AFTER_SECS
                        or retry_429_count >= MAX_429_RETRIES
                        or slept_429_secs + delay > MAX_429_SLEEP_BUDGET_SECS
                        or delay >= rem_deadline
                    ):
                        raise RateLimitedError(
                            f"Rate limited by {cur_host} (HTTP {status})",
                            status=status,
                            retry_after=delay,
                        )
                    retry_429_count += 1
                    slept_429_secs += delay
                    self.rate_limiter.apply_backoff(cur_host, delay)
                    self._sleeper(delay)
                    continue

                if status == 403 and not accept_403:
                    raise WAFBlockedError(f"HTTP 403 / WAF blocked from {cur_host}", status=403)

                if status == 404 and accept_404:
                    return HttpResponse(
                        status=404,
                        headers=resp_headers,
                        set_cookies=set_cookies,
                        final_url=current_url,
                        body=b"",
                        compressed_bytes=0,
                        decompressed_bytes=0,
                    )

                raw_payload, comp_bytes, decomp_bytes = decompress_and_read_stream(
                    read_chunk,
                    content_encoding=resp_headers.get("content-encoding", ""),
                )

                if status == 403 and accept_403:
                    return HttpResponse(
                        status=403,
                        headers=resp_headers,
                        set_cookies=set_cookies,
                        final_url=current_url,
                        body=raw_payload,
                        compressed_bytes=comp_bytes,
                        decompressed_bytes=decomp_bytes,
                    )

                if status >= 400:
                    snippet = raw_payload[:200].decode("utf-8", errors="replace")
                    del raw_payload
                    raise HttpClientError(f"HTTP {status} from {cur_host}: {snippet}", status=status)

                return HttpResponse(
                    status=status,
                    headers=resp_headers,
                    set_cookies=set_cookies,
                    final_url=current_url,
                    body=raw_payload,
                    compressed_bytes=comp_bytes,
                    decompressed_bytes=decomp_bytes,
                )
            except (SecurityBlockedError, DnsResolutionError, PayloadTooLargeError, WAFBlockedError, RateLimitedError):
                raise
            except HttpClientError:
                raise
            except zlib.error as exc:
                raise HttpClientError(f"Decompression error from {cur_host}: {exc}", status=status) from exc
            except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException, UnicodeError) as exc:
                raise HttpClientError(f"Network error from {cur_host}: {exc}", status=0) from exc
            finally:
                try:
                    close_fn()
                except Exception:
                    pass
