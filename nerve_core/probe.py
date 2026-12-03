"""Strictly loopback-only (127.0.0.1) TCP/HTTP probe for verifying local Linux dev servers safely."""

from __future__ import annotations

import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional
from urllib.parse import urlparse

ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
MAX_RESPONSE_BYTES = 32 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _check_port(port: int, blocked_port: int, allowed_ports: Optional[frozenset]) -> None:
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    if port == blocked_port:
        raise ValueError(f"Security refusal: probing Nerve's own control port ({blocked_port}) is forbidden.")
    if allowed_ports and port not in allowed_ports:
        raise ValueError(
            f"Port {port} is not in the probe allowlist {sorted(allowed_ports)}. "
            "Add it via --probe-port or probe_ports in nerve.json."
        )


def probe_loopback(
    *,
    mode: str,
    port: int,
    blocked_port: int,
    allowed_ports: Optional[frozenset] = None,
    path: str = "/",
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    timeout_s: float = 5.0,
) -> Dict[str, Any]:
    _check_port(port, blocked_port, allowed_ports)
    timeout = min(max(float(timeout_s), 0.5), 15.0)

    if mode == "tcp":
        t0 = time.monotonic()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(("127.0.0.1", port))
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {"mode": "tcp", "host": "127.0.0.1", "port": port, "reachable": True, "latency_ms": elapsed_ms}
        except OSError as exc:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                "mode": "tcp",
                "host": "127.0.0.1",
                "port": port,
                "reachable": False,
                "latency_ms": elapsed_ms,
                "error": str(exc),
            }
        finally:
            sock.close()

    if mode == "http":
        m = str(method or "GET").upper()
        if m not in ALLOWED_HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method '{m}'. Allowed: {sorted(ALLOWED_HTTP_METHODS)}")
        clean_path = str(path or "/")
        if not clean_path.startswith("/") or any(c in clean_path for c in ("\r", "\n", " ")):
            raise ValueError("path must start with '/' and contain no whitespace or CRLF")

        url = f"http://127.0.0.1:{port}{clean_path}"
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port != port:
            raise ValueError("Security refusal: probe URL must resolve strictly to http://127.0.0.1:<port>")
        req_headers = {"User-Agent": "Nerve-LocalProbe/0.5"}
        if isinstance(headers, dict):
            for k, v in headers.items():
                if not (isinstance(k, str) and isinstance(v, str)):
                    continue
                if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                    raise ValueError("CRLF is not allowed in probe header names or values")
                if k.lower() == "host":
                    raise ValueError("Overriding the Host header is not allowed; the probe targets 127.0.0.1 only.")
                req_headers[k] = v
        data = body.encode("utf-8") if isinstance(body, str) else None
        if data is not None and not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json; charset=utf-8"

        opener = urllib.request.build_opener(_NoRedirectHandler())
        req = urllib.request.Request(url, data=data, headers=req_headers, method=m)
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                truncated = len(raw) > MAX_RESPONSE_BYTES
                return {
                    "mode": "http",
                    "url": url,
                    "method": m,
                    "status": resp.status,
                    "latency_ms": elapsed_ms,
                    "headers": dict(resp.headers),
                    "body": raw[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace"),
                    "truncated": truncated,
                }
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_RESPONSE_BYTES + 1) if exc.fp else b""
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                "mode": "http",
                "url": url,
                "method": m,
                "status": exc.code,
                "latency_ms": elapsed_ms,
                "headers": dict(exc.headers),
                "body": raw[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace"),
                "truncated": len(raw) > MAX_RESPONSE_BYTES,
            }
        except OSError as exc:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                "mode": "http",
                "url": url,
                "method": m,
                "status": None,
                "latency_ms": elapsed_ms,
                "error": str(exc),
            }

    raise ValueError("mode must be 'tcp' or 'http'")
