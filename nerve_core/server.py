"""Stateless Streamable HTTP MCP 2025-11-25 server + loopback-only Web Console for Nerve v0.3.0."""

from __future__ import annotations

import datetime
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__
from .config import NerveConfig
from .console_ui import CONSOLE_HTML
from .jobs import JobManager, SyncProcessManager
from .tools import ToolDispatcher, build_server_instructions, get_tool_definitions, summarize_tool_args
from .workspace import WorkspaceRegistry

SUPPORTED_VERSIONS = {"2025-11-25", "2025-06-18", "2025-03-26"}
DEFAULT_VERSION = "2025-11-25"
PROXY_HEADERS = (
    "x-forwarded-for",
    "cf-connecting-ip",
    "x-real-ip",
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-proto",
)


class NerveServer:
    def __init__(self, config: NerveConfig) -> None:
        self.config = config
        self.registry = WorkspaceRegistry(config.workspaces, config.default_workspace)
        self.sync_mgr = SyncProcessManager()
        self.job_mgr = JobManager(os.path.join(config.runtime_dir, "jobs"))
        self.expected_path = f"/mcp/{config.secret_key}"
        self.start_time = time.time()
        self._log_lock = threading.Lock()
        self._telemetry: List[Dict[str, Any]] = []
        self._log_fh = None
        if config.log_file:
            os.makedirs(os.path.dirname(os.path.abspath(config.log_file)), exist_ok=True)
            self._log_fh = open(config.log_file, "a", encoding="utf-8")
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.dispatcher = ToolDispatcher(
            config,
            self.registry,
            self.sync_mgr,
            self.job_mgr,
            self.bound_port,
        )

    def bound_port(self) -> int:
        if self.httpd is not None:
            return int(self.httpd.server_address[1])
        return int(self.config.port)

    def log_event(self, entry: Dict[str, Any]) -> None:
        line = json.dumps(entry, ensure_ascii=False)
        with self._log_lock:
            self._telemetry.append(entry)
            if len(self._telemetry) > 120:
                self._telemetry = self._telemetry[-120:]
            if self._log_fh is not None:
                self._log_fh.write(line + "\n")
                self._log_fh.flush()
            print(line, flush=True)

    def handle_jsonrpc(self, msg: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
            }

        method = msg["method"]
        params = msg.get("params") or {}
        if "id" not in msg:
            return None
        req_id = msg.get("id")

        if method == "initialize":
            req_ver = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = req_ver if req_ver in SUPPORTED_VERSIONS else DEFAULT_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "nerve", "version": __version__},
                    "instructions": build_server_instructions(self.config, self.registry),
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": get_tool_definitions(self.config, self.registry)},
            }

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing or invalid tool name"},
                }
            res, err = self.dispatcher.call(params["name"], params.get("arguments", {}))
            if err is not None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": err[0], "message": err[1]},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": res}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _console_state(self) -> Dict[str, Any]:
        snaps = {name: ws.list_snapshots(limit=12) for name, ws in self.registry.workspaces.items()}
        with self._log_lock:
            tel = list(self._telemetry[-40:])
        return {
            "version": __version__,
            "protocol": DEFAULT_VERSION,
            "uptime_seconds": round(time.time() - self.start_time, 1),
            "shell_run": self.config.enable_shell,
            "tools": [t["name"] for t in get_tool_definitions(self.config, self.registry)],
            "workspaces": self.registry.summary_list(),
            "jobs": self.job_mgr.list_jobs(),
            "snapshots": snaps,
            "telemetry": tel,
        }

    def build_httpd(self) -> ThreadingHTTPServer:
        srv = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _is_direct_loopback(self) -> bool:
                client_ip = self.client_address[0] if self.client_address else ""
                if client_ip not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                    return False
                lower_hdrs = {k.lower() for k in self.headers.keys()}
                if any(h in lower_hdrs for h in PROXY_HEADERS):
                    return False
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr:
                    # Guard against DNS rebinding attacks
                    host_only = host_hdr.rsplit(":", 1)[0] if (":" in host_hdr and not host_hdr.endswith("]")) else host_hdr
                    if host_only not in ("127.0.0.1", "localhost", "[::1]"):
                        return False
                return True

            def _check_console_csrf(self, require_header: bool = False) -> bool:
                origin = (self.headers.get("Origin") or "").strip()
                if origin:
                    po = urlparse(origin)
                    if po.scheme != "http" or po.hostname not in ("127.0.0.1", "localhost", "::1"):
                        return False
                sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sfs and sfs not in ("same-origin", "none"):
                    return False
                if require_header and self.headers.get("X-Nerve-Console") != "1":
                    return False
                return True

            def _check_mcp_path(self, path: str) -> bool:
                return hmac.compare_digest(path.encode("utf-8"), srv.expected_path.encode("utf-8"))

            def _send_cors(self) -> None:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Accept, Authorization, MCP-Protocol-Version, Mcp-Session-Id",
                )

            def _send_json(self, status: int, obj: Any, extra: Optional[Dict[str, str]] = None, *, cors: bool = False) -> None:
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                if cors:
                    self._send_cors()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_html(self, status: int, html: str) -> None:
                body = html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_empty(self, status: int, extra: Optional[Dict[str, str]] = None, *, cors: bool = False) -> None:
                self.send_response(status)
                if cors:
                    self._send_cors()
                self.send_header("Content-Length", "0")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()

            def _read_json_body(self) -> Any:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                if length > 4 * 1024 * 1024:
                    raise ValueError("Payload too large")
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8", errors="replace"))

            def do_OPTIONS(self) -> None:
                path = urlparse(self.path).path
                if self._check_mcp_path(path):
                    self._send_empty(204, cors=True)
                    return
                self._send_empty(403)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                path = parsed.path

                if path in ("/", "/health", "/api/state", "/api/job-log", "/api/memory"):
                    if not self._is_direct_loopback():
                        self._send_empty(403)
                        return
                    if path == "/":
                        self._send_html(200, CONSOLE_HTML)
                        return
                    if path == "/health":
                        self._send_json(
                            200,
                            {
                                "status": "ok",
                                "name": "nerve",
                                "version": __version__,
                                "protocol": DEFAULT_VERSION,
                                "port": srv.bound_port(),
                                "workspaces": list(srv.registry.workspaces.keys()),
                                "tools": [t["name"] for t in get_tool_definitions(srv.config, srv.registry)],
                                "shell_run": srv.config.enable_shell,
                                "uptime_seconds": round(time.time() - srv.start_time, 2),
                            },
                        )
                        return
                    if path == "/api/state":
                        self._send_json(200, srv._console_state())
                        return
                    qs = parse_qs(parsed.query)
                    if path == "/api/job-log":
                        jid = (qs.get("job_id") or [""])[0]
                        try:
                            self._send_json(200, srv.job_mgr.get_status(jid, tail_lines=120))
                        except ValueError as exc:
                            self._send_json(404, {"error": str(exc)})
                        return
                    if path == "/api/memory":
                        ws_name = (qs.get("workspace") or [""])[0]
                        try:
                            ws = srv.registry.get(ws_name)
                            self._send_json(200, {"workspace": ws.name, "memory": ws.read_memory()})
                        except ValueError as exc:
                            self._send_json(404, {"error": str(exc)})
                        return

                if self._check_mcp_path(path):
                    self._send_empty(405, {"Allow": "POST, OPTIONS"})
                    return

                self._send_empty(404)

            def do_DELETE(self) -> None:
                path = urlparse(self.path).path
                if self._check_mcp_path(path):
                    self._send_empty(405, {"Allow": "POST, OPTIONS"})
                    return
                self._send_empty(404)

            def do_HEAD(self) -> None:
                path = urlparse(self.path).path
                if self._check_mcp_path(path):
                    self._send_empty(405, {"Allow": "POST, OPTIONS"})
                    return
                self._send_empty(404)

            def do_POST(self) -> None:
                path = urlparse(self.path).path

                if path in ("/abort", "/api/toggle-shell", "/api/ws-mode", "/api/job-stop", "/api/snapshot-restore", "/api/memory"):
                    if not self._is_direct_loopback():
                        self._send_empty(403)
                        return
                    if not self._check_console_csrf(require_header=path.startswith("/api/")):
                        self._send_empty(403)
                        return
                    if path == "/abort":
                        k_sync = srv.sync_mgr.abort_all()
                        k_jobs = srv.job_mgr.stop_all()
                        srv.log_event(
                            {
                                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                "event": "abort",
                                "aborted_sync": k_sync,
                                "aborted_jobs": k_jobs,
                                "status": 200,
                            }
                        )
                        self._send_json(200, {"aborted_sync": k_sync, "aborted_jobs": k_jobs})
                        return
                    try:
                        body = self._read_json_body()
                    except Exception as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if path == "/api/toggle-shell":
                        srv.config.enable_shell = bool(body.get("enable", False))
                        srv.log_event(
                            {
                                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                "event": "toggle_shell",
                                "shell_run": srv.config.enable_shell,
                                "status": 200,
                            }
                        )
                        self._send_json(200, {"shell_run": srv.config.enable_shell})
                        return
                    if path == "/api/ws-mode":
                        try:
                            res = srv.registry.set_mode(str(body.get("workspace", "")), str(body.get("mode", "")))
                            srv.log_event(
                                {
                                    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                    "event": "ws_mode",
                                    **res,
                                    "status": 200,
                                }
                            )
                            self._send_json(200, res)
                        except ValueError as exc:
                            self._send_json(400, {"error": str(exc)})
                        return
                    if path == "/api/memory":
                        try:
                            ws = srv.registry.get(body.get("workspace"))
                            res = ws.write_memory("replace", str(body.get("content", "")))
                            self._send_json(200, res)
                        except Exception as exc:
                            self._send_json(400, {"error": str(exc)})
                        return
                    if path == "/api/job-stop":
                        try:
                            self._send_json(200, srv.job_mgr.stop(str(body.get("job_id", ""))))
                        except ValueError as exc:
                            self._send_json(404, {"error": str(exc)})
                        return
                    if path == "/api/snapshot-restore":
                        try:
                            ws = srv.registry.get(body.get("workspace"))
                            res = ws.restore_snapshot(body.get("snapshot_id"))
                            srv.registry.record_ledger(ws.name, "console_restore", {"snapshot_id": res["snapshot_id"]})
                            self._send_json(200, res)
                        except Exception as exc:
                            self._send_json(400, {"error": str(exc)})
                        return

                if not self._check_mcp_path(path):
                    self._send_empty(404)
                    return

                try:
                    payload = self._read_json_body()
                except json.JSONDecodeError as exc:
                    self._send_json(
                        400,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                        cors=True,
                    )
                    return
                except ValueError as exc:
                    self._send_json(413, {"error": str(exc)}, cors=True)
                    return

                t0 = time.monotonic()
                ua = self.headers.get("User-Agent", "")
                req_proto = self.headers.get("MCP-Protocol-Version", "")

                if isinstance(payload, list):
                    responses = []
                    for item in payload:
                        r = srv.handle_jsonrpc(item)
                        if r is not None:
                            responses.append(r)
                    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
                    srv.log_event(
                        {
                            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "path": "/mcp/<redacted>",
                            "ua": ua,
                            "batch_size": len(payload),
                            "status": 202 if not responses else 200,
                            "elapsed_ms": elapsed_ms,
                        }
                    )
                    if not responses:
                        self._send_empty(202, cors=True)
                        return
                    self._send_json(200, responses, {"MCP-Protocol-Version": DEFAULT_VERSION}, cors=True)
                    return

                method = payload.get("method") if isinstance(payload, dict) else None
                tool_name = (
                    payload.get("params", {}).get("name")
                    if method == "tools/call" and isinstance(payload.get("params"), dict)
                    else None
                )
                tool_args_summary = (
                    summarize_tool_args(tool_name, payload.get("params", {}).get("arguments"))
                    if tool_name
                    else None
                )
                resp = srv.handle_jsonrpc(payload)
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

                is_err = False
                resp_bytes = 0
                if resp is not None:
                    resp_bytes = len(json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                    if "error" in resp:
                        is_err = True
                    elif isinstance(resp.get("result"), dict) and resp["result"].get("isError"):
                        is_err = True

                log_rec: Dict[str, Any] = {
                    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "path": "/mcp/<redacted>",
                    "ua": ua,
                    "method": method,
                    "tool": tool_name,
                    "status": 202 if resp is None else 200,
                    "is_error": is_err,
                    "resp_bytes": resp_bytes,
                    "elapsed_ms": elapsed_ms,
                }
                if tool_args_summary:
                    log_rec["args"] = tool_args_summary
                srv.log_event(log_rec)

                if resp is None:
                    self._send_empty(202, cors=True)
                    return

                proto_ver = DEFAULT_VERSION
                if isinstance(resp.get("result"), dict) and "protocolVersion" in resp["result"]:
                    proto_ver = resp["result"]["protocolVersion"]
                elif req_proto in SUPPORTED_VERSIONS:
                    proto_ver = req_proto

                self._send_json(200, resp, {"MCP-Protocol-Version": proto_ver}, cors=True)

        class ReusableThreadingHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True

        self.httpd = ReusableThreadingHTTPServer((self.config.host, self.config.port), Handler)
        return self.httpd

    def serve_forever(self) -> None:
        httpd = self.build_httpd()
        self.log_event(
            {
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "event": "startup",
                "name": "nerve",
                "version": __version__,
                "host": self.config.host,
                "port": httpd.server_address[1],
                "workspaces": list(self.registry.workspaces.keys()),
                "shell_run_enabled": self.config.enable_shell,
                "status": 200,
            }
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.sync_mgr.abort_all()
            self.job_mgr.stop_all()
            httpd.server_close()
            if self._log_fh is not None:
                self._log_fh.close()
