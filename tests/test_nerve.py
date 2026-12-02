"""Comprehensive automated test suite for Nerve v0.3.0."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from nerve_core.config import CommandPreset, NerveConfig, WorkspaceSpec, load_nerve_config
from nerve_core.server import NerveServer


def http_req(url: str, method: str = "GET", body: object = None, headers: dict = None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
        hdrs.setdefault("Accept", "application/json, text/event-stream")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8"), dict(exc.headers)


class TestNerveV3(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nerve-v3-test-")
        self.ws_rw = os.path.join(self.tmpdir, "api")
        self.ws_ro = os.path.join(self.tmpdir, "docs")
        self.outside = os.path.join(self.tmpdir, "outside")
        self.runtime = os.path.join(self.tmpdir, "runtime")
        os.makedirs(self.ws_rw)
        os.makedirs(self.ws_ro)
        os.makedirs(self.outside)

        with open(os.path.join(self.ws_rw, "app.py"), "w", encoding="utf-8") as f:
            f.write(
                "class Greeter:\n"
                "    def hello(self, name: str) -> str:\n"
                "        return f'Hello, {name}!'\n\n"
                "    def bye(self) -> str:\n"
                "        return 'bye'\n\n"
                "def main():\n"
                "    print(Greeter().hello('world'))\n"
            )
        with open(os.path.join(self.ws_rw, "big.py"), "w", encoding="utf-8") as f:
            lines = ["# big file\n"] + [f"x_{i} = {i}\n" for i in range(1, 270)] + ["def tail_fn():\n    return 42\n"]
            f.writelines(lines)
        with open(os.path.join(self.ws_rw, "server.go"), "w", encoding="utf-8") as f:
            f.write("package main\n\ntype Server struct {\n\tPort int\n}\n\nfunc (s *Server) Start() error {\n\treturn nil\n}\n")
        with open(os.path.join(self.ws_rw, "Makefile"), "w", encoding="utf-8") as f:
            f.write("build:\n\techo build\ntest:\n\techo test\n")
        with open(os.path.join(self.ws_ro, "guide.md"), "w", encoding="utf-8") as f:
            f.write("# Architecture\nRead-only docs.\n")
        with open(os.path.join(self.outside, "secret.txt"), "w", encoding="utf-8") as f:
            f.write("OUTSIDE_SECRET\n")
        os.symlink(os.path.join(self.outside, "secret.txt"), os.path.join(self.ws_rw, "escape.txt"))

        subprocess.run(["git", "init", "-q"], cwd=self.ws_rw, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=self.ws_rw, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.ws_rw, check=True)
        subprocess.run(["git", "add", "app.py", "big.py", "server.go", "Makefile"], cwd=self.ws_rw, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=self.ws_rw, check=True)

        self.secret = "N" * 43
        self.presets = {
            "python_compileall": CommandPreset("python_compileall", ["python3", "-m", "compileall", "-q", "."], timeout_s=15),
            "bg_ticker": CommandPreset(
                "bg_ticker",
                ["python3", "-c", "import time\nfor i in range(1, 20):\n print(f'tick-{i}', flush=True)\n time.sleep(0.15)"],
                timeout_s=30,
            ),
        }
        self._servers = []
        self._dummy_httpds = []

    def tearDown(self) -> None:
        for h in self._dummy_httpds:
            h.shutdown()
            h.server_close()
        for srv in self._servers:
            srv.sync_mgr.abort_all()
            srv.job_mgr.stop_all()
            if srv.httpd:
                srv.httpd.shutdown()
                srv.httpd.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _start(self, enable_shell: bool = False):
        cfg = NerveConfig(
            workspaces={
                "api": WorkspaceSpec("api", self.ws_rw, mode="rw", description="Writable API"),
                "docs": WorkspaceSpec("docs", self.ws_ro, mode="ro", description="Read-only docs"),
            },
            default_workspace="api",
            presets=self.presets,
            host="127.0.0.1",
            port=0,
            secret_key=self.secret,
            enable_shell=enable_shell,
            runtime_dir=self.runtime,
            log_file=os.path.join(self.runtime, "req.log"),
        )
        srv = NerveServer(cfg)
        httpd = srv.build_httpd()
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self._servers.append(srv)
        return srv, f"http://127.0.0.1:{port}", f"http://127.0.0.1:{port}/mcp/{self.secret}"

    def _call(self, mcp_url: str, name: str, arguments: dict):
        code, body, _ = http_req(
            mcp_url,
            method="POST",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        )
        self.assertEqual(code, 200)
        return json.loads(body)

    def test_config_refuses_inside_workspace(self) -> None:
        bad_cfg = os.path.join(self.ws_rw, "nerve.json")
        with open(bad_cfg, "w", encoding="utf-8") as f:
            json.dump({"workspaces": {"api": {"root": self.ws_rw, "mode": "rw"}}}, f)
        with self.assertRaises(ValueError):
            load_nerve_config(config_path=bad_cfg)

    def test_ws_inspect_manifest_ro_rw_and_memory(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        ov = json.loads(self._call(mcp_url, "ws_inspect", {})["result"]["content"][0]["text"])
        self.assertEqual({w["name"]: w["mode"] for w in ov["registered_workspaces"]}, {"api": "rw", "docs": "ro"})
        self.assertIn("make:build", ov["project_manifest"]["scripts"])
        self.assertIn("Makefile", ov["project_manifest"]["manifests"])

        # ro workspace refuses write & memory mutation
        denied = self._call(mcp_url, "file_apply", {"workspace": "docs", "edits": [{"path": "x.md", "create": True, "content": "no"}]})["result"]
        self.assertTrue(denied["isError"])
        self.assertIn("read-only", denied["content"][0]["text"])

        # rw memory persists into .nerve/memory.md and ws_inspect
        ok_mem = self._call(mcp_url, "ws_memory", {"workspace": "api", "action": "append", "content": "TODO: ship v0.3"})["result"]
        self.assertFalse(ok_mem["isError"])
        self.assertTrue(os.path.isfile(os.path.join(self.ws_rw, ".nerve", "memory.md")))
        ov2 = json.loads(self._call(mcp_url, "ws_inspect", {"workspace": "api"})["result"]["content"][0]["text"])
        self.assertIn("TODO: ship v0.3", ov2["persistent_memory"])

    def test_file_read_smart_symbol_and_vcs_inspect(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        res = self._call(
            mcp_url,
            "file_read",
            {
                "targets": [
                    {"path": "app.py", "symbol": "Greeter.hello"},
                    {"path": "server.go", "symbol": "Start"},
                    {"path": "big.py"},
                    {"path": "escape.txt"},
                    {"path": "../outside/secret.txt"},
                ]
            },
        )["result"]
        txt = res["content"][0]["text"]
        self.assertIn("symbol=Greeter.hello", txt)
        self.assertNotIn("return 'bye'", txt)
        self.assertIn("symbol=Start", txt)
        self.assertIn("SMART PREVIEW api:big.py", txt)
        self.assertIn("tail_fn", txt)
        self.assertNotIn("OUTSIDE_SECRET", txt)

        # vcs_inspect: log, blame, show
        log_res = json.loads(self._call(mcp_url, "vcs_inspect", {"action": "log", "limit": 5})["result"]["content"][0]["text"])
        self.assertTrue(any("initial commit" in c for c in log_res["commits"]))
        blame_res = json.loads(
            self._call(mcp_url, "vcs_inspect", {"action": "blame", "path": "app.py", "start_line": 1, "end_line": 4})["result"]["content"][0]["text"]
        )
        self.assertIn("class Greeter:", blame_res["output"])
        show_res = json.loads(self._call(mcp_url, "vcs_inspect", {"action": "show", "ref": "HEAD"})["result"]["content"][0]["text"])
        self.assertIn("initial commit", show_res["output"])

    def test_file_apply_dry_run_and_snapshot_manage(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        # dry_run returns diff without touching disk
        dr = json.loads(
            self._call(
                mcp_url,
                "file_apply",
                {"dry_run": True, "edits": [{"path": "app.py", "old_str": "world", "new_str": "preview"}]},
            )["result"]["content"][0]["text"]
        )
        self.assertTrue(dr["dry_run"])
        self.assertIn("+    print(Greeter().hello('preview'))", dr["diffs"]["app.py"])
        with open(os.path.join(self.ws_rw, "app.py"), "r", encoding="utf-8") as f:
            self.assertIn("world", f.read())

        # Real apply with verify="auto"
        ap = json.loads(
            self._call(
                mcp_url,
                "file_apply",
                {
                    "summary": "switch greeting",
                    "verify": "auto",
                    "edits": [
                        {"path": "app.py", "old_str": "world", "new_str": "nerve"},
                        {"path": "fresh.txt", "create": True, "content": "hi\n"},
                    ],
                },
            )["result"]["content"][0]["text"]
        )
        self.assertEqual(ap["verify"]["preset"], "python_compileall")
        self.assertEqual(ap["verify"]["exit_code"], 0)
        sid = ap["snapshot_id"]

        # snapshot_manage diff & restore & prune
        sd = json.loads(self._call(mcp_url, "snapshot_manage", {"action": "diff", "snapshot_id": sid})["result"]["content"][0]["text"])
        self.assertIn("+    print(Greeter().hello('nerve'))", sd["diffs_against_current"]["app.py"])

        sr = json.loads(self._call(mcp_url, "snapshot_manage", {"action": "restore", "snapshot_id": sid})["result"]["content"][0]["text"])
        self.assertIn("app.py", sr["restored_files"])
        self.assertIn("fresh.txt", sr["removed_created_files"])
        self.assertFalse(os.path.exists(os.path.join(self.ws_rw, "fresh.txt")))

    def test_job_control_and_local_probe_security(self) -> None:
        srv, _, mcp_url = self._start(enable_shell=False)

        # Start dummy local HTTP server on ephemeral port to verify local_probe
        class DummyHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                body = b'{"ok":true,"path":"' + self.path.encode() + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        dummy = HTTPServer(("127.0.0.1", 0), DummyHandler)
        dummy_port = dummy.server_address[1]
        threading.Thread(target=dummy.serve_forever, daemon=True).start()
        self._dummy_httpds.append(dummy)

        # local_probe succeeds against dummy dev server (both TCP & HTTP)
        tcp_r = json.loads(self._call(mcp_url, "local_probe", {"mode": "tcp", "port": dummy_port})["result"]["content"][0]["text"])
        self.assertTrue(tcp_r["reachable"])
        http_r = json.loads(self._call(mcp_url, "local_probe", {"mode": "http", "port": dummy_port, "path": "/ping"})["result"]["content"][0]["text"])
        self.assertEqual(http_r["status"], 200)
        self.assertIn("/ping", http_r["body"])

        # local_probe MUST block probing Nerve's own control port!
        blocked = self._call(mcp_url, "local_probe", {"mode": "http", "port": srv.bound_port(), "path": "/health"})["result"]
        self.assertTrue(blocked["isError"])
        self.assertIn("forbidden", blocked["content"][0]["text"])

        # job_control start -> incremental status -> stop
        started = json.loads(self._call(mcp_url, "job_control", {"action": "start", "preset": "bg_ticker"})["result"]["content"][0]["text"])
        jid = started["job_id"]
        time.sleep(0.45)
        st1 = json.loads(self._call(mcp_url, "job_control", {"action": "status", "job_id": jid, "offset_bytes": 0})["result"]["content"][0]["text"])
        self.assertIn("tick-1", st1["output"])
        st_stop = json.loads(self._call(mcp_url, "job_control", {"action": "stop", "job_id": jid})["result"]["content"][0]["text"])
        self.assertEqual(st_stop["status"], "killed")

    def test_console_security_live_ws_mode_and_shell_toggle(self) -> None:
        _, base, mcp_url = self._start(enable_shell=False)

        # Direct loopback console works and emits NO wildcard CORS header
        code, html, hdrs = http_req(f"{base}/")
        self.assertEqual(code, 200)
        self.assertIn("Nerve", html)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        code, _, api_hdrs = http_req(f"{base}/api/state")
        self.assertEqual(code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", api_hdrs)

        # Proxied requests, DNS rebinding Host, and cross-site CSRF get 403
        for path, method in [("/", "GET"), ("/health", "GET"), ("/api/state", "GET"), ("/abort", "POST")]:
            c, _, _ = http_req(f"{base}{path}", method=method, headers={"X-Forwarded-For": "1.1.1.1"})
            self.assertEqual(c, 403)
        c_rebind, _, _ = http_req(f"{base}/api/state", headers={"Host": "evil.example.com"})
        self.assertEqual(c_rebind, 403)
        c_no_hdr, _, _ = http_req(f"{base}/api/toggle-shell", method="POST", body={"enable": True})
        self.assertEqual(c_no_hdr, 403)
        c_csrf, _, _ = http_req(
            f"{base}/api/toggle-shell",
            method="POST",
            body={"enable": True},
            headers={"X-Nerve-Console": "1", "Origin": "https://evil.example.com"},
        )
        self.assertEqual(c_csrf, 403)
        c_sfs, _, _ = http_req(
            f"{base}/abort",
            method="POST",
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(c_sfs, 403)

        # Symlink pointing to .git must be rejected even on create=true
        os.symlink(os.path.join(self.ws_rw, ".git"), os.path.join(self.ws_rw, "git_link"))
        git_esc = self._call(
            mcp_url,
            "file_apply",
            {"edits": [{"path": "git_link/hooks/evil", "create": True, "content": "#!/bin/sh\n"}]},
        )["result"]
        self.assertTrue(git_esc["isError"])
        self.assertIn("restricted directory", git_esc["content"][0]["text"])

        console_hdr = {"X-Nerve-Console": "1"}
        # Toggle workspace 'api' to ro live -> file_apply rejected
        c, _, _ = http_req(f"{base}/api/ws-mode", method="POST", body={"workspace": "api", "mode": "ro"}, headers=console_hdr)
        self.assertEqual(c, 200)
        ro_err = self._call(mcp_url, "file_apply", {"edits": [{"path": "z.txt", "create": True, "content": "x"}]})["result"]
        self.assertTrue(ro_err["isError"])
        http_req(f"{base}/api/ws-mode", method="POST", body={"workspace": "api", "mode": "rw"}, headers=console_hdr)

        # Toggle shell_run ON live
        self.assertEqual(self._call(mcp_url, "shell_run", {"command": "echo hi"})["error"]["code"], -32601)
        http_req(f"{base}/api/toggle-shell", method="POST", body={"enable": True}, headers=console_hdr)
        ok_sh = json.loads(self._call(mcp_url, "shell_run", {"command": "echo nerve-v3"})["result"]["content"][0]["text"])
        self.assertEqual(ok_sh["exit_code"], 0)
        self.assertIn("nerve-v3", ok_sh["stdout"])


if __name__ == "__main__":
    unittest.main()
