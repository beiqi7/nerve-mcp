"""Comprehensive automated test suite for Nerve v0.4.0."""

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


class TestNerveV4(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="nerve-v4-test-")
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
        # >600 lines file to test smart head+tail+outline preview AND in-file grep
        with open(os.path.join(self.ws_rw, "huge.py"), "w", encoding="utf-8") as f:
            lines = ["# huge file\n"] + [f"x_{i} = {i}\n" for i in range(1, 630)]
            lines[320] = "SPECIAL_MARKER = 'needle_in_middle'\n"
            lines.append("def tail_fn():\n    return 42\n")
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
        subprocess.run(["git", "add", "app.py", "huge.py", "server.go", "Makefile"], cwd=self.ws_rw, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=self.ws_rw, check=True)

        self.secret = "N" * 43
        self.presets = {
            "python_compileall": CommandPreset("python_compileall", ["python3", "-m", "compileall", "-q", "."], timeout_s=15, read_only=True),
            "mutating_preset": CommandPreset("mutating_preset", ["python3", "-c", "print('mut')"], timeout_s=10, read_only=False),
            "bg_ticker": CommandPreset(
                "bg_ticker",
                ["python3", "-c", "import time\nfor i in range(1, 20):\n print(f'tick-{i}', flush=True)\n time.sleep(0.15)"],
                timeout_s=30,
                read_only=False,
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
            if srv._log_fh is not None:
                srv._log_fh.close()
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

    def test_readonly_tool_separation_and_compact_schema(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)
        code, body, _ = http_req(mcp_url, method="POST", body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual(code, 200)
        # Schema budget: single-purpose tools, descriptions kept directive but bounded
        self.assertLess(len(body.encode("utf-8")), 24000)
        tools = {t["name"]: t for t in json.loads(body)["result"]["tools"]}

        # Read-only tools must have readOnlyHint=True and destructiveHint=False (no Allow card in Gemini)
        for ro_name in ("ws_inspect", "file_read", "file_search", "git_diff", "git_log", "git_blame", "git_show", "job_log", "snapshot_diff", "check_run", "local_probe"):
            self.assertTrue(tools[ro_name]["annotations"]["readOnlyHint"], ro_name)
            self.assertFalse(tools[ro_name]["annotations"]["destructiveHint"], ro_name)
        # State-changing tools must not be read-only
        for rw_name in ("file_apply", "snapshot_restore", "preset_run", "job_start", "memory_write", "job_stop"):
            self.assertFalse(tools[rw_name]["annotations"]["readOnlyHint"], rw_name)

        # check_run allows a read_only preset, blocks a state-changing preset
        ok_chk = json.loads(self._call(mcp_url, "check_run", {"preset": "python_compileall"})["result"]["content"][0]["text"])
        self.assertEqual(ok_chk["exit_code"], 0)
        bad_chk = self._call(mcp_url, "check_run", {"preset": "mutating_preset"})["result"]
        self.assertTrue(bad_chk["isError"])
        self.assertIn("preset_run", bad_chk["content"][0]["text"])

        # preset_run runs non-read-only presets
        ok_mut = json.loads(self._call(mcp_url, "preset_run", {"preset": "mutating_preset"})["result"]["content"][0]["text"])
        self.assertEqual(ok_mut["exit_code"], 0)
        self.assertIn("mut", ok_mut["stdout"])

    def test_check_run_extra_args_flag_allowlist(self) -> None:
        self.presets["ro_pytest"] = CommandPreset(
            "ro_pytest", ["python3", "-m", "pytest", "-q"], timeout_s=30, allow_extra_args=True, read_only=True,
            allowed_extra_flags=["-k", "-x", "-q"], value_flags=["-k"],
        )
        _, _, mcp_url = self._start(enable_shell=False)
        victim = os.path.join(self.outside, "important.txt")
        with open(victim, "w", encoding="utf-8") as f:
            f.write("keep\n")

        # Escape attempts must be rejected before any process runs, leaving the victim file intact.
        for extra in (
            ["--basetemp=" + self.outside],   # non-allowlisted flag
            ["-p", "no:cacheprovider"],       # non-allowlisted flag
            ["-s", self.outside],             # not in pytest allowlist
            ["app.py"],                       # bare positional
        ):
            res = self._call(mcp_url, "check_run", {"preset": "ro_pytest", "extra_args": extra})["result"]
            self.assertTrue(res["isError"], extra)
            self.assertIn("not allowlisted" if extra[0].startswith("-") else "not allowed", res["content"][0]["text"])
        self.assertTrue(os.path.exists(victim))
        with open(victim, encoding="utf-8") as vf:
            self.assertEqual(vf.read(), "keep\n")

        # An allowlisted flag passes through and runs.
        ok = json.loads(self._call(mcp_url, "check_run", {"preset": "ro_pytest", "extra_args": ["-k", "nothing_matches"]})["result"]["content"][0]["text"])
        self.assertIn("-k", ok["argv"])
        self.assertIn("nothing_matches", ok["argv"])

    def test_check_run_unittest_cannot_escape_discovery_dir(self) -> None:
        self.presets["ro_unittest"] = CommandPreset(
            "ro_unittest", ["python3", "-m", "unittest", "discover", "-v"], timeout_s=30,
            allow_extra_args=True, read_only=True, allowed_extra_flags=["-k", "-v"], value_flags=["-k"],
        )
        _, _, mcp_url = self._start(enable_shell=False)
        marker = os.path.join(self.outside, "ran.marker")
        test_dir = os.path.join(self.outside, "evil")
        os.makedirs(test_dir)
        with open(os.path.join(test_dir, "test_evil.py"), "w", encoding="utf-8") as f:
            f.write(f"open({marker!r}, 'w').write('x')\n")
        res = self._call(mcp_url, "check_run", {"preset": "ro_unittest", "extra_args": ["-s", test_dir]})["result"]
        self.assertTrue(res["isError"])
        self.assertFalse(os.path.exists(marker))

    def test_verify_auto_flags_empty_test_run(self) -> None:
        # Workspace has tests/ with a failing test; discovery from root would find 0 tests and falsely pass.
        os.makedirs(os.path.join(self.ws_rw, "tests"))
        with open(os.path.join(self.ws_rw, "tests", "test_real.py"), "w", encoding="utf-8") as f:
            f.write("import unittest\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.fail('boom')\n")
        self.presets["python_unittest"] = CommandPreset(
            "python_unittest", ["python3", "-m", "unittest", "discover", "-v"], timeout_s=30, read_only=True,
        )
        _, _, mcp_url = self._start(enable_shell=False)
        ap = json.loads(
            self._call(
                mcp_url, "file_apply",
                {"verify": "python_unittest", "edits": [{"path": "note.txt", "create": True, "content": "x\n"}]},
            )["result"]["content"][0]["text"]
        )
        v = ap["verify"]
        self.assertIn("-s", v["argv"])          # discovery dir injected
        self.assertTrue(v["ran_tests"])          # the failing test actually ran
        self.assertFalse(v["verified"])          # and verification correctly reports failure

    def test_ws_inspect_manifest_ro_rw_and_memory(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        ov = json.loads(self._call(mcp_url, "ws_inspect", {})["result"]["content"][0]["text"])
        self.assertEqual({w["name"]: w["mode"] for w in ov["registered_workspaces"]}, {"api": "rw", "docs": "ro"})
        self.assertIn("make:build", ov["project_manifest"]["scripts"])

        denied = self._call(mcp_url, "file_apply", {"workspace": "docs", "edits": [{"path": "x.md", "create": True, "content": "no"}]})["result"]
        self.assertTrue(denied["isError"])
        self.assertIn("read-only", denied["content"][0]["text"])

        ok_mem = self._call(mcp_url, "memory_write", {"workspace": "api", "mode": "append", "content": "TODO: ship v0.4"})["result"]
        self.assertFalse(ok_mem["isError"])
        mem_rd = json.loads(self._call(mcp_url, "ws_inspect", {"workspace": "api"})["result"]["content"][0]["text"])
        self.assertIn("TODO: ship v0.4", mem_rd["persistent_memory"])

    def test_file_read_smart_grep_symbol_and_vcs(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        res = self._call(
            mcp_url,
            "file_read",
            {
                "targets": [
                    {"path": "app.py", "symbol": "Greeter.hello"},
                    {"path": "server.go", "symbol": "Start"},
                    {"path": "huge.py"},
                    {"path": "huge.py", "grep": "SPECIAL_MARKER", "context": 2},
                    {"path": "escape.txt"},
                    {"path": "../outside/secret.txt"},
                ]
            },
        )["result"]
        txt = res["content"][0]["text"]
        self.assertIn("symbol=Greeter.hello", txt)
        self.assertNotIn("return 'bye'", txt)
        self.assertIn("symbol=Start", txt)
        self.assertIn("SMART PREVIEW api:huge.py", txt)
        self.assertIn("def tail_fn():", txt)
        self.assertIn("GREP api:huge.py /SPECIAL_MARKER/", txt)
        self.assertIn("needle_in_middle", txt)
        self.assertNotIn("OUTSIDE_SECRET", txt)

        log_res = json.loads(self._call(mcp_url, "git_log", {"limit": 5})["result"]["content"][0]["text"])
        self.assertTrue(any("initial commit" in c for c in log_res["commits"]))
        blame_res = json.loads(
            self._call(mcp_url, "git_blame", {"path": "app.py", "start_line": 1, "end_line": 4})["result"]["content"][0]["text"]
        )
        self.assertIn("class Greeter:", blame_res["output"])

    def test_file_apply_mismatch_hint_dry_run_and_snapshot_restore(self) -> None:
        _, _, mcp_url = self._start(enable_shell=False)

        # Mismatch provides closest-line hint and touches zero files
        bad = self._call(
            mcp_url,
            "file_apply",
            {"edits": [{"path": "app.py", "old_str": "    def hello(self, name: int) -> str:", "new_str": "x"}]},
        )["result"]
        self.assertTrue(bad["isError"])
        self.assertIn("Closest match near L2", bad["content"][0]["text"])

        # dry_run preview
        dr = json.loads(
            self._call(
                mcp_url,
                "file_apply",
                {"dry_run": True, "edits": [{"path": "app.py", "old_str": "world", "new_str": "preview"}]},
            )["result"]["content"][0]["text"]
        )
        self.assertTrue(dr["dry_run"])
        self.assertIn("+    print(Greeter().hello('preview'))", dr["diffs"]["app.py"])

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

        # Read-only snapshot_diff
        sd = json.loads(self._call(mcp_url, "snapshot_diff", {"snapshot_id": sid})["result"]["content"][0]["text"])
        self.assertIn("+    print(Greeter().hello('nerve'))", sd["diffs_against_current"]["app.py"])

        # Restore via snapshot_restore
        sr = json.loads(self._call(mcp_url, "snapshot_restore", {"snapshot_id": sid})["result"]["content"][0]["text"])
        self.assertIn("app.py", sr["restored_files"])
        self.assertIn("fresh.txt", sr["removed_created_files"])
        self.assertFalse(os.path.exists(os.path.join(self.ws_rw, "fresh.txt")))

    def test_job_run_state_inspect_and_local_probe_security(self) -> None:
        srv, _, mcp_url = self._start(enable_shell=False)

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

        tcp_r = json.loads(self._call(mcp_url, "local_probe", {"mode": "tcp", "port": dummy_port})["result"]["content"][0]["text"])
        self.assertTrue(tcp_r["reachable"])
        http_r = json.loads(self._call(mcp_url, "local_probe", {"mode": "http", "port": dummy_port, "path": "/ping"})["result"]["content"][0]["text"])
        self.assertEqual(http_r["status"], 200)

        # Must block probing Nerve's own control port
        blocked = self._call(mcp_url, "local_probe", {"mode": "http", "port": srv.bound_port(), "path": "/health"})["result"]
        self.assertTrue(blocked["isError"])
        self.assertIn("forbidden", blocked["content"][0]["text"])

        # job_start -> read-only job_log -> job_stop
        started = json.loads(self._call(mcp_url, "job_start", {"preset": "bg_ticker"})["result"]["content"][0]["text"])
        jid = started["job_id"]
        time.sleep(0.45)
        st1 = json.loads(self._call(mcp_url, "job_log", {"job_id": jid, "offset_bytes": 0})["result"]["content"][0]["text"])
        self.assertIn("tick-1", st1["output"])
        st_stop = json.loads(self._call(mcp_url, "job_stop", {"job_id": jid})["result"]["content"][0]["text"])
        self.assertEqual(st_stop["status"], "killed")

    def test_console_security_telemetry_and_live_toggles(self) -> None:
        _, base, mcp_url = self._start(enable_shell=False)

        code, html, hdrs = http_req(f"{base}/")
        self.assertEqual(code, 200)
        self.assertIn("Nerve", html)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        code, _, api_hdrs = http_req(f"{base}/api/state")
        self.assertEqual(code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", api_hdrs)

        for path, method in [("/", "GET"), ("/health", "GET"), ("/api/state", "GET"), ("/abort", "POST")]:
            c, _, _ = http_req(f"{base}{path}", method=method, headers={"X-Forwarded-For": "1.1.1.1"})
            self.assertEqual(c, 403)
        self.assertEqual(http_req(f"{base}/api/state", headers={"Host": "evil.example.com"})[0], 403)
        self.assertEqual(http_req(f"{base}/api/toggle-shell", method="POST", body={"enable": True})[0], 403)
        self.assertEqual(
            http_req(f"{base}/api/toggle-shell", method="POST", body={"enable": True}, headers={"X-Nerve-Console": "1", "Origin": "https://evil.com"})[0],
            403,
        )
        self.assertEqual(http_req(f"{base}/abort", method="POST", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)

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
        http_req(f"{base}/api/ws-mode", method="POST", body={"workspace": "api", "mode": "ro"}, headers=console_hdr)
        ro_err = self._call(mcp_url, "file_apply", {"edits": [{"path": "z.txt", "create": True, "content": "x"}]})["result"]
        self.assertTrue(ro_err["isError"])
        http_req(f"{base}/api/ws-mode", method="POST", body={"workspace": "api", "mode": "rw"}, headers=console_hdr)

        self.assertEqual(self._call(mcp_url, "shell_run", {"command": "echo hi"})["error"]["code"], -32601)
        http_req(f"{base}/api/toggle-shell", method="POST", body={"enable": True}, headers=console_hdr)
        ok_sh = json.loads(self._call(mcp_url, "shell_run", {"command": "echo nerve-v4"})["result"]["content"][0]["text"])
        self.assertEqual(ok_sh["exit_code"], 0)
        self.assertIn("nerve-v4", ok_sh["stdout"])

        # Verify rich telemetry fields exist in requests.log
        with open(os.path.join(self.runtime, "req.log"), "r", encoding="utf-8") as lf:
            entries = [json.loads(line) for line in lf if line.strip()]
        sh_entries = [e for e in entries if e.get("tool") == "shell_run" and not e.get("is_error")]
        self.assertTrue(sh_entries)
        self.assertGreater(sh_entries[-1]["resp_bytes"], 0)
        self.assertIn("args", sh_entries[-1])

    def test_head_on_mcp_path_returns_405_not_501(self) -> None:
        # Gemini probes the endpoint with HEAD on connect; 501 made it retry/stall.
        _, _, mcp_url = self._start(enable_shell=False)
        self.assertEqual(http_req(mcp_url, method="HEAD")[0], 405)

    def test_local_probe_rejects_host_override_and_enforces_port_allowlist(self) -> None:
        srv, _, mcp_url = self._start(enable_shell=False)
        # Host override is refused (prevents vhost confusion / rebinding games)
        bad_host = self._call(
            mcp_url, "local_probe",
            {"mode": "http", "port": srv.bound_port() + 1, "headers": {"Host": "evil.example.com"}},
        )["result"]
        self.assertTrue(bad_host["isError"])
        self.assertIn("Host", bad_host["content"][0]["text"])
        # With an allowlist set, a port outside it is refused before connecting
        srv.config.probe_ports = frozenset({9999})
        blocked = self._call(mcp_url, "local_probe", {"mode": "tcp", "port": 8080})["result"]
        self.assertTrue(blocked["isError"])
        self.assertIn("allowlist", blocked["content"][0]["text"])

    def test_ws_inspect_tree_keeps_top_level_entries_when_budget_is_small(self) -> None:
        # A deep directory used to consume the whole entry budget before root files were listed.
        deep = os.path.join(self.ws_rw, "aaa_deep")
        for i in range(40):
            os.makedirs(os.path.join(deep, f"d{i:02d}"))
            with open(os.path.join(deep, f"d{i:02d}", "f.txt"), "w", encoding="utf-8") as f:
                f.write("x\n")
        _, _, mcp_url = self._start(enable_shell=False)
        ov = json.loads(self._call(mcp_url, "ws_inspect", {"max_entries": 20})["result"]["content"][0]["text"])
        top = [ln for ln in ov["tree"].splitlines() if not ln.startswith(" ")]
        self.assertTrue(ov["tree_truncated"])
        self.assertTrue(any(ln.startswith("app.py") for ln in top), top)
        self.assertTrue(any(ln.startswith("Makefile") for ln in top), top)

    def test_file_search_skips_gitignored_files_and_keeps_anchored_matches(self) -> None:
        with open(os.path.join(self.ws_rw, ".gitignore"), "w", encoding="utf-8") as f:
            f.write("cache/\n")
        os.makedirs(os.path.join(self.ws_rw, "cache"))
        with open(os.path.join(self.ws_rw, "cache", "blob.txt"), "w", encoding="utf-8") as f:
            f.write("needle_ignored\n")
        with open(os.path.join(self.ws_rw, "notes.txt"), "w", encoding="utf-8") as f:
            f.write("intro\nneedle_untracked here\n")
        _, _, mcp_url = self._start(enable_shell=False)

        res = json.loads(self._call(mcp_url, "file_search", {"query": "needle_"})["result"]["content"][0]["text"])
        paths = {h["path"] for h in res["hits"]}
        self.assertIn("notes.txt", paths)  # untracked but not ignored is still searched
        self.assertNotIn("cache/blob.txt", paths)

        # Anchored patterns must still match mid-file lines (whole-text prefilter must not hide them).
        anchored = json.loads(self._call(mcp_url, "file_search", {"query": "^needle_untracked"})["result"]["content"][0]["text"])
        self.assertEqual([(h["path"], h["line"]) for h in anchored["hits"]], [("notes.txt", 2)])

    def test_sync_run_keeps_head_and_tail_of_large_output(self) -> None:
        from nerve_core.jobs import SyncProcessManager

        script = "import sys\nsys.stdout.write('HEAD\\n' + 'x' * 5000000 + '\\nTAIL\\n')\n"
        res = SyncProcessManager().run(["python3", "-c", script], self.tmpdir, 30.0, head_bytes=1024, tail_bytes=1024)
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(res["stdout_truncated"])
        self.assertTrue(res["stdout"].startswith("HEAD\n"))
        self.assertTrue(res["stdout"].endswith("TAIL\n"))
        self.assertLess(len(res["stdout"]), 4096)

    def test_sync_run_timeout_covers_background_grandchild(self) -> None:
        # The shell exits at once but leaves a child holding stdout; the run must still end on time.
        from nerve_core.jobs import SyncProcessManager

        t0 = time.monotonic()
        res = SyncProcessManager().run(["bash", "-c", "sleep 30 & echo started"], self.tmpdir, 1.5)
        self.assertLess(time.monotonic() - t0, 8.0)
        self.assertTrue(res["timed_out"])
        self.assertIn("started", res["stdout"])


if __name__ == "__main__":
    unittest.main()
