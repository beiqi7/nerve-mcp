"""Nerve v0.3.0 unified MCP tool definitions, server instructions, and handlers."""

from __future__ import annotations

import difflib
import fnmatch
import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import NerveConfig
from .jobs import JobManager, SyncProcessManager, auto_detect_verify_preset
from .probe import probe_loopback
from .symbols import extract_symbols, find_symbol_span
from .workspace import EXCLUDED_DIRS, SandboxError, WorkspaceRegistry, detect_project_manifest

SMART_FULL_LINE_THRESHOLD = 250
SMART_HEAD_LINES = 60


def build_server_instructions(config: NerveConfig, registry: WorkspaceRegistry) -> str:
    ws_summary = ", ".join(f"{w.name}({w.mode})" for w in registry.workspaces.values())
    presets = ", ".join(sorted(config.presets.keys())) or "(none)"
    shell_note = (
        "shell_run is ENABLED for arbitrary Linux bash commands (not OS-sandboxed; confirm carefully before destructive commands)."
        if config.enable_shell
        else "shell_run is DISABLED (safe mode); use preset_run, job_control, and local_probe."
    )
    return (
        f"You are connected to Nerve, a Linux multi-workspace MCP gateway. "
        f"Registered workspaces: [{ws_summary}] (default: '{registry.default_workspace}'). "
        "Recommended compact workflow: "
        "(1) Call ws_inspect first to get registered workspaces, directory tree, detected stack/scripts, git status, active jobs, and persistent .nerve/memory.md notes. "
        "(2) Use file_read (supports symbol='Class.method', outline_only=true, auto-smart mode on large files, or line ranges) and file_search to navigate quickly. "
        "(3) Use vcs_inspect for git diff/log/blame/show. "
        "(4) Apply changes atomically via file_apply (supports dry_run=true preview and verify='auto'); manage checkpoints with snapshot_manage. "
        "(5) Run long builds/dev servers with job_control and verify live localhost endpoints via local_probe without needing raw shell access. "
        "(6) Persist decisions and TODOs across chats via ws_memory. "
        f"Presets: [{presets}]. {shell_note}"
    )


def get_tool_definitions(config: NerveConfig, registry: WorkspaceRegistry) -> List[Dict[str, Any]]:
    ws_names = ", ".join(f"{w.name}({w.mode})" for w in registry.workspaces.values())
    preset_desc = ", ".join(sorted(config.presets.keys())) or "none"

    ws_prop = {
        "type": "string",
        "description": f"Optional workspace alias (default: '{registry.default_workspace}'). Registered: {ws_names}.",
    }

    tools: List[Dict[str, Any]] = [
        {
            "name": "ws_inspect",
            "description": (
                "Inspect registered workspaces (ro/rw), target directory tree, auto-detected project stack & manifest scripts, "
                "git status/diff summary, persistent .nerve/memory.md notes, active background jobs, snapshots, and recent session ledger."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "subpath": {"type": "string", "description": "Optional relative subdirectory (default '.')."},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 6, "description": "Tree depth (default 3)."},
                    "max_entries": {"type": "integer", "minimum": 10, "maximum": 2000, "description": "Max tree entries (default 500)."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Workspace Inspect",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "ws_memory",
            "description": (
                "Read, append, or replace persistent cross-chat project memory (.nerve/memory.md) for a workspace. "
                "Store architecture notes, conventions, commands, and TODOs so new Gemini chats keep full continuity."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "action": {"type": "string", "enum": ["read", "append", "replace"]},
                    "content": {"type": "string", "description": "Markdown content (required for append/replace)."},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Workspace Memory",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        },
        {
            "name": "file_read",
            "description": (
                "Smart unified reader for up to 8 targets in one call. Each target supports: "
                "(a) symbol='ClassName.method' to jump straight to a symbol definition, "
                "(b) outline_only=true for structural symbols with line spans, "
                "(c) explicit start_line/end_line range, or "
                "(d) smart default (reads full file if <=250 lines, or head + symbol outline if >250 lines; set full=true to force full read)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "targets": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string", "description": "Relative file path inside workspace."},
                                "outline_only": {"type": "boolean", "description": "Return structural outline with line spans only."},
                                "symbol": {"type": "string", "description": "Read exact definition of a symbol (e.g. 'Greeter.hello' or 'Start')."},
                                "start_line": {"type": "integer", "minimum": 1, "description": "1-based start line."},
                                "end_line": {"type": "integer", "minimum": 1, "description": "1-based inclusive end line."},
                                "full": {"type": "boolean", "description": "Force full read even when file >250 lines (default false)."},
                            },
                            "required": ["path"],
                            "additionalProperties": False,
                        },
                    },
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Byte budget (default 98304)."},
                },
                "required": ["targets"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Smart File Read",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "file_search",
            "description": "Search text or regex across a workspace (skipping binaries and excluded dirs), with surrounding context lines.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "query": {"type": "string", "description": "Search pattern (regex by default)."},
                    "regex": {"type": "boolean", "description": "Treat query as regex (default true)."},
                    "case_sensitive": {"type": "boolean", "description": "Case-sensitive matching (default false)."},
                    "subpath": {"type": "string", "description": "Optional relative subdirectory."},
                    "glob": {"type": "string", "description": "Optional filename glob filter (e.g. '*.py')."},
                    "context": {"type": "integer", "minimum": 0, "maximum": 6, "description": "Context lines (default 2)."},
                    "max_hits": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Max hits (default 60)."},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "File Search",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "vcs_inspect",
            "description": (
                "Read-only Git inspector for a workspace. Actions: "
                "'diff' (working tree / staged / base_ref + untracked files), "
                "'log' (recent commits, optionally filtered by path), "
                "'blame' (line-range git blame on a file), "
                "'show' (inspect a commit ref)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "action": {"type": "string", "enum": ["diff", "log", "blame", "show"], "description": "Git inspection action (default 'diff')."},
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "Optional relative paths (for diff/log)."},
                    "path": {"type": "string", "description": "Single relative file path (required for blame)."},
                    "staged": {"type": "boolean", "description": "Show staged (--cached) diff (default false)."},
                    "ref": {"type": "string", "description": "Git ref (base_ref for diff, commit ref for show)."},
                    "start_line": {"type": "integer", "minimum": 1, "description": "1-based start line for blame."},
                    "end_line": {"type": "integer", "minimum": 1, "description": "1-based end line for blame."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max commits for log (default 20)."},
                    "context_lines": {"type": "integer", "minimum": 0, "maximum": 15, "description": "Diff context lines (default 3)."},
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Max output bytes (default 98304)."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "VCS Inspector",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "file_apply",
            "description": (
                "Atomically apply multi-file edits, file creations, or deletions in a writable (rw) workspace. "
                "Validates all edits in memory first (zero writes on mismatch), supports dry_run=true to preview unified diffs "
                "without touching disk, creates .nerve/snapshots/ backups automatically, and optionally runs verification (verify='auto' or preset)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string", "description": "Relative file path."},
                                "old_str": {"type": "string", "description": "Exact existing text to replace."},
                                "new_str": {"type": "string", "description": "Replacement text."},
                                "expect": {"type": "integer", "minimum": 1, "description": "Expected occurrence count (default 1)."},
                                "create": {"type": "boolean", "description": "Create new file with 'content'."},
                                "overwrite": {"type": "boolean", "description": "Allow replacing existing file when create=true."},
                                "content": {"type": "string", "description": "Full content when create=true."},
                                "delete": {"type": "boolean", "description": "Delete an existing file."},
                            },
                            "required": ["path"],
                            "additionalProperties": False,
                        },
                    },
                    "summary": {"type": "string", "description": "Short reason for this change."},
                    "dry_run": {"type": "boolean", "description": "If true, validate and return unified diffs without modifying any files."},
                    "verify": {"type": "string", "description": f"Optional verification after apply: 'auto' or preset ({preset_desc})."},
                },
                "required": ["edits"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Atomic File Apply",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        },
        {
            "name": "snapshot_manage",
            "description": (
                "Manage atomic workspace checkpoints in .nerve/snapshots/. "
                "Actions: 'list', 'diff' (compare snapshot vs current files), 'restore' (byte-for-byte restore + remove newly created files), 'prune' (keep last N)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "action": {"type": "string", "enum": ["list", "diff", "restore", "prune"]},
                    "snapshot_id": {"type": "string", "description": "Optional snapshot_id (defaults to latest for diff/restore)."},
                    "keep_last": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Snapshots to keep when action='prune' (default 5)."},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Snapshot Manager",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        },
        {
            "name": "preset_run",
            "description": f"Execute a shell-free allowlisted command preset directly via execve. Available presets: {preset_desc}.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "preset": {"type": "string", "description": f"Preset name ({preset_desc})."},
                    "subpath": {"type": "string", "description": "Optional relative working directory."},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Extra args if preset allows."},
                    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 180, "description": "Timeout in seconds."},
                },
                "required": ["preset"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Preset Command Runner",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        },
        {
            "name": "job_control",
            "description": (
                "Manage async background Linux jobs (long builds, test suites, local dev servers). "
                "Actions: 'start' (preset, or bash command when shell_run is enabled), 'list', "
                "'status' (live state + incremental log tail via offset_bytes or tail_lines), 'stop' (kill full process group)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "action": {"type": "string", "enum": ["start", "list", "status", "stop"]},
                    "preset": {"type": "string", "description": f"Preset to start in background ({preset_desc})."},
                    "command": {"type": "string", "description": "Bash command to run in background (requires shell_run enabled)."},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Extra args for preset."},
                    "subpath": {"type": "string", "description": "Optional relative working directory."},
                    "job_id": {"type": "string", "description": "Target job_id (required for status/stop)."},
                    "offset_bytes": {"type": "integer", "minimum": 0, "description": "Byte offset for incremental log polling."},
                    "tail_lines": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Tail lines if offset_bytes omitted (default 80)."},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Background Job Control",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        },
        {
            "name": "local_probe",
            "description": (
                "Strictly loopback-only (127.0.0.1) TCP/HTTP probe for verifying local dev servers started on this Linux box "
                "without needing raw shell access. Blocks external hosts, redirects, and Nerve's own control port."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["http", "tcp"], "description": "'http' request or 'tcp' port check (default 'http')."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Target loopback port on 127.0.0.1."},
                    "path": {"type": "string", "description": "HTTP path starting with '/' (for mode='http', default '/')."},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"], "description": "HTTP method (default 'GET')."},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Optional HTTP headers."},
                    "body": {"type": "string", "description": "Optional HTTP request body string."},
                    "timeout_s": {"type": "number", "minimum": 0.5, "maximum": 15, "description": "Timeout in seconds (default 5)."},
                },
                "required": ["port"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Local Loopback Probe",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
    ]

    if config.enable_shell:
        tools.append(
            {
                "name": "shell_run",
                "description": (
                    "Execute a synchronous Linux bash command (/bin/bash -lc) in a writable workspace or relative subpath. "
                    "Supports 60s default / 270s max timeout, full process-group termination, and head+tail capture. "
                    "WARNING: Not OS-sandboxed and not covered by snapshot_manage."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": ws_prop,
                        "command": {"type": "string", "description": "Bash command line to execute."},
                        "subpath": {"type": "string", "description": "Optional relative subdirectory."},
                        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 270, "description": "Timeout in seconds (default 60, max 270)."},
                    },
                    "required": ["command"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "title": "Linux Shell Runner",
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": True,
                },
            }
        )

    return tools


def _ok_text(text: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _ok_json(obj: Any) -> Dict[str, Any]:
    return _ok_text(json.dumps(obj, ensure_ascii=False, indent=2))


def _err_text(text: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}


class ToolDispatcher:
    def __init__(
        self,
        config: NerveConfig,
        registry: WorkspaceRegistry,
        sync_mgr: SyncProcessManager,
        job_mgr: JobManager,
        get_listen_port: Callable[[], int],
    ) -> None:
        self.config = config
        self.registry = registry
        self.sync_mgr = sync_mgr
        self.job_mgr = job_mgr
        self.get_listen_port = get_listen_port

    def call(
        self, name: str, arguments: Any
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, str]]]:
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return None, (-32602, "Tool arguments must be a JSON object")

        if name == "shell_run" and not self.config.enable_shell:
            return None, (-32601, "Tool 'shell_run' is disabled (safe mode)")

        handlers = {
            "ws_inspect": self._ws_inspect,
            "ws_memory": self._ws_memory,
            "file_read": self._file_read,
            "file_search": self._file_search,
            "vcs_inspect": self._vcs_inspect,
            "file_apply": self._file_apply,
            "snapshot_manage": self._snapshot_manage,
            "preset_run": self._preset_run,
            "job_control": self._job_control,
            "local_probe": self._local_probe,
            "shell_run": self._shell_run,
        }
        fn = handlers.get(name)
        if fn is None:
            return None, (-32601, f"Unknown tool: {name}")

        try:
            return fn(arguments), None
        except SandboxError as exc:
            return _err_text(f"Sandbox error: {exc}"), None
        except ValueError as exc:
            return _err_text(f"Validation error: {exc}"), None
        except Exception as exc:
            return _err_text(f"Tool execution error: {exc}"), None

    def _ws_inspect(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        subpath = args.get("subpath", ".")
        depth = min(max(int(args.get("depth", 3)), 1), 6)
        max_entries = min(max(int(args.get("max_entries", 500)), 10), 2000)

        start_dir = ws.resolve(subpath, allow_root=True)
        if not os.path.isdir(start_dir):
            raise ValueError(f"Not a directory: {subpath}")

        tree_lines: List[str] = []
        truncated = False

        def walk_dir(cur: str, cur_depth: int, indent: str) -> None:
            nonlocal truncated
            if cur_depth > depth or truncated:
                return
            try:
                entries = sorted(os.scandir(cur), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))
            except OSError:
                return
            for entry in entries:
                if entry.name in EXCLUDED_DIRS:
                    continue
                if len(tree_lines) >= max_entries:
                    truncated = True
                    return
                is_link = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False)
                if is_dir:
                    tree_lines.append(f"{indent}{entry.name}/")
                    walk_dir(entry.path, cur_depth + 1, indent + "  ")
                else:
                    suffix = " -> [symlink]" if is_link else ""
                    try:
                        size_str = f" ({entry.stat(follow_symlinks=False).st_size}B)"
                    except OSError:
                        size_str = ""
                    tree_lines.append(f"{indent}{entry.name}{size_str}{suffix}")

        walk_dir(start_dir, 1, "")

        git_info: Dict[str, Any] = {"is_git_repo": False}
        if os.path.isdir(os.path.join(ws.root, ".git")):
            git_info["is_git_repo"] = True
            br = self.sync_mgr.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], ws.root, 5.0)
            st = self.sync_mgr.run(["git", "status", "--short"], ws.root, 8.0)
            df = self.sync_mgr.run(["git", "diff", "--stat"], ws.root, 8.0)
            git_info["branch"] = br["stdout"].strip()
            git_info["status_short"] = st["stdout"].rstrip()
            git_info["diff_stat"] = df["stdout"].rstrip()

        mem = ws.read_memory()
        return _ok_json(
            {
                "active_workspace": ws.name,
                "mode": ws.mode,
                "workspace_root": ws.root,
                "registered_workspaces": self.registry.summary_list(),
                "project_manifest": detect_project_manifest(ws.root),
                "subpath": subpath,
                "tree_entries": len(tree_lines),
                "tree_truncated": truncated,
                "tree": "\n".join(tree_lines),
                "git": git_info,
                "persistent_memory": mem if mem else "(empty - use ws_memory to save notes/TODOs across chats)",
                "background_jobs": self.job_mgr.list_jobs(workspace=ws.name)[:10],
                "snapshots": ws.list_snapshots()[-5:],
                "shell_run_enabled": self.config.enable_shell,
                "auto_verify_preset": auto_detect_verify_preset(ws.root, self.config.presets),
                "recent_ledger": self.registry.recent_ledger(ws.name, limit=10),
            }
        )

    def _ws_memory(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        action = args.get("action")
        if action == "read":
            return _ok_json({"workspace": ws.name, "mode": ws.mode, "memory": ws.read_memory()})
        if action in ("append", "replace"):
            content = args.get("content")
            if not isinstance(content, str) or not content.strip():
                raise ValueError("'content' must be a non-empty string for append/replace")
            res = ws.write_memory(action, content)
            self.registry.record_ledger(ws.name, "ws_memory", {"mode": action, "bytes": res["bytes"]})
            return _ok_json(res)
        raise ValueError(f"Unsupported ws_memory action: {action}")

    def _file_read(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        targets = args.get("targets")
        if not isinstance(targets, list) or not targets or len(targets) > 8:
            raise ValueError("'targets' must be an array of 1 to 8 target specs")
        max_bytes = min(max(int(args.get("max_bytes", self.config.max_read_bytes)), 4096), 256 * 1024)

        budget_left = max_bytes
        parts: List[str] = []
        continuations: List[Dict[str, Any]] = []

        for spec in targets:
            if not isinstance(spec, dict) or not isinstance(spec.get("path"), str):
                raise ValueError("Each target must be an object with 'path'")
            rel = spec["path"]
            try:
                abs_p = ws.resolve(rel)
            except SandboxError as exc:
                parts.append(f"=== {rel} [ERROR: {exc}] ===\n")
                continue

            if not os.path.isfile(abs_p):
                parts.append(f"=== {rel} [ERROR: Not a regular file] ===\n")
                continue

            rel_clean = ws.relpath(abs_p)

            if bool(spec.get("outline_only", False)):
                mode, total_lines, spans = extract_symbols(abs_p)
                header = f"=== OUTLINE {ws.name}:{rel_clean} ({mode}, {total_lines} lines, {len(spans)} symbols) ===\n"
                sym_lines = [
                    f"L{sp.start_line}-{sp.end_line} [{sp.kind}] {sp.qualified_name}: {sp.signature}\n"
                    for sp in spans[:300]
                ]
                block = header + "".join(sym_lines)
                b_len = len(block.encode("utf-8"))
                if b_len <= budget_left or not parts:
                    parts.append(block)
                    budget_left = max(0, budget_left - b_len)
                else:
                    continuations.append({"path": rel_clean, "outline_only": True})
                continue

            symbol = spec.get("symbol")
            start_line = spec.get("start_line")
            end_line = spec.get("end_line")
            force_full = bool(spec.get("full", False))
            symbol_banner = ""

            if symbol is not None:
                if not isinstance(symbol, str) or not symbol.strip():
                    parts.append(f"=== {rel_clean} [ERROR: invalid symbol] ===\n")
                    continue
                span, suggestions = find_symbol_span(abs_p, symbol)
                if span is None:
                    sugg = ", ".join(suggestions) if suggestions else "(no symbols detected)"
                    parts.append(f"=== {rel_clean} [SYMBOL NOT FOUND: '{symbol}'. Available: {sugg}] ===\n")
                    continue
                start_line = span.start_line
                end_line = span.end_line
                symbol_banner = f" symbol={span.qualified_name}"

            with open(abs_p, "rb") as bf:
                head = bf.read(4096)
                if b"\x00" in head:
                    parts.append(f"=== {rel_clean} [ERROR: Binary file skipped] ===\n")
                    continue
                raw = head + bf.read()

            lines = raw.decode("utf-8", errors="replace").splitlines()
            total_lines = len(lines)

            # Smart auto-summary on large files when no explicit line range/symbol/full was requested
            if (
                symbol is None
                and start_line is None
                and end_line is None
                and not force_full
                and total_lines > SMART_FULL_LINE_THRESHOLD
            ):
                mode, _, spans = extract_symbols(abs_p)
                header = (
                    f"=== SMART PREVIEW {ws.name}:{rel_clean} ({total_lines} lines > {SMART_FULL_LINE_THRESHOLD}; "
                    f"showing first {SMART_HEAD_LINES} lines + {len(spans)} symbols; pass symbol/start_line/full=true for details) ===\n"
                )
                head_text = "".join(f"L{i+1}: {lines[i]}\n" for i in range(min(SMART_HEAD_LINES, total_lines)))
                outline_text = "--- SYMBOLS (" + mode + ") ---\n" + "".join(
                    f"L{sp.start_line}-{sp.end_line} [{sp.kind}] {sp.qualified_name}: {sp.signature}\n"
                    for sp in spans[:200]
                )
                block = header + head_text + outline_text
                b_len = len(block.encode("utf-8"))
                if b_len <= budget_left or not parts:
                    parts.append(block)
                    budget_left = max(0, budget_left - b_len)
                else:
                    continuations.append({"path": rel_clean, "next_start_line": 1, "total_lines": total_lines})
                continue

            s_line = max(int(start_line or 1), 1)
            e_line = min(int(end_line), total_lines) if end_line is not None else total_lines

            if budget_left <= 256:
                continuations.append({"path": rel_clean, "next_start_line": s_line, "total_lines": total_lines})
                continue

            header = f"=== {ws.name}:{rel_clean}{symbol_banner} (lines {s_line}-{e_line} of {total_lines}) ===\n"
            budget_left -= len(header.encode("utf-8"))
            chunk = [header]
            last_included = s_line - 1
            for lineno in range(s_line, e_line + 1):
                formatted = f"L{lineno}: {lines[lineno - 1]}\n"
                fb = len(formatted.encode("utf-8"))
                if fb > budget_left and last_included >= s_line:
                    continuations.append({"path": rel_clean, "next_start_line": lineno, "total_lines": total_lines})
                    break
                chunk.append(formatted)
                budget_left -= fb
                last_included = lineno

            parts.append("".join(chunk))

        body = "\n".join(parts)
        if continuations:
            body += "\n--- CONTINUATION ---\n" + json.dumps({"continuation": continuations}, ensure_ascii=False, indent=2)
        return _ok_text(body)

    def _file_search(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        query = args.get("query")
        if not isinstance(query, str) or not query:
            raise ValueError("'query' must be a non-empty string")
        use_regex = bool(args.get("regex", True))
        case_sensitive = bool(args.get("case_sensitive", False))
        subpath = args.get("subpath", ".")
        glob_pat = args.get("glob")
        context = min(max(int(args.get("context", 2)), 0), 6)
        max_hits = min(max(int(args.get("max_hits", 60)), 1), 200)

        start_dir = ws.resolve(subpath, allow_root=True)
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            compiled = re.compile(query if use_regex else re.escape(query), flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex '{query}': {exc}")

        hits: List[Dict[str, Any]] = []
        files_scanned = 0
        truncated = False

        def scan_file(abs_file: str) -> None:
            nonlocal files_scanned, truncated
            if truncated:
                return
            rel = ws.relpath(abs_file)
            if glob_pat and not (fnmatch.fnmatch(os.path.basename(abs_file), glob_pat) or fnmatch.fnmatch(rel, glob_pat)):
                return
            try:
                if os.path.getsize(abs_file) > 2 * 1024 * 1024:
                    return
                with open(abs_file, "rb") as bf:
                    sample = bf.read(4096)
                    if b"\x00" in sample:
                        return
                    rest = bf.read()
                text = (sample + rest).decode("utf-8", errors="replace")
            except OSError:
                return

            files_scanned += 1
            lines = text.splitlines()
            for idx, line in enumerate(lines):
                if compiled.search(line):
                    if len(hits) >= max_hits:
                        truncated = True
                        return
                    lo = max(0, idx - context)
                    hi = min(len(lines), idx + context + 1)
                    hits.append({"path": rel, "line": idx + 1, "snippet": [f"L{i+1}: {lines[i][:300]}" for i in range(lo, hi)]})

        if os.path.isfile(start_dir):
            scan_file(start_dir)
        else:
            for dirpath, dirnames, filenames in os.walk(start_dir, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
                for fname in sorted(filenames):
                    full = os.path.join(dirpath, fname)
                    if os.path.islink(full):
                        continue
                    scan_file(full)
                    if truncated:
                        break
                if truncated:
                    break

        return _ok_json(
            {
                "workspace": ws.name,
                "query": query,
                "files_scanned": files_scanned,
                "hit_count": len(hits),
                "truncated": truncated,
                "hits": hits,
            }
        )

    @staticmethod
    def _validate_git_ref(ref: str) -> str:
        if not isinstance(ref, str) or not ref.strip() or ref.startswith("-") or any(c.isspace() for c in ref):
            raise ValueError(f"Invalid git ref: {ref}")
        return ref.strip()

    def _vcs_inspect(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        if not os.path.isdir(os.path.join(ws.root, ".git")):
            return _err_text(f"Workspace '{ws.name}' is not a git repository.")

        action = args.get("action", "diff")
        max_bytes = min(max(int(args.get("max_bytes", self.config.max_read_bytes)), 4096), 256 * 1024)

        if action == "diff":
            staged = bool(args.get("staged", False))
            ref = args.get("ref")
            context_lines = min(max(int(args.get("context_lines", 3)), 0), 15)
            paths = args.get("paths") or []
            cmd = ["git", "diff", "--no-ext-diff", "--no-textconv", f"-U{context_lines}"]
            if staged:
                cmd.append("--cached")
            if ref:
                cmd.append(self._validate_git_ref(ref))
            safe_rels = [ws.relpath(ws.resolve(p, allow_missing=True)) for p in paths]
            if safe_rels:
                cmd.extend(["--", *safe_rels])
            res = self.sync_mgr.run(cmd, ws.root, 15.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
            ut_cmd = ["git", "ls-files", "--others", "--exclude-standard"]
            if safe_rels:
                ut_cmd.extend(["--", *safe_rels])
            ut = self.sync_mgr.run(ut_cmd, ws.root, 8.0)
            return _ok_json(
                {
                    "workspace": ws.name,
                    "action": "diff",
                    "exit_code": res["exit_code"],
                    "diff": res["stdout"],
                    "stderr": res["stderr"],
                    "truncated": res["stdout_truncated"],
                    "untracked_files": [x for x in ut["stdout"].splitlines() if x.strip()],
                }
            )

        if action == "log":
            limit = min(max(int(args.get("limit", 20)), 1), 100)
            paths = args.get("paths") or []
            cmd = ["git", "log", f"-n{limit}", "--date=short", "--pretty=format:%h %ad %an | %s"]
            safe_rels = [ws.relpath(ws.resolve(p, allow_missing=True)) for p in paths]
            if safe_rels:
                cmd.extend(["--", *safe_rels])
            res = self.sync_mgr.run(cmd, ws.root, 10.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
            return _ok_json({"workspace": ws.name, "action": "log", "commits": res["stdout"].splitlines(), "stderr": res["stderr"]})

        if action == "blame":
            rel = args.get("path")
            if not isinstance(rel, str) or not rel.strip():
                raise ValueError("'path' is required for action='blame'")
            rel_clean = ws.relpath(ws.resolve(rel))
            cmd = ["git", "blame", "--date=short"]
            if args.get("start_line") is not None:
                s = max(int(args["start_line"]), 1)
                e = max(int(args.get("end_line", s + 60)), s)
                cmd.extend(["-L", f"{s},{e}"])
            cmd.extend(["--", rel_clean])
            res = self.sync_mgr.run(cmd, ws.root, 15.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
            return _ok_json({"workspace": ws.name, "action": "blame", "path": rel_clean, "output": res["stdout"], "stderr": res["stderr"]})

        if action == "show":
            ref = self._validate_git_ref(args.get("ref") or "HEAD")
            cmd = ["git", "show", "--stat", "--patch", "--no-ext-diff", "--no-textconv", ref]
            res = self.sync_mgr.run(cmd, ws.root, 15.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
            return _ok_json(
                {
                    "workspace": ws.name,
                    "action": "show",
                    "ref": ref,
                    "output": res["stdout"],
                    "stderr": res["stderr"],
                    "truncated": res["stdout_truncated"],
                }
            )

        raise ValueError(f"Unknown vcs_inspect action: {action}")

    def _file_apply(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        dry_run = bool(args.get("dry_run", False))
        if not dry_run:
            ws.require_writable("file_apply")

        edits = args.get("edits")
        if not isinstance(edits, list) or not edits or len(edits) > 20:
            raise ValueError("'edits' must be an array of 1 to 20 edit objects")
        summary = str(args.get("summary", "file_apply"))
        verify_arg = args.get("verify")

        verify_preset_name: Optional[str] = None
        if verify_arg is not None and not dry_run:
            if verify_arg == "auto":
                verify_preset_name = auto_detect_verify_preset(ws.root, self.config.presets)
            elif verify_arg in self.config.presets:
                verify_preset_name = verify_arg
            else:
                raise ValueError(f"Unknown verify preset '{verify_arg}'. Use 'auto' or: {sorted(self.config.presets.keys())}")

        original_bytes: Dict[str, Optional[bytes]] = {}
        working_text: Dict[str, Optional[str]] = {}
        rel_map: Dict[str, str] = {}

        for idx, edit in enumerate(edits):
            if not isinstance(edit, dict) or not isinstance(edit.get("path"), str):
                raise ValueError(f"Edit #{idx} must be an object with 'path'")
            is_create = bool(edit.get("create", False))
            is_delete = bool(edit.get("delete", False))
            if is_create and is_delete:
                raise ValueError(f"Edit #{idx} cannot set both create=true and delete=true")

            abs_p = ws.resolve(edit["path"], allow_missing=is_create)
            rel_p = ws.relpath(abs_p)
            rel_map[abs_p] = rel_p

            if abs_p not in original_bytes:
                if os.path.isfile(abs_p):
                    with open(abs_p, "rb") as f:
                        raw = f.read()
                    original_bytes[abs_p] = raw
                    working_text[abs_p] = raw.decode("utf-8")
                elif os.path.exists(abs_p):
                    raise ValueError(f"Edit #{idx}: target exists and is not a regular file: {rel_p}")
                else:
                    original_bytes[abs_p] = None
                    working_text[abs_p] = None

            if is_create:
                if working_text[abs_p] is not None and not bool(edit.get("overwrite", False)):
                    raise ValueError(f"Edit #{idx}: file exists (set overwrite=true to replace): {rel_p}")
                content = edit.get("content")
                if not isinstance(content, str):
                    raise ValueError(f"Edit #{idx}: create=true requires string 'content'")
                working_text[abs_p] = content
            elif is_delete:
                if working_text[abs_p] is None:
                    raise ValueError(f"Edit #{idx}: cannot delete non-existent file: {rel_p}")
                working_text[abs_p] = None
            else:
                if working_text[abs_p] is None:
                    raise ValueError(f"Edit #{idx}: file does not exist (use create=true): {rel_p}")
                old_str = edit.get("old_str")
                new_str = edit.get("new_str")
                if not isinstance(old_str, str) or not old_str:
                    raise ValueError(f"Edit #{idx}: 'old_str' must be a non-empty string")
                if not isinstance(new_str, str):
                    raise ValueError(f"Edit #{idx}: 'new_str' must be a string")
                expect = int(edit.get("expect", 1))
                cur = working_text[abs_p]
                found = cur.count(old_str)
                if found != expect:
                    raise ValueError(
                        f"Edit #{idx} ({rel_p}): expected {expect} occurrence(s), found {found}. Zero files modified."
                    )
                working_text[abs_p] = cur.replace(old_str, new_str)

        # Compute unified diffs first
        diffs: Dict[str, str] = {}
        for abs_p, final_text in working_text.items():
            rel_p = rel_map[abs_p]
            orig_text = original_bytes[abs_p].decode("utf-8") if original_bytes[abs_p] is not None else ""
            if final_text is None:
                diff_iter = difflib.unified_diff(orig_text.splitlines(keepends=True), [], fromfile=f"a/{rel_p}", tofile="/dev/null")
            else:
                diff_iter = difflib.unified_diff(
                    orig_text.splitlines(keepends=True),
                    final_text.splitlines(keepends=True),
                    fromfile=f"a/{rel_p}" if original_bytes[abs_p] is not None else "/dev/null",
                    tofile=f"b/{rel_p}",
                )
            diffs[rel_p] = "".join(diff_iter)

        if dry_run:
            return _ok_json(
                {
                    "workspace": ws.name,
                    "dry_run": True,
                    "summary": summary,
                    "files_would_touch": sorted(diffs.keys()),
                    "diffs": diffs,
                }
            )

        existing_backups = [(rel_map[p], raw) for p, raw in original_bytes.items() if raw is not None]
        created_rels = [rel_map[p] for p, raw in original_bytes.items() if raw is None]
        snap_id = ws.create_snapshot(existing_backups, created_rels, summary)

        try:
            for abs_p, final_text in working_text.items():
                if final_text is None:
                    if os.path.isfile(abs_p):
                        os.unlink(abs_p)
                else:
                    ws.atomic_write(abs_p, final_text.encode("utf-8"))
        except Exception:
            try:
                ws.restore_snapshot(snap_id)
            except Exception:
                pass
            raise

        self.registry.record_ledger(ws.name, "file_apply", {"snapshot_id": snap_id, "summary": summary, "files": sorted(diffs.keys())})

        out: Dict[str, Any] = {
            "workspace": ws.name,
            "dry_run": False,
            "snapshot_id": snap_id,
            "summary": summary,
            "files_touched": sorted(diffs.keys()),
            "diffs": diffs,
        }

        if verify_preset_name:
            preset = self.config.presets[verify_preset_name]
            vres = self.sync_mgr.run(preset.argv, ws.root, float(preset.timeout_s))
            self.registry.record_ledger(ws.name, "verify", {"preset": verify_preset_name, "exit_code": vres["exit_code"]})
            out["verify"] = {"preset": verify_preset_name, **vres}

        return _ok_json(out)

    def _snapshot_manage(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        action = args.get("action")
        if action == "list":
            return _ok_json({"workspace": ws.name, "snapshots": ws.list_snapshots()})
        if action == "diff":
            return _ok_json(ws.diff_snapshot(args.get("snapshot_id")))
        if action == "restore":
            res = ws.restore_snapshot(args.get("snapshot_id"))
            self.registry.record_ledger(ws.name, "snapshot_restore", {"snapshot_id": res["snapshot_id"]})
            return _ok_json(res)
        if action == "prune":
            res = ws.prune_snapshots(int(args.get("keep_last", 5)))
            self.registry.record_ledger(ws.name, "snapshot_prune", {"pruned_count": res["pruned_count"]})
            return _ok_json(res)
        raise ValueError(f"Unknown snapshot_manage action: {action}")

    def _preset_run(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        preset_name = args.get("preset")
        if not isinstance(preset_name, str) or preset_name not in self.config.presets:
            raise ValueError(f"Unknown preset '{preset_name}'. Available: {sorted(self.config.presets.keys())}")
        preset = self.config.presets[preset_name]
        subpath = args.get("subpath", ".")
        cwd = ws.resolve(subpath, allow_root=True)
        if not os.path.isdir(cwd):
            raise ValueError(f"Not a directory: {subpath}")

        argv = list(preset.argv)
        extra_args = args.get("extra_args")
        if extra_args is not None:
            if not preset.allow_extra_args:
                raise ValueError(f"Preset '{preset_name}' does not allow extra_args")
            if not isinstance(extra_args, list) or not all(isinstance(x, str) for x in extra_args):
                raise ValueError("'extra_args' must be an array of strings")
            argv.extend(extra_args)

        req_timeout = args.get("timeout_s")
        timeout_s = float(min(int(req_timeout), preset.timeout_s)) if req_timeout is not None else float(preset.timeout_s)
        res = self.sync_mgr.run(argv, cwd, timeout_s)
        self.registry.record_ledger(
            ws.name,
            "preset_run",
            {"preset": preset_name, "exit_code": res["exit_code"], "elapsed_ms": res["elapsed_ms"]},
        )
        return _ok_json({"workspace": ws.name, "preset": preset_name, "argv": argv, "subpath": subpath, **res})

    def _job_control(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action = args.get("action")
        if action == "list":
            ws_filter = args.get("workspace")
            if ws_filter:
                ws_filter = self.registry.get(ws_filter).name
            return _ok_json({"jobs": self.job_mgr.list_jobs(workspace=ws_filter)})

        if action == "status":
            job_id = args.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise ValueError("'job_id' is required for action='status'")
            return _ok_json(
                self.job_mgr.get_status(
                    job_id,
                    offset_bytes=args.get("offset_bytes"),
                    tail_lines=min(max(int(args.get("tail_lines", 80)), 1), 500),
                )
            )

        if action == "stop":
            job_id = args.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise ValueError("'job_id' is required for action='stop'")
            res = self.job_mgr.stop(job_id)
            self.registry.record_ledger(self.registry.default_workspace, "job_stop", res)
            return _ok_json(res)

        if action == "start":
            ws = self.registry.get(args.get("workspace"))
            subpath = args.get("subpath", ".")
            cwd = ws.resolve(subpath, allow_root=True)
            if not os.path.isdir(cwd):
                raise ValueError(f"Not a directory: {subpath}")

            preset_name = args.get("preset")
            command = args.get("command")
            if preset_name and command:
                raise ValueError("Provide either 'preset' or 'command', not both")

            if preset_name:
                if preset_name not in self.config.presets:
                    raise ValueError(f"Unknown preset '{preset_name}'. Available: {sorted(self.config.presets.keys())}")
                preset = self.config.presets[preset_name]
                argv = list(preset.argv)
                extra_args = args.get("extra_args")
                if extra_args is not None:
                    if not preset.allow_extra_args:
                        raise ValueError(f"Preset '{preset_name}' does not allow extra_args")
                    argv.extend(extra_args)
                label = f"preset:{preset_name}"
            elif command:
                if not self.config.enable_shell:
                    raise ValueError("Starting arbitrary bash jobs requires shell_run to be enabled (--enable-shell).")
                ws.require_writable("job_control(start:bash)")
                if not isinstance(command, str) or not command.strip():
                    raise ValueError("'command' must be a non-empty string")
                argv = ["/bin/bash", "-lc", command]
                label = f"bash:{command[:80]}"
            else:
                raise ValueError("action='start' requires either 'preset' or 'command'")

            started = self.job_mgr.start(ws.name, subpath, cwd, label, argv)
            self.registry.record_ledger(ws.name, "job_start", {"job_id": started["job_id"], "label": label})
            return _ok_json(started)

        raise ValueError(f"Unknown job_control action: {action}")

    def _local_probe(self, args: Dict[str, Any]) -> Dict[str, Any]:
        mode = str(args.get("mode", "http"))
        port = int(args.get("port", 0))
        res = probe_loopback(
            mode=mode,
            port=port,
            blocked_port=self.get_listen_port(),
            path=str(args.get("path", "/")),
            method=str(args.get("method", "GET")),
            headers=args.get("headers"),
            body=args.get("body"),
            timeout_s=float(args.get("timeout_s", 5.0)),
        )
        return _ok_json(res)

    def _shell_run(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        ws.require_writable("shell_run")
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ValueError("'command' must be a non-empty string")
        subpath = args.get("subpath", ".")
        cwd = ws.resolve(subpath, allow_root=True)
        if not os.path.isdir(cwd):
            raise ValueError(f"Not a directory: {subpath}")

        timeout_s = float(min(max(int(args.get("timeout_s", 60)), 1), 270))
        res = self.sync_mgr.run(["/bin/bash", "-lc", command], cwd, timeout_s, head_bytes=8 * 1024, tail_bytes=56 * 1024)
        self.registry.record_ledger(
            ws.name,
            "shell_run",
            {"command": command[:160], "exit_code": res["exit_code"], "elapsed_ms": res["elapsed_ms"]},
        )
        return _ok_json({"workspace": ws.name, "shell": "/bin/bash", "subpath": subpath, **res})
