"""Nerve v0.5.0 MCP tools: single-purpose tools with honest safety annotations, compact schemas, and smart reading."""

from __future__ import annotations

import difflib
import fnmatch
import json
import os
import re
import subprocess
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from .config import NerveConfig
from .jobs import (
    JobManager,
    SyncProcessManager,
    auto_detect_verify_preset,
    effective_verify_argv,
    sanitize_extra_args,
    verify_ran_tests,
)
from .probe import probe_loopback
from .symbols import extract_symbols, find_symbol_span
from .workspace import (
    EXCLUDED_DIRS,
    ReadOnlyError,
    SandboxError,
    WorkspaceRegistry,
    detect_project_manifest,
    read_text_file,
)

SMART_FULL_LINE_THRESHOLD = 600
SMART_HEAD_LINES = 80
SMART_TAIL_LINES = 40


def _ro_presets(config: NerveConfig) -> List[str]:
    return sorted(k for k, p in config.presets.items() if p.read_only)


def _all_presets(config: NerveConfig) -> List[str]:
    return sorted(config.presets.keys())


def build_server_instructions(config: NerveConfig, registry: WorkspaceRegistry) -> str:
    ws_list = ", ".join(f"{w.name}({w.mode})" for w in registry.workspaces.values())
    shell_note = (
        " Arbitrary shell access is currently enabled."
        if config.enable_shell
        else " Arbitrary shell access is disabled; work through the file, search, check, and probe tools."
    )
    return (
        "Nerve gives you a Linux development environment on the authenticated host. "
        f"It exposes sandboxed project workspaces [{ws_list}], defaulting to '{registry.default_workspace}', "
        "each isolated to its own directory and marked read-only or read-write. "
        "Use it to understand a codebase (directory tree, tech stack, git history, symbol-level reads, full-text search), "
        "to make reviewable changes (atomic multi-file edits backed by automatic checkpoints you can diff and roll back), "
        "to run the project's own tests and linters, to verify local HTTP/TCP services on the loopback interface, "
        "and to keep notes that persist across conversations. "
        "Reading, searching, inspecting state, and running the allow-listed checks never change the workspace; "
        "editing files, running non-read-only presets, and background jobs do. "
        "Assume every path is relative to the active workspace root." + shell_note
    )


def get_tool_definitions(config: NerveConfig, registry: WorkspaceRegistry) -> List[Dict[str, Any]]:
    ws_names = ", ".join(f"{w.name}({w.mode})" for w in registry.workspaces.values())
    ro_desc = ", ".join(_ro_presets(config)) or "none"
    all_desc = ", ".join(_all_presets(config)) or "none"
    ws_prop = {"type": "string", "description": f"Workspace alias (default '{registry.default_workspace}'; {ws_names})."}

    ro_ann = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    write_ann = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
    rw_ann = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False}

    tools: List[Dict[str, Any]] = [
        {
            "name": "ws_inspect",
            "description": (
                "Get your bearings in a workspace before anything else. Returns the registered workspaces and their "
                "read-only/read-write mode, the directory tree, the detected tech stack and runnable scripts, git branch "
                "and status, the persistent memory notes, running background jobs, and recent checkpoints. Call this first "
                "in a new conversation; it reads nothing you then need to re-fetch separately."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "subpath": {"type": "string", "description": "Relative subdirectory to root the tree at (default '.')."},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 6, "description": "Tree depth (default 3)."},
                    "max_entries": {"type": "integer", "minimum": 10, "maximum": 2000},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Workspace Inspect", **ro_ann},
        },
        {
            "name": "file_read",
            "description": (
                "Read source files from the workspace. Batch up to 8 targets in one call. Per target, pick exactly one mode: "
                "`symbol` reads one function/class by qualified name (e.g. 'Greeter.hello'); `grep` returns only the regions "
                "matching an in-file regex with context lines; `outline_only` returns the symbol map without bodies; "
                "`start_line`/`end_line` reads a line range; otherwise the whole file is returned when it is <=600 lines, or a "
                "head+tail+outline preview when larger (pass full=true to force the whole file). Lines are prefixed 'L<n>: '."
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
                                "path": {"type": "string", "description": "Workspace-relative file path."},
                                "symbol": {"type": "string", "description": "Qualified symbol name to read in full."},
                                "grep": {"type": "string", "description": "In-file regex; returns matching blocks only."},
                                "context": {"type": "integer", "minimum": 0, "maximum": 30, "description": "Context lines around each grep match (default 8)."},
                                "outline_only": {"type": "boolean", "description": "Return the symbol outline without bodies."},
                                "start_line": {"type": "integer", "minimum": 1},
                                "end_line": {"type": "integer", "minimum": 1},
                                "full": {"type": "boolean", "description": "Force the whole file even if large."},
                            },
                            "required": ["path"],
                            "additionalProperties": False,
                        },
                    },
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Output byte budget; overflow is reported under CONTINUATION."},
                },
                "required": ["targets"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Smart File Read", **ro_ann},
        },
        {
            "name": "file_search",
            "description": (
                "Find where text or a pattern appears across the workspace. Returns matching files with line numbers and "
                "surrounding context. `query` is a regular expression by default; set regex=false for a literal substring. "
                "Binary files and build directories (node_modules, target, dist, .git, ...) are skipped. Use this to locate "
                "callers, definitions, or config keys before reading a file in full with file_read."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "query": {"type": "string", "description": "Regex (default) or literal text when regex=false."},
                    "regex": {"type": "boolean", "description": "Treat query as a regex (default true)."},
                    "case_sensitive": {"type": "boolean", "description": "Default false."},
                    "subpath": {"type": "string", "description": "Restrict the search to this subdirectory."},
                    "glob": {"type": "string", "description": "Only scan files whose name or relative path matches this glob (e.g. '*.py')."},
                    "context": {"type": "integer", "minimum": 0, "maximum": 6, "description": "Context lines per hit (default 2)."},
                    "max_hits": {"type": "integer", "minimum": 1, "maximum": 200},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            "annotations": {"title": "File Search", **ro_ann},
        },
        {
            "name": "git_diff",
            "description": (
                "Show uncommitted changes in the workspace as a unified diff, plus the list of untracked files. "
                "Set staged=true for staged-only changes, or pass a ref (branch/commit/tag) to diff the working tree against it. "
                "Restrict to specific files with `paths`. Read-only; it never stages or commits."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "Limit the diff to these workspace-relative paths."},
                    "staged": {"type": "boolean"},
                    "ref": {"type": "string", "description": "Diff the working tree against this ref."},
                    "context_lines": {"type": "integer", "minimum": 0, "maximum": 15},
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Git Diff", **ro_ann},
        },
        {
            "name": "git_log",
            "description": "List recent commits (hash, date, author, subject), newest first. Restrict to specific files with `paths`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Number of commits (default 20)."},
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Git Log", **ro_ann},
        },
        {
            "name": "git_blame",
            "description": "Show, line by line, the last commit that changed a file. Pass start_line/end_line to blame only a range.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "path": {"type": "string", "description": "Workspace-relative file to blame."},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Git Blame", **ro_ann},
        },
        {
            "name": "git_show",
            "description": "Show one commit's metadata, stat, and full patch. `ref` is a commit/branch/tag (default HEAD).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "ref": {"type": "string", "description": "Commit, branch, or tag (default HEAD)."},
                    "max_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Git Show", **ro_ann},
        },
        {
            "name": "job_log",
            "description": (
                "Read the output of a background job started with job_start. Pass offset_bytes to fetch only new output since a "
                "previous call (the response returns next_offset_bytes); omit it to get the last tail_lines lines. Use the job_id "
                "returned by job_start, or found under background_jobs in ws_inspect."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "offset_bytes": {"type": "integer", "minimum": 0, "description": "Resume point from a prior next_offset_bytes."},
                    "tail_lines": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "required": ["job_id"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Job Log", **ro_ann},
        },
        {
            "name": "snapshot_diff",
            "description": (
                "Show what changed in the workspace since a checkpoint: a unified diff of each file the checkpoint captured "
                "against its current content. Omit snapshot_id for the most recent checkpoint. Checkpoint ids come from "
                "file_apply results or ws_inspect. Read-only; use snapshot_restore to actually roll back."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "snapshot_id": {"type": "string", "description": "Checkpoint id like 20261203-031210-1a2b3c4d (default newest)."},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Snapshot Diff", **ro_ann},
        },
        {
            "name": "check_run",
            "description": (
                f"Run one of the project's read-only checks and return its exit code and output. Available presets: {ro_desc}. "
                "These run the project's own tests/linters/compilers and never modify files. extra_args are restricted to each "
                "preset's safe flag allowlist (for example pytest -k EXPR). Use preset_run instead for presets that can change state."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "preset": {"type": "string", "description": f"One of: {ro_desc}."},
                    "subpath": {"type": "string", "description": "Run in this subdirectory (default workspace root)."},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted flags only."},
                    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 180},
                },
                "required": ["preset"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Read-Only Check", **ro_ann},
        },
        {
            "name": "local_probe",
            "description": (
                "Send one HTTP request or open one TCP connection to a service on the loopback interface (127.0.0.1) to verify a "
                "local dev server you started. Returns status, latency, headers, and the (capped) response body. It cannot reach "
                "external hosts, follow redirects, or probe Nerve's own control port. Use it after job_start launches a server."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["http", "tcp"], "description": "Default http."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "path": {"type": "string", "description": "Request path starting with '/' (http mode)."},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Extra request headers (Host override is rejected)."},
                    "body": {"type": "string"},
                    "timeout_s": {"type": "number", "minimum": 0.5, "maximum": 15},
                },
                "required": ["port"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Local Loopback Probe", **ro_ann},
        },
        {
            "name": "memory_write",
            "description": (
                "Persist project notes and TODOs in the workspace's .nerve/memory.md so they survive across conversations. "
                "mode='append' adds a timestamped entry; mode='replace' overwrites the whole file. Read the current notes from "
                "ws_inspect. Fails in read-only workspaces."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "mode": {"type": "string", "enum": ["append", "replace"]},
                    "content": {"type": "string", "description": "Markdown note text."},
                },
                "required": ["mode", "content"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Write Workspace Memory", **write_ann},
        },
        {
            "name": "job_stop",
            "description": "Stop a running background job by job_id (terminates its whole process group). Returns the final status.",
            "inputSchema": {
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Stop Background Job", **write_ann},
        },
        {
            "name": "file_apply",
            "description": (
                "Apply a set of file edits to the workspace in one atomic transaction and automatically save a checkpoint first. "
                "Each edit is one of: a string replacement (old_str -> new_str, which must match `expect` times, default 1); "
                "create=true with content (set overwrite=true to replace an existing file); or delete=true. Either every edit "
                "applies or none do. Set dry_run=true to preview the unified diffs without writing. Pass verify='auto' (or a preset "
                "name) to run the project's tests right after a successful write and report pass/fail in the same call. Bundle all "
                "edits for a task into one call. Writes files, so it is confirmed before running."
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
                                "path": {"type": "string", "description": "Workspace-relative file path."},
                                "old_str": {"type": "string", "description": "Exact text to replace."},
                                "new_str": {"type": "string", "description": "Replacement text."},
                                "expect": {"type": "integer", "minimum": 1, "description": "Required occurrence count of old_str (default 1)."},
                                "create": {"type": "boolean"},
                                "overwrite": {"type": "boolean"},
                                "content": {"type": "string", "description": "Full file content when create=true."},
                                "delete": {"type": "boolean"},
                            },
                            "required": ["path"],
                            "additionalProperties": False,
                        },
                    },
                    "summary": {"type": "string", "description": "Short description stored with the checkpoint."},
                    "dry_run": {"type": "boolean", "description": "Preview diffs only; write nothing."},
                    "verify": {"type": "string", "description": f"'auto' or a preset ({all_desc}) to run after writing."},
                },
                "required": ["edits"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Atomic File Apply", **rw_ann},
        },
        {
            "name": "snapshot_restore",
            "description": (
                "Roll the workspace back to a checkpoint: restore each captured file to its snapshot content and remove files the "
                "checkpoint recorded as newly created. Omit snapshot_id for the most recent checkpoint. Preview first with "
                "snapshot_diff. Overwrites files, so it is confirmed before running."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "snapshot_id": {"type": "string", "description": "Checkpoint id (default newest)."},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Snapshot Restore", **rw_ann},
        },
        {
            "name": "preset_run",
            "description": (
                f"Run a project preset that may change state (for example npm_test), synchronously, and return its exit code and "
                f"output. Available presets: {all_desc}. For read-only checks prefer check_run (no confirmation). For long-running "
                "servers use job_start. Confirmed before running."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "preset": {"type": "string", "description": f"One of: {all_desc}."},
                    "subpath": {"type": "string"},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted flags only."},
                    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 180},
                },
                "required": ["preset"],
                "additionalProperties": False,
            },
            "annotations": {"title": "Run Preset", **rw_ann},
        },
        {
            "name": "job_start",
            "description": (
                "Start a long-running background job (a build, a test watcher, or a local dev server) and return immediately with a "
                "job_id. Give either a preset name, or a bash command (bash commands require shell access to be enabled). Poll its "
                "output with job_log and stop it with job_stop; verify a server it launches with local_probe. Confirmed before running."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": ws_prop,
                    "preset": {"type": "string", "description": f"Preset to launch ({all_desc})."},
                    "command": {"type": "string", "description": "Bash command (requires shell access enabled)."},
                    "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted flags for the preset."},
                    "subpath": {"type": "string"},
                },
                "additionalProperties": False,
            },
            "annotations": {"title": "Start Background Job", **rw_ann},
        },
    ]

    if config.enable_shell:
        tools.append(
            {
                "name": "shell_run",
                "description": "Run a Linux /bin/bash -lc command (default 60s, max 270s, process-group kill). Not OS-sandboxed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace": ws_prop,
                        "command": {"type": "string"},
                        "subpath": {"type": "string"},
                        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 270},
                    },
                    "required": ["command"],
                    "additionalProperties": False,
                },
                "annotations": {"title": "Linux Shell Runner", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
            }
        )

    return tools


def summarize_tool_args(name: str, args: Any) -> Dict[str, Any]:
    """Build a compact, secret-free telemetry summary of tool arguments."""
    if not isinstance(args, dict):
        return {}
    out: Dict[str, Any] = {}
    if isinstance(args.get("workspace"), str):
        out["workspace"] = args["workspace"]
    if name == "file_read" and isinstance(args.get("targets"), list):
        out["targets"] = [
            f"{t.get('path', '?')}" + (f"#{t['symbol']}" if t.get("symbol") else (f"/{t['grep']}" if t.get("grep") else ""))
            for t in args["targets"][:8]
            if isinstance(t, dict)
        ]
    elif name == "file_apply" and isinstance(args.get("edits"), list):
        out["files"] = sorted({str(e.get("path", "?")) for e in args["edits"] if isinstance(e, dict)})[:10]
        if args.get("dry_run"):
            out["dry_run"] = True
        if args.get("verify"):
            out["verify"] = str(args["verify"])
    elif name in ("check_run", "preset_run"):
        if args.get("preset"):
            out["preset"] = str(args["preset"])
    elif name == "job_start":
        for k in ("preset", "command"):
            if args.get(k):
                out[k] = str(args[k])[:60]
    elif name in ("job_stop", "job_log"):
        if args.get("job_id"):
            out["job_id"] = str(args["job_id"])
    elif name == "snapshot_diff" or name == "snapshot_restore":
        if args.get("snapshot_id"):
            out["snapshot_id"] = str(args["snapshot_id"])
    elif name == "memory_write":
        out["mode"] = str(args.get("mode", ""))
    elif name == "file_search":
        out["query"] = str(args.get("query", ""))[:60]
    elif name in ("git_diff", "git_log", "git_blame", "git_show"):
        if args.get("path"):
            out["path"] = str(args["path"])
        if args.get("ref"):
            out["ref"] = str(args["ref"])
    elif name == "local_probe":
        out["target"] = f"{args.get('mode', 'http')}:127.0.0.1:{args.get('port')}{args.get('path', '')}"
    elif name == "shell_run":
        out["cmd"] = str(args.get("command", ""))[:60]
    return out


def _closest_match_hint(cur: str, old_str: str) -> str:
    """Return a short line-numbered hint near the closest matching line when old_str is not found."""
    first_nonempty = next((ln.strip() for ln in old_str.splitlines() if ln.strip()), "")
    if not first_nonempty:
        return ""
    lines = cur.splitlines()
    stripped_lines = [ln.strip() for ln in lines]
    matches = difflib.get_close_matches(first_nonempty, stripped_lines, n=1, cutoff=0.45)
    if not matches:
        return ""
    idx = stripped_lines.index(matches[0])
    lo = max(0, idx - 2)
    hi = min(len(lines), idx + 4)
    snippet = "\n".join(f"  L{i+1}: {lines[i]}" for i in range(lo, hi))
    return f"\nClosest match near L{idx+1}:\n{snippet}"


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
            "file_read": self._file_read,
            "file_search": self._file_search,
            "git_diff": self._git_diff,
            "git_log": self._git_log,
            "git_blame": self._git_blame,
            "git_show": self._git_show,
            "job_log": self._job_log,
            "snapshot_diff": self._snapshot_diff,
            "check_run": self._check_run,
            "local_probe": self._local_probe,
            "memory_write": self._memory_write,
            "job_stop": self._job_stop,
            "file_apply": self._file_apply,
            "snapshot_restore": self._snapshot_restore,
            "preset_run": self._preset_run,
            "job_start": self._job_start,
            "shell_run": self._shell_run,
        }
        fn = handlers.get(name)
        if fn is None:
            return None, (-32601, f"Unknown tool: {name}")

        try:
            return fn(arguments), None
        except ReadOnlyError as exc:
            return _err_text(f"Read-only workspace: {exc}"), None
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

        # Breadth-first: entries nearer the root claim the budget first, so a deep directory
        # can no longer crowd top-level files (README, manifests) out of the listing.
        children: Dict[str, List[Tuple[str, str]]] = {}
        kept = 0
        truncated = False
        level = [start_dir]
        for _ in range(depth):
            next_level: List[str] = []
            for cur in level:
                try:
                    entries = sorted(
                        (e for e in os.scandir(cur) if e.name not in EXCLUDED_DIRS),
                        key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()),
                    )
                except OSError:
                    continue
                rows: List[Tuple[str, str]] = []
                for entry in entries:
                    if kept >= max_entries:
                        truncated = True
                        break
                    kept += 1
                    if entry.is_dir(follow_symlinks=False):
                        rows.append((f"{entry.name}/", entry.path))
                        next_level.append(entry.path)
                    else:
                        suffix = " -> [symlink]" if entry.is_symlink() else ""
                        try:
                            size_str = f" ({entry.stat(follow_symlinks=False).st_size}B)"
                        except OSError:
                            size_str = ""
                        rows.append((f"{entry.name}{size_str}{suffix}", ""))
                children[cur] = rows
                if truncated:
                    break
            if truncated or not next_level:
                break
            level = next_level

        tree_lines: List[str] = []

        def emit(cur: str, indent: str) -> None:
            for label, child in children.get(cur, ()):
                tree_lines.append(f"{indent}{label}")
                if child:
                    emit(child, indent + "  ")

        emit(start_dir, "")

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
                "persistent_memory": mem if mem else "(empty)",
                "background_jobs": self.job_mgr.list_jobs(workspace=ws.name)[:10],
                "snapshots": ws.list_snapshots(limit=5),
                "shell_run_enabled": self.config.enable_shell,
                "read_only_check_presets": _ro_presets(self.config),
                "auto_verify_preset": auto_detect_verify_preset(ws.root, self.config.presets),
                "recent_ledger": self.registry.recent_ledger(ws.name, limit=10),
            }
        )

    def _memory_write(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        mode = args.get("mode")
        if mode not in ("append", "replace"):
            raise ValueError("'mode' must be 'append' or 'replace'")
        content = args.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("'content' must be a non-empty string")
        res = ws.write_memory(mode, content)
        self.registry.record_ledger(ws.name, "memory_write", {"mode": mode, "bytes": res["bytes"]})
        return _ok_json(res)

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

            try:
                text = read_text_file(abs_p)
            except ValueError as exc:
                parts.append(f"=== {rel_clean} [ERROR: {exc}] ===\n")
                continue
            lines = text.splitlines()
            total_lines = len(lines)

            if bool(spec.get("outline_only", False)):
                mode, spans = extract_symbols(rel_clean, text)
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

            # In-file grep mode (fast targeted snippet extraction in 1 round-trip)
            grep_pat = spec.get("grep")
            if grep_pat is not None:
                if not isinstance(grep_pat, str) or not grep_pat:
                    parts.append(f"=== {rel_clean} [ERROR: invalid grep] ===\n")
                    continue
                try:
                    compiled = re.compile(grep_pat, re.IGNORECASE)
                except re.error as exc:
                    parts.append(f"=== {rel_clean} [ERROR: invalid regex: {exc}] ===\n")
                    continue
                ctx = min(max(int(spec.get("context", 8)), 0), 30)
                ranges: List[Tuple[int, int]] = []
                for idx, ln in enumerate(lines):
                    if compiled.search(ln):
                        lo = max(0, idx - ctx)
                        hi = min(total_lines - 1, idx + ctx)
                        if ranges and lo <= ranges[-1][1] + 1:
                            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], hi))
                        else:
                            ranges.append((lo, hi))
                header = f"=== GREP {ws.name}:{rel_clean} /{grep_pat}/ ({len(ranges)} block(s) of {total_lines} lines) ===\n"
                if not ranges:
                    parts.append(header + "(no matches)\n")
                    continue
                chunks = [header]
                for lo, hi in ranges[:15]:
                    chunks.append(f"--- L{lo+1}-L{hi+1} ---\n")
                    for i in range(lo, hi + 1):
                        chunks.append(f"L{i+1}: {lines[i]}\n")
                block = "".join(chunks)
                b_len = len(block.encode("utf-8"))
                if b_len <= budget_left or not parts:
                    parts.append(block)
                    budget_left = max(0, budget_left - b_len)
                else:
                    continuations.append({"path": rel_clean, "grep": grep_pat})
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
                _mode, _spans = extract_symbols(rel_clean, text)
                span, suggestions = find_symbol_span(_spans, symbol)
                if span is None:
                    sugg = ", ".join(suggestions) if suggestions else "(no symbols detected)"
                    parts.append(f"=== {rel_clean} [SYMBOL NOT FOUND: '{symbol}'. Available: {sugg}] ===\n")
                    continue
                start_line = span.start_line
                end_line = span.end_line
                symbol_banner = f" symbol={span.qualified_name}"

            # Smart summary only for genuinely large files (>600 lines) when no explicit range/symbol/full
            if (
                symbol is None
                and start_line is None
                and end_line is None
                and not force_full
                and total_lines > SMART_FULL_LINE_THRESHOLD
            ):
                mode, spans = extract_symbols(rel_clean, text)
                header = (
                    f"=== SMART PREVIEW {ws.name}:{rel_clean} ({total_lines} lines > {SMART_FULL_LINE_THRESHOLD}; "
                    f"showing head {SMART_HEAD_LINES} + tail {SMART_TAIL_LINES} + {len(spans)} symbols; "
                    f"use symbol/grep/start_line/full=true for details) ===\n"
                )
                head_text = "".join(f"L{i+1}: {lines[i]}\n" for i in range(min(SMART_HEAD_LINES, total_lines)))
                tail_start = max(SMART_HEAD_LINES, total_lines - SMART_TAIL_LINES)
                tail_text = f"... ({tail_start - SMART_HEAD_LINES} lines omitted) ...\n" + "".join(
                    f"L{i+1}: {lines[i]}\n" for i in range(tail_start, total_lines)
                )
                outline_text = f"--- SYMBOLS ({mode}) ---\n" + "".join(
                    f"L{sp.start_line}-{sp.end_line} [{sp.kind}] {sp.qualified_name}: {sp.signature}\n"
                    for sp in spans[:200]
                )
                block = header + head_text + tail_text + outline_text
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

        # A per-line match is also a match in the whole text unless the pattern inspects
        # characters outside the line (anchors, lookarounds). Only then is the cheap
        # whole-file check skipped; it never hides a hit.
        src = query if use_regex else re.escape(query)
        prefilter_ok = not use_regex or not any(tok in src for tok in ("^", "$", "\\A", "\\Z", "(?=", "(?!", "(?<"))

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
            # Most files hold no match; one whole-text search skips the per-line pass for them.
            if prefilter_ok and compiled.search(text) is None:
                return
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
            for full in self._candidate_files(ws, start_dir):
                scan_file(full)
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
    def _candidate_files(ws: Any, start_dir: str) -> Iterator[str]:
        """Regular files under start_dir that are worth searching.

        In a git repository this is git's own view (tracked plus untracked, honoring
        .gitignore), which skips caches, user data, and build output a fixed directory
        list cannot know about. Elsewhere it falls back to a filesystem walk.
        """
        if os.path.isdir(os.path.join(ws.root, ".git")):
            rel_start = os.path.relpath(start_dir, ws.root)
            cmd = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
            if rel_start != ".":
                cmd += ["--", rel_start]
            try:
                res = subprocess.run(cmd, cwd=ws.root, capture_output=True, timeout=20, check=True)
            except (OSError, subprocess.SubprocessError):
                res = None
            if res is not None:
                for rel in sorted(set(res.stdout.decode("utf-8", errors="surrogateescape").split("\0"))):
                    if not rel or any(part in EXCLUDED_DIRS for part in rel.split("/")):
                        continue
                    full = os.path.join(ws.root, rel)
                    if os.path.isfile(full) and not os.path.islink(full):
                        yield full
                return
        for dirpath, dirnames, filenames in os.walk(start_dir, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            for fname in sorted(filenames):
                full = os.path.join(dirpath, fname)
                if not os.path.islink(full):
                    yield full

    @staticmethod
    def _validate_git_ref(ref: str) -> str:
        if not isinstance(ref, str) or not ref.strip() or ref.startswith("-") or any(c.isspace() for c in ref):
            raise ValueError(f"Invalid git ref: {ref}")
        return ref.strip()

    def _require_git(self, args: Dict[str, Any]):
        ws = self.registry.get(args.get("workspace"))
        if not os.path.isdir(os.path.join(ws.root, ".git")):
            raise ValueError(f"Workspace '{ws.name}' is not a git repository.")
        max_bytes = min(max(int(args.get("max_bytes", self.config.max_read_bytes)), 4096), 256 * 1024)
        return ws, max_bytes

    def _git_diff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws, max_bytes = self._require_git(args)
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
                "exit_code": res["exit_code"],
                "diff": res["stdout"],
                "stderr": res["stderr"],
                "truncated": res["stdout_truncated"],
                "untracked_files": [x for x in ut["stdout"].splitlines() if x.strip()],
            }
        )

    def _git_log(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws, max_bytes = self._require_git(args)
        limit = min(max(int(args.get("limit", 20)), 1), 100)
        paths = args.get("paths") or []
        cmd = ["git", "log", f"-n{limit}", "--date=short", "--pretty=format:%h %ad %an | %s"]
        safe_rels = [ws.relpath(ws.resolve(p, allow_missing=True)) for p in paths]
        if safe_rels:
            cmd.extend(["--", *safe_rels])
        res = self.sync_mgr.run(cmd, ws.root, 10.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
        return _ok_json({"workspace": ws.name, "commits": res["stdout"].splitlines(), "stderr": res["stderr"]})

    def _git_blame(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws, max_bytes = self._require_git(args)
        rel = args.get("path")
        if not isinstance(rel, str) or not rel.strip():
            raise ValueError("'path' is required for git_blame")
        rel_clean = ws.relpath(ws.resolve(rel))
        cmd = ["git", "blame", "--date=short"]
        if args.get("start_line") is not None:
            s = max(int(args["start_line"]), 1)
            e = max(int(args.get("end_line", s + 60)), s)
            cmd.extend(["-L", f"{s},{e}"])
        cmd.extend(["--", rel_clean])
        res = self.sync_mgr.run(cmd, ws.root, 15.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
        return _ok_json({"workspace": ws.name, "path": rel_clean, "output": res["stdout"], "stderr": res["stderr"]})

    def _git_show(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws, max_bytes = self._require_git(args)
        ref = self._validate_git_ref(args.get("ref") or "HEAD")
        cmd = ["git", "show", "--stat", "--patch", "--no-ext-diff", "--no-textconv", ref]
        res = self.sync_mgr.run(cmd, ws.root, 15.0, head_bytes=max_bytes // 2, tail_bytes=max_bytes // 2)
        return _ok_json(
            {
                "workspace": ws.name,
                "ref": ref,
                "output": res["stdout"],
                "stderr": res["stderr"],
                "truncated": res["stdout_truncated"],
            }
        )

    def _job_log(self, args: Dict[str, Any]) -> Dict[str, Any]:
        job_id = args.get("job_id")
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("'job_id' is required")
        return _ok_json(
            self.job_mgr.get_status(
                job_id,
                offset_bytes=args.get("offset_bytes"),
                tail_lines=min(max(int(args.get("tail_lines", 80)), 1), 500),
            )
        )

    def _snapshot_diff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        return _ok_json(ws.diff_snapshot(args.get("snapshot_id")))

    def _run_preset_impl(self, args: Dict[str, Any], *, require_read_only: bool) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        preset_name = args.get("preset")
        if not isinstance(preset_name, str) or preset_name not in self.config.presets:
            avail = _ro_presets(self.config) if require_read_only else _all_presets(self.config)
            raise ValueError(f"Unknown preset '{preset_name}'. Available: {avail}")
        preset = self.config.presets[preset_name]
        if require_read_only and not preset.read_only:
            raise ValueError(
                f"Preset '{preset_name}' can change state; run it via preset_run instead of check_run."
            )
        subpath = args.get("subpath", ".")
        cwd = ws.resolve(subpath, allow_root=True)
        if not os.path.isdir(cwd):
            raise ValueError(f"Not a directory: {subpath}")

        argv = list(preset.argv)
        extra_args = args.get("extra_args")
        if extra_args is not None:
            if not preset.allow_extra_args:
                raise ValueError(f"Preset '{preset_name}' does not allow extra_args")
            argv.extend(sanitize_extra_args(preset, extra_args))

        req_timeout = args.get("timeout_s")
        timeout_s = float(min(int(req_timeout), preset.timeout_s)) if req_timeout is not None else float(preset.timeout_s)
        res = self.sync_mgr.run(argv, cwd, timeout_s)
        self.registry.record_ledger(
            ws.name,
            "check_run" if require_read_only else "preset_run",
            {"preset": preset_name, "exit_code": res["exit_code"], "elapsed_ms": res["elapsed_ms"]},
        )
        out = {"workspace": ws.name, "preset": preset_name, "argv": argv, "subpath": subpath, **res}
        ran = verify_ran_tests(preset, res)
        if ran is not None:
            out["ran_tests"] = ran
        return _ok_json(out)

    def _check_run(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._run_preset_impl(args, require_read_only=True)

    def _preset_run(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._run_preset_impl(args, require_read_only=False)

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
                raise ValueError(f"Unknown verify preset '{verify_arg}'. Use 'auto' or: {_all_presets(self.config)}")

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
                    size = os.path.getsize(abs_p)
                    if size > 4 * 1024 * 1024:
                        raise ValueError(f"Edit #{idx}: file too large to edit ({size} bytes): {rel_p}")
                    with open(abs_p, "rb") as f:
                        raw = f.read()
                    try:
                        working_text[abs_p] = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        raise ValueError(f"Edit #{idx}: file is not valid UTF-8 text and cannot be edited: {rel_p}")
                    original_bytes[abs_p] = raw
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
                    hint = _closest_match_hint(cur, old_str) if found == 0 else ""
                    raise ValueError(
                        f"Edit #{idx} ({rel_p}): expected {expect} occurrence(s), found {found}. Zero files modified.{hint}"
                    )
                working_text[abs_p] = cur.replace(old_str, new_str)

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
            vargv = effective_verify_argv(preset, ws.root)
            vres = self.sync_mgr.run(vargv, ws.root, float(preset.timeout_s))
            self.registry.record_ledger(ws.name, "verify", {"preset": verify_preset_name, "exit_code": vres["exit_code"]})
            vout = {"preset": verify_preset_name, "argv": vargv, **vres}
            ran = verify_ran_tests(preset, vres)
            if ran is not None:
                vout["ran_tests"] = ran
                vout["verified"] = bool(ran and vres["exit_code"] == 0 and not vres["timed_out"])
            out["verify"] = vout

        return _ok_json(out)

    def _snapshot_restore(self, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = self.registry.get(args.get("workspace"))
        res = ws.restore_snapshot(args.get("snapshot_id"))
        self.registry.record_ledger(ws.name, "snapshot_restore", {"snapshot_id": res["snapshot_id"]})
        return _ok_json(res)

    def _job_stop(self, args: Dict[str, Any]) -> Dict[str, Any]:
        job_id = args.get("job_id")
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("'job_id' is required")
        res = self.job_mgr.stop(job_id)
        self.registry.record_ledger(res.get("workspace") or self.registry.default_workspace, "job_stop", res)
        return _ok_json(res)

    def _job_start(self, args: Dict[str, Any]) -> Dict[str, Any]:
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
                raise ValueError(f"Unknown preset '{preset_name}'. Available: {_all_presets(self.config)}")
            preset = self.config.presets[preset_name]
            argv = list(preset.argv)
            extra_args = args.get("extra_args")
            if extra_args is not None:
                if not preset.allow_extra_args:
                    raise ValueError(f"Preset '{preset_name}' does not allow extra_args")
                argv.extend(sanitize_extra_args(preset, extra_args))
            label = f"preset:{preset_name}"
        elif command:
            if not self.config.enable_shell:
                raise ValueError("Starting an arbitrary bash command requires shell access to be enabled (--enable-shell).")
            ws.require_writable("job_start(bash)")
            if not isinstance(command, str) or not command.strip():
                raise ValueError("'command' must be a non-empty string")
            argv = ["/bin/bash", "-lc", command]
            label = f"bash:{command[:80]}"
        else:
            raise ValueError("job_start requires either 'preset' or 'command'")

        started = self.job_mgr.start(ws.name, subpath, cwd, label, argv)
        self.registry.record_ledger(ws.name, "job_start", {"job_id": started["job_id"], "label": label})
        return _ok_json(started)

    def _local_probe(self, args: Dict[str, Any]) -> Dict[str, Any]:
        mode = str(args.get("mode", "http"))
        port = int(args.get("port", 0))
        res = probe_loopback(
            mode=mode,
            port=port,
            blocked_port=self.get_listen_port(),
            allowed_ports=self.config.probe_ports,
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
