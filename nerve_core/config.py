"""Configuration, multi-workspace registry loading, command presets, and 256-bit key management."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import DEFAULT_PORT


@dataclass
class WorkspaceSpec:
    name: str
    root: str
    mode: str = "rw"  # "ro" or "rw"
    description: str = ""


@dataclass
class CommandPreset:
    name: str
    argv: List[str]
    description: str = ""
    timeout_s: int = 30
    allow_extra_args: bool = False
    read_only: bool = False
    allowed_extra_flags: List[str] = field(default_factory=list)
    value_flags: List[str] = field(default_factory=list)


@dataclass
class NerveConfig:
    workspaces: Dict[str, WorkspaceSpec]
    default_workspace: str
    presets: Dict[str, CommandPreset] = field(default_factory=dict)
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    secret_key: str = ""
    enable_shell: bool = False
    max_read_bytes: int = 96 * 1024
    runtime_dir: str = ".runtime"
    log_file: Optional[str] = None
    config_path: Optional[str] = None
    probe_ports: frozenset = frozenset()


DEFAULT_PRESETS: Dict[str, Dict[str, Any]] = {
    "git_status": {
        "argv": ["git", "status", "--short", "--branch"],
        "description": "Show git branch and short working-tree status",
        "timeout_s": 10,
        "allow_extra_args": False,
        "read_only": True,
    },
    "git_log": {
        "argv": ["git", "log", "-n", "15", "--oneline", "--decorate"],
        "description": "Show last 15 git commits",
        "timeout_s": 10,
        "allow_extra_args": False,
        "read_only": True,
    },
    "python_compileall": {
        "argv": ["python3", "-m", "compileall", "-q", "."],
        "description": "Syntax-check all Python files in workspace",
        "timeout_s": 30,
        "allow_extra_args": False,
        "read_only": True,
    },
    "pytest": {
        "argv": ["python3", "-m", "pytest", "-q"],
        "description": "Run pytest suite",
        "timeout_s": 120,
        "allow_extra_args": True,
        "read_only": True,
        "allowed_extra_flags": ["-k", "-x", "-q", "-v", "-l", "--lf", "--ff", "--maxfail"],
        "value_flags": ["-k", "--maxfail"],
    },
    "python_unittest": {
        "argv": ["python3", "-m", "unittest", "discover", "-v"],
        "description": "Run Python unittest discovery",
        "timeout_s": 120,
        "allow_extra_args": True,
        "read_only": True,
        "allowed_extra_flags": ["-k", "-v", "-f"],
        "value_flags": ["-k"],
    },
    "go_test": {
        "argv": ["go", "test", "./..."],
        "description": "Run Go tests",
        "timeout_s": 120,
        "allow_extra_args": True,
        "read_only": True,
        "allowed_extra_flags": ["-run", "-count", "-short", "-v", "-timeout"],
        "value_flags": ["-run", "-count", "-timeout"],
    },
    "npm_test": {
        "argv": ["npm", "test"],
        "description": "Run npm test script",
        "timeout_s": 120,
        "allow_extra_args": False,
        "read_only": False,
    },
    "cargo_check": {
        "argv": ["cargo", "check"],
        "description": "Run cargo check",
        "timeout_s": 120,
        "allow_extra_args": False,
        "read_only": True,
    },
}


def load_or_create_key(key_file: Optional[str], env_key: Optional[str] = None) -> str:
    if env_key and len(env_key.strip()) >= 32:
        return env_key.strip()
    if key_file:
        key_path = os.path.abspath(key_file)
        if os.path.isfile(key_path):
            with open(key_path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if len(existing) >= 32:
                return existing
        os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
        new_key = secrets.token_urlsafe(32)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_key + "\n")
        return new_key
    return secrets.token_urlsafe(32)


def parse_presets(raw_presets: Dict[str, Any]) -> Dict[str, CommandPreset]:
    presets: Dict[str, CommandPreset] = {}
    for name, spec in raw_presets.items():
        argv = spec.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
            raise ValueError(f"Invalid argv for preset '{name}'")
        presets[name] = CommandPreset(
            name=name,
            argv=list(argv),
            description=str(spec.get("description", "")),
            timeout_s=min(max(int(spec.get("timeout_s", 30)), 1), 180),
            allow_extra_args=bool(spec.get("allow_extra_args", False)),
            read_only=bool(spec.get("read_only", False)),
            allowed_extra_flags=[str(x) for x in spec.get("allowed_extra_flags", []) if isinstance(x, str)],
            value_flags=[str(x) for x in spec.get("value_flags", []) if isinstance(x, str)],
        )
    return presets


def validate_config_outside_workspaces(config_path: str, workspaces: Dict[str, WorkspaceSpec]) -> None:
    real_cfg = os.path.realpath(config_path)
    for ws in workspaces.values():
        real_root = os.path.realpath(ws.root)
        if real_cfg == real_root or real_cfg.startswith(real_root + os.sep):
            raise ValueError(
                f"Security refusal: config file ({real_cfg}) must NOT reside inside workspace '{ws.name}' ({real_root})."
            )


def load_nerve_config(
    *,
    config_path: Optional[str],
    cli_roots: Optional[List[str]] = None,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    key_file: Optional[str] = None,
    enable_shell_flag: bool = False,
    max_read_bytes: int = 96 * 1024,
    runtime_dir: str = ".runtime",
    log_file: Optional[str] = None,
    probe_ports: Optional[List[int]] = None,
) -> NerveConfig:
    raw: Dict[str, Any] = {}
    if config_path and os.path.isfile(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            raw = json.load(f)

    workspaces: Dict[str, WorkspaceSpec] = {}
    for name, item in raw.get("workspaces", {}).items():
        mode = str(item.get("mode", "rw")).lower()
        if mode not in ("ro", "rw"):
            raise ValueError(f"Workspace '{name}' has invalid mode '{mode}' (must be 'ro' or 'rw')")
        root = os.path.realpath(item["root"])
        if not os.path.isdir(root):
            raise ValueError(f"Workspace '{name}' root does not exist: {root}")
        workspaces[name] = WorkspaceSpec(
            name=name,
            root=root,
            mode=mode,
            description=str(item.get("description", "")),
        )

    for idx, entry in enumerate(cli_roots or []):
        mode = "rw"
        spec_str = entry
        if spec_str.endswith(":ro"):
            mode = "ro"
            spec_str = spec_str[:-3]
        elif spec_str.endswith(":rw"):
            mode = "rw"
            spec_str = spec_str[:-3]

        if "=" in spec_str:
            name, path = spec_str.split("=", 1)
            name = name.strip()
        else:
            path = spec_str
            base = os.path.basename(os.path.realpath(path)) or f"ws{idx+1}"
            name = base if base not in workspaces else f"{base}-{idx+1}"

        real_path = os.path.realpath(path)
        if not os.path.isdir(real_path):
            raise ValueError(f"CLI --root directory does not exist: {path}")
        workspaces[name] = WorkspaceSpec(name=name, root=real_path, mode=mode, description="CLI workspace")

    if not workspaces:
        raise ValueError("At least one workspace must be configured via --config or --root")

    if config_path and os.path.isfile(config_path):
        validate_config_outside_workspaces(config_path, workspaces)

    default_ws = raw.get("default_workspace")
    if not default_ws or default_ws not in workspaces:
        default_ws = next(iter(workspaces.keys()))

    raw_presets = raw.get("presets") if isinstance(raw.get("presets"), dict) else DEFAULT_PRESETS
    presets = parse_presets(raw_presets)

    enable_shell = bool(enable_shell_flag or raw.get("allow_shell_run", False))
    secret_key = load_or_create_key(key_file, os.environ.get("NERVE_SECRET_KEY"))

    ports: set = set()
    for p in list(raw.get("probe_ports", []) or []) + list(probe_ports or []):
        try:
            pi = int(p)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid probe port: {p!r}")
        if pi < 1 or pi > 65535:
            raise ValueError(f"probe port out of range: {pi}")
        ports.add(pi)

    return NerveConfig(
        workspaces=workspaces,
        default_workspace=default_ws,
        presets=presets,
        host=host,
        port=port,
        secret_key=secret_key,
        enable_shell=enable_shell,
        max_read_bytes=max_read_bytes,
        runtime_dir=os.path.abspath(runtime_dir),
        log_file=log_file,
        config_path=os.path.abspath(config_path) if config_path else None,
        probe_ports=frozenset(ports),
    )
