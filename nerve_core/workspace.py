"""Multi-workspace hard sandbox, unified .nerve/ storage (snapshots + memory), stack detection, and ledger."""

from __future__ import annotations

import datetime
import difflib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .config import WorkspaceSpec

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".nerve",
        "node_modules",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

INTERNAL_DIR = ".nerve"
MAX_MEMORY_BYTES = 32 * 1024


class SandboxError(ValueError):
    """Raised on path traversal, symlink escape, or read-only violation."""


def detect_project_manifest(root: str) -> Dict[str, Any]:
    """Extract concise tech-stack and runnable script hints from common Linux project manifests."""
    stack: List[str] = []
    scripts: Dict[str, str] = {}
    manifests: List[str] = []

    pkg_path = os.path.join(root, "package.json")
    if os.path.isfile(pkg_path):
        stack.append("node")
        manifests.append("package.json")
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as f:
                pkg = json.load(f)
            if isinstance(pkg.get("scripts"), dict):
                for k, v in list(pkg["scripts"].items())[:15]:
                    scripts[f"npm:{k}"] = str(v)[:120]
        except Exception:
            pass

    if os.path.isfile(os.path.join(root, "pyproject.toml")):
        stack.append("python")
        manifests.append("pyproject.toml")
    elif os.path.isfile(os.path.join(root, "requirements.txt")):
        stack.append("python")
        manifests.append("requirements.txt")

    if os.path.isfile(os.path.join(root, "go.mod")):
        stack.append("go")
        manifests.append("go.mod")

    if os.path.isfile(os.path.join(root, "Cargo.toml")):
        stack.append("rust")
        manifests.append("Cargo.toml")

    for df in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml"):
        if os.path.isfile(os.path.join(root, df)):
            if "docker" not in stack:
                stack.append("docker")
            manifests.append(df)

    makefile = os.path.join(root, "Makefile")
    if os.path.isfile(makefile):
        manifests.append("Makefile")
        try:
            with open(makefile, "r", encoding="utf-8", errors="replace") as f:
                content = f.read(16384)
            targets = re.findall(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", content, flags=re.MULTILINE)
            for t in targets[:15]:
                if not t.startswith("."):
                    scripts[f"make:{t}"] = f"make {t}"
        except Exception:
            pass

    return {"stack": stack, "manifests": manifests, "scripts": scripts}


class WorkspaceSandbox:
    def __init__(self, spec: WorkspaceSpec) -> None:
        if not spec.root or not os.path.isdir(spec.root):
            raise ValueError(f"Workspace '{spec.name}' root does not exist: {spec.root}")
        self.name = spec.name
        self.root = os.path.realpath(spec.root)
        self.mode = spec.mode  # "ro" or "rw"
        self.description = spec.description
        self.nerve_dir = os.path.join(self.root, INTERNAL_DIR)
        self.snapshots_dir = os.path.join(self.nerve_dir, "snapshots")
        self.memory_path = os.path.join(self.nerve_dir, "memory.md")

    @property
    def is_writable(self) -> bool:
        return self.mode == "rw"

    def require_writable(self, op: str) -> None:
        if not self.is_writable:
            raise SandboxError(f"Workspace '{self.name}' is read-only (mode=ro); operation '{op}' denied.")

    def resolve(self, rel_path: str, *, allow_root: bool = False, allow_missing: bool = False) -> str:
        if not isinstance(rel_path, str):
            raise SandboxError("Path must be a string")
        cleaned = rel_path.strip()
        if cleaned in ("", "."):
            if allow_root:
                return self.root
            raise SandboxError("Path cannot be empty or workspace root")
        if os.path.isabs(cleaned):
            raise SandboxError(f"Absolute paths are forbidden: {rel_path}")
        if "\x00" in cleaned:
            raise SandboxError("NUL byte in path")

        norm = os.path.normpath(cleaned)
        parts = norm.split(os.sep)
        if any(p == ".." for p in parts):
            raise SandboxError(f"Parent directory traversal ('..') is forbidden: {rel_path}")
        if parts and parts[0] in (".git", INTERNAL_DIR):
            raise SandboxError(f"Access to internal directory '{parts[0]}' is forbidden: {rel_path}")

        joined = os.path.join(self.root, norm)

        if allow_missing and not os.path.lexists(joined):
            probe = joined
            while not os.path.lexists(probe):
                parent = os.path.dirname(probe)
                if parent == probe:
                    break
                probe = parent
            real_ancestor = os.path.realpath(probe)
            if not (real_ancestor == self.root or real_ancestor.startswith(self.root + os.sep)):
                raise SandboxError(f"Symlink escape detected for path: {rel_path}")
            real_target = os.path.realpath(joined)
            if not (real_target == self.root or real_target.startswith(self.root + os.sep)):
                raise SandboxError(f"Path resolves outside workspace '{self.name}': {rel_path}")
            rel_real = os.path.relpath(real_target, self.root)
            real_parts = rel_real.split(os.sep)
            if real_parts and real_parts[0] in (".git", INTERNAL_DIR):
                raise SandboxError(f"Path resolves into restricted directory '{real_parts[0]}': {rel_path}")
            return real_target

        real_target = os.path.realpath(joined)
        if real_target == self.root:
            if allow_root:
                return self.root
            raise SandboxError("Target resolves to workspace root")
        if not real_target.startswith(self.root + os.sep):
            raise SandboxError(f"Path escapes workspace '{self.name}' (symlink or traversal): {rel_path}")

        rel_real = os.path.relpath(real_target, self.root)
        real_parts = rel_real.split(os.sep)
        if real_parts and real_parts[0] in (".git", INTERNAL_DIR):
            raise SandboxError(f"Path resolves into restricted directory '{real_parts[0]}': {rel_path}")

        return real_target

    def relpath(self, abs_path: str) -> str:
        return os.path.relpath(abs_path, self.root).replace(os.sep, "/")

    def atomic_write(self, target_path: str, content_bytes: bytes) -> None:
        parent = os.path.dirname(target_path)
        os.makedirs(parent, exist_ok=True)
        existing_mode: Optional[int] = None
        if os.path.isfile(target_path):
            existing_mode = os.stat(target_path).st_mode & 0o777
        fd, tmp_path = tempfile.mkstemp(prefix=".nerve-tmp-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(content_bytes)
                f.flush()
                os.fsync(f.fileno())
            if existing_mode is not None:
                os.chmod(tmp_path, existing_mode)
            os.replace(tmp_path, target_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise

    # --- Persistent Workspace Memory (.nerve/memory.md) ---

    def read_memory(self) -> str:
        if not os.path.isfile(self.memory_path):
            return ""
        with open(self.memory_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(MAX_MEMORY_BYTES)

    def write_memory(self, action: str, content: str) -> Dict[str, Any]:
        self.require_writable("ws_memory")
        if action == "append":
            existing = self.read_memory()
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            addition = f"\n\n### [{ts}]\n{content.strip()}\n"
            merged = (existing.rstrip() + addition).lstrip() if existing.strip() else addition.lstrip()
        elif action == "replace":
            merged = content
        else:
            raise ValueError(f"Invalid memory write action: {action}")

        encoded = merged.encode("utf-8")
        if len(encoded) > MAX_MEMORY_BYTES:
            raise ValueError(f"Workspace memory exceeds {MAX_MEMORY_BYTES} bytes limit (got {len(encoded)} bytes).")
        os.makedirs(self.nerve_dir, exist_ok=True)
        self.atomic_write(self.memory_path, encoded)
        return {"workspace": self.name, "file": f"{INTERNAL_DIR}/memory.md", "bytes": len(encoded)}

    # --- Atomic Snapshots (.nerve/snapshots/) ---

    def create_snapshot(
        self,
        existing_files: List[Tuple[str, bytes]],
        created_relpaths: List[str],
        summary: str,
    ) -> str:
        os.makedirs(self.snapshots_dir, exist_ok=True)
        snap_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
        snap_dir = os.path.join(self.snapshots_dir, snap_id)
        files_dir = os.path.join(snap_dir, "files")
        os.makedirs(files_dir, exist_ok=True)

        manifest_files: List[Dict[str, Any]] = []
        for idx, (rel_p, raw_bytes) in enumerate(existing_files):
            blob_name = f"{idx:04d}.blob"
            with open(os.path.join(files_dir, blob_name), "wb") as f:
                f.write(raw_bytes)
            manifest_files.append({"relpath": rel_p, "blob": blob_name, "existed": True})

        for rel_p in created_relpaths:
            manifest_files.append({"relpath": rel_p, "blob": None, "existed": False})

        manifest = {
            "snapshot_id": snap_id,
            "workspace": self.name,
            "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "summary": summary,
            "files": manifest_files,
        }
        with open(os.path.join(snap_dir, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)

        return snap_id

    def list_snapshots(self) -> List[Dict[str, Any]]:
        if not os.path.isdir(self.snapshots_dir):
            return []
        result: List[Dict[str, Any]] = []
        for name in sorted(os.listdir(self.snapshots_dir)):
            mpath = os.path.join(self.snapshots_dir, name, "manifest.json")
            if os.path.isfile(mpath):
                try:
                    with open(mpath, "r", encoding="utf-8") as f:
                        m = json.load(f)
                    result.append(
                        {
                            "snapshot_id": m.get("snapshot_id", name),
                            "created_utc": m.get("created_utc", ""),
                            "summary": m.get("summary", ""),
                            "files": [x["relpath"] for x in m.get("files", [])],
                        }
                    )
                except Exception:
                    pass
        return result

    def diff_snapshot(self, snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        snaps = self.list_snapshots()
        if not snaps:
            raise ValueError(f"No snapshots available in '{self.name}/.nerve/snapshots/'")
        snap_ids = [s["snapshot_id"] for s in snaps]
        target_id = snapshot_id or snap_ids[-1]
        if target_id not in snap_ids:
            raise ValueError(f"Snapshot '{target_id}' not found.")

        snap_dir = os.path.join(self.snapshots_dir, target_id)
        with open(os.path.join(snap_dir, "manifest.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)

        diffs: Dict[str, str] = {}
        for item in manifest.get("files", []):
            rel_p = item["relpath"]
            abs_p = self.resolve(rel_p, allow_missing=True)
            before = ""
            if item.get("existed"):
                with open(os.path.join(snap_dir, "files", item["blob"]), "rb") as bf:
                    before = bf.read().decode("utf-8", errors="replace")
            after = ""
            if os.path.isfile(abs_p):
                with open(abs_p, "rb") as af:
                    after = af.read().decode("utf-8", errors="replace")
            diff_lines = difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                fromfile=f"snapshot/{rel_p}" if item.get("existed") else "/dev/null",
                tofile=f"current/{rel_p}" if os.path.isfile(abs_p) else "/dev/null",
            )
            diffs[rel_p] = "".join(diff_lines)

        return {
            "workspace": self.name,
            "snapshot_id": target_id,
            "summary": manifest.get("summary", ""),
            "created_utc": manifest.get("created_utc", ""),
            "diffs_against_current": diffs,
        }

    def restore_snapshot(self, snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        self.require_writable("snapshot_manage(restore)")
        snaps = self.list_snapshots()
        if not snaps:
            raise ValueError(f"No snapshots available in '{self.name}/.nerve/snapshots/'")
        snap_ids = [s["snapshot_id"] for s in snaps]
        target_id = snapshot_id or snap_ids[-1]
        if target_id not in snap_ids:
            raise ValueError(f"Snapshot '{target_id}' not found. Available: {snap_ids[-5:]}")

        snap_dir = os.path.join(self.snapshots_dir, target_id)
        with open(os.path.join(snap_dir, "manifest.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)

        restored: List[str] = []
        removed: List[str] = []
        for item in manifest.get("files", []):
            rel_p = item["relpath"]
            abs_p = self.resolve(rel_p, allow_missing=True)
            if item.get("existed"):
                with open(os.path.join(snap_dir, "files", item["blob"]), "rb") as bf:
                    data = bf.read()
                self.atomic_write(abs_p, data)
                restored.append(rel_p)
            else:
                if os.path.isfile(abs_p) or os.path.islink(abs_p):
                    os.unlink(abs_p)
                    removed.append(rel_p)

        shutil.rmtree(snap_dir, ignore_errors=True)
        return {
            "workspace": self.name,
            "snapshot_id": target_id,
            "restored_files": restored,
            "removed_created_files": removed,
            "remaining_snapshots": len(self.list_snapshots()),
        }

    def prune_snapshots(self, keep_last: int = 5) -> Dict[str, Any]:
        self.require_writable("snapshot_manage(prune)")
        snaps = self.list_snapshots()
        keep = max(int(keep_last), 0)
        to_delete = snaps[:-keep] if keep > 0 else snaps
        pruned: List[str] = []
        for s in to_delete:
            sid = s["snapshot_id"]
            shutil.rmtree(os.path.join(self.snapshots_dir, sid), ignore_errors=True)
            pruned.append(sid)
        return {
            "workspace": self.name,
            "pruned_count": len(pruned),
            "pruned_ids": pruned,
            "remaining_snapshots": len(self.list_snapshots()),
        }


class WorkspaceRegistry:
    def __init__(self, specs: Dict[str, WorkspaceSpec], default_workspace: str) -> None:
        self._lock = threading.Lock()
        self.workspaces: Dict[str, WorkspaceSandbox] = {
            name: WorkspaceSandbox(spec) for name, spec in specs.items()
        }
        self.default_workspace = default_workspace
        self._ledger: List[Dict[str, Any]] = []

    def get(self, name: Optional[str] = None) -> WorkspaceSandbox:
        with self._lock:
            target = (name or "").strip() or self.default_workspace
            if target not in self.workspaces:
                avail = ", ".join(sorted(self.workspaces.keys()))
                raise ValueError(f"Unknown workspace '{target}'. Registered workspaces: {avail}")
            return self.workspaces[target]

    def set_mode(self, name: str, mode: str) -> Dict[str, Any]:
        if mode not in ("ro", "rw"):
            raise ValueError("mode must be 'ro' or 'rw'")
        with self._lock:
            ws = self.workspaces.get(name)
            if ws is None:
                raise ValueError(f"Unknown workspace '{name}'")
            ws.mode = mode
            return {"name": ws.name, "mode": ws.mode}

    def summary_list(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.workspaces.items())
            default_ws = self.default_workspace
        out = []
        for name, ws in items:
            out.append(
                {
                    "name": name,
                    "default": name == default_ws,
                    "mode": ws.mode,
                    "root": ws.root,
                    "description": ws.description,
                    "has_memory": os.path.isfile(ws.memory_path),
                    "snapshots": len(ws.list_snapshots()),
                }
            )
        return out

    def record_ledger(self, workspace: str, action: str, detail: Dict[str, Any]) -> None:
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "workspace": workspace,
            "action": action,
            **detail,
        }
        with self._lock:
            self._ledger.append(entry)
            if len(self._ledger) > 150:
                self._ledger = self._ledger[-150:]

    def recent_ledger(self, workspace: Optional[str] = None, limit: int = 12) -> List[Dict[str, Any]]:
        with self._lock:
            items = self._ledger if not workspace else [e for e in self._ledger if e.get("workspace") == workspace]
            return list(items[-limit:])
