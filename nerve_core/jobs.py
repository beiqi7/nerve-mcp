"""Sync process runner, async background job manager (job_start/status/stop), and auto-verify detector."""

from __future__ import annotations

import datetime
import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CommandPreset


class _BoundedCapture:
    """Keep the first `head` bytes and the last `tail` bytes of a stream, counting the rest."""

    def __init__(self, head: int, tail: int) -> None:
        self._head_cap = head
        self._tail_cap = tail
        self._head = bytearray()
        self._tail = bytearray()
        self._total = 0
        self._lock = threading.Lock()

    def feed(self, chunk: bytes) -> None:
        with self._lock:
            self._total += len(chunk)
            room = self._head_cap - len(self._head)
            if room > 0:
                self._head += chunk[:room]
                chunk = chunk[room:]
            if chunk and self._tail_cap > 0:
                self._tail += chunk
                excess = len(self._tail) - self._tail_cap
                if excess > 0:
                    del self._tail[:excess]

    def render(self) -> Tuple[str, bool]:
        with self._lock:
            omitted = self._total - len(self._head) - len(self._tail)
            head = self._head.decode("utf-8", errors="replace")
            tail = self._tail.decode("utf-8", errors="replace")
        if omitted <= 0:
            return head + tail, False
        marker = f"\n... [truncated {omitted} bytes; kept first {self._head_cap}B and last {self._tail_cap}B] ...\n"
        return head + marker + tail, True


def _pump(pipe: Any, capture: _BoundedCapture) -> None:
    fd = pipe.fileno()
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return
            capture.feed(chunk)
    except OSError:
        return
    finally:
        pipe.close()


def _signal_group(pgid: int, sig: int) -> bool:
    """Send `sig` to a process group; False once the group no longer exists."""
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def terminate_process_group(proc: subprocess.Popen, grace_s: float = 1.5) -> None:
    # Children start with start_new_session=True, so the group id equals the leader's pid,
    # and the group can still be signalled after the leader exits and is reaped.
    pgid = proc.pid
    if not _signal_group(pgid, signal.SIGTERM):
        return
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        proc.poll()
        if not _signal_group(pgid, 0):
            return
        time.sleep(0.05)
    _signal_group(pgid, signal.SIGKILL)


def auto_detect_verify_preset(workspace_root: str, presets: Dict[str, CommandPreset]) -> Optional[str]:
    """Pick the most suitable allowlisted verification preset based on workspace project files."""
    candidates: List[Tuple[str, str]] = [
        ("Cargo.toml", "cargo_check"),
        ("go.mod", "go_test"),
        ("package.json", "npm_test"),
        ("pytest.ini", "pytest"),
        ("pyproject.toml", "pytest"),
    ]
    for marker, preset_name in candidates:
        if os.path.isfile(os.path.join(workspace_root, marker)) and preset_name in presets:
            return preset_name
    tests_dir = os.path.join(workspace_root, "tests")
    if os.path.isdir(tests_dir) and "python_unittest" in presets:
        try:
            if any(f.startswith("test_") and f.endswith(".py") for f in os.listdir(tests_dir)):
                return "python_unittest"
        except OSError:
            pass
    try:
        if any(f.endswith(".py") for f in os.listdir(workspace_root)):
            if "python_compileall" in presets:
                return "python_compileall"
    except OSError:
        pass
    if "git_status" in presets:
        return "git_status"
    return None


def sanitize_extra_args(preset: CommandPreset, extra_args: List[str]) -> List[str]:
    """Validate model-supplied extra_args against a preset's flag allowlist (fail-closed).

    Rejects any option not explicitly allowlisted and any bare positional argument, so a
    read-only preset cannot be steered into writing or executing outside the workspace
    (e.g. pytest --basetemp=..., -p plugin; unittest -s DIR; go test -exec).
    """
    if not isinstance(extra_args, list) or not all(isinstance(x, str) for x in extra_args):
        raise ValueError("'extra_args' must be an array of strings")
    allowed = set(preset.allowed_extra_flags)
    value_flags = set(preset.value_flags)
    clean: List[str] = []
    i = 0
    n = len(extra_args)
    while i < n:
        tok = extra_args[i]
        if not tok.startswith("-"):
            raise ValueError(
                f"Preset '{preset.name}': bare argument '{tok}' is not allowed via extra_args "
                f"(permitted flags: {sorted(allowed) or 'none'})."
            )
        flag, sep, _inline = tok.partition("=")
        if flag not in allowed:
            raise ValueError(
                f"Preset '{preset.name}': flag '{flag}' is not allowlisted (permitted: {sorted(allowed) or 'none'})."
            )
        clean.append(tok)
        if flag in value_flags and not sep:
            if i + 1 >= n:
                raise ValueError(f"Preset '{preset.name}': flag '{flag}' requires a value.")
            val = extra_args[i + 1]
            if val.startswith("-"):
                raise ValueError(f"Preset '{preset.name}': flag '{flag}' requires a non-flag value, got '{val}'.")
            clean.append(val)
            i += 2
            continue
        i += 1
    return clean


def effective_verify_argv(preset: CommandPreset, workspace_root: str) -> List[str]:
    """argv for an auto-verify run; inject a trusted unittest discovery dir so tests are actually found."""
    argv = list(preset.argv)
    if "unittest" in preset.argv and "discover" in preset.argv and "-s" not in argv:
        start = "tests" if os.path.isdir(os.path.join(workspace_root, "tests")) else "."
        argv += ["-s", start]
    return argv


def verify_ran_tests(preset: CommandPreset, result: Dict[str, Any]) -> Optional[bool]:
    """Best-effort: did the verification actually execute tests? None when not a test preset."""
    if "unittest" in preset.argv:
        combined = (result.get("stdout") or "") + (result.get("stderr") or "")
        if "Ran 0 tests" in combined:
            return False
        return "Ran " in combined
    if "pytest" in preset.argv:
        return result.get("exit_code") != 5  # pytest exit 5 = no tests collected
    return None


class SyncProcessManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: Set[subprocess.Popen] = set()

    def abort_all(self) -> int:
        with self._lock:
            procs = list(self._active)
        killed = 0
        for proc in procs:
            if proc.poll() is None:
                terminate_process_group(proc)
                killed += 1
        return killed

    def run(
        self,
        argv: List[str],
        cwd: str,
        timeout_s: float,
        *,
        head_bytes: int = 4 * 1024,
        tail_bytes: int = 12 * 1024,
    ) -> Dict[str, Any]:
        env = os.environ.copy()
        env.setdefault("LANG", "C.UTF-8")
        env.setdefault("LC_ALL", "C.UTF-8")
        env["GIT_TERMINAL_PROMPT"] = "0"

        t0 = time.monotonic()
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        with self._lock:
            self._active.add(proc)

        out_cap = _BoundedCapture(head_bytes, tail_bytes)
        err_cap = _BoundedCapture(head_bytes, tail_bytes)
        pumps = [
            threading.Thread(target=_pump, args=(proc.stdout, out_cap), daemon=True),
            threading.Thread(target=_pump, args=(proc.stderr, err_cap), daemon=True),
        ]
        for t in pumps:
            t.start()

        timed_out = False
        try:
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                terminate_process_group(proc)
                proc.wait()
            # A background grandchild may still hold the pipes open; give it the rest of the budget.
            pump_deadline = t0 + timeout_s
            for t in pumps:
                t.join(max(0.0, pump_deadline - time.monotonic()))
            if any(t.is_alive() for t in pumps):
                timed_out = True
                terminate_process_group(proc)
                for t in pumps:
                    t.join(2.0)
        finally:
            with self._lock:
                self._active.discard(proc)

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        stdout_str, stdout_trunc = out_cap.render()
        stderr_str, stderr_trunc = err_cap.render()

        return {
            "exit_code": proc.returncode,
            "timed_out": timed_out,
            "elapsed_ms": elapsed_ms,
            "stdout": stdout_str,
            "stderr": stderr_str,
            "stdout_truncated": stdout_trunc,
            "stderr_truncated": stderr_trunc,
        }


@dataclass
class BackgroundJob:
    job_id: str
    workspace: str
    subpath: str
    label: str
    argv: List[str]
    log_path: str
    started_at: float
    started_utc: str
    proc: subprocess.Popen
    log_handle: Any
    stopped_by_user: bool = False
    finished_at: Optional[float] = None


class JobManager:
    """Manages long-running background Linux jobs with incremental log tailing and clean process-group stop."""

    def __init__(self, jobs_dir: str, max_concurrent: int = 8) -> None:
        self.jobs_dir = jobs_dir
        self.max_concurrent = max_concurrent
        os.makedirs(self.jobs_dir, exist_ok=True)
        self._lock = threading.Lock()
        self._jobs: Dict[str, BackgroundJob] = {}

    def _refresh_state(self, job: BackgroundJob) -> str:
        rc = job.proc.poll()
        if rc is None:
            return "running"
        if job.finished_at is None:
            job.finished_at = time.time()
            try:
                job.log_handle.close()
            except Exception:
                pass
        return "killed" if job.stopped_by_user else "exited"

    def start(self, workspace: str, subpath: str, cwd: str, label: str, argv: List[str]) -> Dict[str, Any]:
        with self._lock:
            running = sum(1 for j in self._jobs.values() if self._refresh_state(j) == "running")
            if running >= self.max_concurrent:
                raise ValueError(f"Too many concurrent background jobs ({running}/{self.max_concurrent}). Stop one first.")

        job_id = "job-" + uuid.uuid4().hex[:8]
        log_path = os.path.join(self.jobs_dir, f"{job_id}.log")
        env = os.environ.copy()
        env.setdefault("LANG", "C.UTF-8")
        env.setdefault("LC_ALL", "C.UTF-8")
        env["PYTHONUNBUFFERED"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"

        log_handle = open(log_path, "wb")
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )
        job = BackgroundJob(
            job_id=job_id,
            workspace=workspace,
            subpath=subpath,
            label=label,
            argv=list(argv),
            log_path=log_path,
            started_at=time.time(),
            started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            proc=proc,
            log_handle=log_handle,
        )
        with self._lock:
            self._jobs[job_id] = job

        return {
            "job_id": job_id,
            "workspace": workspace,
            "subpath": subpath,
            "label": label,
            "pid": proc.pid,
            "status": "running",
            "started_utc": job.started_utc,
        }

    def list_jobs(self, workspace: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = list(self._jobs.values())
        items = []
        for j in sorted(jobs, key=lambda x: x.started_at, reverse=True):
            if workspace and j.workspace != workspace:
                continue
            st = self._refresh_state(j)
            end_t = j.finished_at or time.time()
            size = os.path.getsize(j.log_path) if os.path.isfile(j.log_path) else 0
            items.append(
                {
                    "job_id": j.job_id,
                    "workspace": j.workspace,
                    "subpath": j.subpath,
                    "label": j.label,
                    "pid": j.proc.pid,
                    "status": st,
                    "exit_code": j.proc.poll(),
                    "elapsed_s": round(end_t - j.started_at, 2),
                    "log_bytes": size,
                    "started_utc": j.started_utc,
                }
            )
        return items

    def get_status(
        self,
        job_id: str,
        *,
        offset_bytes: Optional[int] = None,
        tail_lines: int = 80,
        max_bytes: int = 32 * 1024,
    ) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise ValueError(f"Unknown job_id: {job_id}")

        status = self._refresh_state(job)
        end_t = job.finished_at or time.time()
        total_bytes = os.path.getsize(job.log_path) if os.path.isfile(job.log_path) else 0

        output_text = ""
        next_offset = total_bytes
        if os.path.isfile(job.log_path):
            with open(job.log_path, "rb") as f:
                if offset_bytes is not None:
                    start = min(max(int(offset_bytes), 0), total_bytes)
                    f.seek(start)
                    chunk = f.read(max_bytes)
                    next_offset = start + len(chunk)
                    output_text = chunk.decode("utf-8", errors="replace")
                else:
                    read_from = max(0, total_bytes - max_bytes)
                    f.seek(read_from)
                    chunk = f.read(max_bytes)
                    lines = chunk.decode("utf-8", errors="replace").splitlines()
                    output_text = "\n".join(lines[-tail_lines:])
                    next_offset = total_bytes

        return {
            "job_id": job.job_id,
            "workspace": job.workspace,
            "subpath": job.subpath,
            "label": job.label,
            "pid": job.proc.pid,
            "status": status,
            "exit_code": job.proc.poll(),
            "elapsed_s": round(end_t - job.started_at, 2),
            "log_total_bytes": total_bytes,
            "next_offset_bytes": next_offset,
            "output": output_text,
        }

    def stop(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise ValueError(f"Unknown job_id: {job_id}")

        was_running = job.proc.poll() is None
        if was_running:
            job.stopped_by_user = True
            terminate_process_group(job.proc)
            try:
                job.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        status = self._refresh_state(job)
        return {
            "job_id": job.job_id,
            "workspace": job.workspace,
            "was_running": was_running,
            "status": status,
            "exit_code": job.proc.poll(),
        }

    def stop_all(self) -> int:
        with self._lock:
            jobs = list(self._jobs.values())
        killed = 0
        for j in jobs:
            if j.proc.poll() is None:
                j.stopped_by_user = True
                terminate_process_group(j.proc)
                self._refresh_state(j)
                killed += 1
        return killed
