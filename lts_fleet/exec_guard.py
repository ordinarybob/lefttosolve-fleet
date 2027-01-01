"""Fail-closed sandboxed execution guard for allowlisted auxiliary search runtimes.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from .armada.contracts import ArmadaError, ERR_SANDBOX_UNAVAILABLE
from .config import (
    WIN_RESERVED_DEVICE_NAMES,
    build_clean_subprocess_env,
    is_link_or_junction,
    which_no_cwd,
)
from .resources import (
    _assign_win_job,
    _close_win_handle,
    _create_win_kill_on_close_job,
    hidden_subprocess_kwargs,
    terminate_process_tree,
)

ALLOWED_SEARCH_RUNTIMES: tuple[str, ...] = ("python3", "python", "g++", "cadical", "kissat")
DEFAULT_MAX_INPUT_BYTES: int = 4 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES: int = 4 * 1024 * 1024
DEFAULT_MAX_FILE_COUNT: int = 256
_BWRAP_MINIMAL_RO_PATHS: tuple[str, ...] = ("/usr", "/bin", "/lib", "/lib64", "/etc/alternatives")
_EXEC_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {"PATH", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"}
)
_MIN_RLIMIT_FSIZE_BYTES: int = 16 * 1024 * 1024
_BWRAP_PROBE_CACHE_TTL_SEC: float = 30.0
_BWRAP_PROBE_LOCK = threading.Lock()
_BWRAP_PROBE_CACHE: tuple[float, list[str] | None] | None = None

_SHELL_META_RE = re.compile(r"[;&|`$<>(){}\[\]*?!'\"~#^%]")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_READ_CHUNK_BYTES: int = 65536


def validate_relative_workspace_files(
    files: dict[str, str] | None,
    *,
    max_total_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    max_file_count: int = DEFAULT_MAX_FILE_COUNT,
) -> list[tuple[PurePosixPath, bytes]]:
    """Validate submitted relative files and return normalized `(rel_path, utf8_bytes)` entries."""
    if files is None:
        return []
    if not isinstance(files, dict):
        raise ArmadaError(400, "invalid_files", "files must be a mapping of relative path -> text content.")
    if len(files) > max_file_count:
        raise ArmadaError(
            400,
            "too_many_files",
            f"Submitted files exceed {max_file_count}-file limit.",
        )

    total_bytes = 0
    out: list[tuple[PurePosixPath, bytes]] = []
    seen: set[str] = set()
    for raw_name, raw_content in files.items():
        if not isinstance(raw_name, str) or not isinstance(raw_content, str):
            raise ArmadaError(400, "invalid_files", "file paths and contents must be strings.")
        if not raw_name or _CTRL_CHAR_RE.search(raw_name):
            raise ArmadaError(400, "invalid_file_path", f"Invalid file path {raw_name!r}.")
        if "\\" in raw_name or ":" in raw_name or raw_name.startswith("/"):
            raise ArmadaError(400, "invalid_file_path", f"Unsafe file path {raw_name!r}.")
        rel = PurePosixPath(raw_name)
        if rel.is_absolute() or not rel.parts:
            raise ArmadaError(400, "invalid_file_path", f"File path must be relative: {raw_name!r}.")
        for part in rel.parts:
            if not part or part in (".", "..") or part.endswith(".") or part.endswith(" "):
                raise ArmadaError(400, "invalid_file_path", f"Traversal or invalid segment in {raw_name!r}.")
            if part.split(".", 1)[0].upper() in WIN_RESERVED_DEVICE_NAMES:
                raise ArmadaError(400, "invalid_file_path", f"Reserved device name in {raw_name!r}.")
        norm_key = rel.as_posix().lower() if sys.platform == "win32" else rel.as_posix()
        if norm_key in seen:
            raise ArmadaError(400, "invalid_file_path", f"Duplicate normalized file path {raw_name!r}.")
        seen.add(norm_key)

        data = raw_content.encode("utf-8")
        total_bytes += len(data)
        if total_bytes > max_total_bytes:
            raise ArmadaError(
                413,
                "input_too_large",
                f"Submitted files exceed {max_total_bytes}-byte limit.",
            )
        out.append((rel, data))
    return out


def write_validated_files(root: Path, entries: Sequence[tuple[PurePosixPath, bytes]]) -> set[str]:
    """Write pre-validated files strictly inside `root`, rejecting symlink or junction escapes."""
    resolved_root = root.resolve()
    written: set[str] = set()
    for rel, data in entries:
        cur = resolved_root
        for part in rel.parts[:-1]:
            cur = cur / part
            if is_link_or_junction(cur):
                raise ArmadaError(400, "symlink_escape", f"Refusing symlink/junction directory {rel.as_posix()!r}.")
            try:
                cur.mkdir(exist_ok=True)
            except OSError as exc:
                raise ArmadaError(
                    400,
                    "file_write_failed",
                    f"Failed to create directory for {rel.as_posix()!r}: {exc}",
                ) from exc
            if is_link_or_junction(cur) or not cur.resolve().is_relative_to(resolved_root):
                raise ArmadaError(400, "symlink_escape", f"Directory escaped workspace root: {rel.as_posix()!r}.")

        dest = cur / rel.parts[-1]
        if is_link_or_junction(dest):
            raise ArmadaError(400, "symlink_escape", f"Refusing symlink/junction file {rel.as_posix()!r}.")
        if not dest.resolve().is_relative_to(resolved_root) or dest.resolve() == resolved_root:
            raise ArmadaError(400, "symlink_escape", f"File path escaped workspace root: {rel.as_posix()!r}.")

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if nofollow:
            flags |= nofollow
        try:
            fd = os.open(os.fspath(dest), flags, 0o600)
        except OSError as exc:
            raise ArmadaError(400, "file_write_failed", f"Failed to write {rel.as_posix()!r}: {exc}") from exc
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        written.add(rel.as_posix())
    return written


def _bwrap_ro_bind_args() -> list[str]:
    args: list[str] = []
    for ro_path in _BWRAP_MINIMAL_RO_PATHS:
        if Path(ro_path).exists():
            args.extend(["--ro-bind", ro_path, ro_path])
    return args


def _bwrap_hardened_flags() -> list[str]:
    return [
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--tmpfs",
        "/tmp",
        *_bwrap_ro_bind_args(),
        "--dev",
        "/dev",
        "--proc",
        "/proc",
    ]


def _invalidate_sandbox_probe_cache() -> None:
    global _BWRAP_PROBE_CACHE
    with _BWRAP_PROBE_LOCK:
        _BWRAP_PROBE_CACHE = None


def _default_sandbox_probe() -> list[str] | None:
    """Probe Linux `bwrap` with hardened namespaces and minimal read-only binds (fail-closed, TTL-cached)."""
    global _BWRAP_PROBE_CACHE
    if not sys.platform.startswith("linux"):
        return None
    now = time.monotonic()
    with _BWRAP_PROBE_LOCK:
        if _BWRAP_PROBE_CACHE is not None and (now - _BWRAP_PROBE_CACHE[0]) < _BWRAP_PROBE_CACHE_TTL_SEC:
            cached = _BWRAP_PROBE_CACHE[1]
            return list(cached) if cached is not None else None
    clean_env = build_clean_subprocess_env(os.environ)
    true_bin = "/bin/true" if Path("/bin/true").is_file() else (which_no_cwd("true", path=clean_env.get("PATH")) or "true")

    bwrap = which_no_cwd("bwrap", path=clean_env.get("PATH"))
    result: list[str] | None = None
    if bwrap:
        prefix = [bwrap, *_bwrap_hardened_flags()]
        try:
            res = subprocess.run(
                [*prefix, "--", true_bin],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=clean_env,
                timeout=3,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if res.returncode == 0:
                result = prefix
        except (OSError, subprocess.TimeoutExpired):
            result = None
    with _BWRAP_PROBE_LOCK:
        _BWRAP_PROBE_CACHE = (time.monotonic(), list(result) if result is not None else None)
    return list(result) if result is not None else None


def _create_win_limited_job_checked(max_ram_mb: int, *, require_memory_limit: bool = True) -> tuple[Any, bool]:
    """Create a Win32 kill-on-close Job Object with a job memory cap.

    When `require_memory_limit` is True and the memory limit cannot be configured,
    the Job handle is closed and `(None, False)` is returned so callers fail closed.
    """
    if sys.platform != "win32":
        return None, False
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(f"f{i}", ctypes.c_ulonglong) for i in range(6)]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None, False
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_JOB_MEMORY (0x0200)
        info.BasicLimitInformation.LimitFlags = 0x2000 | 0x0200
        info.JobMemoryLimit = max(1, int(max_ram_mb)) * 1024 * 1024
        ok = k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        if ok:
            return job, True
        k32.CloseHandle(job)
    except Exception:
        pass
    if require_memory_limit:
        return None, False
    return _create_win_kill_on_close_job(), False


def _create_win_limited_job(max_ram_mb: int) -> Any:
    """Create a Win32 kill-on-close Job Object with a best-effort job memory limit."""
    job, _limited = _create_win_limited_job_checked(max_ram_mb, require_memory_limit=False)
    return job


def _feed_stdin(stream: BinaryIO | None, data: bytes) -> None:
    if stream is None:
        return
    try:
        stream.write(data)
        stream.flush()
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _drain_pipe_capped(stream: BinaryIO | None, max_bytes: int, bucket: dict[str, Any]) -> None:
    """Drain a subprocess pipe without blocking the child while keeping at most `max_bytes`."""
    chunks: list[bytes] = []
    kept = 0
    truncated = False
    if stream is not None:
        try:
            while True:
                data = stream.read(_READ_CHUNK_BYTES)
                if not data:
                    break
                if kept < max_bytes:
                    take = min(len(data), max_bytes - kept)
                    chunks.append(data[:take])
                    kept += take
                    if take < len(data):
                        truncated = True
                else:
                    truncated = True
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass
    bucket["data"] = b"".join(chunks)
    bucket["truncated"] = truncated


def _collect_artifacts(
    root: Path,
    submitted: set[str],
    max_bytes: int,
    *,
    max_files: int = DEFAULT_MAX_FILE_COUNT,
) -> tuple[dict[str, str], int, bool]:
    """Collect newly created regular non-hardlinked files under `root` up to byte and count caps."""
    resolved_root = root.resolve()
    artifacts: dict[str, str] = {}
    used_bytes = 0
    truncated = False
    candidates: list[tuple[str, Path]] = []

    for cur_s, dirs, files in os.walk(resolved_root, topdown=True, followlinks=False):
        cur_p = Path(cur_s)
        dirs[:] = sorted(d for d in dirs if not is_link_or_junction(cur_p / d))
        for fname in sorted(files):
            fp = cur_p / fname
            if is_link_or_junction(fp):
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                continue
            try:
                rel = fp.resolve().relative_to(resolved_root).as_posix()
            except (OSError, RuntimeError, ValueError):
                continue
            if rel in submitted:
                continue
            if len(candidates) >= max_files:
                truncated = True
                break
            candidates.append((rel, fp))
        if truncated:
            dirs[:] = []
            break

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for rel, fp in candidates:
        if len(artifacts) >= max_files:
            truncated = True
            break
        remaining = max_bytes - used_bytes
        if remaining <= 0:
            truncated = True
            break
        try:
            fd = os.open(os.fspath(fp), open_flags)
        except OSError:
            continue
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                os.close(fd)
                continue
            with os.fdopen(fd, "rb") as fh:
                raw = fh.read(remaining + 1)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            continue
        if len(raw) > remaining:
            raw = raw[:remaining]
            truncated = True
        used_bytes += len(raw)
        artifacts[rel] = raw.decode("utf-8", errors="replace")

    return artifacts, used_bytes, truncated


class ExecGuard:
    """Enforces double opt-in, runtime allowlist, scrubbed env, sandbox isolation, and hard resource caps."""

    def __init__(
        self,
        *,
        config_enabled: bool = False,
        cli_enabled: bool = False,
        max_ram_mb: int = 16384,
        max_sec: int = 300,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        allow_unsandboxed: bool = False,
        sandbox_probe: Callable[[], list[str] | None] | None = None,
    ) -> None:
        self.config_enabled = bool(config_enabled)
        self.cli_enabled = bool(cli_enabled)
        self.max_ram_mb = max(1, int(max_ram_mb))
        self.max_sec = max(1, int(max_sec))
        self.max_output_bytes = max(1, int(max_output_bytes))
        self.allow_unsandboxed = bool(allow_unsandboxed)
        self._sandbox_probe = sandbox_probe

    @property
    def is_enabled(self) -> bool:
        return self.config_enabled and self.cli_enabled

    def require_enabled(self) -> None:
        if not self.is_enabled:
            raise ArmadaError(
                403,
                "exec_search_disabled",
                "exec-search is disabled; both config enable_exec_search=true and CLI opt-in are required.",
            )

    def validate_executable(self, executable: Any) -> str:
        if not isinstance(executable, str) or not executable:
            raise ArmadaError(400, "disallowed_runtime", f"Invalid runtime executable {executable!r}.")
        if (
            "/" in executable
            or "\\" in executable
            or any(ch.isspace() for ch in executable)
            or _CTRL_CHAR_RE.search(executable)
            or _SHELL_META_RE.search(executable)
            or executable not in ALLOWED_SEARCH_RUNTIMES
        ):
            raise ArmadaError(
                400,
                "disallowed_runtime",
                f"Runtime {executable!r} is not in allowlist {ALLOWED_SEARCH_RUNTIMES}.",
            )
        return executable

    def _resolve_sandbox_prefix(self) -> tuple[list[str] | None, str]:
        if self._sandbox_probe is not None:
            raw_prefix = self._sandbox_probe()
            if not raw_prefix:
                return None, "unsandboxed"
            prefix = [str(part) for part in raw_prefix if str(part)]
            if not prefix:
                return None, "unsandboxed"
            head = Path(prefix[0]).name.lower()
            if head in ("bwrap", "bwrap.exe"):
                return prefix, "bwrap"
            if head in ("unshare", "unshare.exe"):
                return None, "unsandboxed"
            return prefix, "custom"

        if not sys.platform.startswith("linux"):
            return None, "unsandboxed"
        prefix = _default_sandbox_probe()
        if not prefix:
            return None, "unsandboxed"
        return prefix, "bwrap"

    def _build_command(
        self,
        prefix: list[str] | None,
        exe: str,
        args: Sequence[str],
        tmpdir: Path,
    ) -> list[str]:
        if not prefix:
            return [exe, *args]
        head = Path(prefix[0]).name.lower()
        cmd_prefix = list(prefix)
        if head in ("bwrap", "bwrap.exe") and "--bind" not in cmd_prefix:
            extra: list[str] = []
            for flag in (
                "--unshare-net",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--die-with-parent",
                "--new-session",
            ):
                if flag not in cmd_prefix:
                    extra.append(flag)
            if "--tmpfs" not in cmd_prefix:
                extra.extend(["--tmpfs", "/tmp"])
            if "--ro-bind" not in cmd_prefix:
                extra.extend(_bwrap_ro_bind_args())
            if "--dev" not in cmd_prefix:
                extra.extend(["--dev", "/dev"])
            if "--proc" not in cmd_prefix:
                extra.extend(["--proc", "/proc"])
            extra.extend(["--bind", str(tmpdir), str(tmpdir), "--chdir", str(tmpdir)])
            if "--" in cmd_prefix:
                sep = cmd_prefix.index("--")
                cmd_prefix = cmd_prefix[:sep] + extra + cmd_prefix[sep:]
            else:
                cmd_prefix = cmd_prefix + extra + ["--"]
        return [*cmd_prefix, exe, *args]

    def _make_preexec_fn(self, timeout_sec: float) -> Callable[[], None] | None:
        if os.name != "posix":
            return None
        import resource

        mem_bytes = self.max_ram_mb * 1024 * 1024
        cpu_limit = max(1, math.ceil(timeout_sec)) + 5
        fsize_limit = max(self.max_output_bytes * 4, _MIN_RLIMIT_FSIZE_BYTES)
        is_linux = sys.platform.startswith("linux")

        def _set_cap(res_id: int, target: int, *, best_effort: bool = False) -> None:
            try:
                soft_cur, hard_cur = resource.getrlimit(res_id)
                eff_hard = (
                    target
                    if hard_cur == resource.RLIM_INFINITY or hard_cur < 0
                    else min(target, hard_cur)
                )
                eff_soft = (
                    min(soft_cur, eff_hard)
                    if (soft_cur != resource.RLIM_INFINITY and soft_cur >= 0)
                    else eff_hard
                )
                resource.setrlimit(res_id, (eff_soft, eff_hard))
            except (OSError, ValueError):
                if not best_effort:
                    raise

        def _apply_limits() -> None:
            os.setsid()
            # Linux enforces virtual-address, CPU, and file-size caps without per-UID
            # RLIMIT_NPROC (which would starve or EAGAIN-fail sibling processes under
            # the same host user). macOS/XNU rejects RLIMIT_AS below dyld mappings and
            # does not enforce memory or process-count rlimits here.
            if is_linux:
                _set_cap(resource.RLIMIT_AS, mem_bytes, best_effort=False)
                _set_cap(resource.RLIMIT_CPU, cpu_limit, best_effort=False)
                fsize_res = getattr(resource, "RLIMIT_FSIZE", None)
                if fsize_res is not None:
                    _set_cap(fsize_res, fsize_limit, best_effort=False)
            else:
                _set_cap(resource.RLIMIT_CPU, cpu_limit, best_effort=True)
                fsize_res = getattr(resource, "RLIMIT_FSIZE", None)
                if fsize_res is not None:
                    _set_cap(fsize_res, fsize_limit, best_effort=True)

        return _apply_limits

    def _wrap_linux_prlimit(
        self,
        cmd: list[str],
        timeout_sec: float,
        env: dict[str, str],
    ) -> list[str] | None:
        if not sys.platform.startswith("linux") or self._sandbox_probe is not None:
            return None
        prlimit_bin = which_no_cwd("prlimit", path=env.get("PATH"))
        if not prlimit_bin:
            return None
        mem_bytes = self.max_ram_mb * 1024 * 1024
        cpu_limit = max(1, math.ceil(timeout_sec)) + 5
        fsize_limit = max(self.max_output_bytes * 4, _MIN_RLIMIT_FSIZE_BYTES)
        # Apply prlimit inside bwrap when possible so bwrap setup itself stays unconstrained.
        if "--" in cmd:
            sep = cmd.index("--")
            head = cmd[: sep + 1]
            tail = cmd[sep + 1 :]
            if tail:
                return [
                    *head,
                    prlimit_bin,
                    f"--as={mem_bytes}",
                    f"--cpu={cpu_limit}",
                    f"--fsize={fsize_limit}",
                    "--",
                    *tail,
                ]
        return [
            prlimit_bin,
            f"--as={mem_bytes}",
            f"--cpu={cpu_limit}",
            f"--fsize={fsize_limit}",
            "--",
            *cmd,
        ]

    def run(
        self,
        executable: str,
        args: Sequence[str] = (),
        *,
        files: dict[str, str] | None = None,
        timeout_sec: float | None = None,
        stdin_text: str | None = None,
    ) -> dict[str, Any]:
        """Execute an allowlisted runtime inside an isolated temp workspace under strict caps."""
        self.require_enabled()
        exe_name = self.validate_executable(executable)

        if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
            raise ArmadaError(400, "invalid_args", "args must be a sequence of strings.")
        clean_args: list[str] = []
        for item in args:
            if not isinstance(item, str) or "\x00" in item:
                raise ArmadaError(400, "invalid_args", "arguments must be strings without NUL bytes.")
            clean_args.append(item)

        if timeout_sec is None:
            eff_timeout = float(self.max_sec)
        else:
            if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)):
                raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_sec!r}.")
            try:
                eff_timeout = float(timeout_sec)
            except OverflowError as exc:
                raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_sec!r}.") from exc
            if not math.isfinite(eff_timeout) or eff_timeout <= 0.0:
                raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_sec!r}.")
            eff_timeout = min(eff_timeout, float(self.max_sec))

        stdin_bytes = b""
        if stdin_text is not None:
            if not isinstance(stdin_text, str):
                raise ArmadaError(400, "invalid_stdin", "stdin_text must be a string.")
            stdin_bytes = stdin_text.encode("utf-8")
        if len(stdin_bytes) > DEFAULT_MAX_INPUT_BYTES:
            raise ArmadaError(
                413,
                "input_too_large",
                f"Input payload exceeds {DEFAULT_MAX_INPUT_BYTES}-byte limit.",
            )

        validated_files = validate_relative_workspace_files(
            files,
            max_total_bytes=DEFAULT_MAX_INPUT_BYTES - len(stdin_bytes),
        )

        prefix, sandbox_mode = self._resolve_sandbox_prefix()
        if prefix is None and not self.allow_unsandboxed:
            raise ArmadaError(
                503,
                ERR_SANDBOX_UNAVAILABLE,
                "Network-isolated bwrap sandbox is unavailable.",
            )

        scrubbed_env = build_clean_subprocess_env(os.environ)
        env = {k: v for k, v in scrubbed_env.items() if k.upper() in _EXEC_ENV_ALLOWLIST}
        resolved_exe = which_no_cwd(exe_name, path=env.get("PATH"))
        if resolved_exe is None:
            if self._sandbox_probe is None or prefix is None:
                raise ArmadaError(404, "runtime_not_found", f"Runtime {exe_name!r} was not found on PATH.")
            exe_target = exe_name
        else:
            exe_target = resolved_exe

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="lts-exec-", ignore_cleanup_errors=True) as tmp_s:
            tmpdir = Path(tmp_s)
            submitted = write_validated_files(tmpdir, validated_files)
            env["TMPDIR"] = str(tmpdir)
            env["TEMP"] = str(tmpdir)
            env["TMP"] = str(tmpdir)
            cmd = self._build_command(prefix, exe_target, clean_args, tmpdir)

            popen_kwargs: dict[str, Any] = {
                "cwd": str(tmpdir),
                "env": env,
                "stdin": subprocess.PIPE if stdin_bytes else subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
            }
            job: Any = None
            job_assigned = False
            proc: subprocess.Popen[Any] | None = None
            out_bucket: dict[str, Any] = {"data": b"", "truncated": False}
            err_bucket: dict[str, Any] = {"data": b"", "truncated": False}
            t_in: threading.Thread | None = None
            t_out: threading.Thread | None = None
            t_err: threading.Thread | None = None
            timed_out = False
            exit_code = -1
            try:
                if os.name == "posix":
                    wrapped = self._wrap_linux_prlimit(cmd, eff_timeout, env)
                    if wrapped is not None:
                        cmd = wrapped
                        popen_kwargs["start_new_session"] = True
                    else:
                        popen_kwargs["preexec_fn"] = self._make_preexec_fn(eff_timeout)
                else:
                    popen_kwargs.update(
                        hidden_subprocess_kwargs(extra_flags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
                    )
                    job, mem_limited = _create_win_limited_job_checked(
                        self.max_ram_mb,
                        require_memory_limit=not self.allow_unsandboxed,
                    )
                    if not mem_limited and not self.allow_unsandboxed:
                        raise ArmadaError(
                            503,
                            ERR_SANDBOX_UNAVAILABLE,
                            "Windows Job Object memory cap could not be applied.",
                        )

                try:
                    proc = subprocess.Popen(cmd, **popen_kwargs)
                except OSError:
                    if sandbox_mode == "bwrap" and self._sandbox_probe is None:
                        _invalidate_sandbox_probe_cache()
                    raise
                if job:
                    job_assigned = _assign_win_job(job, proc.pid, handle=getattr(proc, "_handle", None))
                    if not job_assigned and not self.allow_unsandboxed:
                        raise ArmadaError(
                            503,
                            ERR_SANDBOX_UNAVAILABLE,
                            "Failed to assign child process to Windows Job Object.",
                        )
                t_out = threading.Thread(
                    target=_drain_pipe_capped,
                    args=(proc.stdout, self.max_output_bytes, out_bucket),
                    daemon=True,
                )
                t_err = threading.Thread(
                    target=_drain_pipe_capped,
                    args=(proc.stderr, self.max_output_bytes, err_bucket),
                    daemon=True,
                )
                t_out.start()
                t_err.start()
                if stdin_bytes and proc.stdin is not None:
                    t_in = threading.Thread(
                        target=_feed_stdin,
                        args=(proc.stdin, stdin_bytes),
                        daemon=True,
                    )
                    t_in.start()

                try:
                    exit_code = int(proc.wait(timeout=eff_timeout))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    if job:
                        _close_win_handle(job)
                        job = None
                    self._terminate_child(proc)
                    try:
                        exit_code = int(proc.wait(timeout=5.0))
                    except subprocess.TimeoutExpired:
                        exit_code = -9
            finally:
                if job:
                    _close_win_handle(job)
                    job = None
                if proc is not None:
                    # Without PID-namespace isolation or an assigned Win32 Job Object,
                    # grandchildren may survive direct child exit and hold pipe FDs open.
                    needs_tree_kill = proc.poll() is None or (sandbox_mode != "bwrap" and not job_assigned)
                    if needs_tree_kill:
                        self._terminate_child(proc)
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                    if t_out is None and proc.stdout is not None:
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                    if t_err is None and proc.stderr is not None:
                        try:
                            proc.stderr.close()
                        except OSError:
                            pass
                    if t_in is None and stdin_bytes and proc.stdin is not None:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                if t_in is not None:
                    t_in.join(timeout=2.0)
                if t_out is not None:
                    t_out.join(timeout=2.0)
                if t_err is not None:
                    t_err.join(timeout=2.0)

            elapsed = time.monotonic() - t0
            artifacts, artifact_bytes, artifacts_truncated = _collect_artifacts(
                tmpdir,
                submitted,
                self.max_output_bytes,
                max_files=DEFAULT_MAX_FILE_COUNT,
            )

        return {
            "ok": (not timed_out and exit_code == 0),
            "exit_code": exit_code,
            "timed_out": timed_out,
            "elapsed_sec": round(elapsed, 3),
            "sandbox": sandbox_mode,
            "stdout": out_bucket["data"].decode("utf-8", errors="replace"),
            "stderr": err_bucket["data"].decode("utf-8", errors="replace"),
            "output_truncated": bool(out_bucket["truncated"] or err_bucket["truncated"]),
            "artifacts": artifacts,
            "artifact_bytes": artifact_bytes,
            "artifacts_truncated": artifacts_truncated,
        }

    @staticmethod
    def _terminate_child(proc: subprocess.Popen[Any]) -> None:
        if os.name == "posix":
            import signal

            pgid = proc.pid
            try:
                own_pgid = os.getpgrp()
            except OSError:
                own_pgid = -1
            if isinstance(pgid, int) and pgid > 1 and pgid != own_pgid:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                    return
                except OSError:
                    pass
            try:
                if proc.poll() is None:
                    proc.kill()
            except OSError:
                pass
        else:
            terminate_process_tree(proc.pid, grace_sec=0.5)
            try:
                if proc.poll() is None:
                    proc.kill()
            except OSError:
                pass
