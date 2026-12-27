"""Single-roundtrip SSH remote compile & verification offload backend (`SSHCompileBackend`)."""
from __future__ import annotations

import base64
import json
import shlex
import shutil
import subprocess
import time
from typing import Any

from ..backend import (
    BackendHealth,
    CompileRequest,
    CompileResult,
    LocalBackend,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
    _extract_diagnostics,
)
from ..config import FleetConfig
from . import (
    _collect_compile_bundle,
    _collect_verify_prereqs,
    _fallback_local_enabled,
    _local_toolchain_sha256,
    _reject_json_constant,
    compute_remote_slots,
    has_functional_local_lake,
    inject_transfer_batch_blobs,
    write_if_changed,
)

_TRANSIENT_SSH_EXIT_CODES: frozenset[int] = frozenset({64, 70, 75, 255})
_RESULT_SENTINEL = "__LTS_REMOTE_RESULT__"

_REMOTE_SSH_DRIVER = r'''
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

SENTINEL = "__LTS_REMOTE_RESULT__"
HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
OMA_WRITE_REL_RE = re.compile(r"^(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.lean\Z")
FC_WRITE_REL_RE = re.compile(r"^(?:OMAStatements|OMAReductions|\.lts_remote_targets)/[A-Za-z0-9_./«»-]+\.lean\Z")
OLEAN_OUT_REL_RE = re.compile(r"^\.lake/build/lib/lean/[A-Za-z0-9_./-]+\.olean\Z")
EXTRA_ARG_RE = re.compile(r"^-D[A-Za-z][A-Za-z0-9_.]*=[A-Za-z0-9_.-]+\Z")
FC_MODULE_RE = re.compile(r"^FormalConjectures\.[A-Za-z0-9_.«»]+\Z")
PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
DIAG_RE = re.compile(r":\d+:\d+:\s*(?:error|warning):")
FC_IMP_RE = re.compile(r"^[ \t]*import[ \t]+(FormalConjectures\.[A-Za-z0-9_.«»]+)", re.M)
LEAN_OUTSIDE_RE = re.compile(r'"(?:\\.|[^"\\])*"|--[^\n]*|/-')
LEAN_INSIDE_RE = re.compile(r'/-|-/')


def strip_guillemets(s):
    return str(s).replace("«", "").replace("»", "")


def clamp_int(raw, default, lo, hi, field):
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ValueError(f"{field!r} must be an integer, not bool")
    else:
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field!r} must be an integer") from exc
    return max(lo, min(hi, val))


def safe_rel(rel):
    raw = str(rel).replace("\\", "/")
    if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Unsafe relative path: {rel!r}")
    parts = raw.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Traversal not permitted: {rel!r}")
    return Path(*parts)


def resolve_under(root, rel):
    base = Path(root).resolve()
    dst = (base / safe_rel(rel)).resolve()
    dst.relative_to(base)
    return dst


def validate_oma_write_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid oma_dir relative path: {rel!r}")
    norm = rel.replace("\\", "/")
    if ".." in norm or not OMA_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed oma_dir write path: {rel!r}")
    return norm


def validate_fc_write_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid fc_dir relative path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or any(p in ("", ".", "..") for p in parts) or not FC_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed fc_dir write path: {rel!r}")
    return norm


def validate_olean_out_rel(rel):
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid olean_out_rel path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or any(p in ("", ".", "..") for p in parts) or not OLEAN_OUT_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed olean_out_rel path: {rel!r}")
    return norm


def validate_extra_args(raw_args):
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError("'extra_args' must be a list of allowed -D<opt>=<val> flags")
    out = []
    for arg in raw_args:
        if not isinstance(arg, str) or not EXTRA_ARG_RE.fullmatch(arg):
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        out.append(arg)
    return out


def validate_fc_module(mod):
    if not isinstance(mod, str) or not mod or mod.startswith("-") or ".." in mod or mod.endswith("."):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    if not FC_MODULE_RE.fullmatch(mod):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    clean_parts = strip_guillemets(mod).split(".")
    if any((not p) or p in (".", "..") for p in clean_parts):
        raise ValueError(f"Disallowed FormalConjectures module: {mod!r}")
    return mod


def validate_problem_id(pid):
    if not isinstance(pid, str) or ".." in pid or not PROBLEM_ID_RE.fullmatch(pid):
        raise ValueError(f"Disallowed problem_id: {pid!r}")
    return pid


def resolve_oma_write(oma_dir, rel):
    norm = validate_oma_write_rel(rel)
    base = Path(oma_dir).resolve()
    dst = resolve_under(base, norm)
    top = norm.split("/", 1)[0]
    prefix = base / top
    if prefix.is_symlink():
        raise ValueError(f"Refusing write through symlinked directory: {top!r}")
    dst.relative_to(prefix)
    return dst


def resolve_fc_write(fc_dir, rel):
    norm = validate_fc_write_rel(rel)
    base = Path(fc_dir).resolve()
    dst = resolve_under(base, norm)
    top = norm.split("/", 1)[0]
    prefix = base / top
    if prefix.is_symlink():
        raise ValueError(f"Refusing write through symlinked directory: {top!r}")
    dst.relative_to(prefix)
    return dst


def resolve_olean_out(fc_dir, rel):
    norm = validate_olean_out_rel(rel)
    base = Path(fc_dir).resolve()
    dst = resolve_under(base, norm)
    dst.relative_to(base / ".lake" / "build" / "lib" / "lean")
    return dst


def write_if_changed(path, data):
    dst = Path(path)
    if dst.is_file():
        try:
            st = dst.stat()
            if st.st_size == len(data) and dst.read_bytes() == data:
                return False
        except OSError:
            pass
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    try:
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, dst)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return True


def is_tree_fresh(fc_dir, rel_lean):
    clean = Path(strip_guillemets(str(rel_lean).replace("\\", "/")))
    if clean.suffix != ".lean":
        clean = clean.with_suffix(".lean")
    src = fc_dir / clean
    if not src.is_file():
        return False
    src_st = src.stat()
    if src_st.st_size <= 0:
        return False
    lib = fc_dir / ".lake" / "build" / "lib" / "lean"
    ol = lib / clean.with_suffix(".olean")
    tr = lib / clean.with_suffix(".trace")
    if not ol.is_file() or not tr.is_file():
        return False
    ol_st = ol.stat()
    tr_st = tr.stat()
    return (
        ol_st.st_size > 0
        and tr_st.st_size > 0
        and ol_st.st_mtime_ns >= src_st.st_mtime_ns
        and tr_st.st_mtime_ns >= src_st.st_mtime_ns
    )


def strip_comments(text):
    out = []
    pos = 0
    n = len(text)
    depth = 0
    while pos < n:
        if depth == 0:
            m = LEAN_OUTSIDE_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            start, end = m.span()
            if start > pos:
                out.append(text[pos:start])
            tok = m.group(0)
            if tok.startswith('"'):
                out.append(tok)
            elif tok == "/-":
                depth = 1
            pos = end
        else:
            m = LEAN_INSIDE_RE.search(text, pos)
            if m is None:
                seg = text[pos:]
                if "\n" in seg:
                    out.append("\n" * seg.count("\n"))
                break
            start, end = m.span()
            seg = text[pos:start]
            if "\n" in seg:
                out.append("\n" * seg.count("\n"))
            if m.group(0) == "/-":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    out.append(" ")
            pos = end
    return "".join(out)


def build_env(extra=None):
    env = os.environ.copy()
    elan_home = env.get("ELAN_HOME") or os.path.expanduser("~/.elan")
    elan_bin = os.path.join(elan_home, "bin")
    parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    if os.path.isdir(elan_bin) and elan_bin not in parts:
        parts.insert(0, elan_bin)
    env["PATH"] = os.pathsep.join(parts)
    if extra:
        env.update(extra)
    return env


def run_watched(cmd, cwd, env, timeout_sec, orig_ppid):
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    done = threading.Event()
    kill_reason = {"reason": ""}
    deadline = time.monotonic() + max(1.0, float(timeout_sec))

    def _kill_group():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def _watchdog():
        while not done.wait(0.5):
            if os.getppid() != orig_ppid:
                kill_reason["reason"] = "SSH_DISCONNECTED"
                _kill_group()
                return
            if time.monotonic() >= deadline:
                kill_reason["reason"] = "TIMEOUT"
                _kill_group()
                return

    wd = threading.Thread(target=_watchdog, daemon=True)
    wd.start()
    try:
        out_b, err_b = proc.communicate()
    finally:
        done.set()
        wd.join(timeout=1.5)
    out = (out_b.decode("utf-8", errors="replace") + "\n" + err_b.decode("utf-8", errors="replace")).strip()
    rc = int(proc.returncode if proc.returncode is not None else 1)
    if kill_reason["reason"] == "TIMEOUT":
        rc = 124
        out = f"COMPILE_TIMEOUT: exceeded {int(timeout_sec)}s\n{out}".strip()
    elif kill_reason["reason"] == "SSH_DISCONNECTED":
        rc = 129
        out = f"SSH_DISCONNECTED: caller vanished\n{out}".strip()
    return rc, out


def oma_root_lock_name(mod_or_rel):
    raw = strip_guillemets(str(mod_or_rel or "").strip()).replace("\\", "/")
    if not raw:
        return "oma_lake_build_global.lock"
    if raw.startswith("FormalConjectures.") or raw.startswith("FormalConjectures/"):
        return "oma_lake_build_fc.lock"
    if raw.endswith(".lean"):
        raw = raw[:-5]
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    elif raw.startswith("OMAStatements."):
        raw = raw[len("OMAStatements.") :]
    elif raw.startswith("OMAReductions."):
        raw = raw[len("OMAReductions.") :]
    root = re.sub(r"^[RS]_", "", raw)
    root = re.sub(r"_R\d+.*$", "", root)
    root = re.sub(r"[^A-Za-z0-9_]", "_", root).strip("_")[:80]
    return f"oma_lake_build_{root or 'global'}.lock"


class GlobalLakeLock:
    def __init__(self, lock_path):
        self.lock_path = Path(lock_path)
        self._fp = None

    def __enter__(self):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if fcntl is not None:
            self._fp = self.lock_path.open("a+b")
            fcntl.flock(self._fp.fileno(), fcntl.LOCK_EX)
        else:
            deadline = time.monotonic() + 300.0
            while True:
                try:
                    fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    os.close(fd)
                    break
                except FileExistsError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for {self.lock_path.name}")
                    time.sleep(0.25)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fp is not None:
            try:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
        elif fcntl is None:
            try:
                self.lock_path.unlink()
            except OSError:
                pass


class RemoteSlotPool:
    """POSIX flock-based slot pool with shipping-lane reservation and zero hold-and-wait helpers."""
    def __init__(self, locks_dir, max_slots=3):
        self.locks_dir = Path(locks_dir)
        self.max_slots = max(1, min(64, int(max_slots or 3)))

    def any_shipping_active(self):
        if fcntl is None or not self.locks_dir.is_dir():
            return False
        for lp in self.locks_dir.glob("shipping_active_*.lock"):
            try:
                fp = lp.open("a+b")
                try:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                except BlockingIOError:
                    return True
                finally:
                    fp.close()
            except OSError:
                continue
        return False

    def acquire_shipping_marker(self):
        if fcntl is None:
            return None
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        lp = self.locks_dir / f"shipping_active_{os.getpid()}.lock"
        fp = lp.open("a+b")
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
        return (fp, lp)

    def release_shipping_marker(self, handle):
        if not handle:
            return
        fp, lp = handle
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            fp.close()
        except OSError:
            pass
        try:
            lp.unlink()
        except OSError:
            pass

    def try_acquire_slot(self, priority="interactive"):
        if fcntl is None:
            return True
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        if priority != "shipping" and self.max_slots >= 2 and self.any_shipping_active():
            cap = 1 if self.max_slots <= 3 else self.max_slots - 1
            indices = range(cap)
        elif priority == "shipping":
            indices = range(self.max_slots - 1, -1, -1)
        else:
            indices = range(self.max_slots)
        for idx in indices:
            lp = self.locks_dir / f"lean_slot_{idx}.lock"
            fp = lp.open("a+b")
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fp
            except BlockingIOError:
                fp.close()
        return None

    def acquire_slot_blocking(self, priority, timeout_sec, orig_ppid):
        deadline = time.monotonic() + max(5.0, float(timeout_sec))
        while True:
            if os.getppid() != orig_ppid:
                return None, "SSH_DISCONNECTED"
            h = self.try_acquire_slot(priority=priority)
            if h is not None:
                return h, ""
            if time.monotonic() >= deadline:
                return None, "SLOT_WAIT_TIMEOUT"
            time.sleep(0.25)

    def release_slot(self, handle):
        if handle is None or handle is True:
            return
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            handle.close()
        except OSError:
            pass


def run_root_locked_build(fc_dir, lock_name, slot_pool, priority, is_fresh_fn, build_fn, timeout_sec, orig_ppid):
    lock_file = fc_dir / ".lake" / lock_name
    deadline = time.monotonic() + max(5.0, float(timeout_sec))
    while True:
        if os.getppid() != orig_ppid:
            return 129, "SSH_DISCONNECTED: caller vanished"
        if is_fresh_fn():
            return 0, ""
        with GlobalLakeLock(lock_file):
            if is_fresh_fn():
                return 0, ""
            slot_h = slot_pool.try_acquire_slot(priority=priority)
            if slot_h is not None:
                try:
                    return build_fn()
                finally:
                    slot_pool.release_slot(slot_h)
        if time.monotonic() >= deadline:
            return 124, f"SLOT_WAIT_TIMEOUT: timed out building {lock_name}"
        time.sleep(0.25)


def ensure_fc_prereqs(fc_dir, lean_texts, lake_bin, env, timeout_sec, orig_ppid, slot_pool, priority="interactive", explicit_modules=None):
    mods = []
    for mod in (explicit_modules or []):
        mval = validate_fc_module(mod)
        if mval not in mods:
            mods.append(mval)
    for txt in lean_texts:
        clean = strip_comments(txt)
        for m in FC_IMP_RE.finditer(clean):
            mod = m.group(1).strip()
            if not mod or mod in mods:
                continue
            try:
                validate_fc_module(mod)
            except ValueError:
                continue
            mods.append(mod)
    missing = [m for m in mods if not is_tree_fresh(fc_dir, Path(*strip_guillemets(m).split(".")).with_suffix(".lean"))]
    if not missing:
        return 0, ""
    for mod in missing:
        validate_fc_module(mod)
        rel = Path(*strip_guillemets(mod).split(".")).with_suffix(".lean")
        rc, out = run_root_locked_build(
            fc_dir,
            oma_root_lock_name(mod),
            slot_pool,
            priority,
            lambda r=rel: is_tree_fresh(fc_dir, r),
            lambda m_name=mod: run_watched([lake_bin, "build", m_name], fc_dir, env, timeout_sec, orig_ppid),
            timeout_sec,
            orig_ppid,
        )
        if rc != 0:
            return rc, out
    return 0, ""


def ensure_oma_prereqs(fc_dir, prereq_paths, lake_bin, env, threads, mem_mb, timeout_sec, orig_ppid, slot_pool, priority="interactive"):
    oma_files = [p for p in prereq_paths if p.parts and p.parts[0] in ("OMAStatements", "OMAReductions")]
    if not oma_files:
        return 0, ""
    stale = [p for p in oma_files if not is_tree_fresh(fc_dir, p)]
    if not stale:
        return 0, ""
    for rel in stale:
        def _build_one(rp=rel):
            src = fc_dir / rp
            lib_dir = fc_dir / ".lake" / "build" / "lib" / "lean"
            ol_dst = lib_dir / rp.with_suffix(".olean")
            tr_dst = lib_dir / rp.with_suffix(".trace")
            ol_dst.parent.mkdir(parents=True, exist_ok=True)
            tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
            cmd = [
                lake_bin, "env", "lean",
                "-j", str(threads), "-M", str(mem_mb),
                "-DautoImplicit=true", "-DrelaxedAutoImplicit=true",
                "-o", str(tmp_ol),
                str(src),
            ]
            try:
                rc, out = run_watched(cmd, fc_dir, env, timeout_sec, orig_ppid)
                if rc != 0:
                    return rc, out
                if not tmp_ol.is_file() or tmp_ol.stat().st_size == 0:
                    return 1, f"ERROR: empty .olean produced for {rp}"
                os.replace(tmp_ol, ol_dst)
                trace_hash = hashlib.sha256(src.read_bytes()).hexdigest()
                write_if_changed(tr_dst, (json.dumps({"src_sha256": trace_hash}) + "\n").encode("utf-8"))
                return 0, ""
            finally:
                if tmp_ol.is_file():
                    try:
                        tmp_ol.unlink()
                    except OSError:
                        pass

        rc, out = run_root_locked_build(
            fc_dir,
            oma_root_lock_name(rel.as_posix()),
            slot_pool,
            priority,
            lambda r=rel: is_tree_fresh(fc_dir, r),
            _build_one,
            timeout_sec,
            orig_ppid,
        )
        if rc != 0:
            return rc, out
    return 0, ""


def main():
    t0 = time.monotonic()
    orig_ppid = os.getppid()
    try:
        _run_main(t0, orig_ppid)
    except ValueError as exc:
        res = {
            "exit_code": 2,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": 0.0,
            "output": f"ERROR: invalid request: {exc}",
            "diagnostics": [],
            "transfer_batch": None,
        }
        print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)


def _run_main(t0, orig_ppid):
    bundle = json.loads(PAYLOAD_JSON)
    if not isinstance(bundle, dict):
        raise ValueError("Request bundle must be a JSON object")
    action = str(bundle.get("action") or "compile")
    fc_dir = Path(os.path.expanduser(str(bundle.get("remote_fc_dir") or ""))).resolve()
    oma_dir_raw = str(bundle.get("remote_oma_dir") or "").strip()
    oma_dir = Path(os.path.expanduser(oma_dir_raw)).resolve() if oma_dir_raw else fc_dir.parent / "open-math-agents"
    timeout_sec = clamp_int(bundle.get("timeout_sec"), 600, 5, 3600, "timeout_sec")
    threads = clamp_int(bundle.get("lean_threads"), 4, 1, 64, "lean_threads")
    mem_mb = clamp_int(bundle.get("lean_memory_mb"), 10240, 512, 65536, "lean_memory_mb")
    max_slots = clamp_int(bundle.get("max_slots"), 3, 1, 64, "max_slots")
    worker_tag = re.sub(r"[^a-zA-Z0-9_-]", "", str(bundle.get("worker") or "").strip().lower())[:48]
    slot_pool = RemoteSlotPool(fc_dir / ".lake" / "locks", max_slots=max_slots)
    env = build_env()

    if action == "compile":
        raw_prereqs = bundle.get("prereqs")
        if raw_prereqs is None:
            raw_prereqs = []
        if not isinstance(raw_prereqs, list):
            raise ValueError("'prereqs' must be a list")
        prepared_prereqs = []
        for pr in raw_prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Each prereq must have string 'rel' and 'b64' fields")
            rel_norm = validate_fc_write_rel(pr["rel"])
            dst = resolve_fc_write(fc_dir, rel_norm)
            try:
                raw = base64.b64decode(pr["b64"].encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 for prereq {rel_norm!r}: {exc}") from exc
            prepared_prereqs.append((dst, safe_rel(rel_norm), raw))

        target_rel = bundle.get("target_rel")
        target_b64 = bundle.get("target_b64")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str):
            raise ValueError("'target_rel' and 'target_b64' must be strings")
        target_dst = resolve_fc_write(fc_dir, target_rel)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        extra_args = validate_extra_args(bundle.get("extra_args"))
        max_hb = clamp_int(bundle.get("max_heartbeats"), 0, 0, 100000000, "max_heartbeats")
        raw_modules = bundle.get("modules")
        if raw_modules is None:
            explicit_modules = []
        elif not isinstance(raw_modules, list):
            raise ValueError("'modules' must be a list")
        else:
            explicit_modules = [validate_fc_module(m) for m in raw_modules]

        olean_out_rel = bundle.get("olean_out_rel")
        ol_dst = None
        if olean_out_rel is not None:
            if not isinstance(olean_out_rel, str):
                raise ValueError("'olean_out_rel' must be a string or null")
            if olean_out_rel:
                ol_dst = resolve_olean_out(fc_dir, olean_out_rel)

        if not ((fc_dir / "lakefile.toml").is_file() or (fc_dir / "lakefile.lean").is_file()):
            res = {"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: remote formal-conjectures missing Lake manifest at {fc_dir}", "diagnostics": []}
            print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
            return
        lake_bin = shutil.which("lake", path=env.get("PATH"))
        if not lake_bin:
            res = {"exit_code": 127, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": "ERROR: remote `lake` binary not found", "diagnostics": []}
            print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
            return

        worker_lock_ctx = GlobalLakeLock(fc_dir / ".lake" / "locks" / f"lean_fast_worker_{worker_tag}.lock") if worker_tag else None
        if worker_lock_ctx is not None:
            worker_lock_ctx.__enter__()
        try:
            synced_rels = []
            lean_texts = []
            for dst, rel_p, raw in prepared_prereqs:
                write_if_changed(dst, raw)
                synced_rels.append(rel_p)
                lean_texts.append(raw.decode("utf-8", errors="replace"))

            write_if_changed(target_dst, target_raw)
            lean_texts.append(target_raw.decode("utf-8", errors="replace"))

            fc_rc, fc_out = ensure_fc_prereqs(
                fc_dir,
                lean_texts,
                lake_bin,
                env,
                timeout_sec,
                orig_ppid,
                slot_pool,
                priority="interactive",
                explicit_modules=explicit_modules,
            )
            if fc_rc != 0:
                diags = [ln for ln in fc_out.splitlines() if DIAG_RE.search(ln)]
                res = {"exit_code": fc_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": fc_out, "diagnostics": diags}
                print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
                return

            oma_rc, oma_out = ensure_oma_prereqs(
                fc_dir,
                synced_rels,
                lake_bin,
                env,
                threads,
                mem_mb,
                timeout_sec,
                orig_ppid,
                slot_pool,
                priority="interactive",
            )
            if oma_rc != 0:
                diags = [ln for ln in oma_out.splitlines() if DIAG_RE.search(ln)]
                res = {"exit_code": oma_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": 0.0, "output": oma_out, "diagnostics": diags}
                print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
                return

            wait_t0 = time.monotonic()
            slot_h, slot_err = slot_pool.acquire_slot_blocking("interactive", timeout_sec, orig_ppid)
            wait_sec = round(time.monotonic() - wait_t0, 2)
            if slot_err:
                err_rc = 129 if slot_err == "SSH_DISCONNECTED" else 124
                res = {"exit_code": err_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": wait_sec, "output": f"{slot_err}: could not acquire remote compile slot", "diagnostics": []}
                print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
                return

            cmd = [lake_bin, "env", "lean", "-j", str(threads), "-M", str(mem_mb)]
            if max_hb > 0:
                cmd.append(f"-DmaxHeartbeats={max_hb}")
            cmd.extend(extra_args)

            tmp_ol = None
            if ol_dst is not None:
                ol_dst.parent.mkdir(parents=True, exist_ok=True)
                tmp_ol = ol_dst.parent / f".{ol_dst.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                cmd.extend(["-o", str(tmp_ol)])
            cmd.append(str(target_dst))

            olean_b64 = None
            try:
                rc, out = run_watched(cmd, fc_dir, env, timeout_sec, orig_ppid)
                if rc == 0 and tmp_ol is not None and ol_dst is not None:
                    if tmp_ol.is_file() and tmp_ol.stat().st_size > 0:
                        os.replace(tmp_ol, ol_dst)
                        tmp_ol = None
                        tr_dst = ol_dst.with_suffix(".trace")
                        tr_hash = hashlib.sha256(target_raw).hexdigest()
                        write_if_changed(tr_dst, (json.dumps({"src_sha256": tr_hash}) + "\n").encode("utf-8"))
                        ol_bytes = ol_dst.read_bytes()
                        if len(ol_bytes) <= 16 * 1024 * 1024:
                            olean_b64 = base64.b64encode(ol_bytes).decode("ascii")
                    else:
                        rc = 1
                        out = f"ERROR: Lean exited 0 but produced empty .olean for {ol_dst.name}\n{out}".strip()
            finally:
                slot_pool.release_slot(slot_h)
                if tmp_ol is not None and tmp_ol.is_file():
                    try:
                        tmp_ol.unlink()
                    except OSError:
                        pass

            diags = [ln for ln in out.splitlines() if DIAG_RE.search(ln)]
            res = {
                "exit_code": rc,
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "wait_sec": wait_sec,
                "output": out,
                "diagnostics": diags,
            }
            if olean_b64 is not None:
                res["olean_b64"] = olean_b64
            print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
            return
        finally:
            if worker_lock_ctx is not None:
                worker_lock_ctx.__exit__(None, None, None)

    if action == "verify":
        raw_prereqs = bundle.get("prereqs")
        if raw_prereqs is None:
            raw_prereqs = []
        if not isinstance(raw_prereqs, list):
            raise ValueError("'prereqs' must be a list")
        prepared_prereqs = []
        for pr in raw_prereqs:
            if not isinstance(pr, dict) or not isinstance(pr.get("rel"), str) or not isinstance(pr.get("b64"), str):
                raise ValueError("Invalid prereq entry in verify payload")
            rel = pr["rel"]
            dst = resolve_oma_write(oma_dir, rel[4:]) if rel.startswith("oma:") else resolve_fc_write(fc_dir, rel)
            try:
                raw = base64.b64decode(pr["b64"].encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 for prereq {rel!r}: {exc}") from exc
            prepared_prereqs.append((dst, raw))

        target_rel = bundle.get("target_rel")
        target_b64 = bundle.get("target_b64")
        if not isinstance(target_rel, str) or not isinstance(target_b64, str):
            raise ValueError("'target_rel' and 'target_b64' must be strings")
        target_dst = resolve_oma_write(oma_dir, target_rel)
        try:
            target_raw = base64.b64decode(target_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 target payload: {exc}") from exc

        problem_id = validate_problem_id(bundle.get("problem_id"))

        oma_sh = oma_dir / "tools" / "oma.sh"
        if not oma_sh.is_file():
            res = {"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: remote tools/oma.sh not found at {oma_sh}", "transfer_batch": None}
            print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
            return
        bash_bin = shutil.which("bash", path=env.get("PATH"))
        if not bash_bin:
            res = {"exit_code": 127, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": "ERROR: remote `bash` not found", "transfer_batch": None}
            print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
            return

        for dst, raw in prepared_prereqs:
            write_if_changed(dst, raw)
        write_if_changed(target_dst, target_raw)

        queue_tsv = oma_dir / ".oma" / "batch" / "queue.tsv"
        pre_lines = set()
        if queue_tsv.is_file():
            try:
                pre_lines = {ln.rstrip("\r\n") for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
            except OSError:
                pass

        check_only = bool(bundle.get("check_only", False))
        oma_action = "check" if check_only else "submit"
        verify_env = build_env({
            "OMA_FC": str(fc_dir),
            "OMA_BATCH": "1",
            "OMA_BATCH_MAX": "999999",
            "OMA_BATCH_MINUTES": "999999",
        })
        ship_marker = slot_pool.acquire_shipping_marker()
        slot_h = None
        wait_sec = 0.0
        try:
            wait_t0 = time.monotonic()
            slot_h, slot_err = slot_pool.acquire_slot_blocking("shipping", timeout_sec, orig_ppid)
            wait_sec = round(time.monotonic() - wait_t0, 2)
            if slot_err:
                err_rc = 129 if slot_err == "SSH_DISCONNECTED" else 124
                res = {"exit_code": err_rc, "elapsed_sec": round(time.monotonic() - t0, 2), "wait_sec": wait_sec, "output": f"{slot_err}: could not acquire remote shipping slot", "transfer_batch": None}
                print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
                return
            rc, out = run_watched([bash_bin, str(oma_sh), oma_action, problem_id], oma_dir, verify_env, timeout_sec, orig_ppid)
        finally:
            slot_pool.release_slot(slot_h)
            slot_pool.release_shipping_marker(ship_marker)

        transfer_batch = None
        if rc == 0 and not check_only:
            new_rows = []
            blobs = {}
            batch_dir = oma_dir / ".oma" / "batch"
            if queue_tsv.is_file():
                try:
                    for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines():
                        clean = ln.rstrip("\r\n")
                        if clean and clean not in pre_lines:
                            new_rows.append(clean)
                            cols = clean.split("\t")
                            if len(cols) >= 3 and HEX40_RE.fullmatch(cols[2].strip()):
                                sha = cols[2].strip().lower()
                                bf = batch_dir / "files" / sha
                                if bf.is_file():
                                    blobs[sha] = base64.b64encode(bf.read_bytes()).decode("ascii")
                                else:
                                    gp = subprocess.run(["git", "-C", str(oma_dir), "cat-file", "blob", sha], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                                    if gp.returncode == 0:
                                        blobs[sha] = base64.b64encode(gp.stdout).decode("ascii")
                except OSError:
                    pass
            if not blobs and target_dst.is_file():
                hdr = f"blob {len(target_raw)}\x00".encode("ascii")
                sha = hashlib.sha1(hdr + target_raw).hexdigest()
                blobs[sha] = base64.b64encode(target_raw).decode("ascii")
            transfer_batch = {
                "problem_id": problem_id,
                "blobs": blobs,
                "queue_rows": new_rows,
            }

        res = {
            "exit_code": rc,
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "wait_sec": wait_sec,
            "output": out,
            "transfer_batch": transfer_batch,
        }
        print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)
        return

    res = {"exit_code": 2, "elapsed_sec": 0.0, "wait_sec": 0.0, "output": f"ERROR: unsupported remote action {action!r}"}
    print(SENTINEL + json.dumps(res, allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
'''

_REMOTE_HEALTH_PROBE = r'''
import hashlib, json, os, platform, shutil, subprocess, sys
from pathlib import Path

fc_dir = Path(os.path.expanduser(sys.argv[1])).resolve() if len(sys.argv) > 1 and sys.argv[1] else Path.cwd()
env_path = os.environ.get("PATH", "")
elan_bin = os.path.join(os.environ.get("ELAN_HOME") or os.path.expanduser("~/.elan"), "bin")
if os.path.isdir(elan_bin):
    env_path = elan_bin + os.pathsep + env_path
lake = shutil.which("lake", path=env_path)
fc_ok = fc_dir.is_dir() and ((fc_dir / "lakefile.toml").is_file() or (fc_dir / "lakefile.lean").is_file())
tc_sha = ""
tc_file = fc_dir / "lean-toolchain"
if tc_file.is_file():
    tc_txt = tc_file.read_text(encoding="utf-8", errors="replace").strip()
    if tc_txt:
        tc_sha = hashlib.sha256(tc_txt.encode("utf-8")).hexdigest()

ram_gb = 16.0
if Path("/proc/meminfo").is_file():
    try:
        for ln in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("MemTotal:"):
                ram_gb = round(int(ln.split()[1]) / (1024.0 * 1024.0), 2)
                break
    except Exception:
        pass
elif sys.platform == "darwin":
    try:
        out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
        ram_gb = round(int(out) / (1024.0 ** 3), 2)
    except Exception:
        pass

active_lean = 0
if Path("/proc").is_dir():
    try:
        for p in Path("/proc").iterdir():
            if p.name.isdigit():
                try:
                    comm = (p / "comm").read_text(encoding="utf-8", errors="replace").strip()
                    if comm == "lean":
                        active_lean += 1
                except OSError:
                    pass
    except OSError:
        pass

print(json.dumps({
    "lake": bool(lake),
    "fc_ok": fc_ok,
    "toolchain_sha256": tc_sha,
    "ram_gb": ram_gb,
    "cores": os.cpu_count() or 1,
    "os": sys.platform,
    "arch": platform.machine(),
    "active_slots": active_lean,
}, allow_nan=False))
'''


def _validate_ssh_host(raw_host: Any) -> str:
    if not isinstance(raw_host, str) or not raw_host:
        raise ValueError("SSH host must be a non-empty string.")
    if raw_host.startswith("-"):
        raise ValueError(f"SSH host must not start with '-': {raw_host!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_host):
        raise ValueError(f"SSH host contains invalid whitespace or control characters: {raw_host!r}")
    if "@" in raw_host:
        if raw_host.count("@") != 1:
            raise ValueError(f"SSH host contains invalid '@' syntax: {raw_host!r}")
        u_part, h_part = raw_host.split("@", 1)
        if not u_part or u_part.startswith("-") or not h_part or h_part.startswith("-"):
            raise ValueError(f"SSH user@host target is invalid: {raw_host!r}")
    return raw_host


def _validate_ssh_user(raw_user: Any) -> str:
    if raw_user is None or raw_user == "":
        return ""
    if not isinstance(raw_user, str):
        raise ValueError(f"SSH user must be a string, got {type(raw_user).__name__}.")
    if raw_user.startswith("-"):
        raise ValueError(f"SSH user must not start with '-': {raw_user!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_user):
        raise ValueError(f"SSH user contains invalid whitespace or control characters: {raw_user!r}")
    if "@" in raw_user:
        raise ValueError(f"SSH user must not contain '@': {raw_user!r}")
    return raw_user


class SSHCompileBackend:
    """Single-roundtrip SSH remote compile & verification offload backend."""

    name = "ssh"

    def __init__(
        self,
        cfg: FleetConfig,
        options: dict[str, Any] | None = None,
        *,
        node_cfg: dict[str, Any] | None = None,
    ):
        self.cfg = cfg
        self.options = dict(options or {})
        self.node_cfg = self._resolve_node_cfg(node_cfg)
        self.node_id = str(self.node_cfg.get("id") or self.options.get("id") or "ssh").strip() or "ssh"
        raw_host = (
            self.node_cfg["host"]
            if ("host" in self.node_cfg and self.node_cfg["host"] is not None)
            else self.options.get("host")
        )
        raw_user = (
            self.node_cfg["user"]
            if ("user" in self.node_cfg and self.node_cfg["user"] is not None)
            else self.options.get("user")
        )
        self.host = _validate_ssh_host(raw_host)
        self.user = _validate_ssh_user(raw_user)
        raw_port = self.node_cfg.get("port", self.options.get("port", 22))
        try:
            self.port = int(raw_port) if raw_port is not None else 22
        except (TypeError, ValueError):
            self.port = 22
        self.remote_fc_dir = str(
            self.node_cfg.get("remote_fc_dir") or self.options.get("remote_fc_dir") or ""
        ).strip()
        self.remote_oma_dir = str(
            self.node_cfg.get("remote_oma_dir") or self.options.get("remote_oma_dir") or ""
        ).strip()
        self.remote_python = str(
            self.node_cfg.get("remote_python") or self.options.get("remote_python") or "python3"
        ).strip() or "python3"
        self.ssh_bin = str(
            self.node_cfg.get("ssh_bin") or self.options.get("ssh_bin") or shutil.which("ssh") or "ssh"
        )
        self.identity_file = str(
            self.node_cfg.get("identity_file")
            or self.node_cfg.get("ssh_key_path")
            or self.options.get("identity_file")
            or self.options.get("ssh_key_path")
            or ""
        ).strip()
        raw_ram = self.node_cfg.get("ram_gb", self.options.get("ram_gb", 32.0))
        try:
            self.ram_gb = float(raw_ram)
        except (TypeError, ValueError):
            self.ram_gb = 32.0
        raw_max_slots = self.node_cfg.get("max_slots", self.options.get("max_slots"))
        self.max_slots_override: int | None = None
        if raw_max_slots is not None and not isinstance(raw_max_slots, bool):
            try:
                if int(raw_max_slots) > 0:
                    self.max_slots_override = int(raw_max_slots)
            except (TypeError, ValueError):
                pass
        self.max_slots: int = compute_remote_slots(self.ram_gb, max_slots_override=self.max_slots_override)
        self.lean_threads = max(1, int(self.node_cfg.get("lean_threads") or self.options.get("lean_threads") or 4))
        self.lean_memory_mb = max(
            1024, int(self.node_cfg.get("lean_memory_mb") or self.options.get("lean_memory_mb") or 10240)
        )
        self.connect_timeout_sec = max(
            2, int(self.node_cfg.get("connect_timeout_sec") or self.options.get("connect_timeout_sec") or 10)
        )
        self.retries = max(0, min(5, int(self.node_cfg.get("retries", self.options.get("retries", 2)))))
        self.fallback_local = _fallback_local_enabled(cfg, self.options, self.node_cfg)
        raw_tags = self.node_cfg.get("tags") or self.options.get("tags") or []
        self.tags: tuple[str, ...] = tuple(str(t).strip() for t in raw_tags if str(t).strip()) if isinstance(raw_tags, list) else ()

    def _resolve_node_cfg(self, explicit: dict[str, Any] | None) -> dict[str, Any]:
        if isinstance(explicit, dict):
            return dict(explicit)
        if self.options.get("host"):
            return dict(self.options)
        bcfg = self.cfg.data.get("backend") if isinstance(self.cfg.data, dict) else {}
        nodes = bcfg.get("nodes") if isinstance(bcfg, dict) else None
        if isinstance(nodes, list):
            for node in nodes:
                if isinstance(node, dict) and str(node.get("transport") or "").strip().lower() == "ssh":
                    return dict(node)
        return {}

    def _ssh_target(self) -> str:
        host = _validate_ssh_host(self.host)
        user = _validate_ssh_user(self.user)
        if "@" in host or not user:
            return host
        return f"{user}@{host}"

    def _build_ssh_cmd(self, remote_args: list[str]) -> list[str]:
        target = self._ssh_target()
        cmd = [
            self.ssh_bin,
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.connect_timeout_sec}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
        ]
        if self.port and self.port != 22:
            cmd.extend(["-p", str(self.port)])
        if self.identity_file:
            cmd.extend(["-i", self.identity_file])
        extra_opts = self.node_cfg.get("ssh_options") or self.options.get("ssh_options")
        if isinstance(extra_opts, list):
            for opt in extra_opts:
                s = str(opt).strip()
                if s:
                    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
                        raise ValueError(f"SSH option contains invalid control characters: {s!r}")
                    cmd.extend(["-o", s])
        cmd.append("--")
        cmd.append(target)
        cmd.extend(shlex.quote(str(arg)) for arg in remote_args)
        return cmd

    def _parse_sentinel_result(self, stdout: str) -> dict[str, Any] | None:
        for line in reversed(stdout.splitlines()):
            if _RESULT_SENTINEL in line:
                _, raw_json = line.split(_RESULT_SENTINEL, 1)
                parsed = json.loads(raw_json.strip(), parse_constant=_reject_json_constant)
                if isinstance(parsed, dict):
                    return parsed
        return None

    def _invoke_remote_bundle(
        self, bundle: dict[str, Any], *, timeout_sec: float
    ) -> tuple[dict[str, Any] | None, str]:
        target = self._ssh_target()
        if not target:
            return None, "SSH host is not configured."

        payload_json = json.dumps(bundle, separators=(",", ":"), allow_nan=False)
        script_bytes = (
            f"PAYLOAD_JSON = {json.dumps(payload_json)}\n" + _REMOTE_SSH_DRIVER
        ).encode("utf-8")
        cmd = self._build_ssh_cmd([self.remote_python, "-"])

        last_err = "unknown SSH error"
        for attempt in range(self.retries + 1):
            try:
                proc = subprocess.run(
                    cmd,
                    input=script_bytes,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=max(15.0, float(timeout_sec) + 30.0),
                    check=False,
                )
            except FileNotFoundError:
                return None, f"SSH binary not found: {self.ssh_bin}"
            except subprocess.TimeoutExpired:
                return {
                    "exit_code": 124,
                    "elapsed_sec": round(float(timeout_sec), 2),
                    "wait_sec": 0.0,
                    "output": f"REMOTE_TIMEOUT: SSH command exceeded {int(timeout_sec)}s",
                    "diagnostics": [],
                }, ""
            except OSError as exc:
                last_err = f"SSH execution error: {exc}"
                if attempt < self.retries:
                    time.sleep(min(5.0, 0.5 * (2**attempt)))
                    continue
                return None, last_err

            stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            parsed = self._parse_sentinel_result(stdout)
            if parsed is not None:
                return parsed, ""

            if proc.returncode in _TRANSIENT_SSH_EXIT_CODES:
                last_err = f"SSH transport failed (exit {proc.returncode}): {stderr[:300]}"
                if attempt < self.retries:
                    time.sleep(min(5.0, 0.5 * (2**attempt)))
                    continue
                return None, last_err

            return {
                "exit_code": int(proc.returncode or 1),
                "elapsed_sec": 0.0,
                "wait_sec": 0.0,
                "output": (stdout + "\n" + stderr).strip() or f"Remote SSH driver exited {proc.returncode}",
                "diagnostics": [],
            }, ""

        return None, last_err

    def compile(self, req: CompileRequest) -> CompileResult:
        t0 = time.monotonic()
        if not req.file_path.is_file():
            return CompileResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: Target file not found: {req.file_path}",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )

        bundle = _collect_compile_bundle(
            req,
            lean_threads=self.lean_threads,
            lean_memory_mb=self.lean_memory_mb,
            remote_fc_dir=self.remote_fc_dir,
            remote_oma_dir=self.remote_oma_dir,
        )
        bundle["worker"] = str(req.worker or "")
        bundle["max_slots"] = int(self.max_slots)
        res, transport_err = self._invoke_remote_bundle(bundle, timeout_sec=float(req.timeout_sec or 600))
        if res is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                return LocalBackend(self.cfg).compile(req)
            return CompileResult(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {transport_err}",
                diagnostics=[],
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(res.get("exit_code", 1))
        out = str(res.get("output") or "")
        diags = res.get("diagnostics")
        if not isinstance(diags, list):
            diags = _extract_diagnostics(out)

        if rc == 0 and req.olean_out is not None and isinstance(res.get("olean_b64"), str):
            try:
                ol_bytes = base64.b64decode(res["olean_b64"].encode("ascii"), validate=True)
                if ol_bytes:
                    write_if_changed(req.olean_out, ol_bytes)
            except Exception:
                pass

        return CompileResult(
            exit_code=rc,
            elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
            output=out,
            diagnostics=[str(d) for d in diags],
            backend_name=self.name,
            node_id=self.node_id,
        )

    def verify(self, req: VerifyRequest) -> VerifyResult:
        t0 = time.monotonic()
        if not req.proof_path.is_file():
            return VerifyResult(
                exit_code=2,
                elapsed_sec=0.0,
                wait_sec=0.0,
                output=f"ERROR: Proof file not found: {req.proof_path}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        oma_resolved = req.oma_dir.resolve()
        proof_resolved = req.proof_path.resolve()
        try:
            target_rel = proof_resolved.relative_to(oma_resolved).as_posix()
        except ValueError:
            target_rel = f"proofs/{req.problem_id}.lean"

        bundle = {
            "action": "verify",
            "target_rel": target_rel,
            "target_b64": base64.b64encode(proof_resolved.read_bytes()).decode("ascii"),
            "prereqs": _collect_verify_prereqs(req.oma_dir, req.fc_dir, proof_resolved),
            "max_heartbeats": 0,
            "timeout_sec": int(req.timeout_sec or 1800),
            "lean_threads": self.lean_threads,
            "lean_memory_mb": self.lean_memory_mb,
            "max_slots": int(self.max_slots),
            "olean_out_rel": None,
            "check_only": bool(req.check_only),
            "problem_id": str(req.problem_id),
            "remote_fc_dir": self.remote_fc_dir,
            "remote_oma_dir": self.remote_oma_dir,
        }
        res, transport_err = self._invoke_remote_bundle(bundle, timeout_sec=float(req.timeout_sec or 1800))
        if res is None:
            if self.fallback_local and has_functional_local_lake(req.fc_dir):
                return LocalBackend(self.cfg).verify(req)
            return VerifyResult(
                exit_code=75,
                elapsed_sec=round(time.monotonic() - t0, 2),
                wait_sec=0.0,
                output=f"REMOTE_UNAVAILABLE ({self.node_id}): {transport_err}",
                backend_name=self.name,
                node_id=self.node_id,
            )

        rc = int(res.get("exit_code", 1))
        out = str(res.get("output") or "")
        transfer_batch = res.get("transfer_batch") if isinstance(res.get("transfer_batch"), dict) else None

        if rc == 0 and not req.check_only and transfer_batch is not None and (req.oma_dir / ".git").exists():
            git_bin = self.cfg.tool_bin("git_bin", ("git",)) or "git"
            try:
                inject_transfer_batch_blobs(req.oma_dir, transfer_batch, git_bin=git_bin)
            except Exception as exc:
                return VerifyResult(
                    exit_code=1,
                    elapsed_sec=round(time.monotonic() - t0, 2),
                    wait_sec=0.0,
                    output=f"TRANSFER_BATCH_INJECT_FAILED: {exc}\n{out}".strip(),
                    backend_name=self.name,
                    node_id=self.node_id,
                    transfer_batch=transfer_batch,
                )

        return VerifyResult(
            exit_code=rc,
            elapsed_sec=round(float(res.get("elapsed_sec") or (time.monotonic() - t0)), 2),
            wait_sec=round(float(res.get("wait_sec") or 0.0), 2),
            output=out,
            backend_name=self.name,
            node_id=self.node_id,
            transfer_batch=transfer_batch,
        )

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return LocalBackend(self.cfg).refresh_queues(req)

    def health_check(self) -> BackendHealth:
        t0 = time.monotonic()
        target = self._ssh_target()
        if not target:
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=f"ssh node '{self.node_id}' has no host configured",
                latency_ms=round((time.monotonic() - t0) * 1000.0, 1),
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": 0.0,
                        "message": "host not configured",
                    }
                ],
            )

        cmd = self._build_ssh_cmd([self.remote_python, "-", self.remote_fc_dir])
        try:
            proc = subprocess.run(
                cmd,
                input=_REMOTE_HEALTH_PROBE.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=float(self.connect_timeout_sec) + 10.0,
                check=False,
            )
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            stdout = proc.stdout.decode("utf-8", errors="replace").strip()
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0 or not stdout:
                msg = f"ssh probe failed (rc={proc.returncode}): {stderr[:200] or 'empty response'}"
                return BackendHealth(
                    ok=False,
                    backend_name=self.name,
                    message=msg,
                    latency_ms=latency_ms,
                    total_slots=0,
                    free_slots=0,
                    nodes=[
                        {
                            "id": self.node_id,
                            "transport": "ssh",
                            "tags": list(self.tags),
                            "ok": False,
                            "max_slots": 0,
                            "free_slots": 0,
                            "latency_ms": latency_ms,
                            "message": msg,
                        }
                    ],
                )
            info = json.loads(stdout.splitlines()[-1], parse_constant=_reject_json_constant)
            if not isinstance(info, dict):
                raise ValueError("invalid JSON health payload")
        except Exception as exc:
            latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
            msg = f"ssh probe error: {exc}"
            return BackendHealth(
                ok=False,
                backend_name=self.name,
                message=msg,
                latency_ms=latency_ms,
                total_slots=0,
                free_slots=0,
                nodes=[
                    {
                        "id": self.node_id,
                        "transport": "ssh",
                        "tags": list(self.tags),
                        "ok": False,
                        "max_slots": 0,
                        "free_slots": 0,
                        "latency_ms": latency_ms,
                        "message": msg,
                    }
                ],
            )

        lake_ok = bool(info.get("lake"))
        fc_ok = bool(info.get("fc_ok"))
        remote_tc = str(info.get("toolchain_sha256") or "")
        local_tc = _local_toolchain_sha256(self.cfg)
        tc_match = (not local_tc) or (not remote_tc) or (local_tc == remote_tc)
        ram_gb = float(info.get("ram_gb") or self.ram_gb)
        total_slots = compute_remote_slots(ram_gb, max_slots_override=self.max_slots_override)
        active = max(0, int(info.get("active_slots") or 0))
        free_slots = max(0, total_slots - active)

        ok = lake_ok and fc_ok and tc_match
        reasons: list[str] = []
        if not lake_ok:
            reasons.append("remote lake not found")
        if not fc_ok:
            reasons.append(f"remote_fc_dir missing lakefile ({self.remote_fc_dir or 'unset'})")
        if not tc_match:
            reasons.append(f"lean-toolchain mismatch (local={local_tc[:10]} vs remote={remote_tc[:10]})")
        msg = (
            f"ssh ready ({free_slots}/{total_slots} slots free, {ram_gb:.1f} GiB RAM, {latency_ms:.0f}ms)"
            if ok
            else "; ".join(reasons)
        )
        return BackendHealth(
            ok=ok,
            backend_name=self.name,
            message=msg,
            latency_ms=latency_ms,
            total_slots=total_slots if ok else 0,
            free_slots=free_slots if ok else 0,
            nodes=[
                {
                    "id": self.node_id,
                    "transport": "ssh",
                    "tags": list(self.tags),
                    "ok": ok,
                    "os": str(info.get("os") or ""),
                    "arch": str(info.get("arch") or ""),
                    "cores": int(info.get("cores") or 0),
                    "ram_gb": ram_gb,
                    "active_slots": active,
                    "max_slots": total_slots,
                    "free_slots": free_slots if ok else 0,
                    "toolchain_sha256": remote_tc,
                    "toolchain_match": tc_match,
                    "latency_ms": latency_ms,
                    "message": msg,
                }
            ],
        )

    def status(self) -> dict[str, Any]:
        return self.health_check().to_dict()
