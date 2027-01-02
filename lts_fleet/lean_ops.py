"""Fast upstream prerequisite staging, brief/skeleton generation, lint parity, and resource-gated Lean compilation."""
from __future__ import annotations

import contextlib
import glob
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

from typing import Any

from .auditor import load_catalog_index
from .backend import CompileRequest, ancestor_stage_lock_path, load_backend
from .claims import (
    RC_ALREADY_CLAIMED,
    RC_ALREADY_TAKEN_REMOTE,
    RC_PAUSED,
    RC_SKIP_LISTED,
    RC_TIER3_BLOCKED,
    add_raced_cache,
    ancestor_ids,
    check_live_race_status,
    clean_problem_id,
    find_fleet_skip,
    find_raced_cache,
    heartbeat_worker_locks,
    is_paused,
    is_worker_cooling_down,
    list_active_locks,
    load_attempt_notes_index,
    read_lock_meta,
    resolve_newest_upstream_ref,
    resolve_upstream_ref_and_sha,
    resolve_upstream_sha,
)
from .config import (
    CONFIG_FIELD_BOUNDS,
    DEFAULT_MAX_NON_PROOF_BYTES,
    DEFAULT_MAX_PROOF_BYTES,
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_bytes,
    atomic_write_text,
    backend_uses_local_compute,
    build_clean_subprocess_env,
    derive_rss_cap_mb,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_unc_or_network_path,
    normalize_worker_id,
    reject_json_constant,
    release_reapable_lock,
    validate_problem_id,
)
from .events import log_event, surface_unread_notices
from .http_util import (
    RAW_BASE,
    SITE_BASE,
    acquire_desk_lease,
    check_cached_reported_root,
    check_reported_solved_elsewhere,
    download_file,
    http_get_text,
    record_desk_steps_paused,
    record_reported_root_state,
)
from .lean_syntax import (
    extract_lean_imports,
    extract_lean_imports_preamble,
    match_lean_char_literal,
    match_lean_raw_string,
    strip_lean_comments,
)
from .resources import (
    CompileSlotGate,
    compute_budget,
    hidden_subprocess_kwargs,
    host_boot_id,
    lock_owner_is_alive,
    process_start_id,
    run_managed_subprocess,
    track_remote_compile,
)

_LAKE_BUILD_LOCK_MIN_STALE_SEC = 4200.0
_FC_IMPORT_RE = re.compile(
    r"^[ \t]*(?:(?:public|meta|private)\s+)*import\s+(?:all\s+)?"
    r"(FormalConjectures(?:\.(?:«[^«»\r\n./\\:]+»|[A-Za-z0-9_']+))+)",
    re.M,
)
_COMPANION_404_TTL_SEC = 300.0
_AGENT_BRIEF_CACHE_TTL_SEC = 300.0
_SCRATCH_DESK_CHECK_TTL_SEC = 60.0
_FC_MOD_IMPORTS_CACHE: dict[str, tuple[tuple[int, int], list[str]]] = {}
_FC_MOD_IMPORTS_CACHE_MAX = 512
_FC_MOD_IMPORTS_LOCK = threading.Lock()
_COMPANION_404_CACHE: dict[tuple[str, str], float] = {}
_COMPANION_404_LOCK = threading.Lock()
_LINT_BASE_CACHE: dict[tuple[str, str, tuple[tuple[str, int, int], ...]], tuple[float, str]] = {}
_LINT_BASE_CACHE_TTL_SEC = 10.0
_LINT_BASE_CACHE_LOCK = threading.Lock()
_SCRATCH_DESK_CHECK_AT: dict[tuple[str, str], float] = {}
_SCRATCH_DESK_CHECK_LOCK = threading.Lock()
_ORIG_RESOLVE_UPSTREAM_SHA = resolve_upstream_sha
_ORIG_RESOLVE_NEWEST_UPSTREAM_REF = resolve_newest_upstream_ref
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_GIT_COMMON_DIR_CACHE: dict[tuple[str, tuple[int, int, int, int]], tuple[Path, Path]] = {}
_GIT_COMMON_DIR_CACHE_MAX = 128
_GIT_COMMON_DIR_CACHE_LOCK = threading.Lock()
_OMA_GIT_BLOB_CACHE: dict[tuple[str, str, str], tuple[float | None, bytes | None]] = {}
_OMA_GIT_BLOB_CACHE_MAX = 256
_OMA_GIT_BLOB_MAX_ENTRY_BYTES = 2 * 1024 * 1024
_OMA_GIT_BLOB_POS_REF_TTL_SEC = 300.0
_OMA_GIT_BLOB_NEG_TTL_SEC = 60.0
_OMA_GIT_BLOB_CACHE_LOCK = threading.Lock()
_LARGE_PROOF_MAX_BYTES = 4096 * 1024
_STARTER_PROOF_RE = re.compile(
    r"^theorem\s+OMA\.(?:solution|disproof)\b[\s\S]{0,240}:=\s*(?:by\s+)?sorry$",
    re.S,
)

# Backward-compatible private aliases for callers such as overseer.py.
_match_lean_raw_string = match_lean_raw_string
_match_lean_char_literal = match_lean_char_literal


def lean_mod_name(prefix: str, item_id: str) -> str:
    return prefix + re.sub(r"[^A-Za-z0-9]", "_", item_id)


def _strip_lean_guillemets(segment: str) -> str:
    """Strip Lean 4 guillemet delimiters (`«` and `»`) from a module segment."""
    return segment.replace("«", "").replace("»", "")


def _module_to_rel_path(module_name: str, suffix: str = ".lean") -> Path:
    """Map a Lean module name to a relative filesystem path, stripping `«»` from path segments.

    Rejects path separators, drive colons, null bytes, and traversal segments.
    """
    parts: list[str] = []
    for seg in (module_name or "").strip().split("."):
        cleaned = _strip_lean_guillemets(seg).strip()
        if (
            not cleaned
            or cleaned in (".", "..")
            or "/" in cleaned
            or "\\" in cleaned
            or ":" in cleaned
            or "\x00" in cleaned
        ):
            return Path()
        parts.append(cleaned)
    if not parts:
        return Path()
    ext = ""
    if suffix:
        ext = suffix if suffix.startswith(".") else f".{suffix}"
    parts[-1] = f"{parts[-1]}{ext}"
    rel = Path(*parts)
    if rel.is_absolute() or rel.drive or rel.root:
        return Path()
    return rel


def _safe_fc_olean_path(fc_dir: Path, mod: str) -> Path | None:
    """Resolve `mod`'s `.olean` strictly inside `fc_dir/.lake/build/lib/lean`."""
    rel_ol = _module_to_rel_path(mod, ".olean")
    if not rel_ol.parts:
        return None
    lib_root = fc_dir / ".lake" / "build" / "lib" / "lean"
    cand = lib_root / rel_ol
    try:
        if not cand.resolve().is_relative_to(lib_root.resolve()):
            return None
    except (OSError, RuntimeError):
        return None
    return cand


def _copy_if_changed(src: Path, dst: Path) -> bool:
    """Atomically copy `src` -> `dst` if missing or content differs (preserving mtime when unchanged)."""
    from .backends import write_if_changed

    return write_if_changed(dst, src.read_bytes())


def _load_large_proof_allowlist(oma_dir: Path) -> set[str]:
    lp = oma_dir / "tools" / "large_proofs.txt"
    out: set[str] = set()
    if not lp.is_file() or is_link_or_junction(oma_dir / "tools") or is_link_or_junction(lp):
        return out
    try:
        for line in lp.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                norm = s.replace("\\", "/")
                while norm.startswith("./"):
                    norm = norm[2:]
                if norm:
                    out.add(norm)
    except OSError:
        pass
    return out


def _safe_positive_int(raw: Any, default: int) -> int:
    if isinstance(raw, bool) or raw is None:
        return default
    val: int | None = None
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, float):
        try:
            if math.isfinite(raw) and raw.is_integer():
                val = int(raw)
        except (ValueError, TypeError, OverflowError):
            val = None
    elif isinstance(raw, str):
        s = raw.strip()
        if s:
            try:
                val = int(s)
            except (ValueError, TypeError, OverflowError):
                try:
                    fv = float(s)
                    if math.isfinite(fv) and fv.is_integer():
                        val = int(fv)
                except (ValueError, TypeError, OverflowError):
                    val = None
    if val is None or val <= 0:
        return default
    return val


def _bounded_int_setting(cfg: FleetConfig, section: str, field: str, default: int) -> int:
    """Read a validated, bounded integer setting from `cfg.data[section][field]`."""
    spec = CONFIG_FIELD_BOUNDS.get(section, {}).get(field, {})
    lo_raw = spec.get("min")
    hi_raw = spec.get("max")
    lo = (
        int(lo_raw)
        if isinstance(lo_raw, (int, float)) and not isinstance(lo_raw, bool) and math.isfinite(lo_raw)
        else None
    )
    hi = (
        int(hi_raw)
        if isinstance(hi_raw, (int, float)) and not isinstance(hi_raw, bool) and math.isfinite(hi_raw)
        else None
    )
    sec = cfg.data.get(section) if isinstance(getattr(cfg, "data", None), dict) else None
    raw = sec.get(field) if isinstance(sec, dict) else None
    val: int | None = None
    if not isinstance(raw, bool) and raw is not None:
        if spec.get("type") == "int":
            if isinstance(raw, int):
                val = raw
            elif isinstance(raw, str):
                try:
                    val = int(raw.strip())
                except (ValueError, TypeError, OverflowError):
                    val = None
        else:
            if isinstance(raw, int):
                val = raw
            elif isinstance(raw, float):
                try:
                    if math.isfinite(raw):
                        val = int(raw)
                except (ValueError, TypeError, OverflowError):
                    val = None
            elif isinstance(raw, str):
                try:
                    fv = float(raw.strip())
                    if math.isfinite(fv):
                        val = int(fv)
                except (ValueError, TypeError, OverflowError):
                    val = None
    if val is None:
        val = int(default)
    if lo is not None and val < lo:
        return lo
    if hi is not None and val > hi:
        return hi
    return val


def _relative_parts_under(child: Path, base: Path) -> tuple[str, ...] | None:
    """Return `child`'s relative path parts under `base`, matching case-insensitively on Windows/macOS."""
    try:
        return child.relative_to(base).parts
    except ValueError:
        if sys.platform not in ("win32", "darwin"):
            return None
    child_parts = child.parts
    base_parts = base.parts
    if len(child_parts) < len(base_parts):
        return None
    if tuple(p.lower() for p in child_parts[: len(base_parts)]) == tuple(p.lower() for p in base_parts):
        return child_parts[len(base_parts) :]
    return None


def effective_proof_limit_bytes(
    path: Path,
    max_bytes: int = DEFAULT_MAX_PROOF_BYTES,
    *,
    oma_dir: Path | None = None,
    cfg: FleetConfig | None = None,
    allowlist: set[str] | None = None,
) -> int:
    """Resolve the effective max proof byte limit for `path`, matching normalized relative paths in `tools/large_proofs.txt`."""
    base_max = _safe_positive_int(max_bytes, DEFAULT_MAX_PROOF_BYTES)
    if cfg is not None:
        ov = cfg.data.get("overseer") if isinstance(getattr(cfg, "data", None), dict) else None
        if isinstance(ov, dict) and "max_proof_bytes" in ov:
            base_max = _bounded_int_setting(cfg, "overseer", "max_proof_bytes", base_max)
    rel = path.name
    rel_from_oma = False
    if oma_dir is not None:
        try:
            rel_parts = _relative_parts_under(path.resolve(), oma_dir.resolve())
            if rel_parts:
                rel = Path(*rel_parts).as_posix()
                rel_from_oma = True
        except (OSError, RuntimeError, ValueError):
            rel = path.name
    while rel.startswith("./"):
        rel = rel[2:]
    if rel_from_oma:
        top = (rel.split("/", 1)[0] if "/" in rel else "").lower()
        is_non_proof = top in ("reductions", "statements")
    else:
        is_non_proof = path.parent.name.lower() in ("reductions", "statements")
    if is_non_proof:
        eff_max = max(1, min(base_max, DEFAULT_MAX_NON_PROOF_BYTES))
    else:
        eff_max = max(1, base_max)
    if oma_dir is not None:
        allowed = allowlist if allowlist is not None else _load_large_proof_allowlist(oma_dir)
        if allowed:
            in_allowlist = rel in allowed
            if not in_allowlist and sys.platform in ("win32", "darwin"):
                rel_ci = os.path.normcase(rel).replace("\\", "/").lower()
                in_allowlist = any(
                    os.path.normcase(entry).replace("\\", "/").lower() == rel_ci
                    for entry in allowed
                )
            if in_allowlist:
                eff_max = max(eff_max, _LARGE_PROOF_MAX_BYTES)
    return eff_max


def check_max_proof_bytes(cfg: FleetConfig, oma_dir: Path, path: Path) -> tuple[bool, str]:
    """Enforce `overseer.max_proof_bytes` consistently while honoring upstream `tools/large_proofs.txt`."""
    max_bytes = _bounded_int_setting(cfg, "overseer", "max_proof_bytes", DEFAULT_MAX_PROOF_BYTES)
    sz = path.stat().st_size
    limit = effective_proof_limit_bytes(path, max_bytes, oma_dir=oma_dir)
    if sz > limit:
        return False, f"OVER_MAX_BYTES ({sz / 1024:.1f} KiB > {limit / 1024:.0f} KiB)"
    return True, ""


def checkout_sync_lock_path(cfg: FleetConfig, oma_dir: Path) -> Path:
    """Return the per-checkout advisory lock path under `claims/` shared by sync, git-add, and submitter ops."""
    key = os.path.normcase(os.path.abspath(str(oma_dir)))
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return cfg.paths.claims_dir / f".checkout_sync_{digest}.lock"


def index_track_upstream_statement(
    cfg: FleetConfig,
    oma_dir: Path,
    root_id: str,
    *,
    _holds_checkout_lock: bool = False,
) -> bool:
    """Register a materialized already-merged `statements/<root_id>.lean` in the detached worktree's git index.

    Prevents upstream `tools/oma.sh:pending_statement()` from mistaking an untracked post-init statement
    for a brand-new statement submission and discarding `proofs/<root_id>.lean` as `submit_raced`.
    Returns True when tracked cleanly (or git tracking is inapplicable), False on lock/git failure or timeout.
    """
    safe_root = validate_problem_id(root_id)
    if not (oma_dir / ".git").exists():
        return True
    stmt_dir = oma_dir / "statements"
    stmt_path = ensure_contained_path(stmt_dir / f"{safe_root}.lean", stmt_dir, allow_missing=True)
    if not stmt_path.is_file():
        return True
    rel = f"statements/{safe_root}.lean"
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"

    def _run_index_track() -> bool:
        git_env = {**build_clean_subprocess_env(os.environ), "GIT_NO_LAZY_FETCH": "1"}
        ls_res = run_managed_subprocess(
            # Query index membership only. On Windows the sparse worktree scan
            # can exceed the timeout even for a single already-tracked path.
            [git_bin, "-C", str(oma_dir), "-c", "core.sparseCheckout=false",
             "ls-files", "--error-unmatch", "--", rel],
            env=git_env,
            timeout=10,
        )
        if ls_res.returncode == 0:
            return True
        if ls_res.timed_out:
            msg = f"GIT_LS_FILES_TIMEOUT: timed out checking tracked state of {rel} in {oma_dir}"
            print(f"[warn] {msg}", file=sys.stderr)
            log_event(cfg, "fleet", "git_index_track_failed", touch_hb=False, root=safe_root, rc=124, timed_out=True)
            return False

        last_res = None
        for attempt, delay in enumerate((0.2, 0.5, 0.0)):
            res = run_managed_subprocess(
                [git_bin, "-C", str(oma_dir), "add", "--", rel],
                env=git_env,
                timeout=10,
            )
            last_res = res
            if res.returncode == 0:
                return True
            out_txt = (res.stdout + "\n" + res.stderr).strip()
            if res.returncode == 1 and not res.timed_out and "sparse-checkout" in out_txt:
                # Only extend a sparse index for the exact, already-merged statement.
                tree = run_managed_subprocess(
                    [git_bin, "-C", str(oma_dir), "ls-tree", "refs/remotes/upstream/main", "--", rel],
                    env=git_env,
                    timeout=10,
                )
                if tree.returncode == 0 and not tree.timed_out and not is_link_or_junction(stmt_path):
                    try:
                        if stmt_path.stat().st_size > DEFAULT_MAX_NON_PROOF_BYTES:
                            break
                        data = stmt_path.read_bytes()
                    except OSError:
                        break
                    oid = hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()
                    tree_line = tree.stdout.rstrip("\r\n")
                    matched_blob = tree_line == f"100644 blob {oid}\t{rel}"
                    if not matched_blob and b"\r\n" in data:
                        hash_res = run_managed_subprocess(
                            [git_bin, "-C", str(oma_dir), "hash-object", "--", rel],
                            env=git_env,
                            timeout=10,
                        )
                        if hash_res.returncode == 0 and not hash_res.timed_out:
                            clean_oid = (hash_res.stdout or "").strip()
                            matched_blob = tree_line == f"100644 blob {clean_oid}\t{rel}"
                    if matched_blob:
                        last_res = run_managed_subprocess(
                            [git_bin, "-C", str(oma_dir), "add", "--sparse", "--", rel],
                            env=git_env,
                            timeout=10,
                        )
                        if last_res.returncode == 0 and not last_res.timed_out:
                            return True
                break
            is_lock_busy = (not res.timed_out) and bool(re.search(r"index\.lock|cannot lock", out_txt, re.I))
            if is_lock_busy and attempt < 2 and delay > 0.0:
                time.sleep(delay)
                continue
            break

        assert last_res is not None
        out_txt = (last_res.stdout + "\n" + last_res.stderr).strip()[:300]
        if last_res.timed_out:
            print(
                f"[warn] GIT_ADD_TIMEOUT: `git add -- {rel}` timed out in {oma_dir}"
                + (f": {out_txt}" if out_txt else ""),
                file=sys.stderr,
            )
        else:
            print(
                f"[warn] `git add -- {rel}` failed in {oma_dir} (exit {last_res.returncode})"
                + (f": {out_txt}" if out_txt else ""),
                file=sys.stderr,
            )
        log_event(
            cfg,
            "fleet",
            "git_index_track_failed",
            touch_hb=False,
            root=safe_root,
            rc=last_res.returncode,
            timed_out=bool(last_res.timed_out),
        )
        return False

    if _holds_checkout_lock:
        return _run_index_track()

    with file_lock(checkout_sync_lock_path(cfg, oma_dir), timeout_sec=10.0) as have_lock:
        if not have_lock:
            print(
                f"[warn] Could not acquire checkout sync lock for {oma_dir} while indexing {rel}",
                file=sys.stderr,
            )
            log_event(
                cfg,
                "fleet",
                "git_index_track_failed",
                touch_hb=False,
                root=safe_root,
                rc=75,
                reason="checkout_sync_lock_busy",
            )
            return False
        return _run_index_track()


def _is_valid_json_file(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size == 0:
        return False
    try:
        json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
        return True
    except Exception:
        return False


def _companion_404_cached(cfg: FleetConfig, url: str) -> bool:
    key = (os.path.normcase(os.path.abspath(str(cfg.paths.root))), url)
    now = time.monotonic()
    with _COMPANION_404_LOCK:
        exp = _COMPANION_404_CACHE.get(key)
        if exp is None:
            return False
        if now >= exp:
            _COMPANION_404_CACHE.pop(key, None)
            return False
        return True


def _record_companion_404(cfg: FleetConfig, url: str) -> None:
    key = (os.path.normcase(os.path.abspath(str(cfg.paths.root))), url)
    with _COMPANION_404_LOCK:
        if len(_COMPANION_404_CACHE) > 2048:
            now = time.monotonic()
            for k, exp in list(_COMPANION_404_CACHE.items()):
                if now >= exp:
                    _COMPANION_404_CACHE.pop(k, None)
        _COMPANION_404_CACHE[key] = time.monotonic() + _COMPANION_404_TTL_SEC


def _load_catalog_entry(oma_dir: Path, root_id: str) -> dict | None:
    return load_catalog_index(oma_dir).get(root_id)


_CORRECTION_ID_RE = re.compile(r"^(.+)-c([2-9]|[1-9]\d+)$")


def correction_ancestor_ids(problem_id: str) -> list[str]:
    """Return ordered ancestor statement IDs for a `-c<k>` (`k >= 2`) correction edition."""
    pid = validate_problem_id(problem_id)
    m = _CORRECTION_ID_RE.fullmatch(pid)
    if not m:
        return []
    base = m.group(1)
    k = int(m.group(2))
    out: list[str] = [validate_problem_id(base)]
    for idx in range(2, k):
        out.append(validate_problem_id(f"{base}-c{idx}"))
    return out


def _canon_git_ref_alias(ref: str) -> str:
    """Map full/short ref spellings of standard fallback branches to a shared canonical key."""
    r = (ref or "").strip()
    if r == "refs/remotes/upstream/main":
        return "upstream/main"
    if r == "refs/remotes/origin/main":
        return "origin/main"
    if r == "refs/heads/main":
        return "main"
    return r


def _resolve_git_dirs(
    repo: Path,
    *,
    git_bin: str = "git",
    git_env: dict[str, str] | None = None,
) -> tuple[Path | None, Path | None]:
    """Resolve `(git_dir, common_dir)` for `repo`, parsing `.git` locally with `git rev-parse` fallback."""
    dot_git = repo / ".git"
    try:
        st = dot_git.lstat()
    except OSError:
        return None, None
    repo_key = os.path.normcase(os.path.abspath(str(repo)))
    stat_sig = (st.st_mode, st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))
    cache_key = (repo_key, stat_sig)
    with _GIT_COMMON_DIR_CACHE_LOCK:
        cached = _GIT_COMMON_DIR_CACHE.get(cache_key)
        if cached is not None:
            return cached

    git_dir: Path | None = None
    common_dir: Path | None = None
    resolved_cleanly = False
    if not is_link_or_junction(dot_git):
        if dot_git.is_dir():
            try:
                git_dir = dot_git.resolve()
            except (OSError, RuntimeError):
                git_dir = Path(os.path.abspath(str(dot_git)))
        elif dot_git.is_file():
            try:
                raw_txt = dot_git.read_text(encoding="utf-8", errors="replace")
                for line in raw_txt.splitlines():
                    s = line.strip()
                    if s.lower().startswith("gitdir:"):
                        raw_gd = s[7:].strip()
                        if raw_gd:
                            gd_p = Path(raw_gd)
                            cand_gd = gd_p if gd_p.is_absolute() else (repo / gd_p)
                            if cand_gd.is_dir():
                                git_dir = cand_gd.resolve()
                        break
            except (OSError, RuntimeError):
                git_dir = None

        if git_dir is not None and git_dir.is_dir():
            common_dir = git_dir
            cd_file = git_dir / "commondir"
            if cd_file.is_file() and not is_link_or_junction(cd_file):
                try:
                    cd_lines = [
                        ln.strip()
                        for ln in cd_file.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip()
                    ]
                    if cd_lines:
                        cd_p = Path(cd_lines[0])
                        cand_cd = cd_p if cd_p.is_absolute() else (git_dir / cd_p)
                        if cand_cd.is_dir():
                            common_dir = cand_cd.resolve()
                except (OSError, RuntimeError):
                    common_dir = git_dir
            resolved_cleanly = common_dir.is_dir()

    if not resolved_cleanly:
        env_use = (
            git_env
            if git_env is not None
            else {**build_clean_subprocess_env(os.environ), "GIT_NO_LAZY_FETCH": "1"}
        )
        try:
            proc = subprocess.run(
                [git_bin, "-C", str(repo), "rev-parse", "--git-dir", "--git-common-dir"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_use,
                timeout=5,
                check=False,
                **hidden_subprocess_kwargs(),
            )
            if proc.returncode == 0:
                lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
                if len(lines) >= 2:
                    gd_p = Path(lines[0])
                    cd_p = Path(lines[1])
                    cand_gd = (gd_p if gd_p.is_absolute() else (repo / gd_p)).resolve()
                    cand_cd = (cd_p if cd_p.is_absolute() else (repo / cd_p)).resolve()
                    if cand_gd.is_dir() and cand_cd.is_dir():
                        git_dir = cand_gd
                        common_dir = cand_cd
                        resolved_cleanly = True
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass

    if git_dir is None or common_dir is None:
        fallback_p = Path(os.path.abspath(str(dot_git)))
        git_dir = git_dir or fallback_p
        common_dir = common_dir or git_dir

    if resolved_cleanly:
        with _GIT_COMMON_DIR_CACHE_LOCK:
            _GIT_COMMON_DIR_CACHE.pop(cache_key, None)
            while len(_GIT_COMMON_DIR_CACHE) >= _GIT_COMMON_DIR_CACHE_MAX:
                _GIT_COMMON_DIR_CACHE.pop(next(iter(_GIT_COMMON_DIR_CACHE)), None)
            _GIT_COMMON_DIR_CACHE[cache_key] = (git_dir, common_dir)
    return git_dir, common_dir


def _resolve_local_git_ref_sha(git_dir: Path, common_dir: Path, ref: str) -> str:
    """Best-effort local resolution of a git ref to its 40-char commit SHA (returns '' if unresolved)."""
    r = (ref or "").strip()
    if not r:
        return ""
    if _SHA40_RE.fullmatch(r):
        return r

    def _read_full_ref(full_ref: str, depth: int = 0) -> str:
        if depth > 4:
            return ""
        if (
            not full_ref.startswith("refs/")
            or ".." in full_ref.split("/")
            or "\\" in full_ref
            or any(ord(c) < 32 or ord(c) == 127 for c in full_ref)
        ):
            return ""
        try:
            loose = ensure_contained_path(common_dir / full_ref, common_dir, allow_missing=True)
            if loose.is_file() and not is_link_or_junction(loose):
                val = loose.read_text(encoding="utf-8", errors="replace").strip()
                if _SHA40_RE.fullmatch(val):
                    return val
                if val.startswith("ref:"):
                    return _read_full_ref(val[4:].strip(), depth + 1)
        except (OSError, ValueError):
            pass
        packed = common_dir / "packed-refs"
        try:
            if packed.is_file() and not is_link_or_junction(packed) and packed.stat().st_size <= 16 * 1024 * 1024:
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line or line.startswith(("#", "^")):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[1].strip() == full_ref and _SHA40_RE.fullmatch(parts[0]):
                        return parts[0]
        except OSError:
            pass
        return ""

    if r == "HEAD":
        head_p = git_dir / "HEAD"
        try:
            if head_p.is_file() and not is_link_or_junction(head_p):
                val = head_p.read_text(encoding="utf-8", errors="replace").strip()
                if _SHA40_RE.fullmatch(val):
                    return val
                if val.startswith("ref:"):
                    return _read_full_ref(val[4:].strip(), 1)
        except OSError:
            pass
        return ""

    candidates: list[str]
    if r.startswith("refs/"):
        candidates = [r]
    elif r == "upstream/main":
        candidates = ["refs/remotes/upstream/main"]
    elif r == "origin/main":
        candidates = ["refs/remotes/origin/main"]
    elif r == "main":
        candidates = ["refs/heads/main"]
    else:
        candidates = [f"refs/heads/{r}", f"refs/remotes/{r}", f"refs/tags/{r}"]

    for full in candidates:
        sha = _read_full_ref(full)
        if sha:
            return sha
    return ""


def _oma_git_blob_cache_get(cache_key: tuple[str, str, str]) -> tuple[bool, bytes | None]:
    """Look up `(hit, payload_or_None)` in the bounded in-memory git blob cache."""
    now_mono = time.monotonic()
    with _OMA_GIT_BLOB_CACHE_LOCK:
        entry = _OMA_GIT_BLOB_CACHE.get(cache_key)
        if entry is None:
            return False, None
        expires_at, payload = entry
        if expires_at is not None and now_mono >= expires_at:
            _OMA_GIT_BLOB_CACHE.pop(cache_key, None)
            return False, None
        _OMA_GIT_BLOB_CACHE.pop(cache_key, None)
        _OMA_GIT_BLOB_CACHE[cache_key] = entry
        return True, payload


def _oma_git_blob_cache_put(
    cache_key: tuple[str, str, str],
    payload: bytes | None,
    *,
    is_immutable_sha: bool,
) -> None:
    """Store a positive or short-TTL negative git blob lookup in the bounded in-memory cache."""
    if payload is not None and len(payload) > _OMA_GIT_BLOB_MAX_ENTRY_BYTES:
        return
    now_mono = time.monotonic()
    if payload is None:
        expires_at: float | None = now_mono + _OMA_GIT_BLOB_NEG_TTL_SEC
    elif is_immutable_sha:
        expires_at = None
    else:
        expires_at = now_mono + _OMA_GIT_BLOB_POS_REF_TTL_SEC
    with _OMA_GIT_BLOB_CACHE_LOCK:
        _OMA_GIT_BLOB_CACHE.pop(cache_key, None)
        if len(_OMA_GIT_BLOB_CACHE) >= _OMA_GIT_BLOB_CACHE_MAX:
            expired_keys = [
                k for k, (exp, _) in _OMA_GIT_BLOB_CACHE.items() if exp is not None and now_mono >= exp
            ]
            for ek in expired_keys:
                _OMA_GIT_BLOB_CACHE.pop(ek, None)
            while len(_OMA_GIT_BLOB_CACHE) >= _OMA_GIT_BLOB_CACHE_MAX:
                _OMA_GIT_BLOB_CACHE.pop(next(iter(_OMA_GIT_BLOB_CACHE)), None)
        _OMA_GIT_BLOB_CACHE[cache_key] = (expires_at, payload)


def read_oma_git_blob(
    oma_dir: Path,
    rel_posix: str,
    *,
    git_bin: str = "git",
    fallback_dirs: list[Path] | None = None,
) -> bytes | None:
    """Read a non-empty OMA file from disk or git (newest upstream ref first, then main fallbacks)."""
    rel = str(rel_posix or "").replace("\\", "/").strip()
    if (
        not rel
        or rel.startswith("/")
        or ".." in rel.split("/")
        or any(ord(c) < 32 or ord(c) == 127 for c in rel)
    ):
        return None
    repos: list[Path] = []
    seen: set[str] = set()
    for cand in [oma_dir, *(fallback_dirs or [])]:
        if cand is None:
            continue
        p = Path(cand)
        key = os.path.normcase(os.path.abspath(str(p)))
        if key in seen:
            continue
        seen.add(key)
        if not is_link_or_junction(p) and p.is_dir():
            repos.append(p)
    for repo in repos:
        try:
            fp = ensure_contained_path(repo / rel, repo, allow_missing=False, require_file=True)
            if not is_link_or_junction(fp):
                raw = fp.read_bytes()
                if raw:
                    return raw
        except (ValueError, OSError):
            continue

    git_env = {**build_clean_subprocess_env(os.environ), "GIT_NO_LAZY_FETCH": "1"}
    seen_common_dirs: set[str] = set()
    for repo in repos:
        if not (repo / ".git").exists():
            continue
        git_dir, common_dir = _resolve_git_dirs(repo, git_bin=git_bin, git_env=git_env)
        if git_dir is None or common_dir is None:
            continue
        common_key = os.path.normcase(os.path.abspath(str(common_dir)))
        if common_key in seen_common_dirs:
            continue
        seen_common_dirs.add(common_key)

        newest_ref = ""
        newest_sha = ""
        try:
            newest_ref = (resolve_newest_upstream_ref(repo, git_bin=git_bin) or "").strip()
            if newest_ref and resolve_newest_upstream_ref is _ORIG_RESOLVE_NEWEST_UPSTREAM_REF:
                r_ref, r_sha = resolve_upstream_ref_and_sha(repo, git_bin=git_bin)
                if r_ref == newest_ref and _SHA40_RE.fullmatch(r_sha or ""):
                    newest_sha = r_sha
        except Exception:
            newest_ref = ""
            newest_sha = ""

        candidate_refs: list[str] = []
        seen_aliases: set[str] = set()
        for raw_ref in (newest_ref, "upstream/main", "origin/main", "main"):
            ref_s = (raw_ref or "").strip()
            if not ref_s:
                continue
            alias = _canon_git_ref_alias(ref_s)
            if alias in seen_aliases:
                continue
            seen_aliases.add(alias)
            candidate_refs.append(ref_s)

        seen_ref_keys: set[str] = set()
        for ref in candidate_refs:
            ref_sha = _resolve_local_git_ref_sha(git_dir, common_dir, ref)
            if not ref_sha and ref == newest_ref and newest_sha:
                ref_sha = newest_sha
            is_sha = bool(ref_sha and _SHA40_RE.fullmatch(ref_sha))
            ref_key = ref_sha if is_sha else _canon_git_ref_alias(ref)
            if ref_key in seen_ref_keys:
                continue
            seen_ref_keys.add(ref_key)

            cache_key = (common_key, ref_key, rel)
            hit, cached_payload = _oma_git_blob_cache_get(cache_key)
            if hit:
                if cached_payload is not None:
                    return cached_payload
                continue

            try:
                proc = subprocess.run(
                    [git_bin, "-C", str(repo), "show", f"{ref}:{rel}"],
                    capture_output=True,
                    env=git_env,
                    timeout=15,
                    check=False,
                    **hidden_subprocess_kwargs(),
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0 and proc.stdout:
                _oma_git_blob_cache_put(cache_key, proc.stdout, is_immutable_sha=is_sha)
                return proc.stdout
            _oma_git_blob_cache_put(cache_key, None, is_immutable_sha=False)
    return None


def prerequisite_chain(target_id: str) -> tuple[str, list[str]]:
    """Return `(root_id, [ordered_reduction_ids])` for a target step or reduction."""
    cur = validate_problem_id(target_id)
    m = re.match(r"^(.+\.R\d+)\.H\d+$", cur)
    if m:
        cur = m.group(1)
    reds: list[str] = []
    while True:
        mr = re.match(r"^(.+)\.R\d+$", cur)
        if not mr:
            break
        reds.append(validate_problem_id(cur))
        parent = mr.group(1)
        mp = re.match(r"^(.+\.R\d+)\.H\d+$", parent)
        cur = mp.group(1) if mp else parent
    reds.reverse()
    return validate_problem_id(cur), reds


def _extract_fc_modules(files: list[Path], extra_module: str = "") -> list[str]:
    mods: list[str] = []
    seen_rel: set[Path] = set()

    def _add(mod_name: str) -> None:
        m = (mod_name or "").strip()
        if not m.startswith("FormalConjectures."):
            return
        rel = _module_to_rel_path(m, "")
        if not rel.parts or rel in seen_rel:
            return
        seen_rel.add(rel)
        mods.append(m)

    if extra_module:
        _add(extra_module)
    for fp in files:
        if not fp.is_file():
            continue
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for mod in extract_lean_imports_preamble(txt):
            _add(mod)
    return mods


def _read_fc_module_imports_cached(lean_cand: Path) -> list[str]:
    """Return cached `FormalConjectures.*` preamble imports keyed by `(st_mtime_ns, st_size)`."""
    try:
        st = lean_cand.lstat()
    except OSError:
        return []
    stat_key = (st.st_mtime_ns, st.st_size)
    cache_key = os.path.normcase(os.path.abspath(str(lean_cand)))
    with _FC_MOD_IMPORTS_LOCK:
        cached = _FC_MOD_IMPORTS_CACHE.get(cache_key)
        if cached is not None and cached[0] == stat_key:
            return list(cached[1])
    try:
        txt = lean_cand.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    fc_mods = [m for m in extract_lean_imports_preamble(txt) if m.startswith("FormalConjectures.")]
    with _FC_MOD_IMPORTS_LOCK:
        _FC_MOD_IMPORTS_CACHE.pop(cache_key, None)
        while len(_FC_MOD_IMPORTS_CACHE) >= _FC_MOD_IMPORTS_CACHE_MAX:
            _FC_MOD_IMPORTS_CACHE.pop(next(iter(_FC_MOD_IMPORTS_CACHE)), None)
        _FC_MOD_IMPORTS_CACHE[cache_key] = (stat_key, fc_mods)
    return list(fc_mods)


def _has_symlink_component(root: Path, rel_parts: tuple[str, ...]) -> bool:
    cur = root
    if is_link_or_junction(cur):
        return True
    for part in rel_parts:
        cur = cur / part
        if is_link_or_junction(cur):
            return True
    return False


def _fc_toolchains_match(dir_a: Path, dir_b: Path) -> bool:
    tc_a = dir_a / "lean-toolchain"
    tc_b = dir_b / "lean-toolchain"
    if not tc_a.is_file() or not tc_b.is_file():
        return False
    try:
        return tc_a.read_text(encoding="utf-8", errors="replace").strip() == tc_b.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False


def _has_lakefile(fc_dir: Path) -> bool:
    return (fc_dir / "lakefile.lean").is_file() or (fc_dir / "lakefile.toml").is_file()


def _copy_fc_module_artifacts(src_fc: Path, dst_fc: Path, mod: str) -> bool:
    """Copy a built `FormalConjectures.*` module's `.olean` and sibling artifacts if missing/changed."""
    rel_ol = _module_to_rel_path(mod, ".olean")
    if not rel_ol.parts:
        return False
    src_ol = _safe_fc_olean_path(src_fc, mod)
    dst_ol = _safe_fc_olean_path(dst_fc, mod)
    if src_ol is None or dst_ol is None or not src_ol.is_file():
        return False
    try:
        if src_ol.stat().st_size == 0:
            return False
    except OSError:
        return False
    stem = src_ol.stem
    escaped_stem = glob.escape(stem)
    copied_any = False
    src_build = src_fc / ".lake" / "build"
    dst_build = dst_fc / ".lake" / "build"
    if is_link_or_junction(src_fc / ".lake") or is_link_or_junction(src_build):
        return False
    if is_link_or_junction(dst_fc / ".lake") or is_link_or_junction(dst_build):
        return False
    try:
        src_build_res = src_build.resolve()
        dst_build_res = dst_build.resolve()
    except (OSError, RuntimeError):
        return False

    for sub_parts in (("lib", "lean"), ("ir",)):
        parent_parts = (*sub_parts, *rel_ol.parent.parts)
        sdir = src_build.joinpath(*parent_parts)
        ddir = dst_build.joinpath(*parent_parts)
        if not sdir.is_dir():
            continue
        if _has_symlink_component(src_build, parent_parts) or _has_symlink_component(dst_build, parent_parts):
            continue
        try:
            if not sdir.resolve().is_relative_to(src_build_res):
                continue
            if not ddir.resolve().is_relative_to(dst_build_res):
                continue
        except (OSError, RuntimeError):
            continue
        for src_f in sdir.glob(f"{escaped_stem}.*"):
            dst_f = ddir / src_f.name
            if not src_f.is_file() or is_link_or_junction(src_f) or is_link_or_junction(dst_f):
                continue
            try:
                if not src_f.resolve().is_relative_to(src_build_res):
                    continue
                if not dst_f.resolve().is_relative_to(dst_build_res):
                    continue
                if src_f.stat().st_size == 0:
                    continue
                if _copy_if_changed(src_f, dst_f):
                    copied_any = True
            except OSError:
                continue
    return copied_any


def _sync_fc_modules_from_shared(
    src_fc: Path,
    dst_fc: Path,
    mods: list[str],
    *,
    force_sync: bool = False,
    dep_graph: dict[str, list[str]] | None = None,
) -> list[str]:
    """Copy missing or stale `FormalConjectures.*` `.olean`s and transitive FC deps from `src_fc` to `dst_fc`."""
    queue = list(mods)
    seen: set[Path] = set()
    ordered_mods: list[str] = []
    max_modules = 256
    try:
        src_res = src_fc.resolve()
        dst_res = dst_fc.resolve()
    except (OSError, RuntimeError):
        return ordered_mods
    while queue and len(seen) < max_modules:
        mod = queue.pop(0)
        rel_lean = _module_to_rel_path(mod, ".lean")
        if not rel_lean.parts or rel_lean in seen:
            continue
        seen.add(rel_lean)
        ordered_mods.append(mod)
        dst_ol = _safe_fc_olean_path(dst_fc, mod)
        src_ol = _safe_fc_olean_path(src_fc, mod)
        if src_ol is not None and dst_ol is not None and src_ol.is_file():
            need_copy = force_sync
            if not need_copy:
                try:
                    src_st = src_ol.stat()
                    if src_st.st_size > 0:
                        if not dst_ol.is_file():
                            need_copy = True
                        else:
                            dst_st = dst_ol.stat()
                            need_copy = (
                                dst_st.st_size == 0
                                or src_st.st_size != dst_st.st_size
                                or src_st.st_mtime_ns > dst_st.st_mtime_ns
                            )
                except OSError:
                    need_copy = True
            if need_copy:
                _copy_fc_module_artifacts(src_fc, dst_fc, mod)
        if dep_graph is not None and mod in dep_graph:
            queue.extend(dep_graph[mod])
            continue
        lean_cand = src_fc / rel_lean
        if not lean_cand.is_file():
            lean_cand = dst_fc / rel_lean
        deps: list[str] = []
        if lean_cand.is_file() and not is_link_or_junction(lean_cand):
            try:
                lr = lean_cand.resolve()
                if lr.is_relative_to(src_res) or lr.is_relative_to(dst_res):
                    deps = _read_fc_module_imports_cached(lean_cand)
            except (OSError, RuntimeError):
                deps = []
        if dep_graph is not None:
            dep_graph[mod] = deps
        queue.extend(deps)
    return ordered_mods


def _snapshot_fc_oleans(fc_dir: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    root = fc_dir / ".lake" / "build" / "lib" / "lean" / "FormalConjectures"
    if not root.is_dir():
        return snap
    base = fc_dir / ".lake" / "build" / "lib" / "lean"
    try:
        for p in root.rglob("*.olean"):
            if not p.is_file() or is_link_or_junction(p):
                continue
            try:
                st = p.stat()
                if st.st_size > 0:
                    snap[p.relative_to(base).as_posix()] = (st.st_mtime_ns, st.st_size)
            except OSError:
                continue
    except OSError:
        pass
    return snap


def _missing_fc_modules(fc_dir: Path, mods: list[str]) -> list[str]:
    missing: list[str] = []
    for mod in mods:
        ol = _safe_fc_olean_path(fc_dir, mod)
        if ol is None:
            continue
        try:
            if not ol.is_file() or ol.stat().st_size == 0:
                missing.append(mod)
        except OSError:
            missing.append(mod)
    return missing


def _acquire_fc_lake_lock(lock_path: Path, *, timeout_sec: float, stale_sec: float) -> str | None:
    eff_stale = max(_LAKE_BUILD_LOCK_MIN_STALE_SEC, float(stale_sec))
    token = uuid.uuid4().hex
    payload = (
        json.dumps(
            {
                "pid": os.getpid(),
                "boot_id": host_boot_id(),
                "proc_start": process_start_id(os.getpid()),
                "token": token,
                "ts": round(time.time(), 3),
                "stale_sec": round(eff_stale, 1),
            }
        )
        + "\n"
    )

    def _is_stale(path: Path) -> bool:
        try:
            st = path.stat()
            age = time.time() - st.st_mtime
            raw = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return False
        if not raw:
            return age > 15.0
        if raw.startswith("{"):
            try:
                meta = json.loads(raw, parse_constant=reject_json_constant)
                if isinstance(meta, dict):
                    # Never reap a verified-live build owner even past the nominal stale limit.
                    return not lock_owner_is_alive(meta)
            except Exception:
                return age > 15.0
        return age > 15.0

    fd = acquire_reapable_lock(
        lock_path,
        payload=payload,
        is_stale_fn=_is_stale,
        timeout_sec=max(1.0, float(timeout_sec)),
        poll_sec=1.5,
    )
    if fd is None:
        return None
    try:
        os.close(fd)
    except OSError:
        pass
    return token


def ensure_fc_imports_built(
    cfg: FleetConfig,
    worker: str,
    fc_dir: Path,
    lean_files: list[Path],
    *,
    catalog_module: str = "",
) -> int:
    """Build any missing `FormalConjectures.<Mod>` `.olean`s under `oma_lake_build_fc.lock` and per-worker slot gate."""
    mods = _extract_fc_modules(lean_files, extra_module=catalog_module)
    if not mods or not fc_dir.is_dir():
        return 0
    missing = _missing_fc_modules(fc_dir, mods)
    if not missing:
        return 0

    shared_fc = cfg.paths.fc_root
    use_shared_cache = False
    try:
        if shared_fc.is_dir() and shared_fc.resolve() != fc_dir.resolve():
            use_shared_cache = _fc_toolchains_match(shared_fc, fc_dir)
    except (OSError, RuntimeError):
        use_shared_cache = False

    dep_graph: dict[str, list[str]] = {}
    if use_shared_cache:
        _sync_fc_modules_from_shared(shared_fc, fc_dir, missing, dep_graph=dep_graph)
        missing = _missing_fc_modules(fc_dir, mods)
        if not missing:
            return 0

    budget = compute_budget(cfg.aggressiveness, overrides=cfg.data.get("resources"))
    env = cfg.resolve_elan_env(clean_secrets=True)
    env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
    lake_bin = cfg.resolve_lake(env)
    if not lake_bin:
        print("ERROR: `lake` binary not found to build FormalConjectures prerequisites. Run `lts-fleet doctor`.", file=sys.stderr)
        return 127

    timeout = _bounded_int_setting(cfg, "resources", "compile_timeout_sec", 600)
    wait_timeout = _bounded_int_setting(cfg, "resources", "slot_wait_timeout_sec", 900)
    lock_root = shared_fc if use_shared_cache else fc_dir
    if is_link_or_junction(lock_root / ".lake"):
        print(f"ERROR: refusing symlink/junction .lake directory under {lock_root}", file=sys.stderr)
        return 2
    lock_path = lock_root / ".lake" / "oma_lake_build_fc.lock"
    norm_w = normalize_worker_id(worker, allow_empty=True)

    mem_max = int(CONFIG_FIELD_BOUNDS["resources"]["lean_memory_mb"]["max"])
    rss_cap_mb = derive_rss_cap_mb(min(budget.lean_memory_mb, mem_max), verify=False)

    lake_tok = _acquire_fc_lake_lock(
        lock_path,
        timeout_sec=float(wait_timeout),
        stale_sec=max(_LAKE_BUILD_LOCK_MIN_STALE_SEC, float(timeout) + 300.0),
    )
    if lake_tok is None:
        print(f"ERROR: Timed out waiting for {lock_path.name} after {wait_timeout}s", file=sys.stderr)
        return 124

    try:
        if use_shared_cache:
            _sync_fc_modules_from_shared(shared_fc, fc_dir, missing, dep_graph=dep_graph)
        still_missing = _missing_fc_modules(fc_dir, mods)
        if not still_missing:
            return 0

        gate = CompileSlotGate(
            cfg,
            budget=budget,
            label=f"fc-build:{norm_w or worker}",
            priority="interactive",
            worker=norm_w,
            allow_budget_reload=True,
        )
        try:
            gate.acquire()
        except TimeoutError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 124
        try:
            budget = gate.budget
            env["LEAN_NUM_THREADS"] = str(budget.lean_threads)
            rss_cap_mb = derive_rss_cap_mb(min(budget.lean_memory_mb, mem_max), verify=False)

            if use_shared_cache:
                _sync_fc_modules_from_shared(shared_fc, fc_dir, still_missing, dep_graph=dep_graph)
            still_missing = _missing_fc_modules(fc_dir, mods)
            if not still_missing:
                return 0

            can_build_shared = (
                use_shared_cache
                and _has_lakefile(shared_fc)
                and all(
                    (rel := _module_to_rel_path(m, ".lean")).parts and (shared_fc / rel).is_file()
                    for m in still_missing
                )
            )
            build_dir = shared_fc if can_build_shared else fc_dir

            t0 = time.monotonic()
            joined = " ".join(still_missing)
            print(f"[lake-build] Building prerequisite(s) {joined} in {build_dir}...")
            res = run_managed_subprocess(
                [lake_bin, "build", *still_missing],
                cwd=build_dir,
                env=env,
                timeout=timeout,
                budget=budget,
                rss_cap_mb=rss_cap_mb,
                max_output_bytes=32 * 1024 * 1024,
            )
            detail = (res.stdout + "\n" + res.stderr).strip()[:2000]
            if res.timed_out:
                print(
                    f"ERROR: BUILD_TIMEOUT: `lake build {joined}` exceeded {timeout}s",
                    file=sys.stderr,
                )
                if detail:
                    print(detail, file=sys.stderr)
                return 124
            if res.returncode != 0:
                print(f"ERROR: `lake build {joined}` failed (exit {res.returncode}):", file=sys.stderr)
                if detail:
                    print(detail, file=sys.stderr)
                return res.returncode

            if can_build_shared:
                _sync_fc_modules_from_shared(
                    shared_fc,
                    fc_dir,
                    still_missing,
                    force_sync=True,
                    dep_graph=dep_graph,
                )

            print(f"[ok] Built {joined} in {time.monotonic() - t0:.1f}s")
        finally:
            gate.release()
    finally:
        release_reapable_lock(lock_path, expected_token=lake_tok, owner_pid=os.getpid())
    return 0


def _run_merged_lint(
    oma_dir: Path,
    fc_dir: Path,
    mod_label: str,
    *,
    cfg: FleetConfig | None = None,
) -> tuple[int, str]:
    """Run upstream `tools/lint.py --merged` before unsandboxed Lean compilation of downloaded modules."""
    lint_py = oma_dir / "tools" / "lint.py"
    if not lint_py.is_file():
        if (oma_dir / ".git").exists():
            return 2, f"ERROR: tools/lint.py missing in {oma_dir}; refusing unsandboxed compile of {mod_label}."
        return 0, ""
    lint_env = cfg.resolve_elan_env(clean_secrets=True) if cfg is not None else build_clean_subprocess_env(os.environ)
    res = run_managed_subprocess(
        [sys.executable, "-I", "-X", "utf8", str(lint_py), "--merged", str(fc_dir), mod_label],
        cwd=oma_dir,
        env=lint_env,
        timeout=120,
    )
    out = (res.stdout + "\n" + res.stderr).strip()
    if res.timed_out:
        return 124, f"LINT_TIMEOUT: tools/lint.py --merged exceeded 120s for {mod_label}\n{out}".strip()
    return res.returncode, out


def _generate_proof_skeleton(
    oma_dir: Path,
    target_id: str,
    root_id: str,
    reds: list[str],
    cat_entry: dict | None,
) -> Path | None:
    """Materialize a starter `proofs/<target_id>.lean` skeleton if absent."""
    pid = validate_problem_id(target_id)
    safe_root = validate_problem_id(root_id)
    if re.search(r"\.R\d+$", pid):
        return None  # Reductions are authored into reductions/, not proofs/
    proofs_dir = oma_dir / "proofs"
    dst = ensure_contained_path(proofs_dir / f"{pid}.lean", proofs_dir, allow_missing=True)
    if dst.is_file():
        return dst

    stmt_dir = oma_dir / "statements"
    stmt_file = ensure_contained_path(stmt_dir / f"{safe_root}.lean", stmt_dir, allow_missing=True)
    m_step = re.match(r"^(.+\.R\d+)\.(H\d+)$", pid)
    if m_step:
        rid, hyp = m_step.group(1), m_step.group(2)
        rmod = lean_mod_name("R_", rid)
        imp = f"OMAReductions.{rmod}"
        target_sym = f"OMA.{rmod}.{hyp}"
    elif cat_entry and cat_entry.get("module") and (cat_entry.get("theorem") or cat_entry.get("decl")):
        imp = str(cat_entry["module"])
        target_sym = str(cat_entry.get("theorem") or cat_entry.get("decl"))
    elif stmt_file.is_file():
        smod = lean_mod_name("S_", safe_root)
        imp = f"OMAStatements.{smod}"
        target_sym = f"OMA.{smod}.main"
    else:
        return None

    skeleton = (
        f"import {imp}\n"
        f"import Mathlib\n\n"
        f"theorem OMA.solution : type_of% @{target_sym} := by\n"
        f"  sorry\n"
    )
    atomic_write_text(dst, skeleton)
    return dst


def _is_starter_proof_draft(path: Path) -> bool:
    """Return True if `path` is absent, empty, or only contains a starter `sorry` proof skeleton."""
    if not path.is_file():
        return True
    try:
        if path.stat().st_size == 0:
            return True
        txt = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    stripped = strip_lean_comments(txt)
    non_import_lines = [
        ln.strip()
        for ln in stripped.splitlines()
        if ln.strip() and not re.match(r"^import\s+", ln.strip())
    ]
    if not non_import_lines:
        return True
    body = "\n".join(non_import_lines).strip()
    return bool(_STARTER_PROOF_RE.fullmatch(body))


def _resolve_rescue_lean_path(cfg: FleetConfig, raw_path: Any) -> Path | None:
    if raw_path is None:
        return None
    s = str(raw_path).strip()
    if not s or any(ord(c) < 32 or ord(c) == 127 for c in s):
        return None
    cand = Path(s)
    try:
        resolved = ensure_contained_path(cand, cfg.paths.rescue_dir, require_file=True)
    except ValueError:
        return None
    try:
        if resolved.stat().st_size <= 0:
            return None
    except OSError:
        return None
    return resolved


def _count_bundle_metric(bundle: dict[str, Any], keys: tuple[str, ...]) -> int:
    sources = [bundle]
    analysis = bundle.get("analysis")
    if isinstance(analysis, dict):
        sources.append(analysis)
    for src in sources:
        for key in keys:
            if key not in src or src[key] is None:
                continue
            val = src[key]
            if isinstance(val, list):
                return len(val)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                if isinstance(val, float) and not math.isfinite(val):
                    continue
                try:
                    return max(0, int(val))
                except (ValueError, TypeError, OverflowError):
                    continue
    return 0


def _try_hydrate_rescue_bundle(cfg: FleetConfig, worker: str, oma: Path, target_id: str) -> Path | None:
    """Lazily check `rescue.py` for an open partial-work rescue bundle, claim atomically, and hydrate."""
    w_norm = normalize_worker_id(worker, allow_empty=False)
    pid = validate_problem_id(target_id)
    lock_path = ensure_contained_path(
        cfg.paths.claims_dir / f"{pid}.lock",
        cfg.paths.claims_dir,
        allow_missing=True,
    )
    if is_link_or_junction(lock_path) or not lock_path.is_file():
        return None
    try:
        lock_meta = read_lock_meta(lock_path)
        lock_owner = normalize_worker_id(str(lock_meta.get("solver", "")).strip())
    except (OSError, ValueError):
        return None
    if lock_owner != w_norm:
        return None

    try:
        from . import rescue as rescue_mod
    except ImportError:
        return None

    try:
        bundle = rescue_mod.get_rescue_bundle(cfg, pid)
    except Exception as exc:
        print(f"[warn] Could not read rescue bundle for {pid}: {exc}", file=sys.stderr)
        return None

    if not isinstance(bundle, dict):
        return None
    if str(bundle.get("status") or "").strip().lower() != "open":
        return None

    area = "reductions" if re.search(r"\.R\d+$", pid) else "proofs"
    area_dir = oma / area
    dst = ensure_contained_path(area_dir / f"{pid}.lean", area_dir, allow_missing=True)
    if not _is_starter_proof_draft(dst):
        print(f"[rescue] Open rescue bundle exists for {pid}, preserving existing non-starter draft at {dst}")
        return None

    try:
        claimed_bundle = rescue_mod.claim_rescue_bundle(cfg, w_norm, pid)
    except Exception as exc:
        print(f"[warn] Could not claim rescue bundle for {pid}: {exc}", file=sys.stderr)
        return None
    if not isinstance(claimed_bundle, dict):
        return None

    def _revert_claim() -> None:
        try:
            rescue_mod.release_rescue_claim(cfg, pid, worker=w_norm)
        except Exception as revert_exc:
            print(f"[warn] Could not revert rescue claim for {pid}: {revert_exc}", file=sys.stderr)

    hydrated = False
    try:
        if not _is_starter_proof_draft(dst):
            print(f"[rescue] Non-starter draft appeared for {pid}; preserving {dst} and releasing rescue claim.")
            return None
        rescue_lean = _resolve_rescue_lean_path(cfg, claimed_bundle.get("lean_path"))
        if rescue_lean is None:
            print(f"[warn] Rescue bundle for {pid} has invalid or uncontained lean_path; aborting hydration.", file=sys.stderr)
            return None

        try:
            atomic_write_bytes(dst, rescue_lean.read_bytes())
        except OSError as exc:
            print(f"[warn] Could not hydrate rescue draft from {rescue_lean} to {dst}: {exc}", file=sys.stderr)
            return None
        hydrated = True
    finally:
        if not hydrated:
            _revert_claim()

    meta = claimed_bundle
    src_worker = str(
        meta.get("source_worker")
        or meta.get("worker")
        or meta.get("from_worker")
        or bundle.get("source_worker")
        or bundle.get("worker")
        or "unknown"
    )
    proven_count = _count_bundle_metric(meta, ("proven_helper_count", "proven_helpers", "proven_count", "proven_lemmas"))
    if proven_count == 0:
        proven_count = _count_bundle_metric(bundle, ("proven_helper_count", "proven_helpers", "proven_count", "proven_lemmas"))
    sorry_count = _count_bundle_metric(meta, ("sorry_count", "sorries_remaining", "sorries"))
    if sorry_count == 0:
        sorry_count = _count_bundle_metric(bundle, ("sorry_count", "sorries_remaining", "sorries"))

    print(
        f"RESCUE_HYDRATED: loaded partial proof from worker '{src_worker}' "
        f"({proven_count} proven helpers, {sorry_count} sorry remaining)"
    )

    notes = (
        meta.get("attempted_notes")
        or bundle.get("attempted_notes")
        or meta.get("notes")
        or bundle.get("notes")
        or meta.get("reason")
        or bundle.get("reason")
        or meta.get("blocker")
        or bundle.get("blocker")
        or ""
    )
    if isinstance(notes, list):
        notes = "; ".join(str(x).strip() for x in notes if str(x).strip())
    if str(notes).strip():
        print(f"  [rescue notes] {str(notes).strip()}")

    diags = meta.get("diagnostics") or bundle.get("diagnostics") or meta.get("last_diagnostics") or bundle.get("last_diagnostics") or []
    if isinstance(diags, str):
        diags = [ln for ln in diags.splitlines() if ln.strip()]
    if isinstance(diags, list) and diags:
        print("  [rescue diagnostics]")
        for d in diags[:15]:
            print(f"    {d}")

    log_event(
        cfg,
        worker,
        "rescue_hydrate",
        problem=pid,
        source_worker=src_worker,
        proven=proven_count,
        sorries=sorry_count,
    )
    return dst


def _fetch_agent_brief(
    cfg: FleetConfig,
    w: str,
    target_id: str,
    *,
    use_cache: bool = True,
) -> Path | None:
    w_norm = normalize_worker_id(w, allow_empty=False)
    pid = validate_problem_id(target_id)
    scratch_dir = cfg.paths.worker_scratch(w_norm)
    brief_path = ensure_contained_path(scratch_dir / f"{pid}.brief.txt", scratch_dir, allow_missing=True)
    if use_cache and brief_path.is_file() and not is_link_or_junction(brief_path):
        try:
            st = brief_path.stat()
            if st.st_size > 0 and 0.0 <= (time.time() - st.st_mtime) < _AGENT_BRIEF_CACHE_TTL_SEC:
                return brief_path
        except OSError:
            pass
    encoded_pid = urllib.parse.quote(pid, safe="")
    code, body = http_get_text(
        f"{SITE_BASE}/p/{encoded_pid}/agent.txt",
        timeout=8,
        cfg=cfg,
        respect_backoff=True,
    )
    if code == 200 and body.strip():
        atomic_write_text(brief_path, body)
        return brief_path
    return None


def _acquire_target_lease(cfg: FleetConfig, oma_dir: Path, fc_dir: Path, target_id: str) -> None:
    """Acquire a desk lease via pure-Python HTTP (falling back to `oma.sh` only if handle is unset)."""
    pid = validate_problem_id(target_id)
    ok, err_code, detail = acquire_desk_lease(cfg, oma_dir, pid)
    if ok:
        print(f"[lease] Acquired desk lease for {err_code or pid}")
        return

    if err_code == "missing_github_handle":
        bash = cfg.resolve_bash()
        oma_sh = oma_dir / "tools" / "oma.sh"
        if not bash or not oma_sh.is_file():
            return
        env = cfg.resolve_oma_env(fc_dir, bash_bin=bash)
        res = run_managed_subprocess(
            [bash, str(oma_sh), "next", "--problem", pid],
            cwd=oma_dir,
            env=env,
            timeout=25,
        )
        out = (res.stdout + "\n" + res.stderr).strip()
        if res.returncode == 0:
            print(f"[lease] Acquired desk lease for {pid}")
            return
    else:
        out = detail or err_code

    if "reported_solved_elsewhere" in err_code.lower() or "reported_solved_elsewhere" in out.lower():
        root_id, _ = prerequisite_chain(pid)
        disc = cfg.data.get("discovery") if isinstance(getattr(cfg, "data", None), dict) else {}
        allow_rse = bool(disc.get("allow_reported_solved_elsewhere", False)) if isinstance(disc, dict) else False
        try:
            rse_banner = check_reported_solved_elsewhere(root_id, cfg=cfg, use_cache=True)
        except Exception:
            rse_banner = None
        if rse_banner and not allow_rse:
            record_reported_root_state(cfg, root_id, "reported")
            add_raced_cache(cfg, root_id, rse_banner, permanent=False)
            print(
                f"[lease][warn] Active REPORTED SOLVED ELSEWHERE banner for {root_id}: {rse_banner}. "
                "Release this claim and pivot to another target instead of continuing.",
                file=sys.stderr,
            )
        elif rse_banner:
            print(
                f"[lease] Active REPORTED SOLVED ELSEWHERE banner for {root_id} ({rse_banner}) — "
                "proceeding lease-free because discovery.allow_reported_solved_elsewhere=true."
            )
        else:
            print(
                f"[lease] Desk reports 'reported_solved_elsewhere' for {pid} — "
                "proceeding lease-free (full points eligible)."
            )
    elif "steps_paused" in err_code.lower() or "steps_paused" in out.lower():
        record_desk_steps_paused(cfg, out or err_code)
        print(
            "[lease][steps_paused] LeftToSolve.com desk has temporarily paused step leases — continuing lease-free "
            "under your local claim lock (proofs & reductions remain submittable; do NOT add this target to skip_targets.jsonl)."
        )
    else:
        print(f"[lease] Desk lease unavailable ({err_code or 'error'}): {out[:200]}")


def _has_fresh_open_helper_rescue(cfg: FleetConfig, problem_id: str, att_ent: dict[str, Any]) -> bool:
    """Return True if an open helper rescue exists with no active attempt note newer than its creation."""
    try:
        from . import rescue as rescue_mod

        bundle = rescue_mod.get_rescue_bundle(cfg, problem_id)
    except Exception:
        return False
    if not isinstance(bundle, dict) or str(bundle.get("status") or "").strip().lower() != "open":
        return False
    proven = _count_bundle_metric(bundle, ("proven_helper_count", "proven_helpers", "proven_count", "proven_lemmas"))
    if proven < 1:
        return False
    created_ep = 0.0
    raw_cr = bundle.get("created_epoch")
    if isinstance(raw_cr, (int, float)) and not isinstance(raw_cr, bool) and math.isfinite(raw_cr):
        created_ep = float(raw_cr)
    now_ep = time.time()
    for note in att_ent.get("notes") or []:
        if not isinstance(note, dict):
            continue
        cd = note.get("cooldown_until_epoch")
        ts_ep = note.get("ts_epoch")
        if (
            isinstance(cd, (int, float))
            and not isinstance(cd, bool)
            and math.isfinite(cd)
            and float(cd) > now_ep
            and isinstance(ts_ep, (int, float))
            and not isinstance(ts_ep, bool)
            and math.isfinite(ts_ep)
            and float(ts_ep) > created_ep
        ):
            return False
    return True


def stage_target(
    cfg: FleetConfig,
    worker: str,
    target_id: str,
    *,
    compile_oleans: bool = True,
    fetch_brief: bool = True,
    acquire_lease: bool = False,
    ignore_race: bool = False,
) -> int:
    """Download prerequisites, run merged lint, build `.olean`s via backend, fetch brief, and create skeleton."""
    w = normalize_worker_id(worker, allow_empty=False)
    pid = validate_problem_id(target_id)
    surface_unread_notices(cfg, w)

    lock_path = ensure_contained_path(
        cfg.paths.claims_dir / f"{pid}.lock",
        cfg.paths.claims_dir,
        allow_missing=True,
    )
    caller_owns_lock = False
    if is_link_or_junction(lock_path):
        print(f"STAGE_REFUSED: symlink/junction claim lock refused: {lock_path}", file=sys.stderr)
        return RC_ALREADY_CLAIMED
    if lock_path.is_file():
        try:
            meta = read_lock_meta(lock_path)
        except FileNotFoundError:
            meta = {}
        except OSError:
            print(f"STAGE_REFUSED: unable to read claim lock for {pid}.", file=sys.stderr)
            return RC_ALREADY_CLAIMED
        owner_raw = str(meta.get("solver", "")).strip()
        if owner_raw:
            try:
                owner = normalize_worker_id(owner_raw)
            except ValueError:
                print(f"STAGE_REFUSED: corrupt claim lock owner for {pid}: {owner_raw!r}", file=sys.stderr)
                return RC_ALREADY_CLAIMED
            if owner and owner != w:
                print(
                    f"STAGE_REFUSED: {pid} is locked by worker '{owner}' (caller='{w}').",
                    file=sys.stderr,
                )
                return RC_ALREADY_CLAIMED
            if owner == w:
                caller_owns_lock = True

    p_reason = is_paused(cfg)
    if p_reason:
        print(f"STAGE_REFUSED: {p_reason}. Do not stage work while paused or blocked.", file=sys.stderr)
        return RC_PAUSED

    cd_rec = is_worker_cooling_down(cfg, w)
    if cd_rec is not None:
        print(
            f"STAGE_REFUSED: worker '{w}' is cooling down ({cd_rec.get('reason', 'quota')}, "
            f"{cd_rec.get('remaining_sec', 0)}s remaining).",
            file=sys.stderr,
        )
        return RC_PAUSED

    if not caller_owns_lock:
        skip_hit = find_fleet_skip(cfg, pid)
        if skip_hit:
            src_prob = clean_problem_id(str(skip_hit.get("problem", "")))
            via = f" (propagated from {src_prob})" if src_prob and src_prob != pid else ""
            print(
                f"STAGE_REFUSED: {pid}{via} is in skip_targets.jsonl ({skip_hit.get('reason', 'skipped')}).",
                file=sys.stderr,
            )
            return RC_SKIP_LISTED
        attempt_idx = load_attempt_notes_index(cfg)
        att_ent = attempt_idx.get(pid)
        if att_ent and att_ent.get("active_cooldown") and not _has_fresh_open_helper_rescue(cfg, pid, att_ent):
            rem_min = max(1, int(round((float(att_ent["cooldown_until_epoch"]) - time.time()) / 60.0)))
            print(
                f"STAGE_REFUSED: ATTEMPT_COOLDOWN for {pid} ({att_ent['attempts']} prior attempt(s); {rem_min}m remaining).",
                file=sys.stderr,
            )
            return RC_SKIP_LISTED
        try:
            from .safety_triggers import find_safety_trigger_block

            st_hit = find_safety_trigger_block(
                cfg,
                pid,
                harness=cfg.worker_harness(w),
                model=cfg.worker_model(w),
            )
        except Exception:
            st_hit = None
        if st_hit is not None:
            print(
                f"STAGE_REFUSED: SAFETY_TRIGGER active for {pid} ({st_hit.get('trigger_type', 'safety')}).",
                file=sys.stderr,
            )
            return RC_TIER3_BLOCKED
        if acquire_lease:
            print(
                f"STAGE_REFUSED: refusing acquire_lease=True for {pid} because worker '{w}' does not own {pid}.lock.",
                file=sys.stderr,
            )
            return RC_ALREADY_CLAIMED

    if not ignore_race:
        cached_race = find_raced_cache(cfg, pid)
        if cached_race:
            print(f"STAGE_REFUSED (RACED cached): {pid} — {cached_race}", file=sys.stderr)
            return RC_ALREADY_TAKEN_REMOTE

    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)
    backend = load_backend(cfg)

    if not oma.is_dir() or (backend.name == "local" and not fc.is_dir()):
        print(f"ERROR: Worker '{w}' is not provisioned ({oma}). Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    root_id, reds = prerequisite_chain(pid)
    encoded_root = urllib.parse.quote(root_id, safe="")
    cat_entry = _load_catalog_entry(oma, root_id)
    if cat_entry is None:
        same_oma = False
        try:
            same_oma = oma.resolve() == cfg.paths.oma_root.resolve()
        except (OSError, RuntimeError):
            same_oma = False
        if not same_oma:
            cat_entry = _load_catalog_entry(cfg.paths.oma_root, root_id)
    in_catalog = cat_entry is not None
    to_compile: list[tuple[str, Path, Path, bool]] = []
    staged_sources: list[Path] = []

    # 1. Statement file (skip guaranteed-404 fetch when root_id is already a FormalConjectures catalog problem)
    stmt_local = ensure_contained_path(oma / "statements" / f"{root_id}.lean", oma / "statements", allow_missing=True)
    if (not stmt_local.is_file() or stmt_local.stat().st_size == 0) and not in_catalog:
        root_stmt = ensure_contained_path(
            cfg.paths.oma_root / "statements" / f"{root_id}.lean",
            cfg.paths.oma_root / "statements",
            allow_missing=True,
        )
        if root_stmt.is_file() and root_stmt.stat().st_size > 0:
            _copy_if_changed(root_stmt, stmt_local)
        elif download_file(f"{RAW_BASE}/statements/{encoded_root}.lean", stmt_local, cfg=cfg):
            print(f"[fetch] Materialized statements/{root_id}.lean")

    if stmt_local.is_file() and stmt_local.stat().st_size > 0:
        if not index_track_upstream_statement(cfg, oma, root_id):
            print(
                f"ERROR: Could not index-track statements/{root_id}.lean in {oma}; aborting staging.",
                file=sys.stderr,
            )
            return 2
        smod = lean_mod_name("S_", root_id)
        dst_src = ensure_contained_path(fc / "OMAStatements" / f"{smod}.lean", fc / "OMAStatements", allow_missing=True)
        dst_olean = ensure_contained_path(
            fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements" / f"{smod}.olean",
            fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements",
            allow_missing=True,
        )
        changed = _copy_if_changed(stmt_local, dst_src)
        staged_sources.append(dst_src)
        to_compile.append((f"OMAStatements.{smod}", dst_src, dst_olean, changed))

        # Auto-fetch content/proposals/<root>.json OR content/physics/problems/<root>.json for non-catalog statements
        if not in_catalog:
            prop_local = ensure_contained_path(
                oma / "content" / "proposals" / f"{root_id}.json",
                oma / "content" / "proposals",
                allow_missing=True,
            )
            phys_local = ensure_contained_path(
                oma / "content" / "physics" / "problems" / f"{root_id}.json",
                oma / "content" / "physics" / "problems",
                allow_missing=True,
            )
            if not _is_valid_json_file(prop_local) and not _is_valid_json_file(phys_local):
                root_prop = ensure_contained_path(
                    cfg.paths.oma_root / "content" / "proposals" / f"{root_id}.json",
                    cfg.paths.oma_root / "content" / "proposals",
                    allow_missing=True,
                )
                root_phys = ensure_contained_path(
                    cfg.paths.oma_root / "content" / "physics" / "problems" / f"{root_id}.json",
                    cfg.paths.oma_root / "content" / "physics" / "problems",
                    allow_missing=True,
                )
                prop_url = f"{RAW_BASE}/content/proposals/{encoded_root}.json"
                phys_url = f"{RAW_BASE}/content/physics/problems/{encoded_root}.json"
                if _is_valid_json_file(root_prop):
                    _copy_if_changed(root_prop, prop_local)
                elif _is_valid_json_file(root_phys):
                    _copy_if_changed(root_phys, phys_local)
                elif not _companion_404_cached(cfg, prop_url) and download_file(prop_url, prop_local, cfg=cfg):
                    print(f"[fetch] Materialized content/proposals/{root_id}.json")
                else:
                    if not prop_local.is_file():
                        _record_companion_404(cfg, prop_url)
                    if not _companion_404_cached(cfg, phys_url) and download_file(phys_url, phys_local, cfg=cfg):
                        print(f"[fetch] Materialized content/physics/problems/{root_id}.json")
                    elif not phys_local.is_file():
                        _record_companion_404(cfg, phys_url)

    # 2. Reduction files in dependency order
    for rid in reds:
        safe_rid = validate_problem_id(rid)
        encoded_rid = urllib.parse.quote(safe_rid, safe="")
        red_local = ensure_contained_path(
            oma / "reductions" / f"{safe_rid}.lean",
            oma / "reductions",
            allow_missing=True,
        )
        if not red_local.is_file() or red_local.stat().st_size == 0:
            root_red = ensure_contained_path(
                cfg.paths.oma_root / "reductions" / f"{safe_rid}.lean",
                cfg.paths.oma_root / "reductions",
                allow_missing=True,
            )
            if root_red.is_file() and root_red.stat().st_size > 0:
                _copy_if_changed(root_red, red_local)
            elif download_file(f"{RAW_BASE}/reductions/{encoded_rid}.lean", red_local, cfg=cfg):
                print(f"[fetch] Materialized reductions/{safe_rid}.lean")
            else:
                print(f"ERROR: Could not fetch reductions/{safe_rid}.lean", file=sys.stderr)
                return 2
        rmod = lean_mod_name("R_", safe_rid)
        dst_src = ensure_contained_path(
            fc / "OMAReductions" / f"{rmod}.lean",
            fc / "OMAReductions",
            allow_missing=True,
        )
        dst_olean = ensure_contained_path(
            fc / ".lake" / "build" / "lib" / "lean" / "OMAReductions" / f"{rmod}.olean",
            fc / ".lake" / "build" / "lib" / "lean" / "OMAReductions",
            allow_missing=True,
        )
        changed = _copy_if_changed(red_local, dst_src)
        staged_sources.append(dst_src)
        to_compile.append((f"OMAReductions.{rmod}", dst_src, dst_olean, changed))

    # 2b. Hydrate open partial-work rescue bundle if caller owns the claim lock (before skeleton generation)
    hydrated_draft = _try_hydrate_rescue_bundle(cfg, w, oma, pid) if caller_owns_lock else None

    # 3. Fetch agent brief, surface prior fleet attempt notes, create starter skeleton, and optionally acquire desk lease
    if fetch_brief:
        brief_p = _fetch_agent_brief(cfg, w, pid)
        if brief_p is not None:
            print(f"[brief] Saved agent brief to {brief_p}")
        from . import claims as _claims_mod

        prior_notes = _claims_mod.get_problem_attempt_notes(cfg, pid, max_notes=5)
        if prior_notes:
            scratch_dir = cfg.paths.worker_scratch(w)
            if not is_link_or_junction(scratch_dir):
                try:
                    scratch_dir.mkdir(parents=True, exist_ok=True)
                    notes_p = ensure_contained_path(
                        scratch_dir / f"{pid}.fleet_notes.md",
                        scratch_dir,
                        allow_missing=True,
                    )
                    if not is_link_or_junction(notes_p):
                        lines = [f"# Prior Fleet Attempt Notes for `{pid}`", ""]
                        for n in prior_notes:
                            src_p = str(n.get("problem") or pid)
                            solver_n = str(n.get("solver") or "?")
                            ts_n = str(n.get("ts") or "")
                            note_txt = str(n.get("note") or "").strip()
                            extras: list[str] = []
                            ba_txt = str(n.get("breaks_at") or "").strip()
                            sv_txt = str(n.get("salvage") or "").strip()
                            if ba_txt and ba_txt not in note_txt:
                                extras.append(f"breaks_at: {ba_txt}")
                            if sv_txt and sv_txt not in note_txt:
                                extras.append(f"salvage: {sv_txt}")
                            rendered = f"{note_txt} | {' | '.join(extras)}" if (note_txt and extras) else (note_txt or " | ".join(extras))
                            lines.append(f"- **[{src_p}]** by `{solver_n}` ({ts_n}): {rendered}")
                        atomic_write_text(notes_p, "\n".join(lines) + "\n")
                        newest = str(prior_notes[0].get("note") or "").strip()[:180]
                        print(
                            f"[fleet-notes] Saved {len(prior_notes)} prior fleet attempt note(s) to {notes_p} "
                            f"(latest: {newest})"
                        )
                except (OSError, ValueError):
                    pass
        skel = _generate_proof_skeleton(oma, pid, root_id, reds, cat_entry)
        if skel is not None and hydrated_draft is None:
            print(f"[skeleton] Ready at {skel}")
    if acquire_lease:
        _acquire_target_lease(cfg, oma, fc, pid)

    # 4. Build any missing FormalConjectures.* prerequisites only when the selected backend is local.
    # Remote backends (including fallback_local=True) verify/build FC imports only if local fallback executes.
    cat_mod = str(cat_entry.get("module") or "") if cat_entry else ""
    is_local_backend = backend.name == "local"
    fc_mods_by_src: dict[Path, list[str]] = {}
    if compile_oleans and is_local_backend and fc.is_dir():
        fc_scan_files = list(staged_sources)
        if hydrated_draft is not None:
            fc_scan_files.append(hydrated_draft)
        for sf in fc_scan_files:
            fc_mods_by_src[sf] = _extract_fc_modules([sf])
        fc_rc = ensure_fc_imports_built(cfg, w, fc, fc_scan_files, catalog_module=cat_mod)
        if fc_rc != 0:
            return fc_rc

    if not to_compile:
        print(f"[ok] No OMAStatements/OMAReductions prerequisites needed for {target_id}.")
        return 0
    if not compile_oleans:
        print(f"[ok] Staged {len(to_compile)} prerequisite source file(s) for {target_id}.")
        return 0
    if not backend_uses_local_compute(cfg):
        print(
            f"[ok] Staged {len(to_compile)} prerequisite source file(s) for {target_id} "
            "(remote backend builds prerequisites on compile)."
        )
        log_event(cfg, w, "stage", target=pid, built=0, remote_deferred=len(to_compile))
        return 0

    # 5. Cascade staleness across ordered prerequisites (check 0-byte .oleans, source, toolchain, and FC .olean mtimes)
    toolchain_path = fc / "lean-toolchain"
    toolchain_mtime_ns = toolchain_path.stat().st_mtime_ns if toolchain_path.is_file() else 0
    prior_by_label: dict[str, tuple[Path, ...]] = {
        lbl: tuple(staged_sources[:idx]) for idx, (lbl, _src, _ol, _chg) in enumerate(to_compile)
    }
    stale: list[tuple[str, Path, Path]] = []
    upstream_dirty = False
    for lbl, src, ol, changed in to_compile:
        ol_bad = True
        if ol.is_file():
            try:
                ol_st = ol.stat()
                src_st = src.stat()
                ol_bad = (
                    ol_st.st_size == 0
                    or ol_st.st_mtime_ns < src_st.st_mtime_ns
                    or (toolchain_mtime_ns > 0 and ol_st.st_mtime_ns < toolchain_mtime_ns)
                )
                if not ol_bad and ol.with_suffix(".trace").is_file():
                    from .backends import is_oma_tree_fresh

                    try:
                        rel_src = src.relative_to(fc)
                    except ValueError:
                        rel_src = Path()
                    if rel_src.parts and not is_oma_tree_fresh(fc, rel_src):
                        ol_bad = True
                if not ol_bad:
                    extra_mod = cat_mod if lbl.startswith("OMAStatements.") else ""
                    src_fc_mods = fc_mods_by_src.get(src)
                    if src_fc_mods is None:
                        src_fc_mods = _extract_fc_modules([src])
                        fc_mods_by_src[src] = src_fc_mods
                    mods_to_check = list(src_fc_mods)
                    if extra_mod and extra_mod.startswith("FormalConjectures.") and extra_mod not in mods_to_check:
                        mods_to_check.append(extra_mod)
                    for fc_mod in mods_to_check:
                        fc_ol = _safe_fc_olean_path(fc, fc_mod)
                        if fc_ol is not None and fc_ol.is_file():
                            if ol_st.st_mtime_ns < fc_ol.stat().st_mtime_ns:
                                ol_bad = True
                                break
            except OSError:
                ol_bad = True
        if upstream_dirty or changed or ol_bad:
            upstream_dirty = True
            stale.append((lbl, src, ol))

    if not stale:
        print(f"[cached] All {len(to_compile)} prerequisite .olean(s) up to date for {target_id}.")
        return 0

    # 6. Lint merged modules before unsandboxed compilation and compile via ComputeBackend (strictly ordered prereqs)
    timeout_sec = _bounded_int_setting(cfg, "resources", "compile_timeout_sec", 600)
    for lbl, src, ol in stale:
        mrc, mout = _run_merged_lint(oma, fc, lbl, cfg=cfg)
        if mrc != 0:
            print(f"ERROR: tools/lint.py --merged rejected {lbl} (exit {mrc}):\n{mout}", file=sys.stderr)
            return mrc
        print(f"[compile] {lbl} (backend={backend.name})...")
        rem_ctx = (
            track_remote_compile(cfg, worker=w, file_path=src, backend_name=backend.name, priority="stage")
            if getattr(backend, "name", "local") != "local"
            else contextlib.nullcontext()
        )
        with rem_ctx:
            cres = backend.compile(
                CompileRequest(
                    worker=w,
                    file_path=src,
                    fc_dir=fc,
                    oma_dir=oma,
                    timeout_sec=timeout_sec,
                    olean_out=ol,
                    extra_args=("-DautoImplicit=true", "-DrelaxedAutoImplicit=true"),
                    prerequisites=prior_by_label[lbl],
                    fc_imports_verified=is_local_backend,
                    catalog_module=cat_mod if lbl.startswith("OMAStatements.") else "",
                )
            )
        if cres.exit_code != 0:
            print(f"ERROR: Failed building {lbl} (exit {cres.exit_code} in {cres.elapsed_sec:.1f}s):", file=sys.stderr)
            if cres.output:
                print(cres.output[:2000], file=sys.stderr)
            return cres.exit_code
        isolated_path = getattr(cres, "olean_isolated_path", None)
        if isolated_path:
            print(
                f"[isolated] {lbl} compiled in {cres.elapsed_sec:.1f}s "
                f"(cross-platform .olean isolated at {isolated_path})"
            )
        else:
            print(f"[ok] {lbl} built in {cres.elapsed_sec:.1f}s")

    log_event(cfg, w, "stage", target=pid, built=len(stale))
    return 0


def _git_ref_sig(repo: Path) -> tuple[tuple[str, int, int], ...] | None:
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        return None
    rel_files = [
        "HEAD",
        "packed-refs",
        "refs/oma/upstream/lefttosolve2/open-math-agents",
        "refs/remotes/upstream/main",
        "refs/oma/lint-main",
    ]
    try:
        head_txt = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        if head_txt.startswith("ref: "):
            sym_ref = head_txt[5:].strip()
            if sym_ref and not sym_ref.startswith("/") and ".." not in sym_ref:
                rel_files.append(sym_ref)
    except OSError:
        pass
    sig: list[tuple[str, int, int]] = []
    for rel in rel_files:
        fp = git_dir / rel
        try:
            st = fp.stat()
            sig.append((rel, st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((rel, -1, -1))
    return tuple(sig)


def _resolve_lint_base_cached(repo: Path, git_bin: str) -> str:
    if resolve_upstream_sha is not _ORIG_RESOLVE_UPSTREAM_SHA:
        return resolve_upstream_sha(repo, git_bin=git_bin)
    sig = _git_ref_sig(repo)
    if sig is None:
        return resolve_upstream_sha(repo, git_bin=git_bin)
    cache_key = (os.path.normcase(os.path.abspath(str(repo))), git_bin, sig)
    now_mono = time.monotonic()
    with _LINT_BASE_CACHE_LOCK:
        cached = _LINT_BASE_CACHE.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < _LINT_BASE_CACHE_TTL_SEC:
            return cached[1]
    sha = resolve_upstream_sha(repo, git_bin=git_bin)
    with _LINT_BASE_CACHE_LOCK:
        if len(_LINT_BASE_CACHE) >= 256:
            expired = [k for k, (cts, _) in _LINT_BASE_CACHE.items() if (now_mono - cts) >= _LINT_BASE_CACHE_TTL_SEC]
            for ek in expired:
                _LINT_BASE_CACHE.pop(ek, None)
            if len(_LINT_BASE_CACHE) >= 256:
                _LINT_BASE_CACHE.pop(next(iter(_LINT_BASE_CACHE)))
        _LINT_BASE_CACHE[cache_key] = (now_mono, sha)
    return sha


def run_upstream_lint(
    cfg: FleetConfig,
    oma_dir: Path,
    target_file: Path,
    *,
    lint_base: str | None = None,
) -> tuple[int, str]:
    """Run upstream `tools/lint.py` in ~0.3s with POSIX path, `OMA_LINT_BASE`, fail-closed check, and 120s timeout."""
    lint_py = oma_dir / "tools" / "lint.py"
    cat_json = oma_dir / "data" / "catalog.json"
    is_real_checkout = (oma_dir / ".git").exists()
    if not lint_py.is_file():
        if is_real_checkout:
            return 2, f"ERROR: tools/lint.py missing in {oma_dir}; refusing unlinted submission."
        return 0, "(tools/lint.py not present; skipped)"
    if not cat_json.is_file():
        if is_real_checkout:
            return 2, f"ERROR: data/catalog.json missing in {oma_dir}; tools/lint.py requires it."
        return 0, "(data/catalog.json not present; skipped)"

    try:
        rel = target_file.resolve().relative_to(oma_dir.resolve()).as_posix()
    except ValueError:
        rel = target_file.resolve().as_posix()

    env = build_clean_subprocess_env(os.environ)
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    if lint_base is None:
        resolved_base = _resolve_lint_base_cached(cfg.paths.oma_root, git_bin) or _resolve_lint_base_cached(
            oma_dir, git_bin
        )
    else:
        resolved_base = str(lint_base).strip()
    if resolved_base:
        env["OMA_LINT_BASE"] = resolved_base

    # upstream tools/lint.py checks Path("statements/<parent>.lean").is_file() on disk
    # rather than git; serialize and materialize missing -c<k> ancestor statements temporarily.
    try:
        root_id, _ = prerequisite_chain(target_file.stem)
        ancestors = correction_ancestor_ids(root_id)
    except ValueError:
        ancestors = []

    with contextlib.ExitStack() as anc_stack:
        if ancestors:
            anc_lock_p = ancestor_stage_lock_path(cfg, oma_dir)
            if is_link_or_junction(anc_lock_p.parent) or is_link_or_junction(anc_lock_p):
                return 2, f"ERROR: refusing symlink/junction ancestor staging lock: {anc_lock_p}"
            try:
                got_anc_lock = anc_stack.enter_context(file_lock(anc_lock_p, timeout_sec=120.0))
            except ValueError as exc:
                return 2, f"ERROR: {exc}"
            if not got_anc_lock:
                return (
                    124,
                    f"ANCESTOR_STAGE_LOCK_TIMEOUT: could not acquire ancestor staging lock for {oma_dir} within 120s",
                )

        temp_created: list[Path] = []
        try:
            for anc_id in ancestors:
                rel_anc = f"statements/{anc_id}.lean"
                try:
                    anc_path = ensure_contained_path(oma_dir / rel_anc, oma_dir / "statements", allow_missing=True)
                except ValueError:
                    continue
                if is_link_or_junction(anc_path.parent) or is_link_or_junction(anc_path):
                    continue
                try:
                    if anc_path.is_file() and anc_path.stat().st_size > 0:
                        continue
                except OSError:
                    continue
                raw_anc = read_oma_git_blob(
                    oma_dir,
                    rel_anc,
                    git_bin=git_bin,
                    fallback_dirs=[cfg.paths.oma_root],
                )
                if raw_anc:
                    anc_path.parent.mkdir(parents=True, exist_ok=True)
                    atomic_write_bytes(anc_path, raw_anc)
                    temp_created.append(anc_path)

            args = [sys.executable, "-I", "-X", "utf8", str(lint_py), rel, str(cat_json)]
            proc = run_managed_subprocess(args, cwd=oma_dir, env=env, timeout=120)
            out = (proc.stdout + "\n" + proc.stderr).strip()
            if proc.timed_out:
                return 124, f"LINT_TIMEOUT: tools/lint.py exceeded 120s\n{out}".strip()
            return proc.returncode, out
        finally:
            for tp in temp_created:
                try:
                    if not is_link_or_junction(tp):
                        tp.unlink(missing_ok=True)
                except OSError:
                    pass


def _candidate_oma_dirs(oma_dir: Path, cfg: FleetConfig | None = None) -> list[Path]:
    """Return `oma_dir` plus every other worker/root `open-math-agents/` directory."""
    dirs: list[Path] = [oma_dir]
    seen: set[str] = {os.path.normcase(os.path.abspath(str(oma_dir)))}

    def _add(p: Path) -> None:
        key = os.path.normcase(os.path.abspath(str(p)))
        if key not in seen:
            seen.add(key)
            dirs.append(p)

    if cfg is not None:
        for repo in cfg.paths.all_oma_repos():
            _add(repo)
    else:
        oma_abs = Path(os.path.abspath(str(oma_dir)))
        if oma_abs.name.lower() == "open-math-agents" and oma_abs.parent.parent.name.lower() == "workers":
            workers_dir = oma_abs.parent.parent
            root_oma = workers_dir.parent / "open-math-agents"
            if root_oma.is_dir():
                _add(root_oma)
            if workers_dir.is_dir():
                try:
                    for child in sorted(workers_dir.iterdir()):
                        cand_oma = child / "open-math-agents"
                        if cand_oma.is_dir():
                            _add(cand_oma)
                except OSError:
                    pass
    return dirs


def _match_production_area_in_oma(oma_root: Path, file_path: Path) -> str:
    """Detect whether `file_path` targets `proofs/`, `reductions/`, or `statements/` under `oma_root`.

    Refuses symlinks/junctions at or inside production subdirectories under `oma_root`.
    """
    prod_names = ("proofs", "reductions", "statements")
    file_abs = Path(os.path.abspath(str(file_path)))
    oma_abs = Path(os.path.abspath(str(oma_root)))
    rel_parts = _relative_parts_under(file_abs, oma_abs)
    if rel_parts is not None and len(rel_parts) >= 2:
        area = rel_parts[0].lower()
        if area in prod_names:
            if is_link_or_junction(oma_abs):
                raise ValueError(f"Symlink/junction open-math-agents directory refused: {oma_root}")
            cur = oma_abs
            for part in rel_parts:
                cur = cur / part
                if is_link_or_junction(cur):
                    raise ValueError(f"Symlink/junction refused in production area '{area}': {cur}")
            return area

    if is_link_or_junction(oma_root):
        return ""
    try:
        oma_res = oma_root.resolve()
    except (OSError, RuntimeError):
        return ""

    # Check lexical path against resolved oma_root (handles OS ancestor symlinks like /var -> /private/var)
    rel_parts = _relative_parts_under(file_abs, oma_res)
    if rel_parts is not None and len(rel_parts) >= 2:
        area = rel_parts[0].lower()
        if area in prod_names:
            cur = oma_res
            for part in rel_parts:
                cur = cur / part
                if is_link_or_junction(cur):
                    raise ValueError(f"Symlink/junction refused in production area '{area}': {cur}")
            return area

    # Check resolved target only when contained inside oma_res (catches scratch symlinks pointing into proofs/)
    try:
        file_res = file_path.resolve()
    except (OSError, RuntimeError):
        return ""
    rel_parts = _relative_parts_under(file_res, oma_res)
    if rel_parts is not None and len(rel_parts) >= 2:
        area = rel_parts[0].lower()
        if area in prod_names:
            if is_link_or_junction(file_path):
                raise ValueError(f"Symlink/junction targeting production area '{area}' refused: {file_path}")
            return area
    return ""


def _production_area_with_oma(
    oma_dir: Path,
    abs_file: Path,
    *,
    cfg: FleetConfig | None = None,
) -> tuple[str, Path | None]:
    """Return `(area, owning_oma_dir)` across `oma_dir` and all worker/root `open-math-agents/` dirs."""
    prod_names = ("proofs", "reductions", "statements")
    if not any(part.lower() in prod_names for part in abs_file.parts):
        if not is_link_or_junction(abs_file):
            try:
                res_parts = abs_file.resolve().parts
            except (OSError, RuntimeError):
                res_parts = ()
            if not any(part.lower() in prod_names for part in res_parts):
                return "", None
    for cand_oma in _candidate_oma_dirs(oma_dir, cfg=cfg):
        area = _match_production_area_in_oma(cand_oma, abs_file)
        if area:
            return area, cand_oma
    return "", None


def _production_area(oma_dir: Path, abs_file: Path, *, cfg: FleetConfig | None = None) -> str:
    """Return `'proofs' | 'reductions' | 'statements'` if `abs_file` targets a production subdir of any worker `open-math-agents/`."""
    area, _ = _production_area_with_oma(oma_dir, abs_file, cfg=cfg)
    return area


def _is_scratch_file(cfg: FleetConfig, worker: str, abs_file: Path) -> bool:
    """Return True if `abs_file` resides inside the worker's or workspace's `scratch/` directory."""
    resolved = abs_file.resolve()
    for base in (
        cfg.paths.worker_scratch(worker),
        cfg.paths.worker_oma(worker) / "scratch",
        cfg.paths.root / "scratch",
    ):
        try:
            resolved.relative_to(base.resolve())
            return True
        except ValueError:
            continue
    return False


def compile_lean_file(
    cfg: FleetConfig,
    worker: str,
    file_arg: str,
    *,
    max_heartbeats: int = 0,
    skip_lint: bool = False,
    ignore_race: bool = False,
) -> int:
    """Fast inner-loop lint + mid-flight race check + resource-gated Lean 4 compile."""
    w = normalize_worker_id(worker, allow_empty=False)
    surface_unread_notices(cfg, w)
    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)
    backend = load_backend(cfg)

    if not oma.is_dir() or (backend.name == "local" and not fc.is_dir()):
        print(f"ERROR: Worker '{w}' worktree missing ({oma} / {fc}). Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    raw_arg = str(file_arg or "")
    if not raw_arg.strip() or "\x00" in raw_arg or is_unc_or_network_path(raw_arg):
        print(f"ERROR: Invalid compile file path: {file_arg!r}", file=sys.stderr)
        return 2

    cand = Path(raw_arg).expanduser()
    if cand.is_file():
        raw_file = Path(os.path.abspath(str(cand)))
    elif (oma / raw_arg).is_file():
        raw_file = Path(os.path.abspath(str(oma / raw_arg)))
    elif (cfg.paths.worker_base(w) / raw_arg).is_file():
        raw_file = Path(os.path.abspath(str(cfg.paths.worker_base(w) / raw_arg)))
    elif (cfg.paths.root / raw_arg).is_file():
        raw_file = Path(os.path.abspath(str(cfg.paths.root / raw_arg)))
    else:
        print(f"ERROR: File not found: {file_arg}", file=sys.stderr)
        return 2

    # Refuse symlinks/junctions that escape the worker directory (or inside production areas)
    w_base = cfg.paths.worker_base(w)
    w_base_abs = Path(os.path.abspath(str(w_base)))
    in_worker_lexically = raw_file.is_relative_to(w_base_abs)
    if not in_worker_lexically and not is_link_or_junction(w_base):
        try:
            in_worker_lexically = raw_file.is_relative_to(w_base.resolve())
        except (OSError, RuntimeError):
            in_worker_lexically = False
    if in_worker_lexically:
        try:
            abs_file = ensure_contained_path(raw_file, w_base, require_file=True)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    else:
        if is_link_or_junction(raw_file):
            print(f"ERROR: Symlinks/junctions are not allowed for compile targets: {file_arg!r}", file=sys.stderr)
            return 2
        abs_file = raw_file.resolve()

    # Auto-heartbeat worker's active claim locks (preserves immutable claimed_utc for age_min!)
    heartbeat_worker_locks(cfg, w)

    try:
        prod_area, prod_oma = _production_area_with_oma(oma, raw_file, cfg=cfg)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if prod_area:
        lint_oma = prod_oma if prod_oma is not None else oma
        try:
            abs_file = ensure_contained_path(raw_file, lint_oma, require_file=True)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        # Enforce max_proof_bytes & upstream lint on ALL production proofs/, reductions/, statements/
        ok_sz, sz_msg = check_max_proof_bytes(cfg, lint_oma, abs_file)
        if not ok_sz:
            log_event(cfg, w, "compile_lint_fail", file=abs_file.name, rc=2, reason=sz_msg)
            print(f"LINT FAILED ({sz_msg}) — split or compact {abs_file.name} before compiling.", file=sys.stderr)
            return 2
        if skip_lint:
            print(f"[guard] Ignoring --skip-lint on production {prod_area}/ file.")
            skip_lint = False
        print(f"=== 1. LINT CHECK (worker={w}, area={prod_area}) ===")
        lrc, lout = run_upstream_lint(cfg, lint_oma, abs_file)
        if lout:
            print(lout)
        if lrc != 0:
            log_event(cfg, w, "compile_lint_fail", file=abs_file.name, rc=lrc)
            print(f"LINT FAILED (exit {lrc}) — fix lint errors before compiling.")
            return lrc
    else:
        # Automatically skip submission-path lint on scratch/probe files so `#check` & modular builds work!
        print(f"[lint] Non-submission file ({abs_file.name}); skipping submission-mode tools/lint.py.")

    # Fast mid-flight race guard on production proofs/ and reductions/, plus active claims during scratch/ compiles
    if not ignore_race:
        race_targets: list[str] = []
        if prod_area in ("proofs", "reductions"):
            race_targets = [clean_problem_id(abs_file.stem)]
        elif not prod_area:
            race_targets = list(
                dict.fromkeys(
                    clean_problem_id(str(lk.get("problem") or ""))
                    for lk in list_active_locks(cfg)
                    if lk.get("solver") == w and lk.get("problem")
                )
            )
            race_targets = [pid for pid in race_targets if pid]

        if race_targets:
            disc_cfg = cfg.data.get("discovery") if isinstance(getattr(cfg, "data", None), dict) else {}
            allow_rse = bool(disc_cfg.get("allow_reported_solved_elsewhere", False)) if isinstance(disc_cfg, dict) else False
            for prob_id in race_targets:
                cached = find_raced_cache(cfg, prob_id)
                if not cached:
                    ancs = ancestor_ids(prob_id)
                    root_id = ancs[-1] if ancs else prob_id
                    cached = check_cached_reported_root(cfg, root_id, allow_reported_solved_elsewhere=allow_rse)
                if cached:
                    log_event(cfg, w, "raced_mid_flight", problem=prob_id, reason=cached)
                    print("=" * 72)
                    print(f"RACED_MID_FLIGHT (cached): {prob_id} — {cached}!")
                    print("STOP & PIVOT NOW (release claim & pick next target).")
                    print("=" * 72)
                    return 4
            # Non-production scratch compiles rely on local caches + hygiene's batched 90s race check (0 HTTP).
            if prod_area in ("proofs", "reductions"):
                raced, api_ok, api_err = check_live_race_status(
                    cfg,
                    race_targets,
                    timeout=8,
                    include_desk_taken=True,
                    update_cache=True,
                    use_cache=True,
                )
                if not api_ok:
                    err_detail = str(api_err or "unknown error").strip()
                    print(
                        f"[warn] live race check unavailable for {', '.join(race_targets)} "
                        f"({err_detail}); proceeding unverified.",
                        file=sys.stderr,
                    )
                    log_event(
                        cfg,
                        w,
                        "race_check_unverified",
                        targets=race_targets,
                        error=err_detail[:200],
                    )
                for prob_id in race_targets:
                    if prob_id in raced:
                        reason = raced[prob_id]
                        log_event(cfg, w, "raced_mid_flight", problem=prob_id, reason=reason)
                        print("=" * 72)
                        print(f"RACED_MID_FLIGHT: {reason}!")
                        print("STOP & PIVOT NOW (release claim & pick next target).")
                        print("=" * 72)
                        return 4

    # Auto-build missing FormalConjectures.* imports only when the selected backend is local.
    is_local_backend = backend.name == "local"
    if is_local_backend and fc.is_dir():
        fc_rc = ensure_fc_imports_built(cfg, w, fc, [abs_file])
        if fc_rc != 0:
            return fc_rc

    print(f"=== 2. LEAN COMPILE (worker={w}, backend={backend.name}, mode={cfg.aggressiveness}) ===")
    rem_ctx = (
        track_remote_compile(cfg, worker=w, file_path=abs_file, backend_name=backend.name, priority="interactive")
        if getattr(backend, "name", "local") != "local"
        else contextlib.nullcontext()
    )
    with rem_ctx:
        res = backend.compile(
            CompileRequest(
                worker=w,
                file_path=abs_file,
                fc_dir=fc,
                oma_dir=oma,
                max_heartbeats=max_heartbeats,
                timeout_sec=_bounded_int_setting(cfg, "resources", "compile_timeout_sec", 600),
                fc_imports_verified=is_local_backend,
            )
        )
    from .backends import format_lean_diagnostics

    diag_view = format_lean_diagnostics(
        res.output,
        res.exit_code,
        diagnostics=res.diagnostics,
        max_errors=40,
        tail_lines=120,
    )
    via_backend = str(getattr(res, "via_backend", "") or "").strip()
    fallback_from = str(getattr(res, "fallback_from", "") or "").strip()
    backend_parts = [f"backend={res.backend_name}"]
    if via_backend and via_backend != res.backend_name:
        backend_parts.append(f"via={via_backend}")
    if fallback_from:
        backend_parts.append(f"fallback_from={fallback_from}")
    print(
        f"EXIT={res.exit_code} ELAPSED={res.elapsed_sec:.2f}s WAIT={res.wait_sec:.2f}s "
        f"DIAGNOSTICS={len(res.diagnostics)} ERRORS={diag_view['error_count']} ({', '.join(backend_parts)})"
    )
    if diag_view["hard_errors"]:
        print("--- ERROR SUMMARY (first 40 errors) ---")
        for d in diag_view["hard_errors"]:
            print(d)
    elif diag_view["diagnostics"]:
        print("--- DIAGNOSTIC SUMMARY (first 40) ---")
        for d in diag_view["diagnostics"]:
            print(d)
    if res.exit_code != 0 and diag_view["tail_lines"]:
        print(f"--- OUTPUT TAIL (last {len(diag_view['tail_lines'])} of {diag_view['total_lines']} lines) ---")
        for line in diag_view["tail_lines"]:
            print(line)
    elif res.exit_code == 0 and res.output:
        # Surface #check / #print / info: output cleanly on exit 0
        lines = res.output.splitlines()
        print("--- INFO OUTPUT (first 60 lines) ---")
        for line in lines[:60]:
            print(line)

    compile_event_extra: dict[str, Any] = {}
    if via_backend:
        compile_event_extra["via_backend"] = via_backend
    if fallback_from:
        compile_event_extra["fallback_from"] = fallback_from
    log_event(
        cfg,
        w,
        "compile",
        file=abs_file.name,
        rc=res.exit_code,
        elapsed_sec=res.elapsed_sec,
        wait_sec=res.wait_sec,
        diagnostics=len(res.diagnostics),
        backend=res.backend_name,
        **compile_event_extra,
    )
    return res.exit_code
