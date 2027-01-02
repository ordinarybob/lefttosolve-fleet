"""Local + upstream solver graph builder for LeftToSolve Fleet.

Provides:
  - ``build_worked_problem_index(cfg)``: pure local read-only index of worked root problems
    grouped by family category (15s thread-safe in-memory cache, zero network I/O).
  - ``build_problem_graph(cfg, root_id, *, refresh=False)``: combined local attribution/metrics
    and cached ``lefttosolve.com`` problem/step DAG for interactive inspection.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
import copy
import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from . import discover, events, http_util, overseer, rescue
from .config import (
    FleetConfig,
    RESERVED_WORKER_IDS,
    atomic_write_text,
    is_link_or_junction,
    normalize_worker_id,
    reject_json_constant,
)

_SITE_BASE = http_util.SITE_BASE.rstrip("/")
_SITE_HOST = "lefttosolve.com"

_INDEX_CACHE_TTL_SEC = 15.0
_INDEX_CACHE_LOCK = threading.Lock()
_INDEX_BUILD_LOCKS_GUARD = threading.Lock()
_INDEX_BUILD_LOCKS: dict[str, threading.Lock] = {}
_INDEX_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_HANDOFF_FILE_CACHE_LOCK = threading.Lock()
_HANDOFF_FILE_CACHE_MAX = 8192
_HANDOFF_FILE_CACHE: dict[tuple[str, int, int], tuple[dict[str, Any], ...]] = {}

_DISK_CACHE_WRITE_LOCK = threading.Lock()
_DISK_CACHE_DIR_NAME = "solver_graph_cache"
_DISK_CACHE_TTL_SEC = 600.0
_MAX_DISK_CACHE_BYTES = 8 * 1024 * 1024
_MAX_STEPS_COUNT = 1500
_MAX_STEPS_PAGES = 5
_MAX_ENRICH_STEPS = 20
_ENRICH_MAX_WORKERS = 4
_ENRICH_DEADLINE_SEC = 4.0
_TOTAL_FETCH_DEADLINE_SEC = 12.0
_MAX_STATEMENT_CHARS = 600
_MAX_DURATION_SEC = 86400.0
_MAX_HANDOFF_TEXT_BYTES = 2 * 1024 * 1024

_ROOT_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,160}$")
_NODE_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,240}$")
_REDUCTION_SPLIT_RE = re.compile(r"\.R\d+")
_REDUCTION_END_RE = re.compile(r"\.R\d+$")
_LAST_SEG_RE = re.compile(r"\.([RH]\d+)$")
_SEG_LABEL_RE = re.compile(r"^([RH])(\d+)$")
_DONE_WORKER_RE = re.compile(r"_solver-([A-Za-z0-9-]+)_")
_POOL_LOG_NAME_RE = re.compile(r"^pool_([A-Za-z0-9-]+)_([A-Za-z0-9]+)\.log(?:\.(\d+))?\Z")
_POOL_LOG_START_RE = re.compile(r"=== lts-fleet pool start @ ([0-9T:\-]+Z) ")
_KNOWN_POOL_HARNESS_NAMES: frozenset[str] = frozenset(
    {"codex", "claude-code", "antigravity", "gemini-cli", "grok-build"}
)
_POOL_HISTORY_CACHE_LOCK = threading.Lock()
_POOL_HISTORY_CACHE: dict[str, tuple[tuple[tuple[str, int, int], ...], dict[str, list[tuple[str, float, float]]]]] = {}
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_CATEGORY_LABELS: dict[str, str] = {
    "oeis": "OEIS",
    "mo": "MathOverflow",
    "erdos": "Erdős",
    "arxiv": "arXiv",
    "mse": "Math StackExchange",
    "community": "Community",
    "wp": "Wikipedia",
    "opg": "Open Problem Garden",
}
_OTHER_CATEGORY_KEY = "other"
_OTHER_CATEGORY_LABEL = "FormalConjectures & Other"

_ATTRIBUTION_EVENT_KINDS: frozenset[str] = frozenset(
    {"submit_ok", "atomic_submit_ok", "handoff", "atomic_handoff"}
)


def _finite_float_or_none(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if not isinstance(val, (int, float)):
        try:
            fv = float(str(val).strip())
        except (ValueError, TypeError, OverflowError):
            return None
    else:
        try:
            fv = float(val)
        except (ValueError, TypeError, OverflowError):
            return None
    return fv if math.isfinite(fv) else None


def _finite_float_or_zero(val: Any) -> float:
    fv = _finite_float_or_none(val)
    return fv if fv is not None else 0.0


def _int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(round(val)) if math.isfinite(val) else None
    try:
        s = str(val).strip()
        if not s:
            return None
        if s.lstrip("-").isdigit():
            return int(s)
        fv = float(s)
        return int(round(fv)) if math.isfinite(fv) else None
    except (ValueError, TypeError, OverflowError):
        return None


def _nonneg_int_or_none(val: Any) -> int | None:
    iv = _int_or_none(val)
    if iv is None or iv < 0:
        return None
    return iv


def _parse_epoch(val: Any) -> float | None:
    fv = _finite_float_or_none(val)
    if fv is not None and fv > 0.0:
        return fv
    if isinstance(val, str):
        parsed = events.parse_iso_utc_epoch(val)
        if parsed is not None and math.isfinite(parsed) and parsed > 0.0:
            return parsed
    return None


def _clean_valid_id(raw: Any, *, max_len: int = 240) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or len(s) > max_len or ".." in s or s.startswith(".") or s.endswith("."):
        return ""
    if not _NODE_ID_RE.fullmatch(s):
        return ""
    return s


def _validate_root_id(root_id: Any) -> str:
    if not isinstance(root_id, str):
        raise ValueError("root_id must be a string.")
    rid = root_id.strip()
    if (
        not rid
        or ".." in rid
        or rid.startswith(".")
        or rid.endswith(".")
        or not _ROOT_ID_RE.fullmatch(rid)
    ):
        raise ValueError(
            f"Invalid root_id {root_id!r}: must match ^[A-Za-z0-9_.\\-]{{1,160}}$ "
            "with no '..' and no leading or trailing '.'."
        )
    return rid


def _is_valid_fetch_id(pid: Any) -> bool:
    if not isinstance(pid, str):
        return False
    s = pid.strip()
    return bool(
        s
        and ".." not in s
        and not s.startswith(".")
        and not s.endswith(".")
        and _ROOT_ID_RE.fullmatch(s)
    )


def _extract_root_id(pid: str) -> str:
    clean = _clean_valid_id(pid)
    if not clean:
        return ""
    root = _REDUCTION_SPLIT_RE.split(clean, maxsplit=1)[0].strip()
    if (
        not root
        or ".." in root
        or root.startswith(".")
        or root.endswith(".")
        or not _ROOT_ID_RE.fullmatch(root)
    ):
        return ""
    return root


def _matches_root(pid: str, root_id: str) -> bool:
    return pid == root_id or pid.startswith(root_id + ".")


def _is_reduction_id(pid: str) -> bool:
    return bool(_REDUCTION_END_RE.search(pid))


def _category_for_root(root_id: str) -> tuple[str, str]:
    fam = discover.extract_root_family(root_id)
    if fam in _CATEGORY_LABELS:
        return fam, _CATEGORY_LABELS[fam]
    return _OTHER_CATEGORY_KEY, _OTHER_CATEGORY_LABEL


def _safe_worker_id(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s:
        return ""
    try:
        w = normalize_worker_id(s, allow_empty=True)
    except ValueError:
        return ""
    if not w or w in RESERVED_WORKER_IDS or w.startswith("submitter") or w == "unknown":
        return ""
    return w


def _worker_from_filename(name: str) -> str:
    m = _DONE_WORKER_RE.search(name)
    return _safe_worker_id(m.group(1)) if m else ""


def _safe_harness(cfg: FleetConfig, worker: str, explicit: Any = "") -> str:
    if isinstance(explicit, str):
        eh = explicit.strip().lower()
        if eh and eh != "unknown":
            return eh
    if not worker:
        return ""
    try:
        h = str(cfg.worker_harness(worker) or "").strip().lower()
        return h
    except Exception:
        return ""


def _safe_http_url(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or _CONTROL_CHAR_RE.search(s) or any(ch.isspace() for ch in s):
        return ""
    low = s.lower()
    if not (low.startswith("https://") or low.startswith("http://")):
        return ""
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return ""
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return ""
    return s


def _safe_str(raw: Any) -> str:
    return raw.strip() if isinstance(raw, str) else ""


def _truncate_statement(raw: Any, limit: int = _MAX_STATEMENT_CHARS) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 3)].rstrip() + "..."


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _read_json_dict_safe(
    path: Path,
    *,
    cheap_substring: str = "",
    max_bytes: int = _MAX_HANDOFF_TEXT_BYTES,
) -> dict[str, Any] | None:
    if is_link_or_junction(path):
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if cheap_substring and cheap_substring not in path.name and cheap_substring not in raw:
        return None
    try:
        obj = _loads_strict_json(raw)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _extract_attr_str(obj: dict[str, Any], key: str, *, lower: bool = False) -> str:
    raw = obj.get(key)
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or s.lower() == "unknown":
        return ""
    return s.lower() if lower else s


def _extract_handoff_items(
    obj: dict[str, Any],
    filename: str,
    file_mtime: float,
) -> list[dict[str, Any]]:
    """Extract normalized problem records from a single or atomic_multi handoff JSON."""
    top_worker = _safe_worker_id(obj.get("solver")) or _safe_worker_id(obj.get("worker")) or _worker_from_filename(filename)
    top_harness = _extract_attr_str(obj, "harness", lower=True)
    top_model = _extract_attr_str(obj, "model")
    top_effort = _extract_attr_str(obj, "effort", lower=True)
    top_ts = _parse_epoch(obj.get("handoff_utc")) or _parse_epoch(obj.get("ts_epoch")) or _parse_epoch(obj.get("ts")) or _finite_float_or_none(file_mtime)
    bundle_type = str(obj.get("bundle_type") or "").strip()
    raw_items = obj.get("items")
    out: list[dict[str, Any]] = []

    if isinstance(raw_items, list) and raw_items:
        eff_bundle = bundle_type or "atomic_multi"
        for it in raw_items:
            if isinstance(it, dict):
                pid = _clean_valid_id(it.get("problem") or it.get("problem_id") or it.get("id"))
                if not pid:
                    continue
                iw = _safe_worker_id(it.get("solver")) or _safe_worker_id(it.get("worker")) or top_worker
                kind_raw = str(it.get("kind") or "").strip().lower()
                is_red = kind_raw == "reduction" or _is_reduction_id(pid)
                pbytes = _nonneg_int_or_none(it.get("proof_bytes"))
                if pbytes is None:
                    pbytes = _nonneg_int_or_none(it.get("bytes"))
                out.append(
                    {
                        "pid": pid,
                        "worker": iw,
                        "harness": _extract_attr_str(it, "harness", lower=True) or top_harness,
                        "model": _extract_attr_str(it, "model") or top_model,
                        "effort": _extract_attr_str(it, "effort", lower=True) or top_effort,
                        "is_reduction": is_red,
                        "proof_bytes": pbytes,
                        "bundle_type": eff_bundle,
                        "ts_epoch": top_ts,
                    }
                )
            elif isinstance(it, str):
                pid = _clean_valid_id(it)
                if not pid:
                    continue
                out.append(
                    {
                        "pid": pid,
                        "worker": top_worker,
                        "harness": top_harness,
                        "model": top_model,
                        "effort": top_effort,
                        "is_reduction": _is_reduction_id(pid),
                        "proof_bytes": None,
                        "bundle_type": eff_bundle,
                        "ts_epoch": top_ts,
                    }
                )
        return out

    pid = _clean_valid_id(obj.get("problem") or obj.get("problem_id") or obj.get("id"))
    if pid:
        pbytes = _nonneg_int_or_none(obj.get("proof_bytes"))
        if pbytes is None:
            pbytes = _nonneg_int_or_none(obj.get("bytes"))
        kind_raw = str(obj.get("kind") or "").strip().lower()
        out.append(
            {
                "pid": pid,
                "worker": top_worker,
                "harness": top_harness,
                "model": top_model,
                "effort": top_effort,
                "is_reduction": kind_raw == "reduction" or _is_reduction_id(pid),
                "proof_bytes": pbytes,
                "bundle_type": bundle_type or "single",
                "ts_epoch": top_ts,
            }
        )
    return out


def _extract_event_problem_ids(ev: dict[str, Any]) -> list[str]:
    kind = str(ev.get("kind") or "")
    out: list[str] = []
    if kind in ("submit_ok", "handoff"):
        pid = _clean_valid_id(ev.get("problem") or ev.get("problem_id") or ev.get("id"))
        if pid:
            out.append(pid)
    elif kind in ("atomic_submit_ok", "atomic_handoff"):
        raw_items = ev.get("items")
        if isinstance(raw_items, list):
            for it in raw_items:
                if isinstance(it, dict):
                    pid = _clean_valid_id(it.get("problem") or it.get("problem_id") or it.get("id"))
                else:
                    pid = _clean_valid_id(it)
                if pid:
                    out.append(pid)
    return out


def _event_epoch(ev: dict[str, Any]) -> float | None:
    return _parse_epoch(ev.get("ts_epoch")) or _parse_epoch(ev.get("ts"))


def _rescue_epoch(bundle: dict[str, Any]) -> float | None:
    best: float | None = None
    for key in ("updated_epoch", "created_epoch", "claimed_epoch", "created_utc", "claimed_utc"):
        ep = _parse_epoch(bundle.get(key))
        if ep is not None and (best is None or ep > best):
            best = ep
    return best


def _workspace_cache_key(cfg: FleetConfig) -> str:
    return os.path.normcase(os.path.normpath(str(cfg.paths.root)))


def _has_unsafe_dir_ancestor(cfg: FleetConfig, target_dir: Path) -> bool:
    """Return True if target_dir or any parent up to cfg.paths.root is a symlink/junction."""
    try:
        root_norm = os.path.normcase(os.path.normpath(str(cfg.paths.root)))
    except Exception:
        root_norm = ""
    cur = target_dir
    for _ in range(8):
        if is_link_or_junction(cur):
            return True
        try:
            cur_norm = os.path.normcase(os.path.normpath(str(cur)))
        except Exception:
            break
        if cur_norm == root_norm or cur.parent == cur:
            break
        cur = cur.parent
    return False


def _scan_handoff_dir(
    directory: Path,
    *,
    cheap_substring: str = "",
    cfg: FleetConfig | None = None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if cfg is not None:
        if _has_unsafe_dir_ancestor(cfg, directory) or not directory.is_dir():
            return records
    elif is_link_or_junction(directory) or not directory.is_dir():
        return records
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return records
    for entry in entries:
        if not entry.name.endswith(".json"):
            continue
        fp = Path(entry.path)
        if is_link_or_junction(fp):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_HANDOFF_TEXT_BYTES:
            continue
        ckey = (os.path.normcase(os.path.normpath(entry.path)), int(st.st_size), int(st.st_mtime_ns))
        with _HANDOFF_FILE_CACHE_LOCK:
            cached_items = _HANDOFF_FILE_CACHE.get(ckey)
        if cached_items is None:
            obj = _read_json_dict_safe(fp)
            if obj is None:
                continue
            extracted = tuple(_extract_handoff_items(obj, entry.name, st.st_mtime))
            with _HANDOFF_FILE_CACHE_LOCK:
                if len(_HANDOFF_FILE_CACHE) >= _HANDOFF_FILE_CACHE_MAX:
                    _HANDOFF_FILE_CACHE.clear()
                _HANDOFF_FILE_CACHE[ckey] = extracted
            cached_items = extracted
        for item in cached_items:
            if cheap_substring and cheap_substring not in entry.name and cheap_substring not in item.get("pid", ""):
                continue
            records.append(dict(item))
    return records


def _get_index_build_lock(cache_key: str) -> threading.Lock:
    with _INDEX_BUILD_LOCKS_GUARD:
        lk = _INDEX_BUILD_LOCKS.get(cache_key)
        if lk is None:
            lk = threading.Lock()
            _INDEX_BUILD_LOCKS[cache_key] = lk
        return lk


def build_worked_problem_index(cfg: FleetConfig) -> dict[str, Any]:
    """Build a pure local read-only index of worked root problems (15s cache, zero network I/O)."""
    cache_key = _workspace_cache_key(cfg)
    now_m = time.monotonic()
    with _INDEX_CACHE_LOCK:
        cached = _INDEX_CACHE.get(cache_key)
        if cached is not None and (now_m - cached[0]) < _INDEX_CACHE_TTL_SEC:
            return copy.deepcopy(cached[1])

    build_lock = _get_index_build_lock(cache_key)
    with build_lock:
        now_m = time.monotonic()
        with _INDEX_CACHE_LOCK:
            cached = _INDEX_CACHE.get(cache_key)
            if cached is not None and (now_m - cached[0]) < _INDEX_CACHE_TTL_SEC:
                return copy.deepcopy(cached[1])
        return _build_worked_problem_index_unlocked(cfg, cache_key)


def _classify_local_pid_status(
    *,
    in_site: bool,
    in_done: bool,
    in_queued: bool,
    in_raced: bool,
    site_ts: float = -1.0,
    done_ts: float = -1.0,
    queued_ts: float = -1.0,
    raced_ts: float = -1.0,
) -> str:
    """Classify a local target using timestamp-ordered site/queue/raced/done/rescue rules."""
    if in_site:
        if in_queued and site_ts >= 0.0 and queued_ts > site_ts:
            return "queued_local"
        return "accepted"
    d_ts = done_ts if in_done else -1.0
    q_ts = queued_ts if in_queued else -1.0
    r_ts = raced_ts if in_raced else -1.0
    if in_queued and q_ts >= d_ts and q_ts >= r_ts:
        return "queued_local"
    if in_raced and r_ts > d_ts and r_ts > q_ts:
        return "raced"
    if in_done and not in_queued:
        return "accepted"
    if in_queued:
        return "queued_local"
    if in_raced:
        return "raced"
    return "rescue"


def _build_worked_problem_index_unlocked(cfg: FleetConfig, cache_key: str) -> dict[str, Any]:
    pool_history = _load_pool_log_history(cfg)
    current_worker_meta = _load_worker_model_effort(cfg)
    buckets: dict[str, dict[str, Any]] = {}

    def _bucket(root_id: str) -> dict[str, Any]:
        b = buckets.get(root_id)
        if b is None:
            cat_key, cat_label = _category_for_root(root_id)
            b = {
                "root_id": root_id,
                "category": cat_key,
                "category_label": cat_label,
                "site_ids": set(),
                "site_proof_ids": set(),
                "site_reduction_ids": set(),
                "site_ts_by_pid": {},
                "done_ids": set(),
                "done_proof_ts": {},
                "done_reduction_ts": {},
                "done_ts_by_pid": {},
                "queued_ids": set(),
                "queued_ts_by_pid": {},
                "rescue_ids": set(),
                "workers": set(),
                "harnesses": set(),
                "last_ts_epoch": 0.0,
            }
            buckets[root_id] = b
        return b

    def _touch(b: dict[str, Any], ts: float | None, worker: str = "", explicit_harness: Any = "") -> None:
        if ts is not None and math.isfinite(ts) and ts > b["last_ts_epoch"]:
            b["last_ts_epoch"] = ts
        if worker:
            b["workers"].add(worker)
            h, _m, _e = _resolve_historical_worker_attr(
                worker,
                ts,
                explicit_harness=explicit_harness,
                pool_history=pool_history,
                current_worker_meta=current_worker_meta,
            )
            if h:
                b["harnesses"].add(h)
        elif isinstance(explicit_harness, str) and explicit_harness.strip():
            eh = explicit_harness.strip().lower()
            if eh != "unknown":
                b["harnesses"].add(eh)

    # 1. handoff/done/*.json
    for rec in _scan_handoff_dir(cfg.paths.handoff_done, cfg=cfg):
        pid = rec["pid"]
        root_id = _extract_root_id(pid)
        if not root_id:
            continue
        b = _bucket(root_id)
        b["done_ids"].add(pid)
        rec_ts = _finite_float_or_none(rec.get("ts_epoch"))
        ts_val = float(rec_ts) if rec_ts is not None else -1.0
        if rec_ts is not None:
            b["done_ts_by_pid"][pid] = max(b["done_ts_by_pid"].get(pid, -1.0), ts_val)
        if rec["is_reduction"]:
            prev_r = b["done_reduction_ts"].get(pid)
            if prev_r is None or ts_val > prev_r:
                b["done_reduction_ts"][pid] = ts_val
        else:
            prev_p = b["done_proof_ts"].get(pid)
            if prev_p is None or ts_val > prev_p:
                b["done_proof_ts"][pid] = ts_val
        _touch(b, rec_ts, rec["worker"], rec.get("harness", ""))

    # 2. .oma/batch/{site.tsv, queue.tsv, sending.tsv}
    try:
        oma_repos = list(cfg.paths.all_oma_repos())
    except Exception:
        oma_repos = []
    for oma_repo in oma_repos:
        if _has_unsafe_dir_ancestor(cfg, oma_repo):
            continue
        oma_dot = oma_repo / ".oma"
        if is_link_or_junction(oma_dot):
            continue
        bdir = oma_dot / "batch"
        if is_link_or_junction(bdir) or not bdir.is_dir():
            continue

        site_fp = bdir / "site.tsv"
        if not is_link_or_junction(site_fp) and site_fp.is_file():
            _, _, detail_rows, _, file_mtime = overseer._load_cached_batch_tsv(site_fp, is_site_tsv=True)
            fm_ts = _finite_float_or_none(file_mtime)
            for rel_path, raw_pid, parsed_ts, _status in detail_rows:
                if not rel_path.startswith(("proofs/", "reductions/")):
                    continue
                pid = _clean_valid_id(raw_pid)
                root_id = _extract_root_id(pid)
                if not root_id:
                    continue
                b = _bucket(root_id)
                b["site_ids"].add(pid)
                sts = _finite_float_or_none(parsed_ts) or fm_ts
                if sts is not None:
                    b["site_ts_by_pid"][pid] = max(b["site_ts_by_pid"].get(pid, -1.0), float(sts))
                if rel_path.startswith("reductions/") or _is_reduction_id(pid):
                    b["site_reduction_ids"].add(pid)
                else:
                    b["site_proof_ids"].add(pid)
                _touch(b, sts)

        for qname in ("queue.tsv", "sending.tsv"):
            qfp = bdir / qname
            if is_link_or_junction(qfp) or not qfp.is_file():
                continue
            _, _, detail_rows, _, file_mtime = overseer._load_cached_batch_tsv(qfp, is_site_tsv=False)
            fm_ts = _finite_float_or_none(file_mtime)
            for rel_path, raw_pid, parsed_ts, _status in detail_rows:
                if not rel_path.startswith(("proofs/", "reductions/")):
                    continue
                pid = _clean_valid_id(raw_pid)
                root_id = _extract_root_id(pid)
                if not root_id:
                    continue
                b = _bucket(root_id)
                b["queued_ids"].add(pid)
                qts = _finite_float_or_none(parsed_ts) or fm_ts
                if qts is not None:
                    b["queued_ts_by_pid"][pid] = max(b["queued_ts_by_pid"].get(pid, -1.0), float(qts))
                _touch(b, qts)

    # 3. Active rescue bundles
    try:
        bundles = rescue.list_rescue_bundles(cfg, include_claimed=True, include_closed=False)
    except Exception:
        bundles = []
    for bundle in bundles:
        if not isinstance(bundle, dict):
            continue
        pid = _clean_valid_id(bundle.get("problem_id") or bundle.get("id"))
        root_id = _extract_root_id(pid)
        if not root_id:
            continue
        b = _bucket(root_id)
        b["rescue_ids"].add(pid)
        ts = _rescue_epoch(bundle)
        src_w = _safe_worker_id(bundle.get("source_worker"))
        claim_w = _safe_worker_id(bundle.get("claimed_by"))
        if src_w:
            _touch(b, ts, src_w, bundle.get("source_harness"))
        if claim_w:
            _touch(b, ts, claim_w)
        if not src_w and not claim_w:
            _touch(b, ts, "", bundle.get("source_harness"))

    # 4. events.jsonl attribution
    try:
        ev_list = events.read_events(cfg)
    except Exception:
        ev_list = []
    for ev in ev_list:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("kind") or "") not in _ATTRIBUTION_EVENT_KINDS:
            continue
        worker = _safe_worker_id(ev.get("worker"))
        ev_ts = _event_epoch(ev)
        ev_harness = ev.get("harness")
        for pid in _extract_event_problem_ids(ev):
            root_id = _extract_root_id(pid)
            if not root_id:
                continue
            b = _bucket(root_id)
            _touch(b, ev_ts, worker, ev_harness)

    cat_stats: dict[str, dict[str, Any]] = {}
    problems: list[dict[str, Any]] = []
    for b in buckets.values():
        site_ids: set[str] = b["site_ids"]
        site_proof_ids: set[str] = b["site_proof_ids"]
        site_ts_by_pid: dict[str, float] = b["site_ts_by_pid"]
        done_ids: set[str] = b["done_ids"]
        done_proof_ts: dict[str, float] = b["done_proof_ts"]
        done_reduction_ts: dict[str, float] = b["done_reduction_ts"]
        done_ts_by_pid: dict[str, float] = b["done_ts_by_pid"]
        queued_ids: set[str] = b["queued_ids"]
        queued_ts_by_pid: dict[str, float] = b["queued_ts_by_pid"]
        rescue_ids: set[str] = b["rescue_ids"]

        proof_ids: set[str] = set()
        reduction_ids: set[str] = set()
        queued_only: set[str] = set()
        rescue_only: set[str] = set()

        for pid in (site_ids | done_ids | queued_ids | rescue_ids):
            status = _classify_local_pid_status(
                in_site=(pid in site_ids),
                in_done=(pid in done_ids),
                in_queued=(pid in queued_ids),
                in_raced=False,
                site_ts=site_ts_by_pid.get(pid, -1.0),
                done_ts=done_ts_by_pid.get(pid, -1.0),
                queued_ts=queued_ts_by_pid.get(pid, -1.0),
            )
            if status == "accepted":
                if _is_reduction_id(pid):
                    reduction_ids.add(pid)
                elif pid in site_ids:
                    if pid in site_proof_ids:
                        proof_ids.add(pid)
                    else:
                        reduction_ids.add(pid)
                else:
                    in_dp = pid in done_proof_ts
                    in_dr = pid in done_reduction_ts
                    if in_dr and (not in_dp or done_reduction_ts[pid] > done_proof_ts[pid]):
                        reduction_ids.add(pid)
                    else:
                        proof_ids.add(pid)
            elif status == "queued_local":
                queued_only.add(pid)
            elif status == "rescue":
                rescue_only.add(pid)

        root_solved = b["root_id"] in proof_ids
        local_proofs = len(proof_ids)
        local_reductions = len(reduction_ids)
        local_queued = len(queued_only)
        local_rescues = len(rescue_only)
        local_total = local_proofs + local_reductions + local_queued + local_rescues
        problems.append(
            {
                "root_id": b["root_id"],
                "category": b["category"],
                "category_label": b["category_label"],
                "root_solved": root_solved,
                "local_proofs": local_proofs,
                "local_reductions": local_reductions,
                "local_queued": local_queued,
                "local_rescues": local_rescues,
                "local_total": local_total,
                "harnesses": sorted(b["harnesses"]),
                "workers": sorted(b["workers"]),
                "last_ts_epoch": _finite_float_or_zero(b["last_ts_epoch"]),
            }
        )
        cs = cat_stats.setdefault(
            b["category"],
            {
                "key": b["category"],
                "label": b["category_label"],
                "count": 0,
                "solved_count": 0,
                "rescue_count": 0,
            },
        )
        cs["count"] += 1
        if root_solved:
            cs["solved_count"] += 1
        if local_rescues > 0:
            cs["rescue_count"] += 1

    categories = sorted(cat_stats.values(), key=lambda c: (-c["count"], c["label"].lower(), c["label"]))
    problems.sort(key=lambda p: (-p["last_ts_epoch"], -p["local_total"], p["root_id"]))

    result: dict[str, Any] = {
        "ok": True,
        "generated_epoch": _finite_float_or_zero(time.time()),
        "github_handle": str(cfg.github_handle or ""),
        "total_problems": len(problems),
        "categories": categories,
        "problems": problems,
    }
    with _INDEX_CACHE_LOCK:
        _INDEX_CACHE[cache_key] = (time.monotonic(), copy.deepcopy(result))
    return result


def _pool_name_to_harness(cfg: FleetConfig, pool_name: str) -> str:
    pn = str(pool_name or "").strip().lower()
    if not pn:
        return ""
    for pool in cfg.pools or ():
        if not isinstance(pool, dict):
            continue
        if str(pool.get("name") or "default").strip().lower() == pn:
            h = str(pool.get("harness") or "").strip().lower()
            if h:
                return h
    if pn == "default":
        return "codex"
    if pn in _KNOWN_POOL_HARNESS_NAMES:
        return pn
    return ""


def _load_pool_log_history(cfg: FleetConfig) -> dict[str, list[tuple[str, float, float]]]:
    """Infer `{worker_id: [(harness, first_start_ts, last_active_ts), ...]}` from `logs/daemons/pool_*.log*`."""
    logs_dir = cfg.paths.daemon_logs_dir
    if not logs_dir.is_dir() or is_link_or_junction(logs_dir):
        return {}
    dir_key = os.path.normcase(str(logs_dir))
    grouped: dict[tuple[str, str], list[tuple[int, Path, int, int]]] = {}
    sig_items: list[tuple[str, int, int]] = []
    try:
        with os.scandir(logs_dir) as it:
            for ent in it:
                m = _POOL_LOG_NAME_RE.match(ent.name)
                if not m:
                    continue
                pool_name = m.group(1).lower()
                worker = _safe_worker_id(m.group(2))
                if not worker:
                    continue
                rot_idx = int(m.group(3)) if m.group(3) else 0
                try:
                    st = ent.stat(follow_symlinks=False)
                except OSError:
                    continue
                mt_ns = int(st.st_mtime_ns)
                sz = int(st.st_size)
                sig_items.append((ent.name, mt_ns, sz))
                grouped.setdefault((worker, pool_name), []).append((rot_idx, Path(ent.path), mt_ns, sz))
    except OSError:
        return {}

    sig_items.sort()
    sig = tuple(sig_items)
    with _POOL_HISTORY_CACHE_LOCK:
        cached = _POOL_HISTORY_CACHE.get(dir_key)
        if cached is not None and cached[0] == sig:
            return cached[1]

    out: dict[str, list[tuple[str, float, float]]] = {}
    for (worker, pool_name), files in grouped.items():
        harness = _pool_name_to_harness(cfg, pool_name)
        if not harness:
            continue
        files.sort(key=lambda t: t[0], reverse=True)  # oldest rotated file first
        first_start: float | None = None
        last_mtime = max(t[2] for t in files) / 1e9
        for _rot, fp, mt_ns, _sz in files:
            if is_link_or_junction(fp):
                continue
            try:
                with fp.open("r", encoding="utf-8", errors="replace") as fh:
                    head = fh.read(65536)
            except OSError:
                continue
            m_start = _POOL_LOG_START_RE.search(head)
            if m_start:
                ep = _parse_epoch(m_start.group(1))
                if ep is not None and (first_start is None or ep < first_start):
                    first_start = ep
            if first_start is not None:
                break
        if first_start is None:
            first_start = min(t[2] for t in files) / 1e9
        out.setdefault(worker, []).append((harness, float(first_start), float(last_mtime)))

    for worker_recs in out.values():
        worker_recs.sort(key=lambda t: (t[1], t[2]))

    with _POOL_HISTORY_CACHE_LOCK:
        _POOL_HISTORY_CACHE[dir_key] = (sig, out)
    return out


def _resolve_historical_worker_attr(
    worker: str,
    ts_epoch: float | None,
    *,
    explicit_harness: Any = "",
    explicit_model: str = "",
    explicit_effort: str = "",
    pool_history: dict[str, list[tuple[str, float, float]]],
    current_worker_meta: dict[str, dict[str, str]],
) -> tuple[str, str, str]:
    """Resolve `(harness, model, effort)` preferring explicit stamp, then pool-log history, then current config."""
    wm = current_worker_meta.get(worker, {}) if worker else {}
    cur_h = str(wm.get("harness") or "").strip().lower()
    cur_m = str(wm.get("model") or "").strip()
    cur_e = str(wm.get("effort") or "").strip().lower()

    eh = explicit_harness.strip().lower() if isinstance(explicit_harness, str) else ""
    if eh == "unknown":
        eh = ""
    if eh:
        m = explicit_model or (cur_m if eh == cur_h else "")
        e = explicit_effort or (cur_e if eh == cur_h else "")
        return eh, m, e

    if not worker:
        return "", explicit_model, explicit_effort

    hist = pool_history.get(worker) or []
    if hist:
        chosen_h = ""
        if ts_epoch is not None and math.isfinite(ts_epoch):
            covering = [rec for rec in hist if (rec[1] - 60.0) <= ts_epoch <= (rec[2] + 300.0)]
            if covering:
                covering.sort(key=lambda rec: rec[1], reverse=True)
                chosen_h = covering[0][0]
            else:
                after_ok = [rec for rec in hist if ts_epoch <= (rec[2] + 300.0)]
                if after_ok:
                    after_ok.sort(key=lambda rec: rec[1])
                    chosen_h = after_ok[0][0]
        else:
            distinct_h = {rec[0] for rec in hist}
            if len(distinct_h) == 1:
                chosen_h = next(iter(distinct_h))
        if chosen_h:
            m = explicit_model or (cur_m if chosen_h == cur_h else "")
            e = explicit_effort or (cur_e if chosen_h == cur_h else "")
            return chosen_h, m, e

    if cur_h:
        return cur_h, explicit_model or cur_m, explicit_effort or cur_e
    return "", explicit_model, explicit_effort


def _load_worker_model_effort(cfg: FleetConfig) -> dict[str, dict[str, str]]:
    """Collect configured and live runtime model/effort metadata per worker without spawning subprocesses."""
    meta: dict[str, dict[str, str]] = {}
    try:
        pools = cfg.pools
    except Exception:
        pools = []
    for pool in pools:
        if not isinstance(pool, dict):
            continue
        p_harness = str(pool.get("harness") or "").strip().lower()
        p_model = str(pool.get("model") or "").strip()
        p_effort = str(pool.get("effort") or "").strip().lower()
        for raw_w in pool.get("worker_names") or []:
            w = _safe_worker_id(raw_w)
            if not w:
                continue
            meta[w] = {
                "harness": p_harness,
                "model": p_model,
                "effort": p_effort,
            }

    try:
        from .harnesses.dispatch import pool_runtime_status

        rt = pool_runtime_status(cfg)
    except Exception:
        rt = None

    if isinstance(rt, dict):
        for pool in rt.get("pools") or []:
            if not isinstance(pool, dict):
                continue
            for entry in pool.get("workers") or []:
                if not isinstance(entry, dict):
                    continue
                w = _safe_worker_id(entry.get("worker"))
                if not w:
                    continue
                cur = meta.setdefault(w, {"harness": "", "model": "", "effort": ""})
                eh = str(entry.get("harness") or "").strip().lower()
                if eh:
                    cur["harness"] = eh
                for mkey in ("effective_model", "detected_model", "model", "configured_model"):
                    mv = str(entry.get(mkey) or "").strip()
                    if mv:
                        cur["model"] = mv
                        break
                for ekey in ("effective_effort", "detected_effort", "effort", "configured_effort"):
                    ev = str(entry.get(ekey) or "").strip().lower()
                    if ev:
                        cur["effort"] = ev
                        break
    return meta


def _disk_cache_path(cfg: FleetConfig, root_id: str) -> tuple[Path, Path] | None:
    """Return ``(cache_dir, cache_file)`` if safe from symlinks/junctions and path escape."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return None
    cache_dir = claims_dir / _DISK_CACHE_DIR_NAME
    if is_link_or_junction(cache_dir):
        return None
    sha12 = hashlib.sha256(root_id.encode("utf-8")).hexdigest()[:12]
    safe_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", root_id)[:48].strip("_") or "root"
    cache_file = cache_dir / f"{sha12}_{safe_slug}.json"
    if is_link_or_junction(cache_file):
        return None
    try:
        resolved_dir = cache_dir.resolve(strict=False)
        resolved_file = cache_file.resolve(strict=False)
        if resolved_file.parent != resolved_dir:
            return None
    except OSError:
        return None
    return cache_dir, cache_file


def _read_disk_cache(cfg: FleetConfig, root_id: str) -> dict[str, Any] | None:
    paths = _disk_cache_path(cfg, root_id)
    if paths is None:
        return None
    cache_dir, cache_file = paths
    if not cache_dir.is_dir() or not cache_file.is_file():
        return None
    if is_link_or_junction(cache_dir) or is_link_or_junction(cache_file):
        return None
    try:
        st = os.lstat(cache_file)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_DISK_CACHE_BYTES:
            return None
        obj = _loads_strict_json(cache_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return None
    if not isinstance(obj, dict) or obj.get("root_id") != root_id:
        return None
    if not isinstance(obj.get("root"), dict):
        return None
    if not isinstance(obj.get("steps"), list):
        obj["steps"] = []
    if not isinstance(obj.get("enriched"), dict):
        obj["enriched"] = {}
    return obj


def _write_disk_cache(cfg: FleetConfig, root_id: str, payload: dict[str, Any]) -> None:
    with _DISK_CACHE_WRITE_LOCK:
        paths = _disk_cache_path(cfg, root_id)
        if paths is None:
            return
        cache_dir, cache_file = paths
        if is_link_or_junction(cfg.paths.claims_dir):
            return
        new_ep = _finite_float_or_none(payload.get("fetched_epoch")) or 0.0
        existing = _read_disk_cache(cfg, root_id)
        if existing is not None:
            old_ep = _finite_float_or_none(existing.get("fetched_epoch")) or 0.0
            if old_ep > new_ep:
                return
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            if is_link_or_junction(cache_dir) or is_link_or_junction(cache_file):
                return
            if cache_file.resolve(strict=False).parent != cache_dir.resolve(strict=False):
                return
            atomic_write_text(cache_file, json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n")
        except (OSError, ValueError, TypeError):
            return


def _canonical_url_key(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    pairs = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, urllib.parse.urlencode(pairs), "")
    )


def _resolve_steps_next_url(raw_next: Any) -> str:
    if not isinstance(raw_next, str):
        return ""
    s = raw_next.strip()
    if not s or _CONTROL_CHAR_RE.search(s) or any(ch.isspace() for ch in s):
        return ""
    if any(ch in s for ch in "[]{}"):
        return ""
    if s.startswith("/"):
        candidate = urllib.parse.urljoin(_SITE_BASE + "/", s)
    else:
        candidate = s
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return ""
    if parsed.scheme.lower() != "https":
        return ""
    if (parsed.hostname or "").lower() != _SITE_HOST:
        return ""
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return ""
    if parsed.port not in (None, 443):
        return ""
    norm_path = parsed.path or ""
    if not norm_path.startswith("/api/problems/") or ".." in norm_path or "\\" in norm_path:
        return ""
    return urllib.parse.urlunsplit(("https", _SITE_HOST, norm_path, parsed.query, ""))


def _fetch_upstream_problem(
    cfg: FleetConfig,
    root_id: str,
    *,
    local_fleet_ids: set[str],
    refresh: bool,
) -> tuple[dict[str, Any] | None, str, float | None]:
    """Fetch root problem, paginated steps, and enriched solved steps with disk cache & fallback."""
    now = time.time()
    cached = _read_disk_cache(cfg, root_id)
    cached_epoch = _finite_float_or_none(cached.get("fetched_epoch")) if cached else None
    if (
        not refresh
        and cached is not None
        and cached_epoch is not None
        and 0.0 <= (now - cached_epoch) <= _DISK_CACHE_TTL_SEC
    ):
        return cached, "cached", cached_epoch

    probe_url = f"{_SITE_BASE}/api/problems/x"
    if http_util.is_api_backoff_active(cfg, url=probe_url):
        if cached is not None:
            return cached, "backoff", cached_epoch
        return None, "backoff", None

    total_deadline = time.monotonic() + _TOTAL_FETCH_DEADLINE_SEC
    root_url = f"{_SITE_BASE}/api/problems/{urllib.parse.quote(root_id, safe='')}"
    root_timeout = max(1, min(10, int(total_deadline - time.monotonic())))
    try:
        code, root_data = http_util.http_get_json(
            root_url, timeout=root_timeout, cfg=cfg, respect_backoff=True, allow_redirects=False
        )
    except Exception:
        code, root_data = 0, None

    if code != 200 or not isinstance(root_data, dict):
        backed_off = http_util.last_http_was_local_backoff() or code == 429
        if cached is not None:
            return cached, ("backoff" if backed_off else "cached"), cached_epoch
        return None, ("backoff" if backed_off else "offline"), None

    steps_by_id: dict[str, dict[str, Any]] = {}
    ordered_steps: list[dict[str, Any]] = []
    partial = False
    aborted_backoff = False

    def _ingest_steps(raw_list: Any) -> None:
        nonlocal partial
        if not isinstance(raw_list, list):
            return
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            sid = _clean_valid_id(item.get("id") or item.get("problem_id"))
            if not sid:
                continue
            if sid in steps_by_id:
                steps_by_id[sid] = _merge_step_dicts(steps_by_id[sid], item)
            elif len(steps_by_id) < _MAX_STEPS_COUNT:
                steps_by_id[sid] = dict(item)
                ordered_steps.append(steps_by_id[sid])
            else:
                partial = True
                break

    _ingest_steps(root_data.get("steps"))
    if isinstance(root_data.get("reductions"), list):
        _ingest_steps(root_data.get("reductions"))

    visited_urls: set[str] = {_canonical_url_key(root_url)}
    next_raw = root_data.get("steps_next")
    pages = 0
    while next_raw and pages < _MAX_STEPS_PAGES and len(steps_by_id) < _MAX_STEPS_COUNT:
        if time.monotonic() >= total_deadline:
            partial = True
            break
        next_url = _resolve_steps_next_url(next_raw)
        if not next_url:
            break
        norm_key = _canonical_url_key(next_url)
        if norm_key in visited_urls:
            break
        if http_util.is_api_backoff_active(cfg, url=next_url):
            aborted_backoff = True
            partial = True
            break
        visited_urls.add(norm_key)
        p_timeout = max(1, min(10, int(total_deadline - time.monotonic())))
        try:
            pcode, pdata = http_util.http_get_json(
                next_url, timeout=p_timeout, cfg=cfg, respect_backoff=True, allow_redirects=False
            )
        except Exception:
            partial = True
            break
        pages += 1
        if http_util.last_http_was_local_backoff() or pcode in (403, 429, 502, 503, 504):
            aborted_backoff = True
            partial = True
            break
        if pcode != 200 or not isinstance(pdata, dict):
            partial = True
            break
        if isinstance(pdata.get("steps"), list):
            _ingest_steps(pdata.get("steps"))
        elif isinstance(pdata.get("items"), list):
            _ingest_steps(pdata.get("items"))
        next_raw = pdata.get("steps_next")

    merged_steps = list(steps_by_id.values()) if steps_by_id else ordered_steps

    # Enrich up to 20 non-local solved steps belonging to root_id within remaining shared deadline
    enrich_ids: list[str] = []
    seen_enrich: set[str] = set()
    for step in merged_steps:
        if len(enrich_ids) >= _MAX_ENRICH_STEPS:
            break
        sid = _clean_valid_id(step.get("id") or step.get("problem_id"))
        if not sid or sid == root_id or sid in seen_enrich or sid in local_fleet_ids:
            continue
        if not _matches_root(sid, root_id):
            continue
        if step.get("solved") is not True:
            continue
        if not _NODE_ID_RE.fullmatch(sid):
            continue
        seen_enrich.add(sid)
        enrich_ids.append(sid)

    enriched: dict[str, dict[str, Any]] = {}
    rem_enrich = min(_ENRICH_DEADLINE_SEC, total_deadline - time.monotonic())
    if enrich_ids and not aborted_backoff and rem_enrich >= 0.5 and not http_util.is_api_backoff_active(cfg, url=probe_url):
        deadline = time.monotonic() + rem_enrich
        stop_event = threading.Event()
        timeout_streak_lock = threading.Lock()
        timeout_streak = 0

        def _fetch_step(sid: str) -> tuple[str, dict[str, Any] | None]:
            nonlocal timeout_streak, partial, aborted_backoff
            if stop_event.is_set() or time.monotonic() >= deadline:
                return sid, None
            if http_util.is_api_backoff_active(cfg, url=probe_url):
                aborted_backoff = True
                partial = True
                stop_event.set()
                return sid, None
            rem = deadline - time.monotonic()
            if rem < 0.5:
                partial = True
                return sid, None
            req_timeout = max(1, min(4, int(rem)))
            surl = f"{_SITE_BASE}/api/problems/{urllib.parse.quote(sid, safe='')}"
            try:
                scode, sdata = http_util.http_get_json(
                    surl, timeout=req_timeout, cfg=cfg, respect_backoff=True, allow_redirects=False
                )
            except Exception:
                scode, sdata = 0, None
            if http_util.last_http_was_local_backoff() or scode in (403, 429, 502, 503, 504):
                aborted_backoff = True
                partial = True
                stop_event.set()
                return sid, None
            if scode == 0:
                partial = True
                with timeout_streak_lock:
                    timeout_streak += 1
                    if timeout_streak >= 2:
                        stop_event.set()
                return sid, None
            if scode == 200 and isinstance(sdata, dict):
                return sid, sdata
            return sid, None

        executor = ThreadPoolExecutor(max_workers=_ENRICH_MAX_WORKERS)
        try:
            futs = [executor.submit(_fetch_step, sid) for sid in enrich_ids]
            rem_total = max(0.05, deadline - time.monotonic())
            try:
                for fut in as_completed(futs, timeout=rem_total):
                    try:
                        sid, sdata = fut.result()
                    except Exception:
                        continue
                    if isinstance(sdata, dict):
                        enriched[sid] = sdata
            except FuturesTimeoutError:
                partial = True
                stop_event.set()
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    fetched_ep = _finite_float_or_zero(time.time())
    payload: dict[str, Any] = {
        "fetched_epoch": fetched_ep,
        "root_id": root_id,
        "root": root_data,
        "steps": merged_steps,
        "enriched": enriched,
    }
    if not partial:
        _write_disk_cache(cfg, root_id, payload)
    return payload, ("backoff" if aborted_backoff else "live"), fetched_ep


def _merge_step_dicts(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for k, v in overlay.items():
        if k == "solution" and isinstance(v, dict) and isinstance(merged.get(k), dict):
            sol = dict(merged[k])
            for sk, sv in v.items():
                if sv not in (None, ""):
                    sol[sk] = sv
            merged[k] = sol
        elif v not in (None, "") or k not in merged:
            merged[k] = v
    return merged


def _extract_author_and_pr(obj: dict[str, Any] | None) -> tuple[dict[str, str], str, str]:
    """Return ``(author_dict, pr_url, created_at)`` from an upstream problem/step dict."""
    if not isinstance(obj, dict):
        return {"handle": "", "agent": "", "model": "", "polarity": ""}, "", ""
    sol = obj.get("solution") if isinstance(obj.get("solution"), dict) else {}
    handle = _safe_str(sol.get("handle")) or _safe_str(sol.get("author")) or _safe_str(sol.get("github_handle")) or _safe_str(obj.get("handle"))
    agent = _safe_str(sol.get("agent")) or _safe_str(obj.get("agent"))
    model = _safe_str(sol.get("model")) or _safe_str(obj.get("model"))
    polarity = _safe_str(sol.get("polarity")) or _safe_str(obj.get("polarity"))
    pr_url = _safe_http_url(sol.get("pr_url") or sol.get("pr") or obj.get("pr_url") or obj.get("pr"))
    created_at = _safe_str(sol.get("created_at")) or _safe_str(obj.get("created_at")) or _safe_str(obj.get("created"))
    return (
        {"handle": handle, "agent": agent, "model": model, "polarity": polarity},
        pr_url,
        created_at,
    )


def _parse_parent_id(node_id: str, root_id: str) -> str | None:
    if node_id == root_id:
        return None
    m = _LAST_SEG_RE.search(node_id)
    if m:
        parent = node_id[: m.start()]
        if parent == root_id or _matches_root(parent, root_id):
            return parent
    return root_id


def _short_label_for_node(node_id: str, root_id: str) -> str:
    if node_id == root_id:
        return root_id
    m = _LAST_SEG_RE.search(node_id)
    if m:
        return m.group(1)
    if node_id.startswith(root_id + "."):
        return node_id[len(root_id) + 1 :]
    return node_id


def _node_kind(node_id: str, root_id: str) -> str:
    if node_id == root_id:
        return "root"
    if _is_reduction_id(node_id):
        return "reduction"
    return "step"


def _natural_label_sort_key(label: str) -> tuple[int, str, int, str]:
    m = _SEG_LABEL_RE.match(label)
    if m:
        return (0, m.group(1), int(m.group(2)), label)
    return (1, label.lower(), 0, label)


def _collect_local_nodes(
    cfg: FleetConfig,
    root_id: str,
) -> dict[str, dict[str, Any]]:
    """Collect local state, attribution, and metrics for all nodes matching ``root_id``."""
    site_ids: set[str] = set()
    done_ids: set[str] = set()
    queued_ids: set[str] = set()
    raced_ids: set[str] = set()
    rescue_ids: set[str] = set()

    node_meta: dict[str, dict[str, Any]] = {}

    def _entry(pid: str) -> dict[str, Any]:
        e = node_meta.get(pid)
        if e is None:
            e = {
                "worker": "",
                "harness": "",
                "model": "",
                "effort": "",
                "proof_bytes": None,
                "proven_lemmas": None,
                "sorry_count": None,
                "attempts": None,
                "rescue_note": "",
                "bundle_type": "",
                "ts_epoch": None,
                "handoff_ts": None,
                "end_ts": None,
            }
            node_meta[pid] = e
        return e

    def _update_ts(
        e: dict[str, Any],
        ts: float | None,
        *,
        is_handoff: bool = False,
        is_end: bool = False,
    ) -> None:
        if ts is None or not math.isfinite(ts) or ts <= 0.0:
            return
        cur = e["ts_epoch"]
        if cur is None or ts > cur:
            e["ts_epoch"] = ts
        if is_handoff:
            cur_ho = e["handoff_ts"]
            if cur_ho is None or ts > cur_ho:
                e["handoff_ts"] = ts
        if is_end:
            cur_end = e["end_ts"]
            if cur_end is None or ts > cur_end:
                e["end_ts"] = ts

    site_ts_by_pid: dict[str, float] = {}
    done_ts_by_pid: dict[str, float] = {}
    queued_ts_by_pid: dict[str, float] = {}
    raced_ts_by_pid: dict[str, float] = {}

    # 1. handoff/done
    for rec in _scan_handoff_dir(cfg.paths.handoff_done, cheap_substring=root_id, cfg=cfg):
        pid = rec["pid"]
        if not _matches_root(pid, root_id):
            continue
        done_ids.add(pid)
        if rec["ts_epoch"] is not None:
            done_ts_by_pid[pid] = max(done_ts_by_pid.get(pid, 0.0), float(rec["ts_epoch"]))
        e = _entry(pid)
        if rec["worker"]:
            e["worker"] = rec["worker"]
        if rec.get("harness"):
            e["harness"] = rec["harness"]
        if rec.get("model"):
            e["model"] = rec["model"]
        if rec.get("effort"):
            e["effort"] = rec["effort"]
        if rec["proof_bytes"] is not None:
            e["proof_bytes"] = rec["proof_bytes"]
        if rec["bundle_type"]:
            e["bundle_type"] = rec["bundle_type"]
        _update_ts(e, rec["ts_epoch"], is_handoff=True, is_end=True)

    # 2. .oma/batch/{site.tsv, queue.tsv, sending.tsv}
    try:
        oma_repos = list(cfg.paths.all_oma_repos())
    except Exception:
        oma_repos = []
    for oma_repo in oma_repos:
        if _has_unsafe_dir_ancestor(cfg, oma_repo):
            continue
        oma_dot = oma_repo / ".oma"
        if is_link_or_junction(oma_dot):
            continue
        bdir = oma_dot / "batch"
        if is_link_or_junction(bdir) or not bdir.is_dir():
            continue

        site_fp = bdir / "site.tsv"
        if not is_link_or_junction(site_fp) and site_fp.is_file():
            _, _, detail_rows, _, file_mtime = overseer._load_cached_batch_tsv(site_fp, is_site_tsv=True)
            fm_ts = _finite_float_or_none(file_mtime)
            for rel_path, raw_pid, parsed_ts, _status in detail_rows:
                if not rel_path.startswith(("proofs/", "reductions/")):
                    continue
                pid = _clean_valid_id(raw_pid)
                if not pid or not _matches_root(pid, root_id):
                    continue
                site_ids.add(pid)
                sts = _finite_float_or_none(parsed_ts) or fm_ts
                if sts is not None:
                    site_ts_by_pid[pid] = max(site_ts_by_pid.get(pid, -1.0), float(sts))
                e = _entry(pid)
                _update_ts(e, sts, is_end=True)

        for qname in ("queue.tsv", "sending.tsv"):
            qfp = bdir / qname
            if is_link_or_junction(qfp) or not qfp.is_file():
                continue
            _, _, detail_rows, _, file_mtime = overseer._load_cached_batch_tsv(qfp, is_site_tsv=False)
            fm_ts = _finite_float_or_none(file_mtime)
            for rel_path, raw_pid, parsed_ts, _status in detail_rows:
                if not rel_path.startswith(("proofs/", "reductions/")):
                    continue
                pid = _clean_valid_id(raw_pid)
                if not pid or not _matches_root(pid, root_id):
                    continue
                queued_ids.add(pid)
                qts = _finite_float_or_none(parsed_ts) or fm_ts
                if qts is not None:
                    queued_ts_by_pid[pid] = max(queued_ts_by_pid.get(pid, 0.0), float(qts))
                e = _entry(pid)
                _update_ts(e, qts, is_end=True)

    # 3. handoff/raced
    for rec in _scan_handoff_dir(cfg.paths.handoff_raced, cheap_substring=root_id, cfg=cfg):
        pid = rec["pid"]
        if not _matches_root(pid, root_id):
            continue
        raced_ids.add(pid)
        if rec["ts_epoch"] is not None:
            raced_ts_by_pid[pid] = max(raced_ts_by_pid.get(pid, 0.0), float(rec["ts_epoch"]))
        e = _entry(pid)
        if not e["worker"] and rec["worker"]:
            e["worker"] = rec["worker"]
        if not e["harness"] and rec.get("harness"):
            e["harness"] = rec["harness"]
        if not e["model"] and rec.get("model"):
            e["model"] = rec["model"]
        if not e["effort"] and rec.get("effort"):
            e["effort"] = rec["effort"]
        if e["proof_bytes"] is None and rec["proof_bytes"] is not None:
            e["proof_bytes"] = rec["proof_bytes"]
        if not e["bundle_type"] and rec["bundle_type"]:
            e["bundle_type"] = rec["bundle_type"]
        _update_ts(e, rec["ts_epoch"], is_handoff=True, is_end=True)

    # 4. claims/rescue
    try:
        bundles = rescue.list_rescue_bundles(cfg, include_claimed=True, include_closed=False)
    except Exception:
        bundles = []
    for bundle in bundles:
        if not isinstance(bundle, dict):
            continue
        pid = _clean_valid_id(bundle.get("problem_id") or bundle.get("id"))
        if not pid or not _matches_root(pid, root_id):
            continue
        rescue_ids.add(pid)
        e = _entry(pid)
        claimed_w = _safe_worker_id(bundle.get("claimed_by"))
        source_w = _safe_worker_id(bundle.get("source_worker"))
        if not e["worker"]:
            e["worker"] = claimed_w or source_w
        if not e["harness"] and isinstance(bundle.get("source_harness"), str):
            e["harness"] = bundle["source_harness"].strip().lower()
        analysis = bundle.get("analysis") if isinstance(bundle.get("analysis"), dict) else {}
        if e["proof_bytes"] is None:
            e["proof_bytes"] = _nonneg_int_or_none(analysis.get("byte_size", bundle.get("lean_size")))
        if e["proven_lemmas"] is None:
            e["proven_lemmas"] = _nonneg_int_or_none(analysis.get("proven_helper_count"))
        if e["sorry_count"] is None:
            e["sorry_count"] = _nonneg_int_or_none(analysis.get("sorry_count"))
        if e["attempts"] is None:
            e["attempts"] = _nonneg_int_or_none(bundle.get("attempts"))
        if not e["rescue_note"]:
            note_parts = [
                str(bundle.get("reason") or "").strip(),
                str(bundle.get("attempted_notes") or "").strip(),
            ]
            e["rescue_note"] = " — ".join(p for p in note_parts if p)[:400]
        _update_ts(e, _rescue_epoch(bundle), is_end=True)

    # 5. events.jsonl for attribution, duration_sec, and compile/lint checks
    try:
        ev_list = events.read_events(cfg)
    except Exception:
        ev_list = []

    claim_events: dict[tuple[str, str], list[float]] = {}
    compile_by_target: dict[str, list[tuple[str, bool]]] = {}
    compile_by_stem: dict[str, list[tuple[str, bool]]] = {}
    compile_window_only: dict[str, list[tuple[float, bool]]] = {}

    for ev in ev_list:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "")
        worker = _safe_worker_id(ev.get("worker"))
        ev_ts = _event_epoch(ev)

        if kind == "claim":
            pid = _clean_valid_id(ev.get("problem") or ev.get("problem_id") or ev.get("target"))
            if pid and worker and ev_ts is not None and _matches_root(pid, root_id):
                claim_events.setdefault((worker, pid), []).append(ev_ts)
        elif kind in ("compile", "compile_lint_fail"):
            target_pid = _clean_valid_id(ev.get("problem") or ev.get("problem_id") or ev.get("target"))
            raw_file = str(ev.get("file") or "").strip()
            file_stem = _clean_valid_id(Path(raw_file).stem) if raw_file else ""
            rc = _int_or_none(ev.get("rc"))
            is_pass = (kind == "compile" and rc == 0)
            if target_pid:
                compile_by_target.setdefault(target_pid, []).append((worker, is_pass))
            elif file_stem:
                compile_by_stem.setdefault(file_stem, []).append((worker, is_pass))
            elif worker and ev_ts is not None:
                compile_window_only.setdefault(worker, []).append((ev_ts, is_pass))
        elif kind in _ATTRIBUTION_EVENT_KINDS:
            ev_harness = ev.get("harness")
            ev_model = _extract_attr_str(ev, "model")
            ev_effort = _extract_attr_str(ev, "effort", lower=True)
            ev_bytes = _nonneg_int_or_none(ev.get("bytes") if kind in ("handoff", "atomic_handoff") else None)
            for pid in _extract_event_problem_ids(ev):
                if pid not in node_meta:
                    continue
                e = node_meta[pid]
                if not e["worker"] and worker:
                    e["worker"] = worker
                if not e["harness"] and isinstance(ev_harness, str) and ev_harness.strip():
                    e["harness"] = ev_harness.strip().lower()
                if not e["model"] and ev_model:
                    e["model"] = ev_model
                if not e["effort"] and ev_effort:
                    e["effort"] = ev_effort
                if e["proof_bytes"] is None and ev_bytes is not None and kind == "handoff":
                    e["proof_bytes"] = ev_bytes
                _update_ts(e, ev_ts, is_handoff=(kind in ("handoff", "atomic_handoff")), is_end=True)

    # 6. Historical pool-log recovery + pool config / runtime model/effort metadata
    worker_meta = _load_worker_model_effort(cfg)
    pool_history = _load_pool_log_history(cfg)

    all_local_pids = site_ids | done_ids | queued_ids | raced_ids | rescue_ids
    out: dict[str, dict[str, Any]] = {}
    for pid in all_local_pids:
        local_status = _classify_local_pid_status(
            in_site=(pid in site_ids),
            in_done=(pid in done_ids),
            in_queued=(pid in queued_ids),
            in_raced=(pid in raced_ids),
            site_ts=site_ts_by_pid.get(pid, -1.0),
            done_ts=done_ts_by_pid.get(pid, -1.0),
            queued_ts=queued_ts_by_pid.get(pid, -1.0),
            raced_ts=raced_ts_by_pid.get(pid, -1.0),
        )

        e = node_meta[pid]
        worker = e["worker"]
        end_ts = e["handoff_ts"] if e["handoff_ts"] is not None else (e["end_ts"] if e["end_ts"] is not None else e["ts_epoch"])
        harness, model, effort = _resolve_historical_worker_attr(
            worker,
            end_ts,
            explicit_harness=e["harness"],
            explicit_model=e["model"],
            explicit_effort=e["effort"],
            pool_history=pool_history,
            current_worker_meta=worker_meta,
        )
        worker_label = f"solver-{worker}" if worker else ""
        claim_ts: float | None = None
        if worker and end_ts is not None:
            candidates = [t for t in claim_events.get((worker, pid), ()) if t <= end_ts]
            if candidates:
                claim_ts = max(candidates)
        elif worker:
            all_claims = claim_events.get((worker, pid), ())
            if all_claims:
                claim_ts = max(all_claims)

        duration_sec: float | None = None
        if claim_ts is not None and end_ts is not None and end_ts >= claim_ts:
            duration_sec = round(min(_MAX_DURATION_SEC, max(0.0, end_ts - claim_ts)), 2)

        checks_pass = 0
        checks_fail = 0
        for ev_worker, is_pass in compile_by_target.get(pid, ()):
            if not worker or not ev_worker or ev_worker == worker:
                if is_pass:
                    checks_pass += 1
                else:
                    checks_fail += 1
        for ev_worker, is_pass in compile_by_stem.get(pid, ()):
            if not worker or not ev_worker or ev_worker == worker:
                if is_pass:
                    checks_pass += 1
                else:
                    checks_fail += 1
        if worker and claim_ts is not None and end_ts is not None:
            for ev_ts, is_pass in compile_window_only.get(worker, ()):
                if claim_ts <= ev_ts <= end_ts:
                    if is_pass:
                        checks_pass += 1
                    else:
                        checks_fail += 1

        proof_bytes = e["proof_bytes"]
        if proof_bytes is None:
            subdir = "reductions" if _is_reduction_id(pid) else "proofs"
            cand_fp = cfg.paths.oma_root / subdir / f"{pid}.lean"
            if not _has_unsafe_dir_ancestor(cfg, cand_fp.parent) and not is_link_or_junction(cand_fp):
                try:
                    cst = os.lstat(cand_fp)
                    if stat.S_ISREG(cst.st_mode):
                        proof_bytes = int(cst.st_size)
                except OSError:
                    pass

        out[pid] = {
            "worker": worker,
            "worker_label": worker_label,
            "harness": harness,
            "model": model,
            "effort": effort,
            "local_status": local_status,
            "duration_sec": duration_sec,
            "checks_total": checks_pass + checks_fail,
            "checks_pass": checks_pass,
            "checks_fail": checks_fail,
            "proof_bytes": proof_bytes,
            "proven_lemmas": e["proven_lemmas"],
            "sorry_count": e["sorry_count"],
            "attempts": e["attempts"],
            "rescue_note": e["rescue_note"],
            "bundle_type": e["bundle_type"],
            "ts_epoch": _finite_float_or_none(e["ts_epoch"]),
        }
    return out


def _upstream_node_status(obj: dict[str, Any] | None, kind: str, *, has_children: bool) -> str:
    if isinstance(obj, dict):
        if obj.get("refuted") is True:
            return "refuted"
        if kind == "reduction":
            if obj.get("solved") is False and obj.get("solution") is None and not has_children:
                if str(obj.get("state") or "").strip().lower() == "open":
                    return "open"
            return "reduced_upstream"
        if obj.get("solved") is True or isinstance(obj.get("solution"), dict):
            return "proved_upstream"
        return "open"
    if kind == "reduction":
        return "reduced_upstream"
    return "open"


def build_problem_graph(
    cfg: FleetConfig,
    root_id: str,
    *,
    refresh: bool = False,
) -> dict[str, Any]:
    """Build the merged local + upstream solver graph for ``root_id``."""
    rid = _validate_root_id(root_id)
    gh_handle = str(cfg.github_handle or "").strip()
    gh_lower = gh_handle.lower()
    cat_key, cat_label = _category_for_root(rid)

    local_by_id = _collect_local_nodes(cfg, rid)
    local_fleet_ids = {
        pid
        for pid, info in local_by_id.items()
        if info.get("local_status") in ("accepted", "queued_local", "rescue")
    }

    upstream_payload, upstream_status, upstream_fetched_epoch = _fetch_upstream_problem(
        cfg,
        rid,
        local_fleet_ids=local_fleet_ids,
        refresh=bool(refresh),
    )

    upstream_root: dict[str, Any] = {}
    upstream_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(upstream_payload, dict):
        if isinstance(upstream_payload.get("root"), dict):
            upstream_root = upstream_payload["root"]
            upstream_by_id[rid] = upstream_root
        enriched_map = upstream_payload.get("enriched") if isinstance(upstream_payload.get("enriched"), dict) else {}
        for step in upstream_payload.get("steps") or []:
            if not isinstance(step, dict):
                continue
            sid = _clean_valid_id(step.get("id") or step.get("problem_id"))
            if not sid or not _matches_root(sid, rid):
                continue
            merged = dict(step)
            enr = enriched_map.get(sid)
            if isinstance(enr, dict):
                merged = _merge_step_dicts(merged, enr)
            if sid == rid:
                upstream_root = _merge_step_dicts(upstream_root, merged)
                upstream_by_id[rid] = upstream_root
            elif sid in upstream_by_id:
                upstream_by_id[sid] = _merge_step_dicts(upstream_by_id[sid], merged)
            else:
                upstream_by_id[sid] = merged

    # Ensure root and all discovered local/upstream IDs exist, then synthesize missing ancestors
    all_ids: set[str] = {rid} | set(local_by_id.keys()) | set(upstream_by_id.keys())
    parent_map: dict[str, str | None] = {rid: None}
    children_set: set[str] = set()

    for nid in list(all_ids):
        cur = nid
        visited: set[str] = set()
        while cur != rid and cur not in visited:
            visited.add(cur)
            pid = _parse_parent_id(cur, rid)
            if pid is None or pid == cur:
                break
            parent_map[cur] = pid
            children_set.add(pid)
            if pid not in all_ids:
                all_ids.add(pid)
            cur = pid
    parent_map.setdefault(rid, None)

    def _compute_depth(nid: str) -> int:
        if nid == rid:
            return 0
        seen: set[str] = {nid}
        depth = 0
        cur = nid
        while cur != rid:
            p = parent_map.get(cur)
            if p is None or p in seen:
                break
            seen.add(p)
            depth += 1
            cur = p
        return depth

    nodes: list[dict[str, Any]] = []
    contrib_agg: dict[str, dict[str, Any]] = {}

    def _credit_contributor(
        key: str,
        label: str,
        handle: str,
        *,
        is_local_fleet: bool,
        is_own_account: bool,
        harness: str = "",
    ) -> None:
        entry = contrib_agg.get(key)
        if entry is None:
            contrib_agg[key] = {
                "key": key,
                "label": label,
                "handle": handle,
                "is_local_fleet": bool(is_local_fleet),
                "is_own_account": bool(is_own_account),
                "harness": harness,
                "count": 1,
            }
        else:
            entry["count"] += 1
            if is_local_fleet:
                entry["is_local_fleet"] = True
            if is_own_account:
                entry["is_own_account"] = True
            if harness and not entry["harness"]:
                entry["harness"] = harness
            if handle and not entry["handle"]:
                entry["handle"] = handle

    for nid in all_ids:
        kind = _node_kind(nid, rid)
        parent_id = parent_map.get(nid) if nid != rid else None
        short_label = _short_label_for_node(nid, rid)
        depth = _compute_depth(nid)

        up_obj = upstream_by_id.get(nid)
        loc_obj = local_by_id.get(nid)
        author, pr_url, created_at = _extract_author_and_pr(up_obj)
        points = _int_or_none(up_obj.get("points")) if isinstance(up_obj, dict) else None
        statement = _truncate_statement(up_obj.get("statement") or up_obj.get("lean") or "") if isinstance(up_obj, dict) else ""

        local_status = loc_obj["local_status"] if loc_obj is not None else ""
        is_local_fleet = loc_obj is not None and local_status in ("accepted", "queued_local", "rescue")
        upstream_own = bool(gh_lower and author["handle"] and author["handle"].lower() == gh_lower)
        local_own = bool(gh_lower and is_local_fleet)
        is_own_account = bool(upstream_own or local_own)

        if local_status == "accepted":
            status = "reduced_local" if kind == "reduction" else "proved_local"
        elif local_status == "queued_local":
            status = "queued_local"
        elif local_status == "rescue":
            status = "rescue_local"
        else:
            status = _upstream_node_status(up_obj, kind, has_children=(nid in children_set))

        node = {
            "id": nid,
            "parent_id": parent_id,
            "short_label": short_label,
            "kind": kind,
            "depth": depth,
            "status": status,
            "is_local_fleet": is_local_fleet,
            "is_own_account": is_own_account,
            "points": points,
            "statement": statement,
            "created_at": created_at,
            "pr_url": pr_url,
            "author": author,
            "local": loc_obj,
        }
        nodes.append(node)

        # Contributors aggregation
        if loc_obj is not None and local_status in ("accepted", "queued_local", "rescue"):
            w = loc_obj["worker"]
            if w:
                _credit_contributor(
                    f"local:{w}",
                    loc_obj["worker_label"] or f"solver-{w}",
                    gh_handle,
                    is_local_fleet=True,
                    is_own_account=bool(gh_lower),
                    harness=loc_obj["harness"],
                )
            else:
                _credit_contributor(
                    "local:fleet",
                    "Your Fleet",
                    gh_handle,
                    is_local_fleet=True,
                    is_own_account=bool(gh_lower),
                    harness=loc_obj["harness"],
                )
        elif author["handle"]:
            ah = author["handle"]
            _credit_contributor(
                f"gh:{ah.lower()}",
                ah,
                ah,
                is_local_fleet=False,
                is_own_account=upstream_own,
            )

    nodes.sort(
        key=lambda n: (
            n["depth"],
            n["parent_id"] or "",
            _natural_label_sort_key(n["short_label"]),
            n["id"],
        )
    )

    edges: list[dict[str, Any]] = []
    for n in nodes:
        pid = n["parent_id"]
        if pid is None:
            continue
        edges.append(
            {
                "source": pid,
                "target": n["id"],
                "proved": n["status"] in ("proved_local", "proved_upstream", "reduced_local", "reduced_upstream"),
                "is_local": bool(n["is_local_fleet"]),
                "kind": n["kind"],
            }
        )

    contributors = sorted(
        contrib_agg.values(),
        key=lambda c: (not c["is_local_fleet"], not c["is_own_account"], -c["count"], c["label"].lower(), c["key"]),
    )

    root_node = next((n for n in nodes if n["id"] == rid), None)
    raw_fields = upstream_root.get("fields")
    fields = [
        str(f).strip()
        for f in raw_fields
        if not isinstance(f, bool) and isinstance(f, (str, int)) and str(f).strip()
    ] if isinstance(raw_fields, list) else []
    prob_url = _safe_http_url(upstream_root.get("url")) or f"{_SITE_BASE}/p/{urllib.parse.quote(rid, safe='')}"
    prob_solved = bool(
        (upstream_root.get("solved") is True)
        or isinstance(upstream_root.get("solution"), dict)
        or (root_node is not None and root_node["status"] in ("proved_local", "proved_upstream"))
    )
    prob_status = root_node["status"] if root_node is not None else ("proved_upstream" if prob_solved else "open")

    return {
        "ok": True,
        "root_id": rid,
        "problem": {
            "id": rid,
            "title": _safe_str(upstream_root.get("title")) or _safe_str(upstream_root.get("name")) or rid,
            "category": cat_key,
            "category_label": cat_label,
            "area": _safe_str(upstream_root.get("area")),
            "fields": fields,
            "difficulty": _int_or_none(upstream_root.get("difficulty")),
            "level": _int_or_none(upstream_root.get("level")),
            "points": _int_or_none(upstream_root.get("points")),
            "solved": prob_solved,
            "status": prob_status,
            "url": prob_url,
        },
        "upstream_status": upstream_status,
        "upstream_fetched_epoch": _finite_float_or_none(upstream_fetched_epoch),
        "github_handle": gh_handle,
        "summary": {
            "total_nodes": len(nodes),
            "proved_nodes": sum(1 for n in nodes if n["status"] in ("proved_local", "proved_upstream")),
            "reduction_nodes": sum(1 for n in nodes if n["kind"] == "reduction"),
            "open_nodes": sum(1 for n in nodes if n["status"] in ("open", "queued_local", "rescue_local")),
            "local_nodes": sum(1 for n in nodes if n["is_local_fleet"]),
            "local_rescues": sum(1 for n in nodes if n["status"] == "rescue_local"),
            "contributor_count": len(contributors),
        },
        "contributors": contributors,
        "nodes": nodes,
        "edges": edges,
    }
