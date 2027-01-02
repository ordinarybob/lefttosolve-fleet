"""Pure local, zero-network 3D star-cluster view builder for LeftToSolve Fleet.

Provides:
  - ``build_web_view(cfg, *, category="", field="", q="", cap=500)``:
    read-only 3-layer drill-down (categories -> fields -> problems) combining
    local worked problem attribution (``solver_graph.build_worked_problem_index``),
    local metadata/graph caches, ``open-math-agents/data`` catalogs, and
    ``open-math-agents/reductions`` upstream root scanning.

All filesystem reads are symlink/junction-safe and stat-cached under
``threading.Lock`` with strict finite JSON output and zero network I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import json
import math
import os
import re
import stat
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Any

from . import solver_graph
from .config import FleetConfig, is_link_or_junction, reject_json_constant

ALLOWED_CATEGORIES: tuple[str, ...] = (
    "oeis",
    "mo",
    "erdos",
    "arxiv",
    "mse",
    "wp",
    "opg",
    "cs",
    "community",
    "other",
)
_ALLOWED_CATEGORY_SET: frozenset[str] = frozenset(ALLOWED_CATEGORIES)

CATEGORY_LABELS: dict[str, str] = {
    "oeis": "OEIS",
    "mo": "MathOverflow",
    "erdos": "Erdős Problems",
    "arxiv": "arXiv",
    "mse": "Math StackExchange",
    "wp": "Wikipedia",
    "opg": "Open Problem Garden",
    "cs": "CS & Computability",
    "community": "Community",
    "other": "FormalConjectures & Classic",
}

_MAX_FIELD_LEN = 160
_MAX_QUERY_LEN = 160
_MIN_CAP = 50
_MAX_CAP = 1000
_MAX_TITLE_LEN = 280
_MAX_CATALOG_FILE_BYTES = 64 * 1024 * 1024
_MAX_META_CACHE_BYTES = 16 * 1024 * 1024
_MAX_GRAPH_CACHE_FILE_BYTES = 8 * 1024 * 1024
_REDUCTIONS_MAX_TTL_SEC = 60.0

_CATALOG_FILES: tuple[str, ...] = (
    "catalog.json",
    "extra.json",
    "extra2.json",
    "cs_lean.json",
    "extra3.json.gz",
)

_REDUCTION_SPLIT_RE = re.compile(r"\.R\d+")
_UNCLASSIFIED_FIELD = sys.intern("Unclassified")
_INTERNED_KNOWN = sys.intern("known")
_INTERNED_OPEN = sys.intern("open")
_INTERNED_WARMUP = sys.intern("warmup")
_INTERNED_UNFORMALIZED = sys.intern("unformalized")

# Compact catalog entry tuple:
# (orig_id, category, title, fields_tuple, kind, difficulty, fame)
CatalogEntry = tuple[str, str, str, tuple[str, ...], str, int | None, int | None]

# Compact metadata cache entry tuple:
# (title, fields_tuple, kind, difficulty, fame, source)
MetaEntry = tuple[str, tuple[str, ...], str, int | None, int | None, str]


@dataclass(frozen=True, slots=True)
class _CatalogSnapshot:
    signature: tuple[tuple[str, bool, int, int], ...]
    catalog_loaded: bool
    entries: tuple[CatalogEntry, ...]
    by_lower_id: dict[str, int]
    by_category: dict[str, tuple[int, ...]]


_EMPTY_CATALOG = _CatalogSnapshot(
    signature=(),
    catalog_loaded=False,
    entries=(),
    by_lower_id={},
    by_category={},
)

_CATALOG_LOCK = threading.Lock()
_CATALOG_CACHE: dict[str, _CatalogSnapshot] = {}

_REDUCTIONS_LOCK = threading.Lock()
_REDUCTIONS_CACHE: dict[str, tuple[tuple[int, int, int, int], float, frozenset[str]]] = {}

_META_LOCK = threading.Lock()
_META_CACHE: dict[str, tuple[tuple[Any, ...], dict[str, MetaEntry]]] = {}


def _norm_path_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def _finite_float_or_zero(val: Any) -> float:
    if isinstance(val, bool) or val is None:
        return 0.0
    try:
        fv = float(val)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return fv if math.isfinite(fv) else 0.0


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
    except (TypeError, ValueError, OverflowError):
        return None


def _nonneg_int(val: Any) -> int:
    iv = _int_or_none(val)
    return iv if iv is not None and iv > 0 else 0


def _clean_title(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = " ".join(raw.split())
    if len(s) > _MAX_TITLE_LEN:
        return s[: _MAX_TITLE_LEN - 3].rstrip() + "..."
    return s


def _clean_fields(raw: Any) -> tuple[str, ...]:
    items: list[str] = []
    if isinstance(raw, str):
        s = raw.strip()
        if s:
            items.append(sys.intern(s))
    elif isinstance(raw, (list, tuple)):
        seen: set[str] = set()
        for val in raw:
            if not isinstance(val, str):
                continue
            s = val.strip()
            if not s:
                continue
            interned = sys.intern(s)
            if interned not in seen:
                seen.add(interned)
                items.append(interned)
    if not items:
        return (_UNCLASSIFIED_FIELD,)
    return tuple(items)


def _clean_kind(raw: Any, default: str = "") -> str:
    if not isinstance(raw, str):
        return default
    s = raw.strip().lower()
    if s == "known":
        return _INTERNED_KNOWN
    if s == "open":
        return _INTERNED_OPEN
    if s == "warmup":
        return _INTERNED_WARMUP
    if s == "unformalized":
        return _INTERNED_UNFORMALIZED
    return sys.intern(s) if s else default


def _normalize_category(raw: Any, default: str = "other") -> str:
    if not isinstance(raw, str):
        return default
    s = raw.strip().lower()
    if s in _ALLOWED_CATEGORY_SET:
        return sys.intern(s)
    return sys.intern(default)


def _map_catalog_source(source: Any) -> str:
    src = str(source or "").strip()
    if src == "OEIS":
        return sys.intern("oeis")
    if src == "MathOverflow":
        return sys.intern("mo")
    if src == "Erdős Problems":
        return sys.intern("erdos")
    if src == "arXiv papers":
        return sys.intern("arxiv")
    if src == "Wikipedia":
        return sys.intern("wp")
    return sys.intern("other")


def _map_extra_source(source: Any) -> str:
    src = str(source or "")
    if "Open Problem Garden" in src:
        return sys.intern("opg")
    if "Erdős" in src:
        return sys.intern("erdos")
    if "Wikipedia" in src:
        return sys.intern("wp")
    return sys.intern("community")


def _map_extra2_source(source: Any) -> str:
    src = str(source or "")
    if "OEIS" in src:
        return sys.intern("oeis")
    if "MathOverflow" in src:
        return sys.intern("mo")
    if "Mathematics Stack Exchange" in src:
        return sys.intern("mse")
    if "arXiv" in src:
        return sys.intern("arxiv")
    if "Wikipedia" in src:
        return sys.intern("wp")
    return sys.intern("community")


def _is_safe_path(cfg: FleetConfig, target: Path, *, expect_dir: bool) -> bool:
    """Return False if target (or any ancestor within cfg.paths.root) is a link/junction or wrong type."""
    if is_link_or_junction(target):
        return False
    try:
        root_norm = _norm_path_key(cfg.paths.root)
    except Exception:
        root_norm = ""
    cur = target
    for step in range(64):
        if step > 0 and is_link_or_junction(cur):
            return False
        try:
            cur_norm = _norm_path_key(cur)
        except Exception:
            break
        parent = cur.parent
        if cur_norm == root_norm or parent == cur:
            break
        if root_norm and not cur_norm.startswith(root_norm + os.sep) and cur_norm != root_norm:
            # Target lives outside cfg.paths.root (e.g. standalone oma_root);
            # we already checked target itself above.
            break
        cur = parent
    try:
        st = os.lstat(target)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) if expect_dir else stat.S_ISREG(st.st_mode)


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _read_json_file_safe(
    cfg: FleetConfig,
    path: Path,
    *,
    max_bytes: int,
    gzipped: bool = False,
) -> dict[str, Any] | None:
    if not _is_safe_path(cfg, path, expect_dir=False):
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if st.st_size > max_bytes:
        return None
    try:
        if gzipped:
            decomp_limit = max_bytes * 2
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                raw = fh.read(decomp_limit + 1)
            if len(raw) > decomp_limit:
                return None
        else:
            raw = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, EOFError, zlib.error):
        return None
    try:
        obj = _loads_strict_json(raw)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _file_sig(cfg: FleetConfig, path: Path) -> tuple[bool, int, int]:
    if not _is_safe_path(cfg, path, expect_dir=False):
        return (False, -1, -1)
    try:
        st = os.lstat(path)
    except OSError:
        return (False, -1, -1)
    return (True, int(st.st_size), int(st.st_mtime_ns))


def _load_catalog_snapshot(cfg: FleetConfig) -> _CatalogSnapshot:
    oma_root = cfg.paths.oma_root
    data_dir = oma_root / "data"
    cache_key = _norm_path_key(data_dir)

    if not _is_safe_path(cfg, oma_root, expect_dir=True) or not _is_safe_path(cfg, data_dir, expect_dir=True):
        with _CATALOG_LOCK:
            _CATALOG_CACHE.pop(cache_key, None)
        return _EMPTY_CATALOG

    sig_items: list[tuple[str, bool, int, int]] = []
    for fname in _CATALOG_FILES:
        exists, sz, mt_ns = _file_sig(cfg, data_dir / fname)
        sig_items.append((fname, exists, sz, mt_ns))
    sig = tuple(sig_items)

    with _CATALOG_LOCK:
        cached = _CATALOG_CACHE.get(cache_key)
        if cached is not None and cached.signature == sig:
            return cached

        entries: list[CatalogEntry] = []
        by_lower_id: dict[str, int] = {}
        cat_buckets: dict[str, list[int]] = {c: [] for c in ALLOWED_CATEGORIES}
        loaded_any = False

        def _add(
            orig_id: str,
            category: str,
            title: str,
            fields: tuple[str, ...],
            kind: str,
            difficulty: int | None,
            fame: int | None,
        ) -> None:
            lid = orig_id.lower()
            if lid in by_lower_id:
                return
            idx = len(entries)
            entries.append((orig_id, category, title, fields, kind, difficulty, fame))
            by_lower_id[lid] = idx
            cat_buckets[category].append(idx)

        # 1. catalog.json (highest-fidelity formalized problems)
        cat_obj = _read_json_file_safe(cfg, data_dir / "catalog.json", max_bytes=_MAX_CATALOG_FILE_BYTES)
        if cat_obj is not None:
            loaded_any = True
            probs = cat_obj.get("problems")
            if isinstance(probs, list):
                for p in probs:
                    if not isinstance(p, dict):
                        continue
                    pid = p.get("id")
                    if not isinstance(pid, str):
                        continue
                    pid = pid.strip()
                    if not pid:
                        continue
                    _add(
                        pid,
                        _map_catalog_source(p.get("source")),
                        _clean_title(p.get("title")),
                        _clean_fields(p.get("fields")),
                        _clean_kind(p.get("kind"), _INTERNED_OPEN),
                        _int_or_none(p.get("difficulty")),
                        _int_or_none(p.get("fame")),
                    )

        # 2. extra.json (OPG, Erdős unformalized, Wikipedia list, community)
        ext_obj = _read_json_file_safe(cfg, data_dir / "extra.json", max_bytes=_MAX_CATALOG_FILE_BYTES)
        if ext_obj is not None:
            loaded_any = True
            probs = ext_obj.get("problems")
            if isinstance(probs, list):
                for p in probs:
                    if not isinstance(p, dict):
                        continue
                    pid = p.get("id")
                    if not isinstance(pid, str):
                        continue
                    pid = pid.strip()
                    if not pid:
                        continue
                    _add(
                        pid,
                        _map_extra_source(p.get("source")),
                        _clean_title(p.get("title")),
                        _clean_fields(p.get("fields")),
                        _clean_kind(p.get("kind"), _INTERNED_UNFORMALIZED),
                        _int_or_none(p.get("difficulty")),
                        _int_or_none(p.get("fame")),
                    )

        # 3. extra2.json (22.6k compact rows; skip statement bodies)
        ext2_obj = _read_json_file_safe(cfg, data_dir / "extra2.json", max_bytes=_MAX_CATALOG_FILE_BYTES)
        if ext2_obj is not None:
            loaded_any = True
            sources_raw = ext2_obj.get("sources")
            mapped_sources: tuple[str, ...] = (
                tuple(_map_extra2_source(s) for s in sources_raw)
                if isinstance(sources_raw, list)
                else ()
            )
            rows = ext2_obj.get("rows")
            if isinstance(rows, list):
                src_len = len(mapped_sources)
                for row in rows:
                    if not isinstance(row, list) or len(row) < 4:
                        continue
                    raw_id = row[0]
                    if not isinstance(raw_id, str):
                        continue
                    pid = raw_id.strip()
                    if not pid:
                        continue
                    src_idx = row[2]
                    if isinstance(src_idx, int) and not isinstance(src_idx, bool) and 0 <= src_idx < src_len:
                        cat = mapped_sources[src_idx]
                    else:
                        cat = sys.intern("community")
                    diff = _int_or_none(row[7]) if len(row) > 7 else None
                    fame = _int_or_none(row[8]) if len(row) > 8 else None
                    _add(
                        pid,
                        cat,
                        _clean_title(row[1]),
                        _clean_fields(row[3]),
                        _INTERNED_UNFORMALIZED,
                        diff,
                        fame,
                    )

        # 4. cs_lean.json (CS & Computability Lean problems)
        cs_obj = _read_json_file_safe(cfg, data_dir / "cs_lean.json", max_bytes=_MAX_CATALOG_FILE_BYTES)
        if cs_obj is not None:
            loaded_any = True
            probs = cs_obj.get("problems")
            if isinstance(probs, dict):
                cs_cat = sys.intern("cs")
                for raw_id, meta in probs.items():
                    if not isinstance(raw_id, str) or not isinstance(meta, dict):
                        continue
                    pid = raw_id.strip()
                    if not pid:
                        continue
                    raw_field = meta.get("field")
                    _add(
                        pid,
                        cs_cat,
                        _clean_title(meta.get("title")),
                        _clean_fields(raw_field),
                        _INTERNED_OPEN,
                        _int_or_none(meta.get("difficulty")),
                        _int_or_none(meta.get("fame")),
                    )

        # 5. extra3.json.gz (35.6k MO rows; skip statement bodies and deduplicate against extra2)
        ext3_obj = _read_json_file_safe(
            cfg,
            data_dir / "extra3.json.gz",
            max_bytes=_MAX_CATALOG_FILE_BYTES,
            gzipped=True,
        )
        if ext3_obj is not None:
            loaded_any = True
            rows = ext3_obj.get("rows")
            if isinstance(rows, list):
                mo_cat = sys.intern("mo")
                for row in rows:
                    if not isinstance(row, list) or len(row) < 3:
                        continue
                    int_id = row[0]
                    if isinstance(int_id, bool) or not isinstance(int_id, int):
                        continue
                    pid = f"mo-{int_id}"
                    score = _int_or_none(row[4]) if len(row) > 4 else None
                    _add(
                        pid,
                        mo_cat,
                        _clean_title(row[1]),
                        _clean_fields(row[2]),
                        _INTERNED_UNFORMALIZED,
                        None,
                        score,
                    )

        snap = _CatalogSnapshot(
            signature=sig,
            catalog_loaded=loaded_any,
            entries=tuple(entries),
            by_lower_id=by_lower_id,
            by_category={c: tuple(idxs) for c, idxs in cat_buckets.items()},
        )
        _CATALOG_CACHE[cache_key] = snap
        return snap


def _load_upstream_reduction_roots(cfg: FleetConfig) -> frozenset[str]:
    oma_root = cfg.paths.oma_root
    red_dir = oma_root / "reductions"
    cache_key = _norm_path_key(red_dir)

    if not _is_safe_path(cfg, oma_root, expect_dir=True) or not _is_safe_path(cfg, red_dir, expect_dir=True):
        with _REDUCTIONS_LOCK:
            _REDUCTIONS_CACHE.pop(cache_key, None)
        return frozenset()

    try:
        st = os.lstat(red_dir)
    except OSError:
        with _REDUCTIONS_LOCK:
            _REDUCTIONS_CACHE.pop(cache_key, None)
        return frozenset()

    sig = (int(st.st_mtime_ns), int(st.st_ctime_ns), int(st.st_size), int(st.st_ino))
    now_m = time.monotonic()

    with _REDUCTIONS_LOCK:
        cached = _REDUCTIONS_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig and (now_m - cached[1]) < _REDUCTIONS_MAX_TTL_SEC:
            return cached[2]

        roots: set[str] = set()
        try:
            with os.scandir(red_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name or name.startswith("."):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    if not name.endswith(".lean"):
                        continue
                    stem = name[:-5]
                    if not _REDUCTION_SPLIT_RE.search(stem):
                        continue
                    root = _REDUCTION_SPLIT_RE.split(stem, maxsplit=1)[0].strip().lower()
                    if root:
                        roots.add(root)
        except OSError:
            return cached[2] if cached is not None else frozenset()

        frozen = frozenset(roots)
        _REDUCTIONS_CACHE[cache_key] = (sig, time.monotonic(), frozen)
        return frozen


def _extract_meta_entry(val: dict[str, Any]) -> MetaEntry | None:
    title = _clean_title(val.get("title"))
    raw_fields = val.get("fields")
    has_fields = isinstance(raw_fields, (list, tuple)) and any(isinstance(x, str) and x.strip() for x in raw_fields)
    fields = _clean_fields(raw_fields) if has_fields else ()
    kind = _clean_kind(val.get("kind"), "")
    difficulty = _int_or_none(val.get("difficulty"))
    fame = _int_or_none(val.get("fame"))
    source = val.get("source").strip() if isinstance(val.get("source"), str) else ""
    if not (title or fields or kind or difficulty is not None or fame is not None or source):
        return None
    return (title, fields, kind, difficulty, fame, source)


def _merge_meta(base: MetaEntry | None, incoming: MetaEntry) -> MetaEntry:
    if base is None:
        return incoming
    return (
        base[0] or incoming[0],
        base[1] or incoming[1],
        base[2] or incoming[2],
        base[3] if base[3] is not None else incoming[3],
        base[4] if base[4] is not None else incoming[4],
        base[5] or incoming[5],
    )


def _load_meta_cache(cfg: FleetConfig) -> dict[str, MetaEntry]:
    claims_dir = cfg.paths.claims_dir
    cache_key = _norm_path_key(claims_dir)

    if not _is_safe_path(cfg, claims_dir, expect_dir=True):
        with _META_LOCK:
            _META_CACHE.pop(cache_key, None)
        return {}

    pmc_path = claims_dir / "problem_meta_cache.json"
    pmc_sig = _file_sig(cfg, pmc_path)

    sgc_dir = claims_dir / "solver_graph_cache"
    sgc_files: list[tuple[str, str, int, int]] = []
    if _is_safe_path(cfg, sgc_dir, expect_dir=True):
        try:
            with os.scandir(sgc_dir) as it:
                for entry in it:
                    if not entry.name.endswith(".json"):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_GRAPH_CACHE_FILE_BYTES:
                        continue
                    sgc_files.append((entry.name, entry.path, int(st.st_size), int(st.st_mtime_ns)))
        except OSError:
            sgc_files = []
    sgc_files.sort(key=lambda t: t[0])
    sig: tuple[Any, ...] = (pmc_sig, tuple((nm, sz, mt) for nm, _p, sz, mt in sgc_files))

    with _META_LOCK:
        cached = _META_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1]

        merged: dict[str, MetaEntry] = {}

        if pmc_sig[0]:
            pmc_obj = _read_json_file_safe(cfg, pmc_path, max_bytes=_MAX_META_CACHE_BYTES)
            if pmc_obj is not None:
                for raw_id, entry in pmc_obj.items():
                    if not isinstance(raw_id, str) or not isinstance(entry, dict):
                        continue
                    val = entry.get("val")
                    if not isinstance(val, dict):
                        continue
                    meta = _extract_meta_entry(val)
                    if meta is None:
                        continue
                    lid = raw_id.strip().lower()
                    if lid:
                        merged[lid] = _merge_meta(merged.get(lid), meta)

        for _nm, fpath, _sz, _mt in sgc_files:
            obj = _read_json_file_safe(cfg, Path(fpath), max_bytes=_MAX_GRAPH_CACHE_FILE_BYTES)
            if obj is None:
                continue
            raw_root_id = obj.get("root_id")
            root_val = obj.get("root")
            if not isinstance(raw_root_id, str) or not isinstance(root_val, dict):
                continue
            meta = _extract_meta_entry(root_val)
            if meta is None:
                continue
            lid = raw_root_id.strip().lower()
            if lid:
                merged[lid] = _merge_meta(merged.get(lid), meta)

        _META_CACHE[cache_key] = (sig, merged)
        return merged


def _strip_c2(lid: str) -> str:
    if lid.endswith("-c2") and len(lid) > 3:
        return lid[:-3]
    return ""


def _is_upstream_reduced(
    rid: str,
    upstream_roots: frozenset[str],
    *,
    fallback_id: str = "",
) -> bool:
    lid = rid.lower()
    if lid in upstream_roots:
        return True
    if fallback_id and fallback_id.lower() in upstream_roots:
        return True
    base_lid = _strip_c2(lid)
    return bool(base_lid and base_lid in upstream_roots)


def _merge_worked_entries(
    base: dict[str, Any],
    incoming: dict[str, Any],
    *,
    preferred_id: str = "",
) -> dict[str, Any]:
    """Merge pure case-variant duplicates of the same worked root_id (non-mutating)."""
    base_rid = str(base.get("root_id") or "").strip()
    inc_rid = str(incoming.get("root_id") or "").strip()
    if preferred_id and inc_rid == preferred_id:
        rid = inc_rid
    else:
        rid = base_rid or inc_rid

    base_cat = _normalize_category(base.get("category"), "other")
    inc_cat = _normalize_category(incoming.get("category"), "other")
    cat = base_cat if base_cat != "other" else inc_cat

    proofs = _nonneg_int(base.get("local_proofs")) + _nonneg_int(incoming.get("local_proofs"))
    reductions = _nonneg_int(base.get("local_reductions")) + _nonneg_int(incoming.get("local_reductions"))
    queued = _nonneg_int(base.get("local_queued")) + _nonneg_int(incoming.get("local_queued"))
    rescues = _nonneg_int(base.get("local_rescues")) + _nonneg_int(incoming.get("local_rescues"))
    sum_total = _nonneg_int(base.get("local_total")) + _nonneg_int(incoming.get("local_total"))
    total = max(sum_total, proofs + reductions + queued + rescues)

    harnesses = sorted(set(_clean_str_list(base.get("harnesses"))) | set(_clean_str_list(incoming.get("harnesses"))))
    workers = sorted(set(_clean_str_list(base.get("workers"))) | set(_clean_str_list(incoming.get("workers"))))
    last_ts = max(
        _finite_float_or_zero(base.get("last_ts_epoch")),
        _finite_float_or_zero(incoming.get("last_ts_epoch")),
    )
    merged: dict[str, Any] = {
        "root_id": rid,
        "category": cat,
        "local_proofs": proofs,
        "local_reductions": reductions,
        "local_queued": queued,
        "local_rescues": rescues,
        "local_total": total,
        "harnesses": harnesses,
        "workers": workers,
        "last_ts_epoch": last_ts,
    }
    if "root_solved" in base or "root_solved" in incoming:
        base_rs = (
            bool(base.get("root_solved"))
            if "root_solved" in base
            else (_nonneg_int(base.get("local_proofs")) > 0)
        )
        inc_rs = (
            bool(incoming.get("root_solved"))
            if "root_solved" in incoming
            else (_nonneg_int(incoming.get("local_proofs")) > 0)
        )
        merged["root_solved"] = base_rs or inc_rs
    return merged


def _wp_root_solved(wp: dict[str, Any], proofs: int) -> bool:
    """Return True when the root problem itself is accepted, with fallback for legacy mocks."""
    if "root_solved" in wp:
        return bool(wp.get("root_solved"))
    return proofs > 0


def _local_status(
    proofs: int,
    reductions: int,
    queued: int,
    rescues: int,
    *,
    root_solved: bool = False,
) -> str:
    if root_solved:
        return "proved"
    if reductions > 0:
        return "reduced"
    if queued > 0:
        return "queued"
    if rescues > 0:
        return "rescue"
    if proofs > 0:
        return "reduced"
    return ""


def _validate_params(
    *,
    category: str,
    field: str,
    q: str,
    cap: int,
) -> tuple[str, str, str, int]:
    if not isinstance(category, str):
        raise ValueError("category must be a string.")
    cat = category.strip().lower()
    if cat and cat not in _ALLOWED_CATEGORY_SET:
        raise ValueError(
            f"Invalid category {category!r}: must be empty or one of {ALLOWED_CATEGORIES}."
        )

    if not isinstance(field, str):
        raise ValueError("field must be a string.")
    fld = field.strip()
    if len(fld) > _MAX_FIELD_LEN:
        raise ValueError(f"field exceeds maximum length of {_MAX_FIELD_LEN}.")

    if not isinstance(q, str):
        raise ValueError("q must be a string.")
    qry = q.strip()
    if len(qry) > _MAX_QUERY_LEN:
        raise ValueError(f"q exceeds maximum length of {_MAX_QUERY_LEN}.")

    if isinstance(cap, bool):
        raise ValueError("cap must be an integer, not bool.")
    if isinstance(cap, float) and not math.isfinite(cap):
        raise ValueError("cap must be a finite integer.")
    try:
        cap_val = int(cap)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid cap {cap!r}: must be convertible to int.") from exc
    cap_val = max(_MIN_CAP, min(_MAX_CAP, cap_val))

    return cat, fld, qry, cap_val


def _match_worked_to_catalog(
    worked_problems: list[dict[str, Any]],
    catalog: _CatalogSnapshot,
) -> tuple[dict[int, dict[str, Any]], list[tuple[dict[str, Any], int | None]]]:
    """Match worked problems against catalog indices, merging case-only duplicates.

    Distinct ``-c2`` variants remain separate when their base ID is also worked,
    while claiming an unclaimed base catalog slot for metadata fallback when alone.

    Returns:
      - ``claimed_cat_map``: catalog index -> worked problem dict (for exact matches and
        unclaimed ``-c2`` metadata fallback matches).
      - ``extra_worked``: worked problems not assigned a unique catalog slot, paired with
        optional catalog index used strictly for metadata hydration.
    """
    by_lower = catalog.by_lower_id
    entries = catalog.entries

    # Pass 1: merge pure case-variant duplicates (identical lowercased root_id).
    dedup_by_lower: dict[str, dict[str, Any]] = {}
    for wp in worked_problems:
        if not isinstance(wp, dict):
            continue
        rid = str(wp.get("root_id") or "").strip()
        if not rid:
            continue
        lid = rid.lower()
        existing = dedup_by_lower.get(lid)
        if existing is None:
            dedup_by_lower[lid] = wp
        else:
            cat_idx = by_lower.get(lid)
            pref_id = entries[cat_idx][0] if cat_idx is not None else ""
            dedup_by_lower[lid] = _merge_worked_entries(existing, wp, preferred_id=pref_id)

    # Pass 2: assign exact lowercased matches to their catalog slot.
    claimed_cat_map: dict[int, dict[str, Any]] = {}
    pending: list[tuple[dict[str, Any], str]] = []
    for lid, wp in dedup_by_lower.items():
        cat_idx = by_lower.get(lid)
        if cat_idx is not None and cat_idx not in claimed_cat_map:
            claimed_cat_map[cat_idx] = wp
        else:
            pending.append((wp, lid))

    # Pass 3: match -c2 variants to unclaimed base slots; keep distinct if base is worked.
    extra_worked: list[tuple[dict[str, Any], int | None]] = []
    for wp, lid in pending:
        base_lid = _strip_c2(lid)
        base_idx = by_lower.get(base_lid) if base_lid else None
        if base_idx is not None and base_idx not in claimed_cat_map:
            claimed_cat_map[base_idx] = wp
        else:
            extra_worked.append((wp, base_idx))

    return claimed_cat_map, extra_worked


def _hydrate_worked_attrs(
    wp: dict[str, Any],
    cat_entry: CatalogEntry | None,
    meta_cache: dict[str, MetaEntry],
) -> tuple[str, str, str, tuple[str, ...], str, int | None, int | None]:
    rid = str(wp.get("root_id") or "").strip()
    lid = rid.lower()
    base_lid = _strip_c2(lid)

    meta = meta_cache.get(lid)
    if base_lid and base_lid in meta_cache:
        meta = _merge_meta(meta, meta_cache[base_lid])

    if cat_entry is not None:
        _orig_id, cat, title, fields, kind, diff, fame = cat_entry
        if meta is not None:
            if not title and meta[0]:
                title = meta[0]
            if (not fields or fields == (_UNCLASSIFIED_FIELD,)) and meta[1]:
                fields = meta[1]
            if not kind and meta[2]:
                kind = meta[2]
            if diff is None and meta[3] is not None:
                diff = meta[3]
            if fame is None and meta[4] is not None:
                fame = meta[4]
        return rid, cat, title or rid, fields or (_UNCLASSIFIED_FIELD,), kind, diff, fame

    cat = _normalize_category(wp.get("category"), "other")
    title = meta[0] if meta is not None else ""
    fields = meta[1] if (meta is not None and meta[1]) else (_UNCLASSIFIED_FIELD,)
    kind = meta[2] if meta is not None else ""
    diff = meta[3] if meta is not None else None
    fame = meta[4] if meta is not None else None
    return rid, cat, title or rid, fields, kind, diff, fame


def _clean_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        s = item.strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _empty_bucket() -> dict[str, Any]:
    return {
        "total": 0,
        "worked": 0,
        "proved": 0,
        "reduced": 0,
        "queued": 0,
        "rescue": 0,
        "upstream_reduced": 0,
        "known": 0,
        "open": 0,
        "unformalized": 0,
        "harnesses": {},
    }


def _accum_bucket(
    bucket: dict[str, Any],
    *,
    is_worked: bool,
    lstatus: str,
    upstream_reduced: bool,
    kind: str,
    harnesses: list[str],
) -> None:
    bucket["total"] += 1
    if is_worked:
        bucket["worked"] += 1
        if lstatus == "proved":
            bucket["proved"] += 1
        elif lstatus == "reduced":
            bucket["reduced"] += 1
        elif lstatus == "queued":
            bucket["queued"] += 1
        elif lstatus == "rescue":
            bucket["rescue"] += 1
        hmap = bucket["harnesses"]
        for h in harnesses:
            hmap[h] = hmap.get(h, 0) + 1
    if upstream_reduced:
        bucket["upstream_reduced"] += 1
    if kind == _INTERNED_KNOWN:
        bucket["known"] += 1
    elif kind == _INTERNED_UNFORMALIZED:
        bucket["unformalized"] += 1
    elif kind == _INTERNED_OPEN or kind == _INTERNED_WARMUP:
        bucket["open"] += 1


def _sorted_harnesses(hmap: dict[str, int]) -> dict[str, int]:
    return {k: hmap[k] for k in sorted(hmap)}


def _build_worked_node(
    rid: str,
    title: str,
    wp: dict[str, Any],
    *,
    upstream_reduced: bool,
    kind: str,
    difficulty: int | None,
    fame: int | None,
) -> tuple[dict[str, Any], str, bool, list[str]]:
    proofs = _nonneg_int(wp.get("local_proofs"))
    reductions = _nonneg_int(wp.get("local_reductions"))
    queued = _nonneg_int(wp.get("local_queued"))
    rescues = _nonneg_int(wp.get("local_rescues"))
    total_raw = _nonneg_int(wp.get("local_total"))
    is_worked = (total_raw > 0) or (proofs + reductions + queued + rescues > 0)
    lstatus = _local_status(
        proofs,
        reductions,
        queued,
        rescues,
        root_solved=_wp_root_solved(wp, proofs),
    )
    harnesses = _clean_str_list(wp.get("harnesses"))
    workers = _clean_str_list(wp.get("workers"))
    last_ts = _finite_float_or_zero(wp.get("last_ts_epoch"))
    status = "worked" if is_worked else ("upstream" if (upstream_reduced or kind == _INTERNED_KNOWN) else "catalog")
    node = {
        "id": rid,
        "title": title or rid,
        "status": status,
        "local_status": lstatus,
        "local_proofs": proofs,
        "local_reductions": reductions,
        "local_queued": queued,
        "local_rescues": rescues,
        "harnesses": harnesses,
        "workers": workers,
        "upstream_reduced": upstream_reduced,
        "kind": kind,
        "difficulty": difficulty,
        "fame": fame,
        "last_ts_epoch": last_ts,
    }
    return node, lstatus, is_worked, harnesses


def build_web_view(
    cfg: FleetConfig,
    *,
    category: str = "",
    field: str = "",
    q: str = "",
    cap: int = 500,
) -> dict[str, Any]:
    """Build a pure local, zero-network 3-layer star-cluster JSON payload.

    Layer 1 (``category == ""``): category summary nodes.
    Layer 2 (``category != "" and field == ""``): field summary nodes within a category.
    Layer 3 (``category != "" and field != ""``): problem nodes within a category & field.
    """
    cat_param, field_param, query_param, cap_val = _validate_params(
        category=category,
        field=field,
        q=q,
        cap=cap,
    )
    now_epoch = _finite_float_or_zero(time.time())

    worked_idx = solver_graph.build_worked_problem_index(cfg)
    raw_worked = worked_idx.get("problems")
    worked_problems: list[dict[str, Any]] = raw_worked if isinstance(raw_worked, list) else []

    catalog = _load_catalog_snapshot(cfg)
    upstream_roots = _load_upstream_reduction_roots(cfg)
    meta_cache = _load_meta_cache(cfg)

    claimed_cat_map, extra_worked = _match_worked_to_catalog(worked_problems, catalog)

    # Layer 1: Categories
    if not cat_param:
        cat_buckets: dict[str, dict[str, Any]] = {c: _empty_bucket() for c in ALLOWED_CATEGORIES}
        cat_fields: dict[str, set[str]] = {c: set() for c in ALLOWED_CATEGORIES}
        total_worked = 0

        entries = catalog.entries
        for idx, entry in enumerate(entries):
            orig_id, cat, _title, fields, kind, _diff, _fame = entry
            wp = claimed_cat_map.get(idx)
            if wp is not None:
                rid, eff_cat, _t, eff_fields, eff_kind, _d, _f = _hydrate_worked_attrs(wp, entry, meta_cache)
                proofs = _nonneg_int(wp.get("local_proofs"))
                reductions = _nonneg_int(wp.get("local_reductions"))
                queued = _nonneg_int(wp.get("local_queued"))
                rescues = _nonneg_int(wp.get("local_rescues"))
                is_worked = (_nonneg_int(wp.get("local_total")) > 0) or (proofs + reductions + queued + rescues > 0)
                if is_worked:
                    total_worked += 1
                _accum_bucket(
                    cat_buckets[eff_cat],
                    is_worked=is_worked,
                    lstatus=_local_status(
                        proofs,
                        reductions,
                        queued,
                        rescues,
                        root_solved=_wp_root_solved(wp, proofs),
                    ),
                    upstream_reduced=_is_upstream_reduced(rid, upstream_roots, fallback_id=orig_id),
                    kind=eff_kind,
                    harnesses=_clean_str_list(wp.get("harnesses")),
                )
                cat_fields[eff_cat].update(eff_fields)
            else:
                _accum_bucket(
                    cat_buckets[cat],
                    is_worked=False,
                    lstatus="",
                    upstream_reduced=(orig_id.lower() in upstream_roots),
                    kind=kind,
                    harnesses=[],
                )
                cat_fields[cat].update(fields)

        for wp, meta_cat_idx in extra_worked:
            cat_entry = entries[meta_cat_idx] if meta_cat_idx is not None else None
            rid, eff_cat, _t, eff_fields, eff_kind, _d, _f = _hydrate_worked_attrs(wp, cat_entry, meta_cache)
            proofs = _nonneg_int(wp.get("local_proofs"))
            reductions = _nonneg_int(wp.get("local_reductions"))
            queued = _nonneg_int(wp.get("local_queued"))
            rescues = _nonneg_int(wp.get("local_rescues"))
            is_worked = (_nonneg_int(wp.get("local_total")) > 0) or (proofs + reductions + queued + rescues > 0)
            if is_worked:
                total_worked += 1
            _accum_bucket(
                cat_buckets[eff_cat],
                is_worked=is_worked,
                lstatus=_local_status(
                    proofs,
                    reductions,
                    queued,
                    rescues,
                    root_solved=_wp_root_solved(wp, proofs),
                ),
                upstream_reduced=_is_upstream_reduced(
                    rid,
                    upstream_roots,
                    fallback_id=(cat_entry[0] if cat_entry is not None else ""),
                ),
                kind=eff_kind,
                harnesses=_clean_str_list(wp.get("harnesses")),
            )
            cat_fields[eff_cat].update(eff_fields)

        nodes: list[dict[str, Any]] = []
        for cat in ALLOWED_CATEGORIES:
            b = cat_buckets[cat]
            if b["total"] == 0 and b["worked"] == 0:
                continue
            nodes.append(
                {
                    "key": cat,
                    "label": CATEGORY_LABELS[cat],
                    "total": b["total"],
                    "worked": b["worked"],
                    "proved": b["proved"],
                    "reduced": b["reduced"],
                    "queued": b["queued"],
                    "rescue": b["rescue"],
                    "upstream_reduced": b["upstream_reduced"],
                    "known": b["known"],
                    "open": b["open"],
                    "unformalized": b["unformalized"],
                    "field_count": len(cat_fields[cat]),
                    "harnesses": _sorted_harnesses(b["harnesses"]),
                }
            )
        nodes.sort(key=lambda n: (-n["worked"], -n["total"], n["label"]))

        return {
            "ok": True,
            "level": "categories",
            "generated_epoch": now_epoch,
            "catalog_loaded": catalog.catalog_loaded,
            "catalog_total": len(catalog.entries),
            "upstream_roots_count": len(upstream_roots),
            "total_worked": total_worked,
            "nodes": nodes,
        }

    # Layer 2: Fields within category
    cat_label = CATEGORY_LABELS[cat_param]
    entries = catalog.entries
    cat_indices = catalog.by_category.get(cat_param, ())

    if not field_param:
        field_buckets: dict[str, dict[str, Any]] = {}
        total_in_cat = 0
        worked_in_cat = 0

        def _touch_fields(
            fields: tuple[str, ...],
            *,
            is_worked: bool,
            lstatus: str,
            upstream_reduced: bool,
            kind: str,
            harnesses: list[str],
        ) -> None:
            nonlocal total_in_cat, worked_in_cat
            total_in_cat += 1
            if is_worked:
                worked_in_cat += 1
            for f in fields:
                fb = field_buckets.get(f)
                if fb is None:
                    fb = _empty_bucket()
                    field_buckets[f] = fb
                _accum_bucket(
                    fb,
                    is_worked=is_worked,
                    lstatus=lstatus,
                    upstream_reduced=upstream_reduced,
                    kind=kind,
                    harnesses=harnesses,
                )

        for idx in cat_indices:
            entry = entries[idx]
            orig_id, _cat, _title, fields, kind, _diff, _fame = entry
            wp = claimed_cat_map.get(idx)
            if wp is not None:
                rid, _ec, _t, eff_fields, eff_kind, _d, _f = _hydrate_worked_attrs(wp, entry, meta_cache)
                proofs = _nonneg_int(wp.get("local_proofs"))
                reductions = _nonneg_int(wp.get("local_reductions"))
                queued = _nonneg_int(wp.get("local_queued"))
                rescues = _nonneg_int(wp.get("local_rescues"))
                is_worked = (_nonneg_int(wp.get("local_total")) > 0) or (proofs + reductions + queued + rescues > 0)
                _touch_fields(
                    eff_fields,
                    is_worked=is_worked,
                    lstatus=_local_status(
                        proofs,
                        reductions,
                        queued,
                        rescues,
                        root_solved=_wp_root_solved(wp, proofs),
                    ),
                    upstream_reduced=_is_upstream_reduced(rid, upstream_roots, fallback_id=orig_id),
                    kind=eff_kind,
                    harnesses=_clean_str_list(wp.get("harnesses")),
                )
            else:
                _touch_fields(
                    fields,
                    is_worked=False,
                    lstatus="",
                    upstream_reduced=(orig_id.lower() in upstream_roots),
                    kind=kind,
                    harnesses=[],
                )

        for wp, meta_cat_idx in extra_worked:
            cat_entry = entries[meta_cat_idx] if meta_cat_idx is not None else None
            rid, eff_cat, _t, eff_fields, eff_kind, _d, _f = _hydrate_worked_attrs(wp, cat_entry, meta_cache)
            if eff_cat != cat_param:
                continue
            proofs = _nonneg_int(wp.get("local_proofs"))
            reductions = _nonneg_int(wp.get("local_reductions"))
            queued = _nonneg_int(wp.get("local_queued"))
            rescues = _nonneg_int(wp.get("local_rescues"))
            is_worked = (_nonneg_int(wp.get("local_total")) > 0) or (proofs + reductions + queued + rescues > 0)
            _touch_fields(
                eff_fields,
                is_worked=is_worked,
                lstatus=_local_status(
                    proofs,
                    reductions,
                    queued,
                    rescues,
                    root_solved=_wp_root_solved(wp, proofs),
                ),
                upstream_reduced=_is_upstream_reduced(
                    rid,
                    upstream_roots,
                    fallback_id=(cat_entry[0] if cat_entry is not None else ""),
                ),
                kind=eff_kind,
                harnesses=_clean_str_list(wp.get("harnesses")),
            )

        nodes = [
            {
                "key": fname,
                "label": fname,
                "total": fb["total"],
                "worked": fb["worked"],
                "proved": fb["proved"],
                "reduced": fb["reduced"],
                "queued": fb["queued"],
                "rescue": fb["rescue"],
                "upstream_reduced": fb["upstream_reduced"],
                "known": fb["known"],
                "open": fb["open"],
                "unformalized": fb["unformalized"],
                "harnesses": _sorted_harnesses(fb["harnesses"]),
            }
            for fname, fb in field_buckets.items()
        ]
        nodes.sort(key=lambda n: (-n["worked"], -n["total"], n["label"]))

        return {
            "ok": True,
            "level": "fields",
            "generated_epoch": now_epoch,
            "category": cat_param,
            "category_label": cat_label,
            "total_in_category": total_in_cat,
            "worked_in_category": worked_in_cat,
            "nodes": nodes,
        }

    # Layer 3: Problems within (category, field)
    q_low = query_param.lower()
    worked_nodes: list[dict[str, Any]] = []
    non_worked_nodes: list[dict[str, Any]] = []
    upstream_reduced_count = 0

    def _matches_query(pid: str, title: str) -> bool:
        if not q_low:
            return True
        return q_low in pid.lower() or q_low in title.lower()

    for idx in cat_indices:
        entry = entries[idx]
        orig_id, _cat, title, fields, kind, diff, fame = entry
        wp = claimed_cat_map.get(idx)
        if wp is not None:
            rid, _ec, eff_title, eff_fields, eff_kind, eff_diff, eff_fame = _hydrate_worked_attrs(
                wp, entry, meta_cache
            )
            if field_param not in eff_fields:
                continue
            if not _matches_query(rid, eff_title):
                continue
            is_up = _is_upstream_reduced(rid, upstream_roots, fallback_id=orig_id)
            node, _lstatus, is_worked, _harnesses = _build_worked_node(
                rid,
                eff_title,
                wp,
                upstream_reduced=is_up,
                kind=eff_kind,
                difficulty=eff_diff,
                fame=eff_fame,
            )
            if is_up:
                upstream_reduced_count += 1
            if is_worked:
                worked_nodes.append(node)
            else:
                non_worked_nodes.append(node)
        else:
            if field_param not in fields:
                continue
            disp_title = title or orig_id
            if not _matches_query(orig_id, disp_title):
                continue
            is_up = orig_id.lower() in upstream_roots
            if is_up:
                upstream_reduced_count += 1
            status = "upstream" if (is_up or kind == _INTERNED_KNOWN) else "catalog"
            non_worked_nodes.append(
                {
                    "id": orig_id,
                    "title": disp_title,
                    "status": status,
                    "local_status": "",
                    "local_proofs": 0,
                    "local_reductions": 0,
                    "local_queued": 0,
                    "local_rescues": 0,
                    "harnesses": [],
                    "workers": [],
                    "upstream_reduced": is_up,
                    "kind": kind,
                    "difficulty": diff,
                    "fame": fame,
                    "last_ts_epoch": 0.0,
                }
            )

    for wp, meta_cat_idx in extra_worked:
        cat_entry = entries[meta_cat_idx] if meta_cat_idx is not None else None
        rid, eff_cat, eff_title, eff_fields, eff_kind, eff_diff, eff_fame = _hydrate_worked_attrs(
            wp, cat_entry, meta_cache
        )
        if eff_cat != cat_param or field_param not in eff_fields:
            continue
        if not _matches_query(rid, eff_title):
            continue
        is_up = _is_upstream_reduced(
            rid,
            upstream_roots,
            fallback_id=(cat_entry[0] if cat_entry is not None else ""),
        )
        node, _lstatus, is_worked, _harnesses = _build_worked_node(
            rid,
            eff_title,
            wp,
            upstream_reduced=is_up,
            kind=eff_kind,
            difficulty=eff_diff,
            fame=eff_fame,
        )
        if is_up:
            upstream_reduced_count += 1
        if is_worked:
            worked_nodes.append(node)
        else:
            non_worked_nodes.append(node)

    worked_nodes.sort(
        key=lambda n: (
            -n["last_ts_epoch"],
            -n["local_proofs"],
            -n["local_reductions"],
            -n["local_queued"],
            -n["local_rescues"],
            n["id"],
        )
    )
    non_worked_nodes.sort(
        key=lambda n: (
            -int(n["upstream_reduced"]),
            -int(n["kind"] == _INTERNED_KNOWN),
            -int(n["kind"] == _INTERNED_WARMUP),
            -int(n["kind"] == _INTERNED_OPEN),
            -(n["fame"] or 0),
            -(n["difficulty"] or 0),
            n["id"],
        )
    )

    truncated = len(non_worked_nodes) > cap_val
    selected_nodes = worked_nodes + non_worked_nodes[:cap_val]

    return {
        "ok": True,
        "level": "problems",
        "generated_epoch": now_epoch,
        "category": cat_param,
        "category_label": cat_label,
        "field": field_param,
        "total_in_slice": len(worked_nodes) + len(non_worked_nodes),
        "worked_count": len(worked_nodes),
        "upstream_reduced_count": upstream_reduced_count,
        "nebula_cap": cap_val,
        "truncated": truncated,
        "query": query_param,
        "nodes": selected_nodes,
    }
