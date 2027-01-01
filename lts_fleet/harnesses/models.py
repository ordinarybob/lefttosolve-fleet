"""Read-only local discovery of installed harness models and reasoning efforts."""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..config import (
    VALID_HARNESSES,
    VALID_POOL_EFFORTS,
    FleetConfig,
    is_link_or_junction,
    safe_which_no_cwd,
    validate_pool_model,
)
from ..resources import hidden_subprocess_kwargs

_EFFORT_ORDER: tuple[str, ...] = tuple(e for e in VALID_POOL_EFFORTS if e != "default")
_EFFORT_SET: frozenset[str] = frozenset(_EFFORT_ORDER)
_DEFAULT_FALLBACK_EFFORTS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
_MODEL_CATALOG_TTL_SEC: float = 30.0
_AGY_CLI_CACHE_TTL_SEC: float = 300.0
_MAX_CATALOG_BYTES: int = 4 * 1024 * 1024
_MAX_TOML_BYTES: int = 256 * 1024

_TOML_TABLE_RE = re.compile(r"^\s*\[")
_TOML_KV_RE = re.compile(r"""^\s*(model|model_reasoning_effort)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_AGY_EFFORT_ID_RE = re.compile(r"^(.+)-(low|medium|high|xhigh|max)$", re.I)
_AGY_EFFORT_LABEL_RE = re.compile(r"^(.+?)\s*\((low|medium|high|xhigh|max)\)$", re.I)

_CATALOG_CACHE_LOCK = threading.Lock()
_MODEL_CATALOG_CACHE: dict[tuple[str, str], tuple[float, dict[str, dict[str, Any]]]] = {}
_AGY_CLI_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}


def clear_harness_models_cache() -> None:
    """Clear the in-process harness model catalog cache."""
    with _CATALOG_CACHE_LOCK:
        _MODEL_CATALOG_CACHE.clear()
        _AGY_CLI_CACHE.clear()


def _safe_model_id(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip()
    if not val or val.lower() == "default":
        return ""
    try:
        norm = validate_pool_model(val)
    except ValueError:
        return ""
    return "" if norm.lower() == "default" else norm


def _normalize_effort_list(raw_items: Any) -> list[str]:
    if not isinstance(raw_items, list):
        return []
    seen: set[str] = set()
    for item in raw_items:
        val: Any = item
        if isinstance(item, dict):
            val = item.get("id") if "id" in item else item.get("effort")
        if not isinstance(val, str):
            continue
        low = val.strip().lower()
        if low in _EFFORT_SET:
            seen.add(low)
    return [e for e in _EFFORT_ORDER if e in seen]


def _order_efforts(efforts_set: set[str]) -> list[str]:
    return [e for e in _EFFORT_ORDER if e in efforts_set]


def _read_json_safe(
    path: Path,
    *,
    max_bytes: int = _MAX_CATALOG_BYTES,
    allow_link_parent: bool = False,
) -> dict[str, Any] | None:
    """Read a JSON object safely from a non-symlink regular file within `max_bytes`."""
    try:
        if (not allow_link_parent and is_link_or_junction(path.parent)) or is_link_or_junction(path) or not path.is_file():
            return None
        st = path.stat()
        if st.st_size <= 0 or st.st_size > max_bytes:
            return None
        parsed = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError):
        return None


def _read_codex_toml_defaults(path: Path, *, allow_link_parent: bool = False) -> tuple[str, str]:
    """Read top-level `model` and `model_reasoning_effort` from a Codex `config.toml`."""
    try:
        if (not allow_link_parent and is_link_or_junction(path.parent)) or is_link_or_junction(path) or not path.is_file():
            return "", ""
        st = path.stat()
        if st.st_size <= 0 or st.st_size > _MAX_TOML_BYTES:
            return "", ""
        raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return "", ""
    model = ""
    effort = ""
    for line in raw_text.splitlines():
        if _TOML_TABLE_RE.match(line):
            break
        m = _TOML_KV_RE.match(line)
        if not m:
            continue
        key = m.group(1)
        val = (m.group(2) if m.group(2) is not None else (m.group(3) or "")).strip()
        if key == "model" and not model:
            model = _safe_model_id(val)
        elif key == "model_reasoning_effort" and not effort:
            low = val.lower()
            if low in _EFFORT_SET:
                effort = low
    return model, effort


def _empty_catalog(harness: str, *, effort_supported: bool = False) -> dict[str, Any]:
    return {
        "harness": harness,
        "source": "none",
        "default_model": "",
        "default_effort": "",
        "effort_supported": effort_supported,
        "supported_efforts": list(_DEFAULT_FALLBACK_EFFORTS) if effort_supported else [],
        "models": [],
    }


def _sorted_non_link_files(directory: Path, pattern: str, *, exclude_suffix: str = "", exclude_name: str = "") -> list[Path]:
    try:
        if is_link_or_junction(directory) or not directory.is_dir():
            return []
        candidates: list[tuple[float, Path]] = []
        for p in directory.glob(pattern):
            if exclude_suffix and p.name.endswith(exclude_suffix):
                continue
            if exclude_name and p.name == exclude_name:
                continue
            if is_link_or_junction(p) or not p.is_file():
                continue
            try:
                candidates.append((p.stat().st_mtime, p))
            except OSError:
                continue
        candidates.sort(key=lambda item: item[0], reverse=True)
        return [p for _, p in candidates]
    except OSError:
        return []


def _claude_published_defaults(cat_dir: Path) -> tuple[str, str, dict[str, str]]:
    """Return `(default_model, default_effort, effort_by_model)` from newest `published-*.json`."""
    for p in _sorted_non_link_files(cat_dir, "published-*.json", exclude_name="published-floor.json"):
        data = _read_json_safe(p)
        if not data:
            continue
        doc = data.get("document")
        if not isinstance(doc, dict):
            continue
        surfaces = doc.get("surfaces")
        if not isinstance(surfaces, dict):
            continue
        cc = surfaces.get("cc")
        if not isinstance(cc, dict):
            continue
        states = cc.get("model_selector_state")
        if not isinstance(states, list) or not states or not isinstance(states[0], dict):
            continue
        st0 = states[0]
        def_model = _safe_model_id(st0.get("model"))
        def_effort = ""
        th = st0.get("thinking")
        if isinstance(th, dict) and isinstance(th.get("effort"), str):
            low = th["effort"].strip().lower()
            if low in _EFFORT_SET:
                def_effort = low
        by_model: dict[str, str] = {}
        tbm = st0.get("thinking_by_model")
        if isinstance(tbm, list):
            for entry in tbm:
                if not isinstance(entry, dict):
                    continue
                mid = _safe_model_id(entry.get("id"))
                eth = entry.get("thinking")
                if mid and isinstance(eth, dict) and isinstance(eth.get("effort"), str):
                    elow = eth["effort"].strip().lower()
                    if elow in _EFFORT_SET:
                        by_model[mid] = elow
        return def_model, def_effort, by_model
    return "", "", {}


def discover_claude_models(home: Path | None = None) -> dict[str, Any]:
    """Discover available Claude Code models and reasoning efforts from local caches."""
    home_dir = home if home is not None else Path.home()
    claude_dir = home_dir / ".claude"
    cat_dir = claude_dir / "cache" / "model-catalog"

    settings_data = _read_json_safe(claude_dir / "settings.json") or {}
    cfg_def_model = _safe_model_id(settings_data.get("model"))
    cfg_def_effort = ""
    raw_eff = settings_data.get("effortLevel")
    if isinstance(raw_eff, str) and raw_eff.strip().lower() in _EFFORT_SET:
        cfg_def_effort = raw_eff.strip().lower()

    pub_def_model, pub_def_effort, pub_eff_by_model = _claude_published_defaults(cat_dir)
    default_model = cfg_def_model or pub_def_model
    default_effort = cfg_def_effort or pub_def_effort

    models: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    source = "none"

    for pattern in ("*-cc.json", "*-ccd.json"):
        for p in _sorted_non_link_files(cat_dir, pattern, exclude_suffix=".badges.json"):
            data = _read_json_safe(p)
            if not data:
                continue
            raw_models = (((data.get("catalog") or {}).get("config") or {}).get("models"))
            if not isinstance(raw_models, list) or not raw_models:
                continue
            parsed_models: list[dict[str, Any]] = []
            local_seen: set[str] = set()
            for item in raw_models:
                if not isinstance(item, dict):
                    continue
                sec_raw = str(item.get("section") or "main").strip().lower()
                if sec_raw == "deprecated":
                    continue
                mid = _safe_model_id(item.get("id"))
                if not mid or mid in local_seen:
                    continue
                local_seen.add(mid)
                label_raw = item.get("name")
                label = label_raw.strip() if isinstance(label_raw, str) and label_raw.strip() else mid
                thinking = item.get("thinking")
                eff_opts = thinking.get("effort_options") if isinstance(thinking, dict) else None
                efforts = _normalize_effort_list(eff_opts)
                parsed_models.append(
                    {
                        "id": mid,
                        "label": label,
                        "section": "main" if sec_raw == "main" else "overflow",
                        "efforts": efforts,
                        "default_effort": pub_eff_by_model.get(mid, ""),
                        "is_default": False,
                    }
                )
            if parsed_models:
                models = parsed_models
                seen_ids = local_seen
                source = f"model-catalog:{p.name}"
                break
        if models:
            break

    if not models:
        cj = _read_json_safe(home_dir / ".claude.json") or {}
        costs = cj.get("additionalModelCostsCache")
        if isinstance(costs, dict) and costs:
            for raw_id in sorted(costs.keys(), reverse=True):
                mid = _safe_model_id(raw_id)
                if not mid or mid in seen_ids:
                    continue
                seen_ids.add(mid)
                models.append(
                    {
                        "id": mid,
                        "label": mid,
                        "section": "main",
                        "efforts": list(_DEFAULT_FALLBACK_EFFORTS),
                        "default_effort": pub_eff_by_model.get(mid, ""),
                        "is_default": False,
                    }
                )
            if models:
                source = "claude.json:additionalModelCostsCache"

    if default_model:
        for m in models:
            m["is_default"] = m["id"] == default_model

    eff_union: set[str] = set()
    for m in models:
        eff_union.update(m["efforts"])
    supported_efforts = _order_efforts(eff_union) if eff_union else list(_DEFAULT_FALLBACK_EFFORTS)

    return {
        "harness": "claude-code",
        "source": source,
        "default_model": default_model,
        "default_effort": default_effort,
        "effort_supported": True,
        "supported_efforts": supported_efforts,
        "models": models,
    }


def _codex_home_candidates(cfg: FleetConfig | None, home_dir: Path) -> list[Path]:
    paths: list[Path] = []
    cfg_codex = getattr(getattr(cfg, "paths", None), "codex_home", None) if cfg is not None else None
    if isinstance(cfg_codex, Path):
        paths.append(cfg_codex)
    user_codex = home_dir / ".codex"
    if user_codex not in paths:
        paths.append(user_codex)
    return paths


def discover_codex_models(cfg: FleetConfig | None = None, home: Path | None = None) -> dict[str, Any]:
    """Discover available Codex models and reasoning efforts from local caches."""
    home_dir = home if home is not None else Path.home()
    candidates_dir = _codex_home_candidates(cfg, home_dir)

    # Prefer user's ~/.codex/config.toml for defaults, falling back to fleet codex_home/config.toml.
    # Allow the user's ~/.codex root itself to be a junction (common on multi-drive Windows setups),
    # while still rejecting symlink/junction target files directly.
    default_model = ""
    default_effort = ""
    for base in reversed(candidates_dir):
        cm, ce = _read_codex_toml_defaults(base / "config.toml", allow_link_parent=True)
        if not default_model and cm:
            default_model = cm
        if not default_effort and ce:
            default_effort = ce

    cache_candidates: list[tuple[float, Path]] = []
    for base in candidates_dir:
        p = base / "models_cache.json"
        try:
            if is_link_or_junction(p) or not p.is_file():
                continue
            cache_candidates.append((p.stat().st_mtime, p))
        except OSError:
            continue
    cache_candidates.sort(key=lambda item: item[0], reverse=True)

    models: list[dict[str, Any]] = []
    source = "none"
    for _, cache_path in cache_candidates:
        data = _read_json_safe(cache_path, allow_link_parent=True)
        if not data:
            continue
        raw_models = data.get("models")
        if not isinstance(raw_models, list) or not raw_models:
            continue
        sortable: list[tuple[int, int, dict[str, Any]]] = []
        seen_ids: set[str] = set()
        for orig_idx, item in enumerate(raw_models):
            if not isinstance(item, dict):
                continue
            if str(item.get("visibility") or "list").strip().lower() == "hide":
                continue
            mid = _safe_model_id(item.get("slug") or item.get("id"))
            if not mid or mid in seen_ids:
                continue
            seen_ids.add(mid)
            label_raw = item.get("display_name") or item.get("name")
            label = label_raw.strip() if isinstance(label_raw, str) and label_raw.strip() else mid
            efforts = _normalize_effort_list(item.get("supported_reasoning_levels"))
            def_eff_raw = item.get("default_reasoning_level")
            def_eff = ""
            if isinstance(def_eff_raw, str) and def_eff_raw.strip().lower() in _EFFORT_SET:
                def_eff = def_eff_raw.strip().lower()
            prio_raw = item.get("priority")
            prio = prio_raw if isinstance(prio_raw, int) and not isinstance(prio_raw, bool) else 9999
            sortable.append(
                (
                    prio,
                    orig_idx,
                    {
                        "id": mid,
                        "label": label,
                        "section": "main",
                        "efforts": efforts,
                        "default_effort": def_eff,
                        "is_default": False,
                    },
                )
            )
        if sortable:
            sortable.sort(key=lambda tup: (tup[0], tup[1]))
            models = [tup[2] for tup in sortable]
            source = f"models_cache:{cache_path.name}"
            break

    if default_model:
        for m in models:
            m["is_default"] = m["id"] == default_model

    eff_union: set[str] = set()
    for m in models:
        eff_union.update(m["efforts"])
    supported_efforts = _order_efforts(eff_union) if eff_union else list(_DEFAULT_FALLBACK_EFFORTS)

    return {
        "harness": "codex",
        "source": source,
        "default_model": default_model,
        "default_effort": default_effort,
        "effort_supported": True,
        "supported_efforts": supported_efforts,
        "models": models,
    }


def _resolve_agy_binary(home_dir: Path) -> Path | None:
    """Resolve a non-symlink `agy` executable without probing the current working directory."""
    candidates: list[Path] = []
    which_hit = safe_which_no_cwd("agy")
    if which_hit:
        candidates.append(Path(which_hit))
    candidates.append(home_dir / "AppData" / "Local" / "agy" / "bin" / "agy.exe")
    candidates.append(home_dir / ".local" / "bin" / "agy")
    for cand in candidates:
        try:
            if is_link_or_junction(cand) or not cand.is_file():
                continue
            return cand
        except OSError:
            continue
    return None


def _parse_agy_models_output(raw_stdout: str) -> list[dict[str, Any]]:
    """Parse tab-separated `agy models` stdout and group per-effort variants cleanly."""
    order: list[str] = []
    grouped: dict[str, tuple[str, set[str]]] = {}
    for raw_line in str(raw_stdout or "").splitlines():
        line = raw_line.strip()
        if not line or "\t" not in line:
            continue
        raw_id, raw_label = line.split("\t", 1)
        mid = _safe_model_id(raw_id)
        if not mid:
            continue
        label = raw_label.strip() or mid
        m_id = _AGY_EFFORT_ID_RE.match(mid)
        m_lbl = _AGY_EFFORT_LABEL_RE.match(label)
        if m_id and m_lbl and m_id.group(2).lower() == m_lbl.group(2).lower():
            eff = m_id.group(2).lower()
            base_id = _safe_model_id(m_id.group(1))
            if base_id and eff in _EFFORT_SET:
                base_lbl = m_lbl.group(1).strip() or base_id
                if base_id not in grouped:
                    order.append(base_id)
                    grouped[base_id] = (base_lbl, set())
                grouped[base_id][1].add(eff)
                continue
        if mid not in grouped:
            order.append(mid)
            grouped[mid] = (label, set())
    return [
        {
            "id": mid,
            "label": grouped[mid][0],
            "section": "main",
            "efforts": _order_efforts(grouped[mid][1]),
            "default_effort": "",
            "is_default": False,
        }
        for mid in order
    ]


def discover_antigravity_models(
    *,
    home: Path | None = None,
    agy_bin: str | Path | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    """Discover available Antigravity (`agy`) models and reasoning efforts via `agy models`."""
    home_dir = home if home is not None else Path.home()
    cli_settings = _read_json_safe(home_dir / ".gemini" / "antigravity-cli" / "settings.json") or {}
    default_model = _safe_model_id(cli_settings.get("model"))
    default_effort = ""
    for ekey in ("effort", "reasoningEffort", "thinkingLevel"):
        raw_eff = cli_settings.get(ekey)
        if isinstance(raw_eff, str) and raw_eff.strip().lower() in _EFFORT_SET:
            default_effort = raw_eff.strip().lower()
            break

    # Keep isolated tmp-home tests fast and offline unless agy config dirs or explicit binary exist.
    if (
        home is not None
        and agy_bin is None
        and not (home_dir / ".gemini" / "antigravity").is_dir()
        and not (home_dir / ".gemini" / "antigravity-cli").is_dir()
    ):
        return _empty_catalog("antigravity", effort_supported=False)

    exe: Path | None
    if agy_bin is not None:
        cand = Path(agy_bin)
        try:
            exe = None if (is_link_or_junction(cand) or not cand.is_file()) else cand
        except OSError:
            exe = None
    else:
        exe = _resolve_agy_binary(home_dir)
    if exe is None:
        return _empty_catalog("antigravity", effort_supported=False)

    cache_key = str(exe)
    now_mono = time.monotonic()
    models: list[dict[str, Any]] = []
    if not refresh:
        with _CATALOG_CACHE_LOCK:
            cached = _AGY_CLI_CACHE.get(cache_key)
            if cached is not None and (now_mono - cached[0]) < _AGY_CLI_CACHE_TTL_SEC:
                models = json.loads(json.dumps(cached[1]))

    if not models:
        try:
            proc = subprocess.run(
                [str(exe), "models"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6.0,
                **hidden_subprocess_kwargs(),
            )
            if proc.returncode == 0:
                parsed = _parse_agy_models_output(proc.stdout)
                if parsed:
                    models = parsed
                    with _CATALOG_CACHE_LOCK:
                        _AGY_CLI_CACHE[cache_key] = (
                            time.monotonic(),
                            json.loads(json.dumps(parsed)),
                        )
        except (OSError, subprocess.SubprocessError):
            models = []

    if default_model and models:
        model_ids = {m["id"] for m in models}
        if default_model not in model_ids:
            m_def = _AGY_EFFORT_ID_RE.match(default_model)
            if m_def and m_def.group(1) in model_ids and m_def.group(2).lower() in _EFFORT_SET:
                default_model = m_def.group(1)
                if not default_effort:
                    default_effort = m_def.group(2).lower()
        for m in models:
            m["is_default"] = m["id"] == default_model

    eff_union: set[str] = set()
    for m in models:
        eff_union.update(m["efforts"])
    supported_efforts = _order_efforts(eff_union)

    return {
        "harness": "antigravity",
        "source": "agy-cli:models" if models else "none",
        "default_model": default_model,
        "default_effort": default_effort,
        "effort_supported": bool(supported_efforts),
        "supported_efforts": supported_efforts,
        "models": models,
    }


def discover_harness_models(
    cfg: FleetConfig | None = None,
    *,
    refresh: bool = False,
    home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Return discovered local model & reasoning-effort catalogs for all valid harnesses."""
    home_dir = home if home is not None else Path.home()
    cfg_codex = getattr(getattr(cfg, "paths", None), "codex_home", None) if cfg is not None else None
    cache_key = (str(home_dir), str(cfg_codex or ""))
    now_mono = time.monotonic()

    if not refresh:
        with _CATALOG_CACHE_LOCK:
            cached = _MODEL_CATALOG_CACHE.get(cache_key)
            if cached is not None and (now_mono - cached[0]) < _MODEL_CATALOG_TTL_SEC:
                return json.loads(json.dumps(cached[1]))

    catalog: dict[str, dict[str, Any]] = {}
    for h in VALID_HARNESSES:
        if h == "claude-code":
            catalog[h] = discover_claude_models(home=home_dir)
        elif h == "codex":
            catalog[h] = discover_codex_models(cfg=cfg, home=home_dir)
        elif h == "antigravity":
            catalog[h] = discover_antigravity_models(home=home, refresh=refresh)
        else:
            catalog[h] = _empty_catalog(h, effort_supported=False)

    with _CATALOG_CACHE_LOCK:
        _MODEL_CATALOG_CACHE[cache_key] = (time.monotonic(), json.loads(json.dumps(catalog)))
    return catalog


def resolve_model_efforts(
    harness: str,
    model: str,
    catalog: dict[str, dict[str, Any]],
) -> list[str]:
    """Return supported effort IDs for `(harness, model)`, returning `[]` if effort is unsupported."""
    h = str(harness or "").strip().lower()
    entry = catalog.get(h) if isinstance(catalog, dict) else None
    if not isinstance(entry, dict) or not entry.get("effort_supported"):
        return []
    m_clean = str(model or "").strip()
    if m_clean and m_clean.lower() != "default":
        for item in entry.get("models") or []:
            if isinstance(item, dict) and str(item.get("id") or "") == m_clean:
                effs = item.get("efforts")
                return list(effs) if isinstance(effs, list) else []
    supp = entry.get("supported_efforts")
    return list(supp) if isinstance(supp, list) else []
