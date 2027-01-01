"""Verified Cargo Pack status, update checking, syncing, and declarative rule loading.

Pulls data-only Markdown and JSON packs from `ordinarybob/lefttosolve-fleet-pack` over
strict HTTPS with:
- host-allowlisted redirects (and no Authorization header leaks across hosts),
- manifest schema, byte-size, and SHA-256 verification before any disk writes,
- mandatory local privacy, prompt-safety, URL allowlist, and Lean soundness scanning
  via `deliver_cargo.scan_text_security`,
- ReDoS-safe regex validation for declarative `rules/failure_clusters.json`, and
- non-destructive doc syncing that preserves user-customized workspace docs unless
  explicitly overwritten with `force_docs=True`.

Uses Python stdlib only with zero subprocess calls.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .config import (
    atomic_write_bytes,
    atomic_write_text,
    file_lock,
    has_nested_quantifier,
    is_link_or_junction,
    reject_json_constant,
    validate_problem_id,
    validate_safe_regex,
)

PACK_REPO = "ordinarybob/lefttosolve-fleet-pack"
PACK_DIR_NAME = "pack"
PACK_STATE_FILE = "state.json"
PACK_MANIFEST_FILE = "manifest.json"
PACK_PIN_FILE = "pack_pin.json"
PACK_SYNC_LOCK_NAME = ".sync.lock"

ALLOWED_PACK_PREFIXES: tuple[str, ...] = ("knowledge/", "rules/", "prompts/", "intake/")
ALLOWED_PACK_SUFFIXES: tuple[str, ...] = (".md", ".json")
BUNDLED_RULES_FILES: tuple[str, ...] = (
    "rules/failure_clusters.json",
    "rules/discovery_priors.json",
    "rules/safety_triggers.json",
)
MANIFEST_CATEGORIES: dict[str, str] = {
    "knowledge/LEAN4_PATTERNS.md": "lean_patterns",
    "knowledge/FLEET_SOP.md": "fleet_sop",
    "knowledge/ANTI_PATTERNS.md": "anti_patterns",
    "rules/failure_clusters.json": "failure_clusters",
    "rules/discovery_priors.json": "discovery_priors",
    "rules/safety_triggers.json": "safety_triggers",
    "prompts/PROPOSALS.md": "prompt_proposals",
    "prompts/README.md": "prompts",
    "intake/README.md": "intake",
}
DOC_APPLY_MAP: dict[str, str] = {
    "knowledge/LEAN4_PATTERNS.md": "docs/LEAN4_PATTERNS.md",
    "knowledge/FLEET_SOP.md": "docs/FLEET_SOP.md",
    "knowledge/ANTI_PATTERNS.md": "docs/ANTI_PATTERNS.md",
}
DOC_TO_PACK_MAP: dict[str, str] = {v: k for k, v in DOC_APPLY_MAP.items()}
LOCAL_ADDENDUM_MAP: dict[str, str] = {
    "docs/LEAN4_PATTERNS.md": "docs/LOCAL_PATTERNS.md",
    "docs/FLEET_SOP.md": "docs/LOCAL_SOP_NOTES.md",
    "docs/ANTI_PATTERNS.md": "docs/LOCAL_ANTI_PATTERNS.md",
}
LOCAL_ADDENDUM_HEADERS: dict[str, str] = {
    "docs/LOCAL_PATTERNS.md": (
        "# Local Lean 4 Patterns (Workspace Addendum)\n\n"
        "Workspace-specific Lean 4 patterns harvested by local Overseers and Solvers.\n"
        "Cargo Pack updates never overwrite this file; Deliver Cargo harvests new `##` / `###` sections from here.\n"
    ),
    "docs/LOCAL_SOP_NOTES.md": (
        "# Local Fleet SOP Notes (Workspace Addendum)\n\n"
        "Workspace-specific operational notes and guardrails added by local Overseers or operators.\n"
        "Cargo Pack updates never overwrite this file; Deliver Cargo harvests new `##` / `###` sections from here.\n"
    ),
    "docs/LOCAL_ANTI_PATTERNS.md": (
        "# Local Anti-Patterns (Workspace Addendum)\n\n"
        "Workspace-specific proof and fleet anti-patterns harvested by local Overseers and Solvers.\n"
        "Cargo Pack updates never overwrite this file; Deliver Cargo harvests new `##` / `###` sections from here.\n"
    ),
}
ALLOWED_FETCH_HOSTS: frozenset[str] = frozenset(
    {"api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com"}
)

MAX_PACK_FILES = 50
MAX_MANIFEST_BYTES = 256 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_PACK_BYTES = 5 * 1024 * 1024
MAX_REGEX_LEN = 500
MAX_RULES_PER_SECTION = 100
MAX_SAFETY_TRIGGER_ENTRIES = 500
MAX_SAFETY_TRIGGER_INCIDENT_COUNT = 1000
MAX_SAFETY_TRIGGER_INCIDENTS = 10000
MAX_DEFAULT_MODEL_TTL_DAYS = 30
MAX_PINNED_MODEL_TTL_DAYS = 365
MAX_MODEL_LEN = 128
MAX_ID_FIELD_LEN = 128
_TAG_LIST_MAX_PAGES = 10
_TAG_LIST_PER_PAGE = 100

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_STRICT_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_PACK_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CATEGORY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FAMILY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HARNESS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_TRIGGER_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_VALID_ST_SCOPES: frozenset[str] = frozenset({"exact", "root_statement"})
_ST_META_KEYS: frozenset[str] = frozenset(
    {"target_id", "scope", "harness", "model", "trigger_type", "incident_count", "updated_utc", "ttl_days"}
)
_ST_LEGACY_ENTRY_KEYS: frozenset[str] = frozenset(
    {"target_id", "scope", "harness", "model", "trigger_type", "incidents", "updated_utc", "ttl_days"}
)
_ST_INCIDENT_KEYS: frozenset[str] = frozenset({"worker", "session_id", "utc", "source"})
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\u2800\u3164\ufeff\U000e0000-\U000e007f]"
)
_ASSET_MANIFEST_REL = Path("claims") / "asset_manifest.json"
_has_nested_quantifier = has_nested_quantifier

_RULES_CACHE_LOCK = threading.Lock()
_FAILURE_RULES_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}
_PRIORS_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}
_SAFETY_TRIGGERS_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}

FetcherFn = Callable[[str, int], bytes]


class _HttpFetchError(RuntimeError):
    """HTTP fetch error carrying status code without leaking sensitive headers."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = int(status)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lf_sha256(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest with CRLF/CR normalized to LF."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest()


def parse_semver_tuple(ver: str) -> tuple[int, int, int]:
    """Parse strict `vX.Y.Z` or `X.Y.Z` semantic version into `(X, Y, Z)`."""
    m = _SEMVER_RE.fullmatch(str(ver or "").strip())
    if not m:
        raise ValueError(f"Invalid semantic version: {ver!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _parse_strict_iso_utc(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or _CONTROL_CHAR_RE.search(raw):
        raise ValueError(f"Invalid ISO-8601 UTC timestamp for {label}: {raw!r}")
    s = raw.strip()
    if not _ISO_UTC_RE.fullmatch(s):
        raise ValueError(f"Invalid ISO-8601 UTC timestamp for {label}: {raw!r}")
    parse_s = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(parse_s)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 UTC timestamp for {label}: {raw!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        raise ValueError(f"Timestamp for {label} must be UTC: {raw!r}")
    return s


def validate_pack_ref(ref: str) -> str:
    """Validate a Git tag/branch/ref name for safe URL interpolation."""
    s = str(ref or "").strip()
    if (
        not _PACK_REF_RE.fullmatch(s)
        or ".." in s
        or "//" in s
        or s.startswith("/")
        or s.endswith("/")
        or s.startswith("-")
    ):
        raise ValueError(f"Invalid Cargo Pack ref: {ref!r}")
    return s


def validate_pack_rel_path(rel: str) -> str:
    """Validate a relative file path inside the Cargo Pack allowlist."""
    s = str(rel or "").strip()
    if (
        not s
        or "\\" in s
        or s.startswith("/")
        or s.endswith("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in s)
    ):
        raise ValueError(f"Invalid Cargo Pack path: {rel!r}")
    parts = s.split("/")
    for part in parts:
        if not part or part in (".", "..") or part.endswith((".", " ")):
            raise ValueError(f"Invalid Cargo Pack path segment: {rel!r}")
        if "." in part:
            stem_before_ext = part.rsplit(".", 1)[0]
            if not stem_before_ext or stem_before_ext.endswith((".", " ")):
                raise ValueError(f"Invalid Cargo Pack path stem: {rel!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise ValueError(f"Reserved Windows device name not allowed in Cargo Pack path: {rel!r}")
    if not any(s.startswith(pref) for pref in ALLOWED_PACK_PREFIXES):
        raise ValueError(f"Cargo Pack path outside allowed directories: {rel!r}")
    if not any(s.endswith(suf) for suf in ALLOWED_PACK_SUFFIXES):
        raise ValueError(f"Cargo Pack file type not allowed: {rel!r}")
    return s


def _validate_https_pack_url(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(str(url or ""))
    host = (parts.hostname or "").strip().lower()
    if parts.scheme.lower() != "https":
        raise ValueError(f"Refusing non-HTTPS Cargo Pack URL: {url!r}")
    if host not in ALLOWED_FETCH_HOSTS:
        raise ValueError(f"Refusing Cargo Pack URL outside host allowlist: {host!r}")
    if parts.username or parts.password:
        raise ValueError("Refusing URL containing embedded credentials.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in Cargo Pack URL: {url!r}") from exc
    if port not in (None, 443):
        raise ValueError(f"Refusing non-443 port in Cargo Pack URL: {port!r}")
    return parts


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        parts = _validate_https_pack_url(abs_url)
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_url)
        if new_req is None:
            return None
        new_host = (parts.hostname or "").strip().lower()
        if new_host != "api.github.com":
            for hkey in list(new_req.headers.keys()):
                if hkey.lower() == "authorization":
                    new_req.headers.pop(hkey, None)
            for hkey in list(new_req.unredirected_hdrs.keys()):
                if hkey.lower() == "authorization":
                    new_req.unredirected_hdrs.pop(hkey, None)
        return new_req


def _default_fetch_bytes(url: str, max_bytes: int, *, timeout: float = 15.0) -> bytes:
    parts = _validate_https_pack_url(url)
    host = (parts.hostname or "").strip().lower()
    opener = urllib.request.build_opener(_AllowlistedRedirectHandler())
    limit = max(1, int(max_bytes))

    def _do_req(use_auth: bool) -> bytes:
        headers: dict[str, str] = {"User-Agent": f"lefttosolve-fleet/{__version__}"}
        if host == "api.github.com":
            headers["Accept"] = "application/vnd.github+json"
            if use_auth:
                tok = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(limit + 1)
        except urllib.error.HTTPError as exc:
            raise _HttpFetchError(exc.code, f"HTTP {exc.code} fetching {url}") from exc
        except urllib.error.URLError as exc:
            raise _HttpFetchError(0, f"Network error fetching {url}: {exc.reason}") from exc
        if len(data) > limit:
            raise ValueError(f"Response from {url} exceeded {limit} byte limit.")
        return data

    has_env_tok = host == "api.github.com" and bool(
        (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    )
    try:
        return _do_req(use_auth=has_env_tok)
    except _HttpFetchError as exc:
        if has_env_tok and exc.status in (401, 403):
            return _do_req(use_auth=False)
        raise


def _check_no_link_path(path: Path, root: Path, label: str) -> None:
    if is_link_or_junction(root):
        raise ValueError(f"Refusing symlink/junction {label}: {root}")
    try:
        root_res = root.resolve()
        rel = path.relative_to(root)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{label} escapes workspace root: {path}") from exc
    cur = root
    for part in rel.parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise ValueError(f"Refusing symlink/junction component in {label}: {cur}")
    try:
        cur.resolve().relative_to(root_res)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{label} resolves outside workspace root: {path}") from exc


def _check_manifest_version_matches_ref(pack_version: str, resolved_ref: str) -> None:
    m = _STRICT_TAG_RE.fullmatch(str(resolved_ref or "").strip())
    if m is not None:
        tag_ver = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
        if pack_version != tag_ver:
            raise ValueError(
                f"Cargo Pack manifest pack_version ({pack_version!r}) does not match tag ref ({resolved_ref!r})."
            )


def _is_exact_schema_v1(val: Any) -> bool:
    return type(val) is int and val == 1


def validate_pack_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a Cargo Pack `manifest.json` structure and return a normalized copy."""
    if not isinstance(manifest, dict):
        raise ValueError("Cargo Pack manifest must be a JSON object.")
    if not _is_exact_schema_v1(manifest.get("schema_version")):
        raise ValueError(f"Unsupported Cargo Pack manifest schema_version: {manifest.get('schema_version')!r}")
    repo = str(manifest.get("repo") or "").strip()
    if repo != PACK_REPO:
        raise ValueError(f"Unexpected Cargo Pack repo in manifest: {repo!r} (expected {PACK_REPO!r})")
    raw_pv = manifest.get("pack_version")
    if not isinstance(raw_pv, str):
        raise ValueError(f"Invalid Cargo Pack pack_version: {raw_pv!r}")
    pack_version = raw_pv.strip().lstrip("v")
    parse_semver_tuple(pack_version)
    raw_mfv = manifest.get("min_fleet_version")
    if not isinstance(raw_mfv, str):
        raise ValueError(f"Invalid Cargo Pack min_fleet_version: {raw_mfv!r}")
    min_fleet_version = raw_mfv.strip().lstrip("v")
    parse_semver_tuple(min_fleet_version)
    updated_utc = _parse_strict_iso_utc(manifest.get("updated_utc"), "manifest.updated_utc")

    raw_files = manifest.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("Cargo Pack manifest 'files' must be a non-empty list.")
    if len(raw_files) > MAX_PACK_FILES:
        raise ValueError(f"Cargo Pack manifest exceeds {MAX_PACK_FILES} files.")

    norm_files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    seen_lower: set[str] = set()
    total_bytes = 0
    for entry in raw_files:
        if not isinstance(entry, dict):
            raise ValueError("Each manifest file entry must be an object.")
        raw_path = entry.get("path")
        if not isinstance(raw_path, str):
            raise ValueError(f"Manifest file path must be a string: {raw_path!r}")
        rel = validate_pack_rel_path(raw_path)
        rel_low = rel.lower()
        if rel in seen_paths or rel_low in seen_lower:
            raise ValueError(f"Duplicate or case-colliding path in Cargo Pack manifest: {rel!r}")
        seen_paths.add(rel)
        seen_lower.add(rel_low)
        raw_sz = entry.get("bytes")
        if isinstance(raw_sz, bool) or not isinstance(raw_sz, int) or raw_sz <= 0:
            raise ValueError(f"Invalid byte count for {rel!r}: {raw_sz!r}")
        if raw_sz > MAX_FILE_BYTES:
            raise ValueError(f"File {rel!r} exceeds {MAX_FILE_BYTES} byte limit.")
        total_bytes += raw_sz
        if total_bytes > MAX_TOTAL_PACK_BYTES:
            raise ValueError(f"Cargo Pack total size exceeds {MAX_TOTAL_PACK_BYTES} byte limit.")
        raw_sha = entry.get("sha256")
        if not isinstance(raw_sha, str):
            raise ValueError(f"Invalid sha256 digest for {rel!r}.")
        sha = raw_sha.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(sha):
            raise ValueError(f"Invalid sha256 digest for {rel!r}.")
        raw_cat = entry.get("category")
        if not isinstance(raw_cat, str) or not _CATEGORY_RE.fullmatch(raw_cat.strip()):
            raise ValueError(f"Invalid manifest category for {rel!r}: {raw_cat!r}")
        category = raw_cat.strip()
        norm_files.append(
            {
                "path": rel,
                "category": category,
                "bytes": raw_sz,
                "sha256": sha,
            }
        )

    return {
        "schema_version": 1,
        "repo": repo,
        "pack_version": pack_version,
        "min_fleet_version": min_fleet_version,
        "updated_utc": updated_utc,
        "files": norm_files,
    }


def _compile_pattern_section(raw_list: Any, section_name: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
    if not isinstance(raw_list, list):
        raise ValueError(f"failure_clusters.json '{section_name}' must be a list.")
    if len(raw_list) > MAX_RULES_PER_SECTION:
        raise ValueError(f"failure_clusters.json '{section_name}' exceeds {MAX_RULES_PER_SECTION} entries.")
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise ValueError(f"failure_clusters.json {section_name}[{idx}] must be an object.")
        raw_cat = item.get("category")
        if not isinstance(raw_cat, str):
            raise ValueError(f"Invalid category in {section_name}[{idx}]: {raw_cat!r}")
        cat = raw_cat.strip()
        if not _CATEGORY_RE.fullmatch(cat):
            raise ValueError(f"Invalid category in {section_name}[{idx}]: {cat!r}")
        pat_str = item.get("pattern")
        flags = item.get("flags", "")
        if not isinstance(flags, str):
            raise ValueError(f"Invalid flags type in {section_name}[{idx}]: {flags!r}")
        compiled.append((cat, validate_safe_regex(pat_str, flags, max_len=MAX_REGEX_LEN)))
    return tuple(compiled)


def validate_failure_clusters_json(data: Any) -> dict[str, tuple[tuple[str, re.Pattern[str]], ...]]:
    """Validate and compile `rules/failure_clusters.json`."""
    if not isinstance(data, dict):
        raise ValueError("rules/failure_clusters.json must be a JSON object.")
    if not _is_exact_schema_v1(data.get("schema_version")):
        raise ValueError(f"Unsupported failure_clusters schema_version: {data.get('schema_version')!r}")
    desc = data.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 1000):
        raise ValueError("failure_clusters.json 'description' must be a string <= 1000 chars.")
    return {
        "failure_patterns": _compile_pattern_section(data.get("failure_patterns"), "failure_patterns"),
        "python_scratch_patterns": _compile_pattern_section(
            data.get("python_scratch_patterns"), "python_scratch_patterns"
        ),
        "lean_scratch_patterns": _compile_pattern_section(data.get("lean_scratch_patterns"), "lean_scratch_patterns"),
    }


def validate_discovery_priors_json(data: Any) -> dict[str, Any]:
    """Validate `rules/discovery_priors.json` and return clamped defaults, priors, and metadata."""
    if not isinstance(data, dict):
        raise ValueError("rules/discovery_priors.json must be a JSON object.")
    if not _is_exact_schema_v1(data.get("schema_version")):
        raise ValueError(f"Unsupported discovery_priors schema_version: {data.get('schema_version')!r}")
    desc = data.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 1000):
        raise ValueError("discovery_priors.json 'description' must be a string <= 1000 chars.")

    defaults_out: dict[str, Any] = {}
    raw_defaults = data.get("defaults")
    if raw_defaults is not None:
        if not isinstance(raw_defaults, dict):
            raise ValueError("discovery_priors.json 'defaults' must be an object.")
        if "max_depth" in raw_defaults:
            md = raw_defaults["max_depth"]
            if isinstance(md, bool) or not isinstance(md, int) or not (1 <= md <= 6):
                raise ValueError(f"discovery_priors.json defaults.max_depth must be int 1..6, got {md!r}.")
            defaults_out["max_depth"] = md
        if "min_solve_rate_sample" in raw_defaults:
            ms = raw_defaults["min_solve_rate_sample"]
            if isinstance(ms, bool) or not isinstance(ms, int) or not (1 <= ms <= 50):
                raise ValueError(f"discovery_priors.json defaults.min_solve_rate_sample must be int 1..50, got {ms!r}.")
            defaults_out["min_solve_rate_sample"] = ms
        if "adjustment_bounds" in raw_defaults:
            ab = raw_defaults["adjustment_bounds"]
            if not isinstance(ab, list) or len(ab) != 2:
                raise ValueError("discovery_priors.json defaults.adjustment_bounds must be a 2-number list.")
            lo_raw, hi_raw = ab[0], ab[1]
            if (
                isinstance(lo_raw, bool)
                or isinstance(hi_raw, bool)
                or not isinstance(lo_raw, (int, float))
                or not isinstance(hi_raw, (int, float))
            ):
                raise ValueError("discovery_priors.json defaults.adjustment_bounds entries must be numbers.")
            lo, hi = float(lo_raw), float(hi_raw)
            if not (math.isfinite(lo) and math.isfinite(hi) and -25.0 <= lo < hi <= 25.0):
                raise ValueError("discovery_priors.json defaults.adjustment_bounds must satisfy -25 <= lo < hi <= 25.")
            defaults_out["adjustment_bounds"] = (lo, hi)

    family_priors: dict[str, float] = {}
    family_metadata: dict[str, dict[str, str]] = {}
    raw_fams = data.get("families")
    if raw_fams is not None:
        if not isinstance(raw_fams, dict):
            raise ValueError("discovery_priors.json 'families' must be an object.")
        for fam_raw, info in raw_fams.items():
            fam = str(fam_raw or "").strip().lower()
            if not _FAMILY_NAME_RE.fullmatch(fam):
                raise ValueError(f"Invalid family name in discovery_priors.json: {fam_raw!r}")
            if not isinstance(info, dict):
                raise ValueError(f"discovery_priors.json families[{fam!r}] must be an object.")
            hint_raw = info.get("priority_hint", 0.0)
            if isinstance(hint_raw, bool) or not isinstance(hint_raw, (int, float)):
                raise ValueError(f"Invalid priority_hint for family {fam!r}: {hint_raw!r}")
            hv = float(hint_raw)
            if not math.isfinite(hv):
                raise ValueError(f"Non-finite priority_hint for family {fam!r}.")
            family_priors[fam] = round(max(-6.0, min(6.0, hv)), 2)
            meta: dict[str, str] = {}
            lbl = info.get("label")
            if lbl is not None:
                if not isinstance(lbl, str) or len(lbl) > 120:
                    raise ValueError(f"Invalid label for family {fam!r}.")
                meta["label"] = lbl
            notes = info.get("notes")
            if notes is not None:
                if not isinstance(notes, str) or len(notes) > 1000:
                    raise ValueError(f"Invalid notes for family {fam!r}.")
                meta["notes"] = notes
            if meta:
                family_metadata[fam] = meta

    return {
        "defaults": defaults_out,
        "family_priors": family_priors,
        "family_metadata": family_metadata,
    }


def _validate_st_incident(item: Any, *, idx: int, inc_idx: int) -> dict[str, str]:
    ctx = f"entries[{idx}].incidents[{inc_idx}]"
    if not isinstance(item, dict):
        raise ValueError(f"{ctx} must be an object.")
    extra = sorted(set(item.keys()) - _ST_INCIDENT_KEYS)
    if extra:
        raise ValueError(f"{ctx} contains unexpected field(s): {extra}")
    source = item.get("source")
    if source != "api_refusal":
        raise ValueError(f"{ctx}.source must be 'api_refusal', got {source!r}.")
    worker = item.get("worker")
    if not isinstance(worker, str) or not worker.strip() or _CONTROL_CHAR_RE.search(worker) or len(worker) > MAX_ID_FIELD_LEN:
        raise ValueError(f"{ctx}.worker must be a non-empty string <= {MAX_ID_FIELD_LEN} chars.")
    session_id = item.get("session_id")
    if (
        not isinstance(session_id, str)
        or not session_id.strip()
        or _CONTROL_CHAR_RE.search(session_id)
        or len(session_id) > MAX_ID_FIELD_LEN
    ):
        raise ValueError(f"{ctx}.session_id must be a non-empty string <= {MAX_ID_FIELD_LEN} chars.")
    utc_str = _parse_strict_iso_utc(item.get("utc"), f"{ctx}.utc")
    return {
        "worker": worker.strip(),
        "session_id": session_id.strip(),
        "utc": utc_str,
        "source": "api_refusal",
    }


def validate_pack_safety_triggers_json(
    data: Any,
    *,
    allow_incidents: bool = True,
) -> dict[str, Any]:
    """Validate a Cargo Pack `rules/safety_triggers.json` object.

    Metadata-only entries carry `incident_count >= 2` with no `worker`/`session_id`.
    When `allow_incidents=True` (for reading existing legacy packs), entries may
    alternatively carry a validated `incidents` list, never both fields at once.
    """
    if not isinstance(data, dict):
        raise ValueError("rules/safety_triggers.json must be a JSON object.")
    if not _is_exact_schema_v1(data.get("schema_version")):
        raise ValueError(f"Unsupported safety_triggers schema_version: {data.get('schema_version')!r}")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError("rules/safety_triggers.json 'entries' must be a list.")
    if len(raw_entries) > MAX_SAFETY_TRIGGER_ENTRIES:
        raise ValueError(f"rules/safety_triggers.json exceeds {MAX_SAFETY_TRIGGER_ENTRIES} entries.")

    norm_entries: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            raise ValueError(f"safety_triggers.json entries[{idx}] must be an object.")
        has_count = "incident_count" in entry
        has_incidents = "incidents" in entry
        if not allow_incidents:
            if has_incidents or "worker" in entry or "session_id" in entry:
                raise ValueError("safety_trigger pack intake rejects caller-supplied incidents/worker/session_id fields.")
            extra = sorted(set(entry.keys()) - _ST_META_KEYS)
            if extra:
                raise ValueError(f"Unexpected safety_trigger metadata field(s): {extra}")
            if not has_count:
                raise ValueError(f"entries[{idx}] must provide integer 'incident_count' >= 2.")
        else:
            allowed_keys = _ST_META_KEYS | _ST_LEGACY_ENTRY_KEYS
            extra = sorted(set(entry.keys()) - allowed_keys)
            if extra:
                raise ValueError(f"Unexpected safety_trigger field(s): {extra}")
            if has_count == has_incidents:
                raise ValueError(f"entries[{idx}] must provide either 'incident_count' or 'incidents', not both or neither.")

        target_id = validate_problem_id(entry.get("target_id"))
        raw_scope = entry.get("scope")
        if not isinstance(raw_scope, str) or raw_scope.strip() not in _VALID_ST_SCOPES:
            raise ValueError(f"Invalid scope for entries[{idx}]: {raw_scope!r}")
        scope = raw_scope.strip()
        raw_harness = entry.get("harness")
        if (
            not isinstance(raw_harness, str)
            or _CONTROL_CHAR_RE.search(raw_harness)
            or "*" in raw_harness
            or not _HARNESS_RE.fullmatch(raw_harness.strip())
        ):
            raise ValueError(f"Invalid harness for entries[{idx}]: {raw_harness!r}")
        harness = raw_harness.strip()
        raw_model = entry.get("model")
        if (
            not isinstance(raw_model, str)
            or _CONTROL_CHAR_RE.search(raw_model)
            or not raw_model.strip()
            or len(raw_model.strip()) > MAX_MODEL_LEN
            or "*" in raw_model
            or re.search(r"\s", raw_model.strip())
        ):
            raise ValueError(f"Invalid model for entries[{idx}]: {raw_model!r}")
        model = raw_model.strip()
        raw_tt = entry.get("trigger_type")
        if (
            not isinstance(raw_tt, str)
            or _CONTROL_CHAR_RE.search(raw_tt)
            or not _TRIGGER_TYPE_RE.fullmatch(raw_tt.strip())
        ):
            raise ValueError(f"Invalid trigger_type for entries[{idx}]: {raw_tt!r}")
        trigger_type = raw_tt.strip()
        updated_utc = _parse_strict_iso_utc(entry.get("updated_utc"), f"entries[{idx}].updated_utc")
        raw_ttl = entry.get("ttl_days")
        if model.lower() == "default":
            if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or not (1 <= raw_ttl <= MAX_DEFAULT_MODEL_TTL_DAYS):
                raise ValueError(
                    f"ttl_days for 'default' model must be int 1..{MAX_DEFAULT_MODEL_TTL_DAYS}, got {raw_ttl!r}."
                )
            ttl_days: int | None = raw_ttl
        else:
            if raw_ttl is None:
                ttl_days = None
            elif isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or not (1 <= raw_ttl <= MAX_PINNED_MODEL_TTL_DAYS):
                raise ValueError(
                    f"ttl_days for pinned model must be null or int 1..{MAX_PINNED_MODEL_TTL_DAYS}, got {raw_ttl!r}."
                )
            else:
                ttl_days = raw_ttl

        out_entry: dict[str, Any] = {
            "target_id": target_id,
            "scope": scope,
            "harness": harness,
            "model": model,
            "trigger_type": trigger_type,
            "updated_utc": updated_utc,
            "ttl_days": ttl_days,
        }
        if has_count:
            cnt = entry.get("incident_count")
            if isinstance(cnt, bool) or not isinstance(cnt, int) or not (2 <= cnt <= MAX_SAFETY_TRIGGER_INCIDENT_COUNT):
                raise ValueError(
                    f"entries[{idx}].incident_count must be int 2..{MAX_SAFETY_TRIGGER_INCIDENT_COUNT}, got {cnt!r}."
                )
            out_entry["incident_count"] = cnt
        else:
            raw_incs = entry.get("incidents")
            if not isinstance(raw_incs, list) or not raw_incs:
                raise ValueError(f"entries[{idx}].incidents must be a non-empty list.")
            if len(raw_incs) > MAX_SAFETY_TRIGGER_INCIDENTS:
                raise ValueError(f"entries[{idx}].incidents exceeds {MAX_SAFETY_TRIGGER_INCIDENTS} items.")
            out_entry["incidents"] = [
                _validate_st_incident(inc, idx=idx, inc_idx=inc_idx)
                for inc_idx, inc in enumerate(raw_incs)
            ]
        norm_entries.append(out_entry)

    return {"schema_version": 1, "entries": norm_entries}


def _read_json_regular(path: Path) -> dict[str, Any] | None:
    if is_link_or_junction(path) or not path.is_file():
        return None
    try:
        st = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_json_constant)
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def resolve_latest_pack_ref(fetcher: FetcherFn | None = None) -> str:
    """Resolve the latest published release tag (or highest semver `v*` tag) on `PACK_REPO`."""
    fetch = fetcher or _default_fetch_bytes
    rel_url = f"https://api.github.com/repos/{PACK_REPO}/releases/latest"
    try:
        raw = fetch(rel_url, MAX_MANIFEST_BYTES)
        parsed = json.loads(raw.decode("utf-8"), parse_constant=reject_json_constant)
        if isinstance(parsed, dict):
            tag = str(parsed.get("tag_name") or "").strip()
            if tag:
                return validate_pack_ref(tag)
    except _HttpFetchError as exc:
        if exc.status != 404:
            raise
    except (UnicodeDecodeError, ValueError):
        pass

    best: tuple[tuple[int, int, int], str] | None = None
    for page in range(1, _TAG_LIST_MAX_PAGES + 1):
        tags_url = f"https://api.github.com/repos/{PACK_REPO}/tags?per_page={_TAG_LIST_PER_PAGE}&page={page}"
        raw_tags = fetch(tags_url, MAX_MANIFEST_BYTES)
        tags_data = json.loads(raw_tags.decode("utf-8"), parse_constant=reject_json_constant)
        if not isinstance(tags_data, list):
            raise ValueError("Could not parse Cargo Pack tags from GitHub.")
        for entry in tags_data:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            m_tag = _STRICT_TAG_RE.fullmatch(name)
            if m_tag is None:
                continue
            try:
                validate_pack_ref(name)
            except ValueError:
                continue
            sv = (int(m_tag.group(1)), int(m_tag.group(2)), int(m_tag.group(3)))
            if best is None or sv > best[0]:
                best = (sv, name)
        if len(tags_data) < _TAG_LIST_PER_PAGE:
            break
    if best is None:
        raise ValueError(f"No release or semver tag found on {PACK_REPO}.")
    return best[1]


def _resolve_bundled_pack_root() -> Path | None:
    candidates: list[Path] = []
    try:
        from .setup_init import _resolve_bundled_asset_root

        root = _resolve_bundled_asset_root()
        if root is not None:
            candidates.append(root)
    except Exception:
        pass
    candidates.append(Path(__file__).resolve().parent.parent)
    for cand in candidates:
        if not is_link_or_junction(cand) and cand.is_dir():
            return cand
    return None


def load_bundled_pack_pin() -> dict[str, Any]:
    """Fail-soft loader for the bundled `pack_pin.json` snapshot manifest."""
    candidates: list[Path] = []
    try:
        from .setup_init import _resolve_bundled_asset_root

        root = _resolve_bundled_asset_root()
        if root is not None:
            candidates.append(root / PACK_PIN_FILE)
    except Exception:
        pass
    candidates.append(Path(__file__).resolve().parent.parent / PACK_PIN_FILE)
    for cand in candidates:
        data = _read_json_regular(cand)
        if data and _is_exact_schema_v1(data.get("schema_version")) and data.get("repo") == PACK_REPO:
            return data
    return {}


def _doc_matches_sha(path: Path, expected_sha: str) -> bool:
    if not expected_sha or is_link_or_junction(path) or not path.is_file():
        return False
    try:
        return lf_sha256(path.read_bytes()) == expected_sha.lower()
    except OSError:
        return False


def get_cargo_pack_status(workspace_root: Path | None) -> dict[str, Any]:
    """Return merged Cargo Pack status from workspace `pack/state.json` or bundled `pack_pin.json`."""
    pin = load_bundled_pack_pin()
    if workspace_root is not None:
        ws = Path(workspace_root)
        pack_dir = ws / PACK_DIR_NAME
        if not is_link_or_junction(ws) and not is_link_or_junction(pack_dir):
            state = _read_json_regular(pack_dir / PACK_STATE_FILE)
            if state and _is_exact_schema_v1(state.get("schema_version")) and state.get("repo") == PACK_REPO:
                docs_info = state.get("applied_docs") if isinstance(state.get("applied_docs"), dict) else {}
                has_custom = any(
                    isinstance(v, dict) and v.get("status") == "kept_customized"
                    for v in docs_info.values()
                )
                migrated_docs = sorted(
                    k
                    for k, v in docs_info.items()
                    if isinstance(v, dict) and v.get("status") == "updated_migrated"
                )
                local_addenda = {
                    rel: (not is_link_or_junction(ws / rel) and (ws / rel).is_file())
                    for rel in LOCAL_ADDENDUM_MAP.values()
                }
                return {
                    "ok": True,
                    "repo": PACK_REPO,
                    "source": "synced",
                    "pack_version": str(state.get("pack_version") or "").strip().lstrip("v"),
                    "ref": str(state.get("ref") or "").strip(),
                    "synced_utc": str(state.get("synced_utc") or "").strip(),
                    "manifest_sha256": str(state.get("manifest_sha256") or "").strip(),
                    "files_verified": int(state.get("files_verified") or 0),
                    "rules_loaded": list(state.get("rules_loaded") or []),
                    "docs": docs_info,
                    "has_customized_docs": has_custom,
                    "migrated_docs": migrated_docs,
                    "local_addenda": local_addenda,
                    "bundled_version": str(pin.get("pack_version") or "").strip().lstrip("v"),
                    "fleet_version": __version__,
                }

    return {
        "ok": True,
        "repo": PACK_REPO,
        "source": "bundled" if pin else "builtin",
        "pack_version": str(pin.get("pack_version") or "").strip().lstrip("v"),
        "ref": str(pin.get("ref") or "").strip(),
        "synced_utc": "",
        "manifest_sha256": str(pin.get("manifest_sha256") or "").strip(),
        "files_verified": len(pin.get("files") or {}) if isinstance(pin.get("files"), dict) else 0,
        "rules_loaded": [],
        "docs": {},
        "has_customized_docs": False,
        "migrated_docs": [],
        "local_addenda": {},
        "bundled_version": str(pin.get("pack_version") or "").strip().lstrip("v"),
        "fleet_version": __version__,
    }


def check_cargo_pack_update(
    workspace_root: Path | None,
    *,
    ref: str = "",
    fetcher: FetcherFn | None = None,
) -> dict[str, Any]:
    """Check `ordinarybob/lefttosolve-fleet-pack` for a newer compatible pack without writing files."""
    fetch = fetcher or _default_fetch_bytes
    status = get_cargo_pack_status(workspace_root)
    resolved_ref = validate_pack_ref(ref) if str(ref or "").strip() else resolve_latest_pack_ref(fetcher=fetch)
    manifest_url = f"https://raw.githubusercontent.com/{PACK_REPO}/{resolved_ref}/{PACK_MANIFEST_FILE}"
    raw_manifest = fetch(manifest_url, MAX_MANIFEST_BYTES)
    if b"\x00" in raw_manifest:
        raise ValueError("Cargo Pack manifest contains NUL bytes.")
    manifest_obj = json.loads(raw_manifest.decode("utf-8"), parse_constant=reject_json_constant)
    manifest = validate_pack_manifest(manifest_obj)
    _check_manifest_version_matches_ref(manifest["pack_version"], resolved_ref)

    fleet_sv = parse_semver_tuple(__version__)
    min_sv = parse_semver_tuple(manifest["min_fleet_version"])
    compatible = fleet_sv >= min_sv

    inst_ver = status.get("pack_version") or ""
    latest_ver = manifest["pack_version"]
    if not inst_ver:
        update_available = True
    else:
        try:
            update_available = parse_semver_tuple(latest_ver) > parse_semver_tuple(inst_ver)
        except ValueError:
            update_available = latest_ver != inst_ver

    return {
        "ok": True,
        "repo": PACK_REPO,
        "installed_version": inst_ver,
        "installed_source": status.get("source", "builtin"),
        "installed_ref": status.get("ref", ""),
        "latest_version": latest_ver,
        "latest_ref": resolved_ref,
        "min_fleet_version": manifest["min_fleet_version"],
        "fleet_version": __version__,
        "compatible": compatible,
        "update_available": bool(update_available and compatible),
        "files_count": len(manifest["files"]),
        "updated_utc": manifest["updated_utc"],
    }


def verify_pack_bundle(
    manifest_raw: bytes,
    file_reader: Callable[[str, int], bytes],
    *,
    ref: str = "",
    check_fleet_compat: bool = True,
    fleet_version: str | None = None,
) -> dict[str, Any]:
    """Verify a Cargo Pack manifest, hashes, rule schemas, and security scans in memory."""
    from .deliver_cargo import json_loads_strict_unique, scan_json_strings_security, scan_text_security

    if len(manifest_raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"Cargo Pack manifest exceeds {MAX_MANIFEST_BYTES} byte limit.")
    if b"\x00" in manifest_raw:
        raise ValueError("Cargo Pack manifest contains NUL bytes.")
    manifest_obj = json_loads_strict_unique(manifest_raw.decode("utf-8"))
    manifest = validate_pack_manifest(manifest_obj)
    resolved_ref = validate_pack_ref(ref) if str(ref or "").strip() else f"v{manifest['pack_version']}"
    _check_manifest_version_matches_ref(manifest["pack_version"], resolved_ref)
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()

    if check_fleet_compat:
        effective_fleet_ver = (
            __version__ if fleet_version is None else str(fleet_version).strip().lstrip("v")
        )
        fleet_sv = parse_semver_tuple(effective_fleet_ver)
        min_sv = parse_semver_tuple(manifest["min_fleet_version"])
        if fleet_sv < min_sv:
            return {
                "ok": False,
                "error": (
                    f"Cargo Pack v{manifest['pack_version']} requires LeftToSolve Fleet >= v{manifest['min_fleet_version']} "
                    f"(installed: v{effective_fleet_ver})."
                ),
                "incompatible": True,
                "pack_version": manifest["pack_version"],
                "min_fleet_version": manifest["min_fleet_version"],
            }

    verified_files: dict[str, bytes] = {}
    rules_loaded: list[str] = []

    for entry in manifest["files"]:
        rel = entry["path"]
        exp_bytes = entry["bytes"]
        exp_sha = entry["sha256"]
        raw = file_reader(rel, MAX_FILE_BYTES)
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"File {rel} exceeds {MAX_FILE_BYTES} byte limit.")
        if len(raw) != exp_bytes:
            raise ValueError(f"Byte-size mismatch for {rel}: expected {exp_bytes}, got {len(raw)}.")
        got_sha = hashlib.sha256(raw).hexdigest()
        if got_sha != exp_sha:
            raise ValueError(f"SHA-256 mismatch for {rel}.")
        if b"\x00" in raw:
            raise ValueError(f"File {rel} contains NUL bytes.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"File {rel} is not valid UTF-8.") from exc

        if rel.endswith(".json"):
            try:
                parsed = json_loads_strict_unique(text)
            except ValueError as exc:
                raise ValueError(f"Invalid JSON in {rel}: {exc}") from exc
            if rel == "rules/failure_clusters.json":
                validate_failure_clusters_json(parsed)
                rules_loaded.append("failure_clusters")
            elif rel == "rules/discovery_priors.json":
                validate_discovery_priors_json(parsed)
                rules_loaded.append("discovery_priors")
            elif rel == "rules/safety_triggers.json":
                validate_pack_safety_triggers_json(parsed, allow_incidents=True)
                rules_loaded.append("safety_triggers")
            raw_scan = scan_text_security(
                text,
                label=rel,
                allow_lean_shortcut_terms=(rel == "rules/failure_clusters.json"),
            )
            if not raw_scan.get("passed"):
                first = (raw_scan.get("findings") or [{}])[0]
                rule_name = str(first.get("rule") or "security_check")
                line_no = int(first.get("line") or 0)
                return {
                    "ok": False,
                    "blocked_by_security": True,
                    "error": f"Security scan blocked {rel} at line {line_no} ({rule_name}). No files were modified.",
                    "findings": raw_scan.get("findings") or [],
                }
            scan = scan_json_strings_security(
                parsed,
                label=rel,
                allow_failure_cluster_patterns=(rel == "rules/failure_clusters.json"),
            )
        else:
            scan = scan_text_security(
                text,
                label=rel,
                allow_lean_shortcut_terms=False,
            )

        if not scan.get("passed"):
            first = (scan.get("findings") or [{}])[0]
            rule_name = str(first.get("rule") or "security_check")
            line_no = int(first.get("line") or 0)
            return {
                "ok": False,
                "blocked_by_security": True,
                "error": f"Security scan blocked {rel} at line {line_no} ({rule_name}). No files were modified.",
                "findings": scan.get("findings") or [],
            }

        verified_files[rel] = raw

    return {
        "ok": True,
        "repo": PACK_REPO,
        "ref": resolved_ref,
        "manifest": manifest,
        "manifest_raw": manifest_raw,
        "manifest_sha256": manifest_sha,
        "files": verified_files,
        "rules_loaded": rules_loaded,
    }


def download_and_verify_cargo_pack(
    *,
    ref: str = "",
    fetcher: FetcherFn | None = None,
    fleet_version: str | None = None,
) -> dict[str, Any]:
    """Download, hash-verify, schema-validate, and security-scan a Cargo Pack entirely in memory."""
    fetch = fetcher or _default_fetch_bytes
    resolved_ref = validate_pack_ref(ref) if str(ref or "").strip() else resolve_latest_pack_ref(fetcher=fetch)
    manifest_url = f"https://raw.githubusercontent.com/{PACK_REPO}/{resolved_ref}/{PACK_MANIFEST_FILE}"
    raw_manifest = fetch(manifest_url, MAX_MANIFEST_BYTES)

    def _read_remote(rel: str, limit: int) -> bytes:
        return fetch(f"https://raw.githubusercontent.com/{PACK_REPO}/{resolved_ref}/{rel}", limit)

    return verify_pack_bundle(
        raw_manifest,
        _read_remote,
        ref=resolved_ref,
        check_fleet_compat=True,
        fleet_version=fleet_version,
    )


def _baseline_doc_hashes(ws_root: Path, doc_rel: str, prev_state: dict[str, Any]) -> set[str]:
    hashes: set[str] = set()
    # 1) Previous synced pack state
    prev_docs = prev_state.get("applied_docs") if isinstance(prev_state.get("applied_docs"), dict) else {}
    prev_entry = prev_docs.get(doc_rel)
    if isinstance(prev_entry, dict) and prev_entry.get("sha256"):
        hashes.add(str(prev_entry["sha256"]).lower())
    # 2) Previous synced pack file on disk
    pack_rel = DOC_TO_PACK_MAP.get(doc_rel)
    if pack_rel:
        prev_pack_file = ws_root / PACK_DIR_NAME / pack_rel
        if not is_link_or_junction(prev_pack_file) and prev_pack_file.is_file():
            try:
                hashes.add(lf_sha256(prev_pack_file.read_bytes()))
            except OSError:
                pass
    # 3) Workspace asset_manifest.json hash
    am = _read_json_regular(ws_root / _ASSET_MANIFEST_REL)
    if am and isinstance(am.get("files"), dict):
        am_sha = am["files"].get(doc_rel)
        if isinstance(am_sha, str) and am_sha:
            hashes.add(am_sha.lower())
    # 4) Bundled asset copy shipped with this Fleet install
    try:
        from .setup_init import _resolve_bundled_asset_root

        b_root = _resolve_bundled_asset_root()
        if b_root is not None:
            bf = b_root / doc_rel
            if not is_link_or_junction(bf) and bf.is_file():
                hashes.add(lf_sha256(bf.read_bytes()))
    except Exception:
        pass
    return hashes


def ensure_local_doc_addenda(workspace_root: Path) -> list[str]:
    """Create starter local addendum docs if missing (never overwrites existing files)."""
    ws = Path(workspace_root)
    if is_link_or_junction(ws):
        return []
    created: list[str] = []
    for local_rel, header in LOCAL_ADDENDUM_HEADERS.items():
        dst = ws / local_rel
        try:
            _check_no_link_path(dst, ws, f"local addendum {local_rel}")
        except ValueError:
            continue
        if dst.exists():
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(dst, header)
        created.append(local_rel)
    return created


def _baseline_doc_texts(ws_root: Path, doc_rel: str) -> list[str]:
    texts: list[str] = []
    pack_rel = DOC_TO_PACK_MAP.get(doc_rel)
    if pack_rel:
        prev_pack_file = ws_root / PACK_DIR_NAME / pack_rel
        if not is_link_or_junction(prev_pack_file) and prev_pack_file.is_file():
            try:
                texts.append(prev_pack_file.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    try:
        from .setup_init import _resolve_bundled_asset_root

        b_root = _resolve_bundled_asset_root()
        if b_root is not None:
            bf = b_root / doc_rel
            if not is_link_or_junction(bf) and bf.is_file():
                texts.append(bf.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        pass
    return texts


def _extract_custom_markdown_sections(
    cur_text: str,
    baseline_texts: list[str],
    new_text: str,
) -> list[tuple[str, str]]:
    """Extract only locally added/modified sections absent from known pack baselines."""
    from .deliver_cargo import _norm_ws, _split_markdown_sections

    if not baseline_texts:
        return []
    known_bodies = {
        _norm_ws(body)
        for txt in (*baseline_texts, new_text)
        if txt
        for _, body in _split_markdown_sections(txt, include_preamble=True)
    }
    known_headers = {_norm_ws(h) for h in LOCAL_ADDENDUM_HEADERS.values()}
    cur_sections = _split_markdown_sections(cur_text, include_preamble=True)
    if cur_sections:
        out: list[tuple[str, str]] = []
        for heading, body in cur_sections:
            norm_b = _norm_ws(body)
            if not norm_b or norm_b in known_bodies or norm_b in known_headers:
                continue
            if heading == "Preamble":
                lines = body.replace("\r\n", "\n").replace("\r", "\n").splitlines()
                if lines and lines[0].lstrip().startswith("# "):
                    lines = lines[1:]
                inner = "\n".join(lines).strip()
                if not inner or _norm_ws(inner) in known_bodies:
                    continue
                out.append(("Migrated Local Notes", f"## Migrated Local Notes\n\n{inner}"))
                continue
            out.append((heading, body))
        return out
    norm_cur = _norm_ws(cur_text)
    known_whole = {_norm_ws(t) for t in (*baseline_texts, new_text) if t}
    if not norm_cur or norm_cur in known_whole:
        return []
    lines = cur_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    if lines and lines[0].lstrip().startswith("# "):
        lines = lines[1:]
    body_without_h1 = "\n".join(lines).strip()
    if not body_without_h1:
        return []
    return [("Migrated Local Notes", f"## Migrated Local Notes\n\n{body_without_h1}")]


def _append_sections_to_local_addendum(
    ws: Path,
    local_rel: str,
    sections: list[tuple[str, str]],
) -> int:
    """Append deduplicated custom Markdown sections into `local_rel` atomically."""
    if not sections:
        return 0
    from .deliver_cargo import _norm_ws, _split_markdown_sections

    dst = ws / local_rel
    _check_no_link_path(dst, ws, f"local addendum {local_rel}")
    if dst.exists() and not dst.is_file():
        return 0
    existing = ""
    if dst.is_file():
        existing = dst.read_text(encoding="utf-8", errors="replace")
    if not existing.strip():
        existing = LOCAL_ADDENDUM_HEADERS.get(local_rel, "# Local Workspace Notes\n")
    existing_bodies = {_norm_ws(body) for _, body in _split_markdown_sections(existing)}
    to_add: list[str] = []
    for _heading, body in sections:
        norm_b = _norm_ws(body)
        if not norm_b or norm_b in existing_bodies:
            continue
        existing_bodies.add(norm_b)
        to_add.append(body.strip())
    if not to_add:
        return 0
    merged = existing.rstrip() + "\n\n" + "\n\n".join(to_add) + "\n"
    dst.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(dst, merged)
    return len(to_add)


def _remove_stale_pack_files(pack_dir: Path, ws: Path, expected_rels: set[str]) -> list[str]:
    """Delete previously synced files under managed pack subdirs omitted from the new manifest."""
    removed: list[str] = []
    try:
        pack_res = pack_dir.resolve()
    except OSError:
        return removed
    for pref in ALLOWED_PACK_PREFIXES:
        subdir = pack_dir / pref.rstrip("/")
        if is_link_or_junction(subdir) or not subdir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(subdir, followlinks=False):
            cur = Path(dirpath)
            if is_link_or_junction(cur):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in sorted(dirnames) if not is_link_or_junction(cur / d)]
            for fname in sorted(filenames):
                fp = cur / fname
                if is_link_or_junction(fp):
                    continue
                try:
                    fp.resolve().relative_to(pack_res)
                    rel = fp.relative_to(pack_dir).as_posix()
                    st = fp.lstat()
                except (OSError, ValueError):
                    continue
                if rel in expected_rels or not stat.S_ISREG(st.st_mode):
                    continue
                try:
                    fp.unlink()
                    removed.append(rel)
                except OSError:
                    continue
    return removed


def apply_verified_cargo_pack(
    workspace_root: Path,
    verified_bundle: dict[str, Any],
    *,
    force_docs: bool = False,
) -> dict[str, Any]:
    """Atomically apply an already-verified in-memory pack bundle into `workspace_root`.

    Serialized across processes with `<workspace>/pack/.sync.lock`. Managed baseline
    docs are updated so repaired or retracted Cargo Pack entries claw back automatically.
    When `force_docs=False`, locally edited sections are migrated into the companion
    local addendum (`docs/LOCAL_*.md`) when a matching prior baseline exists, or saved
    to a non-served `.pre-migration.bak` backup when no prior baseline exists.
    """
    if not verified_bundle.get("ok"):
        return verified_bundle
    ws = Path(workspace_root)
    if is_link_or_junction(ws):
        raise ValueError(f"Refusing to sync Cargo Pack into symlink/junction workspace: {ws}")
    ws.mkdir(parents=True, exist_ok=True)
    pack_dir = ws / PACK_DIR_NAME
    docs_dir = ws / "docs"
    _check_no_link_path(pack_dir, ws, "pack directory")
    _check_no_link_path(docs_dir, ws, "docs directory")
    pack_dir.mkdir(parents=True, exist_ok=True)
    lock_path = pack_dir / PACK_SYNC_LOCK_NAME
    _check_no_link_path(lock_path, ws, "pack sync lock")

    with file_lock(lock_path, timeout_sec=15.0) as acquired:
        if not acquired:
            raise RuntimeError("Timed out waiting for Cargo Pack sync lock.")

        manifest = verified_bundle["manifest"]
        manifest_raw: bytes = verified_bundle["manifest_raw"]
        files: dict[str, bytes] = verified_bundle["files"]
        prev_state = _read_json_regular(pack_dir / PACK_STATE_FILE) or {}

        # Plan doc updates and migration before touching any file so prior baselines stay intact.
        doc_plans: dict[str, dict[str, Any]] = {}
        for pack_rel, doc_rel in DOC_APPLY_MAP.items():
            if pack_rel not in files:
                continue
            new_bytes = files[pack_rel]
            new_sha = lf_sha256(new_bytes)
            dst = ws / doc_rel
            _check_no_link_path(dst, ws, f"doc {doc_rel}")
            if not dst.exists():
                doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": [], "backup_raw": None}
                continue
            if not dst.is_file():
                doc_plans[doc_rel] = {"status": "kept_customized", "sha": "", "payload": None, "migrate": [], "backup_raw": None}
                continue
            cur_bytes = dst.read_bytes()
            if not cur_bytes:
                doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": [], "backup_raw": None}
                continue
            cur_sha = lf_sha256(cur_bytes)
            if cur_sha == new_sha:
                doc_plans[doc_rel] = {"status": "unchanged", "sha": new_sha, "payload": None, "migrate": [], "backup_raw": None}
                continue
            allowed_bases = _baseline_doc_hashes(ws, doc_rel, prev_state)
            if force_docs or cur_sha in allowed_bases:
                doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": [], "backup_raw": None}
                continue
            baseline_texts = _baseline_doc_texts(ws, doc_rel)
            if not baseline_texts:
                doc_plans[doc_rel] = {
                    "status": "updated_backed_up",
                    "sha": new_sha,
                    "payload": new_bytes,
                    "migrate": [],
                    "backup_raw": cur_bytes,
                }
                continue
            cur_text = cur_bytes.decode("utf-8", errors="replace")
            new_text = new_bytes.decode("utf-8", errors="replace")
            custom_sections = _extract_custom_markdown_sections(cur_text, baseline_texts, new_text)
            doc_plans[doc_rel] = {
                "status": "updated_migrated" if custom_sections else "updated",
                "sha": new_sha,
                "payload": new_bytes,
                "migrate": custom_sections,
                "backup_raw": None,
            }

        # Check all destination paths before writing anything.
        for rel in files:
            _check_no_link_path(pack_dir / rel, ws, f"pack file {rel}")
        manifest_path = pack_dir / PACK_MANIFEST_FILE
        state_path = pack_dir / PACK_STATE_FILE
        _check_no_link_path(manifest_path, ws, "pack manifest")
        _check_no_link_path(state_path, ws, "pack state")

        backups: dict[Path, bytes | None] = {}

        def _snapshot(p: Path) -> None:
            if p in backups:
                return
            if p.exists() and p.is_file() and not is_link_or_junction(p):
                backups[p] = p.read_bytes()
            elif not p.exists():
                backups[p] = None

        try:
            # Stage addenda, backups, and managed docs BEFORE replacing pack files.
            for local_rel in LOCAL_ADDENDUM_MAP.values():
                _snapshot(ws / local_rel)
            ensure_local_doc_addenda(ws)

            applied_docs: dict[str, dict[str, Any]] = {}
            migrated_docs: list[str] = []
            for doc_rel, plan in doc_plans.items():
                status_lbl = str(plan["status"])
                sha_val = str(plan["sha"])
                payload = plan["payload"]
                sections = plan["migrate"]
                backup_raw = plan["backup_raw"]
                pack_rel = DOC_TO_PACK_MAP[doc_rel]
                new_pack_sha = lf_sha256(files[pack_rel])
                info: dict[str, Any] = {"status": status_lbl, "sha256": sha_val or new_pack_sha}
                if backup_raw is not None:
                    bak_path = ws / (doc_rel.rsplit(".", 1)[0] + ".pre-migration.bak")
                    _check_no_link_path(bak_path, ws, f"backup {bak_path.name}")
                    _snapshot(bak_path)
                    bak_path.parent.mkdir(parents=True, exist_ok=True)
                    atomic_write_bytes(bak_path, backup_raw)
                    info["backup_path"] = bak_path.relative_to(ws).as_posix()
                if sections:
                    local_rel = LOCAL_ADDENDUM_MAP.get(doc_rel, "")
                    if local_rel:
                        _snapshot(ws / local_rel)
                        added_count = _append_sections_to_local_addendum(ws, local_rel, sections)
                        info["migrated_to"] = local_rel
                        info["migrated_sections"] = added_count
                        if added_count > 0:
                            migrated_docs.append(doc_rel)
                        else:
                            info["status"] = "updated"
                if payload is not None:
                    dst = ws / doc_rel
                    _snapshot(dst)
                    atomic_write_bytes(dst, payload)
                if status_lbl == "kept_customized":
                    info["pack_sha256"] = new_pack_sha
                applied_docs[doc_rel] = info

            # Now replace pack files, manifest, and state.json last.
            for rel, raw in files.items():
                target = pack_dir / rel
                _snapshot(target)
                atomic_write_bytes(target, raw)

            _snapshot(manifest_path)
            atomic_write_bytes(manifest_path, manifest_raw)

            synced_utc = _utc_now_iso()
            state_payload: dict[str, Any] = {
                "schema_version": 1,
                "repo": PACK_REPO,
                "pack_version": manifest["pack_version"],
                "ref": verified_bundle["ref"],
                "synced_utc": synced_utc,
                "manifest_sha256": verified_bundle["manifest_sha256"],
                "files_verified": len(files),
                "rules_loaded": list(verified_bundle["rules_loaded"]),
                "applied_docs": applied_docs,
            }
            _snapshot(state_path)
            atomic_write_text(state_path, json.dumps(state_payload, indent=2, sort_keys=True) + "\n")
        except Exception:
            for p, prev_bytes in reversed(list(backups.items())):
                try:
                    if prev_bytes is None:
                        if p.exists() and p.is_file():
                            p.unlink()
                    else:
                        atomic_write_bytes(p, prev_bytes)
                except OSError:
                    pass
            raise

        removed_stale = _remove_stale_pack_files(pack_dir, ws, set(files.keys()))

        with _RULES_CACHE_LOCK:
            _FAILURE_RULES_CACHE.pop(str((pack_dir / "rules" / "failure_clusters.json").resolve()), None)
            _PRIORS_CACHE.pop(str((pack_dir / "rules" / "discovery_priors.json").resolve()), None)
            _SAFETY_TRIGGERS_CACHE.pop(str((pack_dir / "rules" / "safety_triggers.json").resolve()), None)

        has_custom = any(v.get("status") == "kept_customized" for v in applied_docs.values())
        return {
            "ok": True,
            "repo": PACK_REPO,
            "source": "synced",
            "pack_version": manifest["pack_version"],
            "ref": verified_bundle["ref"],
            "synced_utc": synced_utc,
            "manifest_sha256": verified_bundle["manifest_sha256"],
            "files_verified": len(files),
            "rules_loaded": list(verified_bundle["rules_loaded"]),
            "applied_docs": applied_docs,
            "docs": applied_docs,
            "has_customized_docs": has_custom,
            "migrated_docs": sorted(migrated_docs),
            "removed_stale_files": removed_stale,
        }


def load_cargo_pack(
    workspace_root: Path,
    *,
    ref: str = "",
    force_docs: bool = False,
    fetcher: FetcherFn | None = None,
) -> dict[str, Any]:
    """Download, verify, security-scan, and atomically apply a Cargo Pack into `workspace_root`."""
    ws = Path(workspace_root)
    if is_link_or_junction(ws):
        raise ValueError(f"Refusing to sync Cargo Pack into symlink/junction workspace: {ws}")
    verified = download_and_verify_cargo_pack(ref=ref, fetcher=fetcher)
    if not verified.get("ok"):
        return verified
    return apply_verified_cargo_pack(ws, verified, force_docs=force_docs)


def is_cargo_pack_managed_doc(workspace_root: Path, rel_key: str, current_sha: str) -> bool:
    """Return True if `rel_key` matches a synced Cargo Pack document hash."""
    if rel_key not in DOC_TO_PACK_MAP or not current_sha:
        return False
    ws = Path(workspace_root)
    pack_dir = ws / PACK_DIR_NAME
    if is_link_or_junction(ws) or is_link_or_junction(pack_dir):
        return False
    norm_sha = current_sha.lower()
    state = _read_json_regular(pack_dir / PACK_STATE_FILE)
    if state and isinstance(state.get("applied_docs"), dict):
        entry = state["applied_docs"].get(rel_key)
        if isinstance(entry, dict) and str(entry.get("sha256") or "").lower() == norm_sha:
            if entry.get("status") in ("updated", "unchanged", "updated_migrated"):
                return True
    pack_file = pack_dir / DOC_TO_PACK_MAP[rel_key]
    return _doc_matches_sha(pack_file, norm_sha)


def resolve_cargo_pack_baseline_doc(workspace_root: Path, rel_doc: str) -> Path | None:
    """Return synced pack baseline Markdown file path for `docs/LEAN4_PATTERNS.md` or `docs/FLEET_SOP.md`."""
    pack_rel = DOC_TO_PACK_MAP.get(rel_doc)
    if not pack_rel:
        return None
    ws = Path(workspace_root)
    pack_dir = ws / PACK_DIR_NAME
    if is_link_or_junction(ws) or is_link_or_junction(pack_dir):
        return None
    cand = pack_dir / pack_rel
    if is_link_or_junction(cand) or not cand.is_file():
        return None
    try:
        cand.resolve().relative_to(pack_dir.resolve())
    except (OSError, ValueError):
        return None
    return cand


def _pack_version_for_workspace(ws: Path) -> str:
    state = _read_json_regular(ws / PACK_DIR_NAME / PACK_STATE_FILE)
    if state and state.get("pack_version"):
        return str(state["pack_version"]).strip().lstrip("v")
    return ""


def _resolve_rule_source_path(
    workspace_root: Path | None,
    rel_name: str,
) -> tuple[Path | None, str, str]:
    """Return `(path, source, pack_version)` checking workspace pack first, then bundled rules."""
    if workspace_root is not None:
        ws = Path(workspace_root)
        pack_dir = ws / PACK_DIR_NAME
        rules_dir = pack_dir / "rules"
        path = rules_dir / rel_name
        if is_link_or_junction(ws) or is_link_or_junction(pack_dir) or is_link_or_junction(rules_dir) or is_link_or_junction(path):
            return None, "builtin", ""
        if path.exists():
            try:
                path.resolve().relative_to(pack_dir.resolve())
            except (OSError, ValueError):
                return None, "builtin", ""
            return path, "pack", _pack_version_for_workspace(ws)

    bundled_root = _resolve_bundled_pack_root()
    if bundled_root is not None:
        b_rules_dir = bundled_root / "rules"
        b_path = b_rules_dir / rel_name
        if not is_link_or_junction(b_rules_dir) and not is_link_or_junction(b_path) and b_path.is_file():
            try:
                b_path.resolve().relative_to(bundled_root.resolve())
            except (OSError, ValueError):
                return None, "builtin", ""
            pin = load_bundled_pack_pin()
            return b_path, "bundled", str(pin.get("pack_version") or "").strip().lstrip("v")
    return None, "builtin", ""


def load_cargo_pack_failure_rules(workspace_root: Path | None) -> dict[str, Any]:
    """Fail-soft mtime+size-cached loader for `rules/failure_clusters.json` (pack or bundled)."""
    empty: dict[str, Any] = {
        "source": "builtin",
        "pack_version": "",
        "failure_patterns": (),
        "python_scratch_patterns": (),
        "lean_scratch_patterns": (),
    }
    path, source, pack_ver = _resolve_rule_source_path(workspace_root, "failure_clusters.json")
    if path is None or not path.is_file():
        return empty
    try:
        st = path.lstat()
        key = str(path.resolve())
    except OSError:
        return empty
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return empty
    sig = (st.st_mtime_ns, st.st_size)
    with _RULES_CACHE_LOCK:
        cached = _FAILURE_RULES_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    raw = _read_json_regular(path)
    if raw is None:
        return empty
    try:
        compiled = validate_failure_clusters_json(raw)
    except ValueError:
        return empty
    result = {
        "source": source,
        "pack_version": pack_ver,
        "failure_patterns": compiled["failure_patterns"],
        "python_scratch_patterns": compiled["python_scratch_patterns"],
        "lean_scratch_patterns": compiled["lean_scratch_patterns"],
    }
    with _RULES_CACHE_LOCK:
        _FAILURE_RULES_CACHE[key] = (sig, result)
    return result


def load_cargo_pack_discovery_priors(workspace_root: Path | None) -> dict[str, Any]:
    """Fail-soft mtime+size-cached loader for `rules/discovery_priors.json` (pack or bundled)."""
    empty: dict[str, Any] = {
        "source": "builtin",
        "pack_version": "",
        "defaults": {},
        "family_priors": {},
    }
    path, source, pack_ver = _resolve_rule_source_path(workspace_root, "discovery_priors.json")
    if path is None or not path.is_file():
        return empty
    try:
        st = path.lstat()
        key = str(path.resolve())
    except OSError:
        return empty
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return empty
    sig = (st.st_mtime_ns, st.st_size)
    with _RULES_CACHE_LOCK:
        cached = _PRIORS_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    raw = _read_json_regular(path)
    if raw is None:
        return empty
    try:
        validated = validate_discovery_priors_json(raw)
    except ValueError:
        return empty
    result = {
        "source": source,
        "pack_version": pack_ver,
        "defaults": validated["defaults"],
        "family_priors": validated["family_priors"],
    }
    with _RULES_CACHE_LOCK:
        _PRIORS_CACHE[key] = (sig, result)
    return result


def load_cargo_pack_safety_triggers(workspace_root: Path | None) -> dict[str, Any]:
    """Fail-soft mtime+size-cached loader for `rules/safety_triggers.json` (pack or bundled)."""
    empty: dict[str, Any] = {
        "source": "builtin",
        "pack_version": "",
        "entries": [],
    }
    path, source, pack_ver = _resolve_rule_source_path(workspace_root, "safety_triggers.json")
    if path is None or not path.is_file():
        return empty
    try:
        st = path.lstat()
        key = str(path.resolve())
    except OSError:
        return empty
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return empty
    sig = (st.st_mtime_ns, st.st_size)
    with _RULES_CACHE_LOCK:
        cached = _SAFETY_TRIGGERS_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
    raw = _read_json_regular(path)
    if raw is None:
        return empty
    try:
        validated = validate_pack_safety_triggers_json(raw, allow_incidents=False)
    except ValueError:
        return empty
    result: dict[str, Any] = {
        "source": source,
        "pack_version": pack_ver,
        "entries": list(validated.get("entries") or []),
    }
    with _RULES_CACHE_LOCK:
        _SAFETY_TRIGGERS_CACHE[key] = (sig, result)
    return result


def _parse_iso_utc_ts(raw: Any) -> float | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _update_last_auto_check_utc(ws: Path, ts_iso: str) -> None:
    pack_dir = ws / PACK_DIR_NAME
    state_path = pack_dir / PACK_STATE_FILE
    lock_path = pack_dir / PACK_SYNC_LOCK_NAME
    _check_no_link_path(pack_dir, ws, "pack directory")
    _check_no_link_path(state_path, ws, "pack state")
    _check_no_link_path(lock_path, ws, "pack sync lock")
    pack_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(lock_path, timeout_sec=10.0) as acquired:
        if not acquired:
            return
        existing = _read_json_regular(state_path)
        payload = dict(existing) if isinstance(existing, dict) else {}
        payload["last_auto_check_utc"] = ts_iso
        atomic_write_text(state_path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def auto_update_cargo_pack_if_due(
    workspace_root: Path,
    *,
    cfg: dict[str, Any],
    fetcher: FetcherFn | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Check and apply compatible Cargo Pack updates when `auto_update` is enabled and due.

    Managed docs claw back automatically while locally customized sections migrate into
    `docs/LOCAL_*.md` (or `.pre-migration.bak` if no prior baseline exists); never raises.
    """
    if not isinstance(cfg, dict) or not bool(cfg.get("auto_update", False)):
        return {"checked": False, "updated": False, "reason": "disabled"}

    raw_hours = cfg.get("check_interval_hours", 6)
    if isinstance(raw_hours, bool):
        hours = 6
    else:
        try:
            hours_f = float(raw_hours)
            hours = int(hours_f) if math.isfinite(hours_f) else 6
        except (TypeError, ValueError, OverflowError):
            hours = 6
    interval_sec = max(1, min(168, hours)) * 3600

    try:
        now = float(now_ts) if now_ts is not None else time.time()
        if not math.isfinite(now):
            now = time.time()
    except (TypeError, ValueError, OverflowError):
        now = time.time()

    ws = Path(workspace_root)
    try:
        if is_link_or_junction(ws):
            return {
                "checked": False,
                "updated": False,
                "version": "",
                "preserved_docs": [],
                "error": f"Refusing symlink/junction workspace: {ws}",
            }
        pack_dir = ws / PACK_DIR_NAME
        if is_link_or_junction(pack_dir):
            return {
                "checked": False,
                "updated": False,
                "version": "",
                "preserved_docs": [],
                "error": f"Refusing symlink/junction pack directory: {pack_dir}",
            }
        state = _read_json_regular(pack_dir / PACK_STATE_FILE) or {}
        last_ts = _parse_iso_utc_ts(state.get("last_auto_check_utc"))
        if last_ts is not None and 0.0 <= (now - last_ts) < interval_sec:
            return {"checked": False, "updated": False, "reason": "interval_not_elapsed"}
    except Exception as exc:
        return {
            "checked": False,
            "updated": False,
            "version": "",
            "preserved_docs": [],
            "error": str(exc)[:300],
        }

    now_iso = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest_ver = ""
    try:
        check = check_cargo_pack_update(ws, fetcher=fetcher)
        _update_last_auto_check_utc(ws, now_iso)
        latest_ver = str(check.get("latest_version") or "")
        if not check.get("update_available"):
            return {
                "checked": True,
                "updated": False,
                "version": str(check.get("installed_version") or latest_ver),
                "preserved_docs": [],
                "error": "",
            }
        latest_ref = str(check.get("latest_ref") or "").strip()
        verified = download_and_verify_cargo_pack(ref=latest_ref, fetcher=fetcher)
        if not verified.get("ok"):
            return {
                "checked": True,
                "updated": False,
                "version": latest_ver,
                "preserved_docs": [],
                "error": str(verified.get("error") or "Cargo Pack verification failed.")[:300],
            }
        applied = apply_verified_cargo_pack(ws, verified, force_docs=False)
        _update_last_auto_check_utc(ws, now_iso)
        if not applied.get("ok"):
            return {
                "checked": True,
                "updated": False,
                "version": latest_ver,
                "preserved_docs": [],
                "error": str(applied.get("error") or "Cargo Pack apply failed.")[:300],
            }
        applied_docs = applied.get("applied_docs") if isinstance(applied.get("applied_docs"), dict) else {}
        preserved_docs = sorted(
            doc_rel
            for doc_rel, info in applied_docs.items()
            if isinstance(info, dict) and info.get("status") == "kept_customized"
        )
        return {
            "checked": True,
            "updated": True,
            "version": str(applied.get("pack_version") or latest_ver),
            "preserved_docs": preserved_docs,
            "migrated_docs": list(applied.get("migrated_docs") or []),
            "error": "",
        }
    except Exception as exc:
        try:
            _update_last_auto_check_utc(ws, now_iso)
        except Exception:
            pass
        return {
            "checked": True,
            "updated": False,
            "version": latest_ver,
            "preserved_docs": [],
            "error": str(exc)[:300],
        }


def compute_cargo_ready_summary(
    workspace_root: Path,
    *,
    min_items: int = 3,
    enabled: bool = True,
    cfg: Any | None = None,
) -> dict[str, Any]:
    """Return read-only Deliver Cargo readiness summary without raising."""
    if isinstance(min_items, bool):
        threshold = 3
    else:
        try:
            threshold = max(1, int(min_items))
        except (TypeError, ValueError):
            threshold = 3

    count = 0
    try:
        from .deliver_cargo import collect_cargo_candidates

        res = collect_cargo_candidates(Path(workspace_root), cfg=cfg)
        if isinstance(res, dict) and res.get("ok", True):
            cands = res.get("candidates")
            if isinstance(cands, list):
                count = len(cands)
    except Exception:
        count = 0

    is_enabled = bool(enabled)
    return {
        "enabled": is_enabled,
        "ready": bool(is_enabled and count >= threshold),
        "candidate_count": count,
        "min_items": threshold,
    }
