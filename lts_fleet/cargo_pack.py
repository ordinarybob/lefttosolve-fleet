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
    is_link_or_junction,
    reject_json_constant,
)

PACK_REPO = "ordinarybob/lefttosolve-fleet-pack"
PACK_DIR_NAME = "pack"
PACK_STATE_FILE = "state.json"
PACK_MANIFEST_FILE = "manifest.json"
PACK_PIN_FILE = "pack_pin.json"

ALLOWED_PACK_PREFIXES: tuple[str, ...] = ("knowledge/", "rules/", "prompts/", "intake/")
ALLOWED_PACK_SUFFIXES: tuple[str, ...] = (".md", ".json")
DOC_APPLY_MAP: dict[str, str] = {
    "knowledge/LEAN4_PATTERNS.md": "docs/LEAN4_PATTERNS.md",
    "knowledge/FLEET_SOP.md": "docs/FLEET_SOP.md",
}
DOC_TO_PACK_MAP: dict[str, str] = {v: k for k, v in DOC_APPLY_MAP.items()}
LOCAL_ADDENDUM_MAP: dict[str, str] = {
    "docs/LEAN4_PATTERNS.md": "docs/LOCAL_PATTERNS.md",
    "docs/FLEET_SOP.md": "docs/LOCAL_SOP_NOTES.md",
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

_SEMVER_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)")
_PACK_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CATEGORY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FAMILY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_BACKREF_RE = re.compile(r"\\[1-9]|\(\?P=")
_BRACE_QUANT_RE = re.compile(r"\{(?:\d+(?:,\d*)?|,\d+)\}")
_ASSET_MANIFEST_REL = Path("claims") / "asset_manifest.json"

_RULES_CACHE_LOCK = threading.Lock()
_FAILURE_RULES_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}
_PRIORS_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}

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
    """Parse `vX.Y.Z` / `X.Y.Z` (including prerelease suffixes) into `(X, Y, Z)`."""
    m = _SEMVER_RE.match(str(ver or ""))
    if not m:
        raise ValueError(f"Invalid semantic version: {ver!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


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
        or ".." in s.split("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in s)
    ):
        raise ValueError(f"Invalid Cargo Pack path: {rel!r}")
    if not any(s.startswith(pref) for pref in ALLOWED_PACK_PREFIXES):
        raise ValueError(f"Cargo Pack path outside allowed directories: {rel!r}")
    if not any(s.endswith(suf) for suf in ALLOWED_PACK_SUFFIXES):
        raise ValueError(f"Cargo Pack file type not allowed: {rel!r}")
    return s


def _has_nested_quantifier(pattern: str) -> bool:
    """Return True if a regex contains ReDoS-prone nested/alternating quantifiers or wildcard chains."""
    n = len(pattern)
    i = 0
    in_char_class = False
    wildcard_repeats = 0
    # Stack entries: [has_quantifier_inside_group, has_alternation_inside_group]
    group_stack: list[list[bool]] = []

    def _is_quantifier_at(pos: int) -> bool:
        if pos >= n:
            return False
        ch = pattern[pos]
        if ch in ("*", "+"):
            return True
        if ch == "{":
            return _BRACE_QUANT_RE.match(pattern, pos) is not None
        return False

    def _mark_quantifier() -> None:
        if group_stack:
            group_stack[-1][0] = True

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == ".":
            if i + 1 < n and pattern[i + 1] in ("*", "+"):
                wildcard_repeats += 1
                if wildcard_repeats > 2:
                    return True
            elif i + 1 < n and pattern[i + 1] == "{":
                wm = _BRACE_QUANT_RE.match(pattern, i + 1)
                if wm is not None and "," in wm.group(0):
                    wildcard_repeats += 1
                    if wildcard_repeats > 2:
                        return True
            i += 1
            continue
        if ch == "|":
            if group_stack:
                group_stack[-1][1] = True
            i += 1
            continue
        if ch == "(":
            # Skip non-capturing/inline-flag prefix without mistaking `?` for a quantifier
            group_stack.append([False, False])
            if i + 2 < n and pattern[i + 1] == "?":
                if pattern[i + 2] in (":", "=", "!"):
                    i += 3
                    continue
                if pattern[i + 2] == "<" and i + 3 < n and pattern[i + 3] in ("=", "!"):
                    i += 4
                    continue
                if pattern[i + 2] == "P" and i + 3 < n and pattern[i + 3] == "<":
                    end_gt = pattern.find(">", i + 4)
                    if end_gt != -1:
                        i = end_gt + 1
                        continue
            i += 1
            continue
        if ch == ")":
            had_inner_q, had_inner_alt = group_stack.pop() if group_stack else [False, False]
            i += 1
            if _is_quantifier_at(i):
                if had_inner_q or had_inner_alt:
                    return True
                _mark_quantifier()
            elif group_stack:
                if had_inner_q:
                    group_stack[-1][0] = True
                if had_inner_alt:
                    group_stack[-1][1] = True
            continue
        if ch in ("*", "+"):
            _mark_quantifier()
            i += 1
            continue
        if ch == "{":
            m = _BRACE_QUANT_RE.match(pattern, i)
            if m is not None:
                _mark_quantifier()
                i += len(m.group(0))
                continue
        i += 1
    return False


def validate_safe_regex(pattern: str, flags: str = "") -> re.Pattern[str]:
    """Validate and compile a safe regex pattern from declarative pack rules."""
    if not isinstance(pattern, str):
        raise ValueError("Regex pattern must be a string.")
    if not pattern:
        raise ValueError("Regex pattern must not be empty.")
    if "\x00" in pattern:
        raise ValueError("Regex pattern must not contain NUL bytes.")
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError(f"Regex pattern exceeds {MAX_REGEX_LEN} characters.")
    if not isinstance(flags, str) or any(ch not in ("i", "I") for ch in flags):
        raise ValueError(f"Unsupported regex flags: {flags!r}")
    if _BACKREF_RE.search(pattern):
        raise ValueError("Regex backreferences are not allowed in pack rules.")
    if _has_nested_quantifier(pattern):
        raise ValueError("Unsafe nested/alternating quantifier or wildcard chain rejected in pack rule regex.")
    re_flags = re.IGNORECASE if ("i" in flags or "I" in flags) else 0
    try:
        return re.compile(pattern, re_flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from exc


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


def validate_pack_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a Cargo Pack `manifest.json` structure and return a normalized copy."""
    if not isinstance(manifest, dict):
        raise ValueError("Cargo Pack manifest must be a JSON object.")
    if manifest.get("schema_version") != 1:
        raise ValueError(f"Unsupported Cargo Pack manifest schema_version: {manifest.get('schema_version')!r}")
    repo = str(manifest.get("repo") or "").strip()
    if repo != PACK_REPO:
        raise ValueError(f"Unexpected Cargo Pack repo in manifest: {repo!r} (expected {PACK_REPO!r})")
    pack_version = str(manifest.get("pack_version") or "").strip().lstrip("v")
    parse_semver_tuple(pack_version)
    min_fleet_version = str(manifest.get("min_fleet_version") or "").strip().lstrip("v")
    parse_semver_tuple(min_fleet_version)
    updated_utc = str(manifest.get("updated_utc") or "").strip()

    raw_files = manifest.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("Cargo Pack manifest 'files' must be a non-empty list.")
    if len(raw_files) > MAX_PACK_FILES:
        raise ValueError(f"Cargo Pack manifest exceeds {MAX_PACK_FILES} files.")

    norm_files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    total_bytes = 0
    for entry in raw_files:
        if not isinstance(entry, dict):
            raise ValueError("Each manifest file entry must be an object.")
        rel = validate_pack_rel_path(str(entry.get("path") or ""))
        if rel in seen_paths:
            raise ValueError(f"Duplicate path in Cargo Pack manifest: {rel!r}")
        seen_paths.add(rel)
        raw_sz = entry.get("bytes")
        if isinstance(raw_sz, bool) or not isinstance(raw_sz, int) or raw_sz <= 0:
            raise ValueError(f"Invalid byte count for {rel!r}: {raw_sz!r}")
        if raw_sz > MAX_FILE_BYTES:
            raise ValueError(f"File {rel!r} exceeds {MAX_FILE_BYTES} byte limit.")
        total_bytes += raw_sz
        if total_bytes > MAX_TOTAL_PACK_BYTES:
            raise ValueError(f"Cargo Pack total size exceeds {MAX_TOTAL_PACK_BYTES} byte limit.")
        sha = str(entry.get("sha256") or "").strip().lower()
        if not _SHA256_HEX_RE.fullmatch(sha):
            raise ValueError(f"Invalid sha256 digest for {rel!r}.")
        category = str(entry.get("category") or "").strip()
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
        cat = str(item.get("category") or "").strip()
        if not _CATEGORY_RE.fullmatch(cat):
            raise ValueError(f"Invalid category in {section_name}[{idx}]: {cat!r}")
        pat_str = item.get("pattern")
        flags = item.get("flags", "")
        compiled.append((cat, validate_safe_regex(pat_str, flags)))
    return tuple(compiled)


def validate_failure_clusters_json(data: Any) -> dict[str, tuple[tuple[str, re.Pattern[str]], ...]]:
    """Validate and compile `rules/failure_clusters.json`."""
    if not isinstance(data, dict):
        raise ValueError("rules/failure_clusters.json must be a JSON object.")
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported failure_clusters schema_version: {data.get('schema_version')!r}")
    return {
        "failure_patterns": _compile_pattern_section(data.get("failure_patterns"), "failure_patterns"),
        "python_scratch_patterns": _compile_pattern_section(
            data.get("python_scratch_patterns"), "python_scratch_patterns"
        ),
        "lean_scratch_patterns": _compile_pattern_section(data.get("lean_scratch_patterns"), "lean_scratch_patterns"),
    }


def validate_discovery_priors_json(data: Any) -> dict[str, Any]:
    """Validate `rules/discovery_priors.json` and return clamped defaults & family priors."""
    if not isinstance(data, dict):
        raise ValueError("rules/discovery_priors.json must be a JSON object.")
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported discovery_priors schema_version: {data.get('schema_version')!r}")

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

    return {
        "defaults": defaults_out,
        "family_priors": family_priors,
    }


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

    tags_url = f"https://api.github.com/repos/{PACK_REPO}/tags?per_page=20"
    raw_tags = fetch(tags_url, MAX_MANIFEST_BYTES)
    tags_data = json.loads(raw_tags.decode("utf-8"), parse_constant=reject_json_constant)
    if not isinstance(tags_data, list):
        raise ValueError("Could not parse Cargo Pack tags from GitHub.")
    best: tuple[tuple[int, int, int], str] | None = None
    for entry in tags_data:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name.startswith("v"):
            continue
        try:
            sv = parse_semver_tuple(name)
            validate_pack_ref(name)
        except ValueError:
            continue
        if best is None or sv > best[0]:
            best = (sv, name)
    if best is None:
        raise ValueError(f"No release or semver tag found on {PACK_REPO}.")
    return best[1]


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
        if data and data.get("schema_version") == 1 and data.get("repo") == PACK_REPO:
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
            if state and state.get("schema_version") == 1 and state.get("repo") == PACK_REPO:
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
    manifest_obj = json.loads(raw_manifest.decode("utf-8"), parse_constant=reject_json_constant)
    manifest = validate_pack_manifest(manifest_obj)

    fleet_sv = parse_semver_tuple(__version__)
    min_sv = parse_semver_tuple(manifest["min_fleet_version"])
    compatible = fleet_sv >= min_sv

    inst_ver = status.get("pack_version") or ""
    latest_ver = manifest["pack_version"]
    if not inst_ver:
        update_available = True
    elif status.get("source") != "synced":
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


def download_and_verify_cargo_pack(
    *,
    ref: str = "",
    fetcher: FetcherFn | None = None,
) -> dict[str, Any]:
    """Download, hash-verify, schema-validate, and security-scan a Cargo Pack entirely in memory."""
    from .deliver_cargo import scan_text_security

    fetch = fetcher or _default_fetch_bytes
    resolved_ref = validate_pack_ref(ref) if str(ref or "").strip() else resolve_latest_pack_ref(fetcher=fetch)
    manifest_url = f"https://raw.githubusercontent.com/{PACK_REPO}/{resolved_ref}/{PACK_MANIFEST_FILE}"
    raw_manifest = fetch(manifest_url, MAX_MANIFEST_BYTES)
    if b"\x00" in raw_manifest:
        raise ValueError("Cargo Pack manifest contains NUL bytes.")
    manifest_obj = json.loads(raw_manifest.decode("utf-8"), parse_constant=reject_json_constant)
    manifest = validate_pack_manifest(manifest_obj)
    manifest_sha = hashlib.sha256(raw_manifest).hexdigest()

    fleet_sv = parse_semver_tuple(__version__)
    min_sv = parse_semver_tuple(manifest["min_fleet_version"])
    if fleet_sv < min_sv:
        return {
            "ok": False,
            "error": (
                f"Cargo Pack v{manifest['pack_version']} requires LeftToSolve Fleet >= v{manifest['min_fleet_version']} "
                f"(installed: v{__version__})."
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
        file_url = f"https://raw.githubusercontent.com/{PACK_REPO}/{resolved_ref}/{rel}"
        raw = fetch(file_url, MAX_FILE_BYTES)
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
                parsed = json.loads(text, parse_constant=reject_json_constant)
            except ValueError as exc:
                raise ValueError(f"Invalid JSON in {rel}: {exc}") from exc
            if rel == "rules/failure_clusters.json":
                validate_failure_clusters_json(parsed)
                rules_loaded.append("failure_clusters")
            elif rel == "rules/discovery_priors.json":
                validate_discovery_priors_json(parsed)
                rules_loaded.append("discovery_priors")

        scan = scan_text_security(
            text,
            label=rel,
            allow_lean_shortcut_terms=(rel == "rules/failure_clusters.json"),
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
        "manifest_raw": raw_manifest,
        "manifest_sha256": manifest_sha,
        "files": verified_files,
        "rules_loaded": rules_loaded,
    }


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
    """Extract only locally added/modified sections absent from old/bundled/new pack baselines."""
    from .deliver_cargo import _norm_ws, _split_markdown_sections

    known_bodies = {
        _norm_ws(body)
        for txt in (*baseline_texts, new_text)
        if txt
        for _, body in _split_markdown_sections(txt)
    }
    cur_sections = _split_markdown_sections(cur_text)
    if cur_sections:
        out: list[tuple[str, str]] = []
        for heading, body in cur_sections:
            norm_b = _norm_ws(body)
            if norm_b and norm_b not in known_bodies:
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


def apply_verified_cargo_pack(
    workspace_root: Path,
    verified_bundle: dict[str, Any],
    *,
    force_docs: bool = False,
) -> dict[str, Any]:
    """Atomically apply an already-verified in-memory pack bundle into `workspace_root`.

    Managed baseline docs (`docs/LEAN4_PATTERNS.md`, `docs/FLEET_SOP.md`) are always
    updated so repaired or retracted Cargo Pack entries claw back automatically. When
    `force_docs=False`, any locally added or edited sections are safely migrated into
    the companion local addendum (`docs/LOCAL_PATTERNS.md` / `docs/LOCAL_SOP_NOTES.md`)
    before overwriting the managed baseline.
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

    manifest = verified_bundle["manifest"]
    manifest_raw: bytes = verified_bundle["manifest_raw"]
    files: dict[str, bytes] = verified_bundle["files"]
    prev_state = _read_json_regular(pack_dir / PACK_STATE_FILE) or {}

    # Compute doc-application & migration plan before writing pack files so prev baselines stay intact
    doc_plans: dict[str, dict[str, Any]] = {}
    for pack_rel, doc_rel in DOC_APPLY_MAP.items():
        if pack_rel not in files:
            continue
        new_bytes = files[pack_rel]
        new_sha = lf_sha256(new_bytes)
        dst = ws / doc_rel
        _check_no_link_path(dst, ws, f"doc {doc_rel}")
        if not dst.exists():
            doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": []}
            continue
        if not dst.is_file():
            doc_plans[doc_rel] = {"status": "kept_customized", "sha": "", "payload": None, "migrate": []}
            continue
        cur_bytes = dst.read_bytes()
        if not cur_bytes:
            doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": []}
            continue
        cur_sha = lf_sha256(cur_bytes)
        if cur_sha == new_sha:
            doc_plans[doc_rel] = {"status": "unchanged", "sha": new_sha, "payload": None, "migrate": []}
            continue
        allowed_bases = _baseline_doc_hashes(ws, doc_rel, prev_state)
        if force_docs or cur_sha in allowed_bases:
            doc_plans[doc_rel] = {"status": "updated", "sha": new_sha, "payload": new_bytes, "migrate": []}
            continue
        cur_text = cur_bytes.decode("utf-8", errors="replace")
        new_text = new_bytes.decode("utf-8", errors="replace")
        custom_sections = _extract_custom_markdown_sections(
            cur_text,
            _baseline_doc_texts(ws, doc_rel),
            new_text,
        )
        doc_plans[doc_rel] = {
            "status": "updated_migrated" if custom_sections else "updated",
            "sha": new_sha,
            "payload": new_bytes,
            "migrate": custom_sections,
        }

    for rel, raw in files.items():
        target = pack_dir / rel
        _check_no_link_path(target, ws, f"pack file {rel}")
        atomic_write_bytes(target, raw)

    manifest_path = pack_dir / PACK_MANIFEST_FILE
    _check_no_link_path(manifest_path, ws, "pack manifest")
    atomic_write_bytes(manifest_path, manifest_raw)

    ensure_local_doc_addenda(ws)

    applied_docs: dict[str, dict[str, Any]] = {}
    migrated_docs: list[str] = []
    for doc_rel, plan in doc_plans.items():
        status_lbl = str(plan["status"])
        sha_val = str(plan["sha"])
        payload = plan["payload"]
        sections = plan["migrate"]
        pack_rel = DOC_TO_PACK_MAP[doc_rel]
        new_pack_sha = lf_sha256(files[pack_rel])
        info: dict[str, Any] = {"status": status_lbl, "sha256": sha_val or new_pack_sha}
        if sections:
            local_rel = LOCAL_ADDENDUM_MAP.get(doc_rel, "")
            if local_rel:
                added_count = _append_sections_to_local_addendum(ws, local_rel, sections)
                info["migrated_to"] = local_rel
                info["migrated_sections"] = added_count
                if added_count > 0:
                    migrated_docs.append(doc_rel)
                else:
                    info["status"] = "updated"
        if payload is not None:
            dst = ws / doc_rel
            atomic_write_bytes(dst, payload)
        if status_lbl == "kept_customized":
            info["pack_sha256"] = new_pack_sha
        applied_docs[doc_rel] = info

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
    state_path = pack_dir / PACK_STATE_FILE
    _check_no_link_path(state_path, ws, "pack state")
    atomic_write_text(state_path, json.dumps(state_payload, indent=2, sort_keys=True) + "\n")

    with _RULES_CACHE_LOCK:
        _FAILURE_RULES_CACHE.pop(str((pack_dir / "rules" / "failure_clusters.json").resolve()), None)
        _PRIORS_CACHE.pop(str((pack_dir / "rules" / "discovery_priors.json").resolve()), None)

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


def load_cargo_pack_failure_rules(workspace_root: Path | None) -> dict[str, Any]:
    """Fail-soft mtime+size-cached loader for `<workspace>/pack/rules/failure_clusters.json`."""
    empty: dict[str, Any] = {
        "source": "builtin",
        "pack_version": "",
        "failure_patterns": (),
        "python_scratch_patterns": (),
        "lean_scratch_patterns": (),
    }
    if workspace_root is None:
        return empty
    ws = Path(workspace_root)
    pack_dir = ws / PACK_DIR_NAME
    path = pack_dir / "rules" / "failure_clusters.json"
    if is_link_or_junction(ws) or is_link_or_junction(pack_dir) or is_link_or_junction(path) or not path.is_file():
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
        "source": "pack",
        "pack_version": _pack_version_for_workspace(ws),
        "failure_patterns": compiled["failure_patterns"],
        "python_scratch_patterns": compiled["python_scratch_patterns"],
        "lean_scratch_patterns": compiled["lean_scratch_patterns"],
    }
    with _RULES_CACHE_LOCK:
        _FAILURE_RULES_CACHE[key] = (sig, result)
    return result


def load_cargo_pack_discovery_priors(workspace_root: Path | None) -> dict[str, Any]:
    """Fail-soft mtime+size-cached loader for `<workspace>/pack/rules/discovery_priors.json`."""
    empty: dict[str, Any] = {
        "source": "builtin",
        "pack_version": "",
        "defaults": {},
        "family_priors": {},
    }
    if workspace_root is None:
        return empty
    ws = Path(workspace_root)
    pack_dir = ws / PACK_DIR_NAME
    path = pack_dir / "rules" / "discovery_priors.json"
    if is_link_or_junction(ws) or is_link_or_junction(pack_dir) or is_link_or_junction(path) or not path.is_file():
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
        "source": "pack",
        "pack_version": _pack_version_for_workspace(ws),
        "defaults": validated["defaults"],
        "family_priors": validated["family_priors"],
    }
    with _RULES_CACHE_LOCK:
        _PRIORS_CACHE[key] = (sig, result)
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
    state_path = ws / PACK_DIR_NAME / PACK_STATE_FILE
    _check_no_link_path(state_path, ws, "pack state")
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

    Preserves user-customized docs (`force_docs=False`) and never raises uncaught errors.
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

        res = collect_cargo_candidates(Path(workspace_root))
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
