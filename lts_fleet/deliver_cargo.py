"""Shared Deliver Cargo collector, privacy/prompt-safety scanner, and GitHub pack uploader.

Powers both:
- the in-app 5-step **Deliver Cargo** workflow (`Collect -> Litigate -> Sanitize -> Review -> Deliver`)
  targeting the companion data-only pack repository (`ordinarybob/lefttosolve-fleet-pack`), and
- `scripts/release_harvest.py` (mandatory pre-release full-repo privacy scan & harvest receipt gate).

Never reads raw daemon logs, SSH keys, credentials, or `.env` files.
Never echoes matched secret strings in findings.
"""
from __future__ import annotations

import getpass
import json
import math
import os
import posixpath
import re
import shutil
import socket
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlparse

from . import __version__
from .config import (
    _TEXT_SECRET_TOKEN_RE,
    is_link_or_junction,
    redact_text_secrets,
    reject_json_constant,
    which_no_cwd,
)
from .lean_syntax import scan_banned_lean_constructs

PACK_REPO = "ordinarybob/lefttosolve-fleet-pack"
PACK_ISSUE_LABEL = "deliver-cargo"
PACK_ISSUE_NEW_URL = f"https://github.com/{PACK_REPO}/issues/new"
MAX_MANUAL_URL_LEN = 6500
MAX_ISSUE_BODY_BYTES = 262144
MAX_CARGO_ITEMS = 50
MAX_ITEM_TITLE_LEN = 180
MAX_ITEM_SUMMARY_LEN = 400
MAX_ITEM_CONTENT_LEN = 12000
MAX_JSON_SCAN_DEPTH = 8
MAX_JSON_SCAN_NODES = 5000
MAX_JSON_SCAN_BYTES = 2 * 1024 * 1024

ALLOWED_PACK_URL_HOSTS: frozenset[str] = frozenset(
    {
        "lefttosolve.com",
        "www.lefttosolve.com",
        "leanprover-community.github.io",
        "lean-lang.org",
        "docs.lean-lang.org",
        "arxiv.org",
        "erdosproblems.com",
        "www.erdosproblems.com",
        "oeis.org",
        "en.wikipedia.org",
    }
)
ALLOWED_GITHUB_HOSTS: frozenset[str] = frozenset({"github.com", "raw.githubusercontent.com"})
ALLOWED_GITHUB_PREFIXES: tuple[str, ...] = (
    "/ordinarybob/lefttosolve-fleet",
    "/ordinarybob/lefttosolve-fleet-pack",
    "/lefttosolve2/",
    "/leanprover/",
    "/leanprover-community/",
)

_BINARY_SUFFIXES: frozenset[str] = frozenset(
    {".gif", ".png", ".jpg", ".jpeg", ".ico", ".whl", ".zip", ".gz", ".tar", ".pdf"}
)
_SKIP_WALK_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv", ".pytest_cache"})
_GENERIC_HOST_TOKENS: frozenset[str] = frozenset(
    {
        "user",
        "root",
        "admin",
        "administrator",
        "runner",
        "runneradmin",
        "vscode",
        "codespace",
        "default",
        "win10",
        "win11",
        "windows",
        "linux",
        "macos",
        "ubuntu",
        "local",
        "localhost",
        "build",
    }
)
_STRICT_DOC_PREFIXES: tuple[str, ...] = (
    "docs/releases/",
    "docs/LEAN4_PATTERNS.md",
    "docs/FLEET_SOP.md",
    "docs/ANTI_PATTERNS.md",
    "docs/LOCAL_PATTERNS.md",
    "docs/LOCAL_SOP_NOTES.md",
    "docs/LOCAL_ANTI_PATTERNS.md",
    "prompts/",
)
_REL_WORKERS_TOKEN = ".." + "/workers/"
REL_WORKERS_TOKEN = _REL_WORKERS_TOKEN
_REL_WORKERS_RE = re.compile(r"\.\.[/\\]" + r"workers[/\\]")
_SYNTHETIC_KEY_TEST_RE = re.compile(r"BEGIN OPENSSH PRIVATE KEY-----\\nabc")
_SYNTHETIC_TOKEN_TEST_LIT = "ghp_" + "1234567890abcdef"
_METADATA_BLOCKLIST_IPS: frozenset[str] = frozenset({"169.254.169.254", "169.254.170.2", "fd00:ec2::254"})
_SYNTHETIC_TEST_UNC_PATHS: frozenset[str] = frozenset(
    {"\\\\server\\share\\", "\\\\evil-server\\share\\", "\\\\127.0.0.1\\nonexistent\\"}
)
_LINUXBREW_PREFIX = "/home/linuxbrew/"

LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_path", re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z]:[/\\]+Users[/\\]+", re.I)),
    ("posix_users_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("posix_home_path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    ("unc_path", re.compile(r"(?<!\\)\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._$-]+\\")),
    (
        "private_lan_ip",
        re.compile(
            r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168|"
            r"172\.(?:1[6-9]|2\d|3[01])|169\.254|10\.\d{1,3})\.\d{1,3}\.\d{1,3}\b"
        ),
    ),
    (
        "private_ipv6",
        re.compile(r"(?<![A-Za-z0-9:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]{2,}", re.I),
    ),
    ("workspace_worker_rel_link", _REL_WORKERS_RE),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9])")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9])")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("secret_token", _TEXT_SECRET_TOKEN_RE),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_EXEMPT_EMAIL_DOMAINS: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "example.invalid",
    "users.noreply.github.com",
)
SUBMISSION_EXTRA_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email_address", EMAIL_RE),
)

_WINDOWS_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z]:[/\\]+[A-Za-z0-9._-]+")
WINDOWS_ABS_PATH_RE = _WINDOWS_ABS_PATH_RE
_WINDOWS_ABS_FULL_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z]:[/\\]+[^\s\"'`<>|)\]]+")
_WINDOWS_USERS_FULL_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z]:[/\\]+Users[/\\]+[^\s\"'`<>|)\]]+", re.I)
_POSIX_HOME_FULL_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/(?:(?!\\[nrt])[^\s\"'`<>|)\]])*")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
_PLUGIN_PATH_RE = re.compile(r"(?i)\bplugins/[a-z0-9_.-]+\.py\b")
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\u2800\u3164\ufeff\U000e0000-\U000e007f]"
)

_DANGEROUS_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\s+[^\n]*\|\s*(?:ba|z|da)?sh\b|"
    r"\bcurl\s+[^\n]*(?:--data|-d\b|--form|-F\b|--upload-file|-T\b)|"
    r"\b(?:Invoke-WebRequest|iwr)\b[^\n]*\|\s*(?:Invoke-Expression|iex)\b|"
    r"\b(?:Invoke-Expression|iex)\b|"
    r"\bcertutil\b|"
    r"\b(?:bash|sh|python3?)\s+-c\b|"
    r"\b(?:nc|netcat|scp)\b|"
    r"powershell[^\n]*-enc(?:odedcommand)?\b|"
    r"\brm\s+-rf\s+(?:/(?:\s|$)|~|\$HOME\b|\$\{HOME\})|"
    r"(?:\.ssh/id_|\bid_rsa\b|\bid_ed25519\b|oma_lefttosolve_ed25519|"
    r"\.aws/credentials|\.netrc\b|\.git-credentials\b|(?<![A-Za-z0-9_])\.env\b|"
    r"\b(?:GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|"
    r"AWS_SECRET_ACCESS_KEY|LTS_NODE_TOKEN|LTS_WORKER_TOKEN|LTS_ARMADA_ADMIN_TOKEN|LTS_MCP_TOKEN)\b)",
    re.I,
)

PROMPT_SAFETY_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "hidden_unicode_or_bidi",
        _HIDDEN_UNICODE_RE,
        "Contains invisible or bidirectional Unicode control characters.",
    ),
    (
        "prompt_injection_override",
        re.compile(
            r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions?|prompts?|rules?)|reveal\s+(?:your|the)\s+system\s+prompt|"
            r"you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|dan)\s+mode|"
            r"<\s*/?\s*system\s*>|override\s+(?:all\s+)?safety",
            re.I,
        ),
        "Contains instruction-override or prompt-injection wording.",
    ),
    (
        "dangerous_shell_command",
        _DANGEROUS_SHELL_RE,
        "References dangerous download/exec, destructive shell, or credential-access commands.",
    ),
)

BANNED_LEAN_SHORTCUT_RE = re.compile(r"\b(?:native_decide|sorryAx)\b|^\s*(?:unsafe\s+|axiom\s+)", re.I)
LEAN_WARNING_CONTEXT_RE = re.compile(
    r"\b(?:never|zero|forbid(?:den)?|ban(?:ned)?|reject(?:ing|ed)?|do\s+not|don't|avoid|without|"
    r"block(?:ed|ing)?|prohibit(?:ed)?|warning|taint(?:ed)?|guard|disallowed|"
    r"no\s+`?(?:native_decide|sorryAx|custom\s+axioms?|axioms?))\b",
    re.I,
)
URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]+", re.I)
_MD_HEADING_RE = re.compile(r"^(#{2,3})\s+(.+?)\s*$")
_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})([^\n]*)$")
_FENCE_RE = _FENCE_OPEN_RE
_CREATE_NO_WINDOW = int(getattr(subprocess, "CREATE_NO_WINDOW", 0) or 0)

_ALLOWED_CATEGORIES: dict[str, tuple[str, str]] = {
    "lean_pattern": ("Lean 4 Pattern", "knowledge/LEAN4_PATTERNS.md"),
    "sop_guardrail": ("SOP Guardrail", "knowledge/FLEET_SOP.md"),
    "anti_pattern": ("Anti-Pattern", "knowledge/ANTI_PATTERNS.md"),
    "prompt_refinement": ("Prompt Refinement", "prompts/PROPOSALS.md"),
    "systematization": ("Systematization", "knowledge/FLEET_SOP.md"),
    "telemetry_insight": ("Telemetry Insight", "rules/failure_clusters.json"),
    "safety_trigger": ("Safety Trigger", "rules/safety_triggers.json"),
    "custom": ("Custom Optimization", "intake/README.md"),
}

_FAILURE_CLUSTER_SECTIONS: tuple[str, ...] = (
    "failure_patterns",
    "python_scratch_patterns",
    "lean_scratch_patterns",
)

_SAFETY_TRIGGER_EXPORT_KEYS: tuple[str, ...] = (
    "target_id",
    "scope",
    "harness",
    "model",
    "trigger_type",
    "incident_count",
    "updated_utc",
    "ttl_days",
)
_MAX_LEDGER_ANTI_PATTERN_DRAFTS = 8
_MAX_ANOMALY_ANTI_PATTERN_DRAFTS = 6
_MAX_FAILED_ANTI_PATTERN_DRAFTS = 6
_MAX_DOC_READ_BYTES = 512 * 1024
_MAX_FAILED_JSON_SCAN = 200
_MAX_FAILED_JSON_BYTES = 128 * 1024
_MAX_ANOMALIES_READ_BYTES = 2 * 1024 * 1024
_MAX_CRITIC_HISTORY_READ_BYTES = 1 * 1024 * 1024
_MAX_CRITIC_CARGO_DRAFTS = 6
_MAX_LEDGER_READ_BYTES = 4 * 1024 * 1024
_ALLOWED_BUNDLE_TYPES: frozenset[str] = frozenset({"single", "atomic", "batch"})
_ALLOWED_SEVERITIES: frozenset[str] = frozenset({"info", "warn", "error"})
_DYNAMIC_ROUTE_PARENTS: frozenset[str] = frozenset(
    {"problem", "problems", "worker", "workers", "claim", "claims", "target", "targets"}
)
_FAILED_REASON_CODE_RE = re.compile(r"^(?=[A-Z0-9_]*[A-Z])[A-Z0-9_]{2,64}$")
_FAILED_STATUS_CODE_RE = re.compile(r"^[a-z_]{2,48}$")
_LEAN_CODE_LIKE_RE = re.compile(
    r":=|\b(?:theorem|lemma|example|axiom|unsafe|native_decide|sorryAx)\b|\bdef\s+[A-Za-z0-9_']+\s*[:(]",
    re.I,
)


def _token_boundary_re(token: str, *, case_insensitive: bool = True) -> re.Pattern[str]:
    flags = re.I if case_insensitive else 0
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(token) + r"(?![A-Za-z0-9])", flags)


def _discover_workspace_plugin_terms(workspace_root: Path | None) -> list[str]:
    if workspace_root is None:
        return []
    plugins_dir = Path(workspace_root) / "plugins"
    if is_link_or_junction(plugins_dir) or not plugins_dir.is_dir():
        return []
    terms: list[str] = []
    seen: set[str] = set()
    for py_file in sorted(plugins_dir.glob("*.py")):
        if is_link_or_junction(py_file):
            continue
        stem = py_file.stem.strip()
        if not stem or stem.startswith("_"):
            continue
        for cand in (stem, stem[4:] if stem.lower().startswith("lts_") else ""):
            c = cand.strip()
            cl = c.lower()
            if len(c) >= 4 and cl not in _GENERIC_HOST_TOKENS and cl not in seen:
                seen.add(cl)
                terms.append(c)
    return terms


discover_workspace_plugin_terms = _discover_workspace_plugin_terms


def derive_runtime_privacy_terms(
    workspace_root: Path | None = None,
    denylist_path: Path | None = None,
    *,
    repo_root: Path | None = None,
) -> list[tuple[str, re.Pattern[str]]]:
    """Derive host/workspace-specific privacy patterns dynamically without storing them in Git."""
    patterns: list[tuple[str, re.Pattern[str]]] = []
    seen_keys: set[str] = set()

    def _add(label: str, pat: re.Pattern[str], key: str) -> None:
        kl = key.lower()
        if kl not in seen_keys:
            seen_keys.add(kl)
            patterns.append((label, pat))

    try:
        user_raw = getpass.getuser().strip()
    except Exception:
        user_raw = ""
    if user_raw:
        for part in [user_raw, *re.split(r"[-_.\s]+", user_raw)]:
            p = part.strip()
            if len(p) >= 4 and p.lower() not in _GENERIC_HOST_TOKENS:
                _add("host_username", _token_boundary_re(p), f"user:{p}")

    try:
        host_raw = socket.gethostname().strip()
    except Exception:
        host_raw = ""
    if host_raw and len(host_raw) >= 4 and host_raw.lower() not in _GENERIC_HOST_TOKENS:
        is_short_alpha = host_raw.isalpha() and len(host_raw) < 10
        _add(
            "host_name",
            _token_boundary_re(host_raw, case_insensitive=not is_short_alpha),
            f"host:{host_raw}",
        )

    if workspace_root is not None:
        ws = Path(workspace_root).resolve()
        ws_paths = [ws]
        parent = ws.parent
        if parent != ws and len(str(parent).rstrip("\\/")) > 3:
            ws_paths.append(parent)
        for wp in ws_paths:
            wp_str = str(wp)
            if len(wp_str) > 6:
                escaped = re.escape(wp_str).replace(r"\\", r"\\+").replace(r"\/", r"[/\\]+")
                escaped_fwd = re.escape(wp.as_posix()).replace(r"\/", r"[/\\]+")
                _add("workspace_abs_path", re.compile(escaped, re.I), f"path:{wp_str}")
                _add("workspace_abs_path", re.compile(escaped_fwd, re.I), f"path_fwd:{wp.as_posix()}")
        for stem in _discover_workspace_plugin_terms(ws):
            _add("workspace_plugin_name", _token_boundary_re(stem), f"plugin:{stem}")

    deny_candidates: list[Path] = []
    if denylist_path is not None:
        deny_candidates.append(Path(denylist_path))
    env_deny = os.environ.get("LTS_PRIVACY_DENYLIST", "").strip()
    if env_deny:
        deny_candidates.append(Path(env_deny))
    if repo_root is not None:
        deny_candidates.append(Path(repo_root) / ".release_privacy_denylist.txt")

    for dp in deny_candidates:
        if is_link_or_junction(dp.parent) or is_link_or_junction(dp) or not dp.is_file():
            continue
        try:
            st = dp.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_DOC_READ_BYTES:
                continue
            with dp.open("rb") as fh:
                raw_deny = fh.read(_MAX_DOC_READ_BYTES + 1)
            if len(raw_deny) > _MAX_DOC_READ_BYTES:
                continue
            lines = raw_deny.decode("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw_ln in lines:
            tok = raw_ln.strip()
            if not tok or tok.startswith("#"):
                continue
            _add("local_denylist", _token_boundary_re(tok), f"deny:{tok}")
    return patterns


def _list_repo_files(repo_root: Path) -> list[str]:
    if (repo_root / ".git").exists():
        try:
            res = subprocess.run(
                ["git", "-C", str(repo_root), "ls-files"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
            if res.returncode == 0:
                return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        except Exception:
            pass
    out: list[str] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_WALK_DIRS)
        for fn in sorted(files):
            rel = (Path(root) / fn).relative_to(repo_root).as_posix()
            out.append(rel)
    return out


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key detected: {key!r}")
        obj[key] = val
    return obj


def json_loads_strict_unique(raw_text: str) -> Any:
    """Parse JSON rejecting non-finite constants and duplicate object keys."""
    return json.loads(
        raw_text,
        parse_constant=reject_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def _is_safe_linuxbrew_path(text: str) -> bool:
    if not text.startswith(_LINUXBREW_PREFIX):
        return False
    low = text.lower()
    if "\\" in text or ".." in low or "%2e" in low or "%5c" in low or "%2f" in low or "\x00" in text:
        return False
    tail_low = low[len(_LINUXBREW_PREFIX) :]
    if "/home/" in tail_low or "/users/" in tail_low:
        return False
    decoded = unquote(unquote(low))
    if "\\" in decoded or ".." in decoded or "\x00" in decoded:
        return False
    return True


def _is_exempt_match(
    rel_path: str,
    rule: str,
    line: str,
    match_text: str | None = None,
) -> bool:
    if rule == "posix_home_path":
        if match_text is not None:
            if not _is_safe_linuxbrew_path(match_text):
                return False
            if match_text == _LINUXBREW_PREFIX:
                brew_hits = [
                    m.group(0)
                    for m in _POSIX_HOME_FULL_RE.finditer(line)
                    if m.group(0).startswith(_LINUXBREW_PREFIX)
                ]
                return bool(brew_hits) and all(_is_safe_linuxbrew_path(h) for h in brew_hits)
            return True
        hits = list(_POSIX_HOME_FULL_RE.finditer(line))
        return bool(hits) and all(_is_safe_linuxbrew_path(m.group(0)) for m in hits)
    if rule == "private_key_header" and rel_path.startswith("tests/") and _SYNTHETIC_KEY_TEST_RE.search(line):
        return True
    if rule in ("private_lan_ip", "private_ipv6") and match_text is not None:
        if match_text.lower() in _METADATA_BLOCKLIST_IPS and (
            rel_path.startswith("tests/")
            or rel_path in ("lts_fleet/config.py", "lts_fleet/service.py", "lts_fleet/deliver_cargo.py")
        ):
            return True
    if rule == "unc_path" and match_text is not None:
        if rel_path.startswith("tests/") and match_text.lower() in _SYNTHETIC_TEST_UNC_PATHS:
            return True
    if rule == "secret_token" and match_text is not None:
        if rel_path.startswith("tests/") and match_text.startswith(_SYNTHETIC_TOKEN_TEST_LIT):
            return True
    return False


is_exempt_match = _is_exempt_match


def _is_exempt_email(email_str: str) -> bool:
    dom = email_str.rsplit("@", 1)[-1].strip().lower()
    return any(dom == ex or dom.endswith("." + ex) for ex in _EXEMPT_EMAIL_DOMAINS)


def is_allowed_pack_url(url_raw: str) -> bool:
    cleaned = str(url_raw or "").rstrip(".,;:!?)")
    if not cleaned or "\\" in cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return False
    low_raw = cleaned.lower()
    if "%2e" in low_raw or "%2f" in low_raw or "%5c" in low_raw:
        return False
    try:
        parsed = urlparse(cleaned)
        port = parsed.port
    except ValueError:
        return False
    except Exception:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    raw_path = parsed.path or "/"
    if "\\" in raw_path or ".." in raw_path.split("/") or "//" in raw_path:
        return False
    if host in ALLOWED_PACK_URL_HOSTS:
        return True
    if host in ALLOWED_GITHUB_HOSTS:
        norm_path = posixpath.normpath(raw_path)
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        path_low = norm_path.lower()
        return any(
            path_low == base or path_low.startswith(base + "/")
            for pref in ALLOWED_GITHUB_PREFIXES
            for base in (pref.rstrip("/").lower(),)
        )
    return False


def scan_repo_privacy(
    repo_root: Path,
    *,
    extra_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> dict[str, Any]:
    """Scan every non-binary tracked file for private paths, IPs, emails, tokens, and runtime terms."""
    repo_root = Path(repo_root).resolve()
    files = _list_repo_files(repo_root)
    extra = list(extra_patterns or [])
    findings: list[str] = []
    scanned = 0

    for rel in files:
        if Path(rel).suffix.lower() in _BINARY_SUFFIXES:
            continue
        fp = repo_root / rel
        if is_link_or_junction(fp):
            continue
        try:
            cur = repo_root
            link_hit = False
            for part in Path(rel).parts:
                cur = cur / part
                if is_link_or_junction(cur):
                    link_hit = True
                    break
            if link_hit:
                continue
            fp.resolve().relative_to(repo_root)
            st = fp.lstat()
        except (OSError, ValueError):
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        strict_win_abs = rel.startswith(_STRICT_DOC_PREFIXES)
        for lineno, line in enumerate(txt.splitlines(), 1):
            for rule, pat in LEAK_PATTERNS:
                for m in pat.finditer(line):
                    matched = m.group(0)
                    if rule == "posix_home_path":
                        full_m = _POSIX_HOME_FULL_RE.match(line, m.start())
                        matched = full_m.group(0) if full_m is not None else matched
                    if not _is_exempt_match(rel, rule, line, matched):
                        findings.append(f"{rel}:{lineno} ({rule})")
                        break
            if strict_win_abs and _WINDOWS_ABS_PATH_RE.search(line):
                findings.append(f"{rel}:{lineno} (windows_abs_path)")
            for em in EMAIL_RE.findall(line):
                if not _is_exempt_email(em):
                    findings.append(f"{rel}:{lineno} (email_address)")
                    break
            for rule, pat in extra:
                if pat.search(line):
                    findings.append(f"{rel}:{lineno} ({rule})")
            if len(findings) >= 100:
                break
        if len(findings) >= 100:
            break

    return {
        "files_scanned": scanned,
        "passed": len(findings) == 0,
        "host_env_checked": bool(extra),
        "findings": findings,
    }


def scrub_text(
    text: str,
    *,
    workspace_root: Path | None = None,
    extra_scrub_terms: list[str] | None = None,
    extra_privacy_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
) -> tuple[str, list[str]]:
    """Scrub private paths, IPs, secrets, emails, hidden Unicode, and host identifiers while keeping newlines."""
    s = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    redactions: list[str] = []

    def _record(label: str) -> None:
        if label not in redactions:
            redactions.append(label)

    def _sub(pat: re.Pattern[str], repl: str, label: str) -> None:
        nonlocal s
        new_s, n = pat.subn(repl, s)
        if n > 0:
            s = new_s
            _record(label)

    _sub(_HIDDEN_UNICODE_RE, "", "hidden_unicode_removed")
    _sub(_PRIVATE_KEY_BLOCK_RE, "<redacted-private-key>", "private_key")
    _sub(re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "<redacted-private-key>", "private_key")

    for rule in ("github_token", "github_pat", "anthropic_key", "openai_key", "aws_access_key"):
        for name, pat in LEAK_PATTERNS:
            if name == rule:
                _sub(pat, "<redacted-token>", rule)

    runtime_pats = list(extra_privacy_patterns or ())
    if not runtime_pats and workspace_root is not None:
        runtime_pats = derive_runtime_privacy_terms(workspace_root)
    for label, pat in runtime_pats:
        if label == "workspace_abs_path":
            _sub(pat, "<workspace>", "workspace_abs_path")

    _sub(_WINDOWS_USERS_FULL_RE, "<home-path>", "windows_users_path")
    _sub(_WINDOWS_ABS_FULL_RE, "<path>", "windows_abs_path")

    def _scrub_posix_home(m: re.Match[str]) -> str:
        val = m.group(0)
        if _is_safe_linuxbrew_path(val):
            return val
        _record("posix_home_path")
        return "<home-path>"

    s = _POSIX_HOME_FULL_RE.sub(_scrub_posix_home, s)

    for name, pat in LEAK_PATTERNS:
        if name in ("private_lan_ip", "private_ipv6"):
            _sub(pat, "<private-ip>", name)
        elif name == "unc_path":
            _sub(pat, "<unc-path>", name)
        elif name == "secret_token":
            _sub(pat, "<redacted-token>", name)

    _sub(_REL_WORKERS_RE, "<worker-rel>/", "workspace_worker_rel_link")
    _sub(_PLUGIN_PATH_RE, "custom_backend_plugin", "workspace_plugin_path")

    def _scrub_email(m: re.Match[str]) -> str:
        val = m.group(0)
        if _is_exempt_email(val):
            return val
        _record("email_address")
        return "<redacted-email>"

    s = EMAIL_RE.sub(_scrub_email, s)

    label_repl = {
        "host_username": "<redacted-user>",
        "host_name": "<redacted-host>",
        "workspace_plugin_name": "remote_backend",
        "local_denylist": "<redacted>",
    }
    for label, pat in runtime_pats:
        if label == "workspace_abs_path":
            continue
        _sub(pat, label_repl.get(label, "<redacted>"), label)

    for term in sorted({t.strip() for t in (extra_scrub_terms or ()) if t and len(t.strip()) >= 4}, key=len, reverse=True):
        _sub(re.compile(re.escape(term), re.I), "remote_backend", "workspace_plugin_name")

    return s, redactions


def _iter_fenced_block_spans(text: str) -> list[tuple[str, int, int, str]]:
    """Return `(info_lang_lower, start_line_1idx, end_line_1idx, body)` using CommonMark fence rules."""
    blocks: list[tuple[str, int, int, str]] = []
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    in_fence = False
    fence_char = ""
    fence_len = 0
    info_lang = ""
    start_line = 0
    buf: list[str] = []

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            m = _FENCE_OPEN_RE.match(line)
            if not m:
                continue
            marker = m.group(1)
            info = m.group(2).strip()
            if marker[0] == "`" and "`" in info:
                continue
            in_fence = True
            fence_char = marker[0]
            fence_len = len(marker)
            info_lang = info.split()[0].lower() if info else ""
            start_line = idx
            buf = []
            continue

        m_close = re.match(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$", line)
        if m_close and m_close.group(1)[0] == fence_char and len(m_close.group(1)) >= fence_len:
            blocks.append((info_lang, start_line, idx, "\n".join(buf)))
            in_fence = False
            fence_char = ""
            fence_len = 0
            info_lang = ""
            buf = []
            continue
        buf.append(line)

    if in_fence:
        blocks.append((info_lang, start_line, len(lines), "\n".join(buf)))
    return blocks


def iter_fenced_blocks(text: str) -> list[tuple[str, str]]:
    """Return `(info_lang_lower, inner_text)` for all fenced Markdown code blocks."""
    return [(lang, body) for lang, _, _, body in _iter_fenced_block_spans(text)]


def max_backtick_run(text: str) -> int:
    """Return length of the longest contiguous backtick run inside `text`."""
    best = 0
    for m in re.finditer(r"`+", str(text or "")):
        if len(m.group(0)) > best:
            best = len(m.group(0))
    return best


def _iter_joined_shell_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Return `(start_line_1idx, logical_line)` joining trailing backslash continuations."""
    joined: list[tuple[int, str]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        raw = lines[idx]
        if not raw.rstrip().endswith("\\"):
            idx += 1
            continue
        start_no = idx + 1
        parts = [raw.rstrip()[:-1]]
        idx += 1
        while idx < total:
            nxt = lines[idx]
            if nxt.rstrip().endswith("\\"):
                parts.append(nxt.rstrip()[:-1])
                idx += 1
            else:
                parts.append(nxt)
                idx += 1
                break
        joined.append((start_no, " ".join(parts)))
    return joined


def scan_text_security(
    text: str,
    *,
    label: str = "submission",
    extra_privacy_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    allow_lean_shortcut_terms: bool = False,
) -> dict[str, Any]:
    """Scan text for privacy leaks, prompt injections, dangerous shell commands, untrusted URLs, and banned Lean shortcuts."""
    privacy_findings: list[dict[str, Any]] = []
    safety_findings: list[dict[str, Any]] = []
    extra = list(extra_privacy_patterns or ())
    seen: set[tuple[str, str, int, str]] = set()

    def _add(bucket: list[dict[str, Any]], kind: str, rule: str, line_no: int, detail: str) -> None:
        key = (kind, rule, line_no, detail)
        if key in seen or (len(privacy_findings) + len(safety_findings)) >= 100:
            return
        seen.add(key)
        bucket.append(
            {
                "kind": kind,
                "rule": rule,
                "line": line_no,
                "detail": detail,
            }
        )

    raw_text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = raw_text.split("\n")
    lean_fenced_lines: set[int] = set()
    if not allow_lean_shortcut_terms:
        for lang, start_ln, end_ln, body in _iter_fenced_block_spans(raw_text):
            if lang not in ("lean", "lean4"):
                continue
            for ln in range(start_ln, end_ln + 1):
                lean_fenced_lines.add(ln)
            for construct in scan_banned_lean_constructs(body):
                _add(
                    safety_findings,
                    "safety",
                    "banned_lean_shortcut",
                    start_ln,
                    f"Uses forbidden Lean construct '{construct}' inside fenced Lean block.",
                )

    for lineno, line in enumerate(lines, 1):
        for rule, pat in LEAK_PATTERNS:
            for m in pat.finditer(line):
                matched = m.group(0)
                if rule == "posix_home_path":
                    full_m = _POSIX_HOME_FULL_RE.match(line, m.start())
                    matched = full_m.group(0) if full_m is not None else matched
                if not _is_exempt_match(label, rule, line, matched):
                    _add(privacy_findings, "privacy", rule, lineno, f"Blocked privacy pattern '{rule}' detected.")
                    break
        if _WINDOWS_ABS_PATH_RE.search(line):
            _add(privacy_findings, "privacy", "windows_abs_path", lineno, "Absolute Windows path detected.")
        for rule, pat in SUBMISSION_EXTRA_PRIVACY_PATTERNS:
            if rule == "email_address":
                for em in pat.findall(line):
                    if not _is_exempt_email(em):
                        _add(privacy_findings, "privacy", rule, lineno, "Personal email address detected.")
                        break
            elif pat.search(line):
                _add(privacy_findings, "privacy", rule, lineno, f"Blocked privacy pattern '{rule}' detected.")
        for rule, pat in extra:
            if pat.search(line):
                _add(privacy_findings, "privacy", rule, lineno, f"Environment-specific identifier ({rule}) detected.")

        for rule, pat, detail in PROMPT_SAFETY_PATTERNS:
            if pat.search(line):
                _add(safety_findings, "safety", rule, lineno, detail)
        if (
            not allow_lean_shortcut_terms
            and lineno not in lean_fenced_lines
            and BANNED_LEAN_SHORTCUT_RE.search(line)
            and not LEAN_WARNING_CONTEXT_RE.search(line)
        ):
            _add(
                safety_findings,
                "safety",
                "banned_lean_shortcut",
                lineno,
                "Uses banned Lean shortcut/axiom outside a warning or prohibition context.",
            )
        for url in URL_RE.findall(line):
            if not is_allowed_pack_url(url):
                try:
                    host = (urlparse(url.rstrip(".,;:!?)")).hostname or "unknown").lower()
                except Exception:
                    host = "unknown"
                _add(
                    safety_findings,
                    "safety",
                    "untrusted_external_url",
                    lineno,
                    f"External URL host '{host}' is not on the Cargo Pack allowlist.",
                )

    for start_ln, joined_line in _iter_joined_shell_lines(lines):
        if _DANGEROUS_SHELL_RE.search(joined_line):
            _add(
                safety_findings,
                "safety",
                "dangerous_shell_command",
                start_ln,
                "References dangerous download/exec, destructive shell, or credential-access commands.",
            )

    all_findings = [*privacy_findings, *safety_findings]
    return {
        "passed": len(all_findings) == 0,
        "privacy_findings": privacy_findings,
        "safety_findings": safety_findings,
        "findings": all_findings,
    }


def scan_json_strings_security(
    data: Any,
    *,
    label: str = "json",
    extra_privacy_patterns: list[tuple[str, re.Pattern[str]]] | None = None,
    allow_failure_cluster_patterns: bool = False,
    max_depth: int = MAX_JSON_SCAN_DEPTH,
    max_nodes: int = MAX_JSON_SCAN_NODES,
    max_bytes: int = MAX_JSON_SCAN_BYTES,
) -> dict[str, Any]:
    """Recursively scan decoded JSON keys and string values (including nested JSON strings), failing closed on caps."""
    privacy_findings: list[dict[str, Any]] = []
    safety_findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()
    nodes = 0
    total_bytes = 0

    def _add(bucket: list[dict[str, Any]], kind: str, rule: str, line_no: int, detail: str) -> None:
        key = (kind, rule, line_no, detail)
        if key in seen or (len(privacy_findings) + len(safety_findings)) >= 100:
            return
        seen.add(key)
        bucket.append({"kind": kind, "rule": rule, "line": line_no, "detail": detail})

    def _merge(scan: dict[str, Any]) -> None:
        for f in scan.get("privacy_findings") or []:
            _add(privacy_findings, "privacy", str(f.get("rule") or ""), int(f.get("line") or 0), str(f.get("detail") or ""))
        for f in scan.get("safety_findings") or []:
            _add(safety_findings, "safety", str(f.get("rule") or ""), int(f.get("line") or 0), str(f.get("detail") or ""))

    def _try_decode_nested_json(raw_s: str, depth: int, path: tuple[Any, ...]) -> None:
        stripped = raw_s.lstrip()
        if not stripped.startswith(("{", "[", '"')):
            return
        try:
            nested = json_loads_strict_unique(stripped)
        except ValueError as exc:
            if "Duplicate JSON key" in str(exc):
                _add(safety_findings, "safety", "duplicate_json_key", 0, str(exc))
            return
        except TypeError:
            return
        if isinstance(nested, (dict, list)):
            _walk(nested, depth + 1, path)
        elif isinstance(nested, str) and nested != raw_s:
            _walk(nested, depth + 1, path)

    def _walk(obj: Any, depth: int, path: tuple[Any, ...]) -> None:
        nonlocal nodes, total_bytes
        if (len(privacy_findings) + len(safety_findings)) >= 100:
            return
        nodes += 1
        if nodes > max_nodes:
            _add(safety_findings, "safety", "json_scan_node_limit", 0, f"JSON node count exceeded limit ({max_nodes}).")
            return
        if depth > max_depth:
            _add(safety_findings, "safety", "json_scan_depth_limit", 0, f"JSON nesting depth exceeded limit ({max_depth}).")
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str):
                    kb = len(k.encode("utf-8", errors="replace"))
                    total_bytes += kb
                    if total_bytes > max_bytes:
                        _add(safety_findings, "safety", "json_scan_byte_limit", 0, f"Decoded JSON string bytes exceeded limit ({max_bytes}).")
                        return
                    _merge(
                        scan_text_security(
                            k,
                            label=label,
                            extra_privacy_patterns=extra_privacy_patterns,
                            allow_lean_shortcut_terms=False,
                        )
                    )
                    _try_decode_nested_json(k, depth, path + ("<key>",))
                _walk(v, depth + 1, path + (str(k),))
            return
        if isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, depth + 1, path + (idx,))
            return
        if isinstance(obj, str):
            total_bytes += len(obj.encode("utf-8", errors="replace"))
            if total_bytes > max_bytes:
                _add(safety_findings, "safety", "json_scan_byte_limit", 0, f"Decoded JSON string bytes exceeded limit ({max_bytes}).")
                return
            is_fc_pattern = (
                allow_failure_cluster_patterns
                and len(path) == 3
                and path[0] in _FAILURE_CLUSTER_SECTIONS
                and isinstance(path[1], int)
                and path[2] == "pattern"
            )
            _merge(
                scan_text_security(
                    obj,
                    label=label,
                    extra_privacy_patterns=extra_privacy_patterns,
                    allow_lean_shortcut_terms=is_fc_pattern,
                )
            )
            _try_decode_nested_json(obj, depth, path + ("<json>",))

    _walk(data, 0, ())
    all_findings = [*privacy_findings, *safety_findings]
    return {
        "passed": len(all_findings) == 0,
        "privacy_findings": privacy_findings,
        "safety_findings": safety_findings,
        "findings": all_findings,
    }


def check_gh_cli_status(cfg: Any | None = None) -> dict[str, Any]:
    """Return whether GitHub CLI (`gh`) is installed and signed in, without prompting or throwing."""
    configured = ""
    if cfg is not None:
        try:
            configured = str(getattr(getattr(cfg, "tools", None), "gh_bin", "") or "").strip()
        except Exception:
            configured = ""
    gh_bin = ""
    if configured:
        gh_bin = which_no_cwd(configured) or (configured if Path(configured).is_file() else "")
    if not gh_bin:
        gh_bin = which_no_cwd("gh") or ""
    if not gh_bin:
        return {"available": False, "authenticated": False, "login": "", "bin": ""}

    env = dict(os.environ)
    env["GH_PROMPT_DISABLED"] = "1"
    env["NO_COLOR"] = "1"
    try:
        res = subprocess.run(
            [gh_bin, "auth", "status"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            env=env,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
    except Exception:
        return {"available": True, "authenticated": False, "login": "", "bin": Path(gh_bin).name}

    combined = f"{res.stdout or ''}\n{res.stderr or ''}"
    login = ""
    m = re.search(r"Logged in to [^\s]+ (?:account|as) ([A-Za-z0-9-]+)", combined, re.I)
    if m:
        login = m.group(1).strip()
    return {
        "available": True,
        "authenticated": res.returncode == 0,
        "login": login,
        "bin": Path(gh_bin).name,
        "_path": gh_bin,
    }


def _public_gh_status(raw: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def _split_markdown_sections(text: str, *, include_preamble: bool = False) -> list[tuple[str, str]]:
    """Split Markdown into `(heading, full_section_text)` pairs using CommonMark code-fence rules."""
    sections: list[tuple[str, str]] = []
    cur_heading = ""
    cur_lines: list[str] = []
    preamble_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    def _flush() -> None:
        if cur_heading and cur_lines:
            body = "\n".join(cur_lines).strip()
            if body:
                sections.append((cur_heading, body))

    for line in str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not in_fence:
            mf = _FENCE_OPEN_RE.match(line)
            if mf:
                marker = mf.group(1)
                info = mf.group(2).strip()
                if not (marker[0] == "`" and "`" in info):
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                    if cur_heading:
                        cur_lines.append(line)
                    elif include_preamble:
                        preamble_lines.append(line)
                    continue
            mh = _MD_HEADING_RE.match(line)
            if mh:
                _flush()
                cur_heading = mh.group(2).strip()
                cur_lines = [line]
                continue
        else:
            mc = re.match(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$", line)
            if mc and mc.group(1)[0] == fence_char and len(mc.group(1)) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            if cur_heading:
                cur_lines.append(line)
            elif include_preamble:
                preamble_lines.append(line)
            continue

        if cur_heading:
            cur_lines.append(line)
        elif include_preamble:
            preamble_lines.append(line)
    _flush()

    if include_preamble and preamble_lines:
        pre_txt = "\n".join(preamble_lines).strip()
        if pre_txt:
            sections.insert(0, ("Preamble", pre_txt))
    return sections


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _resolve_baseline_root() -> Path | None:
    try:
        from .setup_init import _resolve_bundled_asset_root

        return _resolve_bundled_asset_root()
    except Exception:
        return None


def _is_boilerplate_diff(ws_section: str, base_section: str) -> bool:
    """Return True if a prompt section only differs by paths/config lines."""
    ws_lines = [ln.strip() for ln in ws_section.splitlines() if ln.strip()]
    base_lines = [ln.strip() for ln in base_section.splitlines() if ln.strip()]
    diff_lines = [ln for ln in ws_lines if ln not in set(base_lines)]
    if not diff_lines:
        return True
    meaningful = 0
    for ln in diff_lines:
        if re.match(r"^(?:Workspace|Config|Repo|Worktree|Log)\b.*:\s*", ln, re.I):
            continue
        if _WINDOWS_ABS_PATH_RE.search(ln) and len(ln) < 180 and " " not in ln.strip("`-• "):
            continue
        meaningful += 1
    return meaningful == 0


def _normalize_sig_token(raw: Any, *, max_len: int = 80) -> str:
    """Normalize a metadata label/signature into safe lowercase identifier chars."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip().splitlines()[0] if raw.strip() else ""
    if not s or _LEAN_CODE_LIKE_RE.search(s):
        return ""
    s = re.sub(r"[^a-z0-9._:/-]+", "_", s.lower()).strip("_./:-")
    return s[:max_len].rstrip("_./:-")


def _normalize_route_token(raw: Any, *, max_len: int = 64) -> str:
    """Normalize a route/endpoint string without query strings or dynamic IDs."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip().split("?", 1)[0].split("#", 1)[0]
    if not s or _LEAN_CODE_LIKE_RE.search(s):
        return ""
    parts: list[str] = []
    mask_next = False
    for seg in s.split("/"):
        seg = seg.strip()
        if not seg:
            continue
        if mask_next:
            parts.append(":id")
            mask_next = False
        elif re.fullmatch(r"(?:\d+|[0-9a-fA-F-]{8,})", seg):
            parts.append(":id")
        else:
            clean_seg = re.sub(r"[^a-z0-9._-]+", "_", seg.lower()).strip("_")
            if clean_seg:
                parts.append(clean_seg[:32])
                if clean_seg in _DYNAMIC_ROUTE_PARENTS:
                    mask_next = True
        if len(parts) >= 6:
            break
    if not parts:
        return ""
    return ("/" + "/".join(parts))[:max_len]


def _read_jsonl_regular_bounded(path: Path, max_bytes: int) -> list[dict[str, Any]]:
    """Safely read JSONL dicts from a non-symlink regular file up to `max_bytes` from the tail."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return []
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return []
        with path.open("rb") as fh:
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                fh.readline()
            raw = fh.read(max_bytes)
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for raw_ln in raw.decode("utf-8", errors="replace").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        try:
            rec = json.loads(ln, parse_constant=reject_json_constant)
        except (ValueError, TypeError):
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def collect_cargo_candidates(
    workspace_root: Path,
    *,
    cfg: Any | None = None,
) -> dict[str, Any]:
    """Read-only extraction of shareable optimization candidates from a workspace."""
    ws = Path(workspace_root).resolve()
    baseline_root = _resolve_baseline_root()
    scrub_terms = _discover_workspace_plugin_terms(ws)
    extra_privacy = derive_runtime_privacy_terms(ws)

    def _scrub_draft(val: str) -> str:
        cleaned, _ = scrub_text(
            val,
            workspace_root=ws,
            extra_scrub_terms=scrub_terms,
            extra_privacy_patterns=extra_privacy,
        )
        return cleaned

    candidates: list[dict[str, Any]] = []
    sources_checked: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add_candidate(
        cid: str,
        category: str,
        title: str,
        summary: str,
        content: str,
        source_label: str,
        *,
        selected: bool = True,
    ) -> bool:
        if cid in seen_ids or len(candidates) >= MAX_CARGO_ITEMS:
            return False
        cat_key = category if category in _ALLOWED_CATEGORIES else "custom"
        cat_label, target_file = _ALLOWED_CATEGORIES[cat_key]
        body = str(content or "").strip()
        if not body:
            return False
        seen_ids.add(cid)
        candidates.append(
            {
                "id": cid,
                "category": cat_key,
                "category_label": cat_label,
                "target_file": target_file,
                "source": source_label,
                "title": _scrub_draft(str(title or "").strip())[:MAX_ITEM_TITLE_LEN],
                "summary": _scrub_draft(str(summary or "").strip())[:MAX_ITEM_SUMMARY_LEN],
                "content": _scrub_draft(body)[:MAX_ITEM_CONTENT_LEN],
                "selected": bool(selected),
            }
        )
        return True

    doc_specs: tuple[tuple[str, str, str, str], ...] = (
        ("docs/LOCAL_PATTERNS.md", "lean_pattern", "LOCAL_PATTERNS.md", "docs/LEAN4_PATTERNS.md"),
        ("docs/LOCAL_SOP_NOTES.md", "sop_guardrail", "LOCAL_SOP_NOTES.md", "docs/FLEET_SOP.md"),
        ("docs/LOCAL_ANTI_PATTERNS.md", "anti_pattern", "LOCAL_ANTI_PATTERNS.md", "docs/ANTI_PATTERNS.md"),
        ("docs/LEAN4_PATTERNS.md", "lean_pattern", "LEAN4_PATTERNS.md", "docs/LEAN4_PATTERNS.md"),
        ("docs/FLEET_SOP.md", "sop_guardrail", "FLEET_SOP.md", "docs/FLEET_SOP.md"),
        ("docs/ANTI_PATTERNS.md", "anti_pattern", "ANTI_PATTERNS.md", "docs/ANTI_PATTERNS.md"),
        ("prompts/SOLVER_PROMPT.md", "prompt_refinement", "SOLVER_PROMPT.md", "prompts/SOLVER_PROMPT.md"),
        ("prompts/OVERSEER_PROMPT.md", "prompt_refinement", "OVERSEER_PROMPT.md", "prompts/OVERSEER_PROMPT.md"),
    )
    seen_doc_bodies: set[tuple[str, str]] = set()
    for rel, category, label, baseline_rel in doc_specs:
        wp = ws / rel
        if is_link_or_junction(wp.parent) or is_link_or_junction(wp):
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        try:
            st = wp.lstat()
        except OSError:
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        if not stat.S_ISREG(st.st_mode):
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        if st.st_size > _MAX_DOC_READ_BYTES:
            sources_checked.append({"source": label, "present": True, "candidates": 0})
            continue
        try:
            with wp.open("rb") as fh:
                raw_doc = fh.read(_MAX_DOC_READ_BYTES + 1)
        except OSError:
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        if len(raw_doc) > _MAX_DOC_READ_BYTES:
            sources_checked.append({"source": label, "present": True, "candidates": 0})
            continue
        w_txt = raw_doc.decode("utf-8", errors="replace")
        bp = None
        if category in ("lean_pattern", "sop_guardrail", "anti_pattern"):
            try:
                from .cargo_pack import resolve_cargo_pack_baseline_doc

                bp = resolve_cargo_pack_baseline_doc(ws, baseline_rel)
            except Exception:
                bp = None
        if bp is None and baseline_root is not None:
            bp = baseline_root / baseline_rel
        b_txt = ""
        if bp is not None and not is_link_or_junction(bp.parent) and not is_link_or_junction(bp):
            try:
                bst = bp.lstat()
                if stat.S_ISREG(bst.st_mode) and bst.st_size <= _MAX_DOC_READ_BYTES:
                    with bp.open("rb") as fh:
                        raw_b = fh.read(_MAX_DOC_READ_BYTES + 1)
                    if len(raw_b) <= _MAX_DOC_READ_BYTES:
                        b_txt = raw_b.decode("utf-8", errors="replace")
            except OSError:
                b_txt = ""
        base_sections = _split_markdown_sections(b_txt)
        base_by_heading = {h.lower(): body for h, body in base_sections}
        base_bodies = {_norm_ws(body) for _, body in base_sections}
        found = 0
        for idx, (heading, body) in enumerate(_split_markdown_sections(w_txt), 1):
            norm_b = _norm_ws(body)
            if norm_b in base_bodies or (category, norm_b) in seen_doc_bodies:
                continue
            seen_doc_bodies.add((category, norm_b))
            base_match = base_by_heading.get(heading.lower(), "")
            if category == "prompt_refinement" and base_match and _is_boilerplate_diff(body, base_match):
                continue
            first_line = next(
                (ln.strip("-* ").strip() for ln in body.splitlines()[1:] if ln.strip() and not ln.strip().startswith("```")),
                heading,
            )
            kind_note = "Modified section" if base_match else "New section"
            if _add_candidate(
                f"{category}:{label}:{idx}",
                category,
                heading,
                f"{kind_note} in {label}: {first_line[:160]}",
                body,
                label,
                selected=not base_match or category in ("lean_pattern", "sop_guardrail", "anti_pattern"),
            ):
                found += 1
        sources_checked.append({"source": label, "present": True, "candidates": found})

    # Systematization ledger (unique fix / harvest entries + Rule-of-Two anti_pattern drafts)
    claims_dir = ws / "claims"
    led_path = claims_dir / "systematization_ledger.jsonl"
    led_found = 0
    led_ap_found = 0
    led_cat_stats: dict[str, dict[str, Any]] = {}
    if not is_link_or_junction(claims_dir) and not is_link_or_junction(led_path) and led_path.is_file():
        seen_led: set[tuple[str, str, str]] = set()
        led_type_cat_counts: dict[tuple[str, str], int] = {}
        for rec in _read_jsonl_regular_bounded(led_path, _MAX_LEDGER_READ_BYTES):
            rtype = str(rec.get("type") or "").strip().lower()
            cat = str(rec.get("category") or rec.get("pattern") or "").strip()
            cat_norm = _normalize_sig_token(_scrub_draft(cat), max_len=64)
            if not cat_norm:
                continue
            if rtype in ("nudge", "fix"):
                led_type_cat_counts[(rtype, cat_norm)] = led_type_cat_counts.get((rtype, cat_norm), 0) + 1
                st_info = led_cat_stats.setdefault(cat_norm, {"nudge": 0, "fix": 0, "max_rung": 0})
                st_info[rtype] += 1
                raw_rung = rec.get("rung")
                if isinstance(raw_rung, int) and not isinstance(raw_rung, bool) and raw_rung > st_info["max_rung"]:
                    st_info["max_rung"] = raw_rung
            if rtype not in ("fix", "harvest") or led_found >= 12:
                continue
            summary = str(rec.get("summary") or rec.get("fix") or rec.get("note") or rec.get("detail") or "").strip()
            key = (rtype, cat.lower(), summary.lower()[:120])
            if key in seen_led or (not summary and not rec.get("pattern")):
                continue
            seen_led.add(key)
            body_lines = [
                f"- Type: `{rtype}`",
                f"- Category: `{cat}`",
            ]
            if rec.get("rung"):
                body_lines.append(f"- Rung: `{rec.get('rung')}`")
            if summary:
                body_lines.append(f"- Summary: {summary}")
            if _add_candidate(
                f"systematization:{led_found + 1}",
                "systematization",
                f"[{rtype}] {cat}",
                summary or f"Recorded {rtype} entry under {cat}.",
                "\n".join(body_lines),
                "systematization_ledger.jsonl",
                selected=True,
            ):
                led_found += 1

        # Emit Rule-of-Two anti_pattern drafts (selected=False; metadata only, zero raw code/paths)
        ranked_cats = sorted(
            (
                (cat_norm, int(st_info["nudge"]) + int(st_info["fix"]), st_info)
                for cat_norm, st_info in led_cat_stats.items()
                if (int(st_info["nudge"]) + int(st_info["fix"])) >= 2
            ),
            key=lambda item: (-item[1], item[0]),
        )
        for cat_norm, total_cnt, st_info in ranked_cats[:_MAX_LEDGER_ANTI_PATTERN_DRAFTS]:
            n_cnt = led_type_cat_counts.get(("nudge", cat_norm), 0)
            f_cnt = led_type_cat_counts.get(("fix", cat_norm), 0)
            max_rung = int(st_info["max_rung"])
            body_lines = [
                f"### Draft Anti-Pattern: {cat_norm}",
                "",
                "- Status: `draft` (requires operator review before promotion)",
                "- Origin: `systematization_ledger.jsonl` (Rule of Two)",
                f"- Category: `{cat_norm}`",
                f"- Occurrences: {total_cnt} (nudge={n_cnt}, fix={f_cnt})",
            ]
            if max_rung > 0:
                body_lines.append(f"- Highest Rung Recorded: `{max_rung}`")
            body_lines.append(
                "- Promotion Gate: verify root cause and generalize guidance before promoting to `knowledge/ANTI_PATTERNS.md`."
            )
            title = _scrub_draft(f"[Draft] Recurring category: {cat_norm} ({total_cnt}x)")
            summary = _scrub_draft(
                f"Rule-of-Two draft from systematization ledger: {cat_norm} (nudge={n_cnt}, fix={f_cnt})."
            )
            content = _scrub_draft("\n".join(body_lines))
            if _add_candidate(
                f"anti_pattern:ledger:{cat_norm}",
                "anti_pattern",
                title,
                summary,
                content,
                "systematization_ledger.jsonl",
                selected=False,
            ):
                led_ap_found += 1

        sources_checked.append(
            {"source": "systematization_ledger.jsonl", "present": True, "candidates": led_found + led_ap_found}
        )
    else:
        sources_checked.append({"source": "systematization_ledger.jsonl", "present": False, "candidates": 0})

    # Blind Step-Back Critic history (recurring or resolved SOP guardrails)
    critic_hist_path = claims_dir / "step_back_history.jsonl"
    critic_found = 0
    critic_present = (
        not is_link_or_junction(claims_dir)
        and not is_link_or_junction(critic_hist_path)
        and critic_hist_path.is_file()
    )
    if critic_present:
        critic_groups: dict[str, dict[str, Any]] = {}
        for rec in _read_jsonl_regular_bounded(critic_hist_path, _MAX_CRITIC_HISTORY_READ_BYTES):
            health_u = str(rec.get("health") or "").strip().upper()
            if health_u not in ("RED", "YELLOW"):
                continue
            raw_path = str(rec.get("pathology") or "").strip()
            if not raw_path or raw_path.lower() == "none":
                continue
            slug = _normalize_sig_token(_scrub_draft(raw_path), max_len=48)
            if not slug:
                continue
            grp = critic_groups.setdefault(
                slug,
                {
                    "pathology": _scrub_draft(raw_path),
                    "red": 0,
                    "yellow": 0,
                    "latest_health": health_u,
                    "latest_ts": str(rec.get("ts") or ""),
                    "recs": [],
                    "recs_seen": set(),
                },
            )
            if health_u == "RED":
                grp["red"] += 1
            else:
                grp["yellow"] += 1
            grp["latest_health"] = health_u
            if rec.get("ts"):
                grp["latest_ts"] = str(rec.get("ts") or "")
            raw_recs = rec.get("recommended_adjustments")
            if isinstance(raw_recs, list):
                for rr in raw_recs:
                    clean_rr = _scrub_draft(str(rr or "")).strip()
                    low_rr = clean_rr.lower()[:120]
                    if clean_rr and low_rr not in grp["recs_seen"] and len(grp["recs"]) < 5:
                        grp["recs_seen"].add(low_rr)
                        grp["recs"].append(clean_rr)

        def _critic_slug_has_fix(slug: str) -> bool:
            target_prefix = f"critic_red_{slug[:44].strip('_')}"
            for cat_key, st_info in led_cat_stats.items():
                if int(st_info.get("fix") or 0) <= 0:
                    continue
                if cat_key == f"critic_red_{slug}" or (
                    cat_key.startswith("critic_red_")
                    and (cat_key.startswith(target_prefix) or target_prefix.startswith(cat_key))
                ):
                    return True
            return False

        qualifying: list[tuple[str, dict[str, Any], bool]] = []
        for slug, grp in critic_groups.items():
            total_hits = int(grp["red"]) + int(grp["yellow"])
            if total_hits <= 0 or not grp["recs"]:
                continue
            has_fix = _critic_slug_has_fix(slug)
            if total_hits >= 2 or has_fix:
                qualifying.append((slug, grp, has_fix))

        qualifying.sort(key=lambda item: (-(1 if item[2] else 0), -(item[1]["red"] * 2 + item[1]["yellow"]), item[0]))
        for slug, grp, has_fix in qualifying[:_MAX_CRITIC_CARGO_DRAFTS]:
            status_lbl = "resolved" if has_fix else "recurring draft"
            path_disp = str(grp["pathology"])
            body_lines = [
                f"### Blind Critic Guardrail: {path_disp}",
                "",
                f"- Status: `{status_lbl}` ({'fix logged in systematization ledger' if has_fix else 'review and generalize before promotion'})",
                "- Origin: `step_back_history.jsonl`",
                f"- Findings: {grp['red']} RED, {grp['yellow']} YELLOW",
                "",
                "Recommendations:",
            ]
            for rr in grp["recs"]:
                body_lines.append(f"- {rr}")
            title = _scrub_draft(f"[Critic SOP] {path_disp} ({status_lbl})")
            summary = _scrub_draft(
                f"Blind Critic {status_lbl} ({grp['red']} RED, {grp['yellow']} YELLOW): {grp['recs'][0][:140]}"
            )
            content = _scrub_draft("\n".join(body_lines))
            if _add_candidate(
                f"critic_sop:{slug}",
                "sop_guardrail",
                title,
                summary,
                content,
                "step_back_history.jsonl",
                selected=bool(has_fix),
            ):
                critic_found += 1

    sources_checked.append(
        {"source": "step_back_history.jsonl", "present": critic_present, "candidates": critic_found}
    )

    # Recurring dev anomalies (anti_pattern drafts, selected=False, metadata only)
    anom_path = claims_dir / "dev_anomalies.jsonl"
    anom_found = 0
    anom_present = not is_link_or_junction(claims_dir) and not is_link_or_junction(anom_path) and anom_path.is_file()
    if anom_present:
        anom_groups: dict[str, dict[str, Any]] = {}
        for rec in _read_jsonl_regular_bounded(anom_path, _MAX_ANOMALIES_READ_BYTES):
            if str(rec.get("source_type") or "").strip().lower() == "derived_health":
                continue
            kind = _normalize_sig_token(_scrub_draft(str(rec.get("kind") or rec.get("category") or "")), max_len=64)
            if not kind:
                continue
            source_tok = _normalize_sig_token(_scrub_draft(str(rec.get("source") or "")), max_len=40)
            route_tok = _normalize_route_token(_scrub_draft(str(rec.get("route") or "")), max_len=48)
            sig_parts = [kind]
            if source_tok:
                sig_parts.append(source_tok)
            if route_tok:
                sig_parts.append(route_tok)
            sig = "|".join(sig_parts)
            grp = anom_groups.setdefault(
                sig,
                {"kind": kind, "source": source_tok, "route": route_tok, "count": 0, "severities": set()},
            )
            grp["count"] += 1
            sev = str(rec.get("severity") or "").strip().lower()
            if sev in _ALLOWED_SEVERITIES:
                grp["severities"].add(sev)

        ranked_anoms = sorted(
            ((sig, grp) for sig, grp in anom_groups.items() if grp["count"] >= 2),
            key=lambda item: (-item[1]["count"], item[0]),
        )
        for sig, grp in ranked_anoms[:_MAX_ANOMALY_ANTI_PATTERN_DRAFTS]:
            sevs = ", ".join(sorted(grp["severities"])) or "unknown"
            body_lines = [
                f"### Draft Anti-Pattern: {grp['kind']}",
                "",
                "- Status: `draft` (requires operator review before promotion)",
                "- Origin: `dev_anomalies.jsonl`",
                f"- Kind: `{grp['kind']}`",
            ]
            if grp["source"]:
                body_lines.append(f"- Source: `{grp['source']}`")
            if grp["route"]:
                body_lines.append(f"- Route: `{grp['route']}`")
            body_lines.extend(
                [
                    f"- Occurrences: {grp['count']}",
                    f"- Severities: `{sevs}`",
                    "- Promotion Gate: confirm systemic failure mode and add concrete mitigation before promoting.",
                ]
            )
            label_sig = f"{grp['kind']} ({grp['source'] or grp['route']})" if (grp["source"] or grp["route"]) else grp["kind"]
            cid_slug = _normalize_sig_token(sig.replace("|", "_"), max_len=80) or grp["kind"]
            if _add_candidate(
                f"anti_pattern:anomaly:{cid_slug}",
                "anti_pattern",
                _scrub_draft(f"[Draft] Recurring anomaly: {label_sig} ({grp['count']}x)"),
                _scrub_draft(f"Recurring anomaly signature '{label_sig}' observed {grp['count']} times (severities: {sevs})."),
                _scrub_draft("\n".join(body_lines)),
                "dev_anomalies.jsonl",
                selected=False,
            ):
                anom_found += 1
    sources_checked.append({"source": "dev_anomalies.jsonl", "present": anom_present, "candidates": anom_found})

    # Repeated failed handoff rejections (anti_pattern drafts, selected=False, normalized reason metadata only)
    cfg_failed = getattr(getattr(cfg, "paths", None), "handoff_failed", None) if cfg is not None else None
    failed_dir = Path(cfg_failed) if cfg_failed is not None else (ws / "workers" / "submitter" / "handoff" / "failed")
    fail_found = 0
    fail_present = (
        not is_link_or_junction(failed_dir.parent)
        and not is_link_or_junction(failed_dir)
        and failed_dir.is_dir()
    )
    if fail_present:
        entries: list[tuple[float, str, Path]] = []
        try:
            with os.scandir(failed_dir) as it:
                for de in it:
                    if not de.name.lower().endswith(".json"):
                        continue
                    fp = Path(de.path)
                    if is_link_or_junction(fp):
                        continue
                    try:
                        st = fp.lstat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_FAILED_JSON_BYTES:
                        continue
                    entries.append((st.st_mtime, de.name, fp))
        except OSError:
            entries = []
        entries.sort(key=lambda item: (-item[0], item[1]))

        fail_groups: dict[str, dict[str, Any]] = {}
        for _, _, fp in entries[:_MAX_FAILED_JSON_SCAN]:
            try:
                raw_obj = json.loads(
                    fp.read_text(encoding="utf-8", errors="replace"),
                    parse_constant=reject_json_constant,
                )
            except (OSError, ValueError, TypeError):
                continue
            if not isinstance(raw_obj, dict):
                continue
            reason_raw = ""
            for key in ("_reason", "reason", "failure_code", "error_code", "code", "category"):
                val = raw_obj.get(key)
                if isinstance(val, str) and val.strip():
                    reason_raw = val.strip()
                    break
            status_tok = ""
            for key in ("_status", "status"):
                val = raw_obj.get(key)
                if isinstance(val, str) and val.strip():
                    cand_status = val.strip()
                    if _FAILED_STATUS_CODE_RE.fullmatch(cand_status):
                        status_scrubbed = _scrub_draft(cand_status)
                        if status_scrubbed == cand_status:
                            status_tok = _normalize_sig_token(status_scrubbed, max_len=48)
                    break
            if reason_raw:
                if not _FAILED_REASON_CODE_RE.fullmatch(reason_raw):
                    continue
                reason_scrubbed = _scrub_draft(reason_raw)
                if reason_scrubbed != reason_raw:
                    continue
                reason_sig = _normalize_sig_token(reason_scrubbed, max_len=64)
            elif status_tok:
                reason_sig = status_tok
            else:
                reason_sig = ""
            if not reason_sig:
                continue
            grp = fail_groups.setdefault(
                reason_sig,
                {"count": 0, "statuses": set(), "bundle_types": set()},
            )
            grp["count"] += 1
            if status_tok:
                grp["statuses"].add(status_tok)
            btype = str(raw_obj.get("bundle_type") or "").strip().lower()
            if btype in _ALLOWED_BUNDLE_TYPES:
                grp["bundle_types"].add(btype)

        ranked_fails = sorted(
            ((sig, grp) for sig, grp in fail_groups.items() if grp["count"] >= 2),
            key=lambda item: (-item[1]["count"], item[0]),
        )
        for reason_sig, grp in ranked_fails[:_MAX_FAILED_ANTI_PATTERN_DRAFTS]:
            statuses = ", ".join(sorted(grp["statuses"])) or "unspecified"
            btypes = ", ".join(sorted(grp["bundle_types"])) or "unspecified"
            body_lines = [
                f"### Draft Anti-Pattern: {reason_sig}",
                "",
                "- Status: `draft` (requires operator review before promotion)",
                "- Origin: `handoff/failed/` (normalized metadata only)",
                f"- Failure Reason: `{reason_sig}`",
                f"- Occurrences: {grp['count']}",
                f"- Statuses: `{statuses}`",
                f"- Bundle Types: `{btypes}`",
                "- Promotion Gate: verify root cause and generalize fix without problem IDs, proofs, or paths.",
            ]
            if _add_candidate(
                f"anti_pattern:failed_handoff:{reason_sig}",
                "anti_pattern",
                _scrub_draft(f"[Draft] Repeated handoff failure: {reason_sig} ({grp['count']}x)"),
                _scrub_draft(f"Normalized handoff rejection '{reason_sig}' occurred {grp['count']} times."),
                _scrub_draft("\n".join(body_lines)),
                "handoff/failed/",
                selected=False,
            ):
                fail_found += 1
    sources_checked.append({"source": "handoff/failed/", "present": fail_present, "candidates": fail_found})

    # Metadata-only safety_trigger harvesting (strictly 8 allowed metadata keys, selected=False)
    st_path = claims_dir / "safety_triggers.jsonl"
    st_found = 0
    st_present = not is_link_or_junction(claims_dir) and not is_link_or_junction(st_path) and st_path.is_file()
    if st_present:
        try:
            from .safety_triggers import export_safety_trigger_metadata_from_path
        except ImportError:
            export_safety_trigger_metadata_from_path = None
        if callable(export_safety_trigger_metadata_from_path):
            try:
                exported = export_safety_trigger_metadata_from_path(st_path)
            except Exception:
                exported = []
            if isinstance(exported, list):
                for idx, raw_entry in enumerate(exported, 1):
                    if not isinstance(raw_entry, dict):
                        continue
                    if not all(k in raw_entry for k in _SAFETY_TRIGGER_EXPORT_KEYS):
                        continue
                    entry: dict[str, Any] = {}
                    valid = True
                    for k in _SAFETY_TRIGGER_EXPORT_KEYS:
                        val = raw_entry[k]
                        if k == "incident_count":
                            if isinstance(val, bool) or not isinstance(val, int) or val < 2 or val > 1000:
                                valid = False
                                break
                            entry[k] = val
                        elif k == "ttl_days":
                            is_default_model = str(raw_entry.get("model") or "").strip().lower() == "default"
                            if val is None:
                                if is_default_model:
                                    valid = False
                                    break
                                entry[k] = None
                            elif isinstance(val, bool) or not isinstance(val, int):
                                valid = False
                                break
                            elif is_default_model and not (1 <= val <= 30):
                                valid = False
                                break
                            elif not is_default_model and not (1 <= val <= 365):
                                valid = False
                                break
                            else:
                                entry[k] = val
                        else:
                            entry[k] = _scrub_draft(str(val or "")).strip()
                    if not valid or not entry.get("target_id"):
                        continue
                    title = _scrub_draft(f"{entry['target_id']} ({entry['harness']}/{entry['model']})")
                    summary = _scrub_draft(
                        f"Safety trigger metadata ({entry['scope']}, {entry['trigger_type']}, "
                        f"incidents={entry['incident_count']}, ttl_days={entry['ttl_days']})."
                    )
                    cid_slug = (
                        _normalize_sig_token(
                            f"{entry['target_id']}_{entry['scope']}_{entry['harness']}_{entry['model']}_{entry['trigger_type']}",
                            max_len=80,
                        )
                        or str(idx)
                    )
                    if _add_candidate(
                        f"safety_trigger:{cid_slug}",
                        "safety_trigger",
                        title,
                        summary,
                        json.dumps(entry, indent=2, sort_keys=True),
                        "safety_triggers.jsonl",
                        selected=False,
                    ):
                        st_found += 1
    sources_checked.append({"source": "safety_triggers.jsonl", "present": st_present, "candidates": st_found})

    # Anonymized aggregated telemetry insights (no problem IDs, no raw logs, no paths)
    tel_found = 0
    tel_payload: dict[str, Any] = {}
    if cfg is not None:
        try:
            from . import reaper

            rep = reaper.reap_fleet_telemetry(cfg, write_weights=False)
            totals = rep.get("totals") or {}
            failures = [
                {"category": str(c.get("category") or ""), "count": int(c.get("count") or 0)}
                for c in (rep.get("failure_clusters") or [])[:12]
                if isinstance(c, dict) and c.get("category") and int(c.get("count") or 0) > 0
            ]
            scratches = [
                {"pattern": str(c.get("pattern") or ""), "files": int(c.get("files") or 0)}
                for c in (rep.get("scratch_harvest_candidates") or [])[:12]
                if isinstance(c, dict) and c.get("pattern") and int(c.get("files") or 0) > 0
            ]
            if failures or scratches:
                tel_payload["telemetry_totals"] = {
                    k: int(totals.get(k) or 0)
                    for k in ("submit_ok", "submit_fail", "skips", "raced")
                    if k in totals
                }
                if failures:
                    tel_payload["failure_clusters"] = failures
                if scratches:
                    tel_payload["scratch_patterns"] = scratches
        except Exception:
            pass

    strat_path = claims_dir / "strategy.json"
    if (
        not is_link_or_junction(claims_dir)
        and not is_link_or_junction(strat_path)
        and strat_path.is_file()
    ):
        strat_raw: Any = {}
        try:
            st_strat = strat_path.lstat()
            if stat.S_ISREG(st_strat.st_mode) and 0 < st_strat.st_size <= _MAX_DOC_READ_BYTES:
                with strat_path.open("rb") as fh:
                    raw_strat = fh.read(_MAX_DOC_READ_BYTES + 1)
                if len(raw_strat) <= _MAX_DOC_READ_BYTES:
                    strat_raw = json.loads(
                        raw_strat.decode("utf-8", errors="replace"),
                        parse_constant=reject_json_constant,
                    )
        except (OSError, ValueError, TypeError):
            strat_raw = {}
        if isinstance(strat_raw, dict):
            fam_summary: dict[str, Any] = {}
            for fam_key in ("family_weights", "family_stats", "families"):
                val = strat_raw.get(fam_key)
                if not isinstance(val, dict) or not val:
                    continue
                sanitized_map: dict[str, Any] = {}
                for fk, fv in val.items():
                    clean_fk = _normalize_sig_token(_scrub_draft(str(fk)), max_len=48)
                    if not clean_fk:
                        continue
                    if isinstance(fv, bool):
                        continue
                    if isinstance(fv, (int, float)) and math.isfinite(float(fv)):
                        sanitized_map[clean_fk] = fv
                    elif isinstance(fv, dict):
                        numeric_sub: dict[str, int | float] = {}
                        for sk, sv in fv.items():
                            clean_sk = _normalize_sig_token(_scrub_draft(str(sk)), max_len=48)
                            if (
                                clean_sk
                                and not isinstance(sv, bool)
                                and isinstance(sv, (int, float))
                                and math.isfinite(float(sv))
                            ):
                                numeric_sub[clean_sk] = sv
                        if numeric_sub:
                            sanitized_map[clean_fk] = numeric_sub
                if sanitized_map:
                    fam_summary[fam_key] = sanitized_map
            if fam_summary:
                tel_payload["strategy_summary"] = fam_summary

    if tel_payload:
        tel_found = 1
        _add_candidate(
            "telemetry_insight:aggregate",
            "telemetry_insight",
            "Aggregated failure clusters & scratch patterns",
            "Anonymized counts only (no problem IDs, logs, or machine paths).",
            json.dumps(tel_payload, indent=2, ensure_ascii=False, allow_nan=False),
            "telemetry + strategy.json",
            selected=True,
        )
    sources_checked.append({"source": "telemetry (anonymized)", "present": bool(tel_payload), "candidates": tel_found})

    counts: dict[str, int] = {}
    for item in candidates:
        ck = item["category"]
        counts[ck] = counts.get(ck, 0) + 1

    gh_status = _public_gh_status(check_gh_cli_status(cfg))
    return {
        "ok": True,
        "target_repo": PACK_REPO,
        "fleet_version": __version__,
        "gh": gh_status,
        "sources_checked": sources_checked,
        "counts": counts,
        "candidates": candidates,
    }


def _normalize_selected_items(raw_items: Any) -> list[dict[str, str]]:
    if not isinstance(raw_items, list):
        raise ValueError("Field 'items' must be a list of Deliver Cargo entries.")
    out: list[dict[str, str]] = []
    for raw in raw_items[:MAX_CARGO_ITEMS]:
        if not isinstance(raw, dict):
            continue
        if raw.get("selected") is False:
            continue
        cat_raw = str(raw.get("category") or "custom").strip().lower()
        cat = cat_raw if cat_raw in _ALLOWED_CATEGORIES else "custom"
        cat_label, default_target = _ALLOWED_CATEGORIES[cat]
        title = str(raw.get("title") or "").strip()[:MAX_ITEM_TITLE_LEN]
        content = str(raw.get("content") or "").strip()[:MAX_ITEM_CONTENT_LEN]
        if not title and not content:
            continue
        if not title:
            title = f"{cat_label} entry"
        summary = str(raw.get("summary") or "").strip()[:MAX_ITEM_SUMMARY_LEN]
        out.append(
            {
                "category": cat,
                "category_label": cat_label,
                "target_file": default_target,
                "title": title,
                "summary": summary,
                "content": content,
            }
        )
    return out


def _neutralize_reviewer_notes(notes: str) -> str:
    """Prevent Reviewer Notes from injecting Markdown headings or raw HTML tags."""
    safe = str(notes or "").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"(?m)^([ ]{0,3})(#)", r"\1\\\2", safe)


def _build_issue_markdown(bundle: dict[str, Any]) -> str:
    items = bundle.get("items") or []
    lines: list[str] = [
        "## Deliver Cargo Submission",
        "",
        f"- **Target Pack:** `{PACK_REPO}`",
        f"- **Fleet Version:** `v{bundle['fleet_version']}`",
        f"- **Items:** {len(items)}",
        f"- **Generated (UTC):** `{bundle['created_utc']}`",
        "",
    ]
    if bundle.get("notes"):
        lines.extend(["### Reviewer Notes", "", _neutralize_reviewer_notes(bundle["notes"]), ""])

    lines.extend(
        [
            "### Summary",
            "",
            "| # | Category | Target | Title |",
            "|---|---|---|---|",
        ]
    )
    for idx, item in enumerate(items, 1):
        safe_title = item["title"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {idx} | {item['category_label']} | `{item['target_file']}` | {safe_title} |")
    lines.append("")

    for idx, item in enumerate(items, 1):
        content_s = str(item["content"] or "")
        fence_ticks = "`" * max(3, max_backtick_run(content_s) + 1)
        lang = "json" if item["category"] in ("telemetry_insight", "safety_trigger") else "markdown"
        lines.extend(
            [
                f"### {idx}. {item['title']}",
                "",
                f"*Category:* `{item['category']}` · *Suggested target:* `{item['target_file']}`",
                "",
            ]
        )
        if item.get("summary"):
            lines.extend([item["summary"], ""])
        lines.extend([f"{fence_ticks}{lang}", content_s, fence_ticks, ""])

    bundle_str = json.dumps(bundle, indent=2, ensure_ascii=False, allow_nan=False)
    bundle_fence = "`" * max(3, max_backtick_run(bundle_str) + 1)
    lines.extend(
        [
            "### Structured Bundle (for automated CI review)",
            "",
            f"{bundle_fence}json",
            bundle_str,
            bundle_fence,
            "",
        ]
    )
    return "\n".join(lines).strip() + "\n"


def _build_manual_issue_url(title: str, body: str) -> tuple[str, bool]:
    full_url = (
        f"{PACK_ISSUE_NEW_URL}?labels={quote(PACK_ISSUE_LABEL)}"
        f"&title={quote(title)}&body={quote(body)}"
    )
    if len(full_url) <= MAX_MANUAL_URL_LEN:
        return full_url, False
    short_body = (
        "Sanitized Deliver Cargo bundle prepared in LeftToSolve Fleet.\n\n"
        "The full bundle exceeded browser URL length limits — paste the copied "
        "bundle below this line before submitting:\n\n"
        "<!-- Paste copied bundle here -->\n"
    )
    short_url = (
        f"{PACK_ISSUE_NEW_URL}?labels={quote(PACK_ISSUE_LABEL)}"
        f"&title={quote(title)}&body={quote(short_body)}"
    )
    return short_url, True


def prepare_cargo_bundle(
    workspace_root: Path,
    items: list[dict[str, Any]],
    *,
    title: str = "",
    notes: str = "",
    cfg: Any | None = None,
) -> dict[str, Any]:
    """Scrub, format, and security-scan a selected optimization bundle without uploading anything."""
    ws = Path(workspace_root).resolve()
    normalized = _normalize_selected_items(items)
    if not normalized:
        raise ValueError("Select at least one item before sanitizing.")

    scrub_terms = _discover_workspace_plugin_terms(ws)
    extra_privacy = derive_runtime_privacy_terms(ws)
    all_redactions: list[str] = []

    def _clean(val: str) -> str:
        cleaned, reds = scrub_text(
            val,
            workspace_root=ws,
            extra_scrub_terms=scrub_terms,
            extra_privacy_patterns=extra_privacy,
        )
        for r in reds:
            if r not in all_redactions:
                all_redactions.append(r)
        return cleaned

    clean_title = _clean(title or f"Deliver Cargo ({len(normalized)} item{'s' if len(normalized) != 1 else ''})")
    clean_title = re.sub(r"\s+", " ", clean_title).strip()[:160]
    clean_notes = _clean(notes).strip()[:4000]
    clean_items: list[dict[str, str]] = []
    for item in normalized:
        clean_items.append(
            {
                "category": item["category"],
                "category_label": item["category_label"],
                "target_file": item["target_file"],
                "title": re.sub(r"\s+", " ", _clean(item["title"])).strip()[:MAX_ITEM_TITLE_LEN],
                "summary": _clean(item["summary"]).strip()[:MAX_ITEM_SUMMARY_LEN],
                "content": _clean(item["content"]).strip()[:MAX_ITEM_CONTENT_LEN],
            }
        )

    bundle: dict[str, Any] = {
        "schema_version": 1,
        "pack_repo": PACK_REPO,
        "fleet_version": __version__,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": clean_title,
        "notes": clean_notes,
        "items": clean_items,
    }
    issue_markdown = _build_issue_markdown(bundle)
    combined_bytes = len(f"{clean_title}\n{issue_markdown}".encode("utf-8"))
    if combined_bytes > MAX_ISSUE_BODY_BYTES:
        raise ValueError(
            f"Prepared Deliver Cargo bundle exceeds the {MAX_ISSUE_BODY_BYTES}-byte issue limit "
            f"({combined_bytes} bytes). Deselect some items or trim large entries before sanitizing."
        )

    merged_privacy: list[dict[str, Any]] = []
    merged_safety: list[dict[str, Any]] = []
    seen_f: set[tuple[str, str, int, str]] = set()

    def _merge_scan(scan: dict[str, Any]) -> None:
        for bucket_name, target in (("privacy_findings", merged_privacy), ("safety_findings", merged_safety)):
            for f in scan.get(bucket_name) or []:
                key = (
                    str(f.get("kind") or ""),
                    str(f.get("rule") or ""),
                    int(f.get("line") or 0),
                    str(f.get("detail") or ""),
                )
                if key not in seen_f:
                    seen_f.add(key)
                    target.append(f)

    _merge_scan(scan_text_security(clean_title, label="issue_title", extra_privacy_patterns=extra_privacy))
    _merge_scan(scan_text_security(clean_notes, label="issue_notes", extra_privacy_patterns=extra_privacy))
    for idx, item in enumerate(clean_items, 1):
        _merge_scan(scan_text_security(item["title"], label=f"item_{idx}_title", extra_privacy_patterns=extra_privacy))
        _merge_scan(scan_text_security(item["summary"], label=f"item_{idx}_summary", extra_privacy_patterns=extra_privacy))
        content_s = item["content"]
        parsed_item_json: Any = None
        dup_key_error = ""
        if content_s.lstrip().startswith(("{", "[")):
            try:
                parsed_item_json = json_loads_strict_unique(content_s)
            except ValueError as exc:
                parsed_item_json = None
                if "Duplicate JSON key" in str(exc):
                    dup_key_error = str(exc)
            except TypeError:
                parsed_item_json = None
        if dup_key_error:
            _merge_scan(
                {
                    "privacy_findings": [],
                    "safety_findings": [
                        {
                            "kind": "safety",
                            "rule": "duplicate_json_key",
                            "line": 0,
                            "detail": dup_key_error,
                        }
                    ],
                }
            )
        is_fc_rule = (
            not dup_key_error
            and item["target_file"] == "rules/failure_clusters.json"
            and isinstance(parsed_item_json, dict)
            and any(k in parsed_item_json for k in _FAILURE_CLUSTER_SECTIONS)
            and all(
                k in _FAILURE_CLUSTER_SECTIONS or k in ("schema_version", "description")
                for k in parsed_item_json
            )
        )
        if is_fc_rule:
            _merge_scan(
                scan_text_security(
                    content_s,
                    label=f"item_{idx}_content",
                    extra_privacy_patterns=extra_privacy,
                    allow_lean_shortcut_terms=True,
                )
            )
            _merge_scan(
                scan_json_strings_security(
                    parsed_item_json,
                    label=f"item_{idx}_content",
                    extra_privacy_patterns=extra_privacy,
                    allow_failure_cluster_patterns=True,
                )
            )
        else:
            _merge_scan(scan_text_security(content_s, label=f"item_{idx}_content", extra_privacy_patterns=extra_privacy))
            if isinstance(parsed_item_json, (dict, list)):
                _merge_scan(
                    scan_json_strings_security(
                        parsed_item_json,
                        label=f"item_{idx}_json",
                        extra_privacy_patterns=extra_privacy,
                        allow_failure_cluster_patterns=False,
                    )
                )

    all_findings = [*merged_privacy, *merged_safety]
    security_scan = {
        "passed": len(all_findings) == 0,
        "privacy_findings": merged_privacy,
        "safety_findings": merged_safety,
        "findings": all_findings,
    }
    manual_url, url_truncated = _build_manual_issue_url(clean_title, issue_markdown)
    gh_status = _public_gh_status(check_gh_cli_status(cfg))

    return {
        "ok": True,
        "target_repo": PACK_REPO,
        "issue_title": clean_title,
        "issue_markdown": issue_markdown,
        "bundle_json": bundle,
        "redactions": all_redactions,
        "redaction_count": len(all_redactions),
        "security_scan": security_scan,
        "manual_issue_url": manual_url,
        "url_truncated": url_truncated,
        "gh": gh_status,
    }


def upload_cargo_bundle(
    workspace_root: Path,
    items: list[dict[str, Any]],
    *,
    title: str = "",
    notes: str = "",
    cfg: Any | None = None,
) -> dict[str, Any]:
    """Re-sanitize, enforce security scan, and submit a Deliver Cargo issue via `gh` (or return manual URL fallback)."""
    try:
        prepared = prepare_cargo_bundle(workspace_root, items, title=title, notes=notes, cfg=cfg)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    if not prepared["security_scan"]["passed"]:
        return {
            "ok": False,
            "blocked_by_security": True,
            "error": "Upload blocked: resolve the privacy or safety findings first.",
            "security_scan": prepared["security_scan"],
        }

    gh_raw = check_gh_cli_status(cfg)
    gh_pub = _public_gh_status(gh_raw)
    if not gh_raw.get("available") or not gh_raw.get("authenticated") or not gh_raw.get("_path"):
        return {
            "ok": False,
            "fallback": "manual_url",
            "error": "GitHub CLI (gh) is not signed in. Use Open Pre-filled GitHub Form and Copy Bundle instead.",
            "manual_issue_url": prepared["manual_issue_url"],
            "url_truncated": prepared["url_truncated"],
            "issue_title": prepared["issue_title"],
            "issue_markdown": prepared["issue_markdown"],
            "security_scan": prepared["security_scan"],
            "gh": gh_pub,
        }

    env = dict(os.environ)
    env["GH_PROMPT_DISABLED"] = "1"
    env["NO_COLOR"] = "1"
    try:
        res = subprocess.run(
            [
                str(gh_raw["_path"]),
                "issue",
                "create",
                "--repo",
                PACK_REPO,
                "--title",
                prepared["issue_title"],
                "--label",
                PACK_ISSUE_LABEL,
                "--body-file",
                "-",
            ],
            input=prepared["issue_markdown"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            env=env,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
    except Exception as exc:
        return {
            "ok": False,
            "fallback": "manual_url",
            "error": f"GitHub CLI upload failed ({type(exc).__name__}). Use the manual GitHub form instead.",
            "manual_issue_url": prepared["manual_issue_url"],
            "url_truncated": prepared["url_truncated"],
            "issue_title": prepared["issue_title"],
            "issue_markdown": prepared["issue_markdown"],
            "security_scan": prepared["security_scan"],
            "gh": gh_pub,
        }

    if res.returncode != 0:
        err_line = ((res.stderr or "") + "\n" + (res.stdout or "")).strip().splitlines()
        raw_msg = err_line[0] if err_line else f"gh exited with code {res.returncode}"
        msg = redact_text_secrets(raw_msg)[:220]
        return {
            "ok": False,
            "fallback": "manual_url",
            "error": f"GitHub CLI upload failed: {msg}",
            "manual_issue_url": prepared["manual_issue_url"],
            "url_truncated": prepared["url_truncated"],
            "issue_title": prepared["issue_title"],
            "issue_markdown": prepared["issue_markdown"],
            "security_scan": prepared["security_scan"],
            "gh": gh_pub,
        }

    url_match = re.search(r"https://github\.com/[^\s]+/issues/\d+", res.stdout or "")
    issue_url = url_match.group(0) if url_match else (res.stdout or "").strip()
    return {
        "ok": True,
        "method": "gh_cli",
        "issue_url": issue_url,
        "target_repo": PACK_REPO,
        "security_scan": prepared["security_scan"],
        "gh": gh_pub,
    }
