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
import os
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from . import __version__

PACK_REPO = "ordinarybob/lefttosolve-fleet-pack"
PACK_ISSUE_LABEL = "deliver-cargo"
PACK_ISSUE_NEW_URL = f"https://github.com/{PACK_REPO}/issues/new"
MAX_MANUAL_URL_LEN = 6500
MAX_CARGO_ITEMS = 50
MAX_ITEM_TITLE_LEN = 180
MAX_ITEM_SUMMARY_LEN = 400
MAX_ITEM_CONTENT_LEN = 12000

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
    {".gif", ".png", ".jpg", ".jpeg", ".ico", ".svg", ".whl", ".zip", ".gz", ".tar", ".pdf"}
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
    "docs/LOCAL_PATTERNS.md",
    "docs/LOCAL_SOP_NOTES.md",
    "prompts/",
)
_REL_WORKERS_TOKEN = ".." + "/workers/"
_REL_WORKERS_RE = re.compile(r"\.\./" + r"workers/")
_SYNTHETIC_KEY_TEST_RE = re.compile(r"BEGIN OPENSSH PRIVATE KEY-----\\nabc")

LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_path", re.compile(r"[A-Za-z]:\\+Users\\+", re.I)),
    ("posix_users_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("posix_home_path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    (
        "private_lan_ip",
        re.compile(r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168|10\.\d{1,3})\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("workspace_worker_rel_link", _REL_WORKERS_RE),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_EXEMPT_EMAIL_DOMAINS: tuple[str, ...] = ("example.com", "example.org", "users.noreply.github.com")
SUBMISSION_EXTRA_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email_address", EMAIL_RE),
)

_WINDOWS_ABS_PATH_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\+[A-Za-z0-9._-]+")
_WINDOWS_ABS_FULL_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\+[^\s\"'`<>|)\]]+")
_WINDOWS_USERS_FULL_RE = re.compile(r"[A-Za-z]:\\+Users\\+[^\s\"'`<>|)\]]+", re.I)
_POSIX_HOME_FULL_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/[^\s\"'`<>|)\]]*")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
_PLUGIN_PATH_RE = re.compile(r"(?i)\bplugins/[a-z0-9_.-]+\.py\b")
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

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
        re.compile(
            r"\b(?:curl|wget)\s+[^\n]*\|\s*(?:ba|z|da)?sh\b|"
            r"\bcurl\s+[^\n]*(?:--data|-d\b|--form|-F\b|--upload-file|-T\b)|"
            r"\b(?:Invoke-WebRequest|iwr)\b[^\n]*\|\s*(?:Invoke-Expression|iex)\b|"
            r"powershell[^\n]*-enc(?:odedcommand)?\b|"
            r"\brm\s+-rf\s+/(?:\s|$)|"
            r"(?:\.ssh/id_|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|"
            r"\b(?:GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b)",
            re.I,
        ),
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
_FENCE_RE = re.compile(r"^\s*(?:`{3,}|~{3,})")
_CREATE_NO_WINDOW = int(getattr(subprocess, "CREATE_NO_WINDOW", 0) or 0)

_ALLOWED_CATEGORIES: dict[str, tuple[str, str]] = {
    "lean_pattern": ("Lean 4 Pattern", "knowledge/LEAN4_PATTERNS.md"),
    "sop_guardrail": ("SOP Guardrail", "knowledge/FLEET_SOP.md"),
    "prompt_refinement": ("Prompt Refinement", "prompts/README.md"),
    "systematization": ("Systematization", "knowledge/FLEET_SOP.md"),
    "telemetry_insight": ("Telemetry Insight", "rules/failure_clusters.json"),
    "custom": ("Custom Optimization", "intake/README.md"),
}


def _token_boundary_re(token: str, *, case_insensitive: bool = True) -> re.Pattern[str]:
    flags = re.I if case_insensitive else 0
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])", flags)


def _discover_workspace_plugin_terms(workspace_root: Path | None) -> list[str]:
    if workspace_root is None:
        return []
    plugins_dir = Path(workspace_root) / "plugins"
    if not plugins_dir.is_dir():
        return []
    terms: list[str] = []
    seen: set[str] = set()
    for py_file in sorted(plugins_dir.glob("*.py")):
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
        if not dp.is_file():
            continue
        try:
            lines = dp.read_text(encoding="utf-8", errors="replace").splitlines()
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


def _is_exempt_match(rel_path: str, rule: str, line: str) -> bool:
    if rule == "posix_home_path" and "/home/linuxbrew/" in line:
        return True
    if rule == "private_key_header" and rel_path.startswith("tests/") and _SYNTHETIC_KEY_TEST_RE.search(line):
        return True
    return False


def _is_exempt_email(email_str: str) -> bool:
    dom = email_str.rsplit("@", 1)[-1].strip().lower()
    return any(dom == ex or dom.endswith("." + ex) for ex in _EXEMPT_EMAIL_DOMAINS)


def is_allowed_pack_url(url_raw: str) -> bool:
    cleaned = str(url_raw or "").rstrip(".,;:!?)")
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in ALLOWED_PACK_URL_HOSTS:
        return True
    if host in ALLOWED_GITHUB_HOSTS:
        path = parsed.path or "/"
        path_low = path.lower()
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
    """Scan every non-binary tracked file for private paths, IPs, tokens, and runtime terms."""
    repo_root = Path(repo_root).resolve()
    files = _list_repo_files(repo_root)
    extra = list(extra_patterns or [])
    findings: list[str] = []
    scanned = 0

    for rel in files:
        if Path(rel).suffix.lower() in _BINARY_SUFFIXES:
            continue
        fp = repo_root / rel
        if not fp.is_file():
            continue
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        strict_win_abs = rel.startswith(_STRICT_DOC_PREFIXES)
        for lineno, line in enumerate(txt.splitlines(), 1):
            for rule, pat in LEAK_PATTERNS:
                if pat.search(line) and not _is_exempt_match(rel, rule, line):
                    findings.append(f"{rel}:{lineno} ({rule})")
            if strict_win_abs and _WINDOWS_ABS_PATH_RE.search(line):
                findings.append(f"{rel}:{lineno} (windows_abs_path)")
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
        if val.startswith("/home/linuxbrew/"):
            return val
        _record("posix_home_path")
        return "<home-path>"

    s = _POSIX_HOME_FULL_RE.sub(_scrub_posix_home, s)

    for name, pat in LEAK_PATTERNS:
        if name == "private_lan_ip":
            _sub(pat, "<private-ip>", "private_lan_ip")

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
    seen: set[tuple[str, str, int]] = set()

    def _add(bucket: list[dict[str, Any]], kind: str, rule: str, line_no: int, detail: str) -> None:
        key = (kind, rule, line_no)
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

    for lineno, line in enumerate(str(text or "").splitlines(), 1):
        for rule, pat in LEAK_PATTERNS:
            if pat.search(line) and not _is_exempt_match(label, rule, line):
                _add(privacy_findings, "privacy", rule, lineno, f"Blocked privacy pattern '{rule}' detected.")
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
        gh_bin = shutil.which(configured) or (configured if Path(configured).is_file() else "")
    if not gh_bin:
        gh_bin = shutil.which("gh") or ""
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


def _split_markdown_sections(text: str) -> list[tuple[str, str]]:
    """Split Markdown into `(heading, full_section_text)` pairs while ignoring `#` inside code fences."""
    sections: list[tuple[str, str]] = []
    cur_heading = ""
    cur_lines: list[str] = []
    in_fence = False

    def _flush() -> None:
        if cur_heading and cur_lines:
            body = "\n".join(cur_lines).strip()
            if body:
                sections.append((cur_heading, body))

    for line in str(text or "").replace("\r\n", "\n").splitlines():
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            if cur_heading:
                cur_lines.append(line)
            continue
        if not in_fence:
            mh = _MD_HEADING_RE.match(line)
            if mh:
                _flush()
                cur_heading = mh.group(2).strip()
                cur_lines = [line]
                continue
        if cur_heading:
            cur_lines.append(line)
    _flush()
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


def collect_cargo_candidates(
    workspace_root: Path,
    *,
    cfg: Any | None = None,
) -> dict[str, Any]:
    """Read-only extraction of shareable optimization candidates from a workspace."""
    ws = Path(workspace_root).resolve()
    baseline_root = _resolve_baseline_root()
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
    ) -> None:
        if cid in seen_ids or len(candidates) >= MAX_CARGO_ITEMS:
            return
        cat_key = category if category in _ALLOWED_CATEGORIES else "custom"
        cat_label, target_file = _ALLOWED_CATEGORIES[cat_key]
        body = str(content or "").strip()
        if not body:
            return
        seen_ids.add(cid)
        candidates.append(
            {
                "id": cid,
                "category": cat_key,
                "category_label": cat_label,
                "target_file": target_file,
                "source": source_label,
                "title": str(title or "").strip()[:MAX_ITEM_TITLE_LEN],
                "summary": str(summary or "").strip()[:MAX_ITEM_SUMMARY_LEN],
                "content": body[:MAX_ITEM_CONTENT_LEN],
                "selected": bool(selected),
            }
        )

    doc_specs: tuple[tuple[str, str, str, str], ...] = (
        ("docs/LOCAL_PATTERNS.md", "lean_pattern", "LOCAL_PATTERNS.md", "docs/LEAN4_PATTERNS.md"),
        ("docs/LOCAL_SOP_NOTES.md", "sop_guardrail", "LOCAL_SOP_NOTES.md", "docs/FLEET_SOP.md"),
        ("docs/LEAN4_PATTERNS.md", "lean_pattern", "LEAN4_PATTERNS.md", "docs/LEAN4_PATTERNS.md"),
        ("docs/FLEET_SOP.md", "sop_guardrail", "FLEET_SOP.md", "docs/FLEET_SOP.md"),
        ("prompts/SOLVER_PROMPT.md", "prompt_refinement", "SOLVER_PROMPT.md", "prompts/SOLVER_PROMPT.md"),
        ("prompts/OVERSEER_PROMPT.md", "prompt_refinement", "OVERSEER_PROMPT.md", "prompts/OVERSEER_PROMPT.md"),
    )
    seen_doc_bodies: set[tuple[str, str]] = set()
    for rel, category, label, baseline_rel in doc_specs:
        wp = ws / rel
        if not wp.is_file():
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        try:
            w_txt = wp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            sources_checked.append({"source": label, "present": False, "candidates": 0})
            continue
        bp = None
        if category in ("lean_pattern", "sop_guardrail"):
            try:
                from .cargo_pack import resolve_cargo_pack_baseline_doc

                bp = resolve_cargo_pack_baseline_doc(ws, baseline_rel)
            except Exception:
                bp = None
        if bp is None and baseline_root is not None:
            bp = baseline_root / baseline_rel
        b_txt = ""
        if bp is not None and bp.is_file():
            try:
                b_txt = bp.read_text(encoding="utf-8", errors="replace")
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
            _add_candidate(
                f"{category}:{label}:{idx}",
                category,
                heading,
                f"{kind_note} in {label}: {first_line[:160]}",
                body,
                label,
                selected=not base_match or category in ("lean_pattern", "sop_guardrail"),
            )
            found += 1
        sources_checked.append({"source": label, "present": True, "candidates": found})

    # Systematization ledger (unique fix / harvest entries only)
    led_path = ws / "claims" / "systematization_ledger.jsonl"
    led_found = 0
    if led_path.is_file():
        seen_led: set[tuple[str, str, str]] = set()
        try:
            lines = led_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        for raw_ln in lines:
            ln = raw_ln.strip()
            if not ln:
                continue
            try:
                rec = json.loads(ln)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            rtype = str(rec.get("type") or "").strip().lower()
            if rtype not in ("fix", "harvest"):
                continue
            cat = str(rec.get("category") or rec.get("pattern") or "general").strip()
            summary = str(rec.get("summary") or rec.get("fix") or rec.get("note") or rec.get("detail") or "").strip()
            key = (rtype, cat.lower(), summary.lower()[:120])
            if key in seen_led or (not summary and not rec.get("pattern")):
                continue
            seen_led.add(key)
            led_found += 1
            body_lines = [
                f"- Type: `{rtype}`",
                f"- Category: `{cat}`",
            ]
            if rec.get("rung"):
                body_lines.append(f"- Rung: `{rec.get('rung')}`")
            if summary:
                body_lines.append(f"- Summary: {summary}")
            _add_candidate(
                f"systematization:{led_found}",
                "systematization",
                f"[{rtype}] {cat}",
                summary or f"Recorded {rtype} entry under {cat}.",
                "\n".join(body_lines),
                "systematization_ledger.jsonl",
                selected=True,
            )
            if led_found >= 12:
                break
        sources_checked.append({"source": "systematization_ledger.jsonl", "present": True, "candidates": led_found})
    else:
        sources_checked.append({"source": "systematization_ledger.jsonl", "present": False, "candidates": 0})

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

    strat_path = ws / "claims" / "strategy.json"
    if strat_path.is_file():
        try:
            strat_raw = json.loads(strat_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            strat_raw = {}
        if isinstance(strat_raw, dict):
            fam_summary: dict[str, Any] = {}
            for fam_key in ("family_weights", "family_stats", "families"):
                val = strat_raw.get(fam_key)
                if isinstance(val, dict) and val:
                    fam_summary[fam_key] = val
            if fam_summary:
                tel_payload["strategy_summary"] = fam_summary

    if tel_payload:
        tel_found = 1
        _add_candidate(
            "telemetry_insight:aggregate",
            "telemetry_insight",
            "Aggregated failure clusters & scratch patterns",
            "Anonymized counts only (no problem IDs, logs, or machine paths).",
            json.dumps(tel_payload, indent=2, ensure_ascii=False),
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
        lines.extend(["### Reviewer Notes", "", bundle["notes"], ""])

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
        fence = "```json" if item["category"] == "telemetry_insight" else "```markdown"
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
        lines.extend([fence, item["content"], "```", ""])

    lines.extend(
        [
            "### Structured Bundle (for automated CI review)",
            "",
            "```json",
            json.dumps(bundle, indent=2, ensure_ascii=False),
            "```",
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
    bundle_json_str = json.dumps(bundle, indent=2, ensure_ascii=False)

    scan_md = scan_text_security(
        f"{clean_title}\n{issue_markdown}",
        label="issue_markdown",
        extra_privacy_patterns=extra_privacy,
    )
    scan_json = scan_text_security(
        bundle_json_str,
        label="bundle_json",
        extra_privacy_patterns=extra_privacy,
    )

    merged_privacy: list[dict[str, Any]] = []
    merged_safety: list[dict[str, Any]] = []
    seen_f: set[tuple[str, str, int]] = set()
    for scan in (scan_md, scan_json):
        for bucket_name, target in (("privacy_findings", merged_privacy), ("safety_findings", merged_safety)):
            for f in scan.get(bucket_name) or []:
                key = (str(f.get("kind") or ""), str(f.get("rule") or ""), int(f.get("line") or 0))
                if key not in seen_f:
                    seen_f.add(key)
                    target.append(f)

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
        msg = err_line[0][:220] if err_line else f"gh exited with code {res.returncode}"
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
