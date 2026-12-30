#!/usr/bin/env python3
"""Mandatory pre-release optimization harvest collector, privacy scanner & verifier.

Audits a live fleet workspace (docs diff, systematization ledger, read-only reap,
dev-health telemetry, workspace extras, and a mandatory full-repo privacy scan) and
writes/verifies a sanitized JSON harvest receipt under
`docs/releases/harvest/v<version>.json`.

Every release >= v0.4.5 must carry a verified harvest receipt with a passing
full-repo privacy scan; `verify_release_harvest` always runs the structural
privacy scan across every tracked file regardless of target version.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
HARVEST_REQUIRED_MIN_VERSION = (0, 4, 5)
REQUIRED_SOURCES: tuple[str, ...] = (
    "docs_diff",
    "systematization_ledger",
    "reap",
    "dev_health",
    "workspace_extras",
    "privacy_scan",
)
TRACKED_DOCS: tuple[str, ...] = (
    "docs/LEAN4_PATTERNS.md",
    "docs/FLEET_SOP.md",
    "prompts/SOLVER_PROMPT.md",
    "prompts/OVERSEER_PROMPT.md",
    "prompts/AGENT_INSTRUCTIONS.md",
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
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)
_WINDOWS_ABS_PATH_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\+[A-Za-z0-9._-]+")
_HEADING_RE = re.compile(r"^(#{2,4}\s+.+?)\s*$", re.M)
_SEMVER_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)")


def parse_semver_tuple(version: str) -> tuple[int, int, int]:
    m = _SEMVER_RE.match(str(version or ""))
    if not m:
        raise ValueError(f"Could not parse semver version: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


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

    # OS username (full token + split components >= 4 chars, token-bounded)
    try:
        user_raw = getpass.getuser().strip()
    except Exception:
        user_raw = ""
    if user_raw:
        u_parts = [user_raw, *re.split(r"[-_.\s]+", user_raw)]
        for part in u_parts:
            p = part.strip()
            if len(p) >= 4 and p.lower() not in _GENERIC_HOST_TOKENS:
                _add("host_username", _token_boundary_re(p), f"user:{p}")

    # Hostname (exact-case for short pure-alpha words to avoid colliding with lowercase math/code vars)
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

    # Workspace paths & custom plugin stems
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

    # Optional local untracked denylist file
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


def _scan_leaks(text: str, label: str, *, strict_win_abs: bool = True) -> list[str]:
    errs: list[str] = []
    for name, pat in LEAK_PATTERNS:
        m = pat.search(text or "")
        if m and not _is_exempt_match(label, name, text or ""):
            errs.append(f"{label} leaked forbidden pattern {name}")
    if strict_win_abs and _WINDOWS_ABS_PATH_RE.search(text or ""):
        errs.append(f"{label} leaked forbidden pattern windows_abs_path")
    return errs


def _sanitize_summary(
    text: str,
    max_len: int = 200,
    *,
    extra_scrub_terms: list[str] | None = None,
) -> str:
    clean = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    clean = re.sub(r"[A-Za-z]:\\[^\s\"']+", "<win-path>", clean)
    clean = re.sub(r"/(?:Users|home)/[A-Za-z0-9._-]+/[^\s\"']*", "<home-path>", clean)
    clean = clean.replace(_REL_WORKERS_TOKEN, "<worker-rel>/")
    clean = re.sub(r"(?i)\bplugins/[a-z0-9_.-]+\.py\b", "custom_backend_plugin", clean)
    for term in sorted(set(extra_scrub_terms or ()), key=len, reverse=True):
        if len(term) >= 4:
            clean = re.sub(re.escape(term), "remote_backend", clean, flags=re.I)
    if len(clean) > max_len:
        clean = clean[: max_len - 1].rstrip() + "…"
    return clean


def _harvest_receipt_path(repo_root: Path, version: str) -> Path:
    clean_ver = str(version or "").strip().lstrip("v")
    return repo_root / "docs" / "releases" / "harvest" / f"v{clean_ver}.json"


def _collect_docs_diff(
    repo_root: Path,
    workspace_root: Path,
    *,
    extra_scrub_terms: list[str] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for rel in TRACKED_DOCS:
        rp = repo_root / rel
        wp = workspace_root / rel
        if not wp.is_file():
            out[rel] = {"present_in_workspace": False}
            continue
        w_txt = wp.read_text(encoding="utf-8", errors="replace")
        r_txt = rp.read_text(encoding="utf-8", errors="replace") if rp.is_file() else ""
        r_heads = {m.group(1).strip() for m in _HEADING_RE.finditer(r_txt)}
        w_heads = [m.group(1).strip() for m in _HEADING_RE.finditer(w_txt)]
        added_heads = [
            _sanitize_summary(h, 120, extra_scrub_terms=extra_scrub_terms)
            for h in w_heads
            if h not in r_heads
        ]
        out[rel] = {
            "present_in_workspace": True,
            "same": w_txt == r_txt,
            "byte_delta": len(w_txt.encode("utf-8")) - len(r_txt.encode("utf-8")),
            "workspace_only_headings": added_heads[:20],
        }
    return out


def _collect_ledger(
    workspace_root: Path,
    *,
    extra_scrub_terms: list[str] | None = None,
) -> dict[str, Any]:
    led_path = workspace_root / "claims" / "systematization_ledger.jsonl"
    if not led_path.is_file():
        return {"present": False, "fixes": 0, "harvests": 0, "categories": []}
    fixes = 0
    harvests = 0
    cats: list[str] = []
    seen_cats: set[str] = set()
    for line in led_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        rtype = str(rec.get("type") or "")
        if rtype == "fix":
            fixes += 1
        elif rtype == "harvest":
            harvests += 1
        else:
            continue
        cat = _sanitize_summary(
            str(rec.get("category") or rec.get("pattern") or ""),
            80,
            extra_scrub_terms=extra_scrub_terms,
        )
        if cat and cat not in seen_cats:
            seen_cats.add(cat)
            cats.append(cat)
    return {
        "present": True,
        "fixes": fixes,
        "harvests": harvests,
        "categories": cats[:40],
    }


def _collect_workspace_extras(workspace_root: Path) -> dict[str, Any]:
    extras_dir = workspace_root / "extras"
    if not extras_dir.is_dir():
        return {"present": False, "files": []}
    files = sorted(
        p.relative_to(extras_dir).as_posix()
        for p in extras_dir.rglob("*")
        if p.is_file()
    )
    return {"present": True, "files": files[:50]}


def _collect_dirty_files(repo_root: Path) -> list[str]:
    if not (repo_root / ".git").exists():
        return []
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--short"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            return []
        return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()][:50]
    except Exception:
        return []


def collect_workspace_harvest(
    repo_root: Path,
    workspace_root: Path,
    *,
    since_tag: str = "",
    denylist_path: Path | None = None,
) -> dict[str, Any]:
    """Read-only harvest scan across workspace docs, ledger, reap, dev-health, extras, and privacy."""
    repo_root = Path(repo_root).resolve()
    workspace_root = Path(workspace_root).resolve()
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from lts_fleet import dev_telemetry, reaper
    from lts_fleet.config import FleetConfig

    scrub_terms = _discover_workspace_plugin_terms(workspace_root)
    cfg_path = workspace_root / "fleet.config.json"
    reap_summary: dict[str, Any] = {"present": False}
    dev_health_summary: dict[str, Any] = {"present": False}
    if cfg_path.is_file():
        cfg = FleetConfig.load(explicit_path=cfg_path, allow_corrupt=True)
        rep = reaper.reap_fleet_telemetry(cfg, write_weights=False)
        reap_summary = {
            "present": True,
            "totals": rep.get("totals") or {},
            "failure_categories": [
                {"category": str(c.get("category") or ""), "count": int(c.get("count") or 0)}
                for c in (rep.get("failure_clusters") or [])[:12]
                if isinstance(c, dict)
            ],
            "scratch_patterns": [
                {"pattern": str(c.get("pattern") or ""), "files": int(c.get("files") or 0)}
                for c in (rep.get("scratch_harvest_candidates") or [])[:12]
                if isinstance(c, dict)
            ],
        }
        dh = dev_telemetry.collect_dev_health(cfg, live_check=False, lookback_hours=48.0)
        dev_health_summary = {
            "present": True,
            "status": str(dh.get("status") or "unknown"),
            "finding_count": int(dh.get("finding_count") or 0),
            "finding_kinds": [
                str(f.get("kind") or "")
                for f in (dh.get("findings") or [])[:10]
                if isinstance(f, dict) and f.get("kind")
            ],
        }

    extra_privacy = derive_runtime_privacy_terms(
        workspace_root,
        denylist_path,
        repo_root=repo_root,
    )
    privacy_result = scan_repo_privacy(repo_root, extra_patterns=extra_privacy)

    return {
        "since_tag": str(since_tag or "").strip(),
        "sources_checked": {
            "docs_diff": _collect_docs_diff(repo_root, workspace_root, extra_scrub_terms=scrub_terms),
            "systematization_ledger": _collect_ledger(workspace_root, extra_scrub_terms=scrub_terms),
            "reap": reap_summary,
            "dev_health": dev_health_summary,
            "workspace_extras": _collect_workspace_extras(workspace_root),
            "privacy_scan": {
                "files_scanned": privacy_result["files_scanned"],
                "passed": privacy_result["passed"],
                "host_env_checked": privacy_result["host_env_checked"],
            },
        },
        "privacy_findings": privacy_result["findings"],
        "repo_dirty_files": _collect_dirty_files(repo_root),
        "_scrub_terms": scrub_terms,
    }


def verify_release_harvest(
    repo_root: Path,
    version: str,
    *,
    denylist_path: Path | None = None,
) -> list[str]:
    """Verify full-repo privacy scan (always) and harvest receipt (for versions >= 0.4.5)."""
    repo_root = Path(repo_root).resolve()
    clean_ver = str(version or "").strip().lstrip("v")
    try:
        semver = parse_semver_tuple(clean_ver)
    except ValueError as exc:
        return [str(exc)]

    errors: list[str] = []
    extra_privacy = derive_runtime_privacy_terms(None, denylist_path, repo_root=repo_root)
    privacy_result = scan_repo_privacy(repo_root, extra_patterns=extra_privacy)
    if not privacy_result["passed"]:
        for finding in privacy_result["findings"]:
            errors.append(f"Privacy scan failed: {finding}")

    if semver < HARVEST_REQUIRED_MIN_VERSION:
        return errors

    receipt_path = _harvest_receipt_path(repo_root, clean_ver)
    if not receipt_path.is_file():
        errors.append(f"Missing mandatory harvest receipt: {receipt_path.relative_to(repo_root).as_posix()}")
        return errors

    raw_text = receipt_path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        errors.append(f"Invalid JSON in {receipt_path.name}: {exc}")
        return errors
    if not isinstance(data, dict):
        errors.append(f"Harvest receipt {receipt_path.name} must be a JSON object.")
        return errors

    if data.get("schema_version") != 1:
        errors.append(f"Harvest receipt schema_version must be 1 (got {data.get('schema_version')!r}).")
    if str(data.get("version") or "").strip() != clean_ver:
        errors.append(f"Harvest receipt version {data.get('version')!r} != {clean_ver!r}.")
    if not str(data.get("harvested_utc") or "").strip():
        errors.append("Harvest receipt missing non-empty 'harvested_utc'.")
    if not str(data.get("since_tag") or "").strip():
        errors.append("Harvest receipt missing non-empty 'since_tag'.")

    sources = data.get("sources_checked")
    if not isinstance(sources, dict):
        errors.append("Harvest receipt 'sources_checked' must be an object.")
    else:
        for key in REQUIRED_SOURCES:
            if key not in sources or sources[key] is None:
                errors.append(f"Harvest receipt missing required source '{key}' in sources_checked.")
        ps = sources.get("privacy_scan")
        if not isinstance(ps, dict) or ps.get("passed") is not True or int(ps.get("files_scanned") or 0) <= 0:
            errors.append("Harvest receipt 'sources_checked.privacy_scan' must report passed=true and files_scanned>0.")

    absorbed = data.get("absorbed")
    deferred = data.get("deferred")
    if not isinstance(absorbed, list) or any(not isinstance(x, str) or not x.strip() for x in absorbed):
        errors.append("Harvest receipt 'absorbed' must be a list of non-empty strings.")
        absorbed = []
    if not isinstance(deferred, list) or any(not isinstance(x, str) or not x.strip() for x in deferred):
        errors.append("Harvest receipt 'deferred' must be a list of non-empty strings.")
        deferred = []
    if len(absorbed) + len(deferred) < 1:
        errors.append("Harvest receipt must record at least one absorbed or deferred item.")

    errors.extend(_scan_leaks(raw_text, receipt_path.relative_to(repo_root).as_posix(), strict_win_abs=True))
    return errors


def write_harvest_receipt(
    repo_root: Path,
    *,
    version: str,
    since_tag: str,
    summary: dict[str, Any],
    absorbed: list[str],
    deferred: list[str],
    denylist_path: Path | None = None,
) -> Path:
    repo_root = Path(repo_root).resolve()
    clean_ver = str(version or "").strip().lstrip("v")
    ps = (summary.get("sources_checked") or {}).get("privacy_scan") or {}
    if ps.get("passed") is not True:
        findings = summary.get("privacy_findings") or []
        raise ValueError("Refusing to write harvest receipt while privacy scan fails:\n- " + "\n- ".join(findings))
    scrub_terms = list(summary.get("_scrub_terms") or ())
    receipt_path = _harvest_receipt_path(repo_root, clean_ver)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": 1,
        "version": clean_ver,
        "since_tag": str(since_tag or "").strip(),
        "harvested_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources_checked": summary.get("sources_checked") or {},
        "absorbed": [_sanitize_summary(x, 300, extra_scrub_terms=scrub_terms) for x in absorbed if str(x).strip()],
        "deferred": [_sanitize_summary(x, 300, extra_scrub_terms=scrub_terms) for x in deferred if str(x).strip()],
    }
    receipt_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    errs = verify_release_harvest(repo_root, clean_ver, denylist_path=denylist_path)
    if errs:
        raise ValueError("Generated harvest receipt failed verification:\n- " + "\n- ".join(errs))
    return receipt_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Mandatory pre-release workspace optimization harvest & privacy gate.")
    p.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to publish repo root")
    p.add_argument("--version", default="", help="Target release version (e.g. 0.4.5)")
    p.add_argument("--verify", action="store_true", help="Verify privacy scan and existing harvest receipt")
    p.add_argument("--scan-only", action="store_true", help="Run mandatory full-repo privacy scan only")
    p.add_argument("--workspace", default="", help="Path to live fleet workspace root")
    p.add_argument("--denylist", default="", help="Optional path to local untracked privacy denylist file")
    p.add_argument("--since-tag", default="", help="Previous release tag (e.g. v0.4.4)")
    p.add_argument("--write-receipt", action="store_true", help="Write verified harvest receipt JSON")
    p.add_argument("--absorbed", action="append", default=[], help="Absorbed optimization entry (repeatable)")
    p.add_argument("--deferred", action="append", default=[], help="Deferred/rejected entry with reason (repeatable)")
    p.add_argument("--json", action="store_true", help="Print JSON output")
    args = p.parse_args(argv)

    repo_root = Path(args.repo_root).expanduser().resolve()
    ws_path = Path(args.workspace).expanduser().resolve() if args.workspace else None
    deny_path = Path(args.denylist).expanduser().resolve() if args.denylist else None

    if args.scan_only:
        extra = derive_runtime_privacy_terms(ws_path, deny_path, repo_root=repo_root)
        res = scan_repo_privacy(repo_root, extra_patterns=extra)
        if args.json:
            print(json.dumps(res, indent=2))
        elif res["passed"]:
            print(f"PRIVACY SCAN PASSED ({res['files_scanned']} files, host_env_checked={res['host_env_checked']})")
        else:
            print("PRIVACY SCAN FAILED:", file=sys.stderr)
            for item in res["findings"]:
                print(f"  - {item}", file=sys.stderr)
        return 0 if res["passed"] else 1

    if not args.version:
        print("ERROR: --version is required unless --scan-only is used.", file=sys.stderr)
        return 2

    if args.verify:
        errs = verify_release_harvest(repo_root, args.version, denylist_path=deny_path)
        if errs:
            print("HARVEST VERIFY FAILED:", file=sys.stderr)
            for err in errs:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"HARVEST VERIFY PASSED for v{args.version.lstrip('v')}")
        return 0

    if ws_path is None:
        print("ERROR: pass --scan-only, --verify, or --workspace <path>.", file=sys.stderr)
        return 2

    summary = collect_workspace_harvest(
        repo_root,
        ws_path,
        since_tag=args.since_tag,
        denylist_path=deny_path,
    )
    if args.write_receipt:
        receipt = write_harvest_receipt(
            repo_root,
            version=args.version,
            since_tag=args.since_tag or "v0.4.4",
            summary=summary,
            absorbed=list(args.absorbed or []),
            deferred=list(args.deferred or []),
            denylist_path=deny_path,
        )
        print(f"Wrote verified harvest receipt: {receipt.relative_to(repo_root).as_posix()}")
    if args.json:
        pub_summary = {k: v for k, v in summary.items() if not k.startswith("_")}
        print(json.dumps(pub_summary, indent=2, ensure_ascii=False))
    elif not args.write_receipt:
        sc = summary["sources_checked"]
        print(f"=== Release Harvest Checklist (v{args.version.lstrip('v')}) ===")
        for rel, info in (sc.get("docs_diff") or {}).items():
            if info.get("present_in_workspace"):
                print(f"  doc {rel}: same={info.get('same')} delta={info.get('byte_delta')}B")
        led = sc.get("systematization_ledger") or {}
        print(f"  ledger: fixes={led.get('fixes', 0)} harvests={led.get('harvests', 0)}")
        reap_t = (sc.get("reap") or {}).get("totals") or {}
        print(f"  reap: submit_ok={reap_t.get('submit_ok', 0)} skips={reap_t.get('skips', 0)} raced={reap_t.get('raced', 0)}")
        dh = sc.get("dev_health") or {}
        print(f"  dev_health: status={dh.get('status')} findings={dh.get('finding_count', 0)}")
        ex = sc.get("workspace_extras") or {}
        print(f"  workspace_extras: {ex.get('files') or []}")
        ps = sc.get("privacy_scan") or {}
        print(f"  privacy_scan: passed={ps.get('passed')} files={ps.get('files_scanned', 0)}")
        if summary.get("privacy_findings"):
            print(f"  privacy_findings: {summary['privacy_findings']}")
        if summary.get("repo_dirty_files"):
            print(f"  repo_dirty_files: {summary['repo_dirty_files']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
