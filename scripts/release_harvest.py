#!/usr/bin/env python3
"""Mandatory pre-release optimization harvest collector & verifier.

Audits a live fleet workspace (docs diff, systematization ledger, read-only reap,
dev-health telemetry, workspace extras, and repo dirty state) and writes/verifies a
sanitized JSON harvest receipt under `docs/releases/harvest/v<version>.json`.

Every release >= v0.4.5 must carry a verified harvest receipt so live workspace
improvements are explicitly absorbed or deferred before tagging.
"""
from __future__ import annotations

import argparse
import json
import re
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
)
TRACKED_DOCS: tuple[str, ...] = (
    "docs/LEAN4_PATTERNS.md",
    "docs/FLEET_SOP.md",
    "prompts/SOLVER_PROMPT.md",
    "prompts/OVERSEER_PROMPT.md",
    "prompts/AGENT_INSTRUCTIONS.md",
)
LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_users_path", re.compile(r"[A-Za-z]:\\+Users\\+", re.I)),
    ("windows_abs_path", re.compile(r"(?<![A-Za-z])[A-Za-z]:\\+[A-Za-z0-9._-]+")),
    (
        "private_lan_ip",
        re.compile(r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168|10\.\d{1,3})\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("posix_users_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("posix_home_path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    ("workspace_worker_rel_link", re.compile(r"\.\./workers/")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)
_HEADING_RE = re.compile(r"^(#{2,4}\s+.+?)\s*$", re.M)
_SEMVER_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)")


def parse_semver_tuple(version: str) -> tuple[int, int, int]:
    m = _SEMVER_RE.match(str(version or ""))
    if not m:
        raise ValueError(f"Could not parse semver version: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _scan_leaks(text: str, label: str) -> list[str]:
    errs: list[str] = []
    for name, pat in LEAK_PATTERNS:
        m = pat.search(text or "")
        if m:
            errs.append(f"{label} leaked forbidden pattern {name} ({m.group(0)!r})")
    return errs


def _sanitize_summary(text: str, max_len: int = 200) -> str:
    clean = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    clean = re.sub(r"[A-Za-z]:\\[^\s\"']+", "<win-path>", clean)
    clean = re.sub(r"/(?:Users|home)/[A-Za-z0-9._-]+/[^\s\"']*", "<home-path>", clean)
    clean = clean.replace("../workers/", "<worker-rel>/")
    clean = re.sub(r"(?i)\blts_boxqueue(?:\.py)?\b", "custom_backend_plugin", clean)
    clean = re.sub(r"(?i)boxqueue", "remote_backend", clean)
    if len(clean) > max_len:
        clean = clean[: max_len - 1].rstrip() + "…"
    return clean


def _harvest_receipt_path(repo_root: Path, version: str) -> Path:
    clean_ver = str(version or "").strip().lstrip("v")
    return repo_root / "docs" / "releases" / "harvest" / f"v{clean_ver}.json"


def _collect_docs_diff(repo_root: Path, workspace_root: Path) -> dict[str, Any]:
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
        added_heads = [_sanitize_summary(h, 120) for h in w_heads if h not in r_heads]
        out[rel] = {
            "present_in_workspace": True,
            "same": w_txt == r_txt,
            "byte_delta": len(w_txt.encode("utf-8")) - len(r_txt.encode("utf-8")),
            "workspace_only_headings": added_heads[:20],
        }
    return out


def _collect_ledger(workspace_root: Path) -> dict[str, Any]:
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
        cat = _sanitize_summary(str(rec.get("category") or rec.get("pattern") or ""), 80)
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
) -> dict[str, Any]:
    """Read-only harvest scan across workspace docs, ledger, reap, dev-health, and extras."""
    repo_root = Path(repo_root).resolve()
    workspace_root = Path(workspace_root).resolve()
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from lts_fleet import dev_telemetry, reaper
    from lts_fleet.config import FleetConfig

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

    return {
        "since_tag": str(since_tag or "").strip(),
        "sources_checked": {
            "docs_diff": _collect_docs_diff(repo_root, workspace_root),
            "systematization_ledger": _collect_ledger(workspace_root),
            "reap": reap_summary,
            "dev_health": dev_health_summary,
            "workspace_extras": _collect_workspace_extras(workspace_root),
        },
        "repo_dirty_files": _collect_dirty_files(repo_root),
    }


def verify_release_harvest(repo_root: Path, version: str) -> list[str]:
    """Return list of validation errors for `docs/releases/harvest/v<version>.json` (empty == PASS)."""
    repo_root = Path(repo_root).resolve()
    clean_ver = str(version or "").strip().lstrip("v")
    try:
        semver = parse_semver_tuple(clean_ver)
    except ValueError as exc:
        return [str(exc)]
    if semver < HARVEST_REQUIRED_MIN_VERSION:
        return []

    errors: list[str] = []
    receipt_path = _harvest_receipt_path(repo_root, clean_ver)
    if not receipt_path.is_file():
        return [f"Missing mandatory harvest receipt: {receipt_path.relative_to(repo_root).as_posix()}"]

    raw_text = receipt_path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        return [f"Invalid JSON in {receipt_path.name}: {exc}"]
    if not isinstance(data, dict):
        return [f"Harvest receipt {receipt_path.name} must be a JSON object."]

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

    errors.extend(_scan_leaks(raw_text, receipt_path.relative_to(repo_root).as_posix()))
    for doc_rel in ("docs/LEAN4_PATTERNS.md", "docs/FLEET_SOP.md"):
        dp = repo_root / doc_rel
        if dp.is_file():
            errors.extend(_scan_leaks(dp.read_text(encoding="utf-8", errors="replace"), doc_rel))
    return errors


def write_harvest_receipt(
    repo_root: Path,
    *,
    version: str,
    since_tag: str,
    summary: dict[str, Any],
    absorbed: list[str],
    deferred: list[str],
) -> Path:
    repo_root = Path(repo_root).resolve()
    clean_ver = str(version or "").strip().lstrip("v")
    receipt_path = _harvest_receipt_path(repo_root, clean_ver)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": 1,
        "version": clean_ver,
        "since_tag": str(since_tag or "").strip(),
        "harvested_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources_checked": summary.get("sources_checked") or {},
        "absorbed": [_sanitize_summary(x, 300) for x in absorbed if str(x).strip()],
        "deferred": [_sanitize_summary(x, 300) for x in deferred if str(x).strip()],
    }
    receipt_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    errs = verify_release_harvest(repo_root, clean_ver)
    if errs:
        raise ValueError("Generated harvest receipt failed verification:\n- " + "\n- ".join(errs))
    return receipt_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Mandatory pre-release workspace optimization harvest tool.")
    p.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to publish repo root")
    p.add_argument("--version", required=True, help="Target release version (e.g. 0.4.5)")
    p.add_argument("--verify", action="store_true", help="Verify existing harvest receipt and docs hygiene")
    p.add_argument("--workspace", default="", help="Path to live fleet workspace root")
    p.add_argument("--since-tag", default="", help="Previous release tag (e.g. v0.4.4)")
    p.add_argument("--write-receipt", action="store_true", help="Write verified harvest receipt JSON")
    p.add_argument("--absorbed", action="append", default=[], help="Absorbed optimization entry (repeatable)")
    p.add_argument("--deferred", action="append", default=[], help="Deferred/rejected entry with reason (repeatable)")
    p.add_argument("--json", action="store_true", help="Print JSON output")
    args = p.parse_args(argv)

    repo_root = Path(args.repo_root).expanduser().resolve()
    if args.verify:
        errs = verify_release_harvest(repo_root, args.version)
        if errs:
            print("HARVEST VERIFY FAILED:", file=sys.stderr)
            for err in errs:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"HARVEST VERIFY PASSED for v{args.version.lstrip('v')}")
        return 0

    if not args.workspace:
        print("ERROR: pass either --verify or --workspace <path>.", file=sys.stderr)
        return 2

    ws_root = Path(args.workspace).expanduser().resolve()
    summary = collect_workspace_harvest(repo_root, ws_root, since_tag=args.since_tag)
    if args.write_receipt:
        receipt = write_harvest_receipt(
            repo_root,
            version=args.version,
            since_tag=args.since_tag or "v0.4.4",
            summary=summary,
            absorbed=list(args.absorbed or []),
            deferred=list(args.deferred or []),
        )
        print(f"Wrote verified harvest receipt: {receipt.relative_to(repo_root).as_posix()}")
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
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
        if summary.get("repo_dirty_files"):
            print(f"  repo_dirty_files: {summary['repo_dirty_files']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
