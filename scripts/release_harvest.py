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
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet.cargo_pack import (  # noqa: E402
    BUNDLED_RULES_FILES,
    DOC_APPLY_MAP,
    PACK_PIN_FILE,
    PACK_REPO,
    lf_sha256,
    parse_semver_tuple,
    validate_pack_ref,
)
from lts_fleet.deliver_cargo import (  # noqa: E402
    LEAK_PATTERNS,
    REL_WORKERS_TOKEN,
    WINDOWS_ABS_PATH_RE,
    derive_runtime_privacy_terms,
    discover_workspace_plugin_terms,
    is_exempt_match,
    scan_json_strings_security,
    scan_repo_privacy,
    scan_text_security,
    scrub_text,
)
from lts_fleet.config import reject_json_constant  # noqa: E402

HARVEST_REQUIRED_MIN_VERSION = (0, 4, 5)
HARVEST_AGENTS_AUDIT_MIN_VERSION = (0, 4, 7)
REQUIRED_SOURCES: tuple[str, ...] = (
    "docs_diff",
    "systematization_ledger",
    "reap",
    "dev_health",
    "workspace_extras",
    "privacy_scan",
)
TRACKED_DOCS: tuple[str, ...] = (
    "AGENTS.md",
    "docs/LEAN4_PATTERNS.md",
    "docs/FLEET_SOP.md",
    "docs/ANTI_PATTERNS.md",
    "prompts/SOLVER_PROMPT.md",
    "prompts/OVERSEER_PROMPT.md",
    "prompts/AGENT_INSTRUCTIONS.md",
)
_HEADING_RE = re.compile(r"^(#{2,4}\s+.+?)\s*$", re.M)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _scan_leaks(text: str, label: str, *, strict_win_abs: bool = True) -> list[str]:
    errs: list[str] = []
    for name, pat in LEAK_PATTERNS:
        for m in pat.finditer(text or ""):
            if not is_exempt_match(label, name, text or "", m.group(0)):
                errs.append(f"{label} leaked forbidden pattern {name}")
                break
    if strict_win_abs and WINDOWS_ABS_PATH_RE.search(text or ""):
        errs.append(f"{label} leaked forbidden pattern windows_abs_path")
    return errs


def _sanitize_summary(
    text: str,
    max_len: int = 200,
    *,
    extra_scrub_terms: list[str] | None = None,
) -> str:
    collapsed = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    clean, _ = scrub_text(collapsed, extra_scrub_terms=extra_scrub_terms)
    clean = clean.replace(REL_WORKERS_TOKEN, "<worker-rel>/")
    clean = re.sub(r"\s+", " ", clean).strip()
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

    scrub_terms = discover_workspace_plugin_terms(workspace_root)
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
            "agents_md_audit": _build_agents_md_audit(repo_root),
        },
        "privacy_findings": privacy_result["findings"],
        "repo_dirty_files": _collect_dirty_files(repo_root),
        "_scrub_terms": scrub_terms,
    }


def verify_agents_docs_freshness(repo_root: Path) -> list[str]:
    """Verify `AGENTS.md`, `CLAUDE.md`, and `prompts/AGENT_INSTRUCTIONS.md` stay current."""
    repo_root = Path(repo_root).resolve()
    errors: list[str] = []

    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        errors.append("Missing required AGENTS.md.")
    else:
        agents_txt = agents_path.read_text(encoding="utf-8", errors="replace")
        agents_low = agents_txt.lower()
        if not agents_txt.strip():
            errors.append("AGENTS.md is empty.")
        else:
            if "cargo pack" not in agents_low and "cargo-pack" not in agents_low:
                errors.append("AGENTS.md missing Cargo Pack guidance.")
            for token, desc in (
                ("strategy.json", "dynamic Overseer strategy.json guidance"),
                ("release_harvest.py", "release_harvest.py release-gate reference"),
                ("--host 127.0.0.1 --port 8790", "loopback compile-worker command"),
                ("LTS_WORKER_TOKEN", "LTS_WORKER_TOKEN env-var guidance"),
            ):
                if token not in agents_txt:
                    errors.append(f"AGENTS.md missing required {desc} ({token!r}).")

    claude_path = repo_root / "CLAUDE.md"
    if not claude_path.is_file():
        errors.append("Missing required CLAUDE.md.")
    else:
        claude_txt = claude_path.read_text(encoding="utf-8", errors="replace")
        if "AGENTS.md" not in claude_txt:
            errors.append("CLAUDE.md must reference AGENTS.md.")

    ai_path = repo_root / "prompts" / "AGENT_INSTRUCTIONS.md"
    if not ai_path.is_file():
        errors.append("Missing required prompts/AGENT_INSTRUCTIONS.md.")
    else:
        ai_txt = ai_path.read_text(encoding="utf-8", errors="replace")
        if "fleet_overseer_strategy_set" not in ai_txt:
            errors.append("prompts/AGENT_INSTRUCTIONS.md missing fleet_overseer_strategy_set reference.")
        for stale in ("26 patterns", "open rescues — FIRST", "--notes ", "worker cooldown set"):
            if stale in ai_txt:
                errors.append(f"prompts/AGENT_INSTRUCTIONS.md contains stale text: {stale!r}.")

    return errors


def _build_agents_md_audit(repo_root: Path) -> dict[str, Any]:
    checked = [
        rel
        for rel in ("AGENTS.md", "CLAUDE.md", "prompts/AGENT_INSTRUCTIONS.md")
        if (repo_root / rel).is_file()
    ]
    issues = verify_agents_docs_freshness(repo_root)
    return {
        "passed": not issues,
        "issues": issues,
        "files_checked": checked,
    }


def verify_pack_pin(repo_root: Path) -> list[str]:
    """Verify `pack_pin.json` schema, pinned doc digests, and doc security scan."""
    repo_root = Path(repo_root).resolve()
    pin_path = repo_root / PACK_PIN_FILE
    if not pin_path.is_file():
        return [f"Missing pinned Cargo Pack manifest: {PACK_PIN_FILE}"]
    try:
        pin = json.loads(pin_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Invalid JSON in {PACK_PIN_FILE}: {exc}"]
    if not isinstance(pin, dict):
        return [f"{PACK_PIN_FILE} must be a JSON object."]

    errors: list[str] = []
    if type(pin.get("schema_version")) is not int or pin.get("schema_version") != 1:
        errors.append(f"{PACK_PIN_FILE} schema_version must be integer 1 (got {pin.get('schema_version')!r}).")
    if str(pin.get("repo") or "").strip() != PACK_REPO:
        errors.append(f"{PACK_PIN_FILE} repo must be {PACK_REPO!r}.")
    pack_ver = str(pin.get("pack_version") or "").strip().lstrip("v")
    pack_semver: tuple[int, int, int] | None = None
    try:
        pack_semver = parse_semver_tuple(pack_ver)
    except ValueError:
        errors.append(f"{PACK_PIN_FILE} invalid pack_version: {pin.get('pack_version')!r}.")
    try:
        validate_pack_ref(str(pin.get("ref") or ""))
    except ValueError:
        errors.append(f"{PACK_PIN_FILE} invalid ref: {pin.get('ref')!r}.")
    manifest_sha = str(pin.get("manifest_sha256") or "").strip().lower()
    if not _SHA256_HEX_RE.fullmatch(manifest_sha):
        errors.append(f"{PACK_PIN_FILE} missing valid manifest_sha256.")

    files_map = pin.get("files")
    if not isinstance(files_map, dict):
        errors.append(f"{PACK_PIN_FILE} 'files' must be an object.")
        return errors

    is_v13_plus = pack_semver is not None and pack_semver >= (1, 3, 0)
    for pack_rel, doc_rel in DOC_APPLY_MAP.items():
        if pack_rel == "knowledge/ANTI_PATTERNS.md" and not is_v13_plus and pack_rel not in files_map:
            continue
        exp_sha = str(files_map.get(pack_rel) or "").strip().lower()
        if not _SHA256_HEX_RE.fullmatch(exp_sha):
            errors.append(f"{PACK_PIN_FILE} missing valid sha256 for {pack_rel}.")
            continue
        doc_path = repo_root / doc_rel
        if not doc_path.is_file():
            errors.append(f"Missing pinned doc {doc_rel}.")
            continue
        raw = doc_path.read_bytes()
        got_sha = lf_sha256(raw)
        if got_sha != exp_sha:
            errors.append(f"Pinned doc {doc_rel} sha256 mismatch against {PACK_PIN_FILE}.")
        scan = scan_text_security(raw.decode("utf-8", errors="replace"), label=doc_rel)
        if not scan.get("passed"):
            first = (scan.get("findings") or [{}])[0]
            errors.append(f"Pinned doc {doc_rel} failed security scan ({first.get('rule')}).")

    for rule_rel in BUNDLED_RULES_FILES:
        if rule_rel == "rules/safety_triggers.json" and not is_v13_plus and rule_rel not in files_map:
            continue
        rule_sha = str(files_map.get(rule_rel) or "").strip().lower()
        if not _SHA256_HEX_RE.fullmatch(rule_sha):
            errors.append(f"{PACK_PIN_FILE} missing valid sha256 for {rule_rel}.")
            continue
        rule_path = repo_root / rule_rel
        if rule_path.is_file():
            raw = rule_path.read_bytes()
            got_sha = lf_sha256(raw)
            if got_sha != rule_sha:
                errors.append(f"Bundled rule {rule_rel} sha256 mismatch against {PACK_PIN_FILE}.")
            try:
                parsed = json.loads(raw.decode("utf-8"), parse_constant=reject_json_constant)
            except (UnicodeDecodeError, ValueError) as exc:
                errors.append(f"Bundled rule {rule_rel} is invalid JSON: {exc}")
                continue
            scan = scan_json_strings_security(
                parsed,
                label=rule_rel,
                allow_failure_cluster_patterns=(rule_rel == "rules/failure_clusters.json"),
            )
            if not scan.get("passed"):
                first = (scan.get("findings") or [{}])[0]
                errors.append(f"Bundled rule {rule_rel} failed security scan ({first.get('rule')}).")
    return errors


def verify_release_harvest(
    repo_root: Path,
    version: str,
    *,
    denylist_path: Path | None = None,
    require_receipt: bool = False,
) -> list[str]:
    """Verify full-repo privacy scan (always), pack pin integrity, and optional/historical harvest receipt."""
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

    if semver >= HARVEST_REQUIRED_MIN_VERSION or (repo_root / PACK_PIN_FILE).is_file():
        errors.extend(verify_pack_pin(repo_root))

    errors.extend(verify_agents_docs_freshness(repo_root))

    if semver < HARVEST_REQUIRED_MIN_VERSION:
        return errors

    receipt_path = _harvest_receipt_path(repo_root, clean_ver)
    if not receipt_path.is_file():
        if require_receipt:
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
        if semver >= HARVEST_AGENTS_AUDIT_MIN_VERSION:
            ama = sources.get("agents_md_audit")
            if not isinstance(ama, dict) or ama.get("passed") is not True:
                errors.append("Harvest receipt 'sources_checked.agents_md_audit' must report passed=true for >= v0.4.7.")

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

    rel_receipt = receipt_path.relative_to(repo_root).as_posix()
    errors.extend(_scan_leaks(raw_text, rel_receipt, strict_win_abs=True))
    receipt_scan = scan_text_security(raw_text, label=rel_receipt, allow_lean_shortcut_terms=False)
    for finding in receipt_scan.get("findings") or []:
        errors.append(f"{rel_receipt} failed security scan ({finding.get('rule')})")
    receipt_json_scan = scan_json_strings_security(data, label=rel_receipt, allow_failure_cluster_patterns=False)
    for finding in receipt_json_scan.get("findings") or []:
        errors.append(f"{rel_receipt} failed decoded JSON security scan ({finding.get('rule')})")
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
    p.add_argument("--verify", action="store_true", help="Verify privacy scan, pack_pin.json, and any present harvest receipt")
    p.add_argument("--require-receipt", action="store_true", help="Fail verification if docs/releases/harvest/v<ver>.json is missing")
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
        errs = verify_release_harvest(
            repo_root,
            args.version,
            denylist_path=deny_path,
            require_receipt=bool(args.require_receipt),
        )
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
