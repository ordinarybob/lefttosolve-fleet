#!/usr/bin/env python3
"""Sync a verified Knowledge Pack snapshot into the core `lefttosolve-fleet` repository.

Updates:
- `docs/LEAN4_PATTERNS.md` (from `knowledge/LEAN4_PATTERNS.md`, LF line endings)
- `docs/FLEET_SOP.md` (from `knowledge/FLEET_SOP.md`, LF line endings)
- `pack_pin.json` (pinned repo, pack version, ref, manifest digest, and file SHA-256 map)

Verifies manifest schema, byte sizes, SHA-256 digests, JSON rule schemas, and
`scan_text_security` before writing any file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet.config import atomic_write_bytes, atomic_write_text, reject_json_constant  # noqa: E402
from lts_fleet.deliver_cargo import scan_text_security  # noqa: E402
from lts_fleet.knowledge_pack import (  # noqa: E402
    DOC_APPLY_MAP,
    PACK_MANIFEST_FILE,
    PACK_PIN_FILE,
    PACK_REPO,
    download_and_verify_pack,
    lf_sha256,
    validate_discovery_priors_json,
    validate_failure_clusters_json,
    validate_pack_manifest,
    validate_pack_ref,
)

_PINNED_FILE_PATHS: tuple[str, ...] = (
    "knowledge/LEAN4_PATTERNS.md",
    "knowledge/FLEET_SOP.md",
    "rules/failure_clusters.json",
    "rules/discovery_priors.json",
)


def _load_local_verified_pack(pack_dir: Path, ref: str) -> dict[str, Any]:
    root = pack_dir.resolve()
    manifest_path = root / PACK_MANIFEST_FILE
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing {PACK_MANIFEST_FILE} in {root}")
    manifest_raw = manifest_path.read_bytes()
    manifest_obj = json.loads(manifest_raw.decode("utf-8"), parse_constant=reject_json_constant)
    manifest = validate_pack_manifest(manifest_obj)
    resolved_ref = validate_pack_ref(ref or f"v{manifest['pack_version']}")
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()

    verified_files: dict[str, bytes] = {}
    for entry in manifest["files"]:
        rel = entry["path"]
        fp = (root / rel).resolve()
        if not fp.is_file() or root not in fp.parents:
            raise ValueError(f"Missing or invalid pack file: {rel}")
        raw = fp.read_bytes()
        if len(raw) != entry["bytes"]:
            raise ValueError(f"Byte-size mismatch for {rel}: expected {entry['bytes']}, got {len(raw)}")
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError(f"SHA-256 mismatch for {rel}")
        if b"\x00" in raw:
            raise ValueError(f"File {rel} contains NUL bytes")
        text = raw.decode("utf-8")
        if rel.endswith(".json"):
            parsed = json.loads(text, parse_constant=reject_json_constant)
            if rel == "rules/failure_clusters.json":
                validate_failure_clusters_json(parsed)
            elif rel == "rules/discovery_priors.json":
                validate_discovery_priors_json(parsed)
        scan = scan_text_security(
            text,
            label=rel,
            allow_lean_shortcut_terms=(rel == "rules/failure_clusters.json"),
        )
        if not scan.get("passed"):
            raise ValueError(f"Security scan failed for {rel}: {scan.get('findings')}")
        verified_files[rel] = raw

    return {
        "ok": True,
        "repo": PACK_REPO,
        "ref": resolved_ref,
        "manifest": manifest,
        "manifest_sha256": manifest_sha,
        "files": verified_files,
    }


def sync_pack_snapshot(
    repo_root: Path,
    *,
    ref: str = "",
    local_pack_dir: Path | None = None,
) -> Path:
    repo = Path(repo_root).resolve()
    if local_pack_dir is not None:
        verified = _load_local_verified_pack(Path(local_pack_dir), ref)
    else:
        verified = download_and_verify_pack(ref=ref)
        if not verified.get("ok"):
            raise RuntimeError(str(verified.get("error") or "Pack download/verification failed."))

    manifest = verified["manifest"]
    files: dict[str, bytes] = verified["files"]

    for pack_rel, doc_rel in DOC_APPLY_MAP.items():
        if pack_rel not in files:
            raise ValueError(f"Required doc missing from Knowledge Pack: {pack_rel}")
        lf_bytes = files[pack_rel].replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        atomic_write_bytes(repo / doc_rel, lf_bytes)

    pinned_map: dict[str, str] = {}
    for rel in _PINNED_FILE_PATHS:
        if rel in files:
            pinned_map[rel] = lf_sha256(files[rel])

    pin_payload = {
        "schema_version": 1,
        "repo": PACK_REPO,
        "pack_version": manifest["pack_version"],
        "ref": verified["ref"],
        "manifest_sha256": verified["manifest_sha256"],
        "files": pinned_map,
    }
    pin_path = repo / PACK_PIN_FILE
    atomic_write_text(pin_path, json.dumps(pin_payload, indent=2) + "\n")
    return pin_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Sync a verified Knowledge Pack snapshot into lefttosolve-fleet.")
    p.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to lefttosolve-fleet repository root")
    p.add_argument("--ref", default="", help="Knowledge Pack tag/ref (e.g. v0.1.0)")
    p.add_argument("--local-pack-dir", default="", help="Optional local checkout of lefttosolve-fleet-pack")
    args = p.parse_args(argv)

    local_dir = Path(args.local_pack_dir).expanduser().resolve() if args.local_pack_dir else None
    pin_path = sync_pack_snapshot(Path(args.repo_root), ref=args.ref, local_pack_dir=local_dir)
    data = json.loads(pin_path.read_text(encoding="utf-8"))
    print(f"Synced Knowledge Pack snapshot {data['ref']} (v{data['pack_version']}) -> {pin_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
