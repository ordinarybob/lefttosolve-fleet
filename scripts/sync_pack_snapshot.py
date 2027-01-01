#!/usr/bin/env python3
"""Sync a verified Cargo Pack snapshot into the core `lefttosolve-fleet` repository.

Updates:
- `docs/LEAN4_PATTERNS.md` (from `knowledge/LEAN4_PATTERNS.md`, LF line endings)
- `docs/FLEET_SOP.md` (from `knowledge/FLEET_SOP.md`, LF line endings)
- `docs/ANTI_PATTERNS.md` (from `knowledge/ANTI_PATTERNS.md`, LF line endings; removed for <1.3.0 packs)
- `rules/failure_clusters.json`, `rules/discovery_priors.json`, `rules/safety_triggers.json` (LF line endings)
- `pack_pin.json` (pinned repo, pack version, ref, manifest digest, and file SHA-256 map)

Verifies manifest schema, byte sizes, SHA-256 digests, JSON rule schemas, and
security scans before writing any file.
"""
from __future__ import annotations

import argparse
import json
import stat
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import __version__ as FLEET_VERSION  # noqa: E402
from lts_fleet.config import atomic_write_bytes, atomic_write_text, is_link_or_junction  # noqa: E402
from lts_fleet.cargo_pack import (  # noqa: E402
    BUNDLED_RULES_FILES,
    DOC_APPLY_MAP,
    MAX_FILE_BYTES,
    MAX_MANIFEST_BYTES,
    PACK_MANIFEST_FILE,
    PACK_PIN_FILE,
    PACK_REPO,
    download_and_verify_cargo_pack,
    lf_sha256,
    parse_semver_tuple,
    validate_pack_rel_path,
    verify_pack_bundle,
)

_PINNED_FILE_PATHS: tuple[str, ...] = (
    *DOC_APPLY_MAP.keys(),
    *BUNDLED_RULES_FILES,
)


def _read_local_regular_bounded(root: Path, root_res: Path, rel: str, max_bytes: int) -> bytes:
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise ValueError(f"Refusing symlink/junction in local pack path: {cur}")
    try:
        cur.resolve().relative_to(root_res)
        st = cur.lstat()
    except (OSError, ValueError) as exc:
        raise ValueError(f"Missing or escaping local pack file: {rel}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Local pack path is not a regular file: {rel}")
    if st.st_size > max_bytes:
        raise ValueError(f"Local pack file exceeds {max_bytes} byte limit: {rel}")
    with cur.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Local pack file exceeds {max_bytes} byte limit: {rel}")
    return raw


def _load_local_verified_pack(
    pack_dir: Path,
    ref: str,
    *,
    fleet_version: str | None = None,
) -> dict[str, Any]:
    raw_dir = Path(pack_dir)
    if is_link_or_junction(raw_dir) or not raw_dir.is_dir():
        raise ValueError(f"Local pack directory does not exist or is a symlink/junction: {raw_dir}")
    root_res = raw_dir.resolve()
    manifest_raw = _read_local_regular_bounded(raw_dir, root_res, PACK_MANIFEST_FILE, MAX_MANIFEST_BYTES)

    def _reader(rel: str, limit: int) -> bytes:
        norm_rel = validate_pack_rel_path(rel)
        return _read_local_regular_bounded(raw_dir, root_res, norm_rel, min(limit, MAX_FILE_BYTES))

    res = verify_pack_bundle(
        manifest_raw,
        _reader,
        ref=ref,
        check_fleet_compat=True,
        fleet_version=fleet_version,
    )
    if not res.get("ok"):
        raise ValueError(str(res.get("error") or "Local Cargo Pack verification failed."))
    return res


def sync_pack_snapshot(
    repo_root: Path,
    *,
    ref: str = "",
    local_pack_dir: Path | None = None,
    target_fleet_version: str | None = None,
) -> Path:
    if target_fleet_version is not None:
        eff_fleet_version: str | None = str(target_fleet_version).strip().lstrip("v")
        parse_semver_tuple(eff_fleet_version)
    else:
        eff_fleet_version = None

    repo = Path(repo_root).resolve()
    if local_pack_dir is not None:
        verified = _load_local_verified_pack(
            Path(local_pack_dir),
            ref,
            fleet_version=eff_fleet_version,
        )
    else:
        verified = download_and_verify_cargo_pack(
            ref=ref,
            fleet_version=eff_fleet_version,
        )
        if not verified.get("ok"):
            raise RuntimeError(str(verified.get("error") or "Pack download/verification failed."))

    manifest = verified["manifest"]
    files: dict[str, bytes] = verified["files"]

    is_v13_plus = parse_semver_tuple(manifest["pack_version"]) >= (1, 3, 0)
    for pack_rel, doc_rel in DOC_APPLY_MAP.items():
        dst = repo / doc_rel
        if pack_rel not in files:
            if pack_rel == "knowledge/ANTI_PATTERNS.md" and not is_v13_plus:
                if dst.is_file() and not is_link_or_junction(dst):
                    dst.unlink()
                continue
            raise ValueError(f"Required doc missing from Cargo Pack: {pack_rel}")
        lf_bytes = files[pack_rel].replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        atomic_write_bytes(dst, lf_bytes)

    for rule_rel in BUNDLED_RULES_FILES:
        dst = repo / rule_rel
        if rule_rel not in files:
            if rule_rel == "rules/safety_triggers.json" and not is_v13_plus:
                if dst.is_file() and not is_link_or_junction(dst):
                    dst.unlink()
                continue
            if is_v13_plus:
                raise ValueError(f"Required rules file missing from Cargo Pack: {rule_rel}")
            continue
        lf_bytes = files[rule_rel].replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        atomic_write_bytes(dst, lf_bytes)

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
    p = argparse.ArgumentParser(description="Sync a verified Cargo Pack snapshot into lefttosolve-fleet.")
    p.add_argument("--repo-root", default=str(REPO_ROOT), help="Path to lefttosolve-fleet repository root")
    p.add_argument("--ref", default="", help="Cargo Pack tag/ref (e.g. v0.1.0)")
    p.add_argument("--local-pack-dir", default="", help="Optional local checkout of lefttosolve-fleet-pack")
    p.add_argument(
        "--target-fleet-version",
        default=FLEET_VERSION,
        help=f"Target LeftToSolve Fleet version for pack compatibility check (default: {FLEET_VERSION})",
    )
    args = p.parse_args(argv)

    local_dir = Path(args.local_pack_dir).expanduser().resolve() if args.local_pack_dir else None
    pin_path = sync_pack_snapshot(
        Path(args.repo_root),
        ref=args.ref,
        local_pack_dir=local_dir,
        target_fleet_version=args.target_fleet_version,
    )
    data = json.loads(pin_path.read_text(encoding="utf-8"))
    print(f"Synced Cargo Pack snapshot {data['ref']} (v{data['pack_version']}) -> {pin_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
