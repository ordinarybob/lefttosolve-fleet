#!/usr/bin/env python3
"""Deterministic release packager and verifier for LeftToSolve Fleet.

Builds into `dist/`:
  1. lefttosolve_fleet-<version>-py3-none-any.whl   (universal Python wheel)
  2. lefttosolve_fleet-<version>.tar.gz             (Python source distribution)
  3. lefttosolve-fleet-v<version>-quickstart.zip    (extract-and-run starter bundle, Windows/macOS/Linux)
  4. lefttosolve-fleet-v<version>-quickstart.tar.gz (same starter bundle with +x perms for macOS/Linux)
  5. SHA256SUMS.txt                                 (SHA-256 checksums for all artifacts)

Uses `uv build` or `python -m build` when available, with a zero-dependency pure-Python
PEP 427 / PEP 625 fallback so offline builds always succeed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_NAME = "lefttosolve_fleet"
PROJECT_NAME = "lefttosolve-fleet"


def read_version() -> str:
    init_txt = (REPO_ROOT / "lts_fleet" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', init_txt)
    if not m:
        raise RuntimeError("Could not parse __version__ from lts_fleet/__init__.py")
    return m.group(1)


def read_description() -> str:
    pp = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^description\s*=\s*"([^"]+)"', pp, re.M)
    return m.group(1) if m else "LeftToSolve Fleet multi-agent toolkit"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _wheel_record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _normalized_bytes(path: Path, *, force_lf: bool = False) -> bytes:
    raw = path.read_bytes()
    if force_lf:
        return raw.replace(b"\r\n", b"\n")
    return raw


def _build_wheel_and_sdist_pure_python(dist_dir: Path, version: str) -> tuple[Path, Path]:
    """Zero-dependency fallback builder producing standard PEP 427 .whl and PEP 625 .tar.gz."""
    desc = read_description()
    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    metadata = (
        f"Metadata-Version: 2.1\n"
        f"Name: {PROJECT_NAME}\n"
        f"Version: {version}\n"
        f"Summary: {desc}\n"
        f"License: MIT\n"
        f"Requires-Python: >=3.10\n"
        f"Description-Content-Type: text/markdown\n"
        f"\n"
        f"{readme_txt}\n"
    ).encode("utf-8")

    # 1. Universal pure-Python wheel (.whl)
    whl_path = dist_dir / f"{DIST_NAME}-{version}-py3-none-any.whl"
    dist_info = f"{DIST_NAME}-{version}.dist-info"
    data_dir = f"{DIST_NAME}-{version}.data/data/share/lefttosolve-fleet"
    records: list[tuple[str, str, int]] = []

    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def add_bytes(arcname: str, data: bytes, mode: int = 0o644) -> None:
            zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o100000 | mode) << 16
            zf.writestr(zi, data)
            records.append((arcname, _wheel_record_hash(data), len(data)))

        for py_file in sorted((REPO_ROOT / "lts_fleet").glob("*.py")):
            add_bytes(f"lts_fleet/{py_file.name}", _normalized_bytes(py_file, force_lf=True))

        add_bytes(f"{data_dir}/fleet.config.example.json", _normalized_bytes(REPO_ROOT / "fleet.config.example.json", force_lf=True))
        for folder in ("prompts", "docs"):
            for md in sorted((REPO_ROOT / folder).glob("*.md")):
                add_bytes(f"{data_dir}/{folder}/{md.name}", _normalized_bytes(md, force_lf=True))
        orphan = REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1"
        if orphan.is_file():
            add_bytes(f"{data_dir}/extras/windows/{orphan.name}", _normalized_bytes(orphan, force_lf=True))

        add_bytes(f"{dist_info}/METADATA", metadata)
        add_bytes(
            f"{dist_info}/WHEEL",
            b"Wheel-Version: 1.0\nGenerator: lefttosolve-fleet-release-builder\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        add_bytes(f"{dist_info}/entry_points.txt", b"[console_scripts]\nlts-fleet = lts_fleet.cli:main\n")
        add_bytes(f"{dist_info}/LICENSE", _normalized_bytes(REPO_ROOT / "LICENSE", force_lf=True))
        add_bytes(f"{dist_info}/top_level.txt", b"lts_fleet\n")

        rec_lines = [f"{name},{h},{sz}" for name, h, sz in records]
        rec_lines.append(f"{dist_info}/RECORD,,")
        rec_bytes = ("\n".join(rec_lines) + "\n").encode("utf-8")
        zi = zipfile.ZipInfo(f"{dist_info}/RECORD", date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (0o100644) << 16
        zf.writestr(zi, rec_bytes)

    # 2. Source distribution (.tar.gz)
    sdist_path = dist_dir / f"{DIST_NAME}-{version}.tar.gz"
    top = f"{DIST_NAME}-{version}"
    sdist_files = [
        "LICENSE",
        "MANIFEST.in",
        "README.md",
        "fleet.config.example.json",
        "pyproject.toml",
        "quickstart.bat",
        "quickstart.ps1",
        "quickstart.sh",
    ]
    for folder, pat in (("lts_fleet", "*.py"), ("docs", "*.md"), ("prompts", "*.md"), ("tests", "*.py")):
        for fp in sorted((REPO_ROOT / folder).glob(pat)):
            sdist_files.append(f"{folder}/{fp.name}")
    if (REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1").is_file():
        sdist_files.append("extras/windows/local_orphan_guard.ps1")

    with tarfile.open(sdist_path, "w:gz") as tf:
        def add_tar_bytes(rel: str, data: bytes, mode: int = 0o644) -> None:
            ti = tarfile.TarInfo(f"{top}/{rel}")
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = int(time.time())
            tf.addfile(ti, io.BytesIO(data))

        add_tar_bytes("PKG-INFO", metadata)
        for rel in sdist_files:
            fp = REPO_ROOT / rel
            if not fp.is_file():
                continue
            is_sh = rel.endswith(".sh")
            data = _normalized_bytes(fp, force_lf=(not rel.endswith(".bat")))
            add_tar_bytes(rel, data, mode=0o755 if is_sh else 0o644)

    return whl_path, sdist_path


def build_wheel_and_sdist(dist_dir: Path, version: str) -> tuple[Path, Path]:
    dist_dir.mkdir(parents=True, exist_ok=True)
    expected_whl = dist_dir / f"{DIST_NAME}-{version}-py3-none-any.whl"
    expected_sdist = dist_dir / f"{DIST_NAME}-{version}.tar.gz"

    # Prefer `uv build` when available
    uv_bin = shutil.which("uv")
    if uv_bin:
        print(f"[build] Running `{uv_bin} build --out-dir {dist_dir}`...")
        res = subprocess.run([uv_bin, "build", "--out-dir", str(dist_dir)], cwd=str(REPO_ROOT), check=False)
        if res.returncode == 0 and expected_whl.is_file() and expected_sdist.is_file():
            return expected_whl, expected_sdist
        print("[warn] `uv build` did not complete cleanly; trying fallback builder...", file=sys.stderr)

    # Try `python -m build` if installed
    chk = subprocess.run([sys.executable, "-c", "import build"], capture_output=True, check=False)
    if chk.returncode == 0:
        print(f"[build] Running `{sys.executable} -m build --outdir {dist_dir}`...")
        res = subprocess.run([sys.executable, "-m", "build", "--outdir", str(dist_dir)], cwd=str(REPO_ROOT), check=False)
        if res.returncode == 0 and expected_whl.is_file() and expected_sdist.is_file():
            return expected_whl, expected_sdist

    print("[build] Using built-in zero-dependency PEP 427 / PEP 625 builder...")
    return _build_wheel_and_sdist_pure_python(dist_dir, version)


def collect_quickstart_files(whl_path: Path) -> list[tuple[str, bytes, int]]:
    """Return `(archive_rel_path, bytes, unix_mode)` entries for the extract-and-run starter bundle."""
    entries: list[tuple[str, bytes, int]] = []
    entries.append((f"wheels/{whl_path.name}", whl_path.read_bytes(), 0o644))

    top_files = [
        ("README.md", False, 0o644),
        ("LICENSE", False, 0o644),
        ("fleet.config.example.json", False, 0o644),
        ("quickstart.bat", False, 0o644),
        ("quickstart.ps1", False, 0o644),
        ("quickstart.sh", True, 0o755),
    ]
    for name, force_lf, mode in top_files:
        fp = REPO_ROOT / name
        if fp.is_file():
            data = _normalized_bytes(fp, force_lf=force_lf)
            if name == "quickstart.bat":
                data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            entries.append((name, data, mode))

    for folder in ("docs", "prompts"):
        for fp in sorted((REPO_ROOT / folder).glob("*.md")):
            entries.append((f"{folder}/{fp.name}", _normalized_bytes(fp, force_lf=True), 0o644))

    orphan = REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1"
    if orphan.is_file():
        entries.append((f"extras/windows/{orphan.name}", _normalized_bytes(orphan, force_lf=False), 0o644))

    return entries


def build_quickstart_bundles(dist_dir: Path, version: str, whl_path: Path) -> tuple[Path, Path]:
    entries = collect_quickstart_files(whl_path)
    root_folder = PROJECT_NAME
    zip_path = dist_dir / f"{PROJECT_NAME}-v{version}-quickstart.zip"
    tgz_path = dist_dir / f"{PROJECT_NAME}-v{version}-quickstart.tar.gz"

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data, mode in entries:
            zi = zipfile.ZipInfo(f"{root_folder}/{rel}", date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o100000 | mode) << 16
            zf.writestr(zi, data)

    with tarfile.open(tgz_path, "w:gz") as tf:
        now = int(time.time())
        for rel, data, mode in entries:
            ti = tarfile.TarInfo(f"{root_folder}/{rel}")
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = now
            tf.addfile(ti, io.BytesIO(data))

    return zip_path, tgz_path


def write_checksums(dist_dir: Path, files: list[Path]) -> Path:
    lines = [f"{_sha256_file(fp)}  {fp.name}" for fp in files]
    out = dist_dir / "SHA256SUMS.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def verify_quickstart_bundle(zip_path: Path, version: str) -> None:
    """Extract the quickstart ZIP into a clean temp dir and smoke-test offline install + CLI."""
    print(f"[verify] Testing fresh extract of {zip_path.name}...")
    with tempfile.TemporaryDirectory(prefix="lts_fleet_release_verify_") as td:
        extract_dir = Path(td)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)
        bundle_root = extract_dir / PROJECT_NAME
        if not bundle_root.is_dir():
            raise RuntimeError(f"Expected top-level folder '{PROJECT_NAME}/' inside {zip_path.name}")

        if sys.platform == "win32":
            cmd = [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(bundle_root / "quickstart.ps1"),
                "-InstallOnly",
            ]
            cli_cmd = [str(bundle_root / "lts-fleet.cmd")]
        else:
            cmd = ["bash", str(bundle_root / "quickstart.sh"), "--install-only"]
            cli_cmd = [str(bundle_root / "lts-fleet")]

        r1 = subprocess.run(cmd, cwd=str(bundle_root), capture_output=True, text=True, check=False)
        if r1.returncode != 0:
            raise RuntimeError(f"Quickstart install failed (rc={r1.returncode}):\n{r1.stdout}\n{r1.stderr}")

        r_ver = subprocess.run([*cli_cmd, "--version"], cwd=str(bundle_root), capture_output=True, text=True, check=False)
        if r_ver.returncode != 0 or version not in r_ver.stdout:
            raise RuntimeError(f"Expected version {version} from launcher, got rc={r_ver.returncode} out={r_ver.stdout!r} err={r_ver.stderr!r}")

        r_res = subprocess.run([*cli_cmd, "resources", "--compare"], cwd=str(bundle_root), capture_output=True, text=True, check=False)
        if r_res.returncode != 0 or "Profile comparison" not in r_res.stdout:
            raise RuntimeError(f"`lts-fleet resources --compare` failed: rc={r_res.returncode}\n{r_res.stdout}\n{r_res.stderr}")

        r_pr = subprocess.run([*cli_cmd, "prompts", "--json"], cwd=str(bundle_root), capture_output=True, text=True, check=False)
        if r_pr.returncode != 0 or not (bundle_root / "prompts" / "ready" / "solver-a.md").is_file():
            raise RuntimeError(f"`lts-fleet prompts` failed: rc={r_pr.returncode}\n{r_pr.stdout}\n{r_pr.stderr}")

    print(f"[verify] OK — fresh quickstart install verified for v{version}!")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build LeftToSolve Fleet release artifacts.")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory (default: dist/)")
    parser.add_argument("--verify", action="store_true", help="Smoke-test fresh extraction & offline quickstart install")
    args = parser.parse_args(argv)

    version = read_version()
    dist_dir = Path(args.out_dir).resolve()
    if dist_dir.exists():
        shutil.rmtree(dist_dir)
    dist_dir.mkdir(parents=True, exist_ok=True)

    whl_path, sdist_path = build_wheel_and_sdist(dist_dir, version)
    zip_path, tgz_path = build_quickstart_bundles(dist_dir, version, whl_path)
    sums_path = write_checksums(dist_dir, [zip_path, tgz_path, whl_path, sdist_path])

    print("\nBuilt release artifacts:")
    for fp in (zip_path, tgz_path, whl_path, sdist_path, sums_path):
        print(f"  - {fp.name:48s} ({fp.stat().st_size / 1024:6.1f} KiB)")

    if args.verify:
        verify_quickstart_bundle(zip_path, version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
