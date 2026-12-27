#!/usr/bin/env python3
"""Build and smoke-test relocatable per-OS LeftToSolve Fleet portable release bundles.

Produces self-contained archives embedding a real relocatable CPython 3.12 runtime
(`python-build-standalone`, via `--use-uv-python` or `--python-dir`), the pure-Python
`lefttosolve-fleet` wheel (including bundled `lts_fleet/web/` UI assets, prompts, and docs),
100% relocatable CLI shims (`bin/lts-fleet`, `bin/lts-fleet-gui`), and OS-native GUI launchers:

  - windows-x64 : lefttosolve-fleet-v<ver>-windows-x64.zip
  - macos-arm64 : lefttosolve-fleet-v<ver>-macos-arm64.tar.gz (self-contained LeftToSolve Fleet.app)
  - macos-x64   : lefttosolve-fleet-v<ver>-macos-x64.tar.gz   (self-contained LeftToSolve Fleet.app)
  - linux-x64   : lefttosolve-fleet-v<ver>-linux-x64.tar.gz   (includes desktop entry helper)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_TARGETS = ("windows-x64", "macos-arm64", "macos-x64", "linux-x64")
TARGET_UV_PYTHON_SPECS: dict[str, str] = {
    "windows-x64": "cpython-3.12-windows-x86_64",
    "macos-arm64": "cpython-3.12-macos-aarch64",
    "macos-x64": "cpython-3.12-macos-x86_64",
    "linux-x64": "cpython-3.12-linux-x86_64-gnu",
}

# CPython stdlib subtrees safely stripped from embedded runtime to keep bundles compact (~20-25 MB)
_PRUNE_STDLIB_SUBDIRS = (
    "test",
    "idlelib",
    "turtledemo",
    "tkinter",
    "ensurepip",
    "lib2to3",
)

_POSIX_SYMLINK_RESOLVE = (
    'SELF="$0"\n'
    'while [ -L "$SELF" ]; do\n'
    '  LINK="$(readlink "$SELF")"\n'
    '  case "$LINK" in\n'
    '    /*) SELF="$LINK" ;;\n'
    '    *) SELF="$(dirname "$SELF")/$LINK" ;;\n'
    '  esac\n'
    'done\n'
)

_BASH_SYMLINK_RESOLVE = (
    'SELF="${BASH_SOURCE[0]}"\n'
    'while [ -L "$SELF" ]; do\n'
    '  LINK="$(readlink "$SELF")"\n'
    '  case "$LINK" in\n'
    '    /*) SELF="$LINK" ;;\n'
    '    *) SELF="$(dirname "$SELF")/$LINK" ;;\n'
    '  esac\n'
    'done\n'
)


def _runtime_rel_dir(target: str) -> str:
    """Return the relative path to the embedded Python runtime inside a bundle."""
    if target.startswith("macos"):
        return "LeftToSolve Fleet.app/Contents/Resources/runtime"
    return "runtime"


def read_package_version(repo_root: Path = REPO_ROOT) -> str:
    init_py = repo_root / "lts_fleet" / "__init__.py"
    if init_py.is_file():
        txt = init_py.read_text(encoding="utf-8")
        m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', txt, re.M)
        if m:
            return m.group(1).strip()
    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        txt = pyproject.read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*["\']([^"\']+)["\']', txt, re.M)
        if m:
            return m.group(1).strip()
    raise RuntimeError(f"Could not find __version__ in {init_py}")


def detect_host_target() -> str:
    mach = platform.machine().lower()
    is_x64 = mach in ("amd64", "x86_64", "x64")
    is_arm = mach in ("arm64", "aarch64")
    if sys.platform == "win32":
        if is_x64:
            return "windows-x64"
        raise RuntimeError(f"Unsupported Windows host architecture for portable bundle target: {mach!r}")
    if sys.platform == "darwin":
        if is_arm:
            return "macos-arm64"
        if is_x64:
            return "macos-x64"
        raise RuntimeError(f"Unsupported macOS host architecture for portable bundle target: {mach!r}")
    if sys.platform.startswith("linux"):
        if is_x64:
            return "linux-x64"
        raise RuntimeError(f"Unsupported Linux host architecture for portable bundle target: {mach!r}")
    raise RuntimeError(f"Unsupported host platform for default target: {sys.platform} ({mach})")


def resolve_uv_python_spec(target: str, python_spec: str = "3.12") -> str:
    """Resolve the explicit `uv python install` spec for `target`, honoring custom overrides."""
    spec = (python_spec or "3.12").strip()
    if spec == "3.12" and target:
        if target not in TARGET_UV_PYTHON_SPECS:
            raise ValueError(f"Unknown target {target!r}; expected one of {', '.join(VALID_TARGETS)}")
        return TARGET_UV_PYTHON_SPECS[target]
    return spec


def _resolve_python_root(base_dir: Path, target: str) -> Path:
    """Locate the actual Python installation root inside `base_dir`."""
    is_win = target.startswith("windows")

    def _is_py_root(p: Path) -> bool:
        if is_win:
            return (p / "python.exe").is_file()
        return (p / "bin" / "python3").exists() or (p / "bin" / "python3.12").exists()

    if _is_py_root(base_dir):
        return base_dir.resolve()

    # Check immediate subdirectories (e.g. `uv python install --install-dir` creates cpython-3.12.*/)
    for child in sorted(base_dir.iterdir()):
        if not child.is_dir():
            continue
        resolved = child.resolve()
        if _is_py_root(resolved):
            return resolved
        # Some archives nest an extra `python/` folder
        if (resolved / "python").is_dir() and _is_py_root(resolved / "python"):
            return (resolved / "python").resolve()

    raise FileNotFoundError(f"Could not locate a relocatable Python runtime inside {base_dir}")


def fetch_uv_python(
    install_dir: Path,
    *,
    target: str = "",
    python_spec: str = "3.12",
    uv_bin: str = "",
) -> Path:
    """Download a relocatable `python-build-standalone` CPython runtime via `uv python install`."""
    uv = uv_bin or shutil.which("uv") or shutil.which("uv.exe")
    if not uv:
        raise RuntimeError("`uv` not found on PATH. Install uv or pass --python-dir <path>.")
    resolved_spec = resolve_uv_python_spec(target, python_spec)
    install_dir.mkdir(parents=True, exist_ok=True)
    cmd = [uv, "python", "install", resolved_spec, "--install-dir", str(install_dir)]
    subprocess.run(cmd, check=True)
    return install_dir


def _copy_runtime_tree(src_root: Path, dst_root: Path, target: str) -> None:
    """Copy embedded Python runtime preserving POSIX symlinks and stripping bulky test/GUI stdlib dirs."""
    is_win = target.startswith("windows")
    if dst_root.exists():
        shutil.rmtree(dst_root)
    dst_root.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src_root, dst_root, symlinks=not is_win)

    # Ensure POSIX runtimes always expose relative `bin/python3 -> python3.12`
    if not is_win:
        bin_dir = dst_root / "bin"
        py3 = bin_dir / "python3"
        py312 = bin_dir / "python3.12"
        if not py3.exists() and not py3.is_symlink() and (py312.exists() or py312.is_symlink()):
            try:
                py3.symlink_to("python3.12")
            except OSError:
                if sys.platform != "win32":
                    raise
                # Non-privileged Windows cross-build: `_archive_bundle` will emit the relative SYMTYPE entry.

    # Prune CPython's own test suite & unused stdlib extras to keep downloads fast
    lib_candidates: list[Path] = []
    if is_win:
        lib_candidates.append(dst_root / "Lib")
    else:
        lib_dir = dst_root / "lib"
        if lib_dir.is_dir():
            lib_candidates.extend(sorted(p for p in lib_dir.glob("python3.*") if p.is_dir() and not p.is_symlink()))

    for lib_root in lib_candidates:
        if not lib_root.is_dir():
            continue
        for sub in _PRUNE_STDLIB_SUBDIRS:
            p = lib_root / sub
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p, ignore_errors=True)
        # Remove compiled bytecode caches from stdlib (rebuilt only if needed; keeps archives smaller & reproducible)
        for cache in list(lib_root.rglob("__pycache__")):
            if cache.is_dir() and not cache.is_symlink():
                shutil.rmtree(cache, ignore_errors=True)

    # Remove build headers & static archives not needed at runtime
    for extra in ("include", "tcl", "Doc"):
        ep = dst_root / extra
        if ep.is_dir() and not ep.is_symlink():
            shutil.rmtree(ep, ignore_errors=True)


def _detect_site_packages(runtime_dir: Path, target: str) -> Path:
    """Resolve `site-packages` inside `runtime_dir` (querying embedded Python natively when possible)."""
    is_win = target.startswith("windows")
    host_matches = (
        (is_win and sys.platform == "win32")
        or (target.startswith("macos") and sys.platform == "darwin")
        or (target.startswith("linux") and sys.platform.startswith("linux"))
    )
    py_exe = (runtime_dir / "python.exe") if is_win else (runtime_dir / "bin" / "python3")
    runtime_resolved = runtime_dir.resolve()

    if host_matches and py_exe.exists():
        out = ""
        try:
            out = subprocess.check_output(
                [str(py_exe), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                text=True,
                timeout=15,
            ).strip()
        except (OSError, subprocess.SubprocessError):
            out = ""
        if out:
            sp = Path(out)
            if not sp.resolve().is_relative_to(runtime_resolved):
                raise ValueError(
                    f"Detected site-packages path {sp.resolve()} escapes embedded runtime {runtime_resolved}"
                )
            sp.mkdir(parents=True, exist_ok=True)
            return sp

    if is_win:
        sp = runtime_dir / "Lib" / "site-packages"
    else:
        lib_dir = runtime_dir / "lib"
        py_libs = sorted(p for p in lib_dir.glob("python3.*") if p.is_dir()) if lib_dir.is_dir() else []
        sp = (py_libs[0] / "site-packages") if py_libs else (runtime_dir / "lib" / "python3.12" / "site-packages")
    if not sp.resolve().is_relative_to(runtime_resolved):
        raise ValueError(
            f"Fallback site-packages path {sp.resolve()} escapes embedded runtime {runtime_resolved}"
        )
    sp.mkdir(parents=True, exist_ok=True)
    return sp


def _validate_wheel_member_parts(name: str) -> tuple[str, ...]:
    """Parse and strictly validate a wheel archive member path against Zip-Slip / anchored escapes."""
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise ValueError(f"Unsafe wheel member path: {name!r}")
    trimmed = name.rstrip("/")
    if not trimmed:
        raise ValueError(f"Unsafe wheel member path: {name!r}")
    raw_segs = trimmed.split("/")
    for seg in raw_segs:
        if seg in ("", ".", "..") or ":" in seg:
            raise ValueError(f"Unsafe wheel member path: {name!r}")
    pp = PurePosixPath(trimmed)
    if pp.is_absolute() or pp.drive or pp.root:
        raise ValueError(f"Unsafe wheel member path: {name!r}")
    parts = pp.parts
    if not parts or any(seg in ("", ".", "..") or ":" in seg or "\\" in seg for seg in parts):
        raise ValueError(f"Unsafe wheel member path: {name!r}")
    return parts


def _validate_wheel_version(wheel_path: Path, expected_version: str) -> None:
    """Verify the wheel's `.dist-info/METADATA` declares `Version: <expected_version>`."""
    with zipfile.ZipFile(wheel_path, "r") as zf:
        meta_names: list[str] = []
        for info in zf.infolist():
            if info.filename.endswith("/"):
                continue
            parts = _validate_wheel_member_parts(info.filename)
            if len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                meta_names.append(info.filename)
        if len(meta_names) != 1:
            raise ValueError(
                f"Wheel {wheel_path.name} must contain exactly one .dist-info/METADATA entry (found {meta_names!r})."
            )
        raw_meta = zf.read(meta_names[0]).decode("utf-8", errors="replace")

    wheel_ver = ""
    for line in raw_meta.splitlines():
        if not line.strip():
            break
        if line.lower().startswith("version:"):
            wheel_ver = line.split(":", 1)[1].strip()
            break
    if wheel_ver != expected_version:
        raise ValueError(
            f"Wheel {wheel_path.name} METADATA Version {wheel_ver!r} does not match expected version {expected_version!r}."
        )


def install_pure_wheel_into_runtime(wheel_path: Path, runtime_dir: Path, target: str) -> None:
    """Install a zero-dependency pure-Python wheel cleanly into `runtime_dir` without hardcoded script shebangs."""
    site_packages = _detect_site_packages(runtime_dir, target)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"Refusing symlink member in pure wheel: {name!r}")
            parts = _validate_wheel_member_parts(name)
            if name.endswith("/"):
                continue
            # Map `<pkg>-<ver>.data/data/...` -> `<runtime_dir>/...` (puts share/lefttosolve-fleet in sys.prefix!)
            if parts[0].endswith(".data") and len(parts) >= 3:
                section = parts[1]
                rel = Path(*parts[2:])
                if section == "data":
                    base = runtime_dir
                    dst = runtime_dir / rel
                elif section in ("purelib", "platlib"):
                    base = site_packages
                    dst = site_packages / rel
                else:
                    # Skip wheel scripts/headers (we write 100% relocatable launchers in bundle/bin/)
                    continue
            else:
                base = site_packages
                dst = site_packages / Path(*parts)

            base_resolved = base.resolve()
            if dst.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink while unpacking wheel: {dst}")
            cur = base
            for seg in dst.relative_to(base).parts[:-1]:
                cur = cur / seg
                if cur.is_symlink():
                    raise ValueError(f"Refusing to traverse symlink while unpacking wheel: {cur}")
            if not dst.parent.resolve().is_relative_to(base_resolved):
                raise ValueError(f"Wheel member parent escapes target directory: {name!r}")
            if not dst.resolve().is_relative_to(base_resolved):
                raise ValueError(f"Wheel member escapes target directory: {name!r}")

            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink() or not dst.resolve().is_relative_to(base_resolved):
                raise ValueError(f"Wheel member target escapes base directory: {name!r}")
            dst.write_bytes(zf.read(info))


def _write_text_lf(path: Path, text: str, *, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
    if executable and sys.platform != "win32":
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _write_text_crlf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    norm = text.replace("\r\n", "\n").replace("\n", "\r\n")
    path.write_bytes(norm.encode("utf-8"))


def _write_portable_launchers(bundle_dir: Path, target: str, version: str) -> list[str]:
    """Create 100% relocatable CLI shims and OS-native GUI launchers. Returns POSIX-executable relative paths."""
    exec_rels: list[str] = []
    bin_dir = bundle_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    if target.startswith("windows"):
        # Relocatable Windows CLI wrappers (`bin/lts-fleet.cmd`, `bin/lts-fleet-gui.cmd`)
        _write_text_crlf(
            bin_dir / "lts-fleet.cmd",
            '@echo off\n'
            'setlocal\n'
            'set "LTS_ROOT=%~dp0.."\n'
            'set "PYTHONHOME="\n'
            'set "PYTHONPATH="\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            '"%LTS_ROOT%\\runtime\\python.exe" -I -X utf8 -m lts_fleet %*\n'
            'exit /b %ERRORLEVEL%\n',
        )
        _write_text_crlf(
            bin_dir / "lts-fleet-gui.cmd",
            '@echo off\n'
            'setlocal\n'
            'set "LTS_ROOT=%~dp0.."\n'
            'set "PYTHONHOME="\n'
            'set "PYTHONPATH="\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            '"%LTS_ROOT%\\runtime\\python.exe" -I -X utf8 -m lts_fleet ui %*\n'
            'exit /b %ERRORLEVEL%\n',
        )
        # Relocatable Git Bash wrappers (`bin/lts-fleet` and `bin/lts-fleet-gui`)
        _write_text_lf(
            bin_dir / "lts-fleet",
            '#!/usr/bin/env bash\n'
            'set -euo pipefail\n'
            + _BASH_SYMLINK_RESOLVE
            + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            'unset PYTHONHOME PYTHONPATH\n'
            'export PYTHONNOUSERSITE=1\n'
            'export PYTHONUTF8=1\n'
            'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime:$PATH"\n'
            'exec "$LTS_ROOT/runtime/python.exe" -I -X utf8 -m lts_fleet "$@"\n',
            executable=True,
        )
        _write_text_lf(
            bin_dir / "lts-fleet-gui",
            '#!/usr/bin/env bash\n'
            'set -euo pipefail\n'
            + _BASH_SYMLINK_RESOLVE
            + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            'unset PYTHONHOME PYTHONPATH\n'
            'export PYTHONNOUSERSITE=1\n'
            'export PYTHONUTF8=1\n'
            'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime:$PATH"\n'
            'exec "$LTS_ROOT/runtime/python.exe" -I -X utf8 -m lts_fleet ui "$@"\n',
            executable=True,
        )
        exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

        # Double-click GUI launcher at bundle root (no `if (...)` blocks; safe for `)` in paths and quoted `&|<>` in PATH)
        _write_text_crlf(
            bundle_dir / "LeftToSolve Fleet.cmd",
            '@echo off\n'
            'setlocal DisableDelayedExpansion\n'
            'set "LTS_ROOT=%~dp0"\n'
            'set "PYTHONHOME="\n'
            'set "PYTHONPATH="\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            'if not defined PATH goto :set_empty_path\n'
            'set "PATH=%LTS_ROOT%bin;%LTS_ROOT%runtime;%PATH:"=%"\n'
            'goto :run_gui\n'
            ':set_empty_path\n'
            'set "PATH=%LTS_ROOT%bin;%LTS_ROOT%runtime"\n'
            ':run_gui\n'
            '"%LTS_ROOT%runtime\\python.exe" -I -X utf8 -m lts_fleet ui --default-workspace "%USERPROFILE%\\lefttosolve-fleet" %*\n'
            'set "RC=%ERRORLEVEL%"\n'
            'if not "%RC%"=="0" goto :failed\n'
            'exit /b 0\n'
            ':failed\n'
            'if not defined LTS_NO_PAUSE pause\n'
            'exit /b %RC%\n',
        )
        readme = (
            f"LeftToSolve Fleet v{version} — Portable Windows Bundle\n"
            "=====================================================\n\n"
            "Includes a self-contained non-MSIX Python 3.12 runtime (no separate Python install needed).\n\n"
            "1. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
            "   Double-click `LeftToSolve Fleet.cmd`.\n"
            "   (If Windows SmartScreen prompts on first launch for this unsigned open-source download,\n"
            "   click 'More info' -> 'Run anyway'.)\n\n"
            "2. Put `lts-fleet` on PATH so your AI agents (Claude Code, Codex, Antigravity, Gemini CLI,\n"
            "   Cursor, etc.) can invoke `lts-fleet` commands from any terminal:\n"
            "   Add the `bin\\` folder inside this extracted directory to your User PATH.\n"
            "   (Includes `bin\\lts-fleet.cmd`, `bin\\lts-fleet-gui.cmd`, and Git Bash `bin/lts-fleet` +\n"
            "   `bin/lts-fleet-gui`. Tools invoking CreateProcess directly with spaced paths can also\n"
            "   run `runtime\\python.exe -I -X utf8 -m lts_fleet ...` directly.)\n\n"
            "3. Prerequisites still required on host: Git for Windows (provides Git Bash), GitHub CLI\n"
            "   (`gh auth login`), and Lean 4 (`elan` / `lake`). The Setup Wizard verifies all of them.\n"
        )
        _write_text_crlf(bundle_dir / "README-PORTABLE.txt", readme)
        return exec_rels

    if target.startswith("macos"):
        mac_runtime_rel = _runtime_rel_dir(target)
        cli_sh = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            f'export PATH="$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:$PATH"\n'
            f'exec "$LTS_ROOT/{mac_runtime_rel}/bin/python3" -I -X utf8 -m lts_fleet "$@"\n'
        )
        gui_cli_sh = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            f'export PATH="$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:$PATH"\n'
            f'exec "$LTS_ROOT/{mac_runtime_rel}/bin/python3" -I -X utf8 -m lts_fleet ui "$@"\n'
        )
        _write_text_lf(bin_dir / "lts-fleet", cli_sh, executable=True)
        _write_text_lf(bin_dir / "lts-fleet-gui", gui_cli_sh, executable=True)
        exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

        app_contents = bundle_dir / "LeftToSolve Fleet.app" / "Contents"
        ver_xml = xml_escape(version)
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n'
            "<dict>\n"
            "  <key>CFBundleName</key><string>LeftToSolve Fleet</string>\n"
            "  <key>CFBundleDisplayName</key><string>LeftToSolve Fleet</string>\n"
            "  <key>CFBundleIdentifier</key><string>com.lefttosolve.fleet</string>\n"
            f"  <key>CFBundleVersion</key><string>{ver_xml}</string>\n"
            f"  <key>CFBundleShortVersionString</key><string>{ver_xml}</string>\n"
            "  <key>CFBundleExecutable</key><string>LeftToSolve Fleet</string>\n"
            "  <key>CFBundlePackageType</key><string>APPL</string>\n"
            "  <key>LSMinimumSystemVersion</key><string>12.0</string>\n"
            "  <key>NSHighResolutionCapable</key><true/>\n"
            "</dict>\n"
            "</plist>\n"
        )
        _write_text_lf(app_contents / "Info.plist", plist)
        app_exec = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'MACOS_DIR="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
            'LTS_ROOT="$(cd -P "$MACOS_DIR/../../.." && pwd)"\n'
            'case "${1:-}" in\n'
            '  -psn_*) shift ;;\n'
            'esac\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            'export PATH="$LTS_ROOT/bin:$MACOS_DIR/../Resources/runtime/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.elan/bin:$PATH"\n'
            'LOG_DIR="$HOME/Library/Logs/LeftToSolveFleet"\n'
            'mkdir -p "$LOG_DIR" 2>/dev/null || true\n'
            'if [ -d "$LOG_DIR" ] && [ -w "$LOG_DIR" ]; then\n'
            '  LOG_FILE="$LOG_DIR/gui.log"\n'
            'else\n'
            '  LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/lefttosolve-fleet-gui.XXXXXX.log" 2>/dev/null || printf \'/dev/null\')"\n'
            'fi\n'
            'CHILD_PID=""\n'
            'cleanup_signal() {\n'
            '  if [ -n "$CHILD_PID" ]; then\n'
            '    kill -TERM "$CHILD_PID" 2>/dev/null || true\n'
            '    wait "$CHILD_PID" 2>/dev/null || true\n'
            '  fi\n'
            '  exit 0\n'
            '}\n'
            "trap 'cleanup_signal' TERM INT HUP\n"
            "set +e\n"
            '"$MACOS_DIR/../Resources/runtime/bin/python3" -I -X utf8 -m lts_fleet ui --default-workspace "$HOME/lefttosolve-fleet" "$@" 2>"$LOG_FILE" &\n'
            'CHILD_PID=$!\n'
            'wait "$CHILD_PID"\n'
            'RC=$?\n'
            "set -e\n"
            'if [ "$RC" -ne 0 ]; then\n'
            '  cat "$LOG_FILE" >&2 || true\n'
            '  if [ -z "${LTS_NO_GUI_DIALOG:-}" ] && command -v osascript >/dev/null 2>&1; then\n'
            '    osascript - "$RC" "$LOG_FILE" <<\'APPLESCRIPT\' >/dev/null 2>&1 || true\n'
            'on run argv\n'
            '  display alert ("LeftToSolve Fleet failed to start (exit " & item 1 of argv & ")") message ("See startup log: " & item 2 of argv) as critical\n'
            'end run\n'
            'APPLESCRIPT\n'
            '  fi\n'
            'fi\n'
            'exit "$RC"\n'
        )
        _write_text_lf(app_contents / "MacOS" / "LeftToSolve Fleet", app_exec, executable=True)
        exec_rels.append("LeftToSolve Fleet.app/Contents/MacOS/LeftToSolve Fleet")

        cmd_launcher = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            f'export PATH="$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.elan/bin:$PATH"\n'
            f'exec "$LTS_ROOT/{mac_runtime_rel}/bin/python3" -I -X utf8 -m lts_fleet ui --default-workspace "$HOME/lefttosolve-fleet" "$@"\n'
        )
        _write_text_lf(bundle_dir / "LeftToSolve Fleet.command", cmd_launcher, executable=True)
        exec_rels.append("LeftToSolve Fleet.command")

        readme = (
            f"LeftToSolve Fleet v{version} — Portable macOS Bundle ({target})\n"
            "==============================================================\n\n"
            "Includes a self-contained Python 3.12 runtime embedded inside `LeftToSolve Fleet.app`\n"
            "(no separate Python install needed).\n\n"
            "1. First-Launch Quarantine Removal (Required for Unsigned macOS Downloads):\n"
            "   Unsigned browser downloads carry macOS quarantine flags on the embedded Python\n"
            "   runtime and shared libraries, so Right-click -> Open alone is not sufficient.\n"
            "   Before opening for the first time, run in Terminal inside this folder:\n"
            "     xattr -dr com.apple.quarantine .\n\n"
            "2. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
            "   Open `LeftToSolve Fleet.app` or `LeftToSolve Fleet.command`.\n"
            "   `LeftToSolve Fleet.app` is fully self-contained and works if dragged to `/Applications`.\n\n"
            "3. Put `lts-fleet` on PATH so your AI agents can invoke CLI commands:\n"
            '   export PATH="<path-to-this-folder>/bin:$PATH"\n\n'
            "4. Required host prerequisites on macOS:\n"
            "   `brew install git gh coreutils` (coreutils provides `gtimeout` required by oma.sh),\n"
            "   `gh auth login`, and Lean 4 via https://elan.lean-lang.org.\n"
        )
        _write_text_lf(bundle_dir / "README-PORTABLE.txt", readme)
        return exec_rels

    # Linux POSIX CLI wrappers (`bin/lts-fleet` and `bin/lts-fleet-gui`)
    cli_sh = (
        "#!/bin/sh\n"
        "set -eu\n"
        + _POSIX_SYMLINK_RESOLVE
        + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
        "unset PYTHONHOME PYTHONPATH\n"
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:$PATH"\n'
        'exec "$LTS_ROOT/runtime/bin/python3" -I -X utf8 -m lts_fleet "$@"\n'
    )
    gui_cli_sh = (
        "#!/bin/sh\n"
        "set -eu\n"
        + _POSIX_SYMLINK_RESOLVE
        + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
        "unset PYTHONHOME PYTHONPATH\n"
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:$PATH"\n'
        'exec "$LTS_ROOT/runtime/bin/python3" -I -X utf8 -m lts_fleet ui "$@"\n'
    )
    _write_text_lf(bin_dir / "lts-fleet", cli_sh, executable=True)
    _write_text_lf(bin_dir / "lts-fleet-gui", gui_cli_sh, executable=True)
    exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

    gui_launcher = (
        "#!/bin/sh\n"
        "set -eu\n"
        + _POSIX_SYMLINK_RESOLVE
        + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
        "unset PYTHONHOME PYTHONPATH\n"
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:$HOME/.elan/bin:$PATH"\n'
        'LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/lefttosolve-fleet"\n'
        'mkdir -p "$LOG_DIR" 2>/dev/null || true\n'
        'if [ -d "$LOG_DIR" ] && [ -w "$LOG_DIR" ]; then\n'
        '  LOG_FILE="$LOG_DIR/gui.log"\n'
        'else\n'
        '  LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/lefttosolve-fleet-gui.XXXXXX.log" 2>/dev/null || printf \'/dev/null\')"\n'
        'fi\n'
        'CHILD_PID=""\n'
        'cleanup_signal() {\n'
        '  if [ -n "$CHILD_PID" ]; then\n'
        '    kill -TERM "$CHILD_PID" 2>/dev/null || true\n'
        '    wait "$CHILD_PID" 2>/dev/null || true\n'
        '  fi\n'
        '  exit 0\n'
        '}\n'
        "trap 'cleanup_signal' TERM INT HUP\n"
        "set +e\n"
        '"$LTS_ROOT/runtime/bin/python3" -I -X utf8 -m lts_fleet ui --default-workspace "$HOME/lefttosolve-fleet" "$@" 2>"$LOG_FILE" &\n'
        'CHILD_PID=$!\n'
        'wait "$CHILD_PID"\n'
        'RC=$?\n'
        "set -e\n"
        'if [ "$RC" -ne 0 ]; then\n'
        '  cat "$LOG_FILE" >&2 || true\n'
        '  if [ -z "${LTS_NO_GUI_DIALOG:-}" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then\n'
        '    if command -v notify-send >/dev/null 2>&1; then\n'
        '      notify-send -u critical "LeftToSolve Fleet failed to start (exit $RC)" "See startup log: $LOG_FILE" >/dev/null 2>&1 || true\n'
        '    elif command -v zenity >/dev/null 2>&1; then\n'
        '      zenity --error --title="LeftToSolve Fleet" --text="LeftToSolve Fleet failed to start (exit $RC). See log: $LOG_FILE" >/dev/null 2>&1 || true\n'
        '    fi\n'
        '  fi\n'
        'fi\n'
        'exit "$RC"\n'
    )
    _write_text_lf(bundle_dir / "lefttosolve-fleet-gui", gui_launcher, executable=True)
    exec_rels.append("lefttosolve-fleet-gui")

    desktop_installer = (
        "#!/bin/sh\n"
        "set -eu\n"
        + _POSIX_SYMLINK_RESOLVE
        + 'LTS_ROOT="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
        'mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"\n'
        'ln -sf "$LTS_ROOT/bin/lts-fleet" "$HOME/.local/bin/lts-fleet"\n'
        'ln -sf "$LTS_ROOT/bin/lts-fleet-gui" "$HOME/.local/bin/lts-fleet-gui"\n'
        'EXEC_PATH="$(printf \'%s\' "$LTS_ROOT/lefttosolve-fleet-gui" | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g; s/`/\\\\`/g; s/\\$/\\\\$/g; s/%/%%/g\')"\n'
        'cat > "$HOME/.local/share/applications/lefttosolve-fleet.desktop" <<EOF\n'
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=LeftToSolve Fleet\n"
        "Comment=Self-improving, self-tuning Lean 4 solver-fleet orchestration engine\n"
        'Exec="$EXEC_PATH"\n'
        "Terminal=false\n"
        "Categories=Development;Science;\n"
        "EOF\n"
        'echo "Installed ~/.local/bin/lts-fleet, ~/.local/bin/lts-fleet-gui, and desktop launcher."\n'
    )
    _write_text_lf(bundle_dir / "install-desktop-entry.sh", desktop_installer, executable=True)
    exec_rels.append("install-desktop-entry.sh")

    readme = (
        f"LeftToSolve Fleet v{version} — Portable Linux Bundle ({target})\n"
        "==============================================================\n\n"
        "Includes a self-contained Python 3.12 runtime (no separate Python install needed).\n\n"
        "1. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
        "   ./lefttosolve-fleet-gui\n\n"
        "2. Optional: register ~/.local/bin/lts-fleet and a desktop menu entry:\n"
        "   ./install-desktop-entry.sh\n\n"
        "3. Required host prerequisites: git, gh (`gh auth login`), curl, openssh-client,\n"
        "   and Lean 4 via https://elan.lean-lang.org.\n"
    )
    _write_text_lf(bundle_dir / "README-PORTABLE.txt", readme)
    return exec_rels


def _validate_symlink_inside_bundle(link_path: Path, link_target: str, bundle_root_resolved: Path) -> None:
    """Verify a symlink target is relative and resolves strictly inside `bundle_root_resolved`."""
    if not link_target or "\x00" in link_target or "\\" in link_target or link_target.startswith("/"):
        raise ValueError(f"Refusing non-relative or unsafe symlink {link_path} -> {link_target!r}")
    lp = PurePosixPath(link_target)
    if lp.is_absolute() or lp.drive or lp.root or any(":" in seg for seg in lp.parts):
        raise ValueError(f"Refusing absolute/drive symlink {link_path} -> {link_target!r}")
    link_parent_resolved = link_path.parent.resolve()
    rel_parent = link_parent_resolved.relative_to(bundle_root_resolved)
    norm_rel = os.path.normpath((rel_parent / Path(*lp.parts)).as_posix()).replace("\\", "/")
    if norm_rel == ".." or norm_rel.startswith("../"):
        raise ValueError(f"Symlink escapes bundle root: {link_path} -> {link_target!r}")
    resolved_target = (link_parent_resolved / Path(*lp.parts)).resolve()
    if not resolved_target.is_relative_to(bundle_root_resolved):
        raise ValueError(f"Symlink target resolves outside bundle root: {link_path} -> {link_target!r}")


def _validate_hardlink_inside_bundle(link_rel: str, link_target: str, root_name: str, bundle_dir: Path) -> None:
    """Verify a tar hardlink target is relative and resolves strictly inside `bundle_dir`."""
    if not link_target or "\x00" in link_target or "\\" in link_target or link_target.startswith("/"):
        raise ValueError(f"Refusing unsafe hardlink {link_rel} -> {link_target!r}")
    lp = PurePosixPath(link_target)
    if lp.is_absolute() or lp.drive or lp.root or ".." in lp.parts or any(":" in seg for seg in lp.parts):
        raise ValueError(f"Refusing escaping hardlink {link_rel} -> {link_target!r}")
    if not lp.parts or lp.parts[0] != root_name:
        raise ValueError(f"Hardlink target escapes bundle root {root_name!r}: {link_rel} -> {link_target!r}")
    bundle_root_resolved = bundle_dir.resolve()
    resolved_target = (bundle_dir.parent / Path(*lp.parts)).resolve()
    if not resolved_target.is_relative_to(bundle_root_resolved):
        raise ValueError(f"Hardlink target resolves outside bundle root: {link_rel} -> {link_target!r}")


def _archive_bundle(bundle_dir: Path, out_dir: Path, target: str, exec_rels: list[str]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    root_name = bundle_dir.name
    bundle_root_resolved = bundle_dir.resolve()
    exec_set = {rel.replace("\\", "/") for rel in exec_rels}
    runtime_rel = _runtime_rel_dir(target)
    runtime_bin_prefix = f"{runtime_rel}/bin/"

    if target.startswith("windows"):
        archive = out_dir / f"{root_name}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for fp in sorted(bundle_dir.rglob("*")):
                st = os.lstat(fp)
                mode = st.st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
                    raise ValueError(f"Refusing to archive special file entry: {fp}")
                if stat.S_ISLNK(mode):
                    _validate_symlink_inside_bundle(fp, os.readlink(fp), bundle_root_resolved)
                if stat.S_ISDIR(mode):
                    continue
                if not fp.resolve().is_relative_to(bundle_root_resolved):
                    raise ValueError(f"Refusing to archive file resolving outside bundle root: {fp}")
                rel = fp.relative_to(bundle_dir).as_posix()
                zf.write(fp, arcname=f"{root_name}/{rel}")
        return archive

    archive = out_dir / f"{root_name}.tar.gz"
    archived_rels: set[str] = set()
    with tarfile.open(archive, "w:gz") as tf:
        for fp in sorted(bundle_dir.rglob("*")):
            st = os.lstat(fp)
            mode = st.st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
                raise ValueError(f"Refusing to archive special file entry: {fp}")
            rel = fp.relative_to(bundle_dir).as_posix()
            if stat.S_ISLNK(mode):
                _validate_symlink_inside_bundle(fp, os.readlink(fp), bundle_root_resolved)
            arcname = f"{root_name}/{rel}"
            tinfo = tf.gettarinfo(str(fp), arcname=arcname)
            if not (tinfo.isreg() or tinfo.isdir() or tinfo.issym() or tinfo.islnk()):
                raise ValueError(f"Refusing to archive unsupported tar entry type for {rel!r}: {tinfo.type!r}")
            if tinfo.issym():
                _validate_symlink_inside_bundle(fp, tinfo.linkname, bundle_root_resolved)
            elif tinfo.islnk():
                _validate_hardlink_inside_bundle(rel, tinfo.linkname, root_name, bundle_dir)
            if rel in exec_set or (rel.startswith(runtime_bin_prefix) and not fp.is_symlink() and fp.is_file()):
                tinfo.mode = 0o755
            if tinfo.isreg():
                with fp.open("rb") as fh:
                    tf.addfile(tinfo, fh)
            else:
                tf.addfile(tinfo)
            archived_rels.add(rel)

        # Cross-build fallback (e.g. non-privileged Windows host building a POSIX bundle from python3.12-only tree)
        py3_rel = f"{runtime_rel}/bin/python3"
        py312_rel = f"{runtime_rel}/bin/python3.12"
        if py312_rel in archived_rels and py3_rel not in archived_rels:
            sym_info = tarfile.TarInfo(name=f"{root_name}/{py3_rel}")
            sym_info.type = tarfile.SYMTYPE
            sym_info.linkname = "python3.12"
            sym_info.mode = 0o777
            tf.addfile(sym_info)
    return archive


def build_bundle(
    *,
    target: str,
    wheel_path: Path,
    python_dir: Path,
    out_dir: Path,
    version: str | None = None,
) -> Path:
    if target not in VALID_TARGETS:
        raise ValueError(f"Unknown target {target!r}; expected one of {', '.join(VALID_TARGETS)}")
    if not wheel_path.is_file():
        raise FileNotFoundError(f"Wheel file not found: {wheel_path}")

    ver = version or read_package_version()
    _validate_wheel_version(wheel_path, ver)
    py_root = _resolve_python_root(python_dir, target)
    bundle_name = f"lefttosolve-fleet-v{ver}-{target}"

    with tempfile.TemporaryDirectory() as td:
        bundle_dir = Path(td).resolve() / bundle_name
        runtime_dir = bundle_dir / Path(_runtime_rel_dir(target))
        _copy_runtime_tree(py_root, runtime_dir, target)
        install_pure_wheel_into_runtime(wheel_path, runtime_dir, target)
        exec_rels = _write_portable_launchers(bundle_dir, target, ver)
        lic = REPO_ROOT / "LICENSE"
        if lic.is_file():
            shutil.copy2(lic, bundle_dir / "LICENSE")
        return _archive_bundle(bundle_dir, out_dir, target, exec_rels)


def _validate_tar_members(tf: tarfile.TarFile, dest_dir: Path) -> None:
    """Explicitly validate every tar member before extraction (protects Python <3.12 alongside PEP 706 filter='tar')."""
    dest_resolved = dest_dir.resolve()
    for m in tf.getmembers():
        name = m.name
        if not name or "\x00" in name or "\\" in name or name.startswith("/"):
            raise ValueError(f"Unsafe tar member path: {name!r}")
        pp = PurePosixPath(name)
        if pp.is_absolute() or pp.drive or pp.root or ".." in pp.parts or any(":" in seg for seg in pp.parts):
            raise ValueError(f"Unsafe tar member path: {name!r}")
        if not (m.isreg() or m.isdir() or m.issym() or m.islnk()):
            raise ValueError(f"Unsupported special tar member: {name!r}")
        member_path = dest_resolved / Path(*pp.parts)
        if not member_path.resolve().is_relative_to(dest_resolved):
            raise ValueError(f"Tar member escapes extraction directory: {name!r}")
        if m.issym():
            linkname = m.linkname
            if not linkname or "\x00" in linkname or "\\" in linkname or linkname.startswith("/"):
                raise ValueError(f"Unsafe tar symlink target for {name!r}: {linkname!r}")
            lp = PurePosixPath(linkname)
            if lp.is_absolute() or lp.drive or lp.root or any(":" in seg for seg in lp.parts):
                raise ValueError(f"Absolute/drive tar symlink target for {name!r}: {linkname!r}")
            target_resolved = (member_path.parent / Path(*lp.parts)).resolve()
            if not target_resolved.is_relative_to(dest_resolved):
                raise ValueError(f"Tar symlink target escapes extraction directory: {name!r} -> {linkname!r}")
        elif m.islnk():
            linkname = m.linkname
            if not linkname or "\x00" in linkname or "\\" in linkname or linkname.startswith("/"):
                raise ValueError(f"Unsafe tar hardlink target for {name!r}: {linkname!r}")
            lp = PurePosixPath(linkname)
            if lp.is_absolute() or lp.drive or lp.root or ".." in lp.parts or any(":" in seg for seg in lp.parts):
                raise ValueError(f"Unsafe tar hardlink target for {name!r}: {linkname!r}")
            target_resolved = (dest_dir / Path(*lp.parts)).resolve()
            if not target_resolved.is_relative_to(dest_resolved):
                raise ValueError(f"Tar hardlink target escapes extraction directory: {name!r} -> {linkname!r}")


def _safe_extract_archive(archive_path: Path, extract_dir: Path) -> None:
    """Safely extract a `.zip` or `.tar.gz` bundle into `extract_dir`."""
    extract_resolved = extract_dir.resolve()
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                parts = _validate_wheel_member_parts(info.filename)
                if not (extract_dir / Path(*parts)).resolve().is_relative_to(extract_resolved):
                    raise ValueError(f"Zip member escapes extraction directory: {info.filename!r}")
            zf.extractall(extract_dir)
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            _validate_tar_members(tf, extract_dir)
            try:
                tf.extractall(extract_dir, filter="tar")
            except TypeError:
                tf.extractall(extract_dir)


def _read_gui_local_url(proc: subprocess.Popen[str], timeout_sec: float = 20.0) -> tuple[str, list[str], threading.Thread]:
    """Read GUI startup stdout on a background thread + queue so stalls never block past `timeout_sec`."""
    assert proc.stdout is not None
    q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        assert proc.stdout is not None
        try:
            for line in iter(proc.stdout.readline, ""):
                q.put(line)
        except Exception:
            pass
        finally:
            q.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    deadline = time.monotonic() + timeout_sec
    collected: list[str] = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "", collected, reader_thread
        try:
            item = q.get(timeout=min(remaining, 0.25))
        except queue.Empty:
            if proc.poll() is not None:
                while True:
                    try:
                        extra = q.get_nowait()
                    except queue.Empty:
                        break
                    if extra is None:
                        return "", collected, reader_thread
                    collected.append(extra.strip())
                    m = re.search(r"Local URL:\s+(http://\S+)", extra)
                    if m:
                        return m.group(1), collected, reader_thread
                return "", collected, reader_thread
            continue
        if item is None:
            return "", collected, reader_thread
        collected.append(item.strip())
        m = re.search(r"Local URL:\s+(http://\S+)", item)
        if m:
            return m.group(1), collected, reader_thread


def _build_host_python_mask_env(base_env: dict[str, str], mask_bin: Path, *, is_win: bool) -> dict[str, str]:
    """Prepend a failing `python3`/`python` stub dir onto PATH to ensure embedded Python 3.12 is resolved."""
    mask_bin.mkdir(parents=True, exist_ok=True)
    if is_win:
        _write_text_lf(
            mask_bin / "python3",
            '#!/usr/bin/env bash\necho "HOST PYTHON3 MASKED" >&2\nexit 1\n',
            executable=True,
        )
        _write_text_crlf(mask_bin / "python3.cmd", "@echo off\necho HOST PYTHON3 MASKED 1>&2\nexit /b 1\n")
        _write_text_lf(
            mask_bin / "python",
            '#!/usr/bin/env bash\necho "HOST PYTHON MASKED" >&2\nexit 1\n',
            executable=True,
        )
    else:
        for name in ("python3", "python"):
            _write_text_lf(
                mask_bin / name,
                '#!/bin/sh\necho "HOST PYTHON MASKED" >&2\nexit 1\n',
                executable=True,
            )
    masked = dict(base_env)
    old_path = masked.get("PATH", "")
    masked["PATH"] = f"{mask_bin}{os.pathsep}{old_path}" if old_path else str(mask_bin)
    return masked


def smoke_test_bundle(archive_path: Path, target: str, expected_version: str) -> None:
    """Extract bundle to a fresh directory and verify isolation, launchers, init, doctor, and live GUI HTTP API."""
    is_win = target.startswith("windows")
    with tempfile.TemporaryDirectory() as td:
        td_root = Path(td).resolve()
        # Use spaces and parentheses in extraction path to catch shell/cmd quoting & paren bugs
        extract_dir = td_root / "extracted (1) space"
        ws = td_root / "workspace"
        extract_dir.mkdir()
        ws.mkdir()

        _safe_extract_archive(archive_path, extract_dir)

        roots = [p for p in extract_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise AssertionError(f"Expected 1 top-level bundle directory, found {roots}")
        bundle_root = roots[0]

        cli = bundle_root / "bin" / ("lts-fleet.cmd" if is_win else "lts-fleet")
        gui_cli = bundle_root / "bin" / ("lts-fleet-gui.cmd" if is_win else "lts-fleet-gui")
        if not cli.is_file():
            raise AssertionError(f"Missing CLI launcher: {cli}")
        if not gui_cli.is_file():
            raise AssertionError(f"Missing GUI CLI launcher: {gui_cli}")

        # Plant a decoy lts_fleet package in CWD and poisoned PYTHONHOME/PYTHONPATH to verify -I isolation
        decoy_pkg = ws / "lts_fleet"
        decoy_pkg.mkdir(parents=True, exist_ok=True)
        (decoy_pkg / "__init__.py").write_text(
            'raise RuntimeError("DECOY lts_fleet imported from CWD!")\n',
            encoding="utf-8",
        )
        poison_dir = Path(td) / "poison_pythonpath"
        poison_pkg = poison_dir / "lts_fleet"
        poison_pkg.mkdir(parents=True, exist_ok=True)
        (poison_pkg / "__init__.py").write_text(
            'raise RuntimeError("POISON lts_fleet imported from PYTHONPATH!")\n',
            encoding="utf-8",
        )

        poison_env = os.environ.copy()
        for k in ("LTS_FLEET_CONFIG", "OMA_GITHUB_HANDLE", "LTS_AGGRESSIVENESS"):
            poison_env.pop(k, None)
        poison_env["PYTHONHOME"] = str(Path(td) / "nonexistent_pythonhome")
        poison_env["PYTHONPATH"] = str(poison_dir)
        poison_env["LTS_NO_PAUSE"] = "1"
        poison_env["LTS_NO_GUI_DIALOG"] = "1"

        # 0. Verify embedded lts_fleet resolves strictly inside extract_dir under poisoned env
        runtime_root = bundle_root / Path(_runtime_rel_dir(target))
        py_exe = (runtime_root / "python.exe") if is_win else (runtime_root / "bin" / "python3")
        if not py_exe.exists():
            raise AssertionError(f"Missing embedded Python executable: {py_exe}")
        pkg_file = subprocess.check_output(
            [str(py_exe), "-I", "-X", "utf8", "-c", "import lts_fleet; print(lts_fleet.__file__)"],
            cwd=str(ws),
            env=poison_env,
            text=True,
            timeout=30,
        ).strip()
        if not Path(pkg_file).resolve().is_relative_to(extract_dir.resolve()):
            raise AssertionError(f"Embedded Python imported lts_fleet outside bundle: {pkg_file!r}")

        # 1. Verify bin/lts-fleet --version and bin/lts-fleet-gui --version
        ver_out = subprocess.check_output(
            [str(cli), "--version"],
            cwd=str(ws),
            env=poison_env,
            text=True,
            timeout=30,
        ).strip()
        if ver_out != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"Unexpected bin/lts-fleet --version output: {ver_out!r}")

        gui_ver_out = subprocess.check_output(
            [str(gui_cli), "--version"],
            cwd=str(ws),
            env=poison_env,
            text=True,
            timeout=30,
        ).strip()
        if gui_ver_out != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"Unexpected bin/lts-fleet-gui --version output: {gui_ver_out!r}")

        # 1b. OS-specific launcher & symlink tests
        if is_win:
            for bash_shim in (bundle_root / "bin" / "lts-fleet", bundle_root / "bin" / "lts-fleet-gui"):
                if not bash_shim.is_file():
                    raise AssertionError(f"Missing Windows Git Bash shim: {bash_shim}")
            win_gui_cmd = bundle_root / "LeftToSolve Fleet.cmd"
            if not win_gui_cmd.is_file():
                raise AssertionError(f"Missing Windows GUI launcher: {win_gui_cmd}")
            cmd_env = dict(poison_env)
            cmd_env["PATH"] = f'"C:\\NonExistent\\A&B\\bin";{cmd_env.get("PATH", "")}'
            win_cmd_ver = subprocess.check_output(
                [str(win_gui_cmd), "--version"],
                cwd=str(ws),
                env=cmd_env,
                text=True,
                timeout=30,
            ).strip()
            if win_cmd_ver != f"lefttosolve-fleet {expected_version}":
                raise AssertionError(f"LeftToSolve Fleet.cmd failed under spaced/paren path + quoted & PATH: {win_cmd_ver!r}")
        else:
            # Symlinked CLI outside the bundle must dereference $0 cleanly
            ext_bin = Path(td) / "external_bin"
            ext_bin.mkdir()
            sym_cli = ext_bin / "lts-fleet-link"
            sym_cli.symlink_to(cli)
            sym_out = subprocess.check_output(
                [str(sym_cli), "--version"],
                cwd=str(ws),
                env=poison_env,
                text=True,
                timeout=30,
            ).strip()
            if sym_out != f"lefttosolve-fleet {expected_version}":
                raise AssertionError(f"Symlinked CLI outside bundle failed: {sym_out!r}")

            if target.startswith("linux"):
                temp_home = Path(td) / "temp_home"
                temp_home.mkdir()
                desk_env = dict(poison_env)
                desk_env["HOME"] = str(temp_home)
                installer = bundle_root / "install-desktop-entry.sh"
                if not installer.is_file():
                    raise AssertionError(f"Missing Linux desktop installer: {installer}")
                subprocess.run([str(installer)], cwd=str(ws), env=desk_env, check=True, timeout=30)
                installed_cli = temp_home / ".local" / "bin" / "lts-fleet"
                if not installed_cli.is_symlink():
                    raise AssertionError(f"install-desktop-entry.sh did not create {installed_cli}")
                inst_out = subprocess.check_output(
                    [str(installed_cli), "--version"],
                    cwd=str(ws),
                    env=desk_env,
                    text=True,
                    timeout=30,
                ).strip()
                if inst_out != f"lefttosolve-fleet {expected_version}":
                    raise AssertionError(f"Installed ~/.local/bin/lts-fleet failed: {inst_out!r}")
                desktop_entry = temp_home / ".local" / "share" / "applications" / "lefttosolve-fleet.desktop"
                if not desktop_entry.is_file():
                    raise AssertionError(f"Missing desktop entry file: {desktop_entry}")
                lin_gui = bundle_root / "lefttosolve-fleet-gui"
                lin_gui_ver = subprocess.check_output(
                    [str(lin_gui), "--version"],
                    cwd=str(ws),
                    env=desk_env,
                    text=True,
                    timeout=30,
                ).strip()
                if lin_gui_ver != f"lefttosolve-fleet {expected_version}":
                    raise AssertionError(f"lefttosolve-fleet-gui --version failed: {lin_gui_ver!r}")
            elif target.startswith("macos"):
                # Copy LeftToSolve Fleet.app alone to verify self-contained runtime (App Translocation / /Applications)
                app_src = bundle_root / "LeftToSolve Fleet.app"
                if not app_src.is_dir():
                    raise AssertionError(f"Missing macOS .app bundle: {app_src}")
                iso_apps = Path(td) / "isolated_apps"
                iso_apps.mkdir()
                iso_app = iso_apps / "LeftToSolve Fleet.app"
                shutil.copytree(app_src, iso_app, symlinks=True)
                iso_exec = iso_app / "Contents" / "MacOS" / "LeftToSolve Fleet"
                app_ver = subprocess.check_output(
                    [str(iso_exec), "-psn_0_12345", "--version"],
                    cwd=str(ws),
                    env=poison_env,
                    text=True,
                    timeout=30,
                ).strip()
                if app_ver != f"lefttosolve-fleet {expected_version}":
                    raise AssertionError(f"Isolated LeftToSolve Fleet.app failed (-psn_* + --version): {app_ver!r}")
                cmd_launcher = bundle_root / "LeftToSolve Fleet.command"
                cmd_ver = subprocess.check_output(
                    [str(cmd_launcher), "--version"],
                    cwd=str(ws),
                    env=poison_env,
                    text=True,
                    timeout=30,
                ).strip()
                if cmd_ver != f"lefttosolve-fleet {expected_version}":
                    raise AssertionError(f"LeftToSolve Fleet.command --version failed: {cmd_ver!r}")

        # 2. Verify resources --compare
        subprocess.run([str(cli), "resources", "--compare"], cwd=str(ws), env=poison_env, check=True, timeout=30)

        # 3. Verify init --non-interactive --skip-clone + materialized docs, prompts, and extras
        cfg_p = ws / "fleet.config.json"
        subprocess.run(
            [
                str(cli),
                "--config",
                str(cfg_p),
                "init",
                "--non-interactive",
                "--skip-clone",
                "--handle",
                "smokeuser",
                "--workers",
                "4",
                "--submitters",
                "1",
            ],
            cwd=str(ws),
            env=poison_env,
            check=True,
            timeout=30,
        )
        cfg_data = json.loads(cfg_p.read_text(encoding="utf-8"))
        if (
            cfg_data.get("schema_version") != 2
            or not isinstance(cfg_data.get("pools"), list)
            or not cfg_data["pools"]
            or not isinstance(cfg_data.get("submission"), dict)
            or cfg_data["submission"].get("submitters") != 1
        ):
            raise AssertionError(f"Unexpected v0.4.0 config schema from init: {cfg_data!r}")

        for req_p in (
            ws / "prompts" / "ready" / "overseer.md",
            ws / "prompts" / "ready" / "overseer-antigravity.md",
            ws / "prompts" / "ready" / "solver-a.md",
            ws / "prompts" / "ready" / "solver-d.md",
            ws / "prompts" / "AGENT_INSTRUCTIONS.md",
            ws / "docs" / "GETTING_STARTED.md",
            ws / "docs" / "FLEET_SOP.md",
            ws / "docs" / "LEAN4_PATTERNS.md",
            ws / "extras" / "windows" / "local_orphan_guard.ps1",
        ):
            if not req_p.is_file():
                raise AssertionError(f"Expected initialized file missing: {req_p}")

        # 3b. Verify `doctor` with host Python masked from PATH uses embedded Python 3.12 in bash_runtime
        mask_env = _build_host_python_mask_env(poison_env, Path(td) / "mask_python_bin", is_win=is_win)
        doc_res = subprocess.run(
            [str(cli), "--config", str(cfg_p), "doctor"],
            cwd=str(ws),
            env=mask_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        doc_out = doc_res.stdout or ""
        if "=== LeftToSolve Fleet Doctor ===" not in doc_out or "Doctor summary:" not in doc_out:
            raise AssertionError(f"doctor failed to run cleanly: rc={doc_res.returncode} stdout={doc_out!r} stderr={doc_res.stderr!r}")
        if not any("[OK]" in ln and "Python 3." in ln for ln in doc_out.splitlines()):
            raise AssertionError(f"doctor did not report embedded Python 3.x:\n{doc_out}")
        if any("[OK]" in ln and "bash:" in ln for ln in doc_out.splitlines()):
            err_py_lines = [
                ln for ln in doc_out.splitlines()
                if "[ERR]" in ln and "python3" in ln.lower()
            ]
            if err_py_lines:
                raise AssertionError(f"doctor bash_runtime failed python3 check with host Python masked:\n{doc_out}")
            has_timeout = is_win or bool(
                shutil.which("timeout")
                or shutil.which("gtimeout")
                or Path("/opt/homebrew/bin/gtimeout").is_file()
                or Path("/usr/local/bin/gtimeout").is_file()
            )
            if has_timeout and not any("[OK]" in ln and "python3" in ln.lower() and "bash" in ln.lower() for ln in doc_out.splitlines()):
                raise AssertionError(f"Expected doctor bash_runtime OK line using embedded python3:\n{doc_out}")
            # Directly verify bash resolves embedded Python 3.12 under resolve_oma_env with host Python masked
            bash_probe = subprocess.check_output(
                [
                    str(py_exe),
                    "-I",
                    "-X",
                    "utf8",
                    "-c",
                    (
                        "import subprocess, sys; "
                        "from lts_fleet.config import FleetConfig; "
                        "cfg = FleetConfig.load(explicit_path=sys.argv[1]); "
                        "b = cfg.resolve_bash(); "
                        "assert b, 'bash missing'; "
                        "env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=b); "
                        "out = subprocess.check_output("
                        "[b, '-c', 'python3 -c \"import sys; assert sys.version_info >= (3, 10); print(sys.executable)\"'], "
                        "env=env, text=True, timeout=15).strip(); "
                        "print(out)"
                    ),
                    str(cfg_p),
                ],
                cwd=str(ws),
                env=mask_env,
                text=True,
                timeout=30,
            ).strip()
            if not bash_probe or not Path(bash_probe).resolve().is_relative_to(extract_dir.resolve()):
                raise AssertionError(
                    f"bash python3 under resolve_oma_env did not resolve inside bundle: {bash_probe!r}"
                )

        # 3c. Verify daemon status/down CLI plumbing (non-spawning; v0.4.0 includes refresher + 1 submitter + hygiene = 3)
        up_st = subprocess.run(
            [str(cli), "--config", str(cfg_p), "up", "--status", "--json"],
            cwd=str(ws),
            env=poison_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        up_data = json.loads(up_st.stdout or "{}")
        if (
            up_st.returncode != 1
            or up_data.get("expected_count") != 3
            or up_data.get("running_count") != 0
            or "daemons" not in up_data
        ):
            raise AssertionError(f"Unexpected `up --status --json` result: rc={up_st.returncode} out={up_st.stdout!r}")
        subprocess.run(
            [str(cli), "--config", str(cfg_p), "down"],
            cwd=str(ws),
            env=poison_env,
            check=True,
            timeout=30,
        )

        # 3d. Verify `overseer check-config --json` and MCP stdio JSON-RPC (initialize + tools/list) probes
        chk_res = subprocess.run(
            [str(cli), "--config", str(cfg_p), "overseer", "check-config", "--json"],
            cwd=str(ws),
            env=poison_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
        )
        chk_data = json.loads(chk_res.stdout or "{}")
        if not chk_data.get("ok") or chk_data.get("schema_version") != 2 or chk_data.get("errors"):
            raise AssertionError(f"Unexpected `overseer check-config --json` result: {chk_data!r}")

        mcp_input = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "bundle-smoke", "version": "1.0"},
                    },
                }
            )
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        mcp_res = subprocess.run(
            [str(cli), "--config", str(cfg_p), "mcp"],
            cwd=str(ws),
            env=poison_env,
            input=mcp_input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
        )
        mcp_lines = [json.loads(ln) for ln in (mcp_res.stdout or "").splitlines() if ln.strip()]
        if len(mcp_lines) != 2:
            raise AssertionError(
                f"Expected 2 JSON-RPC responses from `mcp` stdio probe, got {len(mcp_lines)}: {mcp_res.stdout!r}"
            )
        init_resp, tools_resp = mcp_lines[0], mcp_lines[1]
        if (
            init_resp.get("id") != 1
            or init_resp.get("result", {}).get("serverInfo", {}).get("name") != "lefttosolve-fleet"
        ):
            raise AssertionError(f"Unexpected MCP initialize response: {init_resp!r}")
        mcp_tools = tools_resp.get("result", {}).get("tools", [])
        if tools_resp.get("id") != 2 or not isinstance(mcp_tools, list) or len(mcp_tools) != 23:
            raise AssertionError(
                f"Expected 23 MCP tools from tools/list, got {len(mcp_tools) if isinstance(mcp_tools, list) else tools_resp!r}"
            )

        # 4. Launch real GUI server from the extracted portable bundle & probe bootstrap exchange + HTTP endpoints
        proc = subprocess.Popen(
            [str(cli), "--config", str(cfg_p), "ui", "--no-browser", "--port", "0"],
            cwd=str(ws),
            env=poison_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        reader_thread: threading.Thread | None = None
        try:
            url, collected, reader_thread = _read_gui_local_url(proc, timeout_sec=20.0)
            if not url or "/#bootstrap=" not in url:
                raise AssertionError(
                    f"GUI server did not print Local URL with /#bootstrap=. Output: {collected}"
                )

            base, nonce = url.split("/#bootstrap=", 1)
            nonce = nonce.strip()
            if not nonce:
                raise AssertionError(f"Empty bootstrap nonce in Local URL: {url!r}")

            def _get_json(path: str, *, auth_token: str = "") -> dict[str, object]:
                req = urllib.request.Request(f"{base}{path}")
                if auth_token:
                    req.add_header("X-LTS-Token", auth_token)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if resp.status != 200:
                        raise AssertionError(f"GET {path} returned {resp.status}")
                    return json.loads(resp.read().decode("utf-8"))

            def _post_json(path: str, payload: dict[str, object], *, auth_token: str = "") -> dict[str, object]:
                body = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(f"{base}{path}", data=body, method="POST")
                req.add_header("Content-Type", "application/json")
                req.add_header("Origin", base)
                if auth_token:
                    req.add_header("X-LTS-Token", auth_token)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if resp.status != 200:
                        raise AssertionError(f"POST {path} returned {resp.status}")
                    return json.loads(resp.read().decode("utf-8"))

            # Redeem single-use bootstrap nonce for X-LTS-Token session token
            exch = _post_json("/api/auth/exchange", {"bootstrap_token": nonce})
            token = str(exch.get("token") or "").strip()
            if not token:
                raise AssertionError(f"POST /api/auth/exchange did not return session token: {exch}")

            # Verify HTML shell and static assets served cleanly from bundled wheel web/
            with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
                html = resp.read().decode("utf-8", errors="replace")
                if resp.status != 200 or "<html" not in html.lower() or "LeftToSolve Fleet" not in html:
                    raise AssertionError(f"GET / did not return expected HTML shell (status={resp.status}, len={len(html)})")

            for static_path, min_bytes in (
                ("/static/app.css", 200),
                ("/static/app.js", 1000),
                ("/static/favicon.svg", 50),
            ):
                with urllib.request.urlopen(f"{base}{static_path}", timeout=10) as resp:
                    data = resp.read()
                    if resp.status != 200 or len(data) < min_bytes:
                        raise AssertionError(
                            f"Bundled {static_path} missing or truncated (status={resp.status}, len={len(data)})"
                        )

            health = _get_json("/api/health")
            if not health.get("ok"):
                raise AssertionError(f"Unexpected /api/health payload: {health}")
            boot = _get_json("/api/bootstrap", auth_token=token)
            if boot.get("version") != expected_version:
                raise AssertionError(f"Unexpected /api/bootstrap version: {boot}")
            ov = _get_json("/api/overview", auth_token=token)
            if "audit" not in ov or "compile_gate" not in ov:
                raise AssertionError(f"Incomplete /api/overview payload: {list(ov.keys())}")
            pr = _get_json("/api/prompts", auth_token=token)
            if not isinstance(pr.get("overseer"), dict) or not pr["overseer"].get("required") or len(pr.get("solvers", [])) != 4:
                raise AssertionError(f"Unexpected /api/prompts payload: {list(pr.keys())}")

            # Verify authenticated mutating POST route works end-to-end
            spd = _post_json("/api/fleet/speed", {"aggressiveness": "quiet"}, auth_token=token)
            if not spd.get("ok") or not isinstance(spd.get("config"), dict) or spd["config"].get("aggressiveness") != "quiet":
                raise AssertionError(f"Unexpected POST /api/fleet/speed payload: {spd}")
        finally:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if reader_thread is not None:
                reader_thread.join(timeout=2.0)
            if proc.stdout is not None:
                proc.stdout.close()


def write_sha256sums(dist_dir: Path, output_file: Path | None = None) -> Path:
    """Write deterministic `SHA256SUMS.txt` for all release artifacts in `dist_dir`."""
    out = output_file or (dist_dir / "SHA256SUMS.txt")
    if not dist_dir.is_dir():
        raise RuntimeError(f"Artifact directory does not exist: {dist_dir}")
    out_resolved = out.resolve()
    lines: list[str] = []
    for fp in sorted(dist_dir.iterdir()):
        if not fp.is_file() or fp.name == out.name or fp.name.startswith(".") or fp.resolve() == out_resolved:
            continue
        h = hashlib.sha256()
        with fp.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {fp.name}")
    if not lines:
        raise RuntimeError(f"Refusing to write empty {out.name}: no release artifacts found in {dist_dir}")
    out.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build & smoke-test portable LeftToSolve Fleet release bundles.")
    p.add_argument("--target", choices=VALID_TARGETS, default="")
    p.add_argument("--wheel", default="", help="Path to built .whl file (auto-discovers in --out-dir if omitted)")
    p.add_argument("--python-dir", default="", help="Path to pre-installed relocatable CPython 3.12 directory")
    p.add_argument("--use-uv-python", action="store_true", help="Download relocatable CPython 3.12 via `uv python install`")
    p.add_argument("--uv-bin", default="", help="Explicit path to uv binary")
    p.add_argument("--python-spec", default="3.12", help="Python version passed to uv python install (default: 3.12)")
    p.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory for release artifacts")
    p.add_argument("--smoke-test", action="store_true", help="Extract & smoke-test the built archive (native host only)")
    p.add_argument("--checksums-only", action="store_true", help="Only generate SHA256SUMS.txt for --out-dir")
    args = p.parse_args(argv)

    out_dir = Path(args.out_dir).expanduser().resolve()
    if args.checksums_only:
        sums = write_sha256sums(out_dir)
        print(f"Wrote {sums}")
        return 0

    target = args.target or detect_host_target()
    if args.smoke_test:
        host_target = detect_host_target()
        if target != host_target:
            raise RuntimeError(
                f"--smoke-test requires native host target ({host_target}), cannot smoke-test {target!r} on this host."
            )

    version = read_package_version()

    if args.wheel:
        wheel_path = Path(args.wheel).expanduser().resolve()
    else:
        wheels = sorted(out_dir.glob(f"lefttosolve_fleet-{version}-*.whl"))
        if not wheels:
            raise FileNotFoundError(
                f"No lefttosolve_fleet-{version}-*.whl wheel found in {out_dir}. Pass --wheel or build wheel first."
            )
        wheel_path = wheels[-1]

    tmp_py_ctx = None
    try:
        if args.python_dir:
            py_dir = Path(args.python_dir).expanduser().resolve()
        elif args.use_uv_python:
            tmp_py_ctx = tempfile.TemporaryDirectory()
            py_dir = fetch_uv_python(
                Path(tmp_py_ctx.name),
                target=target,
                python_spec=args.python_spec,
                uv_bin=args.uv_bin,
            )
        else:
            raise ValueError("Provide either --python-dir <path> or --use-uv-python.")

        archive = build_bundle(
            target=target,
            wheel_path=wheel_path,
            python_dir=py_dir,
            out_dir=out_dir,
            version=version,
        )
    finally:
        if tmp_py_ctx is not None:
            tmp_py_ctx.cleanup()
            tmp_py_ctx = None

    size_mb = archive.stat().st_size / (1024 * 1024)
    print(f"Built {archive.name} ({size_mb:.2f} MiB)")

    if args.smoke_test:
        print(f"Running portable bundle smoke test for {target}...")
        smoke_test_bundle(archive, target, version)
        print(f"Smoke test PASSED for {archive.name}!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
