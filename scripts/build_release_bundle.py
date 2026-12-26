#!/usr/bin/env python3
"""Build and smoke-test relocatable per-OS LeftToSolve Fleet portable release bundles.

Produces self-contained archives embedding a real relocatable CPython 3.12 runtime
(`python-build-standalone`, via `--use-uv-python` or `--python-dir`), the pure-Python
`lefttosolve-fleet` wheel (including bundled `lts_fleet/web/` UI assets, prompts, and docs),
100% relocatable CLI shims (`bin/lts-fleet`), and OS-native GUI launchers:

  - windows-x64 : lefttosolve-fleet-v<ver>-windows-x64.zip
  - macos-arm64 : lefttosolve-fleet-v<ver>-macos-arm64.tar.gz (includes LeftToSolve Fleet.app)
  - macos-x64   : lefttosolve-fleet-v<ver>-macos-x64.tar.gz   (includes LeftToSolve Fleet.app)
  - linux-x64   : lefttosolve-fleet-v<ver>-linux-x64.tar.gz   (includes desktop entry helper)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_TARGETS = ("windows-x64", "macos-arm64", "macos-x64", "linux-x64")

# CPython stdlib subtrees safely stripped from embedded runtime to keep bundles compact (~20-25 MB)
_PRUNE_STDLIB_SUBDIRS = (
    "test",
    "idlelib",
    "turtledemo",
    "tkinter",
    "ensurepip",
    "lib2to3",
)


def read_package_version(repo_root: Path = REPO_ROOT) -> str:
    init_py = repo_root / "lts_fleet" / "__init__.py"
    txt = init_py.read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', txt, re.M)
    if not m:
        raise RuntimeError(f"Could not find __version__ in {init_py}")
    return m.group(1)


def detect_host_target() -> str:
    mach = platform.machine().lower()
    is_arm = mach in ("arm64", "aarch64")
    if sys.platform == "win32":
        return "windows-x64"
    if sys.platform == "darwin":
        return "macos-arm64" if is_arm else "macos-x64"
    if sys.platform.startswith("linux"):
        return "linux-x64"
    raise RuntimeError(f"Unsupported host platform for default target: {sys.platform} ({mach})")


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


def fetch_uv_python(install_dir: Path, *, python_spec: str = "3.12", uv_bin: str = "") -> Path:
    """Download a relocatable `python-build-standalone` CPython runtime via `uv python install`."""
    uv = uv_bin or shutil.which("uv") or shutil.which("uv.exe")
    if not uv:
        raise RuntimeError("`uv` not found on PATH. Install uv or pass --python-dir <path>.")
    install_dir.mkdir(parents=True, exist_ok=True)
    cmd = [uv, "python", "install", python_spec, "--install-dir", str(install_dir)]
    subprocess.run(cmd, check=True)
    return install_dir


def _copy_runtime_tree(src_root: Path, dst_root: Path, target: str) -> None:
    """Copy embedded Python runtime preserving POSIX symlinks and stripping bulky test/GUI stdlib dirs."""
    is_win = target.startswith("windows")
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(src_root, dst_root, symlinks=not is_win)

    # Prune CPython's own test suite & unused stdlib extras to keep downloads fast
    lib_candidates: list[Path] = []
    if is_win:
        lib_candidates.append(dst_root / "Lib")
    else:
        lib_dir = dst_root / "lib"
        if lib_dir.is_dir():
            lib_candidates.extend(sorted(lib_dir.glob("python3.*")))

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
    host_matches = (is_win and sys.platform == "win32") or (not is_win and sys.platform != "win32")
    py_exe = (runtime_dir / "python.exe") if is_win else (runtime_dir / "bin" / "python3")

    if host_matches and py_exe.exists():
        try:
            out = subprocess.check_output(
                [str(py_exe), "-s", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                text=True,
                timeout=15,
            ).strip()
            if out:
                sp = Path(out)
                sp.mkdir(parents=True, exist_ok=True)
                return sp
        except Exception:
            pass

    if is_win:
        sp = runtime_dir / "Lib" / "site-packages"
    else:
        py_libs = sorted((runtime_dir / "lib").glob("python3.*")) if (runtime_dir / "lib").is_dir() else []
        sp = (py_libs[0] / "site-packages") if py_libs else (runtime_dir / "lib" / "python3.12" / "site-packages")
    sp.mkdir(parents=True, exist_ok=True)
    return sp


def install_pure_wheel_into_runtime(wheel_path: Path, runtime_dir: Path, target: str) -> None:
    """Install a zero-dependency pure-Python wheel cleanly into `runtime_dir` without hardcoded script shebangs."""
    site_packages = _detect_site_packages(runtime_dir, target)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            parts = Path(name).parts
            if not parts or ".." in parts:
                raise ValueError(f"Unsafe wheel member path: {name}")
            # Map `<pkg>-<ver>.data/data/...` -> `<runtime_dir>/...` (puts share/lefttosolve-fleet in sys.prefix!)
            if parts[0].endswith(".data") and len(parts) >= 3:
                section = parts[1]
                rel = Path(*parts[2:])
                if section == "data":
                    dst = runtime_dir / rel
                elif section in ("purelib", "platlib"):
                    dst = site_packages / rel
                else:
                    # Skip wheel scripts/headers (we write 100% relocatable launchers in bundle/bin/)
                    continue
            else:
                dst = site_packages / Path(*parts)
            dst.parent.mkdir(parents=True, exist_ok=True)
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
        # Relocatable Windows CLI wrappers (`bin/lts-fleet.cmd`, `bin/lts-fleet-gui.cmd`, plus Git Bash shim `bin/lts-fleet`)
        _write_text_crlf(
            bin_dir / "lts-fleet.cmd",
            '@echo off\n'
            'setlocal\n'
            'set "LTS_ROOT=%~dp0.."\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            '"%LTS_ROOT%\\runtime\\python.exe" -s -m lts_fleet %*\n'
            'exit /b %ERRORLEVEL%\n',
        )
        _write_text_crlf(
            bin_dir / "lts-fleet-gui.cmd",
            '@echo off\n'
            'setlocal\n'
            'set "LTS_ROOT=%~dp0.."\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            '"%LTS_ROOT%\\runtime\\python.exe" -s -m lts_fleet ui %*\n'
            'exit /b %ERRORLEVEL%\n',
        )
        _write_text_lf(
            bin_dir / "lts-fleet",
            '#!/usr/bin/env bash\n'
            'set -euo pipefail\n'
            'LTS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"\n'
            'export PYTHONNOUSERSITE=1\n'
            'export PYTHONUTF8=1\n'
            'exec "$LTS_ROOT/runtime/python.exe" -s -m lts_fleet "$@"\n',
            executable=True,
        )
        exec_rels.append("bin/lts-fleet")

        # Double-click GUI launcher at bundle root (avoids writing workspace files inside the extracted app folder)
        _write_text_crlf(
            bundle_dir / "LeftToSolve Fleet.cmd",
            '@echo off\n'
            'setlocal\n'
            'set "LTS_ROOT=%~dp0"\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            'set "PATH=%LTS_ROOT%bin;%PATH%"\n'
            'if exist "%CD%\\fleet.config.json" (\n'
            '  "%LTS_ROOT%runtime\\python.exe" -s -m lts_fleet ui %*\n'
            ') else (\n'
            '  "%LTS_ROOT%runtime\\python.exe" -s -m lts_fleet ui --workspace "%USERPROFILE%\\lefttosolve-fleet" %*\n'
            ')\n'
            'if errorlevel 1 pause\n',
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
            "   Add the `bin\\` folder inside this extracted directory to your User PATH.\n\n"
            "3. Prerequisites still required on host: Git for Windows (provides Git Bash), GitHub CLI\n"
            "   (`gh auth login`), and Lean 4 (`elan` / `lake`). The Setup Wizard verifies all of them.\n"
        )
        _write_text_crlf(bundle_dir / "README-PORTABLE.txt", readme)
        return exec_rels

    # POSIX shared CLI wrappers (`bin/lts-fleet` and `bin/lts-fleet-gui`)
    cli_sh = (
        "#!/bin/sh\n"
        "set -eu\n"
        'LTS_ROOT="$(cd "$(dirname "$0")/.." && pwd)"\n'
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet "$@"\n'
    )
    gui_cli_sh = (
        "#!/bin/sh\n"
        "set -eu\n"
        'LTS_ROOT="$(cd "$(dirname "$0")/.." && pwd)"\n'
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui "$@"\n'
    )
    _write_text_lf(bin_dir / "lts-fleet", cli_sh, executable=True)
    _write_text_lf(bin_dir / "lts-fleet-gui", gui_cli_sh, executable=True)
    exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

    if target.startswith("macos"):
        app_contents = bundle_dir / "LeftToSolve Fleet.app" / "Contents"
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0">\n'
            "<dict>\n"
            "  <key>CFBundleName</key><string>LeftToSolve Fleet</string>\n"
            "  <key>CFBundleDisplayName</key><string>LeftToSolve Fleet</string>\n"
            "  <key>CFBundleIdentifier</key><string>com.lefttosolve.fleet</string>\n"
            f"  <key>CFBundleVersion</key><string>{version}</string>\n"
            f"  <key>CFBundleShortVersionString</key><string>{version}</string>\n"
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
            'MACOS_DIR="$(cd "$(dirname "$0")" && pwd)"\n'
            'LTS_ROOT="$(cd "$MACOS_DIR/../../.." && pwd)"\n'
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            'export PATH="$LTS_ROOT/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.elan/bin:$PATH"\n'
            'if [ -f "$PWD/fleet.config.json" ]; then\n'
            '  exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui "$@"\n'
            "else\n"
            '  exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui --workspace "$HOME/lefttosolve-fleet" "$@"\n'
            "fi\n"
        )
        _write_text_lf(app_contents / "MacOS" / "LeftToSolve Fleet", app_exec, executable=True)
        exec_rels.append("LeftToSolve Fleet.app/Contents/MacOS/LeftToSolve Fleet")

        cmd_launcher = (
            "#!/bin/sh\n"
            "set -eu\n"
            'LTS_ROOT="$(cd "$(dirname "$0")" && pwd)"\n'
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            'export PATH="$LTS_ROOT/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.elan/bin:$PATH"\n'
            'exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui --workspace "$HOME/lefttosolve-fleet" "$@"\n'
        )
        _write_text_lf(bundle_dir / "LeftToSolve Fleet.command", cmd_launcher, executable=True)
        exec_rels.append("LeftToSolve Fleet.command")

        readme = (
            f"LeftToSolve Fleet v{version} — Portable macOS Bundle ({target})\n"
            "==============================================================\n\n"
            "Includes a self-contained Python 3.12 runtime (no separate Python install needed).\n\n"
            "1. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
            "   Open `LeftToSolve Fleet.app` or `LeftToSolve Fleet.command`.\n"
            "   (First launch note for unsigned open-source builds: Right-click -> Open, or run\n"
            "   `xattr -dr com.apple.quarantine .` inside this folder.)\n\n"
            "2. Put `lts-fleet` on PATH so your AI agents can invoke CLI commands:\n"
            '   export PATH="<path-to-this-folder>/bin:$PATH"\n\n'
            "3. Required host prerequisites on macOS:\n"
            "   `brew install git gh coreutils` (coreutils provides `gtimeout` required by oma.sh),\n"
            "   `gh auth login`, and Lean 4 via https://elan.lean-lang.org.\n"
        )
        _write_text_lf(bundle_dir / "README-PORTABLE.txt", readme)
        return exec_rels

    # Linux
    gui_launcher = (
        "#!/bin/sh\n"
        "set -eu\n"
        'LTS_ROOT="$(cd "$(dirname "$0")" && pwd)"\n'
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONUTF8=1\n"
        'export PATH="$LTS_ROOT/bin:$HOME/.elan/bin:$PATH"\n'
        'if [ -f "$PWD/fleet.config.json" ]; then\n'
        '  exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui "$@"\n'
        "else\n"
        '  exec "$LTS_ROOT/runtime/bin/python3" -s -m lts_fleet ui --workspace "$HOME/lefttosolve-fleet" "$@"\n'
        "fi\n"
    )
    _write_text_lf(bundle_dir / "lefttosolve-fleet-gui", gui_launcher, executable=True)
    exec_rels.append("lefttosolve-fleet-gui")

    desktop_installer = (
        "#!/bin/sh\n"
        "set -eu\n"
        'LTS_ROOT="$(cd "$(dirname "$0")" && pwd)"\n'
        'mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"\n'
        'ln -sf "$LTS_ROOT/bin/lts-fleet" "$HOME/.local/bin/lts-fleet"\n'
        'cat > "$HOME/.local/share/applications/lefttosolve-fleet.desktop" <<EOF\n'
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=LeftToSolve Fleet\n"
        "Comment=Self-improving, self-tuning Lean 4 solver-fleet orchestration engine\n"
        'Exec="$LTS_ROOT/lefttosolve-fleet-gui"\n'
        "Terminal=false\n"
        "Categories=Development;Science;\n"
        "EOF\n"
        'echo "Installed ~/.local/bin/lts-fleet and desktop launcher."\n'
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


def _archive_bundle(bundle_dir: Path, out_dir: Path, target: str, exec_rels: list[str]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    root_name = bundle_dir.name
    exec_set = {rel.replace("\\", "/") for rel in exec_rels}

    if target.startswith("windows"):
        archive = out_dir / f"{root_name}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for fp in sorted(bundle_dir.rglob("*")):
                if fp.is_dir():
                    continue
                rel = fp.relative_to(bundle_dir).as_posix()
                zf.write(fp, arcname=f"{root_name}/{rel}")
        return archive

    archive = out_dir / f"{root_name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        for fp in sorted(bundle_dir.rglob("*")):
            rel = fp.relative_to(bundle_dir).as_posix()
            arcname = f"{root_name}/{rel}"
            tinfo = tf.gettarinfo(str(fp), arcname=arcname)
            if rel in exec_set or (rel.startswith("runtime/bin/") and not fp.is_symlink() and fp.is_file()):
                tinfo.mode = 0o755
            if tinfo.isreg():
                with fp.open("rb") as fh:
                    tf.addfile(tinfo, fh)
            else:
                tf.addfile(tinfo)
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
    py_root = _resolve_python_root(python_dir, target)
    bundle_name = f"lefttosolve-fleet-v{ver}-{target}"

    with tempfile.TemporaryDirectory() as td:
        bundle_dir = Path(td) / bundle_name
        runtime_dir = bundle_dir / "runtime"
        _copy_runtime_tree(py_root, runtime_dir, target)
        install_pure_wheel_into_runtime(wheel_path, runtime_dir, target)
        exec_rels = _write_portable_launchers(bundle_dir, target, ver)
        lic = REPO_ROOT / "LICENSE"
        if lic.is_file():
            shutil.copy2(lic, bundle_dir / "LICENSE")
        return _archive_bundle(bundle_dir, out_dir, target, exec_rels)


def smoke_test_bundle(archive_path: Path, target: str, expected_version: str) -> None:
    """Extract bundle to a fresh directory and verify CLI, init, prompts, and live GUI HTTP API."""
    with tempfile.TemporaryDirectory() as td:
        extract_dir = Path(td) / "extracted"
        ws = Path(td) / "workspace"
        extract_dir.mkdir()
        ws.mkdir()

        if archive_path.suffix == ".zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                zf.extractall(extract_dir)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                try:
                    tf.extractall(extract_dir, filter="fully_trusted")
                except TypeError:
                    tf.extractall(extract_dir)

        roots = [p for p in extract_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise AssertionError(f"Expected 1 top-level bundle directory, found {roots}")
        bundle_root = roots[0]

        cli = bundle_root / "bin" / ("lts-fleet.cmd" if target.startswith("windows") else "lts-fleet")
        if not cli.is_file():
            raise AssertionError(f"Missing CLI launcher: {cli}")

        # 1. Verify --version
        ver_out = subprocess.check_output([str(cli), "--version"], text=True, timeout=30).strip()
        if ver_out != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"Unexpected --version output: {ver_out!r}")

        # 2. Verify resources --compare
        subprocess.run([str(cli), "resources", "--compare"], check=True, timeout=30)

        # 3. Verify init --non-interactive --skip-clone + bundled docs & prompts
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
            check=True,
            timeout=30,
        )
        for req_p in (
            ws / "prompts" / "ready" / "overseer.md",
            ws / "prompts" / "ready" / "solver-a.md",
            ws / "prompts" / "ready" / "solver-d.md",
            ws / "docs" / "GETTING_STARTED.md",
        ):
            if not req_p.is_file():
                raise AssertionError(f"Expected initialized file missing: {req_p}")

        # 4. Launch real GUI server from the extracted portable bundle & probe HTTP endpoints
        proc = subprocess.Popen(
            [str(cli), "--config", str(cfg_p), "ui", "--no-browser", "--port", "0"],
            cwd=str(ws),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        url = ""
        try:
            assert proc.stdout is not None
            deadline = time.monotonic() + 20.0
            collected: list[str] = []
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                collected.append(line.strip())
                m = re.search(r"Local URL:\s+(http://\S+)", line)
                if m:
                    url = m.group(1)
                    break
            if not url or "?token=" not in url:
                raise AssertionError(f"GUI server did not print Local URL. Output: {collected}")

            base, token = url.split("/?token=", 1)

            def _get_json(path: str, *, auth: bool = True) -> dict:
                req = urllib.request.Request(f"{base}{path}")
                if auth:
                    req.add_header("X-LTS-Token", token)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if resp.status != 200:
                        raise AssertionError(f"GET {path} returned {resp.status}")
                    return json.loads(resp.read().decode("utf-8"))

            health = _get_json("/api/health", auth=False)
            if not health.get("ok"):
                raise AssertionError(f"Unexpected /api/health payload: {health}")
            boot = _get_json("/api/bootstrap")
            if boot.get("version") != expected_version:
                raise AssertionError(f"Unexpected /api/bootstrap version: {boot}")
            ov = _get_json("/api/overview")
            if "audit" not in ov or "compile_gate" not in ov:
                raise AssertionError(f"Incomplete /api/overview payload: {list(ov.keys())}")
            pr = _get_json("/api/prompts")
            if not pr.get("overseer", {}).get("required") or len(pr.get("solvers", [])) != 4:
                raise AssertionError(f"Unexpected /api/prompts payload: {pr.keys()}")

            # Verify static assets served cleanly from bundled wheel web/
            with urllib.request.urlopen(f"{base}/static/app.js", timeout=10) as resp:
                if resp.status != 200 or len(resp.read()) < 1000:
                    raise AssertionError("Bundled /static/app.js missing or truncated")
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
            if proc.stdout is not None:
                proc.stdout.close()


def write_sha256sums(dist_dir: Path, output_file: Path | None = None) -> Path:
    """Write deterministic `SHA256SUMS.txt` for all release artifacts in `dist_dir`."""
    out = output_file or (dist_dir / "SHA256SUMS.txt")
    lines: list[str] = []
    for fp in sorted(dist_dir.iterdir()):
        if not fp.is_file() or fp.name == out.name or fp.name.startswith("."):
            continue
        h = hashlib.sha256()
        with fp.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {fp.name}")
    out.write_bytes(("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"))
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
    version = read_package_version()

    if args.wheel:
        wheel_path = Path(args.wheel).expanduser().resolve()
    else:
        wheels = sorted(out_dir.glob(f"lefttosolve_fleet-{version}-*.whl"))
        if not wheels:
            wheels = sorted(out_dir.glob("lefttosolve_fleet-*.whl"))
        if not wheels:
            raise FileNotFoundError(f"No lefttosolve_fleet wheel found in {out_dir}. Pass --wheel or build wheel first.")
        wheel_path = wheels[-1]

    tmp_py_ctx = None
    try:
        if args.python_dir:
            py_dir = Path(args.python_dir).expanduser().resolve()
        elif args.use_uv_python:
            tmp_py_ctx = tempfile.TemporaryDirectory()
            py_dir = fetch_uv_python(Path(tmp_py_ctx.name), python_spec=args.python_spec, uv_bin=args.uv_bin)
        else:
            raise ValueError("Provide either --python-dir <path> or --use-uv-python.")

        archive = build_bundle(
            target=target,
            wheel_path=wheel_path,
            python_dir=py_dir,
            out_dir=out_dir,
            version=version,
        )
        size_mb = archive.stat().st_size / (1024 * 1024)
        print(f"Built {archive.name} ({size_mb:.2f} MiB)")

        if args.smoke_test:
            print(f"Running portable bundle smoke test for {target}...")
            smoke_test_bundle(archive, target, version)
            print(f"Smoke test PASSED for {archive.name}!")
    finally:
        if tmp_py_ctx is not None:
            tmp_py_ctx.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
