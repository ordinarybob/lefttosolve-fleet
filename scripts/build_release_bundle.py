#!/usr/bin/env python3
"""Build and smoke-test relocatable per-OS LeftToSolve Fleet portable release bundles.

Produces self-contained archives embedding a real relocatable CPython runtime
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
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_TARGETS = ("windows-x64", "macos-arm64", "macos-x64", "linux-x64")
PINNED_PYTHON_VERSION = "3.12.15"
TARGET_UV_PYTHON_SPECS: dict[str, str] = {
    "windows-x64": f"cpython-{PINNED_PYTHON_VERSION}-windows-x86_64",
    "macos-arm64": f"cpython-{PINNED_PYTHON_VERSION}-macos-aarch64",
    "macos-x64": f"cpython-{PINNED_PYTHON_VERSION}-macos-x86_64",
    "linux-x64": f"cpython-{PINNED_PYTHON_VERSION}-linux-x86_64-gnu",
}

_PY3_BIN_RE = re.compile(r"^python3\.\d+$")
_PEP440_RE = re.compile(
    r"^(?:[1-9][0-9]*!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*"
    r"(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?$",
    re.IGNORECASE,
)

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


def _find_posix_python_minor_bin(bin_dir: Path) -> str | None:
    """Return the versioned `python3.<minor>` executable name inside `bin_dir`, if present."""
    if not bin_dir.is_dir():
        return None
    candidates = sorted(
        (
            p.name
            for p in bin_dir.glob("python3.[0-9]*")
            if _PY3_BIN_RE.match(p.name) and (p.is_file() or p.is_symlink())
        ),
        key=lambda name: int(name.rsplit(".", 1)[1]),
    )
    return candidates[-1] if candidates else None


def read_package_version(repo_root: Path = REPO_ROOT) -> str:
    init_py = repo_root / "lts_fleet" / "__init__.py"
    if init_py.is_file():
        txt = init_py.read_text(encoding="utf-8")
        m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', txt, re.M)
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
    """Resolve the explicit pinned `uv python install` spec for `target`, honoring custom overrides."""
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
        return (p / "bin" / "python3").exists() or (_find_posix_python_minor_bin(p / "bin") is not None)

    if _is_py_root(base_dir):
        return base_dir.resolve()

    # Check immediate subdirectories (e.g. `uv python install --install-dir` creates cpython-3.12.16-*/)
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


def _detect_python_version_info(runtime_dir: Path, target: str, *, src_root: Path | None = None) -> tuple[str, str]:
    """Return `(major.minor, display_version)` for the embedded runtime."""
    is_win = target.startswith("windows")
    host_matches = (
        (is_win and sys.platform == "win32")
        or (target.startswith("macos") and sys.platform == "darwin")
        or (target.startswith("linux") and sys.platform.startswith("linux"))
    )
    py_exe = (runtime_dir / "python.exe") if is_win else (runtime_dir / "bin" / "python3")
    if host_matches and py_exe.exists():
        try:
            out = subprocess.check_output(
                [
                    str(py_exe),
                    "-I",
                    "-c",
                    "import platform, sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}'); print(platform.python_version())",
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=15,
            ).strip()
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if len(lines) >= 2:
                return (lines[0], lines[1])
        except (OSError, subprocess.SubprocessError):
            pass

    if src_root is not None:
        m = re.search(r"cpython-(\d+\.\d+)(?:\.(\d+))?", src_root.name, re.I)
        if m:
            xy = m.group(1)
            full = f"{xy}.{m.group(2)}" if m.group(2) else xy
            return (xy, full)

    if not is_win:
        lib_dir = runtime_dir / "lib"
        if lib_dir.is_dir():
            py_libs = sorted(
                p.name
                for p in lib_dir.glob("python3.[0-9]*")
                if p.is_dir() and _PY3_BIN_RE.match(p.name)
            )
            if py_libs:
                xy = py_libs[-1][len("python"):]
                return (xy, xy)
        minor_bin = _find_posix_python_minor_bin(runtime_dir / "bin")
        if minor_bin:
            xy = minor_bin[len("python"):]
            return (xy, xy)

    default_xy = ".".join(PINNED_PYTHON_VERSION.split(".")[:2])
    return (default_xy, PINNED_PYTHON_VERSION)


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

    # Ensure POSIX runtimes always expose relative `bin/python3 -> python3.<minor>`
    if not is_win:
        bin_dir = dst_root / "bin"
        py3 = bin_dir / "python3"
        minor_name = _find_posix_python_minor_bin(bin_dir)
        if not py3.exists() and not py3.is_symlink() and minor_name:
            try:
                py3.symlink_to(minor_name)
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
        if py_libs:
            sp = py_libs[-1] / "site-packages"
        else:
            minor_bin = _find_posix_python_minor_bin(runtime_dir / "bin")
            if not minor_bin:
                raise FileNotFoundError(
                    f"Could not detect python3.<minor> lib or bin directory inside {runtime_dir}"
                )
            sp = lib_dir / minor_bin / "site-packages"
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
    """Verify PEP 440 format and that wheel `.dist-info/METADATA` declares `Version: <expected_version>`."""
    if not expected_version or not _PEP440_RE.match(expected_version):
        raise ValueError(
            f"Expected version {expected_version!r} is not a valid PEP 440 version (e.g. 0.4.2, 0.4.2rc1, 0.4.2.dev1)."
        )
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
    if not wheel_ver or not _PEP440_RE.match(wheel_ver):
        raise ValueError(
            f"Wheel {wheel_path.name} METADATA Version {wheel_ver!r} is not a valid PEP 440 version."
        )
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


def _posix_gui_launcher_script(
    *,
    root_setup: str,
    py_bin_expr: str,
    path_expr: str,
    log_dir_expr: str = "",
    log_dir_setup: str = "",
    strip_psn: bool,
    notify_kind: str,
) -> str:
    """Build a POSIX GUI launcher preserving stdout, appending redacted stderr, and forwarding exit codes."""
    psn_block = (
        'case "${1:-}" in\n'
        '  -psn_*) shift ;;\n'
        'esac\n'
        if strip_psn
        else ""
    )
    resolved_log_dir_setup = log_dir_setup if log_dir_setup else f'LOG_DIR="{log_dir_expr}"\n'
    if notify_kind == "macos":
        alert_block = (
            '  if [ -z "${LTS_NO_GUI_DIALOG:-}" ] && command -v osascript >/dev/null 2>&1; then\n'
            '    osascript - "$RC" "$ALERT_MSG" <<\'APPLESCRIPT\' >/dev/null 2>&1 || true\n'
            'on run argv\n'
            '  display alert ("LeftToSolve Fleet failed to start (exit " & item 1 of argv & ")") message (item 2 of argv) as critical\n'
            'end run\n'
            'APPLESCRIPT\n'
            '  fi\n'
        )
    else:
        alert_block = (
            '  if [ -z "${LTS_NO_GUI_DIALOG:-}" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then\n'
            '    if command -v notify-send >/dev/null 2>&1; then\n'
            '      notify-send -u critical "LeftToSolve Fleet failed to start (exit $RC)" "$ALERT_MSG" >/dev/null 2>&1 || true\n'
            '    elif command -v zenity >/dev/null 2>&1; then\n'
            '      zenity --error --title="LeftToSolve Fleet" --text="LeftToSolve Fleet failed to start (exit $RC). $ALERT_MSG" >/dev/null 2>&1 || true\n'
            '    fi\n'
            '  fi\n'
        )

    return (
        "#!/bin/sh\n"
        "set -eu\n"
        + _POSIX_SYMLINK_RESOLVE
        + root_setup
        + psn_block
        + "unset PYTHONHOME PYTHONPATH\n"
        + "export PYTHONNOUSERSITE=1\n"
        + "export PYTHONUTF8=1\n"
        + f'export PATH="{path_expr}"\n'
        + f'PY_BIN="{py_bin_expr}"\n'
        + 'case "${1:-}" in\n'
        + '  --version|-h|--help)\n'
        + '    exec "$PY_BIN" -I -X utf8 -m lts_fleet ui "$@"\n'
        + '    ;;\n'
        + 'esac\n'
        + resolved_log_dir_setup
        + 'LOG_FILE=""\n'
        + 'if [ -n "$LOG_DIR" ]; then\n'
        + '  mkdir -p "$LOG_DIR" 2>/dev/null || true\n'
        + '  if [ -d "$LOG_DIR" ] && [ -w "$LOG_DIR" ] && [ ! -L "$LOG_DIR" ]; then\n'
        + '    LOG_FILE="$LOG_DIR/gui.log"\n'
        + '  fi\n'
        + 'fi\n'
        + 'RUN_LOG="$(mktemp "${TMPDIR:-/tmp}/lefttosolve-fleet-gui.log.XXXXXX" 2>/dev/null || printf \'/dev/null\')"\n'
        + 'CHILD_PID=""\n'
        + '_flush_log() {\n'
        + '  _rc="${1:-?}"\n'
        + '  _pid="${2:-${CHILD_PID:-unknown}}"\n'
        + '  if [ -n "${RUN_LOG:-}" ] && [ -f "$RUN_LOG" ] && [ "$RUN_LOG" != "/dev/null" ]; then\n'
        + '    if [ -s "$RUN_LOG" ]; then\n'
        + '      if [ -z "${LOG_FILE:-}" ]; then\n'
        + '        LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/lefttosolve-fleet-gui.log.XXXXXX" 2>/dev/null || printf \'/dev/null\')"\n'
        + '      fi\n'
        + '      if [ -n "${LOG_FILE:-}" ] && [ "$LOG_FILE" != "/dev/null" ] && [ ! -L "$LOG_FILE" ]; then\n'
        + '        if [ -f "$LOG_FILE" ] && [ "$(wc -c < "$LOG_FILE" 2>/dev/null || printf 0)" -gt 2097152 ]; then\n'
        + '          mv -f "$LOG_FILE" "$LOG_FILE.1" 2>/dev/null || true\n'
        + '        fi\n'
        + '        printf \'\\n=== %s (pid=%s rc=%s) ===\\n\' "$(date -u \'+%Y-%m-%dT%H:%M:%SZ\')" "${_pid:-unknown}" "$_rc" >>"$LOG_FILE" 2>/dev/null || true\n'
        + r'''        sed 's|/#bootstrap=[^[:space:]"'\'']*|/#bootstrap=<redacted>|g' "$RUN_LOG" >>"$LOG_FILE" 2>/dev/null || true''' + '\n'
        + '      fi\n'
        + '    fi\n'
        + '    if [ "$_rc" != "0" ] && [ "$_rc" != "?" ] && [ -s "$RUN_LOG" ]; then\n'
        + r'''      sed 's|/#bootstrap=[^[:space:]"'\'']*|/#bootstrap=<redacted>|g' "$RUN_LOG" >&2 || true''' + '\n'
        + '    fi\n'
        + '    rm -f "$RUN_LOG" 2>/dev/null || true\n'
        + '    RUN_LOG=""\n'
        + '  fi\n'
        + '}\n'
        + 'cleanup_signal() {\n'
        + '  set +e\n'
        + '  SIG_RC="${1:-143}"\n'
        + "  trap '' TERM INT HUP\n"
        + '  CHILD_RC="$SIG_RC"\n'
        + '  WAIT_PID="${CHILD_PID:-unknown}"\n'
        + '  if [ -n "$CHILD_PID" ]; then\n'
        + '    kill -TERM "$CHILD_PID" 2>/dev/null || true\n'
        + '    if wait "$CHILD_PID" 2>/dev/null; then\n'
        + '      CHILD_RC=0\n'
        + '    else\n'
        + '      CHILD_RC=$?\n'
        + '    fi\n'
        + '    CHILD_PID=""\n'
        + '  fi\n'
        + '  _flush_log "$CHILD_RC" "$WAIT_PID"\n'
        + '  if [ "$CHILD_RC" -eq 0 ]; then\n'
        + '    exit "$SIG_RC"\n'
        + '  fi\n'
        + '  exit "$CHILD_RC"\n'
        + '}\n'
        + "trap 'cleanup_signal 143' TERM\n"
        + "trap 'cleanup_signal 130' INT\n"
        + "trap 'cleanup_signal 129' HUP\n"
        + 'set +e\n'
        + 'if [ -n "${HOME:-}" ]; then\n'
        + '  "$PY_BIN" -I -X utf8 -m lts_fleet ui --default-workspace "$HOME/lefttosolve-fleet" "$@" 2>"$RUN_LOG" &\n'
        + 'else\n'
        + '  "$PY_BIN" -I -X utf8 -m lts_fleet ui "$@" 2>"$RUN_LOG" &\n'
        + 'fi\n'
        + 'CHILD_PID=$!\n'
        + 'WAIT_PID="$CHILD_PID"\n'
        + 'wait "$CHILD_PID"\n'
        + 'RC=$?\n'
        + 'CHILD_PID=""\n'
        + 'set -e\n'
        + '_flush_log "$RC" "$WAIT_PID"\n'
        + 'if [ "$RC" -ne 0 ]; then\n'
        + '  if [ -n "${LOG_FILE:-}" ] && [ -s "$LOG_FILE" ]; then\n'
        + '    ALERT_MSG="See startup log: $LOG_FILE"\n'
        + '  else\n'
        + '    ALERT_MSG="No stderr output was captured (exit $RC)."\n'
        + '  fi\n'
        + alert_block
        + 'fi\n'
        + 'exit "$RC"\n'
    )


def _write_portable_launchers(
    bundle_dir: Path,
    target: str,
    version: str,
    python_version: str = "",
) -> list[str]:
    """Create 100% relocatable CLI shims and OS-native GUI launchers. Returns POSIX-executable relative paths."""
    exec_rels: list[str] = []
    bin_dir = bundle_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    py_label = f"Python {python_version}" if python_version else "Python"

    if target.startswith("windows"):
        # Relocatable Windows CLI wrappers (`bin/lts-fleet.cmd`, `bin/lts-fleet-gui.cmd`)
        # No inline `%PATH%` expansion: Python startup calls `ensure_portable_path_in_env(include_runtime=True)`.
        _write_text_crlf(
            bin_dir / "lts-fleet.cmd",
            '@echo off\n'
            'setlocal DisableDelayedExpansion\n'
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
            'setlocal DisableDelayedExpansion\n'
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

        # Double-click GUI launcher at bundle root:
        # - No `if (...)` blocks, no inline `%PATH%` expansion, and NO `%*`/`%1`/`%~1`/`%LTS_ARG%` expansion.
        # - Reads parent `cmd.exe` command line via NtQueryInformationProcess(60), parses argv with
        #   CommandLineToArgvW inside Python, and spawns python.exe / pythonw.exe directly with shell=False.
        _win_bootstrap_py = (
            "import ctypes, os, re, subprocess, sys; "
            "k32=ctypes.windll.kernel32; nt=ctypes.windll.ntdll; sh=ctypes.windll.shell32; "
            "h=k32.OpenProcess(0x1000,False,os.getppid()); "
            "b=ctypes.create_string_buffer(65600); r=ctypes.c_ulong(); "
            "st=nt.NtQueryInformationProcess(h,60,b,len(b),ctypes.byref(r)) if h else -1; "
            "h and k32.CloseHandle(h); "
            "ln=ctypes.c_ushort.from_buffer(b,0).value if st==0 else 0; "
            "ptr=ctypes.c_void_p.from_buffer(b,ctypes.sizeof(ctypes.c_void_p)).value if st==0 else 0; "
            "raw=ctypes.wstring_at(ptr,ln//2) if (st==0 and ptr and ln>=2) else ''; "
            "m=re.search(r'(?i)^\\s*(?:\\x22[^\\x22]*\\x22|\\S+)(?:\\s+/[a-z](?::[a-z]+)?)*\\s+/[ck]\\s+(?P<o>\\x22)?(?:\\x22[^\\x22]*?lefttosolve fleet\\.cmd\\x22|[^\\s\\x22]*?lefttosolve fleet\\.cmd)(?P<tail>.*)$',raw); "
            "tail=(m.group('tail') or '').strip() if m else ''; "
            "tail=tail[:-1] if (m and m.group('o') and tail.endswith('\\x22')) else tail; "
            "argc=ctypes.c_int(); fn=sh.CommandLineToArgvW; "
            "fn.argtypes=[ctypes.c_wchar_p,ctypes.POINTER(ctypes.c_int)]; "
            "fn.restype=ctypes.POINTER(ctypes.c_wchar_p); "
            "ap=fn('x '+tail,ctypes.byref(argc)) if tail else None; "
            "args=[ap[i] for i in range(1,argc.value)] if ap else []; "
            "ap and k32.LocalFree(ap); "
            "lo=[x.lower() for x in args]; "
            "ni=any(x in ('--version','-h','--help','--no-browser') for x in lo); "
            "cs=ni or any(x in ('--no-tray','--verbose') for x in lo); "
            "ws=any(x in ('--config','--workspace','--default-workspace') or x.startswith(('--config=','--workspace=','--default-workspace=')) for x in lo); "
            "root=os.environ.get('LTS_ROOT',''); "
            "py=os.path.join(root,'runtime','python.exe'); "
            "pyw=os.path.join(root,'runtime','pythonw.exe'); "
            "use_con=bool(os.environ.get('LTS_USE_CONSOLE')) or cs or not os.path.isfile(pyw); "
            "no_pause=bool(os.environ.get('LTS_NO_PAUSE_FLAG')) or ni; "
            "wsp=os.environ.get('LTS_WS_PATH',''); "
            "argv=[py if use_con else pyw,'-I','-X','utf8','-m','lts_fleet','ui']+(['--default-workspace',wsp] if (not ws and wsp) else [])+args; "
            "rc=subprocess.call(argv,shell=False) if use_con else (subprocess.Popen(argv,shell=False,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,creationflags=0x208) and 0); "
            "(rc!=0 and not no_pause) and subprocess.call(['cmd.exe','/d','/c','pause'],shell=False); "
            "sys.exit(rc)"
        )
        assert '"' not in _win_bootstrap_py and "%" not in _win_bootstrap_py
        _write_text_crlf(
            bundle_dir / "LeftToSolve Fleet.cmd",
            '@echo off\n'
            'setlocal DisableDelayedExpansion\n'
            'set "LTS_ROOT=%~dp0"\n'
            'set "PYTHONHOME="\n'
            'set "PYTHONPATH="\n'
            'set "PYTHONNOUSERSITE=1"\n'
            'set "PYTHONUTF8=1"\n'
            'set "LTS_USE_CONSOLE="\n'
            'set "LTS_NO_PAUSE_FLAG="\n'
            'set "LTS_WS_PATH="\n'
            'if defined LTS_CONSOLE set "LTS_USE_CONSOLE=1"\n'
            'if not exist "%LTS_ROOT%runtime\\pythonw.exe" set "LTS_USE_CONSOLE=1"\n'
            'if defined LTS_NO_PAUSE set "LTS_NO_PAUSE_FLAG=1"\n'
            'if defined USERPROFILE set "LTS_WS_PATH=%USERPROFILE%\\lefttosolve-fleet"\n'
            'if not defined LTS_WS_PATH if defined HOMEDRIVE if defined HOMEPATH set "LTS_WS_PATH=%HOMEDRIVE%%HOMEPATH%\\lefttosolve-fleet"\n'
            'if "%LTS_WS_PATH%"=="\\lefttosolve-fleet" set "LTS_WS_PATH="\n'
            'if exist "%LTS_ROOT%..\\workspace\\fleet.config.json" set "LTS_WS_PATH=%LTS_ROOT%..\\workspace"\n'
            'rem Zero batch arg expansion: Python reads parent cmdline and classifies --version/-h/--help/--no-browser -> :flag_noninteractive, --no-tray/--verbose -> console\n'
            'if not exist "%LTS_ROOT%runtime\\python.exe" goto :run_tray\n'
            f'"%LTS_ROOT%runtime\\python.exe" -I -X utf8 -c "{_win_bootstrap_py}"\n'
            'exit /b %ERRORLEVEL%\n'
            ':flag_noninteractive\n'
            'set "LTS_USE_CONSOLE=1"\n'
            'set "LTS_NO_PAUSE_FLAG=1"\n'
            ':run_tray\n'
            'if not exist "%LTS_ROOT%runtime\\pythonw.exe" goto :failed\n'
            'if defined LTS_WS_PATH goto :run_tray_ws\n'
            'start "" "%LTS_ROOT%runtime\\pythonw.exe" -I -X utf8 -m lts_fleet ui\n'
            'exit /b 0\n'
            ':run_tray_ws\n'
            'start "" "%LTS_ROOT%runtime\\pythonw.exe" -I -X utf8 -m lts_fleet ui --default-workspace "%LTS_WS_PATH%"\n'
            'exit /b 0\n'
            ':failed\n'
            'echo Missing embedded runtime\\python.exe and runtime\\pythonw.exe.\n'
            'if not defined LTS_NO_PAUSE_FLAG pause\n'
            'exit /b 1\n',
        )
        readme = (
            f"LeftToSolve Fleet v{version} — Portable Windows Bundle\n"
            "=====================================================\n\n"
            f"Includes a self-contained non-MSIX {py_label} runtime (no separate Python install needed).\n\n"
            "1. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
            "   Double-click `LeftToSolve Fleet.cmd`.\n"
            "   (If Windows SmartScreen prompts on first launch for this unsigned open-source download,\n"
            "   click 'More info' -> 'Run anyway'.)\n\n"
            "2. Put `lts-fleet` on PATH so your AI agents (Claude Code, Codex, Antigravity, Gemini CLI,\n"
            "   Grok Build, etc.) can invoke `lts-fleet` commands from any terminal:\n"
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
            f'export PATH="$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:${{HOME:+$HOME/.local/bin:}}/opt/homebrew/bin:/usr/local/bin:${{HOME:+$HOME/.elan/bin:}}$PATH"\n'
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
            f'export PATH="$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:${{HOME:+$HOME/.local/bin:}}/opt/homebrew/bin:/usr/local/bin:${{HOME:+$HOME/.elan/bin:}}$PATH"\n'
            f'exec "$LTS_ROOT/{mac_runtime_rel}/bin/python3" -I -X utf8 -m lts_fleet ui "$@"\n'
        )
        _write_text_lf(bin_dir / "lts-fleet", cli_sh, executable=True)
        _write_text_lf(bin_dir / "lts-fleet-gui", gui_cli_sh, executable=True)
        exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

        app_contents = bundle_dir / "LeftToSolve Fleet.app" / "Contents"
        app_res_bin = app_contents / "Resources" / "bin"
        app_cli_sh = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'APP_RESOURCES="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            'export PATH="$APP_RESOURCES/bin:$APP_RESOURCES/runtime/bin:${HOME:+$HOME/.local/bin:}/opt/homebrew/bin:/usr/local/bin:${HOME:+$HOME/.elan/bin:}$PATH"\n'
            'exec "$APP_RESOURCES/runtime/bin/python3" -I -X utf8 -m lts_fleet "$@"\n'
        )
        app_gui_cli_sh = (
            "#!/bin/sh\n"
            "set -eu\n"
            + _POSIX_SYMLINK_RESOLVE
            + 'APP_RESOURCES="$(cd -P "$(dirname "$SELF")/.." && pwd)"\n'
            "unset PYTHONHOME PYTHONPATH\n"
            "export PYTHONNOUSERSITE=1\n"
            "export PYTHONUTF8=1\n"
            'export PATH="$APP_RESOURCES/bin:$APP_RESOURCES/runtime/bin:${HOME:+$HOME/.local/bin:}/opt/homebrew/bin:/usr/local/bin:${HOME:+$HOME/.elan/bin:}$PATH"\n'
            'exec "$APP_RESOURCES/runtime/bin/python3" -I -X utf8 -m lts_fleet ui "$@"\n'
        )
        _write_text_lf(app_res_bin / "lts-fleet", app_cli_sh, executable=True)
        _write_text_lf(app_res_bin / "lts-fleet-gui", app_gui_cli_sh, executable=True)
        exec_rels.extend(
            [
                "LeftToSolve Fleet.app/Contents/Resources/bin/lts-fleet",
                "LeftToSolve Fleet.app/Contents/Resources/bin/lts-fleet-gui",
            ]
        )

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
        app_exec = _posix_gui_launcher_script(
            root_setup=(
                'MACOS_DIR="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
                'APP_RESOURCES="$(cd -P "$MACOS_DIR/../Resources" && pwd)"\n'
            ),
            py_bin_expr="$APP_RESOURCES/runtime/bin/python3",
            path_expr="$APP_RESOURCES/bin:$APP_RESOURCES/runtime/bin:${HOME:+$HOME/.local/bin:}/opt/homebrew/bin:/usr/local/bin:${HOME:+$HOME/.elan/bin:}$PATH",
            log_dir_expr="${HOME:+$HOME/Library/Logs/LeftToSolveFleet}",
            strip_psn=True,
            notify_kind="macos",
        )
        _write_text_lf(app_contents / "MacOS" / "LeftToSolve Fleet", app_exec, executable=True)
        exec_rels.append("LeftToSolve Fleet.app/Contents/MacOS/LeftToSolve Fleet")

        cmd_launcher = _posix_gui_launcher_script(
            root_setup='LTS_ROOT="$(cd -P "$(dirname "$SELF")" && pwd)"\n',
            py_bin_expr=f"$LTS_ROOT/{mac_runtime_rel}/bin/python3",
            path_expr=f"$LTS_ROOT/bin:$LTS_ROOT/{mac_runtime_rel}/bin:${{HOME:+$HOME/.local/bin:}}/opt/homebrew/bin:/usr/local/bin:${{HOME:+$HOME/.elan/bin:}}$PATH",
            log_dir_expr="${HOME:+$HOME/Library/Logs/LeftToSolveFleet}",
            strip_psn=False,
            notify_kind="macos",
        )
        _write_text_lf(bundle_dir / "LeftToSolve Fleet.command", cmd_launcher, executable=True)
        exec_rels.append("LeftToSolve Fleet.command")

        readme = (
            f"LeftToSolve Fleet v{version} — Portable macOS Bundle ({target})\n"
            "==============================================================\n\n"
            f"Includes a self-contained {py_label} runtime embedded inside `LeftToSolve Fleet.app`\n"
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
            '   export PATH="<path-to-this-folder>/bin:$PATH"\n'
            '   Or if you dragged `LeftToSolve Fleet.app` to `/Applications`:\n'
            '   export PATH="/Applications/LeftToSolve Fleet.app/Contents/Resources/bin:$PATH"\n\n'
            "4. Required host prerequisites on macOS:\n"
            "   `brew install git gh coreutils` (coreutils provides `gtimeout` required by oma.sh),\n"
            "   `gh auth login`, and Lean 4 via https://lean-lang.org/install/.\n"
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
        'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:${HOME:+$HOME/.local/bin:}/usr/local/bin:$PATH"\n'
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
        'export PATH="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:${HOME:+$HOME/.local/bin:}/usr/local/bin:$PATH"\n'
        'exec "$LTS_ROOT/runtime/bin/python3" -I -X utf8 -m lts_fleet ui "$@"\n'
    )
    _write_text_lf(bin_dir / "lts-fleet", cli_sh, executable=True)
    _write_text_lf(bin_dir / "lts-fleet-gui", gui_cli_sh, executable=True)
    exec_rels.extend(["bin/lts-fleet", "bin/lts-fleet-gui"])

    gui_launcher = _posix_gui_launcher_script(
        root_setup='LTS_ROOT="$(cd -P "$(dirname "$SELF")" && pwd)"\n',
        py_bin_expr="$LTS_ROOT/runtime/bin/python3",
        path_expr="$LTS_ROOT/bin:$LTS_ROOT/runtime/bin:${HOME:+$HOME/.local/bin:}/usr/local/bin:${HOME:+$HOME/.elan/bin:}$PATH",
        log_dir_setup=(
            'if [ -n "${XDG_STATE_HOME:-}" ]; then\n'
            '  LOG_DIR="${XDG_STATE_HOME%/}/lefttosolve-fleet"\n'
            'elif [ -n "${HOME:-}" ]; then\n'
            '  LOG_DIR="$HOME/.local/state/lefttosolve-fleet"\n'
            'else\n'
            '  LOG_DIR=""\n'
            'fi\n'
        ),
        strip_psn=False,
        notify_kind="linux",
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
        'EXEC_PATH="$(printf \'%s\' "$LTS_ROOT/lefttosolve-fleet-gui" | tr -d \'\\000-\\037\\177\' | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g; s/`/\\\\`/g; s/\\$/\\\\$/g; s/\\\\/\\\\\\\\/g; s/%/%%/g\')"\n'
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
        f"Includes a self-contained {py_label} runtime (no separate Python install needed).\n\n"
        "1. Launch the Graphical Setup Wizard & Fleet Monitor:\n"
        "   ./lefttosolve-fleet-gui\n\n"
        "2. Optional: register ~/.local/bin/lts-fleet and a desktop menu entry:\n"
        "   ./install-desktop-entry.sh\n\n"
        "3. Required host prerequisites: git, gh (`gh auth login`), curl, openssh-client,\n"
        "   and Lean 4 via https://lean-lang.org/install/.\n"
        "   Note: `tkinter`/`tcl` are pruned from the Linux portable runtime. Install `zenity`\n"
        "   or `kdialog` for the native Browse folder dialog (manual path entry always works).\n"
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

    raw_sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    source_epoch = int(raw_sde) if (raw_sde.isascii() and raw_sde.isdigit()) else 0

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
            tinfo.uid = 0
            tinfo.gid = 0
            tinfo.uname = ""
            tinfo.gname = ""
            tinfo.mtime = source_epoch
            if rel in exec_set or (rel.startswith(runtime_bin_prefix) and not fp.is_symlink() and fp.is_file()):
                tinfo.mode = 0o755
            if tinfo.isreg():
                with fp.open("rb") as fh:
                    tf.addfile(tinfo, fh)
            else:
                tf.addfile(tinfo)
            archived_rels.add(rel)

        # Cross-build fallback (e.g. non-privileged Windows host building a POSIX bundle from python3.<minor>-only tree)
        py3_rel = f"{runtime_rel}/bin/python3"
        if py3_rel not in archived_rels:
            minor_candidates = sorted(
                r for r in archived_rels
                if r.startswith(runtime_bin_prefix)
                and _PY3_BIN_RE.match(r[len(runtime_bin_prefix):])
            )
            if minor_candidates:
                minor_name = minor_candidates[-1][len(runtime_bin_prefix):]
                sym_info = tarfile.TarInfo(name=f"{root_name}/{py3_rel}")
                sym_info.type = tarfile.SYMTYPE
                sym_info.linkname = minor_name
                sym_info.mode = 0o777
                sym_info.uid = 0
                sym_info.gid = 0
                sym_info.uname = ""
                sym_info.gname = ""
                sym_info.mtime = source_epoch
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
        _py_xy, py_full_ver = _detect_python_version_info(runtime_dir, target, src_root=py_root)
        print(f"Resolved embedded Python ({target}): {py_full_ver}")
        install_pure_wheel_into_runtime(wheel_path, runtime_dir, target)
        exec_rels = _write_portable_launchers(bundle_dir, target, ver, python_version=py_full_ver)

        # Top-level bundle docs/rules are read-only convenience mirrors of `share/lefttosolve-fleet/`.
        for doc_name in ("LICENSE", "AGENTS.md", "CLAUDE.md"):
            doc_src = REPO_ROOT / doc_name
            if not doc_src.is_file():
                raise FileNotFoundError(f"Required root doc missing from {REPO_ROOT}: {doc_name}")
            shutil.copy2(doc_src, bundle_dir / doc_name)

        readme_src = REPO_ROOT / "README.md"
        if readme_src.is_file() and not readme_src.is_symlink():
            shutil.copy2(readme_src, bundle_dir / "README.md")

        pin_src = REPO_ROOT / "pack_pin.json"
        if pin_src.is_file() and not pin_src.is_symlink():
            shutil.copy2(pin_src, bundle_dir / "pack_pin.json")

        rules_src = REPO_ROOT / "rules"
        if rules_src.is_dir() and not rules_src.is_symlink():
            for rule_json in sorted(rules_src.glob("*.json")):
                if rule_json.is_file() and not rule_json.is_symlink():
                    dst = bundle_dir / "rules" / rule_json.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(rule_json, dst)

        docs_src = REPO_ROOT / "docs"
        if not docs_src.is_dir():
            raise FileNotFoundError(f"Required docs/ directory missing from {REPO_ROOT}")
        for doc_md in sorted(docs_src.glob("*.md")):
            if doc_md.is_file() and not doc_md.is_symlink():
                dst = bundle_dir / "docs" / doc_md.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(doc_md, dst)
        releases_src = docs_src / "releases"
        if releases_src.is_dir():
            for rel_md in sorted(releases_src.glob("*.md")):
                if rel_md.is_file() and not rel_md.is_symlink():
                    dst = bundle_dir / "docs" / "releases" / rel_md.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(rel_md, dst)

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
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError(f"Refusing symlink member in zip archive: {info.filename!r}")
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


def smoke_test_bundle(archive_path: Path, target: str, expected_version: str) -> None:
    """Extract bundle to a fresh directory and delegate checks to `smoke_test_dist.run_smoke_checks`."""
    try:
        import smoke_test_dist
    except ImportError:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import smoke_test_dist

    with tempfile.TemporaryDirectory() as td:
        td_root = Path(td).resolve()
        # Use spaces and parentheses in extraction path to catch shell/cmd quoting & paren bugs
        extract_dir = td_root / "extracted (1) space"
        extract_dir.mkdir()
        _safe_extract_archive(archive_path, extract_dir)
        roots = [p for p in extract_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise AssertionError(f"Expected 1 top-level bundle directory, found {roots}")
        smoke_test_dist.run_smoke_checks(
            mode="bundle",
            bundle_dir=roots[0],
            repo_root=REPO_ROOT,
            target=target,
            expected_version=expected_version,
            extract_root=extract_dir,
        )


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
    p.add_argument("--python-dir", default="", help="Path to pre-installed relocatable CPython directory")
    p.add_argument("--use-uv-python", action="store_true", help="Download pinned relocatable CPython via `uv python install`")
    p.add_argument("--uv-bin", default="", help="Explicit path to uv binary")
    p.add_argument("--python-spec", default="3.12", help="Python version passed to uv python install (default: 3.12 -> pinned patch)")
    p.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory for release artifacts")
    p.add_argument("--smoke-test", action="store_true", help="Extract & smoke-test the built archive (native host only)")
    p.add_argument("--checksums-only", action="store_true", help="Only generate SHA256SUMS.txt for --out-dir")
    p.add_argument("--skip-harvest-check", action="store_true", help="Bypass mandatory pre-release harvest receipt verification")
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
    if not args.skip_harvest_check:
        if str(REPO_ROOT / "scripts") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import release_harvest

        harvest_errors = release_harvest.verify_release_harvest(REPO_ROOT, version)
        if harvest_errors:
            raise RuntimeError(
                "Mandatory release harvest check failed:\n- " + "\n- ".join(harvest_errors)
            )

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
