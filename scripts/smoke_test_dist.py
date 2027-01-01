#!/usr/bin/env python3
"""Unified smoke tester for installed wheels/sdists and extracted portable LeftToSolve Fleet bundles.

CLI:
  python scripts/smoke_test_dist.py --mode <installed|bundle> [--bundle-dir <path>]
                                    [--dist-dir <path>] [--repo-root <path>] [--no-gui]

Also exposes `run_smoke_checks(...)` for reuse by `scripts/build_release_bundle.py`.
All expected MCP tool counts, daemon counts, static web assets, and required workspace
assets are derived dynamically from the codebase and `pyproject.toml` (zero hardcoded counts).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import queue
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

_DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
_WIN_SUBPROCESS_KWARGS: dict[str, Any] = {"creationflags": _NO_WINDOW} if _NO_WINDOW else {}
_PEP440_RE = re.compile(
    r"^(?:[1-9][0-9]*!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*"
    r"(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?$",
    re.IGNORECASE,
)


def _write_text_lf(path: Path, text: str, *, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
    if executable and sys.platform != "win32":
        import stat

        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _write_text_crlf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))


def _read_repo_version(repo_root: Path) -> str:
    init_py = repo_root / "lts_fleet" / "__init__.py"
    if not init_py.is_file():
        return ""
    txt = init_py.read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', txt, re.M)
    return m.group(1).strip() if m else ""


def _detect_host_target() -> str:
    mach = platform.machine().lower()
    is_x64 = mach in ("amd64", "x86_64", "x64")
    is_arm = mach in ("arm64", "aarch64")
    if sys.platform == "win32" and is_x64:
        return "windows-x64"
    if sys.platform == "darwin":
        return "macos-arm64" if is_arm else ("macos-x64" if is_x64 else "")
    if sys.platform.startswith("linux") and is_x64:
        return "linux-x64"
    return ""


def _infer_bundle_target(bundle_root: Path) -> str:
    if (bundle_root / "LeftToSolve Fleet.app").is_dir():
        return "macos-arm64" if platform.machine().lower() in ("arm64", "aarch64") else "macos-x64"
    if (bundle_root / "LeftToSolve Fleet.cmd").is_file() or (bundle_root / "runtime" / "python.exe").is_file():
        return "windows-x64"
    if (bundle_root / "lefttosolve-fleet-gui").is_file() or (bundle_root / "runtime" / "bin" / "python3").exists():
        return "linux-x64"
    return _detect_host_target()


def _strip_toml_comment(line: str) -> str:
    in_quote = ""
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = ""
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#":
            return line[:idx].strip()
    return line.strip()


def _parse_toml_string_items(text: str) -> list[str]:
    items: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t,":
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n:
                c = text[i]
                if quote == '"' and c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append({"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}.get(nxt, nxt))
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            items.append("".join(buf))
            continue
        j = i
        while j < n and text[j] != ",":
            j += 1
        tok = text[i:j].strip()
        if tok:
            items.append(tok)
        i = j + 1
    return items


def _parse_pyproject_data_files(pyproject_path: Path) -> dict[str, list[str]]:
    """Parse `[tool.setuptools.data-files]` using `tomllib` (3.11+) with a quote-aware 3.10 fallback."""
    if sys.version_info >= (3, 11):
        import tomllib

        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        df = data.get("tool", {}).get("setuptools", {}).get("data-files", {})
        return {str(k): [str(p) for p in v] for k, v in df.items()}

    # Quote-aware TOML fallback strictly for [tool.setuptools.data-files] on Python 3.10
    text = pyproject_path.read_text(encoding="utf-8")
    in_section = False
    buf_key = ""
    buf_items: list[str] = []
    in_array = False
    result: dict[str, list[str]] = {}
    for raw_ln in text.splitlines():
        ln = _strip_toml_comment(raw_ln)
        if not ln:
            continue
        if ln.startswith("[") and ln.endswith("]"):
            in_section = ln == "[tool.setuptools.data-files]"
            continue
        if not in_section:
            continue
        if not in_array:
            if "=" not in ln:
                continue
            k_raw, v_raw = ln.split("=", 1)
            buf_key = k_raw.strip().strip('"').strip("'")
            v_str = v_raw.strip()
            if v_str.startswith("[") and v_str.endswith("]"):
                result[buf_key] = _parse_toml_string_items(v_str[1:-1])
                buf_key = ""
            elif v_str.startswith("["):
                in_array = True
                buf_items = _parse_toml_string_items(v_str[1:])
        else:
            if "]" in ln:
                before, _ = ln.split("]", 1)
                if before.strip():
                    buf_items.extend(_parse_toml_string_items(before))
                result[buf_key] = buf_items
                buf_key = ""
                buf_items = []
                in_array = False
            else:
                buf_items.extend(_parse_toml_string_items(ln))
    return result


def _terminate_proc(proc: subprocess.Popen[str]) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
            **_WIN_SUBPROCESS_KWARGS,
        )
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    else:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _read_gui_local_url(
    proc: subprocess.Popen[str],
    timeout_sec: float = 20.0,
) -> tuple[str, list[str], threading.Thread]:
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

    def _extract_gui_url(line: str) -> str:
        m = re.search(r"(?:Bootstrap|Local) URL:\s+(http://\S+/#bootstrap=\S+)", line)
        if m:
            return m.group(1)
        m_file = re.search(r"Bootstrap URL written to [^:]+:\s+(.+)$", line.strip())
        if m_file:
            bp = Path(m_file.group(1).strip())
            try:
                content = bp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""
            m_u = re.search(r"(http://\S+/#bootstrap=\S+)", content)
            if m_u:
                return m_u.group(1)
        return ""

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
                    found_url = _extract_gui_url(extra)
                    if found_url:
                        return found_url, collected, reader_thread
                return "", collected, reader_thread
            continue
        if item is None:
            return "", collected, reader_thread
        collected.append(item.strip())
        found_url = _extract_gui_url(item)
        if found_url:
            return found_url, collected, reader_thread


def _build_host_python_mask_env(base_env: dict[str, str], mask_bin: Path, *, is_win: bool) -> dict[str, str]:
    """Prepend failing `python3`/`python` stubs onto PATH to ensure embedded Python is resolved."""
    mask_bin.mkdir(parents=True, exist_ok=True)
    if is_win:
        _write_text_lf(
            mask_bin / "python3",
            '#!/usr/bin/env bash\necho "HOST PYTHON3 MASKED" >&2\nexit 1\n',
            executable=True,
        )
        _write_text_crlf(mask_bin / "python3.cmd", "@echo off\necho HOST PYTHON MASKED 1>&2\nexit /b 1\n")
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


def _unescape_desktop_string(value: str) -> str:
    """Apply Freedesktop desktop-entry layer-1 string unescaping before Exec parsing."""
    out: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            nxt = value[i + 1]
            if nxt == "s":
                out.append(" ")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append("\\" + nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_desktop_exec(desktop_file: Path) -> str:
    """Parse Freedesktop `Exec=` path with layer-1 string and layer-2 Exec unescaping."""
    exec_val = ""
    for line in desktop_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("Exec="):
            exec_val = line[len("Exec="):].strip()
            break
    if not exec_val:
        raise AssertionError(f"Missing Exec= entry in {desktop_file}")
    layer1 = _unescape_desktop_string(exec_val)
    if layer1.startswith('"'):
        # Parse first double-quoted Exec token per Freedesktop rules: \\, \", \`, \$
        buf: list[str] = []
        i = 1
        n = len(layer1)
        closed = False
        while i < n:
            ch = layer1[i]
            if ch == "\\" and i + 1 < n and layer1[i + 1] in ('"', "`", "$", "\\"):
                buf.append(layer1[i + 1])
                i += 2
                continue
            if ch == '"':
                closed = True
                break
            buf.append(ch)
            i += 1
        if not closed:
            raise AssertionError(f"Unterminated quoted Exec= entry in {desktop_file}: {exec_val!r}")
        token = "".join(buf)
        if not token:
            raise AssertionError(f"Empty parsed Exec= entry in {desktop_file}: {exec_val!r}")
        return token.replace("%%", "%")
    parts = shlex.split(layer1, posix=True)
    if not parts:
        raise AssertionError(f"Empty parsed Exec= entry in {desktop_file}: {exec_val!r}")
    return parts[0].replace("%%", "%")


def _query_runtime_contracts(
    py_exe: Path,
    cfg_path: Path,
    *,
    env: dict[str, str],
    cwd: Path,
    isolated: bool,
) -> dict[str, Any]:
    """Dynamically derive MCP tools, expected daemons, static web assets, version, and data prefix."""
    script = "\n".join(
        [
            "import importlib, json, pkgutil, sys, sysconfig",
            "from pathlib import Path",
            "import lts_fleet",
            "imported_mods = []",
            "for _mod in pkgutil.walk_packages(lts_fleet.__path__, prefix='lts_fleet.'):",
            "    importlib.import_module(_mod.name)",
            "    imported_mods.append(_mod.name)",
            "from lts_fleet.config import FleetConfig",
            "from lts_fleet.daemon_ctl import expected_daemons",
            "from lts_fleet.gui_server import _STATIC_ASSETS, _WEB_DIR",
            "from lts_fleet.mcp_server import _build_tool_definitions, SERVER_NAME",
            "cfg = FleetConfig.load(explicit_path=sys.argv[1])",
            "tools = [t['name'] for t in _build_tool_definitions()]",
            "daemons = [d.name for d in expected_daemons(cfg)]",
            "static_sizes = {k: (Path(_WEB_DIR) / v[0]).stat().st_size for k, v in _STATIC_ASSETS.items()}",
            "print(json.dumps({",
            "    'version': lts_fleet.__version__,",
            "    'file': str(Path(lts_fleet.__file__).resolve()),",
            "    'data_prefix': str(Path(sysconfig.get_path('data')).resolve()),",
            "    'server_name': SERVER_NAME,",
            "    'imported_module_count': len(imported_mods),",
            "    'mcp_tools': tools,",
            "    'expected_daemons': daemons,",
            "    'static_assets': sorted(_STATIC_ASSETS.keys()),",
            "    'static_sizes': static_sizes,",
            "}))",
        ]
    )
    flags = ["-I", "-X", "utf8"] if isolated else ["-X", "utf8"]
    out = subprocess.check_output(
        [str(py_exe), *flags, "-c", script, str(cfg_path)],
        cwd=str(cwd),
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        **_WIN_SUBPROCESS_KWARGS,
    ).strip()
    data = json.loads(out)
    if not data.get("mcp_tools") or not isinstance(data["mcp_tools"], list):
        raise AssertionError(f"Derived MCP tool list is empty: {data!r}")
    if not data.get("expected_daemons") or not isinstance(data["expected_daemons"], list):
        raise AssertionError(f"Derived expected daemon list is empty: {data!r}")
    if not data.get("static_assets") or not isinstance(data["static_assets"], list):
        raise AssertionError(f"Derived static asset list is empty: {data!r}")
    return data


def _pinned_rule_paths_from_pin_json(raw_pin: bytes) -> list[str]:
    data = json.loads(raw_pin.decode("utf-8", errors="replace"))
    files_map = data.get("files") if isinstance(data, dict) else {}
    if not isinstance(files_map, dict):
        return []
    return sorted(
        k.replace("\\", "/")
        for k in files_map
        if isinstance(k, str) and k.replace("\\", "/").startswith("rules/") and k.endswith(".json")
    )


def _is_forbidden_sdist_member(name: str) -> bool:
    norm = name.replace("\\", "/").strip("/")
    low = norm.lower()
    parts = low.split("/")
    rel_parts = parts[1:] if len(parts) > 1 else parts
    if not rel_parts:
        return False
    if "docs/assets" in "/".join(rel_parts):
        return True
    if "/".join(rel_parts[:2]) == "prompts/ready":
        return True
    if rel_parts[0] in ("claims", "pack"):
        return True
    base = rel_parts[-1]
    if base in (".env", "armada.db", "armada.db-wal", "armada.db-shm"):
        return True
    if base.endswith((".key", ".pem")):
        return True
    return False


def _verify_dist_artifacts(
    dist_dir: Path,
    expected_version: str,
    *,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Validate wheel/sdist metadata, required `pack_pin.json`/`rules/*.json`/assets, and exclusions."""
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    info: dict[str, Any] = {"wheels": [w.name for w in wheels], "sdists": [s.name for s in sdists]}
    df_map: dict[str, list[str]] = {}
    if repo_root is not None and (repo_root / "pyproject.toml").is_file():
        df_map = _parse_pyproject_data_files(repo_root / "pyproject.toml")

    if wheels:
        if len(wheels) != 1:
            raise AssertionError(f"Expected 1 wheel in {dist_dir}, found {wheels}")
        with zipfile.ZipFile(wheels[0], "r") as zf:
            names = [n.replace("\\", "/") for n in zf.namelist()]
            name_set = set(names)
            meta_names = [
                n for n in names
                if len(n.rstrip("/").split("/")) == 2
                and n.split("/")[0].endswith(".dist-info")
                and n.split("/")[1] == "METADATA"
            ]
            if len(meta_names) != 1:
                raise AssertionError(f"Expected 1 METADATA in {wheels[0].name}, found {meta_names}")
            meta = zf.read(meta_names[0]).decode("utf-8", errors="replace")
            whl_ver = ""
            for ln in meta.splitlines():
                if not ln.strip():
                    break
                if ln.lower().startswith("version:"):
                    whl_ver = ln.split(":", 1)[1].strip()
                    break
            if not _PEP440_RE.match(whl_ver):
                raise AssertionError(f"Wheel version {whl_ver!r} is not valid PEP 440")
            if expected_version and whl_ver != expected_version:
                raise AssertionError(f"Wheel version {whl_ver!r} != expected {expected_version!r}")
            info["wheel_version"] = whl_ver

            data_prefix = f"{meta_names[0].split('/')[0][:-len('.dist-info')]}.data/data/"
            pin_member = f"{data_prefix}share/lefttosolve-fleet/pack_pin.json"
            if pin_member not in name_set:
                raise AssertionError(f"Wheel {wheels[0].name} missing required data file: {pin_member}")
            pinned_rules = _pinned_rule_paths_from_pin_json(zf.read(pin_member))
            missing_whl_rules = [
                rel for rel in pinned_rules
                if f"{data_prefix}share/lefttosolve-fleet/{rel}" not in name_set
            ]
            if missing_whl_rules:
                raise AssertionError(
                    f"Wheel {wheels[0].name} missing pinned rules/*.json under share/lefttosolve-fleet/: {missing_whl_rules}"
                )
            if repo_root is not None:
                for dest, patterns in df_map.items():
                    dest_norm = dest.replace("\\", "/").strip("/")
                    if not dest_norm.startswith("share/lefttosolve-fleet"):
                        continue
                    for pat in patterns:
                        matches = sorted(Path(p) for p in glob.glob(str(repo_root / pat)) if Path(p).is_file())
                        for src_fp in matches:
                            member = f"{data_prefix}{dest_norm}/{src_fp.name}"
                            if member not in name_set:
                                raise AssertionError(f"Wheel {wheels[0].name} missing data-file member: {member}")
                web_dir = repo_root / "lts_fleet" / "web"
                if web_dir.is_dir():
                    for wf in sorted(web_dir.iterdir()):
                        if wf.is_file() and f"lts_fleet/web/{wf.name}" not in name_set:
                            raise AssertionError(f"Wheel {wheels[0].name} missing web asset: lts_fleet/web/{wf.name}")
            else:
                for req_web in ("lts_fleet/web/index.html", "lts_fleet/web/app.js", "lts_fleet/web/app.css"):
                    if req_web not in name_set:
                        raise AssertionError(f"Wheel {wheels[0].name} missing web asset: {req_web}")

    if sdists:
        if len(sdists) != 1:
            raise AssertionError(f"Expected 1 sdist in {dist_dir}, found {sdists}")
        with tarfile.open(sdists[0], "r:gz") as tf:
            names = [n.replace("\\", "/") for n in tf.getnames()]
            name_set = set(names)
            leaked = [n for n in names if _is_forbidden_sdist_member(n)]
            if leaked:
                raise AssertionError(f"Forbidden assets/local state found in sdist {sdists[0].name}: {leaked[:5]}")
            pkg_infos = [n for n in names if len(n.split("/")) == 2 and n.endswith("/PKG-INFO")]
            if len(pkg_infos) != 1:
                raise AssertionError(f"Expected 1 PKG-INFO in {sdists[0].name}, found {pkg_infos}")
            top_prefix = pkg_infos[0].split("/", 1)[0]
            raw_info = tf.extractfile(pkg_infos[0])
            assert raw_info is not None
            pkg_txt = raw_info.read().decode("utf-8", errors="replace")
            sdist_ver = ""
            for ln in pkg_txt.splitlines():
                if not ln.strip():
                    break
                if ln.lower().startswith("version:"):
                    sdist_ver = ln.split(":", 1)[1].strip()
                    break
            if expected_version and sdist_ver != expected_version:
                raise AssertionError(f"sdist version {sdist_ver!r} != expected {expected_version!r}")
            info["sdist_version"] = sdist_ver

            pin_member = f"{top_prefix}/pack_pin.json"
            if pin_member not in name_set:
                raise AssertionError(f"sdist {sdists[0].name} missing required file: pack_pin.json")
            raw_pin_f = tf.extractfile(pin_member)
            assert raw_pin_f is not None
            pinned_rules = _pinned_rule_paths_from_pin_json(raw_pin_f.read())
            missing_sdist_rules = [
                rel for rel in pinned_rules
                if f"{top_prefix}/{rel}" not in name_set
            ]
            if missing_sdist_rules:
                raise AssertionError(
                    f"sdist {sdists[0].name} missing pinned rules/*.json: {missing_sdist_rules}"
                )
            if repo_root is not None:
                for dest, patterns in df_map.items():
                    dest_norm = dest.replace("\\", "/").strip("/")
                    if not dest_norm.startswith("share/lefttosolve-fleet"):
                        continue
                    for pat in patterns:
                        matches = sorted(Path(p) for p in glob.glob(str(repo_root / pat)) if Path(p).is_file())
                        for src_fp in matches:
                            rel_posix = src_fp.relative_to(repo_root).as_posix()
                            member = f"{top_prefix}/{rel_posix}"
                            if member not in name_set:
                                raise AssertionError(f"sdist {sdists[0].name} missing data-file member: {rel_posix}")
                web_dir = repo_root / "lts_fleet" / "web"
                if web_dir.is_dir():
                    for wf in sorted(web_dir.iterdir()):
                        if wf.is_file() and f"{top_prefix}/lts_fleet/web/{wf.name}" not in name_set:
                            raise AssertionError(f"sdist {sdists[0].name} missing web asset: lts_fleet/web/{wf.name}")
                for mjs in sorted((repo_root / "tests").glob("*.mjs")) if (repo_root / "tests").is_dir() else []:
                    rel_posix = mjs.relative_to(repo_root).as_posix()
                    if f"{top_prefix}/{rel_posix}" not in name_set:
                        raise AssertionError(f"sdist {sdists[0].name} missing JS test: {rel_posix}")
                harvest_dir = repo_root / "docs" / "releases" / "harvest"
                if harvest_dir.is_dir():
                    for hf in sorted(harvest_dir.glob("*.json")):
                        rel_posix = hf.relative_to(repo_root).as_posix()
                        if f"{top_prefix}/{rel_posix}" not in name_set:
                            raise AssertionError(f"sdist {sdists[0].name} missing harvest receipt: {rel_posix}")
            else:
                for req_web in ("lts_fleet/web/index.html", "lts_fleet/web/app.js", "lts_fleet/web/app.css"):
                    if f"{top_prefix}/{req_web}" not in name_set:
                        raise AssertionError(f"sdist {sdists[0].name} missing web asset: {req_web}")
    return info


def _verify_workspace_and_data_files(
    *,
    ws: Path,
    data_prefix: Path,
    repo_root: Path | None,
    submitters: int,
    workers: int,
) -> list[str]:
    """Verify materialized workspace assets & installed data-files derived from `pyproject.toml`."""
    checked: list[str] = []
    if repo_root is not None and (repo_root / "pyproject.toml").is_file():
        df_map = _parse_pyproject_data_files(repo_root / "pyproject.toml")
        for dest, patterns in df_map.items():
            dest_norm = dest.replace("\\", "/").strip("/")
            if not dest_norm.startswith("share/lefttosolve-fleet"):
                continue
            sub_rel = dest_norm[len("share/lefttosolve-fleet"):].strip("/")
            for pat in patterns:
                matches = sorted(
                    Path(p) for p in glob.glob(str(repo_root / pat))
                    if Path(p).is_file()
                )
                if not matches:
                    raise AssertionError(f"data-files pattern {pat!r} in pyproject.toml matched no files under {repo_root}")
                for src_fp in matches:
                    # Installed data-files check inside prefix
                    inst_fp = (data_prefix / dest_norm / src_fp.name)
                    if not inst_fp.is_file():
                        raise AssertionError(f"Missing installed data-file: {inst_fp} (from {pat})")
                    checked.append(str(inst_fp))
                    # Workspace materialization check for prompts/, docs/, extras/
                    top = sub_rel.split("/", 1)[0] if sub_rel else ""
                    if top in ("prompts", "docs", "extras"):
                        ws_fp = ws / sub_rel / src_fp.name
                        if not ws_fp.is_file():
                            raise AssertionError(f"Missing materialized workspace asset: {ws_fp}")
                        checked.append(str(ws_fp))

    # Verify generated ready prompts match worker count
    ready_dir = ws / "prompts" / "ready"
    for req_ready in (ready_dir / "overseer.md", ready_dir / "overseer-antigravity.md", ready_dir / "solver-a.md"):
        if not req_ready.is_file():
            raise AssertionError(f"Expected generated prompt missing: {req_ready}")
    solver_a = (ready_dir / "solver-a.md").read_text(encoding="utf-8")
    if "<WORKER_ID>" in solver_a:
        raise AssertionError("Unreplaced <WORKER_ID> placeholder in prompts/ready/solver-a.md")
    if workers >= 2:
        last_id = chr(ord("a") + workers - 1) if workers <= 26 else ""
        if last_id:
            last_prompt = ready_dir / f"solver-{last_id}.md"
            if not last_prompt.is_file():
                raise AssertionError(f"Expected generated solver prompt missing: {last_prompt}")
            last_txt = last_prompt.read_text(encoding="utf-8")
            if "<WORKER_ID>" in last_txt:
                raise AssertionError(f"Unreplaced <WORKER_ID> placeholder in {last_prompt}")
    if submitters < 1:
        raise AssertionError(f"Invalid submitters count: {submitters}")
    return checked


def _find_git_bash() -> str:
    found = shutil.which("bash") or ""
    if found and "system32\\bash.exe" not in found.lower() and "windowsapps\\bash.exe" not in found.lower():
        return found
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ):
        if Path(cand).is_file():
            return cand
    return ""


def _run_bundle_launcher_checks(
    *,
    bundle_root: Path,
    target: str,
    expected_version: str,
    ws: Path,
    cfg_p: Path,
    poison_env: dict[str, str],
    td_root: Path,
) -> None:
    is_win = target.startswith("windows")
    cli = bundle_root / "bin" / ("lts-fleet.cmd" if is_win else "lts-fleet")
    gui_cli = bundle_root / "bin" / ("lts-fleet-gui.cmd" if is_win else "lts-fleet-gui")

    if is_win:
        for bash_shim in (bundle_root / "bin" / "lts-fleet", bundle_root / "bin" / "lts-fleet-gui"):
            if not bash_shim.is_file():
                raise AssertionError(f"Missing Windows Git Bash shim: {bash_shim}")
        win_gui_cmd = bundle_root / "LeftToSolve Fleet.cmd"
        if not win_gui_cmd.is_file():
            raise AssertionError(f"Missing Windows GUI launcher: {win_gui_cmd}")
        win_cmd_txt = win_gui_cmd.read_text(encoding="utf-8")
        if ":scan_args" in win_cmd_txt:
            raise AssertionError("LeftToSolve Fleet.cmd must not use legacy :scan_args batch parsing loop")
        if ":run_tray" not in win_cmd_txt or "runtime\\pythonw.exe" not in win_cmd_txt:
            raise AssertionError("LeftToSolve Fleet.cmd missing :run_tray / runtime\\pythonw.exe branch")
        if "HOMEDRIVE" not in win_cmd_txt or "HOMEPATH" not in win_cmd_txt:
            raise AssertionError("LeftToSolve Fleet.cmd missing unset USERPROFILE fallback guard")

        cmd_env = dict(poison_env)
        cmd_env["PATH"] = f'"C:\\NonExistent\\A&B\\bin";{cmd_env.get("PATH", "")}'

        # Exercise bin/lts-fleet.cmd with spaced --config path and `&` in PATH
        spaced_dir = td_root / "cfg with spaces"
        spaced_dir.mkdir(parents=True, exist_ok=True)
        spaced_cfg = spaced_dir / "fleet.config.json"
        shutil.copy2(cfg_p, spaced_cfg)
        spaced_chk = subprocess.run(
            [str(cli), "--config", str(spaced_cfg), "overseer", "check-config", "--json"],
            cwd=str(ws),
            env=cmd_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
            **_WIN_SUBPROCESS_KWARGS,
        )
        if spaced_chk.returncode != 0:
            raise AssertionError(
                f"bin/lts-fleet.cmd failed with spaced --config + '&' in PATH: "
                f"rc={spaced_chk.returncode} stdout={spaced_chk.stdout!r} stderr={spaced_chk.stderr!r}"
            )
        spaced_data = json.loads(spaced_chk.stdout or "{}")
        if not spaced_data.get("ok"):
            raise AssertionError(f"Spaced --config check-config returned not ok: {spaced_data!r}")

        gui_cmd_ver = subprocess.check_output(
            [str(gui_cli), "--version"],
            cwd=str(ws),
            env=cmd_env,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        ).strip()
        if gui_cmd_ver != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"bin/lts-fleet-gui.cmd --version failed: {gui_cmd_ver!r}")

        # Exercise LeftToSolve Fleet.cmd with `&` in PATH and non-interactive --version (no pause hang)
        no_prof_env = dict(cmd_env)
        no_prof_env.pop("LTS_NO_PAUSE", None)
        no_prof_env.pop("USERPROFILE", None)
        no_prof_env.pop("HOMEDRIVE", None)
        no_prof_env.pop("HOMEPATH", None)
        win_cmd_ver = subprocess.check_output(
            [str(win_gui_cmd), "--version"],
            cwd=str(ws),
            env=no_prof_env,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        ).strip()
        if win_cmd_ver != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(
                f"LeftToSolve Fleet.cmd failed under spaced/paren path + quoted '&' PATH + unset USERPROFILE: {win_cmd_ver!r}"
            )

        # Regression check: quoted --config="... with spaces ..." and embedded '&' must not break out of cmd.exe quotes
        quoted_spaced_arg = f'--config="{spaced_cfg}"'
        quoted_amp_arg = f'--config="{td_root / "A&echo SMOKE_INJECTED" / "fleet.config.json"}"'
        for test_arg in (quoted_spaced_arg, quoted_amp_arg):
            raw_cmd = f'cmd.exe /d /s /c ""{win_gui_cmd}" {test_arg} --no-browser --version"'
            q_res = subprocess.run(
                raw_cmd,
                cwd=str(ws),
                env=no_prof_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
                **_WIN_SUBPROCESS_KWARGS,
            )
            combined = f"{q_res.stdout or ''}\n{q_res.stderr or ''}"
            if (
                q_res.returncode != 0
                or (q_res.stdout or "").strip() != f"lefttosolve-fleet {expected_version}"
                or "SMOKE_INJECTED" in combined
            ):
                raise AssertionError(
                    f"LeftToSolve Fleet.cmd failed quoted arg test ({test_arg!r}): "
                    f"rc={q_res.returncode} stdout={q_res.stdout!r} stderr={q_res.stderr!r}"
                )

        # Exercise Windows Git Bash shims if bash is available
        bash_bin = _find_git_bash()
        if bash_bin:
            for shim_name in ("lts-fleet", "lts-fleet-gui"):
                bash_ver = subprocess.check_output(
                    [bash_bin, str(bundle_root / "bin" / shim_name), "--version"],
                    cwd=str(ws),
                    env=poison_env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    **_WIN_SUBPROCESS_KWARGS,
                ).strip()
                if bash_ver != f"lefttosolve-fleet {expected_version}":
                    raise AssertionError(f"Windows Git Bash shim {shim_name} failed: {bash_ver!r}")
        return

    # POSIX: symlinked CLI outside the bundle must dereference $0 cleanly
    ext_bin = td_root / "external_bin"
    ext_bin.mkdir(parents=True, exist_ok=True)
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
        temp_home = td_root / "temp_home"
        temp_home.mkdir(parents=True, exist_ok=True)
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
        exec_target = Path(_parse_desktop_exec(desktop_entry))
        lin_gui = bundle_root / "lefttosolve-fleet-gui"
        if exec_target.resolve() != lin_gui.resolve():
            raise AssertionError(
                f"Linux .desktop Exec= parsed to {exec_target!r}, expected {lin_gui!r}"
            )
        lin_gui_ver = subprocess.check_output(
            [str(exec_target), "--version"],
            cwd=str(ws),
            env=desk_env,
            text=True,
            timeout=30,
        ).strip()
        if lin_gui_ver != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"lefttosolve-fleet-gui --version failed: {lin_gui_ver!r}")
        gui_sh_txt = lin_gui.read_text(encoding="utf-8")
        if "lefttosolve-fleet-gui.log.XXXXXX" not in gui_sh_txt:
            raise AssertionError("lefttosolve-fleet-gui missing BSD/BusyBox-safe mktemp template")
        if ">>" not in gui_sh_txt or "/#bootstrap=" not in gui_sh_txt:
            raise AssertionError("lefttosolve-fleet-gui missing append logging / bootstrap redaction")
        xdg_state = td_root / "xdg_state"
        xdg_state.mkdir(parents=True, exist_ok=True)
        xdg_env = dict(desk_env)
        xdg_env["XDG_STATE_HOME"] = str(xdg_state)
        xdg_env["LTS_NO_GUI_DIALOG"] = "1"
        lin_err = subprocess.run(
            [str(exec_target), "--no-browser", "--bogus-smoke-flag"],
            cwd=str(ws),
            env=xdg_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if lin_err.returncode == 0:
            raise AssertionError("lefttosolve-fleet-gui unexpectedly succeeded with --bogus-smoke-flag")
        if (xdg_state / "gui.log").exists():
            raise AssertionError("lefttosolve-fleet-gui wrote gui.log directly under $XDG_STATE_HOME")
        lin_log = xdg_state / "lefttosolve-fleet" / "gui.log"
        if not lin_log.is_file() or lin_log.stat().st_size == 0:
            raise AssertionError(f"lefttosolve-fleet-gui did not write startup log to {lin_log}")
    elif target.startswith("macos"):
        app_src = bundle_root / "LeftToSolve Fleet.app"
        if not app_src.is_dir():
            raise AssertionError(f"Missing macOS .app bundle: {app_src}")
        iso_apps = td_root / "isolated_apps"
        iso_apps.mkdir(parents=True, exist_ok=True)
        iso_app = iso_apps / "LeftToSolve Fleet.app"
        shutil.copytree(app_src, iso_app, symlinks=True)
        iso_exec = iso_app / "Contents" / "MacOS" / "LeftToSolve Fleet"
        iso_bin_cli = iso_app / "Contents" / "Resources" / "bin" / "lts-fleet"
        iso_bin_gui = iso_app / "Contents" / "Resources" / "bin" / "lts-fleet-gui"
        for shim in (iso_bin_cli, iso_bin_gui):
            if not shim.is_file():
                raise AssertionError(f"Missing standalone macOS .app shim: {shim}")
        app_ver = subprocess.check_output(
            [str(iso_exec), "-psn_0_12345", "--version"],
            cwd=str(ws),
            env=poison_env,
            text=True,
            timeout=30,
        ).strip()
        if app_ver != f"lefttosolve-fleet {expected_version}":
            raise AssertionError(f"Isolated LeftToSolve Fleet.app failed (-psn_* + --version): {app_ver!r}")
        # Verify isolated .app `harness register --all --dry-run --json` works cleanly
        iso_reg = subprocess.run(
            [str(iso_bin_cli), "--config", str(cfg_p), "harness", "register", "--all", "--dry-run", "--json"],
            cwd=str(ws),
            env=poison_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if iso_reg.returncode != 0:
            raise AssertionError(
                f"Isolated .app `harness register --all --dry-run --json` failed: "
                f"rc={iso_reg.returncode} stdout={iso_reg.stdout!r} stderr={iso_reg.stderr!r}"
            )
        reg_data = json.loads(iso_reg.stdout or "{}")
        valid_reg = isinstance(reg_data, dict) or (
            isinstance(reg_data, list)
            and bool(reg_data)
            and all(isinstance(item, dict) and item.get("ok") is True for item in reg_data)
        )
        if not valid_reg:
            raise AssertionError(f"Unexpected harness register JSON payload: {reg_data!r}")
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
        mac_home = td_root / "mac_home"
        mac_home.mkdir(parents=True, exist_ok=True)
        mac_env = dict(poison_env)
        mac_env["HOME"] = str(mac_home)
        mac_env["LTS_NO_GUI_DIALOG"] = "1"
        mac_err = subprocess.run(
            [str(cmd_launcher), "--no-browser", "--bogus-smoke-flag"],
            cwd=str(ws),
            env=mac_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if mac_err.returncode == 0:
            raise AssertionError("LeftToSolve Fleet.command unexpectedly succeeded with --bogus-smoke-flag")
        mac_log = mac_home / "Library" / "Logs" / "LeftToSolveFleet" / "gui.log"
        if not mac_log.is_file() or mac_log.stat().st_size == 0:
            raise AssertionError(f"LeftToSolve Fleet.command did not write startup log to {mac_log}")


def _resolve_installed_cli(py_exe: Path) -> Path:
    scripts_dir = py_exe.parent
    exe_name = "lts-fleet.exe" if sys.platform == "win32" else "lts-fleet"
    sibling = scripts_dir / exe_name
    if sibling.is_file():
        return sibling
    found = shutil.which("lts-fleet")
    if found:
        return Path(found)
    raise FileNotFoundError(f"Could not locate installed `lts-fleet` CLI next to {py_exe} or on PATH")


def _run_smoke_core(
    *,
    mode: str,
    py_exe: Path,
    cli: Path,
    gui_cli: Path | None,
    bundle_root: Path | None,
    repo_root: Path | None,
    target: str,
    expected_version: str,
    extract_root: Path | None,
    no_gui: bool,
    submitters: int,
    workers: int,
) -> dict[str, Any]:
    is_bundle = mode == "bundle"
    is_win = target.startswith("windows") if is_bundle else (sys.platform == "win32")

    with tempfile.TemporaryDirectory() as td:
        td_root = Path(td).resolve()
        ws = td_root / "workspace"
        ws.mkdir()

        run_env = os.environ.copy()
        for k in ("LTS_FLEET_CONFIG", "OMA_GITHUB_HANDLE", "LTS_AGGRESSIVENESS"):
            run_env.pop(k, None)
        run_env["LTS_NO_PAUSE"] = "1"
        run_env["LTS_NO_GUI_DIALOG"] = "1"

        if is_bundle:
            assert bundle_root is not None
            # Plant decoy lts_fleet in CWD and poisoned PYTHONHOME/PYTHONPATH to verify -I isolation
            decoy_pkg = ws / "lts_fleet"
            decoy_pkg.mkdir(parents=True, exist_ok=True)
            (decoy_pkg / "__init__.py").write_text(
                'raise RuntimeError("DECOY lts_fleet imported from CWD!")\n',
                encoding="utf-8",
            )
            poison_dir = td_root / "poison_pythonpath"
            poison_pkg = poison_dir / "lts_fleet"
            poison_pkg.mkdir(parents=True, exist_ok=True)
            (poison_pkg / "__init__.py").write_text(
                'raise RuntimeError("POISON lts_fleet imported from PYTHONPATH!")\n',
                encoding="utf-8",
            )
            run_env["PYTHONHOME"] = str(td_root / "nonexistent_pythonhome")
            run_env["PYTHONPATH"] = str(poison_dir)

        # 1. Verify CLI --version (and GUI CLI --version for bundles)
        ver_out = subprocess.check_output(
            [str(cli), "--version"],
            cwd=str(ws),
            env=run_env,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        ).strip()
        if not ver_out.startswith("lefttosolve-fleet "):
            raise AssertionError(f"Unexpected --version output: {ver_out!r}")
        cli_ver = ver_out.split(" ", 1)[1].strip()
        if expected_version and cli_ver != expected_version:
            raise AssertionError(f"CLI version {cli_ver!r} != expected {expected_version!r}")
        eff_ver = expected_version or cli_ver

        if gui_cli is not None:
            gui_ver_out = subprocess.check_output(
                [str(gui_cli), "--version"],
                cwd=str(ws),
                env=run_env,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                **_WIN_SUBPROCESS_KWARGS,
            ).strip()
            if gui_ver_out != f"lefttosolve-fleet {eff_ver}":
                raise AssertionError(f"Unexpected GUI CLI --version output: {gui_ver_out!r}")

        # 2. Verify resources --compare
        subprocess.run(
            [str(cli), "resources", "--compare"],
            cwd=str(ws),
            env=run_env,
            check=True,
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        )

        # 3. Verify init --non-interactive --skip-clone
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
                str(workers),
                "--submitters",
                str(submitters),
            ],
            cwd=str(ws),
            env=run_env,
            check=True,
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        )
        cfg_data = json.loads(cfg_p.read_text(encoding="utf-8"))
        if (
            cfg_data.get("schema_version") != 2
            or not isinstance(cfg_data.get("pools"), list)
            or not cfg_data["pools"]
            or not isinstance(cfg_data.get("submission"), dict)
            or cfg_data["submission"].get("submitters") != submitters
        ):
            raise AssertionError(f"Unexpected config schema from init: {cfg_data!r}")

        # 4. Dynamically derive runtime contracts from target Python
        contracts = _query_runtime_contracts(
            py_exe,
            cfg_p,
            env=run_env,
            cwd=ws,
            isolated=is_bundle,
        )
        if contracts["version"] != eff_ver:
            raise AssertionError(
                f"Package __version__ {contracts['version']!r} != CLI version {eff_ver!r}"
            )
        if is_bundle:
            assert bundle_root is not None
            contain_root = (extract_root or bundle_root).resolve()
            if not Path(contracts["file"]).resolve().is_relative_to(contain_root):
                raise AssertionError(
                    f"Embedded Python imported lts_fleet outside bundle: {contracts['file']!r}"
                )
            for req_doc in ("LICENSE", "AGENTS.md", "CLAUDE.md"):
                if not (bundle_root / req_doc).is_file():
                    raise AssertionError(f"Missing required root doc in bundle: {bundle_root / req_doc}")
            if not (bundle_root / "docs").is_dir():
                raise AssertionError(f"Missing docs/ directory at bundle root: {bundle_root / 'docs'}")

        # 5. Verify workspace assets & installed data-files derived from pyproject.toml
        checked_assets = _verify_workspace_and_data_files(
            ws=ws,
            data_prefix=Path(contracts["data_prefix"]),
            repo_root=repo_root,
            submitters=submitters,
            workers=workers,
        )

        # 6. Platform launcher checks for bundle mode
        if is_bundle:
            assert bundle_root is not None
            _run_bundle_launcher_checks(
                bundle_root=bundle_root,
                target=target,
                expected_version=eff_ver,
                ws=ws,
                cfg_p=cfg_p,
                poison_env=run_env,
                td_root=td_root,
            )

        # 7. Bundle-mode doctor check with host Python masked from PATH
        bash_probe_checked = False
        if is_bundle:
            assert bundle_root is not None
            contain_root = (extract_root or bundle_root).resolve()
            mask_env = _build_host_python_mask_env(run_env, td_root / "mask_python_bin", is_win=is_win)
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
                **_WIN_SUBPROCESS_KWARGS,
            )
            doc_out = doc_res.stdout or ""
            if "=== LeftToSolve Fleet Doctor" not in doc_out or "Doctor summary:" not in doc_out:
                raise AssertionError(
                    f"doctor failed: rc={doc_res.returncode} stdout={doc_out!r} stderr={doc_res.stderr!r}"
                )
            m_sum = re.search(r"Doctor summary:\s+(\d+)\s+error\(s\),\s+(\d+)\s+warning\(s\)\.", doc_out)
            if not m_sum:
                raise AssertionError(f"Could not parse doctor summary line:\n{doc_out}")
            doc_errors = int(m_sum.group(1))
            expected_doc_rc = 1 if doc_errors > 0 else 0
            if doc_res.returncode != expected_doc_rc:
                raise AssertionError(
                    f"doctor returncode {doc_res.returncode} != expected {expected_doc_rc} (errors={doc_errors}):\n{doc_out}"
                )
            if not any("[OK]" in ln and "Python 3." in ln for ln in doc_out.splitlines()):
                raise AssertionError(f"doctor did not report embedded Python 3.x:\n{doc_out}")
            has_bash_ok = any("[OK]" in ln and "bash:" in ln for ln in doc_out.splitlines())
            if not is_win and not has_bash_ok:
                raise AssertionError(f"doctor did not report [OK] bash on POSIX bundle:\n{doc_out}")
            if has_bash_ok:
                err_py_lines = [
                    ln for ln in doc_out.splitlines()
                    if "[ERR]" in ln and "python3" in ln.lower()
                ]
                if err_py_lines:
                    raise AssertionError(
                        f"doctor bash_runtime failed python3 check with host Python masked:\n{doc_out}"
                    )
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
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    **_WIN_SUBPROCESS_KWARGS,
                ).strip()
                if not bash_probe or not Path(bash_probe).resolve().is_relative_to(contain_root):
                    raise AssertionError(
                        f"bash python3 under resolve_oma_env did not resolve inside bundle: {bash_probe!r}"
                    )
                bash_probe_checked = True

        # 8. Verify daemon status/down CLI plumbing against dynamically derived daemon list
        expected_daemons: list[str] = contracts["expected_daemons"]
        up_st = subprocess.run(
            [str(cli), "--config", str(cfg_p), "up", "--status", "--json"],
            cwd=str(ws),
            env=run_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
            **_WIN_SUBPROCESS_KWARGS,
        )
        up_data = json.loads(up_st.stdout or "{}")
        if (
            up_st.returncode != 1
            or up_data.get("expected_count") != len(expected_daemons)
            or up_data.get("running_count") != 0
            or "daemons" not in up_data
        ):
            raise AssertionError(
                f"Unexpected `up --status --json` (expected_daemons={expected_daemons!r}): "
                f"rc={up_st.returncode} out={up_st.stdout!r}"
            )
        subprocess.run(
            [str(cli), "--config", str(cfg_p), "down"],
            cwd=str(ws),
            env=run_env,
            check=True,
            timeout=30,
            **_WIN_SUBPROCESS_KWARGS,
        )

        # 9. Verify `overseer check-config --json` and MCP stdio JSON-RPC (initialize + tools/list)
        chk_res = subprocess.run(
            [str(cli), "--config", str(cfg_p), "overseer", "check-config", "--json"],
            cwd=str(ws),
            env=run_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
            **_WIN_SUBPROCESS_KWARGS,
        )
        chk_data = json.loads(chk_res.stdout or "{}")
        if not chk_data.get("ok") or chk_data.get("schema_version") != 2 or chk_data.get("errors"):
            raise AssertionError(f"Unexpected `overseer check-config --json` result: {chk_data!r}")

        mcp_requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "dist-smoke", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "lts://docs/anti-patterns"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "fleet_sys_status", "arguments": {}},
            },
        ]
        mcp_input = "".join(json.dumps(req) + "\n" for req in mcp_requests)
        mcp_res = subprocess.run(
            [str(cli), "--config", str(cfg_p), "mcp"],
            cwd=str(ws),
            env=run_env,
            input=mcp_input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True,
            **_WIN_SUBPROCESS_KWARGS,
        )
        mcp_lines = [json.loads(ln) for ln in (mcp_res.stdout or "").splitlines() if ln.strip()]
        if len(mcp_lines) != len(mcp_requests):
            raise AssertionError(
                f"Expected {len(mcp_requests)} JSON-RPC responses from `mcp` stdio probe, "
                f"got {len(mcp_lines)}: {mcp_res.stdout!r}"
            )
        init_resp, tools_resp, res_list_resp, res_read_resp, tool_call_resp = mcp_lines
        if (
            init_resp.get("id") != 1
            or init_resp.get("result", {}).get("serverInfo", {}).get("name") != contracts["server_name"]
        ):
            raise AssertionError(f"Unexpected MCP initialize response: {init_resp!r}")
        mcp_tools = tools_resp.get("result", {}).get("tools", [])
        expected_tool_names = set(contracts["mcp_tools"])
        actual_tool_names = {t.get("name") for t in mcp_tools} if isinstance(mcp_tools, list) else set()
        if tools_resp.get("id") != 2 or not isinstance(mcp_tools, list) or actual_tool_names != expected_tool_names:
            raise AssertionError(
                f"MCP tools/list mismatch: expected {len(expected_tool_names)} tools, "
                f"missing={sorted(expected_tool_names - actual_tool_names)}, "
                f"extra={sorted(actual_tool_names - expected_tool_names)}"
            )
        mcp_resources = res_list_resp.get("result", {}).get("resources", [])
        res_uris = {r.get("uri") for r in mcp_resources if isinstance(r, dict)}
        for req_uri in (
            "lts://docs/sop",
            "lts://docs/lean4-patterns",
            "lts://docs/anti-patterns",
            "lts://state/hygiene-snapshot",
        ):
            if res_list_resp.get("id") != 3 or req_uri not in res_uris:
                raise AssertionError(
                    f"MCP resources/list missing {req_uri!r}: {sorted(str(u) for u in res_uris)}"
                )
        read_contents = res_read_resp.get("result", {}).get("contents", [])
        if (
            res_read_resp.get("id") != 4
            or res_read_resp.get("error")
            or not isinstance(read_contents, list)
            or not read_contents
            or not str(read_contents[0].get("text") or "").strip()
        ):
            raise AssertionError(f"MCP resources/read lts://docs/anti-patterns failed: {res_read_resp!r}")
        tc_result = tool_call_resp.get("result")
        if (
            tool_call_resp.get("id") != 5
            or tool_call_resp.get("error")
            or not isinstance(tc_result, dict)
            or tc_result.get("isError") is True
        ):
            raise AssertionError(f"MCP tools/call fleet_sys_status failed: {tool_call_resp!r}")

        # 10. Live GUI HTTP API + bootstrap exchange + dynamically derived static web assets
        if not no_gui:
            proc = subprocess.Popen(
                [str(cli), "--config", str(cfg_p), "ui", "--no-browser", "--port", "0"],
                cwd=str(ws),
                env=run_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                **_WIN_SUBPROCESS_KWARGS,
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

                def _get_json(path: str, *, auth_token: str = "") -> dict[str, Any]:
                    req = urllib.request.Request(f"{base}{path}")
                    if auth_token:
                        req.add_header("X-LTS-Token", auth_token)
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        if resp.status != 200:
                            raise AssertionError(f"GET {path} returned {resp.status}")
                        return json.loads(resp.read().decode("utf-8"))

                def _post_json(path: str, payload: dict[str, Any], *, auth_token: str = "") -> dict[str, Any]:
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

                exch = _post_json("/api/auth/exchange", {"bootstrap_token": nonce})
                token = str(exch.get("token") or "").strip()
                if not token or token == nonce:
                    raise AssertionError(f"POST /api/auth/exchange returned invalid token: {exch}")

                with urllib.request.urlopen(f"{base}/", timeout=10) as resp:
                    html = resp.read().decode("utf-8", errors="replace")
                    if resp.status != 200 or "<html" not in html.lower() or "LeftToSolve Fleet" not in html:
                        raise AssertionError(
                            f"GET / did not return expected HTML shell (status={resp.status}, len={len(html)})"
                        )

                static_sizes: dict[str, int] = contracts["static_sizes"]
                for rel_asset in contracts["static_assets"]:
                    static_path = f"/static/{rel_asset}"
                    with urllib.request.urlopen(f"{base}{static_path}", timeout=10) as resp:
                        data = resp.read()
                        exp_sz = int(static_sizes.get(rel_asset, 1))
                        if resp.status != 200 or len(data) != exp_sz or len(data) == 0:
                            raise AssertionError(
                                f"Bundled {static_path} mismatch (status={resp.status}, len={len(data)}, expected={exp_sz})"
                            )

                health = _get_json("/api/health")
                if not health.get("ok"):
                    raise AssertionError(f"Unexpected /api/health payload: {health}")
                try:
                    urllib.request.urlopen(f"{base}/api/bootstrap", timeout=10)
                    raise AssertionError("Unauthenticated GET /api/bootstrap unexpectedly returned 200")
                except urllib.error.HTTPError as exc:
                    if exc.code != 401:
                        raise AssertionError(
                            f"Expected HTTP 401 for unauthenticated GET /api/bootstrap, got {exc.code}"
                        ) from exc
                boot = _get_json("/api/bootstrap", auth_token=token)
                if boot.get("version") != eff_ver:
                    raise AssertionError(f"Unexpected /api/bootstrap version: {boot}")
                ov = _get_json("/api/overview", auth_token=token)
                if "audit" not in ov or "compile_gate" not in ov:
                    raise AssertionError(f"Incomplete /api/overview payload: {list(ov.keys())}")
                pr = _get_json("/api/prompts", auth_token=token)
                if (
                    not isinstance(pr.get("overseer"), dict)
                    or not pr["overseer"].get("required")
                    or len(pr.get("solvers", [])) != workers
                ):
                    raise AssertionError(f"Unexpected /api/prompts payload: {list(pr.keys())}")

                pack_st = _get_json("/api/cargo-pack/status", auth_token=token)
                if not pack_st.get("ok") or not pack_st.get("repo"):
                    raise AssertionError(f"Unexpected /api/cargo-pack/status payload: {pack_st}")
                cargo_scan = _get_json("/api/cargo/scan", auth_token=token)
                if not cargo_scan.get("ok") or not isinstance(cargo_scan.get("candidates"), list):
                    raise AssertionError(f"Unexpected /api/cargo/scan payload: {list(cargo_scan.keys())}")
                for ro_route in (
                    "/api/armada/topology",
                    "/api/armada/findings",
                    "/api/armada/waves",
                    "/api/feeds/transcript?id=overseer:all",
                ):
                    ro_data = _get_json(ro_route, auth_token=token)
                    if not isinstance(ro_data, dict):
                        raise AssertionError(f"Unexpected {ro_route} payload type: {type(ro_data).__name__}")

                spd = _post_json("/api/fleet/speed", {"aggressiveness": "quiet"}, auth_token=token)
                if (
                    not spd.get("ok")
                    or not isinstance(spd.get("config"), dict)
                    or spd["config"].get("aggressiveness") != "quiet"
                ):
                    raise AssertionError(f"Unexpected POST /api/fleet/speed payload: {spd}")
            finally:
                _terminate_proc(proc)
                if reader_thread is not None:
                    reader_thread.join(timeout=2.0)
                if proc.stdout is not None:
                    proc.stdout.close()

    return {
        "mode": mode,
        "version": eff_ver,
        "mcp_tool_count": len(contracts["mcp_tools"]),
        "daemon_count": len(contracts["expected_daemons"]),
        "static_asset_count": len(contracts["static_assets"]),
        "checked_asset_count": len(checked_assets),
        "imported_module_count": int(contracts.get("imported_module_count", 0)),
        "bash_probe_checked": bash_probe_checked,
        "gui_checked": not no_gui,
    }


def _runtime_rel_dir(target: str) -> str:
    if target.startswith("macos"):
        return "LeftToSolve Fleet.app/Contents/Resources/runtime"
    return "runtime"


def run_smoke_checks(
    *,
    mode: str,
    bundle_dir: Path | None = None,
    dist_dir: Path | None = None,
    repo_root: Path | None = None,
    no_gui: bool = False,
    target: str = "",
    expected_version: str = "",
    extract_root: Path | None = None,
) -> dict[str, Any]:
    """Run smoke checks for `installed` (wheel/sdist/venv) or extracted `bundle` mode."""
    if mode not in ("installed", "bundle"):
        raise ValueError(f"Invalid mode {mode!r}; expected 'installed' or 'bundle'")

    resolved_repo: Path | None = None
    if repo_root is not None:
        cand = Path(repo_root).expanduser().resolve()
        if not cand.is_dir():
            raise FileNotFoundError(f"--repo-root does not exist: {cand}")
        resolved_repo = cand
    elif (_DEFAULT_REPO_ROOT / "pyproject.toml").is_file():
        resolved_repo = _DEFAULT_REPO_ROOT

    eff_expected_ver = expected_version or (_read_repo_version(resolved_repo) if resolved_repo else "")

    if mode == "bundle":
        if bundle_dir is None:
            raise ValueError("--bundle-dir is required in --mode bundle")
        b_root = Path(bundle_dir).expanduser().resolve()
        if not b_root.is_dir():
            raise FileNotFoundError(f"--bundle-dir is not a directory: {b_root}")
        eff_target = target or _infer_bundle_target(b_root)
        if not eff_target:
            raise RuntimeError(f"Could not infer portable bundle target for {b_root}")
        is_win = eff_target.startswith("windows")
        rt_root = b_root / Path(_runtime_rel_dir(eff_target))
        py_exe = (rt_root / "python.exe") if is_win else (rt_root / "bin" / "python3")
        cli = b_root / "bin" / ("lts-fleet.cmd" if is_win else "lts-fleet")
        gui_cli = b_root / "bin" / ("lts-fleet-gui.cmd" if is_win else "lts-fleet-gui")
        for req in (py_exe, cli, gui_cli):
            if not req.exists():
                raise AssertionError(f"Missing required bundle component: {req}")
        return _run_smoke_core(
            mode="bundle",
            py_exe=py_exe,
            cli=cli,
            gui_cli=gui_cli,
            bundle_root=b_root,
            repo_root=resolved_repo,
            target=eff_target,
            expected_version=eff_expected_ver,
            extract_root=extract_root,
            no_gui=no_gui,
            submitters=1,
            workers=4,
        )

    # mode == "installed"
    resolved_dist: Path | None = None
    if dist_dir is not None:
        cand_dist = Path(dist_dir).expanduser().resolve()
        if not cand_dist.is_dir():
            raise FileNotFoundError(f"--dist-dir does not exist: {cand_dist}")
        resolved_dist = cand_dist
    elif resolved_repo is not None and (resolved_repo / "dist").is_dir():
        resolved_dist = resolved_repo / "dist"

    dist_info: dict[str, Any] = {}
    if resolved_dist is not None:
        dist_info = _verify_dist_artifacts(resolved_dist, eff_expected_ver, repo_root=resolved_repo)

    wheels = sorted(resolved_dist.glob("*.whl")) if resolved_dist is not None else []
    sdists = sorted(resolved_dist.glob("*.tar.gz")) if resolved_dist is not None else []

    # Check if lts_fleet is already installed in current sys.executable (excluding repo_root cwd imports)
    probe = subprocess.run(
        [sys.executable, "-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('lts_fleet') else 1)"],
        cwd=tempfile.gettempdir(),
        capture_output=True,
        check=False,
        **_WIN_SUBPROCESS_KWARGS,
    )
    has_installed = probe.returncode == 0

    # Always install and smoke-test built wheel/sdist in isolated venvs when --dist-dir is given or wheels exist.
    if dist_dir is None and not wheels and has_installed:
        cli = _resolve_installed_cli(Path(sys.executable))
        res = _run_smoke_core(
            mode="installed",
            py_exe=Path(sys.executable),
            cli=cli,
            gui_cli=None,
            bundle_root=None,
            repo_root=resolved_repo,
            target=_detect_host_target(),
            expected_version=eff_expected_ver,
            extract_root=None,
            no_gui=no_gui,
            submitters=2,
            workers=4,
        )
        res["dist"] = dist_info
        return res

    if not wheels:
        raise RuntimeError(
            "No wheel was found in --dist-dir (and ambient fallback was not applicable)."
        )
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        venv_whl = root / "venv-whl"
        subprocess.run([sys.executable, "-m", "venv", str(venv_whl)], check=True, **_WIN_SUBPROCESS_KWARGS)
        scripts = venv_whl / ("Scripts" if sys.platform == "win32" else "bin")
        vpy = scripts / ("python.exe" if sys.platform == "win32" else "python")
        vcli = scripts / ("lts-fleet.exe" if sys.platform == "win32" else "lts-fleet")
        subprocess.run(
            [str(vpy), "-m", "pip", "install", "--quiet", str(wheels[0])],
            check=True,
            **_WIN_SUBPROCESS_KWARGS,
        )
        res = _run_smoke_core(
            mode="installed",
            py_exe=vpy,
            cli=vcli,
            gui_cli=None,
            bundle_root=None,
            repo_root=resolved_repo,
            target=_detect_host_target(),
            expected_version=eff_expected_ver,
            extract_root=None,
            no_gui=no_gui,
            submitters=2,
            workers=4,
        )
        if sdists:
            venv_sdist = root / "venv-sdist"
            subprocess.run([sys.executable, "-m", "venv", str(venv_sdist)], check=True, **_WIN_SUBPROCESS_KWARGS)
            s_scripts = venv_sdist / ("Scripts" if sys.platform == "win32" else "bin")
            s_py = s_scripts / ("python.exe" if sys.platform == "win32" else "python")
            s_cli = s_scripts / ("lts-fleet.exe" if sys.platform == "win32" else "lts-fleet")
            subprocess.run(
                [str(s_py), "-m", "pip", "install", "--quiet", str(sdists[0])],
                check=True,
                **_WIN_SUBPROCESS_KWARGS,
            )
            sdist_res = _run_smoke_core(
                mode="installed",
                py_exe=s_py,
                cli=s_cli,
                gui_cli=None,
                bundle_root=None,
                repo_root=resolved_repo,
                target=_detect_host_target(),
                expected_version=res["version"],
                extract_root=None,
                no_gui=no_gui,
                submitters=2,
                workers=4,
            )
            res["sdist_checked"] = True
            res["sdist_mcp_tool_count"] = sdist_res["mcp_tool_count"]
        res["dist"] = dist_info
        return res


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Smoke-test installed or portable LeftToSolve Fleet distributions.")
    p.add_argument("--mode", choices=("installed", "bundle"), required=True)
    p.add_argument("--bundle-dir", default="", help="Path to extracted portable bundle directory (--mode bundle)")
    p.add_argument("--dist-dir", default="", help="Optional path to dist/ containing wheel/sdist (--mode installed)")
    p.add_argument("--repo-root", default="", help="Repository root containing pyproject.toml and lts_fleet/")
    p.add_argument("--no-gui", action="store_true", help="Skip live GUI HTTP API smoke checks")
    args = p.parse_args(argv)

    try:
        summary = run_smoke_checks(
            mode=args.mode,
            bundle_dir=Path(args.bundle_dir) if args.bundle_dir else None,
            dist_dir=Path(args.dist_dir) if args.dist_dir else None,
            repo_root=Path(args.repo_root) if args.repo_root else None,
            no_gui=bool(args.no_gui),
        )
    except Exception as exc:
        print(f"Smoke test FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        f"Smoke test PASSED (mode={summary['mode']}, version={summary['version']}, "
        f"mcp_tools={summary['mcp_tool_count']}, daemons={summary['daemon_count']}, "
        f"static_assets={summary['static_asset_count']}, gui={summary['gui_checked']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
