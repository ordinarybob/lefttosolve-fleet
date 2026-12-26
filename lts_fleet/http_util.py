"""Cloudflare-safe HTTP, GitHub CLI, and lefttosolve.com API utilities (stdlib + curl)."""
from __future__ import annotations

import json
import shutil
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import FleetConfig

SITE_BASE = "https://lefttosolve.com"
RAW_BASE = "https://raw.githubusercontent.com/lefttosolve2/open-math-agents/main"


def _curl_bin(cfg: FleetConfig | None = None) -> str | None:
    if cfg:
        return cfg.tool_bin("curl_bin", ("curl.exe", "curl"))
    return shutil.which("curl.exe") or shutil.which("curl")


def http_get_text(
    url: str,
    timeout: int = 12,
    cfg: FleetConfig | None = None,
    method: str = "GET",
) -> tuple[int, str]:
    """Fetch URL using curl (avoids Cloudflare 403 on Python urllib) with stdlib fallback."""
    curl = _curl_bin(cfg)
    if curl:
        cmd = [curl, "-sS", "-L", "--max-time", str(timeout), "-w", "\n%{http_code}"]
        if method.upper() != "GET":
            cmd.extend(["-X", method.upper()])
        cmd.append(url)
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
            out = res.stdout or ""
            body, _, code_str = out.rpartition("\n")
            code = int(code_str.strip()) if code_str.strip().isdigit() else 0
            return code, body
        except Exception:
            return 0, ""

    req = urllib.request.Request(
        url,
        method=method.upper(),
        headers={"User-Agent": "lefttosolve-fleet/0.1 (+https://lefttosolve.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")
    except Exception:
        return 0, ""


def http_get_json(url: str, timeout: int = 12, cfg: FleetConfig | None = None) -> tuple[int, Any]:
    code, body = http_get_text(url, timeout=timeout, cfg=cfg)
    if code == 200 and body.strip():
        try:
            return code, json.loads(body)
        except json.JSONDecodeError:
            return code, None
    return code, None


def download_file(url: str, dst: Path, timeout: int = 12, cfg: FleetConfig | None = None) -> bool:
    code, body = http_get_text(url, timeout=timeout, cfg=cfg)
    if code == 200:
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Always normalize line endings to LF for Lean/OMA lint compatibility
        dst.write_text(body.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        return True
    return False


def query_pending_earliest(
    rel_paths: list[str],
    github_handle: str = "",
    timeout: int = 10,
    cfg: FleetConfig | None = None,
) -> dict[str, dict[str, Any]]:
    """Query lefttosolve.com/api/pending?view=earliest preserving literal commas in `paths`."""
    if not rel_paths:
        return {}
    out: dict[str, dict[str, Any]] = {}
    # Chunk to keep URL length safe (< 4 KiB)
    chunk_size = 40
    for i in range(0, len(rel_paths), chunk_size):
        chunk = rel_paths[i : i + chunk_size]
        # CRITICAL: preserve literal commas (`safe=",/"`) — `%2C` causes HTTP 400 on /api/pending!
        paths_param = urllib.parse.quote(",".join(chunk), safe=",/")
        url = f"{SITE_BASE}/api/pending?view=earliest&paths={paths_param}"
        if github_handle:
            url += f"&by={urllib.parse.quote(github_handle, safe='')}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg)
        if code == 200 and isinstance(data, dict) and isinstance(data.get("earliest"), dict):
            out.update(data["earliest"])
    return out


def fetch_problem_meta(problem_id: str, timeout: int = 8, cfg: FleetConfig | None = None) -> dict[str, Any] | None:
    enc = urllib.parse.quote(problem_id, safe="")
    code, data = http_get_json(f"{SITE_BASE}/api/problems/{enc}", timeout=timeout, cfg=cfg)
    if code == 200 and isinstance(data, dict) and data.get("id"):
        return data
    return None


def release_desk_lease(lease_token: str, reason: str = "other", timeout: int = 6, cfg: FleetConfig | None = None) -> bool:
    tok = (lease_token or "").strip()
    if not tok:
        return False
    url = (
        f"{SITE_BASE}/api/desk/release?"
        f"lease={urllib.parse.quote(tok, safe='')}&reason={urllib.parse.quote(reason, safe='')}"
    )
    code, _ = http_get_text(url, timeout=timeout, cfg=cfg, method="POST")
    return 200 <= code < 300


def run_gh_api(endpoint: str, timeout: int = 15, cfg: FleetConfig | None = None) -> Any | None:
    gh = cfg.tool_bin("gh_bin", ("gh", "gh.exe")) if cfg else (shutil.which("gh") or shutil.which("gh.exe"))
    if not gh:
        return None
    try:
        res = subprocess.run(
            [gh, "api", endpoint],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return None
