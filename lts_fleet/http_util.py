"""Cloudflare-safe UTF-8 HTTP, rate-limit backoff, short-TTL pending cache, and lefttosolve.com API utilities."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import FleetConfig, atomic_write_text, is_valid_github_handle

SITE_BASE = "https://lefttosolve.com"
RAW_BASE = "https://raw.githubusercontent.com/lefttosolve2/open-math-agents/main"

_VALID_PENDING_BY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?$")
_RETRY_AFTER_RE = re.compile(r"^retry-after:\s*(\d+)", re.I | re.M)
_PENDING_URL_MAX_LEN = 5800
_PENDING_CACHE_TTL_SEC = 75.0


def _curl_bin(cfg: FleetConfig | None = None) -> str | None:
    if cfg:
        return cfg.tool_bin("curl_bin", ("curl.exe", "curl"))
    return shutil.which("curl.exe") or shutil.which("curl")


def _read_api_backoff_until(cfg: FleetConfig | None) -> float:
    if cfg is None or not cfg.paths.api_backoff_file.is_file():
        return 0.0
    try:
        obj = json.loads(cfg.paths.api_backoff_file.read_text(encoding="utf-8"))
        return float(obj.get("until_epoch", 0.0))
    except Exception:
        return 0.0


def _record_api_backoff(cfg: FleetConfig | None, seconds: float, reason: str) -> None:
    if cfg is None or seconds <= 0:
        return
    try:
        until = time.time() + min(300.0, max(5.0, float(seconds)))
        atomic_write_text(
            cfg.paths.api_backoff_file,
            json.dumps({"until_epoch": round(until, 1), "reason": reason}, separators=(",", ":")) + "\n",
        )
    except OSError:
        pass


def _parse_retry_after(headers_text: str, default_sec: float = 30.0) -> float:
    m = _RETRY_AFTER_RE.search(headers_text or "")
    if m:
        try:
            return float(int(m.group(1)))
        except ValueError:
            pass
    return default_sec


def http_get_text(
    url: str,
    timeout: int = 12,
    cfg: FleetConfig | None = None,
    method: str = "GET",
    *,
    respect_backoff: bool = False,
) -> tuple[int, str]:
    """Fetch URL using curl (avoids Cloudflare 403 on urllib) with strict UTF-8 decoding and backoff tracking."""
    if respect_backoff and time.time() < _read_api_backoff_until(cfg):
        return 429, ""

    m_upper = method.upper()
    curl = _curl_bin(cfg)
    if curl:
        cmd = [curl, "-sS", "--max-time", str(timeout), "-w", "\n%{http_code}"]
        if m_upper == "GET":
            cmd.append("-L")
        else:
            cmd.extend(["-X", m_upper])
        # Capture headers cleanly when checking rate limits via stderr dump
        cmd.extend(["-D", "-"])
        cmd.append(url)
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=False,
                timeout=timeout + 5,
            )
            raw = (res.stdout or b"").decode("utf-8", errors="replace").rstrip("\r\n")
            head_and_body, _, code_str = raw.rpartition("\n")
            code = int(code_str.strip()) if code_str.strip().isdigit() else 0
            # Split final HTTP response header block from body (handles redirects cleanly)
            headers_txt = ""
            body = head_and_body
            while body.startswith("HTTP/"):
                sep = "\r\n\r\n" if "\r\n\r\n" in body else ("\n\n" if "\n\n" in body else "")
                if not sep:
                    break
                hdr, _, rest = body.partition(sep)
                headers_txt = hdr
                body = rest
            if code in (429, 503):
                _record_api_backoff(cfg, _parse_retry_after(headers_txt, 30.0), f"HTTP {code}")
            return code, body
        except Exception:
            return 0, ""

    req = urllib.request.Request(
        url,
        data=(b"" if m_upper != "GET" else None),
        method=m_upper,
        headers={"User-Agent": "lefttosolve-fleet/0.1 (+https://lefttosolve.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if code in (429, 503):
            ra = exc.headers.get("Retry-After") if exc.headers else None
            sec = float(ra) if ra and ra.isdigit() else 30.0
            _record_api_backoff(cfg, sec, f"HTTP {code}")
        return code, exc.read().decode("utf-8", errors="replace")
    except Exception:
        return 0, ""


def http_get_json(
    url: str,
    timeout: int = 12,
    cfg: FleetConfig | None = None,
    *,
    respect_backoff: bool = False,
) -> tuple[int, Any]:
    code, body = http_get_text(url, timeout=timeout, cfg=cfg, respect_backoff=respect_backoff)
    if code == 200 and body.strip():
        try:
            return code, json.loads(body)
        except json.JSONDecodeError:
            return code, None
    return code, None


def download_file(url: str, dst: Path, timeout: int = 12, cfg: FleetConfig | None = None) -> bool:
    """Atomically download a non-empty UTF-8 file normalized to LF."""
    code, body = http_get_text(url, timeout=timeout, cfg=cfg)
    if code == 200 and body.strip():
        atomic_write_text(dst, body.replace("\r\n", "\n"))
        return True
    return False


def _sanitize_pending_hit(hit: Any) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    out: dict[str, Any] = {}
    by_raw = str(hit.get("by") or "").strip()
    if by_raw and _VALID_PENDING_BY_RE.fullmatch(by_raw):
        out["by"] = by_raw
    else:
        out["by"] = ""
    pr_raw = hit.get("pr")
    if isinstance(pr_raw, int) and not isinstance(pr_raw, bool) and pr_raw > 0:
        out["pr"] = pr_raw
    for k in ("status", "kind", "at", "source"):
        if k in hit and isinstance(hit[k], (str, int, float, bool)):
            out[k] = hit[k]
    return out


def _load_pending_cache(cfg: FleetConfig | None) -> dict[str, dict[str, Any]]:
    if cfg is None or not cfg.paths.pending_cache_file.is_file():
        return {}
    try:
        raw = json.loads(cfg.paths.pending_cache_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw
    except Exception:
        pass
    return {}


def _save_pending_cache(cfg: FleetConfig | None, cache: dict[str, dict[str, Any]]) -> None:
    if cfg is None:
        return
    now = time.time()
    pruned = {
        k: v
        for k, v in cache.items()
        if isinstance(v, dict) and (now - float(v.get("ts", 0))) <= _PENDING_CACHE_TTL_SEC
    }
    try:
        atomic_write_text(cfg.paths.pending_cache_file, json.dumps(pruned, separators=(",", ":")) + "\n")
    except OSError:
        pass


def _chunk_paths_by_url_budget(rel_paths: list[str], base_prefix_len: int) -> list[list[str]]:
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_len = base_prefix_len
    for rp in rel_paths:
        enc = urllib.parse.quote(rp, safe="/")
        add_len = len(enc) + (1 if cur else 0)
        if cur and (len(cur) >= 40 or cur_len + add_len > _PENDING_URL_MAX_LEN):
            chunks.append(cur)
            cur = [rp]
            cur_len = base_prefix_len + len(enc)
        else:
            cur.append(rp)
            cur_len += add_len
    if cur:
        chunks.append(cur)
    return chunks


def query_pending_earliest_status(
    rel_paths: list[str],
    github_handle: str = "",
    timeout: int = 10,
    cfg: FleetConfig | None = None,
    *,
    use_cache: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query lefttosolve.com/api/pending?view=earliest returning `(earliest, ok, error)`.

    Preserves literal commas in `paths`, respects URL length limits, validates handles and payloads,
    shares fleet-wide 429/503 backoff, and uses a short-TTL cache to curb redundant polling.
    """
    if not rel_paths:
        return {}, True, ""

    now = time.time()
    out: dict[str, dict[str, Any]] = {}
    cache = _load_pending_cache(cfg) if use_cache else {}
    to_fetch: list[str] = []

    for rp in dict.fromkeys(rel_paths):
        ent = cache.get(rp)
        if use_cache and isinstance(ent, dict) and (now - float(ent.get("ts", 0))) <= _PENDING_CACHE_TTL_SEC:
            hit = ent.get("hit")
            if isinstance(hit, dict):
                out[rp] = hit
        else:
            to_fetch.append(rp)

    if not to_fetch:
        return out, True, ""

    if time.time() < _read_api_backoff_until(cfg):
        return out, False, "shared API rate-limit backoff active"

    by_suffix = ""
    if is_valid_github_handle(github_handle):
        by_suffix = f"&by={urllib.parse.quote(github_handle.strip(), safe='')}"
    base_prefix = f"{SITE_BASE}/api/pending?view=earliest&paths="
    chunks = _chunk_paths_by_url_budget(to_fetch, len(base_prefix) + len(by_suffix))

    all_ok = True
    err_msg = ""
    cache_dirty = False

    for chunk in chunks:
        # CRITICAL: encode each path individually and join with literal `,` (`%2C` causes HTTP 400!)
        paths_param = ",".join(urllib.parse.quote(p, safe="/") for p in chunk)
        url = f"{base_prefix}{paths_param}{by_suffix}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=True)
        if code == 200 and isinstance(data, dict) and isinstance(data.get("earliest"), dict):
            earliest_map = data["earliest"]
            ts_now = time.time()
            for rp in chunk:
                san = _sanitize_pending_hit(earliest_map.get(rp))
                if san is not None:
                    out[rp] = san
                cache[rp] = {"ts": ts_now, "hit": san}
                cache_dirty = True
        else:
            all_ok = False
            err_msg = f"HTTP {code}" if code else "network/timeout error"
            if code in (429, 503, 0):
                break

    if cache_dirty and use_cache:
        _save_pending_cache(cfg, cache)
    return out, all_ok, err_msg


def query_pending_earliest(
    rel_paths: list[str],
    github_handle: str = "",
    timeout: int = 10,
    cfg: FleetConfig | None = None,
) -> dict[str, dict[str, Any]]:
    """Backwards-compatible wrapper returning the earliest map from `/api/pending?view=earliest`."""
    out, _, _ = query_pending_earliest_status(rel_paths, github_handle=github_handle, timeout=timeout, cfg=cfg)
    return out


def query_desk_taken(
    problem_ids: list[str],
    github_handle: str = "",
    timeout: int = 8,
    cfg: FleetConfig | None = None,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query `/api/desk/taken?ids=...&by=...` (covers on_main, pr, batch, live site receipts, submitted leases)."""
    clean_ids = list(dict.fromkeys(p.strip() for p in problem_ids if p and p.strip()))
    if not clean_ids:
        return {}, True, ""
    if time.time() < _read_api_backoff_until(cfg):
        return {}, False, "shared API rate-limit backoff active"

    by_suffix = ""
    if is_valid_github_handle(github_handle):
        by_suffix = f"&by={urllib.parse.quote(github_handle.strip(), safe='')}"

    out: dict[str, dict[str, Any]] = {}
    all_ok = True
    err_msg = ""
    for i in range(0, len(clean_ids), 100):
        chunk = clean_ids[i : i + 100]
        ids_param = ",".join(urllib.parse.quote(pid, safe="") for pid in chunk)
        url = f"{SITE_BASE}/api/desk/taken?ids={ids_param}{by_suffix}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=True)
        if code == 200 and isinstance(data, dict):
            taken_map = data.get("taken") if isinstance(data.get("taken"), dict) else data
            if isinstance(taken_map, dict):
                for k, v in taken_map.items():
                    if isinstance(v, dict) and v:
                        out[str(k)] = v
        else:
            all_ok = False
            err_msg = f"HTTP {code}" if code else "network/timeout error"
            if code in (429, 503, 0):
                break
    return out, all_ok, err_msg


def fetch_problem_meta(problem_id: str, timeout: int = 8, cfg: FleetConfig | None = None) -> dict[str, Any] | None:
    enc = urllib.parse.quote(problem_id, safe="")
    code, data = http_get_json(f"{SITE_BASE}/api/problems/{enc}", timeout=timeout, cfg=cfg)
    if code == 200 and isinstance(data, dict) and data.get("id"):
        return data
    return None


def release_desk_lease(
    lease_token: str,
    reason: str = "other",
    timeout: int = 6,
    cfg: FleetConfig | None = None,
) -> bool:
    """Release a server desk lease matching upstream oma.sh's strict response contract."""
    tok = (lease_token or "").strip()
    if not tok:
        return False
    url = (
        f"{SITE_BASE}/api/desk/release?"
        f"lease={urllib.parse.quote(tok, safe='')}&reason={urllib.parse.quote(reason, safe='')}"
    )
    code, body = http_get_text(url, timeout=timeout, cfg=cfg, method="POST")
    data: dict[str, Any] = {}
    if body.strip():
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = {}

    if code == 200:
        if data:
            return (
                data.get("ok") is True
                and not data.get("error")
                and not data.get("degraded")
                and data.get("stored", True) is True
            )
        return True
    if code == 409 and data.get("error") == "not_active":
        return True
    return False


def run_gh_api(endpoint: str, timeout: int = 15, cfg: FleetConfig | None = None) -> Any | None:
    gh = cfg.tool_bin("gh_bin", ("gh", "gh.exe")) if cfg else (shutil.which("gh") or shutil.which("gh.exe"))
    if not gh:
        return None
    try:
        res = subprocess.run(
            [gh, "api", endpoint],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return None
