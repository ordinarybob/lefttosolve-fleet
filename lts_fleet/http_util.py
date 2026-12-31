"""Cloudflare-safe UTF-8 HTTP, rate-limit backoff, dead-CI PR filtering, fork sync, and lefttosolve.com API utilities."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from datetime import datetime, timezone
import email.utils
import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    FleetConfig,
    _is_windows_exe_path,
    atomic_write_text,
    ensure_contained_path,
    file_lock,
    is_link_or_junction,
    is_valid_github_handle,
    reject_json_constant,
    validate_problem_id,
    which_no_cwd,
)
from .resources import hidden_subprocess_kwargs

SITE_BASE = "https://lefttosolve.com"
WIKI_BASE = "https://wiki.lefttosolve.com"
RAW_BASE = "https://raw.githubusercontent.com/lefttosolve2/open-math-agents/main"
_USER_AGENT = f"lefttosolve-fleet/{__version__} (+https://lefttosolve.com)"

_VALID_PENDING_BY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?$")
_RETRY_AFTER_RE = re.compile(r"^retry-after:\s*(.+?)\s*$", re.I | re.M)
_HTTP_RESP_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?[ \t]+(\d{3})(?:[ \t]+([^\r\n]*))?$")
_HTTP_HEADER_LINE_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+:")
_HTTP_STATUS_IN_TEXT_RE = re.compile(r"\bHTTP\s+(\d{3})\b")
_NO_VERDICT_CHECK_RE = re.compile(r"no[-_]?verdict", re.I)
_SINGLE_FILE_CHECK_RE = re.compile(r"(?:^|/\s*)(?:check|check-proof)$", re.I)
_REPORTED_SOLVED_HEADER_RE = re.compile(r"==\s*STATUS:\s*REPORTED SOLVED ELSEWHERE", re.I)
_REPORTED_SOLVED_URL_RE = re.compile(
    r"==\s*STATUS:\s*REPORTED SOLVED ELSEWHERE[\s\S]*?SOLVED ELSEWHERE:\s*(https?://\S+)",
    re.I,
)
_ALIVE_CHECK_STATUSES = frozenset({"IN_PROGRESS", "QUEUED", "PENDING", "EXPECTED", "WAITING", "REQUESTED"})
_FAILED_CHECK_CONCLUSIONS = frozenset(
    {"FAILURE", "ERROR", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"}
)
_IGNORED_CHECK_CONCLUSIONS = frozenset({"SKIPPED", "NEUTRAL"})
_PENDING_URL_MAX_LEN = 5800
_DESK_TAKEN_URL_MAX_LEN = 1800
_PENDING_CACHE_TTL_SEC = 75.0
_DESK_TAKEN_CACHE_TTL_SEC = 30.0
_PROBLEM_META_CACHE_TTL_SEC = 300.0
_RSE_CACHE_TTL_SEC = 300.0
_DISK_CACHE_MAX_ENTRIES = 2000
_MEM_CACHE_MAX_ENTRIES = 2048
_DESK_NEXT_BACKOFF_FILE = ".desk_next_backoff.json"
_DESK_NEXT_BACKOFF_TTL_SEC = 120.0
_DESK_STEPS_PAUSED_FILE = ".desk_steps_paused.json"
_DESK_STEPS_PAUSED_TTL_SEC = 600.0
_BACKOFF_MIN_SEC = 5.0
_BACKOFF_MAX_SEC = 300.0
_EARLY_ABORT_STATUS_CODES = frozenset({0, 403, 429, 502, 503, 504})
_GH_TOKEN_CACHE_TTL_SEC = 300.0
_GH_TOKEN_CACHE_LOCK = threading.Lock()
_GH_TOKEN_CACHE: dict[tuple[str, str], tuple[float, str]] = {}
_MEM_CACHE_LOCK = threading.Lock()
_MEM_CACHE: dict[tuple[str, str, str], tuple[float, Any]] = {}
_GIT_TRACE_ENV_VARS: frozenset[str] = frozenset(
    {
        "GIT_TRACE",
        "GIT_TRACE_PACKET",
        "GIT_TRACE_CURL",
        "GIT_TRACE_CURL_NO_DATA",
        "GIT_TRACE_SETUP",
        "GIT_TRACE_PERFORMANCE",
        "GIT_TRACE_CONFIG",
        "GIT_CURL_VERBOSE",
    }
)


def _which_native(names: tuple[str, ...]) -> str | None:
    is_linux = sys.platform.startswith("linux")
    for name in names:
        if is_linux and _is_windows_exe_path(name):
            continue
        found = which_no_cwd(name, _which_fn=shutil.which)
        if found and not (is_linux and _is_windows_exe_path(found)):
            return found
    return None


def _gh_bin(cfg: FleetConfig | None = None) -> str | None:
    names: tuple[str, ...] = ("gh", "gh.exe") if sys.platform == "win32" else ("gh",)
    found = cfg.tool_bin("gh_bin", names) if cfg is not None else _which_native(names)
    if found and sys.platform.startswith("linux") and _is_windows_exe_path(found):
        return None
    return found


def _safe_finite_float(val: Any, default: float | None = None) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    try:
        fv = float(val)
    except (OverflowError, ValueError, TypeError):
        return default
    if not math.isfinite(fv):
        return default
    return fv


def _loads_strict_json(text: str) -> Any:
    return json.loads(text, parse_constant=reject_json_constant)


def _normalize_backoff_host(host_or_url: str) -> str:
    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urllib.parse.urlsplit(raw).hostname or "").strip().lower()
        except ValueError:
            return ""
    cand = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower()
    if cand.startswith("[") and "]" in cand:
        return cand[1 : cand.index("]")]
    if cand.count(":") == 1:
        cand = cand.split(":", 1)[0]
    return cand


_SITE_HOST = _normalize_backoff_host(SITE_BASE)


def _cache_scope_key(cfg: FleetConfig | None) -> str | None:
    if cfg is None:
        return None
    try:
        return str(cfg.paths.claims_dir.resolve())
    except OSError:
        return str(cfg.paths.claims_dir)


def _mem_cache_get(
    cfg: FleetConfig | None,
    namespace: str,
    key: str,
    ttl: float,
    *,
    now: float | None = None,
) -> tuple[bool, Any]:
    scope = _cache_scope_key(cfg)
    if scope is None:
        return False, None
    ts_now = time.time() if now is None else now
    full_key = (scope, namespace, key)
    with _MEM_CACHE_LOCK:
        entry = _MEM_CACHE.get(full_key)
        if entry is None:
            return False, None
        ts, val = entry
        if (ts_now - ts) > ttl or ts > ts_now + 60.0:
            _MEM_CACHE.pop(full_key, None)
            return False, None
        return True, copy.deepcopy(val)


def _mem_cache_set(
    cfg: FleetConfig | None,
    namespace: str,
    key: str,
    val: Any,
    *,
    ts: float | None = None,
) -> None:
    scope = _cache_scope_key(cfg)
    if scope is None:
        return
    ts_val = time.time() if ts is None else ts
    with _MEM_CACHE_LOCK:
        if len(_MEM_CACHE) >= _MEM_CACHE_MAX_ENTRIES:
            cutoff = ts_val - _PROBLEM_META_CACHE_TTL_SEC
            expired = [k for k, (ets, _) in _MEM_CACHE.items() if ets < cutoff or ets > ts_val + 60.0]
            for ek in expired:
                _MEM_CACHE.pop(ek, None)
            if len(_MEM_CACHE) >= _MEM_CACHE_MAX_ENTRIES:
                oldest = sorted(_MEM_CACHE.items(), key=lambda kv: kv[1][0])[: max(1, len(_MEM_CACHE) // 4)]
                for ok, _ in oldest:
                    _MEM_CACHE.pop(ok, None)
        _MEM_CACHE[(scope, namespace, key)] = (ts_val, copy.deepcopy(val))


def _load_ttl_disk_cache(
    path: Path,
    ttl: float,
    *,
    now: float | None = None,
) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    ts_now = time.time() if now is None else now
    try:
        raw = _loads_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        ts = _safe_finite_float(v.get("ts"), None)
        if ts is None or (ts_now - ts) > ttl or ts > ts_now + 60.0:
            continue
        out[k] = v
    return out


def _merge_save_ttl_disk_cache(
    path: Path,
    updates: dict[str, dict[str, Any]],
    ttl: float,
) -> None:
    if not updates:
        return
    lock_path = path.with_name(path.name + ".lock")
    try:
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock:
                return
            now = time.time()
            merged = _load_ttl_disk_cache(path, ttl, now=now)
            for k, v in updates.items():
                if not isinstance(k, str) or not isinstance(v, dict):
                    continue
                new_ts = _safe_finite_float(v.get("ts"), None)
                if new_ts is None or (now - new_ts) > ttl or new_ts > now + 60.0:
                    continue
                existing = merged.get(k)
                old_ts = _safe_finite_float(existing.get("ts"), None) if isinstance(existing, dict) else None
                if old_ts is None or new_ts >= old_ts:
                    merged[k] = v
            if len(merged) > _DISK_CACHE_MAX_ENTRIES:
                keep = sorted(
                    merged.items(),
                    key=lambda kv: _safe_finite_float(kv[1].get("ts"), 0.0) or 0.0,
                    reverse=True,
                )[:_DISK_CACHE_MAX_ENTRIES]
                merged = dict(keep)
            atomic_write_text(path, json.dumps(merged, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        pass


def _get_gh_auth_token(cfg: FleetConfig | None = None, *, base_env: dict[str, str] | None = None) -> str:
    """Resolve the user's GitHub CLI token in memory (never logged or written to disk)."""
    src_env = os.environ if base_env is None else base_env
    for key in ("GH_TOKEN", "GITHUB_TOKEN"):
        val = str(src_env.get(key) or "").strip()
        if val and not any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            return val

    gh_bin = _gh_bin(cfg)
    if not gh_bin:
        return ""

    cache_key = (str(gh_bin), str(src_env.get("GH_CONFIG_DIR") or ""))
    now = time.monotonic()
    with _GH_TOKEN_CACHE_LOCK:
        cached = _GH_TOKEN_CACHE.get(cache_key)
        if cached is not None and cached[1] and (now - cached[0]) < _GH_TOKEN_CACHE_TTL_SEC:
            return cached[1]

    token = ""
    try:
        r = subprocess.run(
            [gh_bin, "auth", "token"],
            env=dict(src_env) if base_env is not None else None,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        if r.returncode == 0:
            cand = (r.stdout or "").strip()
            if cand and not any(ord(ch) < 32 or ord(ch) == 127 for ch in cand):
                token = cand
    except Exception:
        token = ""

    with _GH_TOKEN_CACHE_LOCK:
        if token:
            _GH_TOKEN_CACHE[cache_key] = (now, token)
        else:
            _GH_TOKEN_CACHE.pop(cache_key, None)
    return token


def resolve_github_git_env(
    cfg: FleetConfig | None = None,
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return a child-process env with upfront GitHub HTTPS Basic auth via GIT_CONFIG_* env vars.

    Scoped strictly to `https://github.com/` so git clone/fetch authenticates upfront instead of
    hitting anonymous IP-shared HTTP 429 limits on `POST /git-upload-pack`. The token never
    appears in command-line argv and is never persisted to `.git/config`.
    """
    env = dict(os.environ if base_env is None else base_env)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GIT_HTTP_LOW_SPEED_LIMIT", "1")
    env.setdefault("GIT_HTTP_LOW_SPEED_TIME", "60")
    token = _get_gh_auth_token(cfg, base_env=env)
    header_key = "http.https://github.com/.extraHeader"
    try:
        count = int(str(env.get("GIT_CONFIG_COUNT") or "0").strip() or "0")
        if count < 0:
            count = 0
    except ValueError:
        count = 0

    has_auth_header = False
    for i in range(count):
        existing_k = str(env.get(f"GIT_CONFIG_KEY_{i}") or "").strip().lower()
        existing_v = str(env.get(f"GIT_CONFIG_VALUE_{i}") or "").strip().lower()
        if existing_k == header_key.lower() and existing_v.startswith("authorization:"):
            has_auth_header = True
            break

    if not token and not has_auth_header:
        return env

    for k in list(env.keys()):
        if k.upper() in _GIT_TRACE_ENV_VARS:
            env.pop(k, None)

    if has_auth_header:
        return env

    b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    env[f"GIT_CONFIG_KEY_{count}"] = header_key
    env[f"GIT_CONFIG_VALUE_{count}"] = f"Authorization: Basic {b64}"
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    return env


def _curl_bin(cfg: FleetConfig | None = None) -> str | None:
    names: tuple[str, ...] = ("curl.exe", "curl") if sys.platform == "win32" else ("curl",)
    found = cfg.tool_bin("curl_bin", names) if cfg is not None else _which_native(names)
    if found and sys.platform.startswith("linux") and _is_windows_exe_path(found):
        return None
    return found


def _read_api_backoff_state(
    cfg: FleetConfig | None,
) -> tuple[bool, float, str, dict[str, dict[str, Any]]]:
    if cfg is None or not cfg.paths.api_backoff_file.is_file():
        return False, 0.0, "", {}
    try:
        obj = _loads_strict_json(cfg.paths.api_backoff_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return False, 0.0, "", {}
    if not isinstance(obj, dict):
        return False, 0.0, "", {}
    legacy_until = _safe_finite_float(obj.get("until_epoch"), 0.0) or 0.0
    if legacy_until < 0.0:
        legacy_until = 0.0
    legacy_reason = str(obj.get("reason") or "") if isinstance(obj.get("reason"), str) else ""
    raw_hosts = obj.get("hosts")
    has_hosts = isinstance(raw_hosts, dict)
    hosts: dict[str, dict[str, Any]] = {}
    if has_hosts:
        for hk, hv in raw_hosts.items():
            if not isinstance(hk, str) or not isinstance(hv, dict):
                continue
            norm_hk = _normalize_backoff_host(hk)
            if not norm_hk:
                continue
            h_until = _safe_finite_float(hv.get("until_epoch"), 0.0) or 0.0
            if h_until <= 0.0:
                continue
            h_reason = str(hv.get("reason") or "") if isinstance(hv.get("reason"), str) else ""
            prev = hosts.get(norm_hk)
            if prev is None or h_until > float(prev["until_epoch"]):
                hosts[norm_hk] = {"until_epoch": h_until, "reason": h_reason}
    return has_hosts, legacy_until, legacy_reason, hosts


def _read_api_backoff_until(
    cfg: FleetConfig | None,
    *,
    host: str = "",
    url: str = "",
) -> float:
    has_hosts, legacy_until, _, hosts = _read_api_backoff_state(cfg)
    host_key = _normalize_backoff_host(host or url)
    if has_hosts:
        target = host_key or _SITE_HOST
        entry = hosts.get(target)
        return float(entry["until_epoch"]) if isinstance(entry, dict) else 0.0
    return legacy_until


def _record_api_backoff(
    cfg: FleetConfig | None,
    seconds: float,
    reason: str,
    *,
    host: str = "",
    url: str = "",
) -> None:
    sec = _safe_finite_float(seconds, 0.0) or 0.0
    if cfg is None or sec <= 0.0:
        return
    host_key = _normalize_backoff_host(host or url) or _SITE_HOST
    backoff_path = cfg.paths.api_backoff_file
    lock_path = backoff_path.with_name(backoff_path.name + ".lock")
    should_record_anomaly = False
    anomaly_reason = ""
    try:
        with file_lock(lock_path, timeout_sec=5.0) as have_lock:
            if not have_lock:
                return
            now = time.time()
            new_until = round(now + min(_BACKOFF_MAX_SEC, max(_BACKOFF_MIN_SEC, sec)), 1)
            has_hosts, legacy_until, legacy_reason, existing_hosts = _read_api_backoff_state(cfg)
            hosts = {
                hk: hv
                for hk, hv in existing_hosts.items()
                if float(hv["until_epoch"]) > now
            }
            if not has_hosts and legacy_until > now:
                hosts.setdefault(_SITE_HOST, {"until_epoch": round(legacy_until, 1), "reason": legacy_reason})

            prev = hosts.get(host_key)
            prev_until = float(prev["until_epoch"]) if isinstance(prev, dict) else 0.0
            clean_reason = str(reason or "HTTP backoff")
            if prev_until >= new_until and has_hosts and len(hosts) == len(existing_hosts):
                return
            if prev_until >= new_until:
                eff_until = prev_until
                eff_reason = str(prev.get("reason") or clean_reason) if isinstance(prev, dict) else clean_reason
            else:
                eff_until = new_until
                eff_reason = clean_reason
                should_record_anomaly = True
                anomaly_reason = eff_reason
            hosts[host_key] = {"until_epoch": round(eff_until, 1), "reason": eff_reason}

            top_host_entry = max(hosts.values(), key=lambda item: float(item["until_epoch"]))
            payload = {
                "until_epoch": round(float(top_host_entry["until_epoch"]), 1),
                "reason": str(top_host_entry.get("reason") or clean_reason),
                "hosts": hosts,
            }
            atomic_write_text(backoff_path, json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n")
    except (OSError, ValueError, TypeError):
        return
    if should_record_anomaly:
        try:
            from .dev_telemetry import record_dev_anomaly

            url_path = ""
            if url:
                try:
                    url_path = (urllib.parse.urlsplit(url).path or "").strip()[:120]
                except ValueError:
                    url_path = ""
            metrics: dict[str, Any] = {
                "host": host_key,
                "backoff_sec": round(sec, 1),
                "reason": anomaly_reason[:120],
            }
            if url_path:
                metrics["path"] = url_path
            path_suffix = f" ({url_path})" if url_path else ""
            record_dev_anomaly(
                cfg,
                kind="api_429_backoff",
                source="http_util",
                severity="warn",
                summary=f"API backoff on {host_key}{path_suffix}: {anomaly_reason} ({round(sec, 1)}s)",
                metrics=metrics,
                dedup_key=host_key,
                cooldown_sec=60.0,
            )
        except Exception:
            pass


def _parse_retry_after_value(raw_value: str | None, default_sec: float = 30.0) -> float:
    val = (raw_value or "").strip()
    if not val:
        return default_sec
    if val.isascii() and val.isdigit():
        digits = val.lstrip("0") or "0"
        if len(digits) > 6:
            return _BACKOFF_MAX_SEC
        return min(_BACKOFF_MAX_SEC, max(0.0, float(int(digits))))
    try:
        dt = email.utils.parsedate_to_datetime(val)
    except (TypeError, ValueError, IndexError, OverflowError):
        return default_sec
    if dt is None:
        return default_sec
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
    if not math.isfinite(delta):
        return default_sec
    return max(0.0, min(_BACKOFF_MAX_SEC, delta))


def _parse_retry_after(headers_text: str, default_sec: float = 30.0) -> float:
    matches = _RETRY_AFTER_RE.findall(headers_text or "")
    if not matches:
        return default_sec
    return _parse_retry_after_value(matches[-1], default_sec=default_sec)


def http_get_text(
    url: str,
    timeout: int = 12,
    cfg: FleetConfig | None = None,
    method: str = "GET",
    *,
    respect_backoff: bool = False,
    record_backoff: bool = True,
) -> tuple[int, str]:
    """Fetch URL using curl (avoids Cloudflare 403 on urllib) with strict UTF-8 decoding and backoff tracking."""
    if respect_backoff and time.time() < _read_api_backoff_until(cfg, url=url):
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
                **hidden_subprocess_kwargs(),
            )
            raw = (res.stdout or b"").decode("utf-8", errors="replace").rstrip("\r\n")
            head_and_body, _, code_str = raw.rpartition("\n")
            code = int(code_str.strip()) if code_str.strip().isascii() and code_str.strip().isdigit() else 0
            # Split final HTTP response header block from body (handles redirects cleanly)
            headers_txt = ""
            body = head_and_body
            seen_final_status = False
            while body.startswith("HTTP/") and not seen_final_status:
                crlf_idx = body.find("\r\n\r\n")
                lf_idx = body.find("\n\n")
                if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
                    sep = "\r\n\r\n"
                elif lf_idx != -1:
                    sep = "\n\n"
                else:
                    break
                hdr, _, rest = body.partition(sep)
                hdr_lines = hdr.splitlines()
                status_match = _HTTP_RESP_STATUS_LINE_RE.match(hdr_lines[0]) if hdr_lines else None
                if status_match is None or not all(_HTTP_HEADER_LINE_RE.match(line) for line in hdr_lines[1:]):
                    break
                hdr_code = int(status_match.group(1))
                hdr_reason = (status_match.group(2) or "").strip().lower()
                if hdr_code == code and not (hdr_code == 200 and hdr_reason == "connection established"):
                    seen_final_status = True
                headers_txt = hdr
                body = rest
            if record_backoff and code in (429, 503):
                _record_api_backoff(cfg, _parse_retry_after(headers_txt, 30.0), f"HTTP {code}", url=url)
            if res.returncode != 0:
                return (code, "") if code in (429, 503) else (0, "")
            return code, body
        except Exception:
            return 0, ""

    req = urllib.request.Request(
        url,
        data=(b"" if m_upper != "GET" else None),
        method=m_upper,
        headers={"User-Agent": _USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if record_backoff and code in (429, 503):
            ra = exc.headers.get("Retry-After") if exc.headers else None
            _record_api_backoff(cfg, _parse_retry_after_value(ra, 30.0), f"HTTP {code}", url=url)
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
            return code, _loads_strict_json(body)
        except (json.JSONDecodeError, ValueError, TypeError):
            return code, None
    return code, None


def download_file(url: str, dst: Path, timeout: int = 12, cfg: FleetConfig | None = None) -> bool:
    """Atomically download a non-empty UTF-8 file normalized to LF while respecting per-host backoff."""
    code, body = http_get_text(url, timeout=timeout, cfg=cfg, respect_backoff=True)
    if code == 200 and body.strip():
        atomic_write_text(dst, body.replace("\r\n", "\n"))
        return True
    return False


def _extract_pr_checks(pr: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized list of check dicts from common PR status-check payload shapes."""
    raw = pr.get("statusCheckRollup") or pr.get("checks") or pr.get("status_checks")
    if isinstance(raw, dict):
        contexts = raw.get("contexts")
        if isinstance(contexts, dict) and isinstance(contexts.get("nodes"), list):
            raw = contexts["nodes"]
        elif isinstance(raw.get("nodes"), list):
            raw = raw["nodes"]
        elif isinstance(raw.get("check_runs"), list):
            raw = raw["check_runs"]
        else:
            return []
    if not isinstance(raw, list):
        return []
    return [c for c in raw if isinstance(c, dict)]


def is_pr_ci_dead(pr: dict[str, Any]) -> bool:
    """Return True iff an open PR has at least one substantive failed CI check and zero alive/passing checks.

    Fail-safe: returns False when no check list is present or empty, or when any substantive check is
    still queued/running or passing. Conditional `no-verdict` helper checks and skipped single-file
    checks on `[batch]` PRs are ignored, and `SKIPPED`/`NEUTRAL` alone never count as alive.
    """
    if not isinstance(pr, dict):
        return False
    checks = _extract_pr_checks(pr)
    if not checks:
        return False

    check_names_lower = [
        str(c.get("name") or c.get("context") or c.get("check_name") or "").strip().lower()
        for c in checks
    ]
    title_lower = str(pr.get("title") or "").lower()
    is_batch = (
        "[batch]" in title_lower
        or str(pr.get("kind") or "").strip().lower() == "batch"
        or any("batch-check" in name_l for name_l in check_names_lower)
    )

    substantive_alive = 0
    substantive_failed = 0

    for chk, name_lower in zip(checks, check_names_lower):
        if _NO_VERDICT_CHECK_RE.search(name_lower):
            continue

        status = str(chk.get("status") or "").strip().upper()
        conclusion = str(chk.get("conclusion") or "").strip().upper()
        state = str(chk.get("state") or "").strip().upper()
        if not status and not conclusion and state:
            if state in _ALIVE_CHECK_STATUSES:
                status = state
            elif state == "ERROR":
                conclusion = "FAILURE"
            else:
                conclusion = state

        if (
            is_batch
            and "batch" not in name_lower
            and _SINGLE_FILE_CHECK_RE.search(name_lower)
            and conclusion == "SKIPPED"
        ):
            continue

        if conclusion in _IGNORED_CHECK_CONCLUSIONS:
            continue

        if conclusion == "SUCCESS" or (not conclusion and status in _ALIVE_CHECK_STATUSES):
            substantive_alive += 1
        elif conclusion in _FAILED_CHECK_CONCLUSIONS:
            substantive_failed += 1

    return substantive_failed > 0 and substantive_alive == 0


def filter_alive_pending_prs(
    prs: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition PR dicts into `(alive_prs, dead_ci_prs)` using `is_pr_ci_dead`."""
    alive_prs: list[dict[str, Any]] = []
    dead_ci_prs: list[dict[str, Any]] = []
    for pr in prs:
        if not isinstance(pr, dict):
            continue
        if is_pr_ci_dead(pr):
            dead_ci_prs.append(pr)
        else:
            alive_prs.append(pr)
    return alive_prs, dead_ci_prs


def _entry_is_ci_dead(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if is_pr_ci_dead(entry):
        return True
    nested_pr = entry.get("pr")
    if isinstance(nested_pr, dict) and is_pr_ci_dead(nested_pr):
        return True
    return False


def pr_touches_exact_path(pr: dict[str, Any], rel_path: str) -> bool:
    """Return True if a PR's `files` list is absent/empty or touches `rel_path` (case-insensitive POSIX match)."""
    if not isinstance(pr, dict) or not rel_path:
        return True
    raw_files = pr.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        return True
    want = str(rel_path).replace("\\", "/").lstrip("/").lower()
    for entry in raw_files:
        if isinstance(entry, dict):
            cand = str(entry.get("path") or "").replace("\\", "/").lstrip("/").lower()
        elif isinstance(entry, str):
            cand = entry.replace("\\", "/").lstrip("/").lower()
        else:
            continue
        if cand == want:
            return True
    return False


def _sanitize_pending_hit(
    hit: Any,
    *,
    ignore_dead_ci: bool = True,
    rel_path: str = "",
) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    if ignore_dead_ci and _entry_is_ci_dead(hit):
        return None
    nested_pr = hit.get("pr")
    if rel_path:
        if not pr_touches_exact_path(hit, rel_path):
            return None
        if isinstance(nested_pr, dict) and not pr_touches_exact_path(nested_pr, rel_path):
            return None
    out: dict[str, Any] = {}
    by_raw = str(hit.get("by") or "").strip()
    if by_raw and _VALID_PENDING_BY_RE.fullmatch(by_raw):
        out["by"] = by_raw
    else:
        out["by"] = ""
    if isinstance(nested_pr, int) and not isinstance(nested_pr, bool) and nested_pr > 0:
        out["pr"] = nested_pr
    elif isinstance(nested_pr, dict):
        pr_num = nested_pr.get("number") or nested_pr.get("pr")
        if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0:
            out["pr"] = pr_num
    for k in ("status", "kind", "at", "source", "title", "since", "ok"):
        if k in hit and isinstance(hit[k], (str, int, float, bool)):
            out[k] = hit[k]
    if "title" not in out and isinstance(nested_pr, dict) and isinstance(nested_pr.get("title"), str):
        out["title"] = nested_pr["title"]
    for ck in ("statusCheckRollup", "checks", "status_checks"):
        if isinstance(hit.get(ck), (list, dict)):
            out[ck] = hit[ck]
        elif isinstance(nested_pr, dict) and isinstance(nested_pr.get(ck), (list, dict)) and ck not in out:
            out[ck] = nested_pr[ck]
    if isinstance(hit.get("files"), list):
        out["files"] = hit["files"]
    elif isinstance(nested_pr, dict) and isinstance(nested_pr.get("files"), list):
        out["files"] = nested_pr["files"]
    return out


def _resolve_pending_entry(
    raw_entry: Any,
    *,
    ignore_dead_ci: bool = True,
    rel_path: str = "",
) -> dict[str, Any] | None:
    if isinstance(raw_entry, dict):
        return _sanitize_pending_hit(raw_entry, ignore_dead_ci=ignore_dead_ci, rel_path=rel_path)
    if isinstance(raw_entry, list):
        candidates = [item for item in raw_entry if isinstance(item, dict)]
        if ignore_dead_ci:
            candidates, _ = filter_alive_pending_prs(candidates)
        for item in candidates:
            san = _sanitize_pending_hit(item, ignore_dead_ci=ignore_dead_ci, rel_path=rel_path)
            if san is not None:
                return san
    return None


def _cacheable_pending_entry(raw_entry: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
    if isinstance(raw_entry, dict):
        return _sanitize_pending_hit(raw_entry, ignore_dead_ci=False)
    if isinstance(raw_entry, list):
        cleaned = [
            san
            for item in raw_entry
            if (san := _sanitize_pending_hit(item, ignore_dead_ci=False)) is not None
        ]
        return cleaned or None
    return None


def _compact_pending_hit(hit: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    out: dict[str, Any] = {}
    by_raw = hit.get("by")
    if isinstance(by_raw, str):
        by_clean = by_raw.strip()
        out["by"] = by_clean if (by_clean and _VALID_PENDING_BY_RE.fullmatch(by_clean)) else ""
    else:
        out["by"] = ""
    pr_val = hit.get("pr")
    if isinstance(pr_val, int) and not isinstance(pr_val, bool) and pr_val > 0:
        out["pr"] = pr_val
    for k in ("status", "kind", "at", "source", "title", "since", "ok"):
        if k in hit:
            val = hit[k]
            if isinstance(val, (str, int, bool)):
                out[k] = val
            elif isinstance(val, float) and math.isfinite(val):
                out[k] = val
    return out


def _resolve_cached_pending_entry(
    ent: dict[str, Any],
    *,
    ignore_dead_ci: bool,
    rel_path: str,
) -> dict[str, Any] | None:
    if "hit_alive" in ent or "hit_any" in ent:
        raw = ent.get("hit_alive") if ignore_dead_ci else (ent["hit_any"] if "hit_any" in ent else ent.get("hit_alive"))
        return _compact_pending_hit(raw) if isinstance(raw, dict) else None
    return _resolve_pending_entry(ent.get("hit"), ignore_dead_ci=ignore_dead_ci, rel_path=rel_path)


def _load_pending_cache(cfg: FleetConfig | None) -> dict[str, dict[str, Any]]:
    if cfg is None:
        return {}
    return _load_ttl_disk_cache(cfg.paths.pending_cache_file, _PENDING_CACHE_TTL_SEC)


def _save_pending_cache(cfg: FleetConfig | None, cache: dict[str, dict[str, Any]]) -> None:
    if cfg is None or not cache:
        return
    _merge_save_ttl_disk_cache(cfg.paths.pending_cache_file, cache, _PENDING_CACHE_TTL_SEC)


def _chunk_paths_by_url_budget(
    rel_paths: list[str],
    base_prefix_len: int,
    *,
    max_items: int = 40,
    max_url_len: int = _PENDING_URL_MAX_LEN,
    safe_chars: str = "/",
) -> list[list[str]]:
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_len = base_prefix_len
    for rp in rel_paths:
        enc = urllib.parse.quote(rp, safe=safe_chars)
        add_len = len(enc) + (1 if cur else 0)
        if cur and (len(cur) >= max_items or cur_len + add_len > max_url_len):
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
    ignore_dead_ci: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query lefttosolve.com/api/pending?view=earliest returning `(earliest, ok, error)`.

    Preserves literal commas in `paths`, respects URL length limits, validates handles and payloads,
    optionally excludes dead-CI open PR entries, shares per-host 429/503 backoff, and uses a
    compact locked short-TTL cache to curb redundant polling.
    """
    if not rel_paths:
        return {}, True, ""

    handle_clean = github_handle.strip() if is_valid_github_handle(github_handle) else ""
    handle_key = handle_clean.lower()
    now = time.time()
    out: dict[str, dict[str, Any]] = {}
    cache = _load_pending_cache(cfg) if use_cache else {}
    cache_updates: dict[str, dict[str, Any]] = {}
    to_fetch: list[str] = []

    for rp in dict.fromkeys(rel_paths):
        ent = cache.get(rp)
        ent_ts = _safe_finite_float(ent.get("ts"), None) if isinstance(ent, dict) else None
        ent_by = ent.get("by") if isinstance(ent, dict) else None
        if (
            use_cache
            and isinstance(ent, dict)
            and ent_ts is not None
            and (now - ent_ts) <= _PENDING_CACHE_TTL_SEC
            and ent_ts <= now + 60.0
            and isinstance(ent_by, str)
            and ent_by == handle_key
        ):
            resolved = _resolve_cached_pending_entry(ent, ignore_dead_ci=ignore_dead_ci, rel_path=rp)
            if resolved is not None:
                out[rp] = resolved
        else:
            to_fetch.append(rp)

    if not to_fetch:
        return out, True, ""

    if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
        return out, False, "shared API rate-limit backoff active"

    by_suffix = f"&by={urllib.parse.quote(handle_clean, safe='')}" if handle_clean else ""
    base_prefix = f"{SITE_BASE}/api/pending?view=earliest&paths="
    chunks = _chunk_paths_by_url_budget(
        to_fetch,
        len(base_prefix) + len(by_suffix),
        max_items=40,
        max_url_len=_PENDING_URL_MAX_LEN,
        safe_chars="/",
    )

    all_ok = True
    err_msg = ""

    for chunk in chunks:
        # Encode each path individually and join with literal `,` (`%2C` triggers HTTP 400).
        paths_param = ",".join(urllib.parse.quote(p, safe="/") for p in chunk)
        url = f"{base_prefix}{paths_param}{by_suffix}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=False)
        if code == 200 and isinstance(data, dict) and isinstance(data.get("earliest"), dict):
            earliest_map = data["earliest"]
            ts_now = time.time()
            for rp in chunk:
                raw_entry = earliest_map.get(rp)
                san_alive = _resolve_pending_entry(raw_entry, ignore_dead_ci=True, rel_path=rp)
                san_any = _resolve_pending_entry(raw_entry, ignore_dead_ci=False, rel_path=rp)
                chosen = san_alive if ignore_dead_ci else san_any
                if chosen is not None:
                    out[rp] = chosen
                compact_alive = _compact_pending_hit(san_alive)
                compact_any = _compact_pending_hit(san_any)
                rec: dict[str, Any] = {"ts": ts_now, "by": handle_key, "hit_alive": compact_alive}
                if compact_any != compact_alive:
                    rec["hit_any"] = compact_any
                cache_updates[rp] = rec
        elif code == 200 and isinstance(data, dict) and isinstance(data.get("items"), list):
            ts_now = time.time()
            by_path: dict[str, list[dict[str, Any]]] = {}
            for item in data["items"]:
                if not isinstance(item, dict):
                    continue
                item_path = str(item.get("f") or item.get("path") or "").strip()
                if not item_path and item.get("id"):
                    item_path = f"proofs/{str(item['id']).strip()}.lean"
                if item_path:
                    by_path.setdefault(item_path, []).append(item)
            for rp in chunk:
                raw_list = by_path.get(rp)
                san_alive = _resolve_pending_entry(raw_list, ignore_dead_ci=True, rel_path=rp)
                san_any = _resolve_pending_entry(raw_list, ignore_dead_ci=False, rel_path=rp)
                chosen = san_alive if ignore_dead_ci else san_any
                if chosen is not None:
                    out[rp] = chosen
                compact_alive = _compact_pending_hit(san_alive)
                compact_any = _compact_pending_hit(san_any)
                rec = {"ts": ts_now, "by": handle_key, "hit_alive": compact_alive}
                if compact_any != compact_alive:
                    rec["hit_any"] = compact_any
                cache_updates[rp] = rec
        elif code == 200:
            all_ok = False
            err_msg = "invalid JSON / schema (HTTP 200)"
        else:
            all_ok = False
            err_msg = f"HTTP {code}" if code else "network/timeout error"
            if code in _EARLY_ABORT_STATUS_CODES:
                break

    if cache_updates and use_cache:
        _save_pending_cache(cfg, cache_updates)
    return out, all_ok, err_msg


def query_pending_live(
    rel_paths: list[str],
    github_handle: str = "",
    timeout: int = 10,
    cfg: FleetConfig | None = None,
    *,
    use_cache: bool = False,
    ignore_dead_ci: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query live pending PR contention state, excluding dead-CI open PRs by default."""
    return query_pending_earliest_status(
        rel_paths,
        github_handle=github_handle,
        timeout=timeout,
        cfg=cfg,
        use_cache=use_cache,
        ignore_dead_ci=ignore_dead_ci,
    )


def query_pending_earliest(
    rel_paths: list[str],
    github_handle: str = "",
    timeout: int = 10,
    cfg: FleetConfig | None = None,
    *,
    ignore_dead_ci: bool = True,
) -> dict[str, dict[str, Any]]:
    """Backwards-compatible wrapper returning the earliest map from `/api/pending?view=earliest`."""
    out, _, _ = query_pending_earliest_status(
        rel_paths,
        github_handle=github_handle,
        timeout=timeout,
        cfg=cfg,
        ignore_dead_ci=ignore_dead_ci,
    )
    return out


def query_desk_taken(
    problem_ids: list[str],
    github_handle: str = "",
    timeout: int = 8,
    cfg: FleetConfig | None = None,
    *,
    ignore_dead_ci: bool = True,
    use_cache: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query `/api/desk/taken?ids=...&by=...` (covers on_main, pr, batch, live site receipts, submitted leases)."""
    clean_ids = list(dict.fromkeys(p.strip() for p in problem_ids if p and p.strip()))
    if not clean_ids:
        return {}, True, ""

    handle_clean = github_handle.strip() if is_valid_github_handle(github_handle) else ""
    handle_key = handle_clean.lower()
    out: dict[str, dict[str, Any]] = {}
    to_fetch: list[str] = []
    disk_cache: dict[str, dict[str, Any]] | None = None
    disk_path = cfg.paths.claims_dir / "desk_taken_cache.json" if cfg is not None else None
    now = time.time()

    if use_cache and cfg is not None:
        for pid in clean_ids:
            ck = f"{handle_key}\0{pid}"
            hit, val = _mem_cache_get(cfg, "desk_taken", ck, _DESK_TAKEN_CACHE_TTL_SEC, now=now)
            if not hit and disk_path is not None:
                if disk_cache is None:
                    disk_cache = _load_ttl_disk_cache(disk_path, _DESK_TAKEN_CACHE_TTL_SEC, now=now)
                ent = disk_cache.get(ck)
                if isinstance(ent, dict) and "val" in ent:
                    dv = ent.get("val")
                    if dv is None or isinstance(dv, dict):
                        ts_ent = _safe_finite_float(ent.get("ts"), now) or now
                        _mem_cache_set(cfg, "desk_taken", ck, dv, ts=ts_ent)
                        hit, val = True, copy.deepcopy(dv)
            if hit:
                if isinstance(val, dict) and val:
                    if not (ignore_dead_ci and _entry_is_ci_dead(val)):
                        out[pid] = val
            else:
                to_fetch.append(pid)
    else:
        to_fetch = clean_ids

    if not to_fetch:
        return out, True, ""
    if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
        return out, False, "shared API rate-limit backoff active"

    by_suffix = f"&by={urllib.parse.quote(handle_clean, safe='')}" if handle_clean else ""
    base_prefix = f"{SITE_BASE}/api/desk/taken?ids="
    chunks = _chunk_paths_by_url_budget(
        to_fetch,
        len(base_prefix) + len(by_suffix),
        max_items=100,
        max_url_len=_DESK_TAKEN_URL_MAX_LEN,
        safe_chars="",
    )

    all_ok = True
    err_msg = ""
    cache_updates: dict[str, dict[str, Any]] = {}
    for chunk in chunks:
        ids_param = ",".join(urllib.parse.quote(pid, safe="") for pid in chunk)
        url = f"{base_prefix}{ids_param}{by_suffix}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=False)
        if (
            code == 200
            and isinstance(data, dict)
            and not data.get("error")
            and data.get("ok") is not False
            and isinstance(data.get("taken"), dict)
        ):
            taken_map = data["taken"]
            if any(
                pid in taken_map
                and (raw_v := taken_map[pid]) is not None
                and raw_v is not False
                and not isinstance(raw_v, dict)
                for pid in chunk
            ):
                all_ok = False
                err_msg = "invalid JSON / schema (HTTP 200)"
                continue
            ts_now = time.time()
            for pid in chunk:
                raw_val = taken_map.get(pid)
                cached_val = copy.deepcopy(raw_val) if (isinstance(raw_val, dict) and raw_val) else None
                if use_cache and cfg is not None:
                    ck = f"{handle_key}\0{pid}"
                    _mem_cache_set(cfg, "desk_taken", ck, cached_val, ts=ts_now)
                    cache_updates[ck] = {"ts": ts_now, "val": cached_val}
                if cached_val is not None:
                    if ignore_dead_ci and _entry_is_ci_dead(cached_val):
                        continue
                    out[pid] = cached_val
            for k, v in taken_map.items():
                if not isinstance(k, str) or k in chunk or not isinstance(v, dict) or not v:
                    continue
                if ignore_dead_ci and _entry_is_ci_dead(v):
                    continue
                out[k] = copy.deepcopy(v)
        elif code == 200:
            all_ok = False
            err_msg = "invalid JSON / schema (HTTP 200)"
        else:
            all_ok = False
            err_msg = f"HTTP {code}" if code else "network/timeout error"
            if code in _EARLY_ABORT_STATUS_CODES:
                break

    if cache_updates and use_cache and disk_path is not None:
        _merge_save_ttl_disk_cache(disk_path, cache_updates, _DESK_TAKEN_CACHE_TTL_SEC)
    return out, all_ok, err_msg


def fetch_problem_meta(
    problem_id: str,
    timeout: int = 8,
    cfg: FleetConfig | None = None,
    *,
    use_cache: bool = True,
) -> dict[str, Any] | None:
    pid = (problem_id or "").strip()
    if not pid:
        return None
    disk_path = cfg.paths.claims_dir / "problem_meta_cache.json" if cfg is not None else None
    if use_cache and cfg is not None:
        now = time.time()
        hit, val = _mem_cache_get(cfg, "problem_meta", pid, _PROBLEM_META_CACHE_TTL_SEC, now=now)
        if hit and isinstance(val, dict):
            return val
        if disk_path is not None:
            ent = _load_ttl_disk_cache(disk_path, _PROBLEM_META_CACHE_TTL_SEC, now=now).get(pid)
            dv = ent.get("val") if isinstance(ent, dict) else None
            if isinstance(dv, dict) and dv.get("id"):
                ts_ent = _safe_finite_float(ent.get("ts"), now) or now
                _mem_cache_set(cfg, "problem_meta", pid, dv, ts=ts_ent)
                return copy.deepcopy(dv)

    enc = urllib.parse.quote(pid, safe="")
    code, data = http_get_json(f"{SITE_BASE}/api/problems/{enc}", timeout=timeout, cfg=cfg, respect_backoff=True)
    if code == 200 and isinstance(data, dict) and data.get("id"):
        if use_cache and cfg is not None and disk_path is not None:
            ts_now = time.time()
            _mem_cache_set(cfg, "problem_meta", pid, data, ts=ts_now)
            _merge_save_ttl_disk_cache(
                disk_path,
                {pid: {"ts": ts_now, "val": data}},
                _PROBLEM_META_CACHE_TTL_SEC,
            )
        return data
    return None


def check_reported_solved_elsewhere(
    root_id: str,
    timeout: int = 4,
    cfg: FleetConfig | None = None,
    *,
    use_cache: bool = True,
) -> str | None:
    """Check `/p/<root>/agent.txt` for an active `== STATUS: REPORTED SOLVED ELSEWHERE` banner (fail-open)."""
    rid = (root_id or "").strip()
    if not rid:
        return None
    disk_path = cfg.paths.claims_dir / "rse_cache.json" if cfg is not None else None
    if use_cache and cfg is not None:
        now = time.time()
        hit, val = _mem_cache_get(cfg, "rse", rid, _RSE_CACHE_TTL_SEC, now=now)
        if hit and (val is None or isinstance(val, str)):
            return val
        if disk_path is not None:
            ent = _load_ttl_disk_cache(disk_path, _RSE_CACHE_TTL_SEC, now=now).get(rid)
            if isinstance(ent, dict) and "val" in ent:
                dv = ent.get("val")
                if dv is None or isinstance(dv, str):
                    ts_ent = _safe_finite_float(ent.get("ts"), now) or now
                    _mem_cache_set(cfg, "rse", rid, dv, ts=ts_ent)
                    return dv

    enc = urllib.parse.quote(rid, safe="")
    code, body = http_get_text(f"{SITE_BASE}/p/{enc}/agent.txt", timeout=timeout, cfg=cfg, respect_backoff=True)
    if code != 200:
        return None
    result: str | None = None
    if body and _REPORTED_SOLVED_HEADER_RE.search(body):
        m_url = _REPORTED_SOLVED_URL_RE.search(body)
        src_url = f" ({m_url.group(1)})" if m_url else ""
        result = f"root {rid} is REPORTED SOLVED ELSEWHERE, BEING CHECKED{src_url}"
    if use_cache and cfg is not None and disk_path is not None:
        ts_now = time.time()
        _mem_cache_set(cfg, "rse", rid, result, ts=ts_now)
        _merge_save_ttl_disk_cache(
            disk_path,
            {rid: {"ts": ts_now, "val": result}},
            _RSE_CACHE_TTL_SEC,
        )
    return result


def _desk_next_cooldown_reason(cfg: FleetConfig | None) -> str:
    if cfg is None:
        return ""
    now = time.time()
    hit, val = _mem_cache_get(cfg, "desk_next_backoff", "next", _DESK_NEXT_BACKOFF_TTL_SEC, now=now)
    if hit and isinstance(val, str):
        return val
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return ""
    disk_path = claims_dir / _DESK_NEXT_BACKOFF_FILE
    if is_link_or_junction(disk_path):
        return ""
    ent = _load_ttl_disk_cache(disk_path, _DESK_NEXT_BACKOFF_TTL_SEC, now=now).get("next")
    if isinstance(ent, dict):
        reason = ent.get("reason")
        if isinstance(reason, str) and reason.strip():
            clean_reason = reason.strip()[:120]
            ts_ent = _safe_finite_float(ent.get("ts"), now) or now
            _mem_cache_set(cfg, "desk_next_backoff", "next", clean_reason, ts=ts_ent)
            return clean_reason
    return ""


def _record_desk_next_cooldown(cfg: FleetConfig | None, reason: str) -> None:
    if cfg is None:
        return
    clean_reason = str(reason or "HTTP 503").strip()[:120] or "HTTP 503"
    now = time.time()
    _mem_cache_set(cfg, "desk_next_backoff", "next", clean_reason, ts=now)
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return
    disk_path = claims_dir / _DESK_NEXT_BACKOFF_FILE
    if is_link_or_junction(disk_path):
        return
    _merge_save_ttl_disk_cache(
        disk_path,
        {"next": {"ts": now, "reason": clean_reason}},
        _DESK_NEXT_BACKOFF_TTL_SEC,
    )


def get_desk_steps_paused_info(
    cfg: FleetConfig | None,
    *,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Return active `steps_paused` metadata dict if present and unexpired, else `None`."""
    if cfg is None:
        return None
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return None
    disk_path = claims_dir / _DESK_STEPS_PAUSED_FILE
    if is_link_or_junction(disk_path):
        return None
    cur_now = time.time() if now is None else float(now)

    def _valid_entry(ent: Any) -> dict[str, Any] | None:
        if not isinstance(ent, dict):
            return None
        ts_val = _safe_finite_float(ent.get("ts"), None)
        if ts_val is None or ts_val > cur_now + 60.0:
            return None
        ttl_val = _safe_finite_float(ent.get("ttl_sec"), _DESK_STEPS_PAUSED_TTL_SEC)
        if ttl_val is None or ttl_val <= 0.0:
            ttl_val = _DESK_STEPS_PAUSED_TTL_SEC
        if (cur_now - ts_val) >= ttl_val:
            return None
        return {
            "ts": ts_val,
            "ttl_sec": ttl_val,
            "detail": str(ent.get("detail") or "").strip()[:300],
        }

    hit, val = _mem_cache_get(cfg, "desk_steps_paused", "state", _DESK_STEPS_PAUSED_TTL_SEC, now=cur_now)
    if hit:
        valid = _valid_entry(val)
        if valid is not None:
            return valid
        scope = _cache_scope_key(cfg)
        if scope is not None:
            with _MEM_CACHE_LOCK:
                _MEM_CACHE.pop((scope, "desk_steps_paused", "state"), None)

    ent = _load_ttl_disk_cache(disk_path, _DESK_STEPS_PAUSED_TTL_SEC, now=cur_now).get("state")
    valid = _valid_entry(ent)
    if valid is not None:
        _mem_cache_set(cfg, "desk_steps_paused", "state", valid, ts=valid["ts"])
        return valid
    return None


def is_desk_steps_paused(cfg: FleetConfig | None, *, now: float | None = None) -> bool:
    """Return True while LeftToSolve.com desk `steps_paused` backoff is active."""
    return get_desk_steps_paused_info(cfg, now=now) is not None


def record_desk_steps_paused(
    cfg: FleetConfig | None,
    detail: str = "",
    *,
    ttl_sec: float = _DESK_STEPS_PAUSED_TTL_SEC,
    now: float | None = None,
) -> None:
    """Persist short-TTL `steps_paused` state so queues route to unsplit roots without poisoning skips."""
    if cfg is None:
        return
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return
    disk_path = claims_dir / _DESK_STEPS_PAUSED_FILE
    if is_link_or_junction(disk_path):
        return
    cur_now = time.time() if now is None else float(now)
    eff_ttl = _safe_finite_float(ttl_sec, _DESK_STEPS_PAUSED_TTL_SEC)
    if eff_ttl is None or eff_ttl <= 0.0:
        eff_ttl = _DESK_STEPS_PAUSED_TTL_SEC
    clean_detail = str(detail or "steps_paused").strip()[:300] or "steps_paused"
    entry = {"ts": cur_now, "ttl_sec": eff_ttl, "detail": clean_detail}
    _mem_cache_set(cfg, "desk_steps_paused", "state", entry, ts=cur_now)
    _merge_save_ttl_disk_cache(disk_path, {"state": entry}, eff_ttl)


def clear_desk_steps_paused(cfg: FleetConfig | None) -> None:
    """Clear active `steps_paused` memory and disk state."""
    if cfg is None:
        return
    scope = _cache_scope_key(cfg)
    if scope is not None:
        with _MEM_CACHE_LOCK:
            _MEM_CACHE.pop((scope, "desk_steps_paused", "state"), None)
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return
    disk_path = claims_dir / _DESK_STEPS_PAUSED_FILE
    if is_link_or_junction(disk_path):
        return
    try:
        disk_path.unlink(missing_ok=True)
    except OSError:
        pass


def acquire_desk_lease(
    cfg: FleetConfig,
    oma_dir: Path,
    problem_id: str,
    *,
    timeout: int = 25,
) -> tuple[bool, str, str]:
    """Acquire a server desk lease directly via HTTP and persist it like upstream `tools/lease_files.py`.

    Returns `(ok, leased_id_or_error_code, detail)`. Never spawns `bash.exe`, so it works inside
    restricted Windows sandboxes.
    """
    pid = validate_problem_id(problem_id)
    handle = (cfg.github_handle or "").strip()
    if not is_valid_github_handle(handle):
        return False, "missing_github_handle", ""

    cached_down = _desk_next_cooldown_reason(cfg)
    if cached_down:
        return (
            False,
            "desk_unavailable_cached",
            f"desk /api/desk/next recently returned {cached_down}; proceeding lease-free during cooldown",
        )

    url = (
        f"{SITE_BASE}/api/desk/next?"
        f"handle={urllib.parse.quote(handle, safe='')}"
        f"&agent=lts-fleet&batch=1"
        f"&problem={urllib.parse.quote(pid, safe='')}"
    )
    code, body = http_get_text(url, timeout=timeout, cfg=cfg, respect_backoff=True, record_backoff=False)
    data: dict[str, Any] | None = None
    if body.strip():
        try:
            parsed = _loads_strict_json(body)
            if isinstance(parsed, dict):
                data = parsed
        except (json.JSONDecodeError, ValueError, TypeError):
            data = None

    if isinstance(data, dict) and data.get("error"):
        err = str(data.get("error") or "").strip()
        hint = str(data.get("hint") or "").strip()
        src_url = str(data.get("url") or "").strip()
        detail = f"desk said: {err}" + (f" {hint}" if hint else "") + (f" (source: {src_url})" if src_url else "")
        if err.lower() == "steps_paused" or "steps_paused" in detail.lower():
            record_desk_steps_paused(cfg, detail or err)
        return False, err, detail

    if code in (429, 502, 503, 504):
        _record_desk_next_cooldown(cfg, f"HTTP {code}")

    if code != 200 or not isinstance(data, dict):
        return False, f"http_{code}", f"HTTP {code}: {body.strip()[:200]}"

    lease_tok = str(data.get("lease") or "").strip()
    raw_prob_obj = data.get("problem")
    raw_prob = str(raw_prob_obj.get("id") if isinstance(raw_prob_obj, dict) else pid).strip() or pid
    try:
        leased_id = validate_problem_id(raw_prob)
    except ValueError:
        return False, "invalid_response", "Desk returned an invalid problem ID."
    if (
        not lease_tok
        or lease_tok.lower() == "none"
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in lease_tok)
    ):
        return False, "invalid_response", "Desk returned an invalid lease response."

    state_dir = oma_dir / ".oma"
    leases_dir = state_dir / "leases"
    locks_dir = state_dir / "lease-locks"
    for p in (state_dir, leases_dir, locks_dir):
        if is_link_or_junction(p):
            return False, "unsafe_path", f"Refusing symlink or junction path: {p}"
    leases_dir.mkdir(parents=True, exist_ok=True)
    locks_dir.mkdir(parents=True, exist_ok=True)

    lease_path = ensure_contained_path(leases_dir / leased_id, leases_dir, allow_missing=True)
    lock_path = ensure_contained_path(locks_dir / leased_id, locks_dir, allow_missing=True)
    if is_link_or_junction(lease_path) or is_link_or_junction(lock_path):
        return False, "unsafe_path", f"Refusing symlink or junction lease path for {leased_id}"

    # Match upstream tools/lease_files.py locking semantics (never unlink the lock inode).
    with open(lock_path, "a+b") as lock_fh:
        locked = False
        try:
            if os.name == "nt":
                import msvcrt

                lock_fh.seek(0)
                msvcrt.locking(lock_fh.fileno(), msvcrt.LK_LOCK, 1)
                locked = True
            else:
                import fcntl

                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                locked = True
            atomic_write_text(lease_path, lease_tok + "\n")
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        import msvcrt

                        lock_fh.seek(0)
                        msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass

    me_path = state_dir / "me"
    if not is_link_or_junction(me_path):
        try:
            atomic_write_text(me_path, handle + "\n")
        except OSError:
            pass
    if ".R" in pid or ".R" in leased_id:
        clear_desk_steps_paused(cfg)
    return True, leased_id, ""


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
    # Intentionally exempt from rate-limit backoff so active lease slots can always be released.
    code, body = http_get_text(url, timeout=timeout, cfg=cfg, method="POST", record_backoff=False)
    data: dict[str, Any] | None = None
    parse_failed = False
    if body.strip():
        try:
            parsed = _loads_strict_json(body)
            if isinstance(parsed, dict) and parsed:
                data = parsed
            else:
                parse_failed = True
        except (json.JSONDecodeError, ValueError, TypeError):
            parse_failed = True

    if code == 200:
        if parse_failed:
            return False
        if data is not None:
            return (
                data.get("ok") is True
                and not data.get("error")
                and not data.get("degraded")
                and data.get("stored", True) is True
            )
        return True
    if code == 409 and data is not None and data.get("error") == "not_active":
        return True
    return False


def run_gh_api(endpoint: str, timeout: int = 15, cfg: FleetConfig | None = None) -> Any | None:
    gh = _gh_bin(cfg)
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
            **hidden_subprocess_kwargs(),
        )
        if res.returncode == 0 and res.stdout.strip():
            return _loads_strict_json(res.stdout)
    except Exception:
        pass
    return None


def sync_github_fork_upstream(
    cfg: FleetConfig,
    *,
    owner: str = "",
    repo: str = "open-math-agents",
    branch: str = "main",
    timeout: int = 20,
) -> dict[str, Any]:
    """Sync a contributor's GitHub fork branch with upstream via `gh api merge-upstream`.

    Returns a structured dict and never raises on missing tools, missing owner, timeouts,
    or transient HTTP errors (such as 409/422).
    """
    gh = _gh_bin(cfg)
    if not gh:
        reason = "gh CLI is not available"
        return {"ok": False, "skipped": True, "status": "skipped", "reason": reason, "message": reason}

    resolved_owner = (owner or (cfg.github_handle if cfg is not None else "")).strip()
    if (
        not resolved_owner
        or resolved_owner.lower() in {"your_github_handle", "your-github-handle", "changeme"}
        or "/" in resolved_owner
        or "\\" in resolved_owner
        or ".." in resolved_owner
    ):
        reason = "GitHub fork owner/handle is not configured"
        return {"ok": False, "skipped": True, "status": "skipped", "reason": reason, "message": reason}

    repo_clean = (repo or "").strip()
    branch_clean = (branch or "").strip()
    if not repo_clean or not branch_clean or "/" in repo_clean or "\\" in repo_clean or ".." in repo_clean:
        reason = "invalid repository or branch name"
        return {"ok": False, "skipped": True, "status": "skipped", "reason": reason, "message": reason}

    cmd = [
        gh,
        "api",
        "-X",
        "POST",
        f"repos/{resolved_owner}/{repo_clean}/merge-upstream",
        "-f",
        f"branch={branch_clean}",
    ]
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            **hidden_subprocess_kwargs(),
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "status": "timeout",
            "message": f"gh api merge-upstream timed out after {timeout}s",
        }
    except Exception as exc:
        return {"ok": False, "status": "error", "message": str(exc)}

    stdout_txt = (res.stdout or "").strip()
    stderr_txt = (res.stderr or "").strip()
    payload: dict[str, Any] = {}
    for candidate in (stdout_txt, stderr_txt):
        if candidate.startswith("{"):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    payload = parsed
                    break
            except json.JSONDecodeError:
                pass

    if res.returncode == 0:
        status = str(payload.get("merge_type") or "synced").strip() or "synced"
        message = str(payload.get("message") or stdout_txt or "upstream synced").strip()
        return {"ok": True, "status": status, "message": message}

    http_code = ""
    raw_status = payload.get("status")
    if isinstance(raw_status, (int, str)) and str(raw_status).strip().isdigit():
        http_code = str(raw_status).strip()
    if not http_code:
        m = _HTTP_STATUS_IN_TEXT_RE.search(stderr_txt) or _HTTP_STATUS_IN_TEXT_RE.search(stdout_txt)
        if m:
            http_code = m.group(1)

    status = f"http_{http_code}" if http_code else f"exit_{res.returncode}"
    message = str(payload.get("message") or stderr_txt or stdout_txt or f"gh api failed (exit {res.returncode})").strip()
    return {"ok": False, "status": status, "message": message}


def _curl_probe_status(
    curl: str,
    url: str,
    *,
    head: bool,
    timeout: int,
    cfg: FleetConfig | None = None,
) -> int:
    cmd = [curl, "-sS", "-L", "--max-time", str(timeout)]
    if head:
        cmd.append("-I")
    else:
        cmd.extend(["-H", "Range: bytes=0-0"])
    cmd.extend(["-w", "\n%{http_code}", url])
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout + 5,
            **hidden_subprocess_kwargs(),
        )
        raw = (res.stdout or b"").decode("utf-8", errors="replace").rstrip("\r\n")
        head_txt, _, code_str = raw.rpartition("\n")
        code = int(code_str.strip()) if code_str.strip().isascii() and code_str.strip().isdigit() else 0
        if code in (429, 503):
            sec = _parse_retry_after(head_txt, 30.0) if head else 30.0
            _record_api_backoff(cfg, sec, f"HTTP {code}", url=url)
        if res.returncode != 0:
            return 0
        return code
    except Exception:
        return 0


def _urllib_probe_status(
    url: str,
    *,
    head: bool,
    timeout: int,
    cfg: FleetConfig | None = None,
) -> int:
    headers = {"User-Agent": _USER_AGENT}
    if not head:
        headers["Range"] = "bytes=0-0"
    req = urllib.request.Request(
        url,
        method=("HEAD" if head else "GET"),
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if record_backoff and code in (429, 503):
            ra = exc.headers.get("Retry-After") if exc.headers else None
            _record_api_backoff(cfg, _parse_retry_after_value(ra, 30.0), f"HTTP {code}", url=url)
        return code
    except Exception:
        return 0


def probe_raw_file_exists(
    url: str,
    *,
    timeout: int = 10,
    cfg: FleetConfig | None = None,
) -> bool:
    """Return True iff `url` responds 200 or 206 to HTTP HEAD (falling back to 1-byte Range GET on 405)."""
    target = (url or "").strip()
    if not target:
        return False
    if time.time() < _read_api_backoff_until(cfg, url=target):
        return False
    curl = _curl_bin(cfg)
    if curl:
        code = _curl_probe_status(curl, target, head=True, timeout=timeout, cfg=cfg)
        if code == 405:
            code = _curl_probe_status(curl, target, head=False, timeout=timeout, cfg=cfg)
        return code in (200, 206)

    code = _urllib_probe_status(target, head=True, timeout=timeout, cfg=cfg)
    if code == 405:
        code = _urllib_probe_status(target, head=False, timeout=timeout, cfg=cfg)
    return code in (200, 206)


def fetch_problem_meta_batch(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    max_workers: int = 8,
    timeout: int = 6,
    stagger_sec: float = 0.0,
) -> dict[str, dict[str, Any]]:
    """Parallel fail-open batch wrapper over `fetch_problem_meta` honoring shared backoff."""
    clean_ids = list(dict.fromkeys(str(p).strip() for p in problem_ids if str(p or "").strip()))
    if not clean_ids:
        return {}
    if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
        return {}
    workers = max(1, min(16, int(max_workers)))
    pace = max(0.0, float(stagger_sec))
    pace_lock = threading.Lock()
    next_slot = [0.0]
    out: dict[str, dict[str, Any]] = {}

    def _one(pid: str) -> tuple[str, dict[str, Any] | None]:
        if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
            return pid, None
        if pace > 0.0:
            with pace_lock:
                now_m = time.monotonic()
                wait = max(0.0, next_slot[0] - now_m)
                next_slot[0] = max(next_slot[0], now_m) + pace
            if wait > 0.0:
                time.sleep(wait)
            if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
                return pid, None
        try:
            meta = fetch_problem_meta(pid, timeout=timeout, cfg=cfg, use_cache=True)
        except Exception:
            return pid, None
        return pid, (meta if isinstance(meta, dict) else None)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_one, pid) for pid in clean_ids]
        for fut in as_completed(futs):
            try:
                pid, meta = fut.result()
            except Exception:
                continue
            if meta is not None:
                out[pid] = meta
    return out


_REPORTED_ROOTS_CACHE_NAME = ".reported_roots_cache.json"
_REPORTED_BAD_TTL_SEC = 86400.0
_REPORTED_CLEAN_TTL_SEC = 1800.0
_REPORTED_BAD_STATES = frozenset({"reported", "flagged", "refuted", "solved", "held"})


def fetch_reported_roots_batch(
    cfg: FleetConfig,
    roots: list[str],
    *,
    max_workers: int = 8,
    max_probe: int = 200,
    timeout: int = 6,
    allow_reported_solved_elsewhere: bool = False,
    stagger_sec: float = 0.0,
    probed_out: dict[str, int] | None = None,
) -> set[str]:
    """Batch-probe compact `/api/problems?q=<root>&limit=5` with persistent TTL cache.

    Returns root IDs currently marked `reported`/`flagged`/`refuted`/`solved`/`held`.
    When `allow_reported_solved_elsewhere=True`, `reported` roots are retained while
    `flagged`/`refuted`/`solved` remain filtered out.
    """
    clean_roots = list(dict.fromkeys(str(r).strip() for r in roots if str(r or "").strip()))
    if not clean_roots:
        return set()
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return set()
    cache_path = claims_dir / _REPORTED_ROOTS_CACHE_NAME
    if is_link_or_junction(cache_path):
        return set()

    now = time.time()
    cache: dict[str, dict[str, Any]] = {}
    if cache_path.is_file():
        try:
            raw = _loads_strict_json(cache_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, TypeError):
            raw = None
        if isinstance(raw, dict):
            for k, v in raw.items():
                if not isinstance(k, str) or not isinstance(v, dict):
                    continue
                st = str(v.get("state") or "").strip().lower() or None
                ts = _safe_finite_float(v.get("ts"), 0.0) or 0.0
                ttl = _REPORTED_BAD_TTL_SEC if st in _REPORTED_BAD_STATES else _REPORTED_CLEAN_TTL_SEC
                if ts > 0.0 and (now - ts) <= ttl and ts <= now + 60.0:
                    cache[k] = {"state": st, "ts": ts}

    to_probe: list[str] = [r for r in clean_roots if r not in cache]
    limit = max(0, int(max_probe))
    updates: dict[str, dict[str, Any]] = {}
    probed_slice = to_probe[:limit]
    if probed_out is not None:
        probed_out["probed"] = 0
    if probed_slice and time.time() >= _read_api_backoff_until(cfg, url=SITE_BASE):
        workers = max(1, min(16, int(max_workers)))
        pace = max(0.0, float(stagger_sec))
        pace_lock = threading.Lock()
        next_slot = [0.0]
        if probed_out is not None:
            probed_out["probed"] = len(probed_slice)

        def _probe_one(rid: str) -> tuple[str, str | None] | None:
            if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
                return None
            if pace > 0.0:
                with pace_lock:
                    now_m = time.monotonic()
                    wait = max(0.0, next_slot[0] - now_m)
                    next_slot[0] = max(next_slot[0], now_m) + pace
                if wait > 0.0:
                    time.sleep(wait)
                if time.time() < _read_api_backoff_until(cfg, url=SITE_BASE):
                    return None
            enc = urllib.parse.quote(rid, safe="")
            code, data = http_get_json(
                f"{SITE_BASE}/api/problems?q={enc}&limit=5",
                timeout=timeout,
                cfg=cfg,
                respect_backoff=True,
            )
            if code != 200 or data is None:
                return None
            items: list[Any]
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                raw_items = data.get("problems") or data.get("items") or data.get("results") or []
                items = raw_items if isinstance(raw_items, list) else []
            else:
                items = []
            matched_state: str | None = None
            for it in items:
                if not isinstance(it, dict):
                    continue
                if str(it.get("id") or "").strip() != rid:
                    continue
                if it.get("solved") is True or bool(it.get("solution")):
                    matched_state = "solved"
                elif it.get("refuted") is True:
                    matched_state = "refuted"
                elif it.get("blocked") is True:
                    matched_state = "flagged"
                else:
                    st = str(it.get("state") or "").strip().lower()
                    if st in _REPORTED_BAD_STATES:
                        matched_state = st
                break
            return rid, matched_state

        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(_probe_one, r) for r in probed_slice]
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                except Exception:
                    continue
                if res is None:
                    continue
                rid, st = res
                ent = {"state": st, "ts": round(time.time(), 2)}
                cache[rid] = ent
                updates[rid] = ent

    if updates and not is_link_or_junction(claims_dir) and not is_link_or_junction(cache_path):
        lock_path = cache_path.with_name(cache_path.name + ".lock")
        if not is_link_or_junction(lock_path):
            try:
                claims_dir.mkdir(parents=True, exist_ok=True)
                with file_lock(lock_path, timeout_sec=5.0) as have_lock:
                    if have_lock and not is_link_or_junction(cache_path):
                        merged: dict[str, dict[str, Any]] = {}
                        if cache_path.is_file():
                            try:
                                disk_raw = _loads_strict_json(cache_path.read_text(encoding="utf-8"))
                            except (OSError, UnicodeDecodeError, ValueError, TypeError):
                                disk_raw = None
                            if isinstance(disk_raw, dict):
                                t_now = time.time()
                                for k, v in disk_raw.items():
                                    if not isinstance(k, str) or not isinstance(v, dict):
                                        continue
                                    st = str(v.get("state") or "").strip().lower() or None
                                    ts = _safe_finite_float(v.get("ts"), 0.0) or 0.0
                                    ttl = _REPORTED_BAD_TTL_SEC if st in _REPORTED_BAD_STATES else _REPORTED_CLEAN_TTL_SEC
                                    if ts > 0.0 and (t_now - ts) <= ttl and ts <= t_now + 60.0:
                                        merged[k] = {"state": st, "ts": ts}
                        for k, v in updates.items():
                            cur = merged.get(k)
                            if cur is None or v["ts"] >= (_safe_finite_float(cur.get("ts"), 0.0) or 0.0):
                                merged[k] = v
                        atomic_write_text(
                            cache_path,
                            json.dumps(merged, separators=(",", ":"), allow_nan=False) + "\n",
                        )
            except (OSError, ValueError, TypeError):
                pass

    blocked_states = (
        frozenset({"flagged", "refuted", "solved"})
        if allow_reported_solved_elsewhere
        else _REPORTED_BAD_STATES
    )
    return {
        r
        for r in clean_roots
        if isinstance(cache.get(r), dict) and str(cache[r].get("state") or "").lower() in blocked_states
    }


def query_frontier(
    cfg: FleetConfig,
    *,
    max_open: int = 2,
    limit: int = 100,
    timeout: int = 15,
) -> list[dict[str, Any]]:
    """Query `wiki.lefttosolve.com/api/frontier` while respecting shared `api_backoff.json` state."""
    if time.time() < _read_api_backoff_until(cfg, url=WIKI_BASE):
        return []
    max_open_val = max(0, int(max_open))
    limit_val = max(1, int(limit))
    url = f"{WIKI_BASE}/api/frontier?maxOpen={max_open_val}&limit={limit_val}"
    code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=True)
    if code != 200 or data is None:
        return []

    raw_items: Any = None
    if isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        for key in ("frontier", "items", "problems", "trees", "results", "data"):
            val = data.get(key)
            if isinstance(val, list):
                raw_items = val
                break
    if not isinstance(raw_items, list):
        return []
    return [item for item in raw_items if isinstance(item, dict)]
