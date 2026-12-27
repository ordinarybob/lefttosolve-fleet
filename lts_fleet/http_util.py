"""Cloudflare-safe UTF-8 HTTP, rate-limit backoff, dead-CI PR filtering, fork sync, and lefttosolve.com API utilities."""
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
_HTTP_STATUS_IN_TEXT_RE = re.compile(r"\bHTTP\s+(\d{3})\b")
_NO_VERDICT_CHECK_RE = re.compile(r"no[-_]?verdict", re.I)
_SINGLE_FILE_CHECK_RE = re.compile(r"(?:^|/\s*)(?:check|check-proof)$", re.I)
_ALIVE_CHECK_STATUSES = frozenset({"IN_PROGRESS", "QUEUED", "PENDING", "EXPECTED", "WAITING", "REQUESTED"})
_FAILED_CHECK_CONCLUSIONS = frozenset(
    {"FAILURE", "ERROR", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"}
)
_IGNORED_CHECK_CONCLUSIONS = frozenset({"SKIPPED", "NEUTRAL"})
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


def _sanitize_pending_hit(hit: Any, *, ignore_dead_ci: bool = True) -> dict[str, Any] | None:
    if not isinstance(hit, dict):
        return None
    if ignore_dead_ci and _entry_is_ci_dead(hit):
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
    elif isinstance(pr_raw, dict):
        pr_num = pr_raw.get("number") or pr_raw.get("pr")
        if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0:
            out["pr"] = pr_num
    for k in ("status", "kind", "at", "source", "title", "since", "ok"):
        if k in hit and isinstance(hit[k], (str, int, float, bool)):
            out[k] = hit[k]
    if "title" not in out and isinstance(pr_raw, dict) and isinstance(pr_raw.get("title"), str):
        out["title"] = pr_raw["title"]
    for ck in ("statusCheckRollup", "checks", "status_checks"):
        if isinstance(hit.get(ck), (list, dict)):
            out[ck] = hit[ck]
        elif isinstance(pr_raw, dict) and isinstance(pr_raw.get(ck), (list, dict)) and ck not in out:
            out[ck] = pr_raw[ck]
    return out


def _resolve_pending_entry(raw_entry: Any, *, ignore_dead_ci: bool = True) -> dict[str, Any] | None:
    if isinstance(raw_entry, dict):
        return _sanitize_pending_hit(raw_entry, ignore_dead_ci=ignore_dead_ci)
    if isinstance(raw_entry, list):
        candidates = [item for item in raw_entry if isinstance(item, dict)]
        if ignore_dead_ci:
            candidates, _ = filter_alive_pending_prs(candidates)
        for item in candidates:
            san = _sanitize_pending_hit(item, ignore_dead_ci=ignore_dead_ci)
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
    ignore_dead_ci: bool = True,
) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Query lefttosolve.com/api/pending?view=earliest returning `(earliest, ok, error)`.

    Preserves literal commas in `paths`, respects URL length limits, validates handles and payloads,
    optionally excludes dead-CI open PR entries, shares fleet-wide 429/503 backoff, and uses a
    short-TTL cache to curb redundant polling.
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
            resolved = _resolve_pending_entry(ent.get("hit"), ignore_dead_ci=ignore_dead_ci)
            if resolved is not None:
                out[rp] = resolved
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
        # Encode each path individually and join with literal `,` (`%2C` triggers HTTP 400).
        paths_param = ",".join(urllib.parse.quote(p, safe="/") for p in chunk)
        url = f"{base_prefix}{paths_param}{by_suffix}"
        code, data = http_get_json(url, timeout=timeout, cfg=cfg, respect_backoff=True)
        if code == 200 and isinstance(data, dict) and isinstance(data.get("earliest"), dict):
            earliest_map = data["earliest"]
            ts_now = time.time()
            for rp in chunk:
                raw_entry = earliest_map.get(rp)
                san = _resolve_pending_entry(raw_entry, ignore_dead_ci=ignore_dead_ci)
                if san is not None:
                    out[rp] = san
                cache[rp] = {"ts": ts_now, "hit": _cacheable_pending_entry(raw_entry)}
                cache_dirty = True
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
                san = _resolve_pending_entry(raw_list, ignore_dead_ci=ignore_dead_ci)
                if san is not None:
                    out[rp] = san
                cache[rp] = {"ts": ts_now, "hit": _cacheable_pending_entry(raw_list)}
                cache_dirty = True
        else:
            all_ok = False
            err_msg = f"HTTP {code}" if code else "network/timeout error"
            if code in (429, 503, 0):
                break

    if cache_dirty and use_cache:
        _save_pending_cache(cfg, cache)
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
                        if ignore_dead_ci and _entry_is_ci_dead(v):
                            continue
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
    gh = cfg.tool_bin("gh_bin", ("gh",)) if cfg is not None else shutil.which("gh")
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


def _curl_probe_status(curl: str, url: str, *, head: bool, timeout: int) -> int:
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
        )
        raw = (res.stdout or b"").decode("utf-8", errors="replace").rstrip("\r\n")
        _, _, code_str = raw.rpartition("\n")
        return int(code_str.strip()) if code_str.strip().isdigit() else 0
    except Exception:
        return 0


def _urllib_probe_status(url: str, *, head: bool, timeout: int) -> int:
    headers = {"User-Agent": "lefttosolve-fleet/0.4 (+https://lefttosolve.com)"}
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
        return int(exc.code)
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
    curl = _curl_bin(cfg)
    if curl:
        code = _curl_probe_status(curl, target, head=True, timeout=timeout)
        if code == 405:
            code = _curl_probe_status(curl, target, head=False, timeout=timeout)
        return code in (200, 206)

    code = _urllib_probe_status(target, head=True, timeout=timeout)
    if code == 405:
        code = _urllib_probe_status(target, head=False, timeout=timeout)
    return code in (200, 206)


def query_frontier(
    cfg: FleetConfig,
    *,
    max_open: int = 2,
    limit: int = 100,
    timeout: int = 15,
) -> list[dict[str, Any]]:
    """Query `lefttosolve.com/api/frontier` while respecting shared `api_backoff.json` state."""
    if time.time() < _read_api_backoff_until(cfg):
        return []
    max_open_val = max(0, int(max_open))
    limit_val = max(1, int(limit))
    url = f"{SITE_BASE}/api/frontier?maxOpen={max_open_val}&limit={limit_val}"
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
