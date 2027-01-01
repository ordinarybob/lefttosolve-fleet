"""Dev instrumentation: structured anomaly log (`claims/dev_anomalies.jsonl`) and live health detector."""
from __future__ import annotations

import collections
import json
import math
import os
import re
import stat
import threading
import time
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    file_lock,
    is_link_or_junction,
    redact_mapping,
    redact_text_secrets,
    reject_json_constant,
    replace_with_retry,
)
from .daemon_ctl import daemon_status
from .events import (
    _epoch_to_utc_iso,
    _open_jsonl_append_nofollow,
    _open_reg_nofollow_nonblock,
    _parse_ts_epoch,
    _sanitize_json_value,
    parse_iso_utc_epoch,
    read_jsonl_rotated,
    utc_now_iso,
)
from .resources import lock_owner_is_alive

DEV_ANOMALIES_NAME = "dev_anomalies.jsonl"
_MAX_LOG_BYTES = 2 * 1024 * 1024
_MAX_SUMMARY_CHARS = 512
_MAX_METRICS_BYTES = 16 * 1024
_MAX_DAEMON_TAIL_BYTES = 32768
_MAX_EVENTS_TAIL_LINES = 20000
_MAX_ANOMALIES_TAIL_LINES = 10000
_EVENTS_BACKUP_COUNT = 3
_ANOMALIES_BACKUP_COUNT = 1
_REFRESH_SLOW_THRESHOLD_SEC = 120.0
_DERIVED_HEALTH_SOURCE_TYPE = "derived_health"
_DEDUP_LOCK = threading.Lock()
_DEDUP_MAX_ENTRIES = 1024
_DEDUP_LAST_TS: collections.OrderedDict[tuple[str, str, str], float] = collections.OrderedDict()
_CACHE_LOCK = threading.Lock()
_JSONL_CACHE_MAX = 16
_JSONL_CACHE: dict[str, tuple[tuple[Any, ...], float, list[dict[str, Any]]]] = {}
_LOG_SIG_CACHE_MAX = 128
_LOG_SIG_CACHE: dict[str, tuple[int, int, str]] = {}
_REF_DUR_CACHE_MAX = 16
_REF_DUR_CACHE: dict[str, tuple[int, int, float | None]] = {}
_ORIG_READ_JSONL_ROTATED = read_jsonl_rotated

_TRACEBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("unhandled", re.compile(r"Unhandled (?:GET|POST|exception|error)", re.I)),
    ("access_denied_crash", re.compile(r"0xC0000022", re.I)),
    ("codex_untrusted", re.compile(r"Untrusted project|project is untrusted", re.I)),
)
_REFRESH_DUR_RE = re.compile(r"\[refresh\]\s+([0-9]+(?:\.[0-9]+)?)s\s*\|")


def _anomalies_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / DEV_ANOMALIES_NAME


def _rotate_if_needed(path: Path) -> None:
    if is_link_or_junction(path) or not path.is_file():
        return
    try:
        if path.stat().st_size < _MAX_LOG_BYTES:
            return
    except OSError:
        return
    backup = path.with_name(f"{path.name}.1")
    if is_link_or_junction(backup):
        return
    try:
        replace_with_retry(path, backup)
    except OSError:
        pass


def _prune_dedup_map_locked(now: float, keep_sec: float) -> None:
    cutoff = now - max(300.0, keep_sec)
    stale = [k for k, ts in _DEDUP_LAST_TS.items() if ts < cutoff]
    for k in stale:
        _DEDUP_LAST_TS.pop(k, None)
    while len(_DEDUP_LAST_TS) >= _DEDUP_MAX_ENTRIES:
        _DEDUP_LAST_TS.popitem(last=False)


def _bound_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_mapping(_sanitize_json_value(metrics))
    if not isinstance(redacted, dict):
        return {}
    encoded = json.dumps(redacted, separators=(",", ":"), allow_nan=False, default=str).encode("utf-8")
    if len(encoded) <= _MAX_METRICS_BYTES:
        return redacted
    preview = redact_text_secrets(encoded[:512].decode("utf-8", errors="ignore"))
    return {
        "_truncated": True,
        "_original_bytes": len(encoded),
        "preview": preview,
    }


def record_dev_anomaly(
    cfg: FleetConfig,
    *,
    kind: str,
    source: str,
    severity: str = "warn",
    summary: str,
    metrics: dict[str, Any] | None = None,
    dedup_key: str = "",
    cooldown_sec: float = 300.0,
    source_type: str = "",
) -> bool:
    """Append a deduplicated, bounded, secret-redacted anomaly entry to `claims/dev_anomalies.jsonl`."""
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        return False
    clean_kind = re.sub(r"[^a-zA-Z0-9._-]+", "_", (kind or "").strip().lower()).strip("_") or "unknown"
    clean_source = re.sub(r"[^a-zA-Z0-9._-]+", "_", (source or "").strip().lower()).strip("_") or "fleet"
    clean_sev = severity.strip().lower() if isinstance(severity, str) else "warn"
    if clean_sev not in ("info", "warn", "error"):
        clean_sev = "warn"
    clean_summary = redact_text_secrets(" ".join(str(summary or "").splitlines()).strip())[:_MAX_SUMMARY_CHARS]
    if not clean_summary:
        return False

    now = time.time()
    dkey = (os.path.normcase(str(claims_dir)), clean_kind, str(dedup_key or clean_summary[:80]))
    eff_cd = max(0.0, float(cooldown_sec)) if math.isfinite(cooldown_sec) else 300.0
    if eff_cd > 0.0:
        with _DEDUP_LOCK:
            last = _DEDUP_LAST_TS.get(dkey)
            if last is not None and (now - last) < eff_cd:
                return False

    rec: dict[str, Any] = {
        "ts": _epoch_to_utc_iso(now),
        "ts_epoch": round(now, 6),
        "kind": clean_kind,
        "source": clean_source,
        "severity": clean_sev,
        "summary": clean_summary,
    }
    clean_source_type = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(source_type or "").strip().lower()).strip("_")
    if clean_source_type:
        rec["source_type"] = clean_source_type
    if isinstance(metrics, dict) and metrics:
        bounded = _bound_metrics(metrics)
        if bounded:
            rec["metrics"] = bounded

    path = _anomalies_path(cfg)
    if is_link_or_junction(path):
        return False
    lock_path = path.with_name(f".{path.name}.lock")
    if is_link_or_junction(lock_path):
        return False
    try:
        claims_dir.mkdir(parents=True, exist_ok=True)
        payload = (json.dumps(rec, separators=(",", ":"), allow_nan=False, default=str) + "\n").encode("utf-8")
        with file_lock(lock_path, timeout_sec=3.0, poll_sec=0.02) as have_lock:
            if not have_lock or is_link_or_junction(claims_dir) or is_link_or_junction(path):
                return False
            _rotate_if_needed(path)
            with _open_jsonl_append_nofollow(path) as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.write(b"\n")
                fh.write(payload)
                fh.flush()
    except (OSError, ValueError, TypeError):
        return False

    if eff_cd > 0.0:
        with _DEDUP_LOCK:
            _prune_dedup_map_locked(now, eff_cd)
            _DEDUP_LAST_TS[dkey] = now
            _DEDUP_LAST_TS.move_to_end(dkey)
    return True


def _record_epoch(obj: dict[str, Any]) -> float | None:
    ep = _parse_ts_epoch(obj)
    if ep is not None:
        return ep
    return parse_iso_utc_epoch(obj.get("ts"))


def _single_stat_sig(path: Path) -> tuple[bool, int, int, int]:
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        return (True, -1, -1, -1)
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return (False, -1, -1, -1)
        return (False, st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return (False, 0, 0, 0)


def _rotated_stat_sigs(path: Path, max_archives: int) -> tuple[tuple[bool, int, int, int], ...]:
    return tuple(
        [_single_stat_sig(path)]
        + [_single_stat_sig(path.with_name(f"{path.name}.{i}")) for i in range(1, max_archives + 1)]
    )


def _read_jsonl_rotated_cached(
    path: Path,
    *,
    max_lines: int,
    max_archives: int,
    since_epoch: float,
) -> list[dict[str, Any]]:
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        return []
    if read_jsonl_rotated is not _ORIG_READ_JSONL_ROTATED:
        return read_jsonl_rotated(path, max_lines=max_lines, since_epoch=since_epoch, max_archives=max_archives)
    sigs = _rotated_stat_sigs(path, max_archives)
    if sigs[0][0]:
        return []
    since_bucket = float(int(since_epoch // 30) * 30) if since_epoch > 0.0 else 0.0
    ckey = os.path.normcase(str(path))
    rows: list[dict[str, Any]] | None = None
    with _CACHE_LOCK:
        cached = _JSONL_CACHE.get(ckey)
        if cached is not None and cached[0] == (sigs, max_lines, max_archives) and cached[1] <= since_bucket:
            rows = cached[2]
    if rows is None:
        rows = read_jsonl_rotated(
            path,
            max_lines=max_lines,
            since_epoch=since_bucket,
            max_archives=max_archives,
        )
        post_sigs = _rotated_stat_sigs(path, max_archives)
        if post_sigs == sigs:
            with _CACHE_LOCK:
                if len(_JSONL_CACHE) >= _JSONL_CACHE_MAX and ckey not in _JSONL_CACHE:
                    _JSONL_CACHE.pop(next(iter(_JSONL_CACHE)))
                _JSONL_CACHE[ckey] = ((sigs, max_lines, max_archives), since_bucket, rows)
    if since_epoch <= 0.0:
        return rows
    out: list[dict[str, Any]] = []
    for obj in rows:
        ep = _record_epoch(obj)
        if ep is not None and ep >= since_epoch:
            out.append(obj)
    return out


def _read_jsonl_tail(path: Path, max_bytes: int, since_epoch: float = 0.0) -> list[dict[str, Any]]:
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return []
    try:
        with _open_reg_nofollow_nonblock(path) as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return []
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                fh.readline()
            raw = fh.read(max_bytes)
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s, parse_constant=reject_json_constant)
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        if since_epoch > 0.0:
            ep = _record_epoch(obj)
            if ep is None or ep < since_epoch:
                continue
        out.append(obj)
    return out


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return None
    try:
        with _open_reg_nofollow_nonblock(path) as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
                return None
            raw = fh.read(262144)
        obj = json.loads(raw.decode("utf-8", errors="replace"), parse_constant=reject_json_constant)
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def _read_tail_text(path: Path, max_bytes: int = _MAX_DAEMON_TAIL_BYTES) -> str:
    if is_link_or_junction(path.parent) or is_link_or_junction(path) or not path.is_file():
        return ""
    try:
        with _open_reg_nofollow_nonblock(path) as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return ""
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                fh.readline()
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _match_log_signature(tail: str) -> str:
    """Detect known crash signatures in linear time without backtracking regexes."""
    for label, pat in _TRACEBACK_PATTERNS:
        if pat.search(tail):
            return label
    for line in tail.splitlines():
        low = line.lower()
        if "setenv" in low and "reject" in low:
            return "ssh_setenv_reject"
    return ""


def collect_dev_health(
    cfg: FleetConfig,
    *,
    live_check: bool = True,
    lookback_hours: float = 6.0,
    record_findings: bool = False,
) -> dict[str, Any]:
    """Deterministically inspect daemons, logs, API backoffs, timings, and recorded anomalies."""
    now = time.time()
    hrs = max(0.25, min(168.0, float(lookback_hours)))
    since = now - hrs * 3600.0
    findings: list[dict[str, Any]] = []

    def _add(
        severity: str,
        kind: str,
        source: str,
        summary: str,
        metrics: dict[str, Any] | None = None,
        *,
        persist: bool = True,
    ) -> None:
        safe_summary = redact_text_secrets(summary)
        item: dict[str, Any] = {
            "severity": severity,
            "kind": kind,
            "source": source,
            "summary": safe_summary,
        }
        if metrics:
            item["metrics"] = metrics
        findings.append(item)
        if record_findings and persist and severity in ("warn", "error"):
            record_dev_anomaly(
                cfg,
                kind=kind,
                source=source,
                severity=severity,
                summary=safe_summary,
                metrics=metrics,
                dedup_key=f"{source}:{kind}",
                cooldown_sec=300.0,
                source_type=_DERIVED_HEALTH_SOURCE_TYPE,
            )

    # 1. Refresher stuck / slow / error checks
    disc_cfg = cfg.data.get("discovery") if isinstance(cfg.data, dict) else {}
    refresh_interval = 480.0
    if isinstance(disc_cfg, dict):
        ri = disc_cfg.get("refresh_interval_sec")
        if isinstance(ri, (int, float)) and not isinstance(ri, bool) and ri > 0:
            refresh_interval = float(ri)
    stuck_thresh = max(180.0, refresh_interval)

    ref_hb = _read_json_dict(cfg.paths.heartbeats_dir / "refresher.json") or {}
    ref_started = ref_hb.get("refresh_started_epoch")
    ref_finished = ref_hb.get("ts_epoch")
    raw_ref_err = " ".join(str(ref_hb.get("last_error") or "").splitlines()).strip()
    if raw_ref_err:
        # Redact before truncating so clipped tokens cannot leak prefixes.
        ref_last_err = redact_text_secrets(raw_ref_err)[:180]
        _add("warn", "REFRESHER_ERROR", "refresher", f"Refresher reported error: {ref_last_err}")

    daemons_map: dict[str, dict[str, Any]] = {}
    if live_check:
        try:
            dstat = daemon_status(cfg)
            raw_daemons = dstat.get("daemons") if isinstance(dstat, dict) else None
            if isinstance(raw_daemons, list):
                daemons_map = {
                    str(entry.get("name") or ""): entry
                    for entry in raw_daemons
                    if isinstance(entry, dict) and entry.get("name")
                }
        except Exception:
            daemons_map = {}

    if live_check:
        ref_running = bool(daemons_map.get("refresher", {}).get("running"))
    else:
        ref_pid = ref_hb.get("pid")
        ref_running = (
            isinstance(ref_pid, int)
            and not isinstance(ref_pid, bool)
            and ref_pid > 0
            and lock_owner_is_alive(ref_hb)
        )
    if (
        ref_running
        and isinstance(ref_started, (int, float))
        and not isinstance(ref_started, bool)
        and (not isinstance(ref_finished, (int, float)) or isinstance(ref_finished, bool) or ref_started > ref_finished)
    ):
        in_flight_s = max(0.0, now - float(ref_started))
        if in_flight_s > stuck_thresh:
            _add(
                "error",
                "REFRESHER_STUCK",
                "refresher",
                f"Problem Refresher has been running a single refresh for {in_flight_s:.0f}s (>{stuck_thresh:.0f}s).",
                {"in_flight_sec": round(in_flight_s, 1), "threshold_sec": round(stuck_thresh, 1)},
            )

    # Fallback check from refresher.log even without refresh_started_epoch
    ref_log_path = cfg.paths.logs_dir / "daemons" / "refresher.log"
    ref_log_sig = _single_stat_sig(ref_log_path)
    last_ref_dur: float | None = None
    if not ref_log_sig[0] and ref_log_sig[2] > 0:
        rkey = os.path.normcase(str(ref_log_path))
        with _CACHE_LOCK:
            rcached = _REF_DUR_CACHE.get(rkey)
            if rcached is not None and rcached[0] == ref_log_sig[1] and rcached[1] == ref_log_sig[2]:
                last_ref_dur = rcached[2]
        if last_ref_dur is None:
            ref_log_tail = _read_tail_text(ref_log_path)
            if ref_log_tail:
                durs = [float(m.group(1)) for m in _REFRESH_DUR_RE.finditer(ref_log_tail)]
                last_ref_dur = durs[-1] if durs else -1.0
            else:
                last_ref_dur = -1.0
            with _CACHE_LOCK:
                if len(_REF_DUR_CACHE) >= _REF_DUR_CACHE_MAX and rkey not in _REF_DUR_CACHE:
                    _REF_DUR_CACHE.pop(next(iter(_REF_DUR_CACHE)))
                _REF_DUR_CACHE[rkey] = (ref_log_sig[1], ref_log_sig[2], last_ref_dur)
    if last_ref_dur is not None and last_ref_dur > _REFRESH_SLOW_THRESHOLD_SEC:
        _add(
            "warn",
            "REFRESHER_SLOW",
            "refresher",
            f"Latest queue refresh took {last_ref_dur:.1f}s (>{_REFRESH_SLOW_THRESHOLD_SEC:.0f}s).",
            {"last_refresh_sec": last_ref_dur},
        )

    # 2. Daemon crash / restart / traceback checks
    logs_dir = cfg.paths.logs_dir / "daemons"
    if logs_dir.is_dir() and not is_link_or_junction(logs_dir):
        try:
            log_files = sorted(logs_dir.glob("*.log"))
        except OSError:
            log_files = []
        for lf in log_files:
            # AI agent transcripts frequently contain source snippets mentioning error codes.
            if lf.stem.startswith(("overseer_", "pool_")):
                continue
            lsig = _single_stat_sig(lf)
            if lsig[0] or lsig[2] <= 0:
                continue
            lkey = os.path.normcase(str(lf))
            label: str | None = None
            with _CACHE_LOCK:
                lcached = _LOG_SIG_CACHE.get(lkey)
                if lcached is not None and lcached[0] == lsig[1] and lcached[1] == lsig[2]:
                    label = lcached[2]
            if label is None:
                tail = _read_tail_text(lf)
                label = _match_log_signature(tail) if tail else ""
                with _CACHE_LOCK:
                    if len(_LOG_SIG_CACHE) >= _LOG_SIG_CACHE_MAX and lkey not in _LOG_SIG_CACHE:
                        _LOG_SIG_CACHE.pop(next(iter(_LOG_SIG_CACHE)))
                    _LOG_SIG_CACHE[lkey] = (lsig[1], lsig[2], label)
            if label:
                _add(
                    "warn" if label in ("unhandled", "codex_untrusted") else "error",
                    "LOG_TRACEBACK",
                    lf.stem,
                    f"Detected '{label}' signature in {lf.name}.",
                    {"signature": label},
                )

    # 3. Events scan: HTTP 429 bursts, restart loops, compile/submit failures, refresh timings
    claims_dir = cfg.paths.claims_dir
    if is_link_or_junction(claims_dir):
        events: list[dict[str, Any]] = []
    else:
        events = _read_jsonl_rotated_cached(
            claims_dir / "events.jsonl",
            max_lines=_MAX_EVENTS_TAIL_LINES,
            max_archives=_EVENTS_BACKUP_COUNT,
            since_epoch=since,
        )
    backoff_events = 0
    unverified_events = 0
    compile_ok = 0
    compile_fail = 0
    submit_fail = 0
    daemon_starts: collections.Counter[str] = collections.Counter()
    timings: list[dict[str, Any]] = []
    for ev in events:
        kind = str(ev.get("kind") or ev.get("event") or "")
        if kind in ("race_check_unverified", "discover_race_unverified"):
            unverified_events += 1
            if "429" in str(ev.get("error") or "") or "backoff" in str(ev.get("error") or "").lower():
                backoff_events += 1
        elif kind == "race_check" and ev.get("api_ok") is False:
            unverified_events += 1
        elif kind == "compile":
            if ev.get("rc") == 0:
                compile_ok += 1
            else:
                compile_fail += 1
        elif kind == "compile_fail":
            compile_fail += 1
        elif kind == "submit_fail":
            submit_fail += 1
        elif kind == "daemon_start":
            ts_ep = ev.get("ts_epoch")
            if isinstance(ts_ep, (int, float)) and not isinstance(ts_ep, bool) and ts_ep >= (now - 3600.0):
                daemon_starts[str(ev.get("daemon") or "unknown")] += 1
        elif kind == "queue_refresh_timing":
            timings.append(
                {
                    "ts": ev.get("ts"),
                    "total_s": ev.get("total_s"),
                    "sync_s": ev.get("sync_s"),
                    "closure_s": ev.get("closure_s"),
                    "tree_s": ev.get("tree_s"),
                    "root_s": ev.get("root_s"),
                }
            )

    bk = _read_json_dict(cfg.paths.claims_dir / "api_backoff.json")
    bk_active = False
    if isinstance(bk, dict):
        until = bk.get("until_epoch")
        if isinstance(until, (int, float)) and not isinstance(until, bool) and until > now:
            bk_active = True

    if bk_active or backoff_events >= 2 or unverified_events >= 4:
        _add(
            "warn",
            "API_RATE_LIMIT_BURST",
            "http_util",
            f"API rate-limit/unverified spikes detected (backoff_active={bk_active}, backoff_hits={backoff_events}, unverified={unverified_events}).",
            {"backoff_active": bk_active, "backoff_hits": backoff_events, "unverified_events": unverified_events},
        )

    for dname, cnt in daemon_starts.items():
        if cnt >= 3:
            _add(
                "warn",
                "DAEMON_RESTART_LOOP",
                dname,
                f"Daemon '{dname}' restarted {cnt} times in the last hour.",
                {"restarts_1h": cnt},
            )

    comp_total = compile_ok + compile_fail
    if comp_total >= 5 and (compile_fail / comp_total) > 0.60:
        _add(
            "warn",
            "COMPILE_FAIL_SPIKE",
            "compile",
            f"High compile failure rate: {compile_fail}/{comp_total} failed in lookback window.",
            {"compile_ok": compile_ok, "compile_fail": compile_fail},
        )

    failed_handoffs = 0
    if cfg.paths.handoff_failed.is_dir() and not is_link_or_junction(cfg.paths.handoff_failed):
        try:
            failed_handoffs = sum(1 for _ in cfg.paths.handoff_failed.glob("*.json"))
        except OSError:
            failed_handoffs = 0
    if failed_handoffs > 0 or submit_fail >= 2:
        _add(
            "warn",
            "SUBMITTER_FAIL_SPIKE",
            "submitter",
            f"Submitter failures detected (failed_handoffs={failed_handoffs}, submit_fail_events={submit_fail}).",
            {"failed_handoffs": failed_handoffs, "submit_fail_events": submit_fail},
        )

    # 4. Recorded dev_anomalies.jsonl (GUI 5xx, frontend JS errors, API 429s)
    # Exclude derived health rows and never re-append findings sourced from this log.
    if is_link_or_junction(claims_dir):
        anomalies: list[dict[str, Any]] = []
    else:
        raw_anomalies = _read_jsonl_rotated_cached(
            _anomalies_path(cfg),
            max_lines=_MAX_ANOMALIES_TAIL_LINES,
            max_archives=_ANOMALIES_BACKUP_COUNT,
            since_epoch=since,
        )
        anomalies = [a for a in raw_anomalies if a.get("source_type") != _DERIVED_HEALTH_SOURCE_TYPE]
    gui_5xx = sum(1 for a in anomalies if a.get("kind") == "gui_http_5xx")
    js_errs = sum(1 for a in anomalies if a.get("kind") == "frontend_js_error")
    api_429_recs = sum(1 for a in anomalies if a.get("kind") == "api_429_backoff")
    if gui_5xx > 0:
        _add(
            "error",
            "GUI_HTTP_5XX",
            "gui_server",
            f"Recorded {gui_5xx} GUI HTTP 5xx error(s).",
            {"count": gui_5xx},
            persist=False,
        )
    if js_errs > 0:
        _add(
            "warn",
            "GUI_UNHANDLED_JS_ERROR",
            "web_ui",
            f"Recorded {js_errs} frontend JS error(s).",
            {"count": js_errs},
            persist=False,
        )
    if api_429_recs >= 2 and not any(f["kind"] == "API_RATE_LIMIT_BURST" for f in findings):
        _add(
            "warn",
            "API_RATE_LIMIT_BURST",
            "http_util",
            f"Recorded {api_429_recs} HTTP 429 backoff event(s).",
            {"count": api_429_recs},
            persist=False,
        )

    # 5. Summary & timing breakdown
    has_err = any(f["severity"] == "error" for f in findings)
    has_warn = any(f["severity"] == "warn" for f in findings)
    status = "error" if has_err else ("warn" if has_warn else "healthy")
    timing_summary: dict[str, Any] = {}
    if timings:
        last_t = timings[-1]
        t_vals = [float(t["total_s"]) for t in timings if isinstance(t.get("total_s"), (int, float)) and not isinstance(t.get("total_s"), bool)]
        timing_summary = {
            "refreshes": len(timings),
            "last": last_t,
            "avg_total_s": round(sum(t_vals) / len(t_vals), 2) if t_vals else None,
            "max_total_s": round(max(t_vals), 2) if t_vals else None,
        }

    return {
        "ok": not has_err,
        "status": status,
        "checked_utc": utc_now_iso(),
        "lookback_hours": hrs,
        "finding_count": len(findings),
        "findings": findings,
        "timing_summary": timing_summary,
        "recent_anomalies": [redact_mapping(a) for a in anomalies[-20:]],
    }
