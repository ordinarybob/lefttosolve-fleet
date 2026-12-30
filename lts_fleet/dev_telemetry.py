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
from .events import utc_now_iso

DEV_ANOMALIES_NAME = "dev_anomalies.jsonl"
_MAX_LOG_BYTES = 2 * 1024 * 1024
_MAX_SUMMARY_CHARS = 512
_MAX_DAEMON_TAIL_BYTES = 32768
_MAX_EVENTS_TAIL_BYTES = 4 * 1024 * 1024
_REFRESH_SLOW_THRESHOLD_SEC = 120.0
_DEDUP_LOCK = threading.Lock()
_DEDUP_LAST_TS: dict[tuple[str, str, str], float] = {}

_TRACEBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("unhandled", re.compile(r"Unhandled (?:GET|POST|exception|error)", re.I)),
    ("access_denied_crash", re.compile(r"0xC0000022", re.I)),
    ("ssh_setenv_reject", re.compile(r"SetEnv.*reject|reject.*SetEnv", re.I)),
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
) -> bool:
    """Append a deduplicated, secret-redacted anomaly entry to `claims/dev_anomalies.jsonl`."""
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
            _DEDUP_LAST_TS[dkey] = now

    rec: dict[str, Any] = {
        "ts": utc_now_iso(),
        "ts_epoch": round(now, 3),
        "kind": clean_kind,
        "source": clean_source,
        "severity": clean_sev,
        "summary": clean_summary,
    }
    if isinstance(metrics, dict) and metrics:
        rec["metrics"] = redact_mapping(metrics)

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
            if not have_lock or is_link_or_junction(path):
                return False
            _rotate_if_needed(path)
            with path.open("a+b") as fh:
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.write(b"\n")
                fh.write(payload)
                fh.flush()
        return True
    except (OSError, ValueError, TypeError):
        return False


def _read_jsonl_tail(path: Path, max_bytes: int, since_epoch: float = 0.0) -> list[dict[str, Any]]:
    if is_link_or_junction(path) or not path.is_file():
        return []
    try:
        st = path.lstat()
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode):
        return []
    try:
        with path.open("rb") as fh:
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
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        if since_epoch > 0.0:
            ts = obj.get("ts_epoch")
            if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts < since_epoch:
                continue
        out.append(obj)
    return out


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if is_link_or_junction(path) or not path.is_file():
        return None
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
            return None
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"), parse_constant=reject_json_constant)
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _read_tail_text(path: Path, max_bytes: int = _MAX_DAEMON_TAIL_BYTES) -> str:
    if is_link_or_junction(path) or not path.is_file():
        return ""
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return ""
        with path.open("rb") as fh:
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                fh.readline()
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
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

    def _add(severity: str, kind: str, source: str, summary: str, metrics: dict[str, Any] | None = None) -> None:
        item: dict[str, Any] = {
            "severity": severity,
            "kind": kind,
            "source": source,
            "summary": summary,
        }
        if metrics:
            item["metrics"] = metrics
        findings.append(item)
        if record_findings and severity in ("warn", "error"):
            record_dev_anomaly(
                cfg,
                kind=kind,
                source=source,
                severity=severity,
                summary=summary,
                metrics=metrics,
                dedup_key=f"{source}:{kind}",
                cooldown_sec=300.0,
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
    ref_last_err = str(ref_hb.get("last_error") or "").strip()
    if ref_last_err:
        _add("warn", "REFRESHER_ERROR", "refresher", f"Refresher reported error: {ref_last_err[:180]}")

    daemons_map: dict[str, dict[str, Any]] = {}
    if live_check:
        try:
            dstat = daemon_status(cfg)
            if isinstance(dstat, dict):
                daemons_map = {str(k): v for k, v in dstat.items() if isinstance(v, dict)}
        except Exception:
            daemons_map = {}

    ref_running = bool(daemons_map.get("refresher", {}).get("running")) if live_check else True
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
    ref_log_tail = _read_tail_text(cfg.paths.logs_dir / "daemons" / "refresher.log")
    if ref_log_tail:
        durs = [float(m.group(1)) for m in _REFRESH_DUR_RE.finditer(ref_log_tail)]
        if durs and durs[-1] > _REFRESH_SLOW_THRESHOLD_SEC:
            _add(
                "warn",
                "REFRESHER_SLOW",
                "refresher",
                f"Latest queue refresh took {durs[-1]:.1f}s (>{_REFRESH_SLOW_THRESHOLD_SEC:.0f}s).",
                {"last_refresh_sec": durs[-1]},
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
            tail = _read_tail_text(lf)
            if not tail:
                continue
            for label, pat in _TRACEBACK_PATTERNS:
                if pat.search(tail):
                    _add(
                        "warn" if label in ("unhandled", "codex_untrusted") else "error",
                        "LOG_TRACEBACK",
                        lf.stem,
                        f"Detected '{label}' signature in {lf.name}.",
                        {"signature": label},
                    )
                    break

    # 3. Events scan: HTTP 429 bursts, restart loops, compile/submit failures, refresh timings
    events = _read_jsonl_tail(cfg.paths.claims_dir / "events.jsonl", _MAX_EVENTS_TAIL_BYTES, since_epoch=since)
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
    anomalies = _read_jsonl_tail(_anomalies_path(cfg), _MAX_LOG_BYTES, since_epoch=since)
    gui_5xx = sum(1 for a in anomalies if a.get("kind") == "gui_http_5xx")
    js_errs = sum(1 for a in anomalies if a.get("kind") == "frontend_js_error")
    api_429_recs = sum(1 for a in anomalies if a.get("kind") == "api_429_backoff")
    if gui_5xx > 0:
        _add("error", "GUI_HTTP_5XX", "gui_server", f"Recorded {gui_5xx} GUI HTTP 5xx error(s).", {"count": gui_5xx})
    if js_errs > 0:
        _add("warn", "GUI_UNHANDLED_JS_ERROR", "web_ui", f"Recorded {js_errs} frontend JS error(s).", {"count": js_errs})
    if api_429_recs >= 2 and not any(f["kind"] == "API_RATE_LIMIT_BURST" for f in findings):
        _add("warn", "API_RATE_LIMIT_BURST", "http_util", f"Recorded {api_429_recs} HTTP 429 backoff event(s).", {"count": api_429_recs})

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
        "recent_anomalies": anomalies[-20:],
    }
