"""Stateless zero-tool Blind Step-Back Critic for LeftToSolve Fleet."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
import random
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .config import (
    FleetConfig,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    reject_json_constant,
)
from .events import log_event, publish_bus_event, utc_now_iso
from .resources import hidden_subprocess_kwargs

VERDICT_FILENAME = "step_back_verdict.json"
HISTORY_FILENAME = "step_back_history.jsonl"
CRITIC_LOCK_FILENAME = ".step_back_critic.lock"
FAILURE_FILENAME = "step_back_failure.json"
FEEDBACK_STATE_FILENAME = "step_back_feedback_state.json"
FEEDBACK_LOCK_FILENAME = ".step_back_feedback.lock"

TRIGGER_BUNDLES = 50
TRIGGER_RESCUES = 100
TRIGGER_ACTIVE_SEC = 7200.0
MIN_COOLDOWN_SEC = 1800.0
FAILURE_COOLDOWN_SEC = 900.0

DEFAULT_CLAUDE_CRITIC_MODEL = "claude-fable-5-2"
DEFAULT_CRITIC_EFFORT = "high"

BUNDLE_LABELS = frozenset(
    {"CLOSED_PROGRESS", "GENUINE_PARTIAL", "LATERAL_SETUP", "DEAD_END_OR_SUSPECT_H"}
)
BAD_BUNDLE_LABELS = frozenset({"LATERAL_SETUP", "DEAD_END_OR_SUSPECT_H"})
DEAD_BUNDLE_LABELS = frozenset({"DEAD_END_OR_SUSPECT_H"})
RESCUE_LABELS = frozenset({"USEFUL_STEPPING_STONE", "STALE_SETUP_NOISE"})

_SCRUB_RE = re.compile(
    r"(?i)\b(?:"
    r"solver[-_ ]?[a-z0-9]+|"
    r"worker[-_ ]?[a-z0-9]+|"
    r"claude[-_a-z0-9.]*|"
    r"codex[-_a-z0-9.]*|"
    r"opus[-_a-z0-9.]*|"
    r"fable[-_a-z0-9.]*|"
    r"sonnet[-_a-z0-9.]*|"
    r"astra[-_a-z0-9.]*|"
    r"gpt[-_a-z0-9.]*|"
    r"gemini[-_a-z0-9.]*|"
    r"overseer[-_a-z0-9]*|"
    r"\d+(?:\.\d+)?\s*(?:pts?|points?)(?:/hr)?|"
    r"\d+(?:\.\d+)?\s*/\s*hr"
    r")\b"
)
_ROOT_FROM_ID_RE = re.compile(r"\.R\d+.*$")
_PARENT_FROM_ID_RE = re.compile(r"\.H\d+(?:\.R\d+.*)?$")
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
_LEAN_DECL_LINE_RE = re.compile(
    r"^\s*(?:(?:private|protected|noncomputable|local|scoped|unsafe|partial)\s+)*"
    r"(?:theorem|lemma|def|abbrev|structure|class|instance|axiom|inductive)\b"
)


def _verdict_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / VERDICT_FILENAME


def _history_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / HISTORY_FILENAME


def _critic_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / CRITIC_LOCK_FILENAME


def _failure_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / FAILURE_FILENAME


def _feedback_state_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / FEEDBACK_STATE_FILENAME


def _feedback_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / FEEDBACK_LOCK_FILENAME


def _parse_finite_epoch(raw: Any) -> float | None:
    """Parse a positive finite epoch timestamp from a float/int or ISO-8601 UTC string."""
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if (math.isfinite(val) and val > 0.0) else None
    s = str(raw).strip()
    if not s:
        return None
    try:
        val = float(s)
        if math.isfinite(val) and val > 0.0:
            return val
    except ValueError:
        pass
    try:
        iso = s[:-1] + "+00:00" if (s.endswith("Z") or s.endswith("z")) else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        val = dt.timestamp()
        return val if (math.isfinite(val) and val > 0.0) else None
    except ValueError:
        return None


def _bundle_epoch(obj: dict[str, Any], fallback_mtime: float) -> float:
    """Extract bundle completion/handoff epoch, preferring `ts_epoch`/`handoff_utc` over `st_mtime`."""
    for key in ("ts_epoch", "handoff_epoch", "verified_epoch", "handoff_utc", "ts"):
        ep = _parse_finite_epoch(obj.get(key))
        if ep is not None:
            return ep
    return float(fallback_mtime)


def _rescue_created_epoch(obj: dict[str, Any], fallback_mtime: float) -> float:
    """Extract rescue creation epoch strictly from `created_epoch`/`created_utc`, never `updated_epoch`."""
    for key in ("created_epoch", "created_utc"):
        ep = _parse_finite_epoch(obj.get(key))
        if ep is not None:
            return ep
    return float(fallback_mtime)


def _rescue_resolved_epoch(obj: dict[str, Any], fallback_mtime: float) -> float:
    """Extract rescue resolution epoch strictly from `resolved_epoch`/`resolved_utc`, falling back to `st_mtime`."""
    for key in ("resolved_epoch", "resolved_utc"):
        ep = _parse_finite_epoch(obj.get(key))
        if ep is not None:
            return ep
    return float(fallback_mtime)


def _load_critic_failure_state(cfg: FleetConfig) -> dict[str, Any]:
    fp = _failure_path(cfg)
    if not fp.is_file() or is_link_or_junction(fp):
        return {}
    try:
        obj = json.loads(
            fp.read_text(encoding="utf-8", errors="replace"),
            parse_constant=reject_json_constant,
        )
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _load_feedback_state(cfg: FleetConfig) -> dict[str, Any]:
    fp = _feedback_state_path(cfg)
    if not fp.is_file() or is_link_or_junction(fp):
        return {}
    try:
        obj = json.loads(
            fp.read_text(encoding="utf-8", errors="replace"),
            parse_constant=reject_json_constant,
        )
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _record_critic_failure(
    cfg: FleetConfig,
    error: Exception | str,
    *,
    runner: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    prev = _load_critic_failure_state(cfg)
    prev_count = int(prev.get("fail_count") or 0)
    err_txt = str(error or "unknown error").strip()[:500]
    rec = {
        "ts": utc_now_iso(),
        "ts_epoch": round(float(now if now is not None else time.time()), 2),
        "fail_count": prev_count + 1,
        "error": err_txt,
        "runner": {
            "harness": str((runner or {}).get("harness") or ""),
            "model": str((runner or {}).get("model") or ""),
            "effort": str((runner or {}).get("effort") or ""),
        },
    }
    fp = _failure_path(cfg)
    if not is_link_or_junction(fp):
        atomic_write_text(fp, json.dumps(rec, indent=2, allow_nan=False) + "\n")
    return rec


def _clear_critic_failure(cfg: FleetConfig) -> None:
    fp = _failure_path(cfg)
    if fp.is_file() and not is_link_or_junction(fp):
        try:
            fp.unlink()
        except OSError:
            pass


def _truncate_utf8_bytes(text: str, max_bytes: int, *, suffix: str = "\n... [truncated]") -> str:
    """Truncate `text` cleanly on a UTF-8 character boundary to at most `max_bytes` bytes."""
    if max_bytes <= 0:
        return ""
    raw_b = text.encode("utf-8")
    if len(raw_b) <= max_bytes:
        return text
    suf_b = suffix.encode("utf-8")
    if max_bytes <= len(suf_b):
        return raw_b[:max_bytes].decode("utf-8", errors="ignore")
    keep = max_bytes - len(suf_b)
    head = raw_b[:keep].decode("utf-8", errors="ignore").rstrip()
    out = head + suffix
    if len(out.encode("utf-8")) > max_bytes:
        out = out.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
    return out


def _tail_utf8_bytes(text: str, max_bytes: int) -> str:
    """Return a clean UTF-8 tail of `text` of at most `max_bytes` bytes."""
    if max_bytes <= 0:
        return ""
    raw_b = text.encode("utf-8")
    if len(raw_b) <= max_bytes:
        return text
    sliced = raw_b[-max_bytes:]
    # Drop any leading UTF-8 continuation bytes (0b10xxxxxx)
    idx = 0
    while idx < len(sliced) and (sliced[idx] & 0xC0) == 0x80:
        idx += 1
    return sliced[idx:].decode("utf-8", errors="ignore").lstrip()


def _anonymize_text(text: str, *, max_chars: int = 1200, max_bytes: int | None = None) -> str:
    cleaned = _SCRUB_RE.sub("[redacted]", str(text or ""))
    if max_bytes is not None:
        return _truncate_utf8_bytes(cleaned, max_bytes)
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 16].rstrip() + "\n... [truncated]"
    return cleaned


def _anonymize_lean_snippet(text: str, *, max_bytes: int = 1200) -> str:
    """Anonymize Lean source and fit strictly in `max_bytes` UTF-8 bytes, keeping head, key declarations, and tail."""
    cleaned = _SCRUB_RE.sub("[redacted]", str(text or "")).strip()
    if not cleaned or max_bytes <= 0:
        return ""
    if len(cleaned.encode("utf-8")) <= max_bytes:
        return cleaned

    if max_bytes < 260:
        # Tight budget: preserve brief head + theorem/proof tail rather than imports alone.
        sep = "\n-- ...\n"
        sep_b = len(sep.encode("utf-8"))
        if max_bytes <= sep_b + 32:
            return _truncate_utf8_bytes(cleaned, max_bytes, suffix="...")
        usable = max_bytes - sep_b
        head_b = max(16, int(usable * 0.35))
        tail_b = max(16, usable - head_b)
        head_s = _truncate_utf8_bytes(cleaned, head_b, suffix="").rstrip()
        tail_s = _tail_utf8_bytes(cleaned, tail_b).strip()
        out = f"{head_s}{sep}{tail_s}" if (head_s and tail_s) else (tail_s or head_s)
        if len(out.encode("utf-8")) > max_bytes:
            return _truncate_utf8_bytes(out, max_bytes, suffix="...")
        return out

    lines = cleaned.splitlines()
    decl_sep = "\n-- ... [key declarations] ...\n"
    tail_sep = "\n-- ... [tail] ...\n"
    overhead = len(decl_sep.encode("utf-8")) + len(tail_sep.encode("utf-8"))
    usable = max(120, max_bytes - overhead)
    head_budget = max(48, int(usable * 0.25))
    decl_budget = max(64, int(usable * 0.35))
    tail_budget = max(64, usable - head_budget - decl_budget)

    # 1. Head lines (preserves upstream `-- corrects:` / header comments & module setup)
    head_lines: list[str] = []
    head_used = 0
    head_end_idx = 0
    for i, ln in enumerate(lines):
        ln_b = len(ln.encode("utf-8")) + (1 if head_lines else 0)
        if head_used + ln_b > head_budget:
            if not head_lines:
                head_lines.append(_truncate_utf8_bytes(ln, head_budget, suffix="..."))
                head_used = len(head_lines[0].encode("utf-8"))
                head_end_idx = i + 1
            break
        head_lines.append(ln)
        head_used += ln_b
        head_end_idx = i + 1

    # 2. Tail lines (preserves main `theorem OMA.solution` and closing proof body)
    tail_lines_rev: list[str] = []
    tail_used = 0
    tail_start_idx = len(lines)
    for i in range(len(lines) - 1, head_end_idx - 1, -1):
        ln = lines[i]
        ln_b = len(ln.encode("utf-8")) + (1 if tail_lines_rev else 0)
        if tail_used + ln_b > tail_budget:
            if not tail_lines_rev:
                tail_lines_rev.append(_tail_utf8_bytes(ln, tail_budget))
                tail_used = len(tail_lines_rev[0].encode("utf-8"))
                tail_start_idx = i
            break
        tail_lines_rev.append(ln)
        tail_used += ln_b
        tail_start_idx = i

    # 3. Key declarations in the omitted middle (`def H1..Hk`, `lemma`, `theorem`, etc.)
    decl_lines: list[str] = []
    decl_used = 0
    i = head_end_idx
    while i < tail_start_idx:
        ln = lines[i]
        if _LEAN_DECL_LINE_RE.match(ln):
            sig_parts = [ln]
            sig_b = len(ln.encode("utf-8"))
            j = i + 1
            while (
                j < tail_start_idx
                and j <= i + 2
                and ":=" not in sig_parts[-1]
                and lines[j].strip()
                and not _LEAN_DECL_LINE_RE.match(lines[j])
                and sig_b + len(lines[j].encode("utf-8")) + 1 <= 220
            ):
                sig_parts.append(lines[j])
                sig_b += len(lines[j].encode("utf-8")) + 1
                j += 1
            snippet = "\n".join(sig_parts)
            add_b = len(snippet.encode("utf-8")) + (1 if decl_lines else 0)
            if decl_used + add_b <= decl_budget:
                decl_lines.append(snippet)
                decl_used += add_b
            else:
                rem_d = decl_budget - decl_used - (1 if decl_lines else 0)
                if rem_d >= 36:
                    decl_lines.append(_truncate_utf8_bytes(snippet, rem_d, suffix="..."))
                    decl_used = decl_budget
                break
            i = j
            continue
        i += 1

    # Give leftover declaration budget back to expand the tail (shows more of the theorem proof!)
    extra_tail = max(0, decl_budget - decl_used)
    if not decl_lines:
        extra_tail += len(decl_sep.encode("utf-8"))
    if extra_tail > 20 and tail_start_idx > head_end_idx:
        for k in range(tail_start_idx - 1, head_end_idx - 1, -1):
            ln = lines[k]
            ln_b = len(ln.encode("utf-8")) + (1 if tail_lines_rev else 0)
            if ln_b > extra_tail:
                break
            tail_lines_rev.append(ln)
            extra_tail -= ln_b
            tail_start_idx = k

    tail_lines = list(reversed(tail_lines_rev))
    parts: list[str] = []
    if head_lines:
        parts.append("\n".join(head_lines))
    if decl_lines:
        parts.append(decl_sep.strip("\n") + "\n" + "\n".join(decl_lines))
    if tail_lines:
        if tail_start_idx > head_end_idx:
            parts.append(tail_sep.strip("\n") + "\n" + "\n".join(tail_lines))
        else:
            parts.append("\n".join(tail_lines))
    out = "\n".join(parts).strip()
    if len(out.encode("utf-8")) > max_bytes:
        return _truncate_utf8_bytes(out, max_bytes, suffix="\n... [truncated]")
    return out


def _worker_to_harness(cfg: FleetConfig, raw_worker: str) -> str:
    s = str(raw_worker or "").strip().lower()
    if s.startswith("solver-"):
        s = s[7:]
    if not s:
        return ""
    try:
        return str(cfg.worker_harness(s) or "").strip().lower()
    except Exception:
        return ""


def _count_live_totals(cfg: FleetConfig) -> tuple[int, int]:
    """Count live `.json` files on disk in `handoff/done` and `claims/rescue{,/closed}`."""
    done_dir = cfg.paths.handoff_done
    done_n = 0
    if done_dir.is_dir() and not is_link_or_junction(done_dir):
        try:
            with os.scandir(done_dir) as it:
                done_n = sum(1 for e in it if e.name.endswith(".json"))
        except OSError:
            done_n = 0

    rescues_n = 0
    for rdir in (cfg.paths.claims_dir / "rescue", cfg.paths.claims_dir / "rescue" / "closed"):
        if rdir.is_dir() and not is_link_or_junction(rdir):
            try:
                with os.scandir(rdir) as it:
                    rescues_n += sum(1 for e in it if e.name.endswith(".json"))
            except OSError:
                pass
    return done_n, rescues_n


def _count_totals(cfg: FleetConfig) -> tuple[int, int]:
    """Return monotonic `(done_bundles_total, rescues_created_total)` floored by live files and state."""
    from . import overseer

    done_n, rescues_n = _count_live_totals(cfg)
    counters = overseer.get_critic_counters(cfg, live_bundles=done_n, live_rescues=rescues_n)
    return int(counters["bundles_completed_total"]), int(counters["rescues_created_total"])


def evaluate_critic_trigger(
    cfg: FleetConfig,
    *,
    state: dict[str, Any],
    now: float,
    total_bundles: int | None = None,
    total_rescues_created: int | None = None,
    active_since_last_sec: float | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Evaluate whether a Blind Step-Back Critic run is due."""
    from . import overseer

    last_ep = float(state.get("last_step_back_epoch") or 0.0)
    last_b = int(state.get("last_step_back_bundles") or 0)
    last_r = int(state.get("last_step_back_rescues") or 0)

    if total_bundles is None or total_rescues_created is None:
        tb, tr = _count_totals(cfg)
        counters = overseer.get_critic_counters(cfg, live_bundles=tb, live_rescues=tr)
        if total_bundles is None:
            total_bundles = max(
                int(counters["bundles_completed_total"]),
                int(state.get("bundles_completed_total") or 0),
                last_b,
            )
        if total_rescues_created is None:
            total_rescues_created = max(
                int(counters["rescues_created_total"]),
                int(state.get("rescues_created_total") or 0),
                last_r,
            )

    delta_b = max(0, int(total_bundles) - last_b)
    delta_r = max(0, int(total_rescues_created) - last_r)
    if active_since_last_sec is None:
        if last_ep > 0.0:
            active_sec = max(0.0, float(overseer.active_seconds_since(cfg, last_ep, now=float(now))))
        else:
            active_sec = 0.0
    else:
        active_sec = max(0.0, float(active_since_last_sec))

    if force:
        return {
            "due": True,
            "reason": "forced",
            "delta_bundles": delta_b,
            "delta_rescues": delta_r,
            "active_since_last_sec": round(active_sec, 1),
            "total_bundles": int(total_bundles),
            "total_rescues_created": int(total_rescues_created),
        }

    if last_ep > 0.0 and (float(now) - last_ep) < MIN_COOLDOWN_SEC:
        return {
            "due": False,
            "reason": "cooldown",
            "delta_bundles": delta_b,
            "delta_rescues": delta_r,
            "active_since_last_sec": round(active_sec, 1),
            "total_bundles": int(total_bundles),
            "total_rescues_created": int(total_rescues_created),
        }

    if delta_b == 0 and delta_r == 0:
        return {
            "due": False,
            "reason": "no_new_activity",
            "delta_bundles": 0,
            "delta_rescues": 0,
            "active_since_last_sec": round(active_sec, 1),
            "total_bundles": int(total_bundles),
            "total_rescues_created": int(total_rescues_created),
        }

    reasons: list[str] = []
    if delta_b >= TRIGGER_BUNDLES:
        reasons.append(f"{delta_b} bundles >= {TRIGGER_BUNDLES}")
    if delta_r >= TRIGGER_RESCUES:
        reasons.append(f"{delta_r} rescues >= {TRIGGER_RESCUES}")
    if last_ep > 0.0 and active_sec >= TRIGGER_ACTIVE_SEC:
        reasons.append(f"{active_sec / 3600.0:.2f}h active >= {TRIGGER_ACTIVE_SEC / 3600.0:.1f}h")

    return {
        "due": bool(reasons),
        "reason": "; ".join(reasons) if reasons else "below_threshold",
        "delta_bundles": delta_b,
        "delta_rescues": delta_r,
        "active_since_last_sec": round(active_sec, 1),
        "total_bundles": int(total_bundles),
        "total_rescues_created": int(total_rescues_created),
    }


def _read_lean_raw(cfg: FleetConfig, rel_path: str, *, worker_raw: str = "") -> str:
    cands: list[Path] = [cfg.paths.oma_root / rel_path]
    w = str(worker_raw or "").strip().lower()
    if w.startswith("solver-"):
        w = w[7:]
    if w:
        try:
            cands.append(cfg.paths.worker_oma(w) / rel_path)
        except Exception:
            pass
    for sname in cfg.submitter_names:
        try:
            cands.append(cfg.paths.submitter_oma(sname) / rel_path)
        except Exception:
            pass
    for cand in cands:
        if cand.is_file() and not is_link_or_junction(cand):
            try:
                return cand.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return ""


def _read_lean_snippet(
    cfg: FleetConfig,
    rel_path: str,
    *,
    worker_raw: str = "",
    max_chars: int = 1800,
    max_bytes: int | None = None,
) -> str:
    raw = _read_lean_raw(cfg, rel_path, worker_raw=worker_raw)
    if not raw:
        return ""
    if max_bytes is not None:
        return _anonymize_lean_snippet(raw, max_bytes=max_bytes)
    return _anonymize_lean_snippet(raw, max_bytes=max_chars)


def _read_parent_statement_with_kind(
    cfg: FleetConfig,
    pid: str,
    *,
    worker_raw: str = "",
) -> tuple[str, bool]:
    """Return `(raw_text, is_upstream_statement)` for `pid`."""
    root_id = _ROOT_FROM_ID_RE.sub("", pid)
    rels: list[tuple[str, bool]] = []
    m_parent = re.match(r"^(.*\.R\d+)\.H\d+", pid)
    if m_parent:
        rels.append((f"reductions/{m_parent.group(1)}.lean", False))
    if root_id:
        rels.append((f"statements/{root_id}.lean", True))
    for rel, is_upstream in rels:
        raw = _read_lean_raw(cfg, rel, worker_raw=worker_raw)
        if raw:
            return raw, is_upstream
    return "(statement file not found locally)", not bool(m_parent)


def _read_parent_statement(cfg: FleetConfig, pid: str, *, worker_raw: str = "", max_chars: int = 1100) -> str:
    raw, _is_up = _read_parent_statement_with_kind(cfg, pid, worker_raw=worker_raw)
    if raw == "(statement file not found locally)":
        return raw
    return _anonymize_lean_snippet(raw, max_bytes=max_chars)


def _classify_done_bundle(cfg: FleetConfig, obj: dict[str, Any]) -> tuple[str, str, list[str], list[str], int, list[str]]:
    """Return `(stratum, bucket, item_ids, red_ids, depth, unclosed_hyps_desc)`."""
    from . import submitter

    items = obj.get("items")
    seq = items if (isinstance(items, list) and items) else [obj]
    item_ids: list[str] = []
    reds: list[str] = []
    txt_items: list[tuple[str, str, str]] = []
    solver_raw = str(obj.get("solver") or obj.get("worker") or "")
    for it in seq:
        if not isinstance(it, dict):
            continue
        pid = str(it.get("problem") or it.get("problem_id") or it.get("id") or "").strip()
        if not pid:
            continue
        item_ids.append(pid)
        kind = str(it.get("kind") or ("reduction" if re.search(r"\.R\d+$", pid) else "proof")).strip().lower()
        txt = ""
        if kind == "reduction":
            reds.append(pid)
            txt = _read_lean_raw(cfg, f"reductions/{pid}.lean", worker_raw=solver_raw)[:24000]
        txt_items.append((pid, kind, txt))

    depth = max((len(re.findall(r"\.R\d+", p)) for p in item_ids), default=0)
    if not reds:
        bucket = "closed_roots" if depth == 0 else "closed_leaves_and_subtrees"
        return "closed", bucket, item_ids, reds, depth, []

    meta_unclosed = obj.get("is_unclosed_partial")
    raw_uh = obj.get("unclosed_hyps") if isinstance(obj.get("unclosed_hyps"), dict) else {}
    if meta_unclosed is True or raw_uh:
        uh_desc = [f"{k}: {', '.join(v)}" for k, v in raw_uh.items() if isinstance(v, list)]
        return "unclosed", "unclosed_reductions", item_ids, reds, depth, uh_desc
    if meta_unclosed is False:
        return "closed", "closed_leaves_and_subtrees", item_ids, reds, depth, []

    unclosed = submitter._find_unclosed_reduction_hyps(txt_items)
    if unclosed:
        uh_desc = [f"{rid}: {', '.join(ms)}" for rid, ms in unclosed]
        return "unclosed", "unclosed_reductions", item_ids, reds, depth, uh_desc

    # If `is_unclosed_partial` is unset and any reduction's `.lean` source is unavailable locally,
    # never assume it is closed: classify it into the `"unknown"` stratum.
    if any(kind == "reduction" and not txt.strip() for _pid, kind, txt in txt_items):
        return "unknown", "unknown_reductions", item_ids, reds, depth, []

    return "closed", "closed_leaves_and_subtrees", item_ids, reds, depth, []


def _allocate_stratum_quotas(
    active_strata: list[tuple[str, list[dict[str, Any]]]],
    max_bundles: int,
) -> dict[str, int]:
    """Allocate `max_bundles` across non-empty bundle strata without hiding any non-empty stratum."""
    if max_bundles <= 0 or not active_strata:
        return {}
    total_avail = sum(len(pool) for _, pool in active_strata)
    target = min(max_bundles, total_avail)
    if len(active_strata) == 1:
        name, pool = active_strata[0]
        return {name: min(target, len(pool))}

    quotas: dict[str, int] = {}
    min_floor = 2 if (len(active_strata) == 2 and target >= 4) else 1
    for name, pool in active_strata:
        raw_share = round(target * (len(pool) / total_avail))
        quotas[name] = max(min(len(pool), min_floor), min(len(pool), raw_share))

    # Trim down to `target` while keeping every non-empty stratum >= min(len(pool), 1)
    while sum(quotas.values()) > target:
        reducible = [
            (quotas[name], name)
            for name, pool in active_strata
            if quotas[name] > min(len(pool), 1)
        ]
        if not reducible:
            break
        reducible.sort(reverse=True)
        quotas[reducible[0][1]] -= 1

    # Top up to `target` from strata with remaining items
    while sum(quotas.values()) < target:
        growable = [
            (len(pool) - quotas[name], name)
            for name, pool in active_strata
            if quotas[name] < len(pool)
        ]
        if not growable:
            break
        growable.sort(reverse=True)
        quotas[growable[0][1]] += 1
    return quotas


def _render_fenced_sections(
    header_text: str,
    sections: list[tuple[str, str, float, bool]],
    *,
    max_block_bytes: int,
) -> str:
    """Render `header_text` + weighted fenced/plain sections strictly within `max_block_bytes` UTF-8 bytes.

    Each entry in `sections` is `(label, raw_text, weight, is_lean_fence)`.
    """
    if max_block_bytes <= 0:
        return ""
    hdr_b = len(header_text.encode("utf-8"))
    if hdr_b >= max_block_bytes:
        return ""

    remaining = max_block_bytes - hdr_b
    active: list[tuple[str, str, float, bool, int]] = []
    for label, raw_txt, weight, is_lean in sections:
        if not raw_txt:
            continue
        wrap_b = len((f"\n{label}\n```lean\n\n```" if is_lean else f"\n{label} ").encode("utf-8"))
        active.append((label, raw_txt, weight, is_lean, wrap_b))

    # Drop trailing lower-priority sections if wrappers + minimum code exceed `remaining`.
    min_code_bytes = 28
    while active and sum(w_b + min_code_bytes for *_, w_b in active) > remaining:
        active.pop()
    if not active:
        return ""

    rendered_parts: list[str] = [header_text]
    used_bytes = hdr_b
    total_w = sum(w for _, _, w, _, _ in active) or 1.0
    rem_w = total_w

    for idx, (label, raw_txt, weight, is_lean, wrap_b) in enumerate(active):
        future_min = sum(w_b + min_code_bytes for *_, w_b in active[idx + 1 :])
        max_here = (max_block_bytes - used_bytes) - future_min - wrap_b
        if max_here < min_code_bytes:
            rem_w = max(1e-9, rem_w - weight)
            continue
        rem_code_pool = max(
            min_code_bytes,
            (max_block_bytes - used_bytes) - sum(w_b for *_, w_b in active[idx:]),
        )
        share = int(round(rem_code_pool * (weight / max(1e-9, rem_w))))
        code_budget = max(min_code_bytes, min(max_here, share))
        if idx == len(active) - 1:
            code_budget = max_here
        if is_lean:
            snip = _anonymize_lean_snippet(raw_txt, max_bytes=code_budget)
            sec_txt = f"{label}\n```lean\n{snip}\n```" if snip else ""
        else:
            snip = _anonymize_text(raw_txt, max_bytes=code_budget)
            sec_txt = f"{label} {snip}" if snip else ""
        if sec_txt:
            sec_b = len(("\n" + sec_txt).encode("utf-8"))
            if used_bytes + sec_b <= max_block_bytes:
                rendered_parts.append(sec_txt)
                used_bytes += sec_b
        rem_w = max(1e-9, rem_w - weight)

    if len(rendered_parts) <= 1:
        return ""
    block = "\n".join(rendered_parts)
    if len(block.encode("utf-8")) > max_block_bytes:
        return ""
    return block


def _render_bundle_block(
    cfg: FleetConfig,
    bid: str,
    rec: dict[str, Any],
    *,
    max_block_bytes: int,
) -> str:
    """Render one anonymized submission block strictly within `max_block_bytes` UTF-8 bytes."""
    primary_id = rec["item_ids"][0]
    has_red = bool(rec["reds"])
    proof_ids = [p for p in rec["item_ids"] if p not in rec["reds"]]
    kind_desc = "reduction+proofs" if (has_red and proof_ids) else ("reduction" if has_red else "proof")
    hdr_lines = [f"### {bid} (kind={kind_desc}, depth={rec['depth']}, files={len(rec['item_ids'])})"]
    if rec["unclosed_desc"] and max_block_bytes >= 260:
        uh_cap = max(48, min(220, max_block_bytes // 6))
        uh_str = _truncate_utf8_bytes("; ".join(rec["unclosed_desc"]), uh_cap, suffix="...")
        hdr_lines.append(f"Hypotheses without proof files in this bundle: {uh_str}")
    hdr_text = "\n".join(hdr_lines)

    stmt_raw, stmt_is_upstream = _read_parent_statement_with_kind(
        cfg, primary_id, worker_raw=rec["solver_raw"]
    )
    stmt_label = (
        "Frozen upstream target statement (immutable, read-only):"
        if stmt_is_upstream
        else "Parent reduction context (from reductions/):"
    )

    sections: list[tuple[str, str, float, bool]] = [(stmt_label, stmt_raw, 0.30, True)]

    if rec["reds"]:
        r_raw = _read_lean_raw(cfg, f"reductions/{rec['reds'][0]}.lean", worker_raw=rec["solver_raw"])
        if r_raw:
            sections.append(("Submitted reduction:", r_raw, 0.40, True))

    if proof_ids:
        proof_raws: list[tuple[str, str]] = []
        for pid in proof_ids[:3]:
            p_raw = _read_lean_raw(cfg, f"proofs/{pid}.lean", worker_raw=rec["solver_raw"])
            if p_raw:
                proof_raws.append((pid, p_raw))
        if proof_raws:
            first_label = (
                f"Submitted proof ({len(proof_ids)} proof file(s) in bundle; file 1):"
                if len(proof_ids) > 1
                else "Submitted proof:"
            )
            if len(proof_raws) == 1 or max_block_bytes < 700:
                sections.append((first_label, proof_raws[0][1], 0.35, True))
            else:
                sections.append((first_label, proof_raws[0][1], 0.22, True))
                extra_w = 0.16 / (len(proof_raws) - 1)
                for p_idx, (_pid, p_raw) in enumerate(proof_raws[1:], start=2):
                    sections.append((f"Additional proof in bundle (file {p_idx}):", p_raw, extra_w, True))

    return _render_fenced_sections(hdr_text, sections, max_block_bytes=max_block_bytes)


def _render_rescue_block(
    cfg: FleetConfig,
    rid: str,
    obj: dict[str, Any],
    rescue_dir: Path,
    *,
    max_block_bytes: int,
) -> tuple[str, dict[str, Any]]:
    """Render one anonymized rescue checkpoint block strictly within `max_block_bytes` UTF-8 bytes."""
    pid = str(obj.get("problem_id") or obj.get("problem") or "")
    depth = len(re.findall(r"\.R\d+", pid))
    helpers = (
        int(((obj.get("analysis") or {}).get("proven_helper_count")) or 0)
        if isinstance(obj.get("analysis"), dict)
        else 0
    )
    meta = {"problem": pid, "depth": depth, "proven_helpers": helpers}
    hdr_text = f"### {rid} (depth={depth}, proven_helpers={helpers})"

    stmt_raw, stmt_is_upstream = _read_parent_statement_with_kind(cfg, pid)
    stmt_label = (
        "Frozen upstream target statement (immutable, read-only):"
        if stmt_is_upstream
        else "Parent reduction context (from reductions/):"
    )
    notes_raw = str(obj.get("attempted_notes") or "").strip()
    lean_raw = ""
    lean_name = str(obj.get("lean_file") or f"{pid}.lean").strip()
    if lean_name and Path(lean_name).name == lean_name:
        lp = rescue_dir / lean_name
        if lp.is_file() and not is_link_or_junction(lp):
            try:
                lean_raw = lp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                lean_raw = ""

    sections: list[tuple[str, str, float, bool]] = [(stmt_label, stmt_raw, 0.35, True)]
    if lean_raw:
        sections.append(("Saved Lean helper:", lean_raw, 0.40, True))
    if notes_raw:
        sections.append(("Notes:", notes_raw, 0.25, False))

    blk = _render_fenced_sections(hdr_text, sections, max_block_bytes=max_block_bytes)
    return blk, meta


def build_blind_evidence_packet(
    cfg: FleetConfig,
    *,
    since_epoch: float = 0.0,
    max_bundles: int = 8,
    max_rescues: int = 4,
    max_bytes: int = 36000,
    rng_seed: int | None = None,
) -> dict[str, Any]:
    """Build a strictly anonymized math-only evidence packet + internal Python weighting metadata."""
    rng = random.Random(rng_seed)
    done_dir = cfg.paths.handoff_done
    candidates: list[tuple[float, str, dict[str, Any]]] = []
    if done_dir.is_dir() and not is_link_or_junction(done_dir):
        entries: list[tuple[float, Path]] = []
        try:
            with os.scandir(done_dir) as it:
                for entry in it:
                    if not entry.name.endswith(".json"):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    entries.append((float(st.st_mtime), Path(entry.path)))
        except OSError:
            entries = []
        entries.sort(key=lambda pair: pair[0], reverse=True)
        for idx, (mt, fp) in enumerate(entries):
            if since_epoch <= 0.0 and idx >= 80:
                break
            if since_epoch > 0.0 and idx >= 200 and mt < (since_epoch - 86400.0):
                break
            if is_link_or_junction(fp):
                continue
            try:
                obj = json.loads(
                    fp.read_text(encoding="utf-8", errors="replace"),
                    parse_constant=reject_json_constant,
                )
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            ep = _bundle_epoch(obj, mt)
            if since_epoch <= 0.0 or ep >= since_epoch:
                candidates.append((ep, fp.name, obj))

    candidates.sort(key=lambda triple: (triple[0], triple[1]), reverse=True)
    if since_epoch <= 0.0 and len(candidates) > 80:
        candidates = candidates[:80]

    bundle_sample_small = len(candidates) < 3

    closed_roots = 0
    closed_leaves_and_subtrees = 0
    unclosed_reductions = 0
    unknown_reductions = 0
    closed_pool: list[dict[str, Any]] = []
    unclosed_pool: list[dict[str, Any]] = []
    unknown_pool: list[dict[str, Any]] = []
    harness_counts: dict[str, int] = {}

    for _ep, _fname, obj in candidates:
        stratum, bucket, item_ids, reds, depth, uh_desc = _classify_done_bundle(cfg, obj)
        if not item_ids:
            continue
        solver_raw = str(obj.get("solver") or obj.get("worker") or "")
        hname = _worker_to_harness(cfg, solver_raw)
        if hname:
            harness_counts[hname] = harness_counts.get(hname, 0) + 1
        rec = {
            "stratum": stratum,
            "bucket": bucket,
            "item_ids": item_ids,
            "reds": reds,
            "depth": depth,
            "unclosed_desc": uh_desc,
            "solver_raw": solver_raw,
        }
        if bucket == "closed_roots":
            closed_roots += 1
            closed_pool.append(rec)
        elif bucket == "closed_leaves_and_subtrees":
            closed_leaves_and_subtrees += 1
            closed_pool.append(rec)
        elif bucket == "unclosed_reductions":
            unclosed_reductions += 1
            unclosed_pool.append(rec)
        else:
            unknown_reductions += 1
            unknown_pool.append(rec)

    window_bundles_total = closed_roots + closed_leaves_and_subtrees + unclosed_reductions + unknown_reductions
    rng.shuffle(closed_pool)
    rng.shuffle(unclosed_pool)
    rng.shuffle(unknown_pool)

    active_b_strata = [
        (name, pool)
        for name, pool in (
            ("closed", closed_pool),
            ("unclosed", unclosed_pool),
            ("unknown", unknown_pool),
        )
        if pool
    ]
    quotas = _allocate_stratum_quotas(active_b_strata, max(0, max_bundles))
    sel_closed = closed_pool[: quotas.get("closed", 0)]
    sel_unclosed = unclosed_pool[: quotas.get("unclosed", 0)]
    sel_unknown = unknown_pool[: quotas.get("unknown", 0)]

    # Rescues scan & full-pool stratified sample (newest vs oldest halves across ALL open rescues)
    rescue_dir = cfg.paths.claims_dir / "rescue"
    closed_rescue_dir = rescue_dir / "closed"
    open_rescues: list[tuple[float, str, dict[str, Any]]] = []
    rescues_created = 0
    rescues_closed = 0
    rescues_abandoned = 0
    if rescue_dir.is_dir() and not is_link_or_junction(rescue_dir):
        try:
            with os.scandir(rescue_dir) as it:
                for e in it:
                    if not e.name.endswith(".json"):
                        continue
                    fp = Path(e.path)
                    if is_link_or_junction(fp):
                        continue
                    try:
                        st_mt = float(e.stat(follow_symlinks=False).st_mtime)
                        obj = json.loads(
                            fp.read_text(encoding="utf-8", errors="replace"),
                            parse_constant=reject_json_constant,
                        )
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    created_ep = _rescue_created_epoch(obj, st_mt)
                    pid_sort = str(obj.get("problem_id") or obj.get("problem") or e.name)
                    open_rescues.append((created_ep, pid_sort, obj))
                    if since_epoch <= 0.0 or created_ep >= since_epoch:
                        rescues_created += 1
        except OSError:
            pass
    if closed_rescue_dir.is_dir() and not is_link_or_junction(closed_rescue_dir):
        try:
            with os.scandir(closed_rescue_dir) as it:
                for e in it:
                    if not e.name.endswith(".json"):
                        continue
                    fp = Path(e.path)
                    if is_link_or_junction(fp):
                        continue
                    try:
                        st_mt = float(e.stat(follow_symlinks=False).st_mtime)
                        obj = json.loads(
                            fp.read_text(encoding="utf-8", errors="replace"),
                            parse_constant=reject_json_constant,
                        )
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    r_status = str(obj.get("status") or "").strip().lower()
                    res_ep = _rescue_resolved_epoch(obj, st_mt)
                    created_ep_opt = (
                        _parse_finite_epoch(obj.get("created_epoch"))
                        or _parse_finite_epoch(obj.get("created_utc"))
                    )
                    if r_status == "solved":
                        if since_epoch <= 0.0 or res_ep >= since_epoch:
                            rescues_closed += 1
                        if (
                            (created_ep_opt is not None and (since_epoch <= 0.0 or created_ep_opt >= since_epoch))
                            or (created_ep_opt is None and since_epoch <= 0.0)
                        ):
                            rescues_created += 1
                    elif r_status == "abandoned":
                        # Never count closed/ abandonments as newly created rescues.
                        if since_epoch <= 0.0 or res_ep >= since_epoch:
                            rescues_abandoned += 1
        except OSError:
            pass

    open_rescues_total = len(open_rescues)
    open_rescues.sort(key=lambda triple: (triple[0], triple[1]), reverse=True)
    sel_rescues: list[dict[str, Any]] = []
    target_r = max(0, max_rescues)
    if target_r > 0 and open_rescues:
        if len(open_rescues) <= target_r:
            # Interleave newest & oldest ends
            lo, hi = 0, len(open_rescues) - 1
            while lo <= hi and len(sel_rescues) < target_r:
                sel_rescues.append(open_rescues[lo][2])
                if lo != hi and len(sel_rescues) < target_r:
                    sel_rescues.append(open_rescues[hi][2])
                lo += 1
                hi -= 1
        else:
            mid = len(open_rescues) // 2
            newest_half = [obj for _ep, _p, obj in open_rescues[:mid]]
            oldest_half = [obj for _ep, _p, obj in open_rescues[mid:]]
            rng.shuffle(newest_half)
            rng.shuffle(oldest_half)
            ni = 0
            oi = 0
            while len(sel_rescues) < target_r and (ni < len(newest_half) or oi < len(oldest_half)):
                if ni < len(newest_half) and len(sel_rescues) < target_r:
                    sel_rescues.append(newest_half[ni])
                    ni += 1
                if oi < len(oldest_half) and len(sel_rescues) < target_r:
                    sel_rescues.append(oldest_half[oi])
                    oi += 1

    majority_harness = ""
    if harness_counts:
        majority_harness = max(harness_counts.items(), key=lambda kv: (kv[1], kv[0]))[0]

    window_mix = {
        "window_bundles_total": window_bundles_total,
        "closed_roots": closed_roots,
        "closed_leaves_and_subtrees": closed_leaves_and_subtrees,
        "unclosed_reductions": unclosed_reductions,
        "unknown_reductions": unknown_reductions,
        "bundle_sample_small": bundle_sample_small,
        "rescues_created": rescues_created,
        "rescues_closed": rescues_closed,
        "rescues_abandoned": rescues_abandoned,
        "open_rescues_total": open_rescues_total,
    }

    preamble = (
        "You are an independent, blind mathematical quality critic (no tools, no throughput/points/worker/model metadata).\n"
        "Judge ONLY real mathematical progress toward closing actual problems vs. lateral setup, suspect unproved hypotheses, or open-wall parking.\n\n"
        "## Frozen Upstream Statements vs. Submissions\n"
        "- Every `statements/<id>.lean` — INCLUDING `-c2`/`-c3` corrected editions with `-- corrects: <base>` or `Partial answer:` — is an immutable, maintainer-merged upstream LeftToSolve statement that solvers CANNOT author, weaken, or edit; the fleet submits ONLY `proofs/` and `reductions/`.\n"
        "- A complete, hypothesis-free root proof of an upstream `statements/<id>.lean` (including `-c2`/`-c3`) is genuine `CLOSED_PROGRESS` — NEVER penalize a submission for upstream statement scope, `Partial answer:` prose, or `-- corrects:`.\n"
        "- Mark `LATERAL_SETUP` or `DEAD_END_OR_SUSPECT_H` ONLY for defects authored in the submission: unclosed partial reductions leaving the hard core open, vacuous 1-line leaf re-exports (`H1_holds` wrappers), suspect/over-strong unproved `Hk`, or open-wall rescue parking.\n\n"
        "## Raw Window Structural Mix\n"
        f"{json.dumps(window_mix, indent=2)}\n\n"
    )
    footer = (
        "\n\n## Output Format (STRICT JSON ONLY, no prose outside JSON)\n"
        "Return a single JSON object matching:\n"
        "{\n"
        '  "bundles": [{"id": "B1", "label": "CLOSED_PROGRESS|GENUINE_PARTIAL|LATERAL_SETUP|DEAD_END_OR_SUSPECT_H", "reason": "1 concise sentence"}],\n'
        '  "rescues": [{"id": "R1", "label": "USEFUL_STEPPING_STONE|STALE_SETUP_NOISE", "reason": "1 concise sentence"}],\n'
        '  "pathology": "none or short plain-English name",\n'
        '  "summary": "2-3 concise plain-English sentences",\n'
        '  "recommended_adjustments": ["1-3 concrete adjustments"]\n'
        "}\n"
    )

    bundles_hdr = "## Sampled Submissions\n"
    rescues_hdr = "\n\n## Sampled Open Rescue Checkpoints\n"
    cap_note = "\n... [evidence body capped]"

    def _assemble_prompt(b_blks: list[str], r_blks: list[str], *, capped: bool = False) -> str:
        b_part = "\n\n".join(b_blks) if b_blks else "(none)"
        r_part = "\n\n".join(r_blks) if r_blks else "(none)"
        body_txt = bundles_hdr + b_part + rescues_hdr + r_part
        if capped:
            body_txt += cap_note
        return preamble + body_txt + footer

    # Interleaved UTF-8 byte-budgeted admission across closed, unclosed, unknown, and rescues.
    # Never slices mid-block; only registers an ID in `bundle_meta`/`rescue_meta` if its complete block fits.
    queues: list[tuple[str, list[Any]]] = []
    for q_name, q_items in (
        ("closed", sel_closed),
        ("unclosed", sel_unclosed),
        ("unknown", sel_unknown),
        ("rescue", sel_rescues),
    ):
        if q_items:
            queues.append((q_name, list(q_items)))

    base_bytes = len(_assemble_prompt([], [], capped=True).encode("utf-8"))
    avail_body_bytes = max(0, max_bytes - base_bytes)
    n_groups = len(queues)
    total_planned = sum(len(q) for _, q in queues)
    group_reserved = (avail_body_bytes // n_groups) if n_groups > 0 else 0
    ideal_block_bytes = 2800
    comfort_mode = total_planned > 0 and avail_body_bytes >= total_planned * 450

    bundle_meta: dict[str, dict[str, Any]] = {}
    rescue_meta: dict[str, dict[str, Any]] = {}
    bundle_blocks: list[str] = []
    rescue_blocks: list[str] = []
    next_b_idx = 1
    next_r_idx = 1
    omitted_any = False

    round_idx = 0
    while any(q for _, q in queues):
        for q_pos, (q_name, q_items) in enumerate(queues):
            if not q_items:
                continue
            item = q_items.pop(0)
            more_left = any(q for _, q in queues)
            reserve_cap = omitted_any or more_left

            cur_bytes = len(_assemble_prompt(bundle_blocks, rescue_blocks, capped=reserve_cap).encode("utf-8"))
            is_first_in_sec = (not rescue_blocks) if q_name == "rescue" else (not bundle_blocks)
            # Adding the first block replaces `"(none)"` (6 bytes); subsequent blocks add `"\n\n"` (2 bytes).
            delta_overhead = -6 if is_first_in_sec else 2
            rem_for_block = max_bytes - cur_bytes - delta_overhead

            if comfort_mode:
                round_target = min(ideal_block_bytes, max(220, (avail_body_bytes // total_planned) - 8))
            elif round_idx == 0:
                # Guarantee every non-empty stratum + rescues fits at least 1 complete block in its reserved share.
                rem_r0_groups = max(1, n_groups - q_pos)
                fair_r0 = max(0, (max_bytes - cur_bytes) // rem_r0_groups) - max(0, delta_overhead)
                round_target = min(ideal_block_bytes, fair_r0)
            else:
                round_target = min(ideal_block_bytes, max(180, group_reserved - 6))

            this_budget = min(round_target, rem_for_block)
            if this_budget < 120:
                omitted_any = True
                continue

            if q_name == "rescue":
                rid = f"R{next_r_idx}"
                blk, r_meta = _render_rescue_block(cfg, rid, item, rescue_dir, max_block_bytes=this_budget)
                if not blk:
                    omitted_any = True
                    continue
                cand_prompt = _assemble_prompt(bundle_blocks, rescue_blocks + [blk], capped=reserve_cap)
                if len(cand_prompt.encode("utf-8")) <= max_bytes:
                    rescue_blocks.append(blk)
                    rescue_meta[rid] = r_meta
                    next_r_idx += 1
                else:
                    omitted_any = True
            else:
                bid = f"B{next_b_idx}"
                blk = _render_bundle_block(cfg, bid, item, max_block_bytes=this_budget)
                if not blk:
                    omitted_any = True
                    continue
                cand_prompt = _assemble_prompt(bundle_blocks + [blk], rescue_blocks, capped=reserve_cap)
                if len(cand_prompt.encode("utf-8")) <= max_bytes:
                    bundle_blocks.append(blk)
                    bundle_meta[bid] = {
                        "stratum": item["stratum"],
                        "bucket": item["bucket"],
                        "problem": item["item_ids"][0],
                        "depth": item["depth"],
                        "items_count": len(item["item_ids"]),
                    }
                    next_b_idx += 1
                else:
                    omitted_any = True
        round_idx += 1

    prompt = _assemble_prompt(bundle_blocks, rescue_blocks, capped=omitted_any)
    if omitted_any and len(prompt.encode("utf-8")) > max_bytes:
        prompt = _assemble_prompt(bundle_blocks, rescue_blocks, capped=False)

    return {
        "prompt": prompt,
        "window_mix": window_mix,
        "bundle_sample_small": bundle_sample_small,
        "bundle_meta": bundle_meta,
        "rescue_meta": rescue_meta,
        "harness_counts": harness_counts,
        "majority_harness": majority_harness,
        "since_epoch": since_epoch,
    }


def score_critic_verdict(raw_verdict: dict[str, Any], packet_meta: dict[str, Any]) -> dict[str, Any]:
    """Deterministically weight Critic per-item labels by true window structural mix."""
    mix = packet_meta.get("window_mix") or {}
    bundle_meta = packet_meta.get("bundle_meta") or {}
    rescue_meta = packet_meta.get("rescue_meta") or {}

    b_labels_in = raw_verdict.get("bundles") if isinstance(raw_verdict.get("bundles"), list) else []
    r_labels_in = raw_verdict.get("rescues") if isinstance(raw_verdict.get("rescues"), list) else []

    scored_bundles: list[dict[str, Any]] = []
    seen_b: set[str] = set()
    stratum_stats: dict[str, dict[str, int]] = {
        "closed": {"total": 0, "bad": 0, "dead": 0},
        "unclosed": {"total": 0, "bad": 0, "dead": 0},
        "unknown": {"total": 0, "bad": 0, "dead": 0},
    }
    expected_strata: dict[str, int] = {"closed": 0, "unclosed": 0, "unknown": 0}
    for meta in bundle_meta.values():
        s_name = str((meta or {}).get("stratum") or "closed")
        expected_strata[s_name] = expected_strata.get(s_name, 0) + 1
        stratum_stats.setdefault(s_name, {"total": 0, "bad": 0, "dead": 0})
    label_counts: dict[str, int] = {}

    for entry in b_labels_in:
        if not isinstance(entry, dict):
            continue
        bid = str(entry.get("id") or "").strip()
        if bid not in bundle_meta or bid in seen_b:
            continue
        lbl = str(entry.get("label") or "").strip().upper()
        if lbl not in BUNDLE_LABELS:
            continue
        seen_b.add(bid)
        meta = bundle_meta[bid]
        stratum = str(meta.get("stratum") or "closed")
        stratum_stats.setdefault(stratum, {"total": 0, "bad": 0, "dead": 0})
        stratum_stats[stratum]["total"] += 1
        if lbl in BAD_BUNDLE_LABELS:
            stratum_stats[stratum]["bad"] += 1
        if lbl in DEAD_BUNDLE_LABELS:
            stratum_stats[stratum]["dead"] += 1
        label_counts[lbl] = label_counts.get(lbl, 0) + 1
        scored_bundles.append({
            "id": bid,
            "problem": meta.get("problem"),
            "depth": meta.get("depth"),
            "stratum": stratum,
            "label": lbl,
            "reason": str(entry.get("reason") or "").strip()[:300],
        })

    scored_rescues: list[dict[str, Any]] = []
    seen_r: set[str] = set()
    r_noise = 0
    for entry in r_labels_in:
        if not isinstance(entry, dict):
            continue
        rid = str(entry.get("id") or "").strip()
        if rid not in rescue_meta or rid in seen_r:
            continue
        lbl = str(entry.get("label") or "").strip().upper()
        if lbl not in RESCUE_LABELS:
            continue
        seen_r.add(rid)
        if lbl == "STALE_SETUP_NOISE":
            r_noise += 1
        meta = rescue_meta[rid]
        scored_rescues.append({
            "id": rid,
            "problem": meta.get("problem"),
            "depth": meta.get("depth"),
            "label": lbl,
            "reason": str(entry.get("reason") or "").strip()[:300],
        })

    def _rate(num: int, den: int) -> float:
        return round(num / den, 4) if den > 0 else 0.0

    missing_bundle_ids = [bid for bid in bundle_meta if bid not in seen_b]
    missing_rescue_ids = [rid for rid in rescue_meta if rid not in seen_r]
    stratum_coverage: dict[str, dict[str, Any]] = {}
    zero_stratum = False
    for s_name, exp_n in expected_strata.items():
        got_n = stratum_stats[s_name]["total"]
        if exp_n > 0 or s_name in ("closed", "unclosed"):
            stratum_coverage[s_name] = {
                "expected": exp_n,
                "returned": got_n,
                "coverage_rate": _rate(got_n, exp_n) if exp_n > 0 else 1.0,
            }
        if exp_n > 0 and got_n == 0:
            zero_stratum = True
    exp_r = len(rescue_meta)
    got_r = len(scored_rescues)
    stratum_coverage["rescues"] = {
        "expected": exp_r,
        "returned": got_r,
        "coverage_rate": _rate(got_r, exp_r) if exp_r > 0 else 1.0,
    }
    if exp_r > 0 and got_r == 0:
        zero_stratum = True

    total_sampled = len(bundle_meta) + len(rescue_meta)
    total_missing = len(missing_bundle_ids) + len(missing_rescue_ids)
    if total_sampled == 0:
        coverage_ok = True
    else:
        over_half_missing = (
            (total_missing * 2 > total_sampled)
            or (bool(bundle_meta) and len(missing_bundle_ids) * 2 > len(bundle_meta))
            or (bool(rescue_meta) and len(missing_rescue_ids) * 2 > len(rescue_meta))
        )
        coverage_ok = (not zero_stratum) and (not over_half_missing)

    cl_bad = _rate(stratum_stats["closed"]["bad"], stratum_stats["closed"]["total"])
    cl_dead = _rate(stratum_stats["closed"]["dead"], stratum_stats["closed"]["total"])
    un_bad = _rate(stratum_stats["unclosed"]["bad"], stratum_stats["unclosed"]["total"])
    un_dead = _rate(stratum_stats["unclosed"]["dead"], stratum_stats["unclosed"]["total"])
    unk_bad = _rate(stratum_stats["unknown"]["bad"], stratum_stats["unknown"]["total"])
    unk_dead = _rate(stratum_stats["unknown"]["dead"], stratum_stats["unknown"]["total"])

    win_closed = int(mix.get("closed_roots") or 0) + int(mix.get("closed_leaves_and_subtrees") or 0)
    win_unclosed = int(mix.get("unclosed_reductions") or 0)
    win_unknown = int(mix.get("unknown_reductions") or 0)
    active_w = 0
    bad_num = 0.0
    dead_num = 0.0
    if win_closed > 0 and stratum_stats["closed"]["total"] > 0:
        active_w += win_closed
        bad_num += win_closed * cl_bad
        dead_num += win_closed * cl_dead
    if win_unclosed > 0 and stratum_stats["unclosed"]["total"] > 0:
        active_w += win_unclosed
        bad_num += win_unclosed * un_bad
        dead_num += win_unclosed * un_dead
    if win_unknown > 0 and stratum_stats["unknown"]["total"] > 0:
        active_w += win_unknown
        bad_num += win_unknown * unk_bad
        dead_num += win_unknown * unk_dead

    weighted_bad = round(bad_num / active_w, 4) if active_w > 0 else 0.0
    weighted_dead = round(dead_num / active_w, 4) if active_w > 0 else 0.0

    rescues_created = int(mix.get("rescues_created") or 0)
    rescues_closed = int(mix.get("rescues_closed") or 0)
    open_rescues_total = int(mix.get("open_rescues_total") or 0)
    rescue_noise_rate = _rate(r_noise, len(scored_rescues))

    rescue_bloat_sample_ok = (
        len(scored_rescues) >= min(3, len(rescue_meta)) and len(scored_rescues) >= 2
    )
    rescue_bloat = bool(
        rescue_bloat_sample_ok
        and (
            (rescues_created >= 20 and (rescues_closed / max(1, rescues_created)) < 0.05 and rescue_noise_rate >= 0.50)
            or (open_rescues_total >= 150 and rescue_noise_rate >= 0.60)
        )
    )

    if (
        weighted_bad >= 0.50
        or (weighted_bad >= 0.35 and weighted_dead >= 0.25)
        or (rescue_bloat and rescues_created >= 50 and rescues_closed == 0)
    ):
        health = "RED"
    elif weighted_bad >= 0.25 or rescue_bloat or (len(scored_rescues) >= 2 and rescues_created >= 10 and rescue_noise_rate >= 0.50):
        health = "YELLOW"
    else:
        health = "GREEN"

    recs = raw_verdict.get("recommended_adjustments")
    clean_recs = [str(x).strip()[:240] for x in recs if str(x).strip()][:5] if isinstance(recs, list) else []

    return {
        "health": health,
        "coverage_ok": coverage_ok,
        "missing_bundle_ids": missing_bundle_ids,
        "missing_rescue_ids": missing_rescue_ids,
        "stratum_coverage": stratum_coverage,
        "rescue_bloat": rescue_bloat,
        "pathology": str(raw_verdict.get("pathology") or "none").strip()[:120] or "none",
        "summary": str(raw_verdict.get("summary") or "").strip()[:800],
        "recommended_adjustments": clean_recs,
        "metrics": {
            "weighted_bad_submit_rate": weighted_bad,
            "weighted_dead_end_rate": weighted_dead,
            "closed_stratum_bad_rate": cl_bad,
            "closed_stratum_dead_rate": cl_dead,
            "unclosed_stratum_bad_rate": un_bad,
            "unclosed_stratum_dead_rate": un_dead,
            "unknown_stratum_bad_rate": unk_bad,
            "unknown_stratum_dead_rate": unk_dead,
            "rescue_noise_rate": rescue_noise_rate,
            "label_counts": label_counts,
            "sampled_bundles": len(scored_bundles),
            "sampled_rescues": len(scored_rescues),
        },
        "window_mix": mix,
        "bundles": scored_bundles,
        "rescues": scored_rescues,
    }


def choose_critic_runner(cfg: FleetConfig, majority_harness: str) -> dict[str, str]:
    """Select the strongest available critic runner, preferring the opposite harness."""
    from .harnesses import dispatch
    from . import overseer

    active = [str(h).strip().lower() for h in cfg.active_harnesses() if h]
    cd = overseer.get_active_cooldowns(cfg, prune_expired=False)
    cooling_pools = set(str(k).strip().lower() for k in (cd.get("pools") or {}).keys())
    ov_cfg = cfg.data.get("overseer") if isinstance(cfg.data.get("overseer"), dict) else {}
    configured_critic_model = str(ov_cfg.get("critic_model") or "").strip()
    configured_critic_effort = str(ov_cfg.get("critic_effort") or "").strip().lower()
    critic_models = ov_cfg.get("critic_models") if isinstance(ov_cfg.get("critic_models"), dict) else {}
    critic_efforts = ov_cfg.get("critic_efforts") if isinstance(ov_cfg.get("critic_efforts"), dict) else {}

    order: list[str] = []
    if majority_harness:
        order.extend([h for h in active if h != majority_harness])
        if majority_harness in active:
            order.append(majority_harness)
    else:
        for pref in ("claude-code", "codex", "antigravity"):
            if pref in active:
                order.append(pref)
        for h in active:
            if h not in order:
                order.append(h)

    for h in order:
        if h not in ("claude-code", "codex", "antigravity"):
            continue
        # Skip harness if every pool using it is currently in pool-level cooldown
        h_pools = [p for p in cfg.pools if str(p.get("harness") or "").strip().lower() == h]
        if h_pools and all(str(p.get("name") or "").strip().lower() in cooling_pools for p in h_pools):
            continue
        binary = dispatch._resolve_cli_binary(h)
        if not binary:
            continue
        per_h_model = str(critic_models.get(h) or "").strip()
        if per_h_model:
            model = per_h_model
        elif h == "claude-code":
            model = configured_critic_model if configured_critic_model.startswith("claude-") else DEFAULT_CLAUDE_CRITIC_MODEL
        else:
            model = (
                configured_critic_model
                if configured_critic_model and not configured_critic_model.startswith("claude-")
                else "default"
            )
        per_h_effort = str(critic_efforts.get(h) or "").strip().lower()
        effort = per_h_effort or configured_critic_effort or DEFAULT_CRITIC_EFFORT
        return {"harness": h, "binary": binary, "model": model, "effort": effort}

    return {"harness": "", "binary": "", "model": "", "effort": ""}


_CRITIC_JSON_SCHEMA = json.dumps(
    {
        "type": "object",
        "additionalProperties": False,
        "required": ["bundles", "rescues", "pathology", "summary", "recommended_adjustments"],
        "properties": {
            "bundles": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "label", "reason"],
                    "properties": {
                        "id": {"type": "string"},
                        "label": {"type": "string", "enum": sorted(BUNDLE_LABELS)},
                        "reason": {"type": "string"},
                    },
                },
            },
            "rescues": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "label", "reason"],
                    "properties": {
                        "id": {"type": "string"},
                        "label": {"type": "string", "enum": sorted(RESCUE_LABELS)},
                        "reason": {"type": "string"},
                    },
                },
            },
            "pathology": {"type": "string"},
            "summary": {"type": "string"},
            "recommended_adjustments": {"type": "array", "items": {"type": "string"}},
        },
    },
    separators=(",", ":"),
)
_CRITIC_SYSTEM_PROMPT = (
    "You are an independent, blind mathematical quality critic with no tools. "
    "Evaluate each Lean item strictly for real mathematical progress toward closing actual problems. "
    "Upstream statements/<id>.lean files (including -c2/-c3 corrected editions) are immutable; "
    "never penalize complete root proofs for upstream statement scope. "
    "Respond ONLY with a single raw JSON object matching the required schema."
)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = str(raw_text or "").strip()
    if not text:
        raise ValueError("Critic returned empty output.")

    def _unwrap(obj: Any) -> dict[str, Any] | None:
        if not isinstance(obj, dict):
            return None
        so = obj.get("structured_output")
        if isinstance(so, dict):
            return so
        if obj.get("type") == "result":
            res_field = obj.get("result")
            if isinstance(res_field, dict):
                return res_field
            if isinstance(res_field, str) and res_field.strip():
                return _extract_json_object(res_field)
        if isinstance(obj.get("status"), str) and "bundles" not in obj:
            if obj["status"].strip().upper() != "SUCCESS" and obj.get("error"):
                raise RuntimeError(f"Critic error ({obj['status']}): {obj['error']}")
            resp_field = obj.get("response")
            if isinstance(resp_field, str) and resp_field.strip():
                return _extract_json_object(resp_field)
        return obj

    # Unwrap Antigravity `stream-json` NDJSON terminal `result` event when present
    if "\n" in text or '"event"' in text:
        for ln in reversed(text.splitlines()):
            s = ln.strip()
            if not s.startswith("{"):
                continue
            try:
                ev = json.loads(s, parse_constant=reject_json_constant)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(ev, dict) and ev.get("event") == "result" and isinstance(ev.get("result"), dict):
                unwrapped = _unwrap(ev["result"])
                if unwrapped is not None:
                    return unwrapped

    try:
        unwrapped = _unwrap(json.loads(text, parse_constant=reject_json_constant))
        if unwrapped is not None:
            return unwrapped
    except json.JSONDecodeError:
        pass
    m = _JSON_FENCE_RE.search(text)
    if m:
        unwrapped = _unwrap(json.loads(m.group(1), parse_constant=reject_json_constant))
        if unwrapped is not None:
            return unwrapped
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        unwrapped = _unwrap(json.loads(text[start : end + 1], parse_constant=reject_json_constant))
        if unwrapped is not None:
            return unwrapped
    raise ValueError(f"Could not parse JSON object from critic output: {text[:240]}")


def _codex_windows_sandbox_overrides() -> list[str]:
    """Preserve host Windows sandbox overrides when running Codex with `--ignore-user-config`."""
    if os.name != "nt":
        return []
    roots: list[Path] = []
    env_home = os.environ.get("CODEX_HOME", "").strip()
    if env_home:
        roots.append(Path(env_home))
    roots.append(Path.home() / ".codex")
    overrides: list[str] = []
    for root in roots:
        cfg_file = root / "config.toml"
        try:
            if not cfg_file.is_file() or is_link_or_junction(cfg_file):
                continue
            txt = cfg_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(
            r'(?ms)^\[features\][^\n]*\n(?:(?!^\[).)*?^\s*prefer_mxc\s*=\s*false\b',
            txt,
        ) and "features.prefer_mxc=false" not in overrides:
            overrides.extend(["-c", "features.prefer_mxc=false"])
        if re.search(
            r'(?ms)^\[windows\][^\n]*\n(?:(?!^\[).)*?^\s*sandbox\s*=\s*["\']elevated["\']',
            txt,
        ) and "windows.sandbox=elevated" not in overrides:
            overrides.extend(["-c", "windows.sandbox=elevated"])
        if overrides:
            break
    return overrides


def invoke_blind_critic_cli(
    cfg: FleetConfig,
    prompt_text: str,
    *,
    harness: str,
    binary: str,
    model: str,
    effort: str = DEFAULT_CRITIC_EFFORT,
    timeout_sec: float = 360.0,
) -> dict[str, Any]:
    """Run one stateless zero-tool CLI call in an isolated empty temp dir and parse its JSON."""
    from .harnesses import dispatch

    with tempfile.TemporaryDirectory(prefix="lts_blind_critic_") as tmpdir:
        empty_dir = Path(tmpdir)
        if harness == "claude-code":
            empty_mcp = empty_dir / "empty_mcp.json"
            empty_mcp.write_text('{"mcpServers":{}}\n', encoding="utf-8")
            cmd = [
                binary,
                "-p",
                "--model",
                model,
                "--effort",
                effort,
                "--system-prompt",
                _CRITIC_SYSTEM_PROMPT,
                "--json-schema",
                _CRITIC_JSON_SCHEMA,
                "--tools",
                "",
                "--no-session-persistence",
                "--disable-slash-commands",
                "--setting-sources",
                "local",
                "--mcp-config",
                str(empty_mcp),
                "--strict-mcp-config",
                "--output-format",
                "json",
            ]
        elif harness == "codex":
            wrapper = dispatch._resolve_win_cmd_wrapper(binary)
            cmd = [
                *wrapper,
                "exec",
                "--skip-git-repo-check",
                "-s",
                "read-only",
            ]
            if dispatch._codex_supports_flag(binary, "--ephemeral"):
                cmd.append("--ephemeral")
            if dispatch._codex_supports_flag(binary, "--no-read-memories"):
                cmd.append("--no-read-memories")
            if dispatch._codex_supports_flag(binary, "--ignore-user-config"):
                cmd.append("--ignore-user-config")
                cmd.extend(_codex_windows_sandbox_overrides())
            else:
                cmd.extend(["-c", "mcp_servers={}"])
            if dispatch._codex_supports_flag(binary, "--effort"):
                cmd.extend(["--effort", effort])
            else:
                cmd.extend(["-c", f"model_reasoning_effort={effort}"])
            if dispatch._codex_supports_flag(binary, "--output-schema"):
                schema_path = empty_dir / "critic_schema.json"
                schema_path.write_text(_CRITIC_JSON_SCHEMA, encoding="utf-8")
                cmd.extend(["--output-schema", str(schema_path)])
            if model and model.lower() != "default":
                cmd.extend(["-m", model])
            cmd.extend(["-C", str(empty_dir), "-"])
            stdin_input = prompt_text
        elif harness == "antigravity":
            wrapper = dispatch._resolve_win_cmd_wrapper(binary)
            settings_path = empty_dir / "critic_settings.json"
            settings_path.write_text(
                json.dumps(
                    {
                        "disableSlashCommands": True,
                        "notifications": False,
                        "toolPermission": "strict",
                        "permissions": {
                            "deny": [
                                "command(*)",
                                "read_file(*)",
                                "write_file(*)",
                                "edit_file(*)",
                                "mcp(*)",
                            ]
                        },
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            schema_path = empty_dir / "critic_schema.json"
            schema_path.write_text(_CRITIC_JSON_SCHEMA, encoding="utf-8")
            cmd = [
                *wrapper,
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--no-server",
                "--disable-slash-commands",
                "--print-timeout",
                f"{max(30, int(round(timeout_sec)))}s",
                "--json-schema",
                str(schema_path),
                "--settings",
                str(settings_path),
            ]
            agy_model, agy_effort = dispatch._resolve_antigravity_model_effort(
                model,
                effort,
                resolved_bin=binary,
            )
            if agy_model:
                cmd.extend(["--model", agy_model])
            if agy_effort:
                cmd.extend(["--effort", agy_effort])
            stdin_input = (
                json.dumps(
                    {
                        "event": "user",
                        "message": {
                            "content": f"{_CRITIC_SYSTEM_PROMPT}\n\n{prompt_text}",
                        },
                    }
                )
                + "\n"
            )
        else:
            raise ValueError(f"Unsupported blind critic harness: {harness!r}")

        if harness != "antigravity":
            stdin_input = prompt_text

        proc = subprocess.run(
            cmd,
            input=stdin_input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(empty_dir),
            timeout=timeout_sec,
            **hidden_subprocess_kwargs(),
        )
        if proc.returncode != 0:
            err_tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-600:]
            raise RuntimeError(f"Blind critic CLI ({harness}/{model}) exited {proc.returncode}: {err_tail}")
        return _extract_json_object(proc.stdout)


def load_latest_critic_verdict(cfg: FleetConfig, *, max_age_sec: float = 86400.0) -> dict[str, Any] | None:
    vp = _verdict_path(cfg)
    if not vp.is_file() or is_link_or_junction(vp):
        return None
    try:
        obj = json.loads(
            vp.read_text(encoding="utf-8", errors="replace"),
            parse_constant=reject_json_constant,
        )
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    ts_ep = float(obj.get("ts_epoch") or 0.0)
    if max_age_sec > 0.0 and ts_ep > 0.0 and (time.time() - ts_ep) > max_age_sec:
        return None
    return obj


def should_spawn_critic(
    cfg: FleetConfig,
    *,
    state: dict[str, Any] | None = None,
    now: float | None = None,
) -> bool:
    """Return True if a Blind Step-Back Critic run is due and no critic lock is currently held."""
    from . import overseer

    if is_link_or_junction(cfg.paths.claims_dir) or not cfg.paths.claims_dir.is_dir():
        return False
    lp = _critic_lock_path(cfg)
    if lp.exists() and is_link_or_junction(lp):
        return False
    eff_state = state if isinstance(state, dict) else overseer._load_overseer_state(cfg)
    eff_now = float(now) if now is not None else time.time()
    fail_st = _load_critic_failure_state(cfg)
    fail_ep = float(fail_st.get("ts_epoch") or 0.0)
    if fail_ep > 0.0 and (eff_now - fail_ep) < FAILURE_COOLDOWN_SEC:
        return False
    last_ep = float(eff_state.get("last_step_back_epoch") or 0.0)
    active_sec = overseer.active_seconds_since(cfg, last_ep, now=eff_now) if last_ep > 0.0 else 0.0
    trig = evaluate_critic_trigger(
        cfg,
        state=eff_state,
        now=eff_now,
        active_since_last_sec=active_sec,
    )
    if not trig["due"]:
        return False
    with file_lock(lp, nonblocking=True) as got:
        return bool(got)


def _critic_pathology_category(pathology: str) -> str:
    """Normalize a Blind Critic pathology string into a compact `critic_red_*` ledger category."""
    from . import systematize

    raw = str(pathology or "").strip()
    if not raw or raw.lower() == "none":
        return "critic_red_quality"
    trimmed = raw[:44].strip()
    try:
        return systematize.normalize_category(f"critic_red_{trimmed}")
    except ValueError:
        return "critic_red_quality"


def apply_critic_feedback(cfg: FleetConfig, verdict: dict[str, Any]) -> dict[str, Any]:
    """Fold a Blind Critic verdict back into advisory attempt notes and the Rule-of-Two ledger.

    - Never auto-abandons or unlinks open rescue bundles on `STALE_SETUP_NOISE`; records a
      zero-cooldown, non-attempt-counting advisory note instead.
    - Annotates `DEAD_END_OR_SUSPECT_H` targets with zero-cooldown, non-attempt-counting
      `[Blind Critic]` notes (never hard-skipping valid math or escalating cooldown tiers).
    - Logs `RED` pathologies and `rescue_bloat` into `systematization_ledger.jsonl` so repeats
      trigger `UNSYSTEMATIZED_REPEAT`.
    - Idempotent per positive finite verdict `ts_epoch` via `step_back_feedback_state.json`.
    """
    from . import claims, systematize

    if is_link_or_junction(cfg.paths.claims_dir):
        return {
            "pruned_rescues": [],
            "annotated_noise_rescues": [],
            "annotated_dead_ends": [],
            "ledger_categories": [],
        }
    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    fb_lock = _feedback_lock_path(cfg)
    fb_state_path = _feedback_state_path(cfg)
    if is_link_or_junction(fb_lock) or is_link_or_junction(fb_state_path):
        return {
            "pruned_rescues": [],
            "annotated_noise_rescues": [],
            "annotated_dead_ends": [],
            "ledger_categories": [],
        }

    verdict_ts = _parse_finite_epoch(verdict.get("ts_epoch"))

    with file_lock(fb_lock, timeout_sec=10.0) as have_lock:
        if not have_lock:
            return {
                "pruned_rescues": [],
                "annotated_noise_rescues": [],
                "annotated_dead_ends": [],
                "ledger_categories": [],
                "lock_timeout": True,
            }

        fb_state = _load_feedback_state(cfg)
        last_fb_ts = _parse_finite_epoch(fb_state.get("last_feedback_ts_epoch")) or 0.0
        raw_applied = fb_state.get("applied_ts_epochs")
        applied_epochs: list[float] = []
        if isinstance(raw_applied, list):
            for x in raw_applied:
                ep = _parse_finite_epoch(x)
                if ep is not None:
                    applied_epochs.append(ep)

        if verdict_ts is not None and (verdict_ts == last_fb_ts or verdict_ts in applied_epochs):
            return {
                "pruned_rescues": [],
                "annotated_noise_rescues": [],
                "annotated_dead_ends": [],
                "ledger_categories": [],
                "skipped_duplicate": True,
                "ts_epoch": verdict_ts,
            }

        annotated_noise_rescues: list[str] = []
        annotated_dead_ends: list[str] = []
        ledger_categories: list[str] = []
        seen_noise_pids: set[str] = set()
        seen_dead_pids: set[str] = set()

        rescue_dir = cfg.paths.claims_dir / "rescue"
        closed_rescue_dir = rescue_dir / "closed"
        for item in verdict.get("rescues") or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("label") or "").strip().upper() != "STALE_SETUP_NOISE":
                continue
            pid = claims.clean_problem_id(str(item.get("problem") or ""))
            if not pid or pid in seen_noise_pids:
                continue
            # Skip only if already moved out of open rescue dir into closed/
            open_json = rescue_dir / f"{pid}.json"
            closed_json = closed_rescue_dir / f"{pid}.json"
            if not open_json.is_file() and closed_json.is_file():
                continue
            seen_noise_pids.add(pid)
            reason = str(item.get("reason") or "").strip() or "rescue checkpoint flagged as STALE_SETUP_NOISE"
            try:
                note_res = claims.add_attempt_note(
                    cfg,
                    pid,
                    "",
                    f"[Blind Critic rescue advisory] {reason}"[:240],
                    cooldown_sec=0.0,
                    breaks_at="critic_stale_setup_noise",
                    count_attempt=False,
                )
                if isinstance(note_res, dict) and note_res.get("ok"):
                    annotated_noise_rescues.append(pid)
            except Exception:
                continue

        for item in verdict.get("bundles") or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("label") or "").strip().upper() != "DEAD_END_OR_SUSPECT_H":
                continue
            pid = claims.clean_problem_id(str(item.get("problem") or ""))
            reason = str(item.get("reason") or "").strip()
            if not pid or not reason or pid in seen_dead_pids:
                continue
            seen_dead_pids.add(pid)
            try:
                note_res = claims.add_attempt_note(
                    cfg,
                    pid,
                    "",
                    f"[Blind Critic] {reason}"[:240],
                    cooldown_sec=0.0,
                    breaks_at="critic_dead_end_or_suspect_h",
                    count_attempt=False,
                )
                if isinstance(note_res, dict) and note_res.get("ok"):
                    annotated_dead_ends.append(pid)
            except Exception:
                continue

        health = str(verdict.get("health") or "").strip().upper()
        metrics = verdict.get("metrics") if isinstance(verdict.get("metrics"), dict) else {}
        summary = str(verdict.get("summary") or "").strip()
        if health == "RED":
            try:
                cat = _critic_pathology_category(str(verdict.get("pathology") or ""))
                bad_pct = round(float(metrics.get("weighted_bad_submit_rate") or 0.0) * 100.0)
                pathology_lbl = str(verdict.get("pathology") or "quality issue").strip()
                systematize.log_sys_nudge(
                    cfg,
                    cat,
                    "",
                    f"Blind Critic RED ({bad_pct}% bad): {pathology_lbl} — {summary}"[:280],
                )
                ledger_categories.append(cat)
            except Exception:
                pass
        if bool(verdict.get("rescue_bloat")):
            try:
                r_noise = round(float(metrics.get("rescue_noise_rate") or 0.0) * 100.0)
                systematize.log_sys_nudge(
                    cfg,
                    "critic_rescue_bloat",
                    "",
                    f"Blind Critic rescue bloat ({r_noise}% noise): {summary}"[:280],
                )
                ledger_categories.append("critic_rescue_bloat")
            except Exception:
                pass

        if verdict_ts is not None:
            new_applied = [ep for ep in applied_epochs if ep != verdict_ts][-63:]
            new_applied.append(verdict_ts)
            new_state = {
                "last_feedback_ts_epoch": max(last_fb_ts, verdict_ts),
                "applied_ts_epochs": new_applied,
                "updated_utc": utc_now_iso(),
            }
            if not is_link_or_junction(fb_state_path):
                try:
                    atomic_write_text(
                        fb_state_path,
                        json.dumps(new_state, indent=2, allow_nan=False) + "\n",
                    )
                except OSError:
                    pass

    out: dict[str, Any] = {
        "pruned_rescues": [],
        "annotated_noise_rescues": annotated_noise_rescues,
        "annotated_dead_ends": annotated_dead_ends,
        "ledger_categories": ledger_categories,
    }
    if verdict_ts is not None:
        out["ts_epoch"] = verdict_ts
    return out


def run_step_back_critic(
    cfg: FleetConfig,
    *,
    force: bool = False,
    dry_run: bool = False,
    invoke_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one stateless Blind Step-Back Critic audit and persist its weighted verdict."""
    from . import overseer

    cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
    lp = _critic_lock_path(cfg)
    if is_link_or_junction(lp):
        return {"ok": False, "reason": "symlink_lock_refused"}

    with file_lock(lp, nonblocking=True) as got:
        if not got:
            return {"ok": False, "reason": "already_running"}

        now = time.time()
        if not force and not dry_run:
            fail_st = _load_critic_failure_state(cfg)
            fail_ep = float(fail_st.get("ts_epoch") or 0.0)
            if fail_ep > 0.0 and (now - fail_ep) < FAILURE_COOLDOWN_SEC:
                return {"ok": False, "reason": "failure_cooldown", "last_failure": fail_st}

        state = overseer._load_overseer_state(cfg)
        total_b, total_r = _count_totals(cfg)
        last_ep = float(state.get("last_step_back_epoch") or 0.0)
        active_sec = overseer.active_seconds_since(cfg, last_ep, now=now) if last_ep > 0.0 else 0.0
        trig = evaluate_critic_trigger(
            cfg,
            state=state,
            now=now,
            total_bundles=total_b,
            total_rescues_created=total_r,
            active_since_last_sec=active_sec,
            force=force,
        )
        if not trig["due"]:
            return {"ok": False, "reason": trig["reason"], "trigger": trig}

        since_ep = last_ep
        packet = build_blind_evidence_packet(cfg, since_epoch=since_ep)
        runner = choose_critic_runner(cfg, packet.get("majority_harness", ""))
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "trigger": trig,
                "runner": {k: v for k, v in runner.items() if k != "binary"},
                "window_mix": packet["window_mix"],
                "prompt_bytes": len(packet["prompt"].encode("utf-8")),
                "sampled_bundles": len(packet["bundle_meta"]),
                "sampled_rescues": len(packet["rescue_meta"]),
            }

        if not runner["harness"]:
            _record_critic_failure(cfg, "no_critic_harness_available", runner=runner, now=now)
            log_event(cfg, "step_back_critic", "step_back_critic_failed", touch_hb=False, error="no_critic_harness_available")
            return {"ok": False, "reason": "no_critic_harness_available", "trigger": trig}

        caller = invoke_fn or invoke_blind_critic_cli
        try:
            raw_verdict = caller(
                cfg,
                packet["prompt"],
                harness=runner["harness"],
                binary=runner["binary"],
                model=runner["model"],
                effort=runner["effort"],
            )
            if not isinstance(raw_verdict, dict):
                raise ValueError("Critic returned non-object verdict.")
            # Reject NaN / Infinity anywhere in the critic output before scoring or writing.
            json.dumps(raw_verdict, allow_nan=False)
            scored = score_critic_verdict(raw_verdict, packet)
        except Exception as exc:
            _record_critic_failure(cfg, exc, runner=runner, now=now)
            err_msg = str(exc)[:400]
            log_event(
                cfg,
                "step_back_critic",
                "step_back_critic_failed",
                touch_hb=False,
                harness=runner.get("harness", ""),
                model=runner.get("model", ""),
                error=err_msg,
            )
            return {"ok": False, "reason": "critic_failed", "error": err_msg, "trigger": trig}

        # Incomplete / zero-stratum labels are a critic failure — never write GREEN or ack.
        if not scored.get("coverage_ok", True):
            cov_err = (
                f"critic_incomplete_labels: missing_bundles={scored.get('missing_bundle_ids')} "
                f"missing_rescues={scored.get('missing_rescue_ids')}"
            )[:400]
            _record_critic_failure(cfg, cov_err, runner=runner, now=now)
            log_event(
                cfg,
                "step_back_critic",
                "step_back_critic_failed",
                touch_hb=False,
                harness=runner.get("harness", ""),
                model=runner.get("model", ""),
                error=cov_err,
            )
            return {
                "ok": False,
                "reason": "critic_incomplete_labels",
                "error": cov_err,
                "trigger": trig,
                "stratum_coverage": scored.get("stratum_coverage"),
                "missing_bundle_ids": scored.get("missing_bundle_ids"),
                "missing_rescue_ids": scored.get("missing_rescue_ids"),
            }

        # Guarantee a strictly distinct positive `ts_epoch` per run for idempotent feedback tracking.
        prev_v = load_latest_critic_verdict(cfg, max_age_sec=0.0) or {}
        prev_fb = _load_feedback_state(cfg)
        prev_ep = max(
            _parse_finite_epoch(prev_v.get("ts_epoch")) or 0.0,
            _parse_finite_epoch(prev_fb.get("last_feedback_ts_epoch")) or 0.0,
        )
        verdict_ts = round(now, 2)
        if verdict_ts <= prev_ep:
            verdict_ts = round(prev_ep + 0.01, 2)

        verdict: dict[str, Any] = {
            "ts": utc_now_iso(),
            "ts_epoch": verdict_ts,
            "trigger": trig,
            "majority_harness": packet.get("majority_harness", ""),
            "harness_counts": packet.get("harness_counts") or {},
            "runner": {
                "harness": runner["harness"],
                "model": runner["model"],
                "effort": runner["effort"],
            },
            **scored,
            "feedback": {
                "pruned_rescues": [],
                "annotated_noise_rescues": [],
                "annotated_dead_ends": [],
                "ledger_categories": [],
                "ts_epoch": verdict_ts,
            },
        }

        # Validate JSON, atomically write verdict, append history, and verify ack_step_back
        # BEFORE executing any side-effecting feedback.
        try:
            verdict_json = json.dumps(verdict, indent=2, allow_nan=False) + "\n"
            history_line = json.dumps(verdict, allow_nan=False) + "\n"
            vp = _verdict_path(cfg)
            hp = _history_path(cfg)
            if is_link_or_junction(vp):
                raise ValueError(f"Refusing to write verdict through symlink/junction: {vp}")
            atomic_write_text(vp, verdict_json)
            if not is_link_or_junction(hp):
                with hp.open("a", encoding="utf-8") as fh:
                    fh.write(history_line)
        except Exception as exc:
            _record_critic_failure(cfg, exc, runner=runner, now=now)
            err_msg = str(exc)[:400]
            log_event(
                cfg,
                "step_back_critic",
                "step_back_critic_failed",
                touch_hb=False,
                harness=runner.get("harness", ""),
                model=runner.get("model", ""),
                error=err_msg,
            )
            return {"ok": False, "reason": "critic_failed", "error": err_msg, "trigger": trig}

        try:
            ack_res = overseer.ack_step_back(
                cfg,
                bundles_total=total_b,
                rescues_created_total=total_r,
            )
        except Exception as exc:
            ack_err = str(exc)[:400]
            _record_critic_failure(cfg, f"ack_failed: {ack_err}", runner=runner, now=now)
            log_event(
                cfg,
                "step_back_critic",
                "step_back_critic_failed",
                touch_hb=False,
                harness=runner.get("harness", ""),
                model=runner.get("model", ""),
                error=f"ack_failed: {ack_err}",
            )
            return {"ok": False, "reason": "ack_failed", "error": ack_err, "trigger": trig}

        if not (isinstance(ack_res, dict) and ack_res.get("ok")):
            ack_err = (
                str(ack_res.get("error") or "ack_step_back returned ok=False")
                if isinstance(ack_res, dict)
                else "invalid_ack_response"
            )[:400]
            _record_critic_failure(cfg, f"ack_failed: {ack_err}", runner=runner, now=now)
            log_event(
                cfg,
                "step_back_critic",
                "step_back_critic_failed",
                touch_hb=False,
                harness=runner.get("harness", ""),
                model=runner.get("model", ""),
                error=f"ack_failed: {ack_err}",
            )
            return {
                "ok": False,
                "reason": "ack_failed",
                "error": ack_err,
                "ack": ack_res,
                "trigger": trig,
            }

        _clear_critic_failure(cfg)

        feedback = apply_critic_feedback(cfg, verdict)
        verdict["feedback"] = feedback
        vp = _verdict_path(cfg)
        if not is_link_or_junction(vp):
            try:
                atomic_write_text(vp, json.dumps(verdict, indent=2, allow_nan=False) + "\n")
            except OSError:
                pass

        health = str(verdict.get("health") or "GREEN")
        severity = "urgent" if health == "RED" else ("warn" if health == "YELLOW" else "info")
        publish_bus_event(
            cfg,
            "step_back_critic",
            "STEP_BACK_CRITIC",
            summary=(
                f"Blind Critic [{health}] pathology={verdict['pathology']} "
                f"bad_rate={verdict['metrics']['weighted_bad_submit_rate']*100:.0f}% "
                f"rescue_bloat={verdict['rescue_bloat']} "
                f"pruned={len(feedback['pruned_rescues'])} "
                f"noise_notes={len(feedback['annotated_noise_rescues'])} "
                f"annotated={len(feedback['annotated_dead_ends'])}: "
                f"{verdict['summary']}"
            )[:500],
            payload={
                "health": health,
                "severity": severity,
                "rescue_bloat": verdict["rescue_bloat"],
                "pathology": verdict["pathology"],
                "weighted_bad_submit_rate": verdict["metrics"]["weighted_bad_submit_rate"],
                "weighted_dead_end_rate": verdict["metrics"]["weighted_dead_end_rate"],
                "rescue_noise_rate": verdict["metrics"]["rescue_noise_rate"],
                "runner": verdict["runner"],
                "recommended_adjustments": verdict["recommended_adjustments"],
                "feedback": feedback,
            },
        )
        log_event(
            cfg,
            "step_back_critic",
            "step_back_critic_complete",
            touch_hb=False,
            health=health,
            rescue_bloat=verdict["rescue_bloat"],
            pathology=verdict["pathology"],
            harness=runner["harness"],
            model=runner["model"],
            weighted_bad_submit_rate=verdict["metrics"]["weighted_bad_submit_rate"],
            pruned_rescues=len(feedback["pruned_rescues"]),
            annotated_noise_rescues=len(feedback["annotated_noise_rescues"]),
            annotated_dead_ends=len(feedback["annotated_dead_ends"]),
            ledger_categories=feedback["ledger_categories"],
        )
        return {"ok": True, "verdict": verdict}
