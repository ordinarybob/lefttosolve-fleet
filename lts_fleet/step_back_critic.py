"""Stateless zero-tool Blind Step-Back Critic for LeftToSolve Fleet."""
from __future__ import annotations

import json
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
)
from .events import log_event, publish_bus_event, utc_now_iso
from .resources import hidden_subprocess_kwargs

VERDICT_FILENAME = "step_back_verdict.json"
HISTORY_FILENAME = "step_back_history.jsonl"
CRITIC_LOCK_FILENAME = ".step_back_critic.lock"
FAILURE_FILENAME = "step_back_failure.json"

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


def _verdict_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / VERDICT_FILENAME


def _history_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / HISTORY_FILENAME


def _critic_lock_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / CRITIC_LOCK_FILENAME


def _failure_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / FAILURE_FILENAME


def _load_critic_failure_state(cfg: FleetConfig) -> dict[str, Any]:
    fp = _failure_path(cfg)
    if not fp.is_file() or is_link_or_junction(fp):
        return {}
    try:
        obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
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


def _anonymize_text(text: str, *, max_chars: int = 1200) -> str:
    cleaned = _SCRUB_RE.sub("[redacted]", str(text or ""))
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 16].rstrip() + "\n... [truncated]"
    return cleaned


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


def _count_totals(cfg: FleetConfig) -> tuple[int, int]:
    """Return `(done_bundles_total, rescues_created_total)` cleanly without mutating state."""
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
    if total_bundles is None or total_rescues_created is None:
        tb, tr = _count_totals(cfg)
        if total_bundles is None:
            total_bundles = tb
        if total_rescues_created is None:
            total_rescues_created = tr

    last_ep = float(state.get("last_step_back_epoch") or 0.0)
    last_b = int(state.get("last_step_back_bundles") or 0)
    last_r = int(state.get("last_step_back_rescues") or 0)
    delta_b = max(0, int(total_bundles) - last_b)
    delta_r = max(0, int(total_rescues_created) - last_r)
    if active_since_last_sec is None:
        active_sec = max(0.0, float(now) - last_ep) if last_ep > 0.0 else 0.0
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


def _read_lean_snippet(cfg: FleetConfig, rel_path: str, *, worker_raw: str = "", max_chars: int = 1800) -> str:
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
                return _anonymize_text(cand.read_text(encoding="utf-8", errors="replace"), max_chars=max_chars)
            except OSError:
                continue
    return ""


def _read_parent_statement(cfg: FleetConfig, pid: str, *, worker_raw: str = "", max_chars: int = 1100) -> str:
    root_id = _ROOT_FROM_ID_RE.sub("", pid)
    rels: list[str] = []
    m_parent = re.match(r"^(.*\.R\d+)\.H\d+", pid)
    if m_parent:
        rels.append(f"reductions/{m_parent.group(1)}.lean")
    if root_id:
        rels.append(f"statements/{root_id}.lean")
    for rel in rels:
        snip = _read_lean_snippet(cfg, rel, worker_raw=worker_raw, max_chars=max_chars)
        if snip:
            return snip
    return "(statement file not found locally)"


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
            txt = _read_lean_snippet(cfg, f"reductions/{pid}.lean", worker_raw=solver_raw, max_chars=24000)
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
    return "closed", "closed_leaves_and_subtrees", item_ids, reds, depth, []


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
    candidates: list[tuple[float, dict[str, Any]]] = []
    all_recent: list[tuple[float, dict[str, Any]]] = []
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
            if since_epoch > 0.0 and mt < since_epoch and len(all_recent) >= 30:
                break
            if since_epoch <= 0.0 and idx >= 80:
                break
            try:
                obj = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            if len(all_recent) < 30:
                all_recent.append((mt, obj))
            if mt >= since_epoch:
                candidates.append((mt, obj))

    if len(candidates) < 3:
        candidates = all_recent

    closed_roots = 0
    closed_leaves_and_subtrees = 0
    unclosed_reductions = 0
    closed_pool: list[dict[str, Any]] = []
    unclosed_pool: list[dict[str, Any]] = []
    harness_counts: dict[str, int] = {}

    for _mt, obj in candidates:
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
        else:
            unclosed_reductions += 1
            unclosed_pool.append(rec)

    window_bundles_total = closed_roots + closed_leaves_and_subtrees + unclosed_reductions
    rng.shuffle(closed_pool)
    rng.shuffle(unclosed_pool)

    # Stratified sample across closed vs unclosed (never hides a non-empty stratum)
    sampled: list[dict[str, Any]] = []
    if max_bundles > 0 and window_bundles_total > 0:
        if closed_pool and unclosed_pool:
            n_cl = round(max_bundles * (len(closed_pool) / window_bundles_total))
            if max_bundles >= 4:
                n_cl = max(2, min(max_bundles - 2, n_cl))
            else:
                n_cl = max(1, min(max_bundles - 1, n_cl))
            n_un = max_bundles - n_cl
            sampled = closed_pool[:n_cl] + unclosed_pool[:n_un]
            # Top up if one stratum was smaller than its allocation
            rem = max_bundles - len(sampled)
            if rem > 0:
                extra = closed_pool[n_cl:] + unclosed_pool[n_un:]
                sampled.extend(extra[:rem])
        else:
            sampled = (closed_pool + unclosed_pool)[:max_bundles]

    bundle_meta: dict[str, dict[str, Any]] = {}
    bundle_blocks: list[str] = []
    for idx, rec in enumerate(sampled, start=1):
        bid = f"B{idx}"
        primary_id = rec["item_ids"][0]
        bundle_meta[bid] = {
            "stratum": rec["stratum"],
            "bucket": rec["bucket"],
            "problem": primary_id,
            "depth": rec["depth"],
            "items_count": len(rec["item_ids"]),
        }
        stmt = _read_parent_statement(cfg, primary_id, worker_raw=rec["solver_raw"], max_chars=700)
        parts = [
            f"### {bid} (depth={rec['depth']}, status={'UNCLOSED_REDUCTION' if rec['stratum'] == 'unclosed' else 'CLOSED'}, files={len(rec['item_ids'])})"
        ]
        if rec["unclosed_desc"]:
            parts.append(f"Unproved hypotheses: {'; '.join(rec['unclosed_desc'])}")
        parts.append(f"Parent statement:\n```lean\n{stmt}\n```")
        if rec["reds"]:
            r_code = _read_lean_snippet(cfg, f"reductions/{rec['reds'][0]}.lean", worker_raw=rec["solver_raw"], max_chars=1200)
            if r_code:
                parts.append(f"Submitted reduction:\n```lean\n{r_code}\n```")
        proof_ids = [p for p in rec["item_ids"] if p not in rec["reds"]]
        if proof_ids:
            p_code = _read_lean_snippet(cfg, f"proofs/{proof_ids[0]}.lean", worker_raw=rec["solver_raw"], max_chars=900)
            if p_code:
                parts.append(f"Submitted proof ({len(proof_ids)} proof file(s) in bundle; showing first):\n```lean\n{p_code}\n```")
        bundle_blocks.append("\n".join(parts))

    # Rescues scan & sample
    rescue_dir = cfg.paths.claims_dir / "rescue"
    closed_rescue_dir = rescue_dir / "closed"
    open_rescues: list[tuple[float, dict[str, Any]]] = []
    rescues_created = 0
    rescues_closed = 0
    if rescue_dir.is_dir() and not is_link_or_junction(rescue_dir):
        try:
            with os.scandir(rescue_dir) as it:
                for e in it:
                    if not e.name.endswith(".json"):
                        continue
                    try:
                        obj = json.loads(Path(e.path).read_text(encoding="utf-8", errors="replace"))
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    upd = float(obj.get("updated_epoch") or obj.get("created_epoch") or e.stat(follow_symlinks=False).st_mtime)
                    open_rescues.append((upd, obj))
                    if since_epoch <= 0.0 or upd >= since_epoch:
                        rescues_created += 1
        except OSError:
            pass
    if closed_rescue_dir.is_dir() and not is_link_or_junction(closed_rescue_dir):
        try:
            with os.scandir(closed_rescue_dir) as it:
                for e in it:
                    if not e.name.endswith(".json"):
                        continue
                    try:
                        obj = json.loads(Path(e.path).read_text(encoding="utf-8", errors="replace"))
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    res_ep = float(obj.get("resolved_epoch") or obj.get("updated_epoch") or e.stat(follow_symlinks=False).st_mtime)
                    if since_epoch <= 0.0 or res_ep >= since_epoch:
                        rescues_created += 1
                        if str(obj.get("status") or "").strip().lower() == "solved":
                            rescues_closed += 1
        except OSError:
            pass

    open_rescues_total = len(open_rescues)
    open_rescues.sort(key=lambda pair: pair[0], reverse=True)
    rescue_pool = [obj for _mt, obj in open_rescues[:30]]
    rng.shuffle(rescue_pool)
    sampled_rescues = rescue_pool[: max(0, max_rescues)]

    rescue_meta: dict[str, dict[str, Any]] = {}
    rescue_blocks: list[str] = []
    for idx, obj in enumerate(sampled_rescues, start=1):
        rid = f"R{idx}"
        pid = str(obj.get("problem_id") or obj.get("problem") or "")
        depth = len(re.findall(r"\.R\d+", pid))
        helpers = int(((obj.get("analysis") or {}).get("proven_helper_count")) or 0) if isinstance(obj.get("analysis"), dict) else 0
        rescue_meta[rid] = {"problem": pid, "depth": depth, "proven_helpers": helpers}
        stmt = _read_parent_statement(cfg, pid, max_chars=700)
        notes = _anonymize_text(str(obj.get("attempted_notes") or ""), max_chars=500)
        lean_snip = ""
        lean_name = str(obj.get("lean_file") or f"{pid}.lean").strip()
        if Path(lean_name).name == lean_name:
            lp = rescue_dir / lean_name
            if lp.is_file() and not is_link_or_junction(lp):
                try:
                    lean_snip = _anonymize_text(lp.read_text(encoding="utf-8", errors="replace"), max_chars=700)
                except OSError:
                    lean_snip = ""
        rparts = [
            f"### {rid} (depth={depth}, proven_helpers={helpers})",
            f"Target statement:\n```lean\n{stmt}\n```",
        ]
        if notes:
            rparts.append(f"Notes: {notes}")
        if lean_snip:
            rparts.append(f"Saved Lean helper:\n```lean\n{lean_snip}\n```")
        rescue_blocks.append("\n".join(rparts))

    majority_harness = ""
    if harness_counts:
        majority_harness = max(harness_counts.items(), key=lambda kv: (kv[1], kv[0]))[0]

    window_mix = {
        "window_bundles_total": window_bundles_total,
        "closed_roots": closed_roots,
        "closed_leaves_and_subtrees": closed_leaves_and_subtrees,
        "unclosed_reductions": unclosed_reductions,
        "rescues_created": rescues_created,
        "rescues_closed": rescues_closed,
        "open_rescues_total": open_rescues_total,
    }

    preamble = (
        "You are an independent, blind mathematical quality critic.\n"
        "You have NO tools and NO fleet throughput, points, worker, or model metadata.\n"
        "Evaluate ONLY whether each sampled Lean submission and saved rescue makes real mathematical "
        "progress toward closing actual problems — versus lateral textbook setup, over-strong/suspect "
        "unproved hypotheses, or dead-end open-wall parking.\n\n"
        "## Raw Window Structural Mix\n"
        f"{json.dumps(window_mix, indent=2)}\n\n"
    )
    body = (
        "## Sampled Submissions\n"
        + ("\n\n".join(bundle_blocks) if bundle_blocks else "(none)")
        + "\n\n## Sampled Open Rescue Checkpoints\n"
        + ("\n\n".join(rescue_blocks) if rescue_blocks else "(none)")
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
    preamble_b = preamble.encode("utf-8")
    body_b = body.encode("utf-8")
    footer_b = footer.encode("utf-8")
    if len(preamble_b) + len(body_b) + len(footer_b) > max_bytes:
        body_budget = max(512, max_bytes - len(preamble_b) - len(footer_b) - 64)
        body = body_b[:body_budget].decode("utf-8", errors="ignore").rstrip() + "\n... [evidence body capped]"
    header = preamble + body + footer

    return {
        "prompt": header,
        "window_mix": window_mix,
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
    }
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

    cl_bad = _rate(stratum_stats["closed"]["bad"], stratum_stats["closed"]["total"])
    cl_dead = _rate(stratum_stats["closed"]["dead"], stratum_stats["closed"]["total"])
    un_bad = _rate(stratum_stats["unclosed"]["bad"], stratum_stats["unclosed"]["total"])
    un_dead = _rate(stratum_stats["unclosed"]["dead"], stratum_stats["unclosed"]["total"])

    win_closed = int(mix.get("closed_roots") or 0) + int(mix.get("closed_leaves_and_subtrees") or 0)
    win_unclosed = int(mix.get("unclosed_reductions") or 0)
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

    weighted_bad = round(bad_num / active_w, 4) if active_w > 0 else 0.0
    weighted_dead = round(dead_num / active_w, 4) if active_w > 0 else 0.0

    rescues_created = int(mix.get("rescues_created") or 0)
    rescues_closed = int(mix.get("rescues_closed") or 0)
    open_rescues_total = int(mix.get("open_rescues_total") or 0)
    rescue_noise_rate = _rate(r_noise, len(scored_rescues))

    rescue_bloat = bool(
        (rescues_created >= 20 and (rescues_closed / max(1, rescues_created)) < 0.05 and rescue_noise_rate >= 0.50)
        or (open_rescues_total >= 150 and rescue_noise_rate >= 0.60)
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
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(ev, dict) and ev.get("event") == "result" and isinstance(ev.get("result"), dict):
                unwrapped = _unwrap(ev["result"])
                if unwrapped is not None:
                    return unwrapped

    try:
        unwrapped = _unwrap(json.loads(text))
        if unwrapped is not None:
            return unwrapped
    except json.JSONDecodeError:
        pass
    m = _JSON_FENCE_RE.search(text)
    if m:
        unwrapped = _unwrap(json.loads(m.group(1)))
        if unwrapped is not None:
            return unwrapped
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        unwrapped = _unwrap(json.loads(text[start : end + 1]))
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
        obj = json.loads(vp.read_text(encoding="utf-8", errors="replace"))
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
    trig = evaluate_critic_trigger(cfg, state=eff_state, now=eff_now)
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
    """Fold a Blind Critic verdict back into the live pipeline and Rule-of-Two ledger.

    - Prunes unclaimed open rescue bundles labeled `STALE_SETUP_NOISE` (status='abandoned').
    - Annotates `DEAD_END_OR_SUSPECT_H` targets with zero-cooldown `[Blind Critic]` attempt notes
      (never hard-skipping valid math).
    - Logs `RED` pathologies and `rescue_bloat` into `systematization_ledger.jsonl` so repeats
      trigger `UNSYSTEMATIZED_REPEAT`.
    """
    from . import claims, rescue, systematize

    pruned_rescues: list[str] = []
    annotated_dead_ends: list[str] = []
    ledger_categories: list[str] = []

    for item in verdict.get("rescues") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("label") or "").strip().upper() != "STALE_SETUP_NOISE":
            continue
        pid = claims.clean_problem_id(str(item.get("problem") or ""))
        if not pid:
            continue
        try:
            bundle = rescue.get_rescue_bundle(cfg, pid)
            if not isinstance(bundle, dict):
                continue
            b_status = str(bundle.get("status") or "").strip().lower()
            if b_status in ("solved", "abandoned"):
                continue
            if b_status == "claimed" or str(bundle.get("claimed_by") or "").strip():
                continue
            if rescue.resolve_rescue_bundle(cfg, pid, status="abandoned", worker=""):
                pruned_rescues.append(pid)
        except Exception:
            continue

    for item in verdict.get("bundles") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("label") or "").strip().upper() != "DEAD_END_OR_SUSPECT_H":
            continue
        pid = claims.clean_problem_id(str(item.get("problem") or ""))
        reason = str(item.get("reason") or "").strip()
        if not pid or not reason:
            continue
        try:
            note_res = claims.add_attempt_note(
                cfg,
                pid,
                "",
                f"[Blind Critic] {reason}"[:240],
                cooldown_sec=0.0,
                breaks_at="critic_dead_end_or_suspect_h",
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

    return {
        "pruned_rescues": pruned_rescues,
        "annotated_dead_ends": annotated_dead_ends,
        "ledger_categories": ledger_categories,
    }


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
        trig = evaluate_critic_trigger(
            cfg,
            state=state,
            now=now,
            total_bundles=total_b,
            total_rescues_created=total_r,
            force=force,
        )
        if not trig["due"]:
            return {"ok": False, "reason": trig["reason"], "trigger": trig}

        since_ep = float(state.get("last_step_back_epoch") or 0.0)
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
            scored = score_critic_verdict(raw_verdict, packet)
            verdict: dict[str, Any] = {
                "ts": utc_now_iso(),
                "ts_epoch": round(now, 2),
                "trigger": trig,
                "majority_harness": packet.get("majority_harness", ""),
                "harness_counts": packet.get("harness_counts") or {},
                "runner": {
                    "harness": runner["harness"],
                    "model": runner["model"],
                    "effort": runner["effort"],
                },
                **scored,
            }

            feedback = apply_critic_feedback(cfg, verdict)
            verdict["feedback"] = feedback

            atomic_write_text(_verdict_path(cfg), json.dumps(verdict, indent=2, allow_nan=False) + "\n")
            hp = _history_path(cfg)
            if not is_link_or_junction(hp):
                with hp.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(verdict, allow_nan=False) + "\n")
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

        _clear_critic_failure(cfg)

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
                f"pruned={len(feedback['pruned_rescues'])} annotated={len(feedback['annotated_dead_ends'])}: "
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
        overseer.ack_step_back(
            cfg,
            bundles_total=total_b,
            rescues_created_total=total_r,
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
            annotated_dead_ends=len(feedback["annotated_dead_ends"]),
            ledger_categories=feedback["ledger_categories"],
        )
        return {"ok": True, "verdict": verdict}
