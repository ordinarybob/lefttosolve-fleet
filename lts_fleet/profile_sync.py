"""External lefttosolve.com profile sync and realtime local pending-points metrics.

Delineates two strictly separate sources of truth:
  - Internal (Realtime): handoff pipeline proofs (`handoff/pending`, `handoff/processing`,
    `handoff/done`) priced via cached `GET /api/problems/<id>` point values (with local
    catalog difficulty fallback) are tracked separately from verified solves returned by
    `overseer.compute_verified_solves_per_hour()` / `_collect_verified_solves()` (strictly
    accepted `site.tsv` and `sent.tsv` `proofs/*.lean` rows). Proofs graduate out of Pending
    once credited on `lefttosolve.com/a/<handle>`.
  - External (Attributed): official profile figures scraped conservatively from the public
    `https://lefttosolve.com/a/<handle>` and `?tab=proofs` pages and cached in
    `claims/profile_snapshot.json` (TTL 300s).

All disk writes are strictly guarded by `cfg.paths.claims_dir.is_dir()` so cold-start
uninitialized workspaces stay completely untouched.
"""
from __future__ import annotations

import html as html_lib
from html.parser import HTMLParser
import json
import logging
import math
import os
import re
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    is_valid_github_handle,
    normalize_worker_id,
    redact_text_secrets,
    reject_json_constant,
)
from .events import read_bus_events, read_inbox, utc_now_iso
from .harnesses.dispatch import CLI_DISPATCH_HARNESSES
from .http_util import SITE_BASE, http_get_text
from .overseer import (
    _build_halt_and_cooldown_intervals,
    _collect_verified_solves,
    _load_cached_batch_tsv,
    _overlap_seconds,
    _parse_iso_epoch,
    _read_results_cached,
    clean_problem_id,
    compute_verified_solves_per_hour,
)
from .transcript_feed import _HARNESS_LABELS

logger = logging.getLogger(__name__)

PROFILE_TTL_SEC = 300.0
POINTS_CACHE_TTL_SEC = 7.0 * 86400.0
_NEGATIVE_POINTS_404_TTL_SEC = 600.0
_NEGATIVE_POINTS_ERR_TTL_SEC = 120.0
_PROFILE_FAIL_BACKOFF_MIN_SEC = 15.0
_PROFILE_FAIL_BACKOFF_MAX_SEC = 300.0
_PROOFS_PARTIAL_BACKOFF_SEC = 30.0
_CACHE_LOCK_TIMEOUT_SEC = 5.0
_WRITE_WARN_INTERVAL_SEC = 60.0
_MAX_FUTURE_SKEW_SEC = 60.0
_MAX_PROOFS_PAGES = 30
MAX_KNOWN_CREDITED_IDS = 5000
MAX_ARCHIVED_CREDITED_IDS = 100000
MAX_POINTS_CACHE_ENTRIES = 5000
_PROFILE_OVERALL_DEADLINE_SEC = 45.0
_CREDITED_ARCHIVE_NAME = "credited_archive.json"

_REDUCTION_STEP_RE = re.compile(r"\.R\d+(?:\.H\d+)?", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_RANK_RE = re.compile(
    r"Board position(?:(?!</(?:p|div|li|tr|section|dd|span)>).){0,180}?#([\d,]+)(?:(?:(?!</(?:p|div|li|tr|section|dd)>).){0,80}?of\s+([\d,]+))?",
    re.I | re.S,
)
_POINTS_RE = re.compile(
    r"<dt[^>]*>\s*Points\s*</dt>\s*<dd[^>]*>\s*<b>\s*([\d,]+)\s*</b>",
    re.I | re.S,
)
_PROOFS_RE = re.compile(
    r"<dt[^>]*>\s*Lean proofs\s*</dt>\s*<dd[^>]*>\s*<b>\s*([\d,]+)\s*</b>",
    re.I | re.S,
)
_OPEN_SOLVED_RE = re.compile(
    r"(?:Open problems solved|Open solved)\s*(?:</span>\s*)?</dt>\s*<dd[^>]*>\s*<b>\s*([\d,]+)\s*</b>",
    re.I | re.S,
)
_PT_WAIT_BLOCK_RE = re.compile(
    r"""<p[^>]*class=["'][^"']*\bpt-wait\b[^"']*["'][^>]*>(.*?)</p>""",
    re.I | re.S,
)
_WAIT_SPAN_RE = re.compile(
    r"""<span[^>]*data-wait=["'][^"']*["'][^>]*>(.*?)</span>""",
    re.I | re.S,
)
_WORKING_NOW_RE = re.compile(
    r"Working now</span>\s*·\s*(?:<!--\s*-->)?\s*([\d,]+)",
    re.I | re.S,
)
_RECORD_AS_OF_RE = re.compile(
    r"This is the record as it was at\s+([^.<]+UTC)",
    re.I,
)
_AWARDED_PROOFS_RE = re.compile(
    r"Points awarded</span>\s*<b>\s*([\d,]+)\s*</b>",
    re.I | re.S,
)
_HELD_PROOFS_RE = re.compile(
    r"Points on hold</span>\s*<b>\s*([\d,]+)\s*</b>",
    re.I | re.S,
)
_PROBLEM_HREF_PATH_RE = re.compile(r"^/p/([^#?]+)", re.I)
_WAIT_COUNT_RE = re.compile(
    r"\b([\d,]+)\s*(?:sent|proofs?|submissions?|items?|pending|waiting|queued|checking|in\s+review|review(?:ing)?|held|on\s+hold|reductions?|steps?|checks?|left|more)\b",
    re.I,
)
_EMPTY_PROOFS_RE = re.compile(
    r"\b(?:no\s+(?:lean\s+)?proofs?\s+(?:yet|found|submitted)|nothing\s+yet|0\s+proofs?)\b",
    re.I,
)
_NEXT_TEXT_RE = re.compile(
    r"^(?:next(?:\s+page)?(?:\s*[→›»>])?|older(?:\s+proofs)?|load\s+more|more(?:\s+proofs)?|[→›»>])$",
    re.I,
)

_STATUS_REJECT_TOKENS = frozenset(
    {
        "rejected", "reject", "failed", "fail", "declined", "invalid", "disputed",
        "superseded", "duplicate", "error", "withdrawn", "cancelled", "canceled", "reverted",
    }
)
_STATUS_PENDING_TOKENS = frozenset(
    {"pending", "waiting", "wait", "verifying", "queued", "checking", "review", "submitted", "processing"}
)
_STATUS_HELD_TOKENS = frozenset({"held", "hold", "on-hold", "onhold", "step-held"})
_STATUS_CREDITED_TOKENS = frozenset({"awarded", "credited", "accepted", "verified", "paid"})
_STATUS_ATTR_NAMES = frozenset({"data-status", "data-state", "data-verdict"})
_BADGE_CLASS_HINTS = frozenset({"badge", "status", "verdict", "state", "pill", "tag", "chip"})
_VOID_HTML_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_STAGE_RANK = {"queued": 1, "uploading": 2, "sent": 3}

_CATALOG_CACHE_LOCK = threading.Lock()
_CATALOG_CACHE: dict[str, tuple[tuple[tuple[str, int, int], ...], dict[str, int]]] = {}
_FILE_JSON_CACHE_LOCK = threading.Lock()
_FILE_JSON_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, Any]]] = {}
_LOG_TAIL_CACHE_LOCK = threading.Lock()
_LOG_TAIL_CACHE: dict[str, tuple[tuple[int, int, int], list[str]]] = {}

_PROFILE_BACKOFF_LOCK = threading.Lock()
_PROFILE_BACKOFF: dict[tuple[str, str], dict[str, Any]] = {}

_WRITE_WARN_LOCK = threading.Lock()
_WRITE_WARN_LAST: dict[str, float] = {}


def _safe_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        fv = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    return fv if math.isfinite(fv) else None


def _to_int(raw: str | None) -> int | None:
    if not raw:
        return None
    cleaned = raw.replace(",", "").strip()
    if not cleaned.isdigit():
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


def _strip_tags(fragment: str) -> str:
    txt = _TAG_RE.sub(" ", fragment)
    txt = html_lib.unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


def _warn_cache_write_error(path: Path, exc: BaseException) -> None:
    """Emit a non-fatal rate-limited warning when persisting profile/points caches fails."""
    key = os.path.normcase(str(path))
    now = time.monotonic()
    with _WRITE_WARN_LOCK:
        last = _WRITE_WARN_LAST.get(key, 0.0)
        if last > 0.0 and (now - last) < _WRITE_WARN_INTERVAL_SEC:
            return
        _WRITE_WARN_LAST[key] = now
    logger.warning("Failed to persist %s: %s", path.name, exc)


def _read_json_checked(path: Path) -> tuple[str, dict[str, Any] | None]:
    """Read JSON distinguishing `'missing'` from `'error'` (unreadable/corrupt/link)."""
    if is_link_or_junction(path):
        return "error", None
    try:
        st = path.stat()
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "error", None
    if not path.is_file():
        return "error", None
    sig = (int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), int(getattr(st, "st_ino", 0) or 0))
    key = os.path.normcase(str(path))
    with _FILE_JSON_CACHE_LOCK:
        hit = _FILE_JSON_CACHE.get(key)
        if hit is not None and hit[0] == sig:
            return "ok", hit[1]
    try:
        obj = json.loads(
            path.read_text(encoding="utf-8-sig", errors="strict"),
            parse_constant=reject_json_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return "error", None
    if not isinstance(obj, dict):
        return "error", None
    with _FILE_JSON_CACHE_LOCK:
        if len(_FILE_JSON_CACHE) > 4096:
            _FILE_JSON_CACHE.clear()
        _FILE_JSON_CACHE[key] = (sig, obj)
    return "ok", obj


def _safe_read_json(path: Path) -> dict[str, Any] | None:
    status, obj = _read_json_checked(path)
    return obj if status == "ok" else None


def _profile_backoff_key(cfg: FleetConfig, handle: str = "") -> tuple[str, str]:
    eff_handle = (handle if handle != "" else (cfg.github_handle or "")).strip().lower()
    try:
        ws_root = str(cfg.paths.root.resolve())
    except OSError:
        ws_root = str(cfg.paths.root)
    return (os.path.normcase(ws_root), eff_handle)


def get_profile_backoff_until(cfg: FleetConfig, handle: str = "") -> float:
    """Return the active monotonic-safe epoch deadline for profile sync failures on this workspace/handle."""
    key = _profile_backoff_key(cfg, handle)
    with _PROFILE_BACKOFF_LOCK:
        rec = _PROFILE_BACKOFF.get(key)
        if not rec:
            return 0.0
        until = float(rec.get("backoff_until") or 0.0)
        return until if math.isfinite(until) and until > 0.0 else 0.0


def get_profile_failure_state(cfg: FleetConfig, handle: str = "") -> dict[str, Any]:
    """Return per-workspace profile failure metadata (`backoff_until`, `last_error`, `failure_count`, `in_backoff`)."""
    key = _profile_backoff_key(cfg, handle)
    now = time.time()
    with _PROFILE_BACKOFF_LOCK:
        rec = _PROFILE_BACKOFF.get(key)
        if not rec:
            return {"backoff_until": 0.0, "last_error": "", "failure_count": 0, "in_backoff": False}
        until = float(rec.get("backoff_until") or 0.0)
        return {
            "backoff_until": until,
            "last_error": str(rec.get("last_error") or ""),
            "failure_count": int(rec.get("failure_count") or 0),
            "in_backoff": until > now,
        }


def record_profile_failure(
    cfg: FleetConfig,
    error: str,
    *,
    handle: str = "",
    backoff_sec: float | None = None,
) -> float:
    """Record a profile fetch failure with monotonic backoff (never shortening an active deadline)."""
    key = _profile_backoff_key(cfg, handle)
    now = time.time()
    with _PROFILE_BACKOFF_LOCK:
        prev = _PROFILE_BACKOFF.get(key) or {}
        prev_until = float(prev.get("backoff_until") or 0.0)
        prev_count = int(prev.get("failure_count") or 0)
        new_count = prev_count + 1
        if backoff_sec is None:
            delay = min(
                _PROFILE_FAIL_BACKOFF_MAX_SEC,
                _PROFILE_FAIL_BACKOFF_MIN_SEC * (2.0 ** min(new_count - 1, 5)),
            )
        else:
            fv = _safe_finite_float(backoff_sec)
            delay = min(_PROFILE_FAIL_BACKOFF_MAX_SEC, max(1.0, fv if fv is not None else _PROFILE_FAIL_BACKOFF_MIN_SEC))
        candidate = now + delay
        eff_until = max(prev_until, candidate)
        _PROFILE_BACKOFF[key] = {
            "backoff_until": round(eff_until, 2),
            "last_error": str(error or "fetch_failed"),
            "failure_count": new_count,
        }
        return round(eff_until, 2)


def clear_profile_backoff(cfg: FleetConfig, handle: str = "") -> None:
    """Clear per-workspace profile failure backoff after a clean sync."""
    key = _profile_backoff_key(cfg, handle)
    with _PROFILE_BACKOFF_LOCK:
        _PROFILE_BACKOFF.pop(key, None)


def _is_reduction_rel_path(rel_path: str) -> bool:
    rp = (rel_path or "").replace("\\", "/").strip().lower()
    while rp.startswith("./"):
        rp = rp[2:]
    return rp.startswith("reductions/") or "/reductions/" in rp


def is_reduction_step_id(problem_id: str, rel_path: str = "") -> bool:
    """Return True if `problem_id` or `rel_path` represents a reduction step rather than a direct root proof."""
    if _is_reduction_rel_path(rel_path):
        return True
    pid = (problem_id or "").strip()
    if not pid:
        return False
    return bool(_REDUCTION_STEP_RE.search(pid))


def _classify_status_tokens(tokens: set[str]) -> str:
    if tokens & _STATUS_REJECT_TOKENS:
        return "rejected"
    if tokens & _STATUS_PENDING_TOKENS:
        return "pending"
    if tokens & _STATUS_HELD_TOKENS:
        return "held"
    if tokens & _STATUS_CREDITED_TOKENS:
        return "credited"
    return ""


def _classify_status_text(text: str) -> str:
    low = re.sub(r"\s+", " ", (text or "").strip().lower())
    if not low:
        return ""
    if any(p in low for p in ("not credited", "not awarded", "not accepted", "withdrawn", "cancelled", "canceled", "reverted")):
        return "rejected"
    if any(p in low for p in ("on hold", "points on hold", "step held", "reduction hold")):
        return "held"
    if any(p in low for p in ("no verdict", "in review", "not yet", "awaiting verdict", "processing", "submitted")):
        return "pending"
    if any(p in low for p in ("points awarded", "proof accepted", "credited")):
        return "credited"
    words = set(re.findall(r"[a-z][a-z0-9-]*", low))
    expanded = set(words)
    for w in words:
        if "-" in w:
            expanded.update(p for p in w.split("-") if p)
    return _classify_status_tokens(expanded)


def _classify_history_row(row: dict[str, Any]) -> str:
    """Classify a parsed `.history-row` as `credited`, `held`, `pending`, `rejected`, or `unknown`."""
    explicit_statuses: list[str] = list(row.get("attr_statuses") or [])
    for raw_st in explicit_statuses:
        cls = _classify_status_text(raw_st)
        if cls:
            return cls

    for badge_txt in row.get("badge_texts") or []:
        cls = _classify_status_text(badge_txt)
        if cls:
            return cls

    for cls_tok in row.get("row_classes") or []:
        parts = {cls_tok}
        if "-" in cls_tok:
            parts.update(p for p in cls_tok.split("-") if p)
        cls = _classify_status_tokens(parts)
        if cls:
            return cls

    non_link_text = " ".join(row.get("non_link_texts") or [])
    cls_text = _classify_status_text(non_link_text)
    if cls_text:
        return cls_text
    # Fail closed on unrecognized statuses so append-only credited sets are never polluted
    return "unknown"


class _ProofsHistoryParser(HTMLParser):
    """Balanced HTML parser for `?tab=proofs` `.history-row` containers and pagination links."""

    def __init__(self, *, base_url: str = "", enc_handle: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[dict[str, Any]] = []
        self.next_proofs_url: str = ""
        self._base_url: str = base_url
        self._enc_handle: str = enc_handle
        self._row_depth: int = 0
        self._cur_row: dict[str, Any] | None = None
        self._badge_depth: int = 0
        self._link_depth: int = 0
        self._active_link: dict[str, Any] | None = None

    def _append_row_attr_status(self, attrs_dict: dict[str, str]) -> None:
        if self._cur_row is None:
            return
        for k in _STATUS_ATTR_NAMES:
            val = attrs_dict.get(k)
            if val:
                self._cur_row["attr_statuses"].append(val)

    def _capture_primary_problem_link(self, href: str) -> None:
        if self._cur_row is None or self._cur_row["problem_ids"]:
            return
        parsed_href = urllib.parse.urlsplit(href)
        pm = _PROBLEM_HREF_PATH_RE.match(parsed_href.path)
        if pm:
            pid = clean_problem_id(urllib.parse.unquote(pm.group(1)))
            if pid:
                self._cur_row["problem_ids"].append(pid)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attrs_dict = {str(k).lower(): (v if v is not None else "") for k, v in attrs}
        cls_tokens = {c.lower() for c in attrs_dict.get("class", "").split() if c}

        if t == "div":
            if self._row_depth == 0:
                if "history-row" in cls_tokens:
                    self._row_depth = 1
                    self._cur_row = {
                        "problem_ids": [],
                        "attr_statuses": [],
                        "badge_texts": [],
                        "non_link_texts": [],
                        "row_classes": set(cls_tokens),
                    }
                    self._append_row_attr_status(attrs_dict)
            else:
                self._row_depth += 1
                self._append_row_attr_status(attrs_dict)
                if self._cur_row is not None:
                    self._cur_row["row_classes"].update(cls_tokens)
                if self._badge_depth > 0 or (cls_tokens & _BADGE_CLASS_HINTS):
                    self._badge_depth += 1
            return

        if self._row_depth > 0 and self._cur_row is not None:
            self._append_row_attr_status(attrs_dict)
            if t not in _VOID_HTML_TAGS and (self._badge_depth > 0 or (cls_tokens & _BADGE_CLASS_HINTS)):
                self._badge_depth += 1

        if t == "a":
            href = attrs_dict.get("href", "").strip()
            self._active_link = {
                "href": href,
                "rel": attrs_dict.get("rel", "").lower(),
                "aria_label": attrs_dict.get("aria-label", "").strip(),
                "texts": [],
            }
            if self._row_depth > 0 and self._cur_row is not None:
                self._link_depth += 1
                if href:
                    self._capture_primary_problem_link(href)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attrs_dict = {str(k).lower(): (v if v is not None else "") for k, v in attrs}
        if self._row_depth > 0 and self._cur_row is not None:
            self._append_row_attr_status(attrs_dict)
            if t == "a":
                href = attrs_dict.get("href", "").strip()
                if href:
                    self._capture_primary_problem_link(href)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "a":
            if self._active_link is not None:
                self._maybe_capture_next_link(self._active_link)
                self._active_link = None
            if self._row_depth > 0 and self._link_depth > 0:
                self._link_depth -= 1

        if self._row_depth > 0 and self._badge_depth > 0 and t not in _VOID_HTML_TAGS:
            self._badge_depth -= 1

        if t == "div" and self._row_depth > 0:
            self._row_depth -= 1
            if self._row_depth == 0 and self._cur_row is not None:
                self.rows.append(self._cur_row)
                self._cur_row = None
                self._badge_depth = 0
                self._link_depth = 0

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._active_link is not None:
            self._active_link["texts"].append(data)
        if self._row_depth > 0 and self._cur_row is not None:
            txt = data.strip()
            if not txt:
                return
            if self._badge_depth > 0:
                self._cur_row["badge_texts"].append(txt)
            if self._link_depth == 0:
                self._cur_row["non_link_texts"].append(txt)

    def _maybe_capture_next_link(self, link: dict[str, Any]) -> None:
        if self.next_proofs_url:
            return
        href = str(link.get("href") or "").strip()
        if not href:
            return
        rel_tokens = set(str(link.get("rel") or "").split())
        txt = re.sub(r"\s+", " ", "".join(link.get("texts") or []).strip())
        aria = str(link.get("aria_label") or "").lower()
        is_next = (
            "next" in rel_tokens
            or "next" in aria
            or bool(_NEXT_TEXT_RE.match(txt))
        )
        if not is_next:
            return
        parsed = urllib.parse.urlsplit(href)
        qs = urllib.parse.parse_qs(parsed.query)
        if qs.get("tab") and qs["tab"][0].lower() != "proofs":
            return
        if self._base_url and self._enc_handle:
            validated = _validate_proofs_page_url(self._base_url, href, self._enc_handle)
            if not validated:
                return
            self.next_proofs_url = validated
            return
        self.next_proofs_url = href


def _validate_proofs_page_url(base_url: str, candidate_href: str, enc_handle: str) -> str:
    """Resolve and validate a pagination link so it stays strictly on SITE_BASE `/a/<handle>?tab=proofs`."""
    raw = (candidate_href or "").strip()
    if not raw:
        return ""
    resolved = urllib.parse.urljoin(base_url, raw)
    site_parts = urllib.parse.urlsplit(SITE_BASE)
    cand_parts = urllib.parse.urlsplit(resolved)
    if cand_parts.scheme.lower() != site_parts.scheme.lower():
        return ""
    if cand_parts.netloc.lower() != site_parts.netloc.lower():
        return ""
    if cand_parts.path.rstrip("/").lower() != f"/a/{enc_handle}".lower():
        return ""
    qs = urllib.parse.parse_qs(cand_parts.query, keep_blank_values=False)
    tabs = [t.lower() for t in qs.get("tab", [])]
    if "proofs" not in tabs:
        return ""
    clean = urllib.parse.urlunsplit((cand_parts.scheme, cand_parts.netloc, cand_parts.path, cand_parts.query, ""))
    return clean


def parse_proofs_html(
    proofs_html: str,
    *,
    base_url: str = "",
    enc_handle: str = "",
) -> dict[str, Any]:
    """Parse `?tab=proofs` HTML independently without re-parsing the main profile page."""
    if not (proofs_html or "").strip():
        return {
            "points_awarded_proofs": None,
            "points_on_hold_proofs": None,
            "credited_problem_ids": [],
            "held_problem_ids": [],
            "next_proofs_url": "",
            "row_count": 0,
            "has_empty_marker": False,
            "proofs_parse_error": "",
        }
    points_awarded_proofs: int | None = None
    points_on_hold_proofs: int | None = None
    aw_m = _AWARDED_PROOFS_RE.search(proofs_html)
    if aw_m:
        points_awarded_proofs = _to_int(aw_m.group(1))
    hd_m = _HELD_PROOFS_RE.search(proofs_html)
    if hd_m:
        points_on_hold_proofs = _to_int(hd_m.group(1))
    parser = _ProofsHistoryParser(base_url=base_url, enc_handle=enc_handle)
    parse_err = ""
    try:
        parser.feed(proofs_html)
        parser.close()
    except Exception as exc:
        parse_err = f"proofs_parse_error: {type(exc).__name__}"
    credited_problem_ids: list[str] = []
    held_problem_ids: list[str] = []
    seen_credited: set[str] = set()
    seen_held: set[str] = set()
    for row in parser.rows:
        row_pids = row.get("problem_ids") or []
        if not row_pids:
            continue
        status = _classify_history_row(row)
        if status in ("rejected", "pending", "unknown"):
            continue
        if status == "held":
            for pid in row_pids:
                if pid and pid not in seen_held and pid not in seen_credited:
                    seen_held.add(pid)
                    held_problem_ids.append(pid)
        else:
            for pid in row_pids:
                if pid and pid not in seen_credited:
                    seen_credited.add(pid)
                    credited_problem_ids.append(pid)
    has_empty = bool(_EMPTY_PROOFS_RE.search(proofs_html))
    return {
        "points_awarded_proofs": points_awarded_proofs,
        "points_on_hold_proofs": points_on_hold_proofs,
        "credited_problem_ids": credited_problem_ids,
        "held_problem_ids": held_problem_ids,
        "next_proofs_url": parser.next_proofs_url,
        "row_count": len(parser.rows),
        "has_empty_marker": has_empty,
        "proofs_parse_error": parse_err,
    }


def parse_profile_html(
    profile_html: str,
    proofs_html: str = "",
    *,
    proofs_base_url: str = "",
    enc_handle: str = "",
) -> dict[str, Any]:
    """Parse public `lefttosolve.com/a/<handle>` (and optional `?tab=proofs`) HTML into structured figures."""
    p_html = profile_html or ""
    if not p_html.strip():
        return {"parse_ok": False, "error": "empty_html"}

    rank_m = _RANK_RE.search(p_html)
    rank = _to_int(rank_m.group(1)) if rank_m else None
    rank_of = _to_int(rank_m.group(2)) if (rank_m and rank_m.group(2)) else None

    pts_m = _POINTS_RE.search(p_html)
    earned_points = _to_int(pts_m.group(1)) if pts_m else None

    proofs_m = _PROOFS_RE.search(p_html)
    credited_proofs = _to_int(proofs_m.group(1)) if proofs_m else None

    open_m = _OPEN_SOLVED_RE.search(p_html)
    open_solved = _to_int(open_m.group(1)) if open_m else None

    if earned_points is None and credited_proofs is None:
        return {"parse_ok": False, "error": "profile_figures_not_found"}

    waiting_count: int | None = None
    waiting_parse_ok = False
    waiting_detail = ""
    wait_block_m = _PT_WAIT_BLOCK_RE.search(p_html)
    if wait_block_m:
        wb = wait_block_m.group(1)
        spans = [_strip_tags(s) for s in _WAIT_SPAN_RE.findall(wb)]
        spans = [s for s in spans if s]
        if spans:
            total = 0
            saw_num = False
            for sp in spans:
                nm = _WAIT_COUNT_RE.search(sp)
                if nm:
                    val = _to_int(nm.group(1))
                    if val is not None:
                        total += val
                        saw_num = True
            if saw_num:
                waiting_count = total
                waiting_parse_ok = True
            elif any(tok in " ".join(spans).lower() for tok in ("none", "nothing waiting", "no waiting")):
                waiting_count = 0
                waiting_parse_ok = True
            else:
                waiting_count = None
                waiting_parse_ok = False
            waiting_detail = " · ".join(spans)
        else:
            plain_wb = _strip_tags(wb).lower()
            nm = _WAIT_COUNT_RE.search(plain_wb)
            if nm:
                val = _to_int(nm.group(1))
                if val is not None:
                    waiting_count = val
                    waiting_parse_ok = True
            elif not plain_wb or any(tok in plain_wb for tok in ("none", "nothing waiting", "no waiting")):
                waiting_count = 0
                waiting_parse_ok = True
            else:
                waiting_count = None
                waiting_parse_ok = False
    else:
        # Missing waiting block cannot be distinguished from markup drift
        waiting_count = None
        waiting_parse_ok = False

    work_m = _WORKING_NOW_RE.search(p_html)
    desk_leases = _to_int(work_m.group(1)) if work_m else None

    as_of_m = _RECORD_AS_OF_RE.search(p_html)
    record_as_of = _strip_tags(as_of_m.group(1)) if as_of_m else ""

    pr = parse_proofs_html(proofs_html, base_url=proofs_base_url, enc_handle=enc_handle)
    proofs_parse_err = str(pr.get("proofs_parse_error") or "")
    if (
        proofs_html
        and not proofs_parse_err
        and credited_proofs is not None
        and credited_proofs > 0
        and pr["points_awarded_proofs"] is None
        and pr["points_on_hold_proofs"] is None
        and pr["row_count"] == 0
        and not pr["has_empty_marker"]
    ):
        proofs_parse_err = "proofs_parse_failed"

    return {
        "parse_ok": True,
        "rank": rank,
        "rank_of": rank_of,
        "earned_points": earned_points,
        "credited_proofs": credited_proofs,
        "open_solved": open_solved,
        "waiting_count": waiting_count,
        "waiting_parse_ok": waiting_parse_ok,
        "waiting_detail": waiting_detail,
        "desk_leases": desk_leases,
        "record_as_of": record_as_of,
        "points_awarded_proofs": pr["points_awarded_proofs"],
        "points_on_hold_proofs": pr["points_on_hold_proofs"],
        "credited_problem_ids": pr["credited_problem_ids"],
        "held_problem_ids": pr["held_problem_ids"],
        "next_proofs_url": pr["next_proofs_url"],
        "proofs_parse_error": proofs_parse_err,
    }


def _empty_profile(handle: str, status: str, *, error: str = "") -> dict[str, Any]:
    h = (handle or "").strip()
    return {
        "status": status,
        "handle": h,
        "profile_url": f"{SITE_BASE}/a/{urllib.parse.quote(h, safe='')}" if h else "",
        "rank": None,
        "rank_of": None,
        "earned_points": None,
        "credited_proofs": None,
        "open_solved": None,
        "waiting_count": None,
        "waiting_parse_ok": False,
        "waiting_detail": "",
        "desk_leases": None,
        "record_as_of": "",
        "points_awarded_proofs": None,
        "points_on_hold_proofs": None,
        "known_credited_ids": [],
        "known_held_ids": [],
        "archived_credited_count": 0,
        "fetched_at": "",
        "fetched_epoch": 0.0,
        "age_sec": None,
        "stale": status == "stale",
        "refreshing": False,
        "error": error,
        "proofs_error": "",
    }


def _credited_archive_path(cfg: FleetConfig) -> Path:
    return cfg.paths.claims_dir / _CREDITED_ARCHIVE_NAME


def _load_credited_archive_ids(cfg: FleetConfig, handle: str) -> set[str]:
    h_low = (handle or "").strip().lower()
    if not h_low:
        return set()
    obj = _safe_read_json(_credited_archive_path(cfg))
    if not obj:
        return set()
    if str(obj.get("handle") or "").strip().lower() != h_low:
        return set()
    raw_ids = obj.get("ids")
    if not isinstance(raw_ids, list):
        return set()
    out: set[str] = set()
    for item in raw_ids:
        if isinstance(item, str) and item:
            cp = clean_problem_id(item)
            if cp:
                out.add(cp)
    return out


def _persist_credited_archive_locked(cfg: FleetConfig, handle: str, overflow_ids: list[str]) -> int:
    """Merge overflow credited IDs (>5,000) into `claims/credited_archive.json` under an OS lock."""
    if not overflow_ids or not cfg.paths.claims_dir.is_dir():
        return 0
    arch_path = _credited_archive_path(cfg)
    if is_link_or_junction(arch_path):
        return 0
    lock_path = arch_path.with_name(arch_path.name + ".lock")
    try:
        with file_lock(lock_path, timeout_sec=_CACHE_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                _warn_cache_write_error(arch_path, TimeoutError("Timed out acquiring credited archive lock"))
                return 0
            st_arch, existing_obj = _read_json_checked(arch_path)
            if st_arch == "error":
                _warn_cache_write_error(arch_path, ValueError("Existing credited archive unreadable or corrupt"))
                return 0
            existing_ids: list[str] = []
            if existing_obj and str(existing_obj.get("handle") or "").strip().lower() == handle.lower():
                raw_old = existing_obj.get("ids")
                if isinstance(raw_old, list):
                    existing_ids = [x for x in raw_old if isinstance(x, str) and x]
            merged: list[str] = []
            seen: set[str] = set()
            for pid in (*overflow_ids, *existing_ids):
                cp = clean_problem_id(pid)
                if cp and cp not in seen:
                    seen.add(cp)
                    merged.append(cp)
                    if len(merged) >= MAX_ARCHIVED_CREDITED_IDS:
                        break
            atomic_write_text(
                arch_path,
                json.dumps(
                    {"handle": handle, "ids": merged, "updated_at": utc_now_iso()},
                    separators=(",", ":"),
                    allow_nan=False,
                )
                + "\n",
            )
            return len(merged)
    except (OSError, ValueError, TypeError) as exc:
        _warn_cache_write_error(arch_path, exc)
        return 0


def load_cached_profile(cfg: FleetConfig) -> dict[str, Any] | None:
    """Read cached external profile snapshot if present and matching the configured GitHub handle."""
    handle = (cfg.github_handle or "").strip()
    if not handle:
        return None
    obj = _safe_read_json(cfg.paths.profile_snapshot_file)
    if not obj:
        return None
    if str(obj.get("handle") or "").strip().lower() != handle.lower():
        return None
    if obj.get("earned_points") is None and obj.get("credited_proofs") is None:
        return None
    now = time.time()
    raw_ep = obj.get("fetched_epoch")
    fetched_ep = _safe_finite_float(raw_ep)
    if fetched_ep is None or fetched_ep <= 0.0 or fetched_ep > now + _MAX_FUTURE_SKEW_SEC:
        age: float | None = None
        is_stale = True
    else:
        age = round(max(0.0, now - fetched_ep), 1)
        is_stale = age > PROFILE_TTL_SEC

    proofs_err = str(obj.get("proofs_error") or "").strip()
    if proofs_err:
        is_stale = True

    out = dict(obj)
    out["handle"] = handle
    out["profile_url"] = f"{SITE_BASE}/a/{urllib.parse.quote(handle, safe='')}"
    out["age_sec"] = age
    out["stale"] = is_stale
    out["status"] = "stale" if is_stale else "ok"
    out["refreshing"] = False
    out["proofs_error"] = proofs_err
    out.setdefault("error", proofs_err)
    known = out.get("known_credited_ids")
    out["known_credited_ids"] = [str(x) for x in known if isinstance(x, str) and x] if isinstance(known, list) else []
    held = out.get("known_held_ids")
    out["known_held_ids"] = [str(x) for x in held if isinstance(x, str) and x] if isinstance(held, list) else []
    if "waiting_parse_ok" not in out:
        out["waiting_parse_ok"] = out.get("waiting_count") is not None
    return out


_OPEN_REJECTION_PERMANENT_RE = re.compile(
    r"(?i)(?:already\s+on\s+main|already\s+proved|already\s+merged|on_main)"
)


def _sync_open_rejections_to_raced_cache(
    cfg: FleetConfig,
    handle: str,
    *,
    timeout: int = 8,
    respect_backoff: bool = True,
    max_pages: int = 3,
) -> dict[str, Any]:
    """Best-effort sync of public `/api/pending?handle=<h>&view=open-rejections` into `raced_cache.jsonl`."""
    from .claims import add_raced_cache

    enc_h = urllib.parse.quote(handle, safe="")
    next_url = f"{SITE_BASE}/api/pending?handle={enc_h}&view=open-rejections"
    visited: set[str] = set()
    synced = 0
    err_str = ""
    site_parts = urllib.parse.urlsplit(SITE_BASE)

    for _ in range(max(1, int(max_pages))):
        if not next_url or next_url in visited:
            break
        visited.add(next_url)
        code, body = http_get_text(next_url, timeout=timeout, cfg=cfg, respect_backoff=respect_backoff)
        if code != 200 or not body:
            err_str = f"open_rejections_http_{code}" if code else "open_rejections_network_error"
            break
        try:
            data = json.loads(body)
        except ValueError:
            err_str = "open_rejections_invalid_json"
            break
        if not isinstance(data, dict):
            break
        subs = data.get("submissions")
        if isinstance(subs, list):
            for item in subs:
                if not isinstance(item, dict):
                    continue
                st = str(item.get("state") or "rejected").strip().lower()
                if st and st != "rejected":
                    continue
                reason = str(item.get("reason") or "").strip()
                if not reason or not _OPEN_REJECTION_PERMANENT_RE.search(reason):
                    continue
                pid = clean_problem_id(str(item.get("id") or ""))
                if not pid:
                    continue
                try:
                    add_raced_cache(cfg, pid, f"site open-rejection: {reason[:120]}", permanent=True)
                    synced += 1
                except Exception:
                    continue
        raw_next = data.get("next")
        if isinstance(raw_next, str) and raw_next.strip():
            cand = urllib.parse.urljoin(SITE_BASE, raw_next.strip())
            cp = urllib.parse.urlsplit(cand)
            if cp.scheme == site_parts.scheme and cp.netloc == site_parts.netloc and cp.path == "/api/pending":
                next_url = cand
            else:
                next_url = ""
        else:
            next_url = ""
    return {"synced": synced, "error": err_str}


def fetch_external_profile(
    cfg: FleetConfig,
    *,
    timeout: int = 8,
    respect_backoff: bool = True,
) -> dict[str, Any]:
    """Fetch public `lefttosolve.com/a/<handle>` profile and merge credited IDs into cache."""
    handle = (cfg.github_handle or "").strip()
    if not is_valid_github_handle(handle):
        return _empty_profile("", "unconfigured")

    cached = load_cached_profile(cfg)
    if respect_backoff:
        fail_st = get_profile_failure_state(cfg, handle)
        if fail_st["in_backoff"]:
            err = fail_st["last_error"] or "backoff_active"
            if cached is not None:
                out = dict(cached)
                out["status"] = "stale"
                out["stale"] = True
                out["error"] = err
                return out
            return _empty_profile(handle, "error", error=err)

    enc_h = urllib.parse.quote(handle, safe="")
    profile_url = f"{SITE_BASE}/a/{enc_h}"
    proofs_url = f"{SITE_BASE}/a/{enc_h}?tab=proofs"
    deadline = time.monotonic() + _PROFILE_OVERALL_DEADLINE_SEC

    code, prof_html = http_get_text(profile_url, timeout=timeout, cfg=cfg, respect_backoff=respect_backoff)
    if code != 200 or not prof_html:
        err = f"http_{code}" if code else "network_error"
        record_profile_failure(cfg, err, handle=handle)
        if cached is not None:
            out = dict(cached)
            out["status"] = "stale"
            out["stale"] = True
            out["error"] = err
            return out
        return _empty_profile(handle, "error", error=err)

    proofs_error = ""
    all_credited_ids: list[str] = []
    all_held_ids: list[str] = []
    seen_page_ids: set[str] = set()
    seen_held_ids: set[str] = set()
    points_awarded_proofs: int | None = None
    points_on_hold_proofs: int | None = None

    rem_t = max(1, int(min(timeout, deadline - time.monotonic())))
    p_code, p_body = http_get_text(proofs_url, timeout=rem_t, cfg=cfg, respect_backoff=respect_backoff)
    first_proofs_html = ""
    if p_code != 200 or not p_body:
        proofs_error = f"proofs_http_{p_code}" if p_code else "proofs_network_error"
    else:
        first_proofs_html = p_body

    parsed = parse_profile_html(
        prof_html,
        first_proofs_html,
        proofs_base_url=proofs_url,
        enc_handle=enc_h,
    )
    if not parsed.get("parse_ok"):
        err = str(parsed.get("error") or "parse_failed")
        record_profile_failure(cfg, err, handle=handle)
        if cached is not None:
            out = dict(cached)
            out["status"] = "stale"
            out["stale"] = True
            out["error"] = err
            return out
        return _empty_profile(handle, "error", error=err)

    if not proofs_error and parsed.get("proofs_parse_error"):
        proofs_error = str(parsed["proofs_parse_error"])

    points_awarded_proofs = parsed.get("points_awarded_proofs")
    points_on_hold_proofs = parsed.get("points_on_hold_proofs")
    for pid in parsed.get("credited_problem_ids", []):
        if isinstance(pid, str) and pid and pid not in seen_page_ids:
            seen_page_ids.add(pid)
            all_credited_ids.append(pid)
    for hpid in parsed.get("held_problem_ids", []):
        if isinstance(hpid, str) and hpid and hpid not in seen_held_ids and hpid not in seen_page_ids:
            seen_held_ids.add(hpid)
            all_held_ids.append(hpid)

    if first_proofs_html and not proofs_error and p_code != 0:
        visited_urls = {proofs_url}
        next_href = str(parsed.get("next_proofs_url") or "")
        page_idx = 2
        while next_href and page_idx <= _MAX_PROOFS_PAGES:
            if time.monotonic() >= deadline:
                proofs_error = f"proofs_page_{page_idx}_deadline_exceeded"
                break
            next_url = _validate_proofs_page_url(proofs_url, next_href, enc_h)
            if not next_url or next_url in visited_urls:
                break
            visited_urls.add(next_url)
            pg_timeout = max(1, int(min(timeout, deadline - time.monotonic())))
            pg_code, pg_body = http_get_text(next_url, timeout=pg_timeout, cfg=cfg, respect_backoff=respect_backoff)
            if pg_code != 200 or not pg_body:
                proofs_error = f"proofs_page_{page_idx}_http_{pg_code}" if pg_code else f"proofs_page_{page_idx}_network_error"
                break
            pg_parsed = parse_proofs_html(pg_body, base_url=proofs_url, enc_handle=enc_h)
            if pg_parsed.get("proofs_parse_error"):
                proofs_error = str(pg_parsed["proofs_parse_error"])
                break
            for pid in pg_parsed.get("credited_problem_ids", []):
                if isinstance(pid, str) and pid and pid not in seen_page_ids:
                    seen_page_ids.add(pid)
                    all_credited_ids.append(pid)
            for hpid in pg_parsed.get("held_problem_ids", []):
                if isinstance(hpid, str) and hpid and hpid not in seen_held_ids and hpid not in seen_page_ids:
                    seen_held_ids.add(hpid)
                    all_held_ids.append(hpid)
            next_href = str(pg_parsed.get("next_proofs_url") or "")
            page_idx += 1

    now = time.time()
    prev_ids = list(cached.get("known_credited_ids") or []) if cached else []
    merged_all: list[str] = []
    seen: set[str] = set()
    for pid in (*all_credited_ids, *prev_ids):
        if isinstance(pid, str) and pid and pid not in seen:
            seen.add(pid)
            merged_all.append(pid)

    prev_held = list(cached.get("known_held_ids") or []) if cached else []
    merged_held: list[str] = []
    seen_h: set[str] = set()
    for hpid in (*all_held_ids, *prev_held):
        if isinstance(hpid, str) and hpid and hpid not in seen_h and hpid not in seen:
            seen_h.add(hpid)
            merged_held.append(hpid)
            if len(merged_held) >= MAX_KNOWN_CREDITED_IDS:
                break

    overflow_ids = merged_all[MAX_KNOWN_CREDITED_IDS:]

    is_partial_error = bool(proofs_error)
    if is_partial_error:
        record_profile_failure(cfg, proofs_error, handle=handle, backoff_sec=_PROOFS_PARTIAL_BACKOFF_SEC)
    else:
        clear_profile_backoff(cfg, handle)

    open_rejections_synced = 0
    if cfg.paths.claims_dir.is_dir() and time.monotonic() < deadline - 2.0:
        try:
            rej_t = max(1, int(min(timeout, deadline - time.monotonic())))
            rej_res = _sync_open_rejections_to_raced_cache(
                cfg, handle, timeout=rej_t, respect_backoff=respect_backoff
            )
            open_rejections_synced = int(rej_res.get("synced") or 0)
        except Exception:
            open_rejections_synced = 0

    snapshot: dict[str, Any] = {
        "status": "stale" if is_partial_error else "ok",
        "handle": handle,
        "profile_url": profile_url,
        "rank": parsed.get("rank"),
        "rank_of": parsed.get("rank_of"),
        "earned_points": parsed.get("earned_points"),
        "credited_proofs": parsed.get("credited_proofs"),
        "open_solved": parsed.get("open_solved"),
        "waiting_count": parsed.get("waiting_count"),
        "waiting_parse_ok": bool(parsed.get("waiting_parse_ok")),
        "waiting_detail": parsed.get("waiting_detail") or "",
        "desk_leases": parsed.get("desk_leases"),
        "record_as_of": parsed.get("record_as_of") or "",
        "points_awarded_proofs": (
            points_awarded_proofs
            if points_awarded_proofs is not None
            else (cached.get("points_awarded_proofs") if cached else None)
        ),
        "points_on_hold_proofs": (
            points_on_hold_proofs
            if points_on_hold_proofs is not None
            else (cached.get("points_on_hold_proofs") if cached else None)
        ),
        "known_credited_ids": merged_all,
        "known_held_ids": merged_held,
        "archived_credited_count": int(cached.get("archived_credited_count") or 0) if cached else 0,
        "open_rejections_synced": open_rejections_synced,
        "fetched_at": utc_now_iso(),
        "fetched_epoch": round(now, 2),
        "age_sec": 0.0,
        "stale": is_partial_error,
        "refreshing": False,
        "error": proofs_error,
        "proofs_error": proofs_error,
    }

    if cfg.paths.claims_dir.is_dir() and not is_link_or_junction(cfg.paths.profile_snapshot_file):
        snap_path = cfg.paths.profile_snapshot_file
        lock_path = snap_path.with_name(snap_path.name + ".lock")
        try:
            with file_lock(lock_path, timeout_sec=_CACHE_LOCK_TIMEOUT_SEC) as have_lock:
                if not have_lock:
                    _warn_cache_write_error(snap_path, TimeoutError("Timed out acquiring profile snapshot lock"))
                else:
                    disk_obj = _safe_read_json(snap_path)
                    disk_same = bool(
                        disk_obj and str(disk_obj.get("handle") or "").strip().lower() == handle.lower()
                    )
                    re_merged = list(merged_all)
                    if disk_same and disk_obj is not None:
                        disk_ids = disk_obj.get("known_credited_ids")
                        extra_disk = [x for x in disk_ids if isinstance(x, str) and x] if isinstance(disk_ids, list) else []
                        if extra_disk:
                            re_merged = []
                            re_seen: set[str] = set()
                            for pid in (*merged_all, *extra_disk):
                                if pid not in re_seen:
                                    re_seen.add(pid)
                                    re_merged.append(pid)
                            overflow_ids = re_merged[MAX_KNOWN_CREDITED_IDS:]
                        disk_held = disk_obj.get("known_held_ids")
                        if isinstance(disk_held, list) and disk_held:
                            re_seen_c = set(re_merged)
                            re_held: list[str] = []
                            re_seen_h: set[str] = set()
                            for hpid in (*merged_held, *(x for x in disk_held if isinstance(x, str) and x)):
                                if hpid not in re_seen_h and hpid not in re_seen_c:
                                    re_seen_h.add(hpid)
                                    re_held.append(hpid)
                                    if len(re_held) >= MAX_KNOWN_CREDITED_IDS:
                                        break
                            snapshot["known_held_ids"] = re_held

                        disk_ep = _safe_finite_float(disk_obj.get("fetched_epoch"))
                        disk_fresh = (
                            disk_ep is not None
                            and 0.0 < disk_ep <= now + _MAX_FUTURE_SKEW_SEC
                            and disk_ep > float(snapshot["fetched_epoch"])
                        )
                        if disk_fresh:
                            # Keep newer snapshot figures while retaining merged credited/held IDs
                            newer = dict(disk_obj)
                            newer["known_held_ids"] = snapshot["known_held_ids"]
                            if overflow_ids:
                                arch_n = _persist_credited_archive_locked(cfg, handle, overflow_ids)
                                if arch_n:
                                    newer["known_credited_ids"] = re_merged[:MAX_KNOWN_CREDITED_IDS]
                                    newer["archived_credited_count"] = arch_n
                                else:
                                    logger.warning("Retaining full known_credited_ids (%d) because archive write failed.", len(re_merged))
                                    newer["known_credited_ids"] = re_merged
                            else:
                                newer["known_credited_ids"] = re_merged
                            atomic_write_text(
                                snap_path,
                                json.dumps(newer, indent=2, allow_nan=False) + "\n",
                            )
                            return load_cached_profile(cfg) or newer

                        snapshot["archived_credited_count"] = max(
                            int(snapshot.get("archived_credited_count") or 0),
                            int(disk_obj.get("archived_credited_count") or 0),
                        )

                    if overflow_ids:
                        arch_n = _persist_credited_archive_locked(cfg, handle, overflow_ids)
                        if arch_n:
                            snapshot["known_credited_ids"] = re_merged[:MAX_KNOWN_CREDITED_IDS]
                            snapshot["archived_credited_count"] = arch_n
                        else:
                            logger.warning("Retaining full known_credited_ids (%d) because archive write failed.", len(re_merged))
                            snapshot["known_credited_ids"] = re_merged
                    else:
                        snapshot["known_credited_ids"] = re_merged

                    atomic_write_text(
                        snap_path,
                        json.dumps(snapshot, indent=2, allow_nan=False) + "\n",
                    )
        except (OSError, ValueError, TypeError) as exc:
            _warn_cache_write_error(snap_path, exc)
    elif overflow_ids:
        logger.warning("claims_dir unavailable; retaining unarchived known_credited_ids (%d).", len(merged_all))
    return snapshot


def _load_local_catalog_difficulty(cfg: FleetConfig) -> dict[str, int]:
    """Read local `open-math-agents/data/{catalog,cs_lean,extra}.json` difficulty values with per-file stat cache."""
    data_dir = cfg.paths.oma_root / "data"
    if not data_dir.is_dir():
        return {}
    try:
        cache_key = os.path.normcase(str(data_dir.resolve()))
    except OSError:
        cache_key = os.path.normcase(str(data_dir))
    sig_parts: list[tuple[str, int, int]] = []
    files: list[Path] = []
    for name in ("catalog.json", "cs_lean.json", "extra.json"):
        fp = data_dir / name
        if fp.is_file() and not is_link_or_junction(fp):
            try:
                st = fp.stat()
                sig_parts.append((name, int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), int(st.st_size)))
                files.append(fp)
            except OSError:
                continue
    if not files:
        return {}
    sig = tuple(sig_parts)
    with _CATALOG_CACHE_LOCK:
        cached = _CATALOG_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1]

    out: dict[str, int] = {}
    for fp in files:
        try:
            obj = json.loads(
                fp.read_text(encoding="utf-8", errors="replace"),
                parse_constant=reject_json_constant,
            )
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            continue
        rows = obj.get("problems") if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            pid = clean_problem_id(str(row.get("id") or ""))
            diff = _safe_finite_float(row.get("difficulty"))
            if pid and diff is not None:
                out[pid] = max(1, int(round(diff)))

    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE[cache_key] = (sig, out)
    return out


def _base_root_id(problem_id: str) -> str:
    m = _REDUCTION_STEP_RE.search(problem_id or "")
    return problem_id[: m.start()] if m else (problem_id or "")


def estimate_points_from_difficulty(difficulty: int | None, *, is_step: bool) -> int:
    """Return a conservative deterministic fallback estimate when `/api/problems/<id>` is not yet cached."""
    diff = difficulty if (difficulty is not None and difficulty > 0) else 30
    if is_step:
        return max(1, int(round(diff * 0.25)))
    return max(1, int(round(diff * 0.8)))


def _extract_points_entries(raw_cache: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not isinstance(raw_cache, dict):
        return {}
    entries = raw_cache.get("problems") if isinstance(raw_cache.get("problems"), dict) else raw_cache
    if not isinstance(entries, dict):
        return {}
    return {str(k): dict(v) for k, v in entries.items() if isinstance(k, str) and isinstance(v, dict)}


def _merge_write_points_cache(cache_path: Path, updates: dict[str, dict[str, Any]]) -> None:
    if not updates or is_link_or_junction(cache_path):
        return
    lock_path = cache_path.with_name(cache_path.name + ".lock")
    try:
        with file_lock(lock_path, timeout_sec=_CACHE_LOCK_TIMEOUT_SEC) as have_lock:
            if not have_lock:
                _warn_cache_write_error(cache_path, TimeoutError("Timed out acquiring points cache lock"))
                return
            st_pts, existing_raw = _read_json_checked(cache_path)
            if st_pts == "error":
                _warn_cache_write_error(cache_path, ValueError("Existing points cache unreadable or corrupt"))
                return
            merged = _extract_points_entries(existing_raw)
            now = time.time()
            for pid, new_rec in updates.items():
                old_rec = merged.get(pid)
                if old_rec is None:
                    merged[pid] = dict(new_rec)
                    continue
                new_ts = _safe_finite_float(new_rec.get("ts_epoch")) or 0.0
                old_ts = _safe_finite_float(old_rec.get("ts_epoch")) or 0.0
                if new_rec.get("source") == "api":
                    if old_rec.get("source") != "api" or new_ts >= old_ts:
                        merged[pid] = dict(new_rec)
                elif old_rec.get("source") == "api":
                    # Preserve prior API price while applying newer retry_after marker
                    keep = dict(old_rec)
                    ra = _safe_finite_float(new_rec.get("retry_after_epoch"))
                    old_ra = _safe_finite_float(old_rec.get("retry_after_epoch")) or 0.0
                    if ra is not None and ra > old_ra:
                        keep["retry_after_epoch"] = ra
                    merged[pid] = keep
                elif new_ts >= old_ts:
                    merged[pid] = dict(new_rec)
            # Prune expired negative `"miss"` markers and enforce bounded cache size
            for k in list(merged.keys()):
                rec = merged[k]
                if rec.get("source") == "miss":
                    ra = _safe_finite_float(rec.get("retry_after_epoch")) or 0.0
                    if ra <= now:
                        merged.pop(k, None)
            if len(merged) > MAX_POINTS_CACHE_ENTRIES:
                ranked = sorted(
                    merged.items(),
                    key=lambda kv: (
                        1 if kv[1].get("source") == "api" else 0,
                        _safe_finite_float(kv[1].get("ts_epoch")) or 0.0,
                    ),
                    reverse=True,
                )
                merged = dict(ranked[:MAX_POINTS_CACHE_ENTRIES])
            atomic_write_text(
                cache_path,
                json.dumps({"problems": merged, "updated_at": utc_now_iso()}, separators=(",", ":"), allow_nan=False) + "\n",
            )
    except (OSError, ValueError, TypeError) as exc:
        _warn_cache_write_error(cache_path, exc)


def resolve_points_for_problems(
    cfg: FleetConfig,
    problem_ids: list[str],
    *,
    allow_network: bool = False,
    max_api_lookups: int = 4,
    step_flags: dict[str, bool] | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve point values per problem ID from cache, optional API fetch, or local catalog fallback."""
    cache_path = cfg.paths.points_cache_file
    cache = _extract_points_entries(_safe_read_json(cache_path))

    now = time.time()
    lookups = 0
    updates: dict[str, dict[str, Any]] = {}
    catalog_diff: dict[str, int] | None = None
    out: dict[str, dict[str, Any]] = {}

    for raw_pid in problem_ids:
        pid = clean_problem_id(str(raw_pid or ""))
        if not pid:
            continue
        is_step = bool((step_flags or {}).get(pid, is_reduction_step_id(pid)))
        rec = cache.get(pid)
        rec_ts = _safe_finite_float(rec.get("ts_epoch")) if rec else None
        rec_pts = _safe_finite_float(rec.get("points")) if rec else None
        retry_after = _safe_finite_float(rec.get("retry_after_epoch")) if rec else None
        in_negative_cache = bool(retry_after is not None and retry_after > now)
        is_fresh_api = (
            rec is not None
            and rec.get("source") == "api"
            and rec_pts is not None
            and rec_ts is not None
            and (now - rec_ts) < POINTS_CACHE_TTL_SEC
        )
        if is_fresh_api:
            out[pid] = {"points": max(0, int(round(rec_pts))), "source": "api", "is_step": is_step}
            continue

        if allow_network and not in_negative_cache and lookups < max_api_lookups:
            lookups += 1
            enc_id = urllib.parse.quote(pid, safe="")
            code, body = http_get_text(
                f"{SITE_BASE}/api/problems/{enc_id}",
                timeout=6,
                cfg=cfg,
                respect_backoff=True,
            )
            if code == 200 and body:
                try:
                    data = json.loads(body, parse_constant=reject_json_constant)
                except (ValueError, TypeError):
                    data = None
                raw_pts = _safe_finite_float(data.get("points")) if isinstance(data, dict) else None
                if raw_pts is not None:
                    pts_int = max(0, int(round(raw_pts)))
                    new_entry = {"points": pts_int, "source": "api", "ts_epoch": round(now, 1)}
                    cache[pid] = new_entry
                    updates[pid] = new_entry
                    out[pid] = {"points": pts_int, "source": "api", "is_step": is_step}
                    continue
            if code in (0, 403, 429, 502, 503, 504):
                # Stop further lookups on host-wide errors without writing per-ID negative markers
                allow_network = False
            else:
                # Record a short-TTL negative marker so failing IDs rotate out of max_api_lookups
                ttl = _NEGATIVE_POINTS_404_TTL_SEC if code == 404 else _NEGATIVE_POINTS_ERR_TTL_SEC
                marker: dict[str, Any] = {
                    "source": rec.get("source") if (rec and rec_pts is not None) else "miss",
                    "ts_epoch": round(now, 1),
                    "retry_after_epoch": round(now + ttl, 1),
                    "http_code": int(code or 0),
                }
                if rec is not None and rec_pts is not None:
                    marker["points"] = max(0, int(round(rec_pts)))
                cache[pid] = marker
                updates[pid] = marker

        if rec is not None and rec_pts is not None:
            out[pid] = {
                "points": max(0, int(round(rec_pts))),
                "source": str(rec.get("source") or "estimate"),
                "is_step": is_step,
                "in_negative_cache": in_negative_cache,
            }
            continue

        if catalog_diff is None:
            catalog_diff = _load_local_catalog_difficulty(cfg)
        diff = catalog_diff.get(pid)
        if diff is None and is_step:
            diff = catalog_diff.get(_base_root_id(pid))
        src = "catalog" if diff is not None else "estimate"
        est_pts = estimate_points_from_difficulty(diff, is_step=is_step)
        out[pid] = {"points": est_pts, "source": src, "is_step": is_step, "in_negative_cache": in_negative_cache}

    if updates and cfg.paths.claims_dir.is_dir():
        _merge_write_points_cache(cache_path, updates)
    return out


def _norm_worker_safe(raw: Any) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    try:
        return normalize_worker_id(raw, allow_empty=True)
    except ValueError:
        return ""


def _parse_handoff_ts(obj: dict[str, Any], fp: Path) -> float:
    for key in ("ts_epoch", "ts", "handoff_utc"):
        parsed = _parse_iso_epoch(obj.get(key))
        if parsed is not None and math.isfinite(parsed) and parsed > 0.0:
            return float(parsed)
    try:
        mt = fp.stat().st_mtime
        if math.isfinite(mt) and mt > 0.0:
            return float(mt)
    except OSError:
        pass
    return time.time()


_HANDOFF_SCAN_CACHE_LOCK = threading.Lock()
_HANDOFF_SCAN_CACHE: dict[tuple[str, str], tuple[tuple[int, int], list[dict[str, Any]]]] = {}
_HANDOFF_SCAN_FILE_CACHE: dict[tuple[str, str, int, int], list[dict[str, Any]]] = {}


def _scan_handoff_dir(directory: Path, stage: str, *, claims_dir: Path | None = None) -> list[dict[str, Any]]:
    """Read-only scan of handoff metadata JSON files (`pending`, `processing`, `done`, `raced`, `failed`)."""
    out: list[dict[str, Any]] = []
    if not directory.is_dir() or is_link_or_junction(directory):
        return out
    try:
        dir_mt = int(directory.stat().st_mtime_ns)
        entries: list[tuple[str, Path, int, int]] = []
        with os.scandir(directory) as it:
            for ent in it:
                if not ent.name.endswith(".json"):
                    continue
                try:
                    st = ent.stat(follow_symlinks=False)
                except OSError:
                    continue
                entries.append((ent.name, Path(ent.path), int(st.st_mtime_ns), int(st.st_size)))
        entries.sort(key=lambda t: t[0])
    except OSError:
        return out

    dir_key = os.path.normcase(str(directory))
    sig = (dir_mt, len(entries))
    with _HANDOFF_SCAN_CACHE_LOCK:
        cached = _HANDOFF_SCAN_CACHE.get((dir_key, stage))
        if cached is not None and cached[0] == sig:
            return [dict(r) for r in cached[1]]

    # Optional cold-start persistent cache for large handoff dirs (`done`, `raced`, `failed`).
    disk_path: Path | None = None
    disk_loaded = False
    cache_dirty = False
    eff_claims = claims_dir
    if len(entries) >= 25 and eff_claims is not None and eff_claims.is_dir() and not is_link_or_junction(eff_claims):
        disk_path = eff_claims / f".handoff_scan_{stage}_{directory.name}.json"
        with _HANDOFF_SCAN_CACHE_LOCK:
            need_disk = not any(k[0] == dir_key for k in _HANDOFF_SCAN_FILE_CACHE)
        if need_disk and disk_path.is_file() and not is_link_or_junction(disk_path):
            raw_disk = _safe_read_json(disk_path)
            if isinstance(raw_disk, dict) and raw_disk.get("v") == 1 and isinstance(raw_disk.get("entries"), dict):
                disk_loaded = True
                loaded_entries: dict[tuple[str, str, int, int], list[dict[str, Any]]] = {}
                for dk, dv in raw_disk["entries"].items():
                    if not isinstance(dk, str) or not isinstance(dv, list):
                        continue
                    parts = dk.split("|")
                    if len(parts) != 3:
                        continue
                    try:
                        loaded_entries[(dir_key, parts[0], int(parts[1]), int(parts[2]))] = dv
                    except ValueError:
                        continue
                with _HANDOFF_SCAN_CACHE_LOCK:
                    for lk, lv in loaded_entries.items():
                        _HANDOFF_SCAN_FILE_CACHE.setdefault(lk, lv)

    disk_out: dict[str, list[dict[str, Any]]] = {}
    for fname, fp, mt_ns, fsize in entries:
        fkey = (dir_key, fname, mt_ns, fsize)
        with _HANDOFF_SCAN_CACHE_LOCK:
            frows = _HANDOFF_SCAN_FILE_CACHE.get(fkey)
        if frows is None:
            cache_dirty = True
            frows = []
            obj = _safe_read_json(fp)
            if obj:
                rel_path = str(obj.get("rel_path") or obj.get("proof_stage") or obj.get("path") or "")
                top_kind = str(obj.get("kind") or "").strip().lower()
                worker = _norm_worker_safe(obj.get("worker") or obj.get("solver"))
                ts_ep = _parse_handoff_ts(obj, fp)
                items = obj.get("items")
                if isinstance(items, list) and items:
                    for raw_it in items:
                        if isinstance(raw_it, dict):
                            it_kind = str(raw_it.get("kind") or "proof").strip().lower()
                            it_rel = str(raw_it.get("rel_path") or raw_it.get("path") or rel_path)
                            if it_kind == "reduction" or _is_reduction_rel_path(it_rel):
                                continue
                            pid = clean_problem_id(str(raw_it.get("problem") or raw_it.get("problem_id") or ""))
                            it_w = _norm_worker_safe(raw_it.get("worker") or worker)
                        else:
                            raw_s = str(raw_it or "")
                            if _is_reduction_rel_path(raw_s):
                                continue
                            pid = clean_problem_id(raw_s)
                            it_rel = rel_path
                            it_w = worker
                        if pid:
                            frows.append({"problem_id": pid, "stage": stage, "ts_epoch": float(ts_ep), "rel_path": it_rel, "worker": it_w})
                else:
                    if not (top_kind == "reduction" or _is_reduction_rel_path(rel_path)):
                        pid = clean_problem_id(str(obj.get("problem") or obj.get("problem_id") or obj.get("id") or ""))
                        if pid:
                            frows.append({"problem_id": pid, "stage": stage, "ts_epoch": float(ts_ep), "rel_path": rel_path, "worker": worker})
            with _HANDOFF_SCAN_CACHE_LOCK:
                _HANDOFF_SCAN_FILE_CACHE[fkey] = frows
        if disk_path is not None:
            disk_out[f"{fname}|{mt_ns}|{fsize}"] = frows
        if frows:
            out.extend(frows)

    with _HANDOFF_SCAN_CACHE_LOCK:
        _HANDOFF_SCAN_CACHE[(dir_key, stage)] = (sig, list(out))
    if disk_path is not None and (cache_dirty or not disk_loaded) and not is_link_or_junction(disk_path):
        try:
            atomic_write_text(
                disk_path,
                json.dumps({"v": 1, "entries": disk_out}, separators=(",", ":")),
                mode=0o600,
            )
        except OSError:
            pass
    return [dict(r) for r in out]


_OWN_REDS_CACHE_LOCK = threading.Lock()
_OWN_REDS_CACHE: dict[str, tuple[tuple[int, int], dict[str, frozenset[str] | None]]] = {}
_OWN_REDS_FILE_CACHE: dict[tuple[str, str, int, int], dict[str, frozenset[str] | None]] = {}
_STEP_LEAF_ID_RE = re.compile(r"^(.*\.R\d+)\.(H\d+)$")
_CHILD_RED_ID_RE = re.compile(r"^(.*\.R\d+\.H\d+)\.R\d+$")
_ROOT_FROM_STEP_RE = re.compile(r"\.R\d+.*$")


def _read_own_reduction_declared_hyps(
    cfg: FleetConfig,
    done_dir: Path,
    pid: str,
    stage_file: str,
    raw_worker: str,
) -> frozenset[str] | None:
    """Resolve declared `H1..Hk` names for one fleet-authored reduction `.lean` file."""
    from . import submitter

    candidates: list[Path] = []
    if stage_file and Path(stage_file).name == stage_file:
        candidates.append(done_dir / stage_file)
    candidates.append(cfg.paths.oma_root / "reductions" / f"{pid}.lean")
    if raw_worker:
        try:
            wid = normalize_worker_id(raw_worker, allow_empty=True)
        except Exception:
            wid = ""
        if wid:
            try:
                candidates.append(cfg.paths.worker_oma(wid) / "reductions" / f"{pid}.lean")
            except Exception:
                pass
    for sname in cfg.submitter_names:
        try:
            candidates.append(cfg.paths.submitter_oma(sname) / "reductions" / f"{pid}.lean")
        except Exception:
            pass

    for cand in candidates:
        if not cand.is_file() or is_link_or_junction(cand):
            continue
        try:
            txt = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hyps = submitter._extract_reduction_declared_hyps(txt)
        if hyps:
            return frozenset(hyps)
    return None


def _collect_own_reduction_declared_hs(cfg: FleetConfig) -> dict[str, frozenset[str] | None]:
    """Return `{rid: frozenset(declared Hk) | None}` for reductions authored by this fleet."""
    done_dir = cfg.paths.handoff_dir / "done"
    done_entries: list[tuple[str, Path, int, int]] = []
    done_mt = 0
    if done_dir.is_dir() and not is_link_or_junction(done_dir):
        try:
            done_mt = int(done_dir.stat().st_mtime_ns)
            with os.scandir(done_dir) as it:
                for entry in it:
                    if not entry.name.endswith(".json"):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not st.st_size:
                        continue
                    done_entries.append((entry.name, Path(entry.path), int(st.st_mtime_ns), int(st.st_size)))
        except OSError:
            done_mt = 0
            done_entries = []

    cache_key = os.path.normcase(str(cfg.paths.root))
    done_dir_key = os.path.normcase(str(done_dir))
    sig = (done_mt, len(done_entries))
    with _OWN_REDS_CACHE_LOCK:
        if not _OWN_REDS_CACHE:
            _OWN_REDS_FILE_CACHE.clear()
        cached = _OWN_REDS_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return dict(cached[1])

    own_declared: dict[str, frozenset[str] | None] = {}
    disk_cache_path = cfg.paths.claims_dir / ".own_reductions_cache.json"
    disk_loaded = False
    cache_dirty = False
    if done_mt and done_entries:
        # Hydrate in-memory stat-keyed cache from disk once on cold process start.
        with _OWN_REDS_CACHE_LOCK:
            need_disk = not any(k[0] == done_dir_key for k in _OWN_REDS_FILE_CACHE)
        if need_disk and len(done_entries) >= 25 and disk_cache_path.is_file() and not is_link_or_junction(disk_cache_path):
            raw_disk = _safe_read_json(disk_cache_path)
            if isinstance(raw_disk, dict) and raw_disk.get("v") == 1 and isinstance(raw_disk.get("entries"), dict):
                disk_loaded = True
                loaded_map: dict[tuple[str, str, int, int], dict[str, frozenset[str] | None]] = {}
                for dk, dv in raw_disk["entries"].items():
                    if not isinstance(dk, str) or not isinstance(dv, dict):
                        continue
                    parts = dk.split("|")
                    if len(parts) != 3:
                        continue
                    try:
                        d_fn = parts[0]
                        d_mt = int(parts[1])
                        d_sz = int(parts[2])
                    except ValueError:
                        continue
                    parsed_d: dict[str, frozenset[str] | None] = {}
                    for rid_k, hyps_v in dv.items():
                        if not isinstance(rid_k, str):
                            continue
                        if isinstance(hyps_v, list):
                            parsed_d[rid_k] = frozenset(str(h) for h in hyps_v if isinstance(h, str))
                        elif hyps_v is None:
                            parsed_d[rid_k] = None
                    loaded_map[(done_dir_key, d_fn, d_mt, d_sz)] = parsed_d
                with _OWN_REDS_CACHE_LOCK:
                    for lk, lv in loaded_map.items():
                        _OWN_REDS_FILE_CACHE.setdefault(lk, lv)

        disk_entries_out: dict[str, dict[str, list[str] | None]] = {}
        for fname, fp, mt_ns, fsize in done_entries:
            fkey = (done_dir_key, fname, mt_ns, fsize)
            with _OWN_REDS_CACHE_LOCK:
                fcached = _OWN_REDS_FILE_CACHE.get(fkey)
            if fcached is None:
                cache_dirty = True
                parsed: dict[str, frozenset[str] | None] = {}
                obj = _safe_read_json(fp)
                if obj:
                    raw_declared = obj.get("declared_hyps")
                    declared_meta = raw_declared if isinstance(raw_declared, dict) else {}
                    raw_worker = str(obj.get("solver") or obj.get("worker") or "").strip()
                    items = obj.get("items")
                    seq = items if (isinstance(items, list) and items) else [obj]
                    for it in seq:
                        if not isinstance(it, dict):
                            continue
                        it_kind = str(it.get("kind") or "").strip().lower()
                        it_rel = str(it.get("rel_path") or it.get("path") or "")
                        pid = clean_problem_id(str(it.get("problem") or it.get("problem_id") or it.get("id") or ""))
                        if not (pid and (it_kind == "reduction" or _is_reduction_rel_path(it_rel) or re.search(r"\.R\d+$", pid))):
                            continue
                        hyps_set: frozenset[str] | None = None
                        meta_hyps = declared_meta.get(pid)
                        if isinstance(meta_hyps, list):
                            cleaned_meta = frozenset(str(h).strip() for h in meta_hyps if re.match(r"^H\d+$", str(h).strip()))
                            if cleaned_meta:
                                hyps_set = cleaned_meta
                        if hyps_set is None:
                            stage_file = str(it.get("stage_file") or "").strip()
                            it_worker = str(it.get("solver") or it.get("worker") or raw_worker).strip()
                            hyps_set = _read_own_reduction_declared_hyps(cfg, done_dir, pid, stage_file, it_worker)
                        prev = parsed.get(pid)
                        if prev is None or (hyps_set is not None):
                            parsed[pid] = hyps_set if hyps_set is not None else prev
                with _OWN_REDS_CACHE_LOCK:
                    _OWN_REDS_FILE_CACHE[fkey] = parsed
                fcached = parsed
            disk_entries_out[f"{fname}|{mt_ns}|{fsize}"] = {
                rid_k: (sorted(hs_v, key=lambda h: int(h[1:])) if hs_v is not None else None)
                for rid_k, hs_v in fcached.items()
            }
            for rid, hyps_set in fcached.items():
                prev = own_declared.get(rid)
                if rid not in own_declared or (prev is None and hyps_set is not None):
                    own_declared[rid] = hyps_set

        if (
            (cache_dirty or not disk_loaded)
            and len(done_entries) >= 25
            and cfg.paths.claims_dir.is_dir()
            and not is_link_or_junction(cfg.paths.claims_dir)
            and not is_link_or_junction(disk_cache_path)
        ):
            try:
                atomic_write_text(
                    disk_cache_path,
                    json.dumps({"v": 1, "entries": disk_entries_out}, separators=(",", ":")),
                    mode=0o600,
                )
            except OSError:
                pass

    with _OWN_REDS_CACHE_LOCK:
        _OWN_REDS_CACHE[cache_key] = (sig, dict(own_declared))
    return own_declared


def _collect_own_reduction_rids(cfg: FleetConfig) -> set[str]:
    """Return reduction IDs (`*.R<n>`) authored by this fleet (cached by done dir stats)."""
    return set(_collect_own_reduction_declared_hs(cfg).keys())


def _build_reduction_children_index(own_declared: dict[str, frozenset[str] | None]) -> dict[str, list[str]]:
    children: dict[str, list[str]] = {}
    for crid in own_declared:
        m = _CHILD_RED_ID_RE.match(crid)
        if m:
            children.setdefault(m.group(1), []).append(crid)
    return children


def _is_own_reduction_closed(
    rid: str,
    own_declared: dict[str, frozenset[str] | None],
    proved_ids: set[str],
    proofs_dir: Path,
    has_proofs_dir: bool,
    _memo: dict[str, bool | None],
    _visiting: set[str],
    _children_by_leaf: dict[str, list[str]] | None = None,
) -> bool | None:
    """Return True if all declared Hk are proved/recursively closed, False if any is open, None if unknown."""
    if rid in _memo:
        return _memo[rid]
    if rid in _visiting:
        return False
    decl_hs = own_declared.get(rid)
    if not decl_hs:
        _memo[rid] = None
        return None
    children_map = _children_by_leaf if _children_by_leaf is not None else _build_reduction_children_index(own_declared)
    _visiting.add(rid)
    try:
        for h in decl_hs:
            leaf_id = f"{rid}.{h}"
            if leaf_id in proved_ids:
                continue
            if has_proofs_dir and (proofs_dir / f"{leaf_id}.lean").is_file():
                continue
            child_rids = children_map.get(leaf_id) or ()
            if any(
                _is_own_reduction_closed(
                    crid,
                    own_declared,
                    proved_ids,
                    proofs_dir,
                    has_proofs_dir,
                    _memo,
                    _visiting,
                    children_map,
                ) is True
                for crid in child_rids
            ):
                continue
            _memo[rid] = False
            return False
        _memo[rid] = True
        return True
    finally:
        _visiting.discard(rid)


def _find_stranded_step_ids(
    cfg: FleetConfig,
    proofs: list[dict[str, Any]],
    credited_ids: set[str],
    *,
    active_claim_ids: set[str] | None = None,
) -> set[str]:
    """Identify step proofs that are unattributable (dead/skipped tree or unclosed split with no active sibling)."""
    from . import claims, discover

    own_declared = _collect_own_reduction_declared_hs(cfg)
    children_by_leaf = _build_reduction_children_index(own_declared)
    skip_idx = claims.load_skip_index(cfg)
    try:
        twins_map = discover.load_twins_map(cfg.paths.oma_root)
    except Exception as exc:
        _warn_cache_write_error(cfg.paths.oma_root / "data" / "twins.json", exc)
        twins_map = {}

    skipped_exact = skip_idx[0] if (isinstance(skip_idx, tuple) and skip_idx) else {}
    dead_tree_fn = getattr(claims, "_is_dead_tree_reason", None)

    def _entry_is_dead_tree(entry: Any) -> bool:
        if dead_tree_fn is None:
            return True
        if isinstance(entry, dict):
            rsn = str(entry.get("reason") or "")
        else:
            rsn = str(entry or "")
        return bool(dead_tree_fn(rsn)) if rsn else True

    skipped_rids_with_dead_leaf = {
        k.rsplit(".", 1)[0]
        for k, val in skipped_exact.items()
        if _STEP_LEAF_ID_RE.match(k) and _entry_is_dead_tree(val)
    }
    our_hs_by_rid: dict[str, set[str]] = {}
    proved_ids: set[str] = set(credited_ids)
    for p in proofs:
        pid = str(p.get("problem_id") or "")
        if pid:
            proved_ids.add(pid)
        m = _STEP_LEAF_ID_RE.match(pid)
        if m:
            our_hs_by_rid.setdefault(m.group(1), set()).add(m.group(2))

    active_rids: set[str] = set()
    for aid in (active_claim_ids or set()):
        m_a = _STEP_LEAF_ID_RE.match(aid)
        if m_a:
            active_rids.add(m_a.group(1))
    # Also treat open rescue bundles under rid as active sibling work
    rescues_dir = cfg.paths.claims_dir / "rescues"
    if rescues_dir.is_dir() and not is_link_or_junction(rescues_dir):
        try:
            for rfp in rescues_dir.glob("*.json"):
                robj = _safe_read_json(rfp)
                if not robj or str(robj.get("status") or "open").lower() not in ("open", "claimed", "active"):
                    continue
                rpid = clean_problem_id(str(robj.get("problem") or robj.get("problem_id") or ""))
                m_r = _STEP_LEAF_ID_RE.match(rpid)
                if m_r:
                    active_rids.add(m_r.group(1))
        except OSError:
            pass

    proofs_dir = cfg.paths.oma_root / "proofs"
    has_proofs_dir = proofs_dir.is_dir() and not is_link_or_junction(proofs_dir)
    closed_memo: dict[str, bool | None] = {}
    stranded: set[str] = set()
    for p in proofs:
        if not p.get("is_step"):
            continue
        pid = str(p.get("problem_id") or "")
        if not pid or pid in credited_ids:
            continue
        m = _STEP_LEAF_ID_RE.match(pid)
        rid = m.group(1) if m else ""
        root = _ROOT_FROM_STEP_RE.sub("", pid)
        if has_proofs_dir and root and (proofs_dir / f"{root}.lean").is_file():
            continue
        if rid and rid in own_declared:
            closed_state = _is_own_reduction_closed(
                rid,
                own_declared,
                proved_ids,
                proofs_dir,
                has_proofs_dir,
                closed_memo,
                set(),
                children_by_leaf,
            )
            is_unclosed = (closed_state is False) or (closed_state is None and len(our_hs_by_rid.get(rid, set())) == 1)
            if is_unclosed and rid not in active_rids:
                stranded.add(pid)
                continue
        if root and claims.is_problem_skipped(cfg, root, skip_index=skip_idx, twins_map=twins_map):
            stranded.add(pid)
            continue
        if rid and claims.is_problem_skipped(cfg, rid, skip_index=skip_idx, twins_map=twins_map):
            stranded.add(pid)
            continue
        if rid and rid in skipped_rids_with_dead_leaf and any(
            k.startswith(f"{rid}.H") and k != pid and _entry_is_dead_tree(v)
            for k, v in skipped_exact.items()
        ):
            stranded.add(pid)
    return stranded


def _collect_site_tsv_statuses(cfg: FleetConfig) -> tuple[set[str], set[str]]:
    """Collect `(accepted_proof_ids, rejected_proof_ids)` from every repo's `.oma/batch/site.tsv`."""
    accepted: set[str] = set()
    rejected: set[str] = set()
    for oma_repo in cfg.paths.all_oma_repos():
        if is_link_or_junction(oma_repo):
            continue
        site_fp = oma_repo / ".oma" / "batch" / "site.tsv"
        if not site_fp.is_file() or is_link_or_junction(site_fp):
            continue
        _, _, detail_rows, rej_pids, _ = _load_cached_batch_tsv(site_fp, is_site_tsv=True)
        for rel_path, pid, _, _ in detail_rows:
            if rel_path.startswith("proofs/") and rel_path.endswith(".lean") and pid:
                accepted.add(pid)
        rejected.update(rej_pids)
    return accepted, rejected


def collect_local_verified_proofs(
    cfg: FleetConfig,
    *,
    events: list[dict[str, Any]] | None = None,
    _verified_solves: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Collect handoff pipeline proofs (`pending` -> `processing` -> `done`/verified), excluding stale rejections and `site.tsv` rejects."""
    by_id: dict[str, dict[str, Any]] = {}

    def _upsert(
        pid: str,
        stage: str,
        ts_ep: float,
        rel_path: str = "",
        worker: str = "",
        *,
        override_worker: bool = False,
    ) -> None:
        cpid = clean_problem_id(pid)
        if not cpid:
            return
        step = is_reduction_step_id(cpid, rel_path)
        nw = _norm_worker_safe(worker)
        prev = by_id.get(cpid)
        if prev is None:
            by_id[cpid] = {
                "problem_id": cpid,
                "stage": stage,
                "ts_epoch": float(ts_ep),
                "is_step": step,
                "worker": nw,
            }
            return
        if _STAGE_RANK.get(stage, 0) > _STAGE_RANK.get(prev["stage"], 0):
            prev["stage"] = stage
        if float(ts_ep) < float(prev["ts_epoch"]):
            prev["ts_epoch"] = float(ts_ep)
        if step:
            prev["is_step"] = True
        if nw and (override_worker or not prev.get("worker")):
            prev["worker"] = nw

    rejected_ts: dict[str, float] = {}
    for rej_dir in (cfg.paths.handoff_raced, cfg.paths.handoff_failed):
        for row in _scan_handoff_dir(rej_dir, "rejected", claims_dir=cfg.paths.claims_dir):
            pid = row["problem_id"]
            rts = float(row["ts_epoch"])
            if pid not in rejected_ts or rts > rejected_ts[pid]:
                rejected_ts[pid] = rts

    def _record_pre_send_drop(rec: dict[str, Any]) -> None:
        if str(rec.get("kind") or rec.get("event") or "") != "pre_send_upstream_conflict":
            return
        ts_val = _parse_iso_epoch(rec.get("ts_epoch")) or _parse_iso_epoch(rec.get("ts")) or 0.0
        drop_cands: list[str] = []
        for raw_d in rec.get("dropped_ids") or ():
            if isinstance(raw_d, str) and raw_d.strip():
                drop_cands.append(raw_d.strip())
        for raw_r in rec.get("dropped_rels") or ():
            if isinstance(raw_r, str) and raw_r.strip():
                drop_cands.append(Path(raw_r.strip()).stem)
        for cand in drop_cands:
            cpid = clean_problem_id(cand)
            if not cpid:
                continue
            eff_ts = float(ts_val) if ts_val > 0.0 else float("inf")
            if cpid not in rejected_ts or eff_ts > rejected_ts[cpid]:
                rejected_ts[cpid] = eff_ts

    for ev in events or ():
        if isinstance(ev, dict):
            _record_pre_send_drop(ev)

    try:
        for obj in _read_results_cached(cfg, max_lines=5000):
            if isinstance(obj, dict):
                _record_pre_send_drop(obj)
    except OSError:
        pass

    solves = (
        _verified_solves
        if _verified_solves is not None
        else _collect_verified_solves(cfg, events if events is not None else [])
    )
    verified_ids: set[str] = set()
    for s in solves:
        sid = str(s.get("id") or "")
        if sid and not sid.startswith(("receipt:", "event:", "atomic:")):
            csid = clean_problem_id(sid)
            if csid:
                verified_ids.add(csid)

    site_accepted_ids, site_rejected_ids = _collect_site_tsv_statuses(cfg)
    unreconciled_site_rejects = site_rejected_ids - site_accepted_ids

    for stage, d in (
        ("queued", cfg.paths.handoff_pending),
        ("uploading", cfg.paths.handoff_processing),
        ("sent", cfg.paths.handoff_done),
    ):
        for row in _scan_handoff_dir(d, stage, claims_dir=cfg.paths.claims_dir):
            pid = row["problem_id"]
            rts = float(row["ts_epoch"])
            if stage != "sent" and pid in rejected_ts and rts <= rejected_ts[pid]:
                continue
            if stage == "sent" and pid not in site_accepted_ids and pid not in verified_ids:
                if pid in unreconciled_site_rejects:
                    continue
                if pid in rejected_ts and rts <= rejected_ts[pid]:
                    continue
            _upsert(pid, stage, rts, row["rel_path"], row.get("worker", ""))

    for s in solves:
        sid = str(s.get("id") or "")
        if not sid or sid.startswith(("receipt:", "event:", "atomic:")):
            continue
        _upsert(
            sid,
            "sent",
            float(s.get("ts_epoch") or time.time()),
            worker=str(s.get("worker") or ""),
            override_worker=True,
        )

    return list(by_id.values())


def _rate_pts_per_hour(pts_sum: int, act_hr: float | None, w_hr: float) -> float:
    if pts_sum <= 0:
        return 0.0
    if act_hr is None or not math.isfinite(act_hr):
        eff_hr = w_hr
    elif act_hr <= 0.0:
        eff_hr = min(w_hr, 60.0 / 3600.0)
    else:
        eff_hr = max(act_hr, 60.0 / 3600.0)
    return round(pts_sum / eff_hr, 1)


def compute_realtime_metrics(
    cfg: FleetConfig,
    *,
    audit: dict[str, Any],
    pools: list[dict[str, Any]],
    external_profile: dict[str, Any] | None = None,
    events: list[dict[str, Any]] | None = None,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Compute pending handoff totals alongside verified solve throughput delegated to `overseer.py`."""
    now = float(now_epoch) if now_epoch is not None else time.time()
    ev_list = events if events is not None else []
    verified_solves = _collect_verified_solves(cfg, ev_list)
    proofs = collect_local_verified_proofs(cfg, events=ev_list, _verified_solves=verified_solves)

    credited_ids: set[str] = set()
    ext_handle = cfg.github_handle or ""
    if isinstance(external_profile, dict):
        ext_handle = str(external_profile.get("handle") or ext_handle)
        for cid in external_profile.get("known_credited_ids") or []:
            if isinstance(cid, str) and cid:
                cp = clean_problem_id(cid)
                if cp:
                    credited_ids.add(cp)
    if ext_handle:
        credited_ids.update(_load_credited_archive_ids(cfg, ext_handle))

    # Build deduplicated IDs + step flags across both handoff proofs and verified solves
    all_price_ids: list[str] = []
    seen_price_ids: set[str] = set()
    step_flags: dict[str, bool] = {}
    for p in proofs:
        pid = p["problem_id"]
        step_flags[pid] = bool(p["is_step"])
        if pid not in seen_price_ids:
            seen_price_ids.add(pid)
            all_price_ids.append(pid)
    verified_clean_rows: list[dict[str, Any]] = []
    for s in verified_solves:
        sid = str(s.get("id") or "")
        clean_sid = "" if (not sid or sid.startswith(("receipt:", "event:", "atomic:"))) else clean_problem_id(sid)
        is_step = is_reduction_step_id(clean_sid) if clean_sid else False
        if clean_sid:
            step_flags.setdefault(clean_sid, is_step)
            if clean_sid not in seen_price_ids:
                seen_price_ids.add(clean_sid)
                all_price_ids.append(clean_sid)
        verified_clean_rows.append(
            {
                "problem_id": clean_sid,
                "ts_epoch": float(s.get("ts_epoch") or 0.0),
                "worker": _norm_worker_safe(s.get("worker")),
                "is_step": is_step,
            }
        )

    pts_map = resolve_points_for_problems(
        cfg,
        all_price_ids,
        allow_network=False,
        step_flags=step_flags,
    )

    active_claim_ids: set[str] = set()
    for _w in (audit.get("workers") or []):
        if not isinstance(_w, dict):
            continue
        for _cl in (_w.get("active_claims") or []):
            if isinstance(_cl, dict) and _cl.get("problem"):
                _cp = clean_problem_id(str(_cl["problem"]))
                if _cp:
                    active_claim_ids.add(_cp)
    stranded_step_ids = _find_stranded_step_ids(cfg, proofs, credited_ids, active_claim_ids=active_claim_ids)
    pending_points_direct = 0
    pending_points_step_held = 0
    pending_points_stranded = 0
    pending_has_estimates = False
    pending_has_catalog_estimates = False
    pending_has_fallback_estimates = False
    pending_queued = 0
    pending_uploading = 0
    pending_sent = 0
    pending_direct_n = 0
    pending_step_n = 0
    pending_stranded_n = 0
    graduated_n = 0
    priced_handoffs: list[dict[str, Any]] = []

    for p in proofs:
        pid = p["problem_id"]
        pts_info = pts_map.get(pid) or {"points": 1, "source": "estimate", "is_step": p["is_step"]}
        pts_val = int(pts_info.get("points") or 0)
        pts_src = str(pts_info.get("source") or "estimate")
        is_step = bool(p["is_step"])
        is_stranded = bool(is_step and pid in stranded_step_ids)
        priced_handoffs.append({**p, "points": pts_val, "source": pts_src, "stranded": is_stranded})
        if pid in credited_ids:
            graduated_n += 1
            continue
        if p["stage"] == "queued":
            pending_queued += 1
        elif p["stage"] == "uploading":
            pending_uploading += 1
        else:
            pending_sent += 1
        if is_stranded:
            pending_points_stranded += pts_val
            pending_stranded_n += 1
            continue
        if is_step:
            pending_points_step_held += pts_val
            pending_step_n += 1
        else:
            pending_points_direct += pts_val
            pending_direct_n += 1
        if pts_src != "api":
            if pts_src == "catalog":
                pending_has_catalog_estimates = True
            else:
                pending_has_fallback_estimates = True
    pending_has_estimates = pending_has_catalog_estimates or pending_has_fallback_estimates

    priced_verified: list[dict[str, Any]] = []
    verified_has_catalog_estimates = False
    verified_has_fallback_estimates = False
    for vr in verified_clean_rows:
        vpid = vr["problem_id"]
        is_anon = not bool(vpid)
        if vpid and vpid in pts_map:
            info = pts_map[vpid]
            pts_val = int(info.get("points") or 0)
            src = str(info.get("source") or "estimate")
            in_neg = bool(info.get("in_negative_cache"))
        else:
            pts_val = estimate_points_from_difficulty(None, is_step=bool(vr["is_step"]))
            src = "unpriced_receipt" if is_anon else "estimate"
            in_neg = False
        is_stranded_v = bool(vpid and vpid in stranded_step_ids)
        if not is_stranded_v and src != "api":
            if src == "catalog":
                verified_has_catalog_estimates = True
            else:
                verified_has_fallback_estimates = True
        priced_verified.append({**vr, "points": pts_val, "source": src, "stranded": is_stranded_v, "in_negative_cache": in_neg})

    audit_vel = audit.get("verified_solves_per_hour") if isinstance(audit.get("verified_solves_per_hour"), dict) else {}
    audit_fleet = audit_vel.get("fleet") if isinstance(audit_vel.get("fleet"), dict) else {}
    audit_by_worker = audit_vel.get("by_worker") if isinstance(audit_vel.get("by_worker"), dict) else {}
    audit_act_hrs = audit_fleet.get("active_hours") if isinstance(audit_fleet.get("active_hours"), dict) else {}

    fleet_halts, worker_halts = _build_halt_and_cooldown_intervals(cfg, ev_list, None, now)
    if audit_fleet:
        comp_fleet = audit_fleet
        comp_by_worker = audit_by_worker
        comp_act_hrs = audit_act_hrs
    else:
        computed_vel = compute_verified_solves_per_hour(
            cfg,
            _events=ev_list,
            _now=now,
            _solves=verified_solves,
            _halts=(fleet_halts, worker_halts),
        )
        comp_fleet = computed_vel.get("fleet") if isinstance(computed_vel.get("fleet"), dict) else {}
        comp_by_worker = computed_vel.get("by_worker") if isinstance(computed_vel.get("by_worker"), dict) else {}
        comp_act_hrs = comp_fleet.get("active_hours") if isinstance(comp_fleet.get("active_hours"), dict) else {}

    solves_per_hour: dict[str, float] = {}
    closing_solves_per_hour: dict[str, float] = {}
    raw_solves_per_hour: dict[str, float] = {}
    pts_per_hour: dict[str, float] = {}
    pts_per_hour_has_estimates: dict[str, bool] = {}
    for label, w_hr in (("1h", 1.0), ("4h", 4.0), ("24h", 24.0)):
        win_start = now - w_hr * 3600.0
        win_rows = [
            r
            for r in priced_verified
            if float(r["ts_epoch"]) >= win_start and not r.get("stranded")
        ]
        v_pts_sum = sum(int(r["points"]) for r in win_rows)
        pts_per_hour_has_estimates[label] = any(str(r.get("source") or "") != "api" for r in win_rows)
        raw_act = _safe_finite_float(audit_act_hrs.get(label))
        if raw_act is None:
            raw_act = _safe_finite_float(comp_act_hrs.get(label))
        raw_val = float(comp_fleet.get(label) or 0.0)
        closing_key = f"closing_{label}"
        closing_val = (
            float(comp_fleet[closing_key])
            if (closing_key in comp_fleet and comp_fleet[closing_key] is not None)
            else raw_val
        )
        raw_solves_per_hour[label] = raw_val
        closing_solves_per_hour[label] = closing_val
        solves_per_hour[label] = closing_val
        pts_per_hour[label] = _rate_pts_per_hour(v_pts_sum, raw_act, w_hr)

    closing_total = (
        int(comp_fleet["closing_total"])
        if comp_fleet.get("closing_total") is not None
        else len(verified_solves)
    )
    direct_roots_total = int(comp_fleet.get("direct_roots_total") or 0)
    closed_steps_total = (
        int(comp_fleet["closed_steps_total"])
        if comp_fleet.get("closed_steps_total") is not None
        else max(0, closing_total - direct_roots_total)
    )
    unclosed_partial_total = int(comp_fleet.get("unclosed_partial_total") or 0)
    audit_resc_sum = audit.get("rescue_summary")
    if isinstance(audit_resc_sum, dict):
        rescue_summary = {
            "open": int(audit_resc_sum.get("open") or 0),
            "cap": int(audit_resc_sum.get("cap") or 150),
            "created_6h": int(audit_resc_sum.get("created_6h") or 0),
            "hydrated_6h": int(audit_resc_sum.get("hydrated_6h") or 0),
            "closed_6h": int(audit_resc_sum.get("closed_6h") or 0),
        }
    else:
        rescue_summary = {
            "open": int(audit.get("rescue_count") or 0),
            "cap": 150,
            "created_6h": 0,
            "hydrated_6h": 0,
            "closed_6h": 0,
        }
    raw_conv_6h = (audit.get("conversion") or {}).get("6h") if isinstance(audit.get("conversion"), dict) else None
    conversion_6h: dict[str, Any] = {}
    if isinstance(raw_conv_6h, dict):
        conversion_6h = {
            "claims": int(raw_conv_6h.get("claims") or 0),
            "solves": int(raw_conv_6h.get("solves") or 0),
            "unclosed_partial_proofs": int(raw_conv_6h.get("unclosed_partial_proofs") or 0),
            "conversion_rate": raw_conv_6h.get("conversion_rate"),
            "events_coverage_hours": raw_conv_6h.get("events_coverage_hours"),
            "rescues": dict(raw_conv_6h.get("rescues") or {}) if isinstance(raw_conv_6h.get("rescues"), dict) else {},
            "closure_breakdown": dict(raw_conv_6h.get("closure_breakdown") or {}) if isinstance(raw_conv_6h.get("closure_breakdown"), dict) else {},
        }

    sub = audit.get("submitter") if isinstance(audit.get("submitter"), dict) else {}
    ho = sub.get("handoff") if isinstance(sub.get("handoff"), dict) else {}
    batch = sub.get("batch") if isinstance(sub.get("batch"), dict) else {}
    local_queue_count = (
        int(ho.get("pending") or 0)
        + int(ho.get("processing") or 0)
        + int(batch.get("queue") or 0)
        + int(batch.get("sending") or 0)
    )

    audit_halt = audit.get("halt") if isinstance(audit.get("halt"), dict) else {}
    fleet_blocked_ext = (
        bool(audit_halt.get("blocked_external"))
        if "blocked_external" in audit_halt
        else bool(audit.get("blocked_external"))
    )
    fleet_paused = (
        bool(audit_halt.get("paused"))
        if "paused" in audit_halt
        else bool(audit.get("paused"))
    )

    configured_workers = sum(int(p.get("configured_workers") or 0) for p in pools if isinstance(p, dict))
    pool_meta_by_name: dict[str, dict[str, Any]] = {}
    pool_mode_by_worker: dict[str, str] = {}
    cli_running_workers: set[str] = set()
    cli_running_fallback = 0
    for p in pools:
        if not isinstance(p, dict):
            continue
        pname = str(p.get("name") or "default").strip().lower()
        pool_meta_by_name[pname] = p
        p_harness = str(p.get("harness") or "").strip().lower()
        explicit_mode = str(p.get("mode") or "").strip().lower()
        p_mode = explicit_mode or ("cli_dispatch" if p_harness in CLI_DISPATCH_HARNESSES else "mcp_attached")
        rt_workers = p.get("runtime_workers")
        if not isinstance(rt_workers, list):
            rt_workers = p.get("workers") if isinstance(p.get("workers"), list) else None
        if isinstance(rt_workers, list) and rt_workers:
            pool_has_running_flag = False
            for rw in rt_workers:
                if not isinstance(rw, dict):
                    continue
                rw_id = _norm_worker_safe(rw.get("worker"))
                rw_harness = str(rw.get("harness") or p_harness).strip().lower()
                rw_mode = str(
                    rw.get("mode")
                    or ("cli_dispatch" if rw_harness in CLI_DISPATCH_HARNESSES else p_mode)
                ).strip().lower()
                if "running" in rw:
                    pool_has_running_flag = True
                if rw_id:
                    pool_mode_by_worker[rw_id] = rw_mode
                    if rw_mode == "cli_dispatch" and bool(rw.get("running")):
                        cli_running_workers.add(rw_id)
            if not pool_has_running_flag and explicit_mode != "mcp_attached":
                rc = int(p.get("running_count") or 0)
                if rc > 0:
                    cli_running_fallback += rc
        elif explicit_mode != "mcp_attached":
            rc = int(p.get("running_count") or 0)
            if rc > 0:
                cli_running_fallback += rc
        for raw_wn in (p.get("worker_names") or []):
            wn = _norm_worker_safe(raw_wn)
            if wn and wn not in pool_mode_by_worker:
                pool_mode_by_worker[wn] = p_mode

    active_claims = 0
    active_mcp_workers: set[str] = set()
    for w in (audit.get("workers") or []):
        if not isinstance(w, dict):
            continue
        w_claims = w.get("active_claims") if isinstance(w.get("active_claims"), list) else []
        active_claims += len(w_claims)
        wid = _norm_worker_safe(w.get("worker"))
        if not wid or wid in cli_running_workers:
            continue
        pname = str(w.get("pool") or "default").strip().lower()
        p_rec = pool_meta_by_name.get(pname) or {}
        w_harness = str(w.get("harness") or p_rec.get("harness") or "").strip().lower()
        w_mode = str(
            pool_mode_by_worker.get(wid)
            or w.get("mode")
            or p_rec.get("mode")
            or ("cli_dispatch" if w_harness in CLI_DISPATCH_HARNESSES else "mcp_attached")
        ).strip().lower()
        if w_mode == "cli_dispatch":
            continue
        w_state = str(w.get("state") or "").strip().upper()
        if (
            fleet_blocked_ext
            or fleet_paused
            or w_state in ("PAUSED", "BLOCKED_EXTERNAL", "QUOTA_COOLDOWN")
            or bool(w.get("cooldown"))
        ):
            continue
        if w_state in ("WORKING", "COMPILING") or bool(w.get("active_compile_slot")) or bool(w_claims):
            active_mcp_workers.add(wid)

    active_cli_solvers = len(cli_running_workers) + cli_running_fallback
    active_mcp_solvers = len(active_mcp_workers)
    active_solvers = active_cli_solvers + active_mcp_solvers

    pending_total_pts = pending_points_direct + pending_points_step_held
    pending_total_proofs = pending_queued + pending_uploading + pending_sent
    in_flight_count = pending_queued + pending_uploading

    worker_ids_seen: list[str] = list(cfg.worker_names)
    seen_w_set = set(worker_ids_seen)
    for r in (*priced_handoffs, *priced_verified):
        rw = str(r.get("worker") or "")
        if rw and rw not in seen_w_set:
            worker_ids_seen.append(rw)
            seen_w_set.add(rw)

    win_1h_start = now - 3600.0
    by_worker: dict[str, dict[str, Any]] = {}
    for wid in worker_ids_seen:
        w_handoffs = [r for r in priced_handoffs if str(r.get("worker") or "") == wid]
        w_pending_rows = [r for r in w_handoffs if r["problem_id"] not in credited_ids]
        w_live_pending_rows = [r for r in w_pending_rows if not r.get("stranded")]
        w_stranded_pending_rows = [r for r in w_pending_rows if r.get("stranded")]
        w_verified_rows = [r for r in priced_verified if str(r.get("worker") or "") == wid]
        w_live_verified_rows = [r for r in w_verified_rows if not r.get("stranded")]
        w_1h_rows = [r for r in w_live_verified_rows if float(r["ts_epoch"]) >= win_1h_start]
        w_1h_pts = sum(int(r["points"]) for r in w_1h_rows)
        w_1h_has_est = any(str(r.get("source") or "") != "api" for r in w_1h_rows)
        w_pend_has_est = any(str(r.get("source") or "") != "api" for r in w_live_pending_rows)

        # Prefer per-worker active hours from overseer/audit; fall back to interval overlap
        w_act_1h: float | None = None
        for src_map in (audit_by_worker, comp_by_worker):
            w_meta = src_map.get(wid) if isinstance(src_map.get(wid), dict) else None
            ah = w_meta.get("active_hours") if (w_meta and isinstance(w_meta.get("active_hours"), dict)) else None
            if ah is not None:
                cand = _safe_finite_float(ah.get("1h"))
                if cand is not None:
                    w_act_1h = cand
                    break
        if w_act_1h is None:
            w_ivs = worker_halts.get(wid, fleet_halts)
            halted_1h = _overlap_seconds(w_ivs, win_1h_start, now)
            w_act_1h = max(0.0, 3600.0 - halted_1h) / 3600.0

        seen_total_ids: dict[str, int] = {}
        anon_verified_pts = 0
        for r in w_live_verified_rows:
            rpid = str(r.get("problem_id") or "")
            if rpid:
                seen_total_ids[rpid] = int(r["points"])
            else:
                anon_verified_pts += int(r["points"])
        for r in w_live_pending_rows:
            rpid = str(r.get("problem_id") or "")
            if rpid and rpid not in seen_total_ids:
                seen_total_ids[rpid] = int(r["points"])

        w_vel_src = (
            audit_by_worker.get(wid)
            if isinstance(audit_by_worker.get(wid), dict)
            else (comp_by_worker.get(wid) if isinstance(comp_by_worker.get(wid), dict) else {})
        )
        w_closing_total = (
            int(w_vel_src["closing_total"])
            if w_vel_src.get("closing_total") is not None
            else len(w_verified_rows)
        )
        w_closing_1h = (
            float(w_vel_src["closing_1h"])
            if w_vel_src.get("closing_1h") is not None
            else float(w_vel_src.get("1h") or 0.0)
        )
        w_closing_4h = (
            float(w_vel_src["closing_4h"])
            if w_vel_src.get("closing_4h") is not None
            else float(w_vel_src.get("4h") or 0.0)
        )
        w_closing_24h = (
            float(w_vel_src["closing_24h"])
            if w_vel_src.get("closing_24h") is not None
            else float(w_vel_src.get("24h") or 0.0)
        )

        by_worker[wid] = {
            "pending_points": sum(int(r["points"]) for r in w_live_pending_rows),
            "pending_points_has_estimates": w_pend_has_est,
            "stranded_points": sum(int(r["points"]) for r in w_stranded_pending_rows),
            "verified_points": sum(int(r["points"]) for r in w_live_verified_rows),
            "total_points": sum(seen_total_ids.values()) + anon_verified_pts,
            "pts_1h": _rate_pts_per_hour(w_1h_pts, w_act_1h, 1.0),
            "pts_1h_has_estimates": w_1h_has_est,
            "active_hours_1h": round(w_act_1h, 3),
            "local_verified_total": len(w_verified_rows),
            "closing_total": w_closing_total,
            "closing_1h": w_closing_1h,
            "closing_4h": w_closing_4h,
            "closing_24h": w_closing_24h,
            "direct_roots_total": int(w_vel_src.get("direct_roots_total") or 0),
            "unclosed_partial_total": int(w_vel_src.get("unclosed_partial_total") or 0),
            "pending_proofs": len(w_pending_rows),
            "reductions_total": int(
                ((audit_by_worker.get(wid) or {}).get("reductions_total"))
                if isinstance(audit_by_worker.get(wid), dict) and (audit_by_worker.get(wid) or {}).get("reductions_total") is not None
                else ((comp_by_worker.get(wid) or {}).get("reductions_total") or 0)
            ),
        }

    uncached_ids: list[str] = []
    seen_uncached: set[str] = set()
    for p in priced_handoffs:
        pid = p["problem_id"]
        if (
            pid not in credited_ids
            and p["source"] != "api"
            and not bool((pts_map.get(pid) or {}).get("in_negative_cache"))
            and pid not in seen_uncached
        ):
            seen_uncached.add(pid)
            uncached_ids.append(pid)
    for vr in priced_verified:
        pid = vr["problem_id"]
        if (
            pid
            and vr["source"] != "api"
            and not bool(vr.get("in_negative_cache"))
            and pid not in seen_uncached
        ):
            seen_uncached.add(pid)
            uncached_ids.append(pid)

    return {
        "pending_points_total": pending_total_pts,
        "pending_points_direct": pending_points_direct,
        "pending_points_step_held": pending_points_step_held,
        "pending_points_stranded": pending_points_stranded,
        "pending_points_has_estimates": pending_has_estimates,
        "pending_points_has_catalog_estimates": pending_has_catalog_estimates,
        "pending_points_has_fallback_estimates": pending_has_fallback_estimates,
        "verified_has_catalog_estimates": verified_has_catalog_estimates,
        "verified_has_fallback_estimates": verified_has_fallback_estimates,
        "pending_handoff_total": pending_total_proofs,
        "in_flight_count": in_flight_count,
        "pending_proofs_total": pending_total_proofs,
        "pending_proofs_queued": pending_queued,
        "pending_proofs_uploading": pending_uploading,
        "pending_proofs_sent": pending_sent,
        "pending_proofs_direct": pending_direct_n,
        "pending_proofs_step": pending_step_n,
        "pending_proofs_stranded": pending_stranded_n,
        "local_verified_total": len(verified_solves),
        "verified_solves_total": len(verified_solves),
        "closing_total": closing_total,
        "direct_roots_total": direct_roots_total,
        "closed_steps_total": closed_steps_total,
        "unclosed_partial_total": unclosed_partial_total,
        "verified_reductions_total": int(
            audit_fleet.get("total_reductions")
            if audit_fleet.get("total_reductions") is not None
            else (comp_fleet.get("total_reductions") or 0)
        ),
        "checks_1h": int(audit.get("checks_1h") or 0),
        "checks_pass_1h": int(audit.get("checks_pass_1h") or 0),
        "graduated_proofs_total": graduated_n,
        "pts_per_hour": pts_per_hour,
        "pts_per_hour_has_estimates": pts_per_hour_has_estimates,
        "solves_per_hour": solves_per_hour,
        "closing_solves_per_hour": closing_solves_per_hour,
        "raw_solves_per_hour": raw_solves_per_hour,
        "queued_verified_total": int(comp_fleet.get("queued_verified_total") or 0),
        "queued_verified_counts": dict(comp_fleet.get("queued_verified_counts") or {}) if isinstance(comp_fleet.get("queued_verified_counts"), dict) else {},
        "queued_verified_1h": float(comp_fleet.get("queued_verified_1h") or 0.0),
        "queued_verified_4h": float(comp_fleet.get("queued_verified_4h") or 0.0),
        "queued_verified_24h": float(comp_fleet.get("queued_verified_24h") or 0.0),
        "effective_closing_total": int(
            comp_fleet.get("effective_closing_total")
            if comp_fleet.get("effective_closing_total") is not None
            else (closing_total + int(comp_fleet.get("queued_verified_total") or 0))
        ),
        "effective_closing_1h": float(
            comp_fleet.get("effective_closing_1h")
            if comp_fleet.get("effective_closing_1h") is not None
            else closing_solves_per_hour["1h"]
        ),
        "effective_closing_4h": float(
            comp_fleet.get("effective_closing_4h")
            if comp_fleet.get("effective_closing_4h") is not None
            else closing_solves_per_hour["4h"]
        ),
        "effective_closing_24h": float(
            comp_fleet.get("effective_closing_24h")
            if comp_fleet.get("effective_closing_24h") is not None
            else closing_solves_per_hour["24h"]
        ),
        "site_upload_backoff": dict(audit.get("site_upload_backoff") or {}) if isinstance(audit.get("site_upload_backoff"), dict) else {},
        "rescue_summary": rescue_summary,
        "conversion_6h": conversion_6h,
        "local_queue_count": local_queue_count,
        "active_solvers_count": active_solvers,
        "active_cli_solvers_count": active_cli_solvers,
        "active_mcp_solvers_count": active_mcp_solvers,
        "configured_workers_count": configured_workers,
        "active_claims_count": active_claims,
        "by_worker": by_worker,
        "uncached_pending_ids": uncached_ids,
    }


# ---------- Side-Rail Overseer & Solver Feed Builders ----------

_SOLVER_EVENT_KINDS = frozenset(
    {
        "claim",
        "claim_release",
        "compile",
        "compile_lint_fail",
        "discover",
        "stage",
        "rescue_created",
        "rescue_claimed",
        "handoff",
        "atomic_handoff",
        "submit_ok",
        "atomic_submit_ok",
        "submit_fail",
        "submit_fail_no_transfer",
        "atomic_bundle_fail",
        "raced_mid_flight",
        "nudge_sent",
        "hygiene_soundness_alert",
        "pool_cooldown",
        "pool_cooldown_expired",
    }
)
_OVERSEER_HARNESS_KINDS = frozenset(
    {
        "nudge_sent",
        "hygiene_soundness_alert",
        "sys_nudge",
        "sys_harvest",
        "pool_cooldown",
        "pool_cooldown_expired",
        "bus_advisory",
    }
)
_CLEAR_FLAG_PREFIXES = ("NO_AUTO_FLAGS",)


def _is_real_flag(flag: Any) -> bool:
    s = str(flag or "").strip()
    if not s:
        return False
    return not any(s.startswith(pfx) for pfx in _CLEAR_FLAG_PREFIXES)


_RUNG_LABELS = {
    "1": "manual note",
    "2": "doc update",
    "3": "automated guard",
    "4": "built-in check",
}


def _clean_pause_reason(raw: Any) -> str:
    txt = str(raw or "").strip()
    txt = re.sub(r"^(?:PROJECT_PAUSED|PAUSED)\.flag\s*:\s*", "", txt, flags=re.I).strip()
    txt = re.sub(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z?\s*\|\s*", "", txt, flags=re.I).strip()
    return txt


def _is_empty_prune_event(ev: dict[str, Any]) -> bool:
    k = str(ev.get("kind") or "")
    if k not in ("prune_scratch", "prune_artifacts"):
        return False
    files = int(ev.get("files") or 0)
    reclaimed = _safe_finite_float(ev.get("reclaimed_mb")) or 0.0
    return files == 0 and reclaimed == 0.0


def _format_feed_entry_summary(ev: dict[str, Any]) -> tuple[str, str]:
    """Return `(severity, concise_summary)` for a telemetry event inside side-rail dropdowns."""
    k = str(ev.get("kind") or "")
    sev = "info"
    if k == "claim":
        return "info", f"Claimed {ev.get('problem') or '?'}"
    if k == "claim_release":
        rsn = str(ev.get("reason") or "").strip()
        return "muted", f"Released {ev.get('problem') or '?'}" + (f" ({rsn})" if rsn else "")
    if k == "compile":
        rc = ev.get("rc")
        prob = str(ev.get("problem") or ev.get("file") or "target")
        dur = ev.get("elapsed_sec")
        dur_txt = f", {float(dur):.1f}s" if isinstance(dur, (int, float)) else ""
        if rc is None or rc == 0:
            return "ok", f"Compiled {prob} (ok{dur_txt})"
        return "warn", f"Compile failed {prob} (code {rc}{dur_txt})"
    if k == "compile_lint_fail":
        return "warn", f"Lint failed {ev.get('problem') or ev.get('file') or ''}".strip()
    if k == "discover":
        cnt = ev.get("returned", 0)
        mode = str(ev.get("mode") or "")
        return "info", f"Discovered {cnt} target(s)" + (f" ({mode})" if mode else "")
    if k == "stage":
        return "info", f"Staged {ev.get('problem') or ev.get('file') or 'proof'}"
    if k == "rescue_created":
        return "warn", f"Saved partial proof to resume: {ev.get('problem') or ev.get('problem_id') or ev.get('bundle_id') or '?'}"
    if k == "rescue_claimed":
        return "info", f"Resumed partial proof: {ev.get('problem') or ev.get('problem_id') or ev.get('bundle_id') or '?'}"
    if k in ("handoff", "atomic_handoff"):
        return "ok", f"Handed off {ev.get('problem') or 'bundle'}"
    if k == "submit_ok":
        return "ok", f"Verified & queued {ev.get('problem') or 'batch'}"
    if k == "atomic_submit_ok":
        return "ok", f"Verified bundle & queued {ev.get('problem') or 'bundle'}"
    if k == "safety_trigger_incident":
        tw = _norm_worker_safe(ev.get("target_worker") or ev.get("worker"))
        ttype = str(ev.get("trigger_type") or "safety").strip()
        raw_t = ev.get("targets")
        t_txt = ", ".join(str(x) for x in raw_t[:2]) if isinstance(raw_t, list) else str(raw_t or "")
        who = f" solver-{tw}" if tw else ""
        tgt = f" ({t_txt})" if t_txt else ""
        return "err", f"Safety trigger [{ttype}]{who}{tgt}"[:140]
    if k == "submit_fail_no_transfer":
        prob = ev.get("problem") or ev.get("failed_item") or "batch"
        return "err", f"Failed (no transfer): {prob}"
    if k == "nudge_hook_fail":
        return "err", f"Nudge hook failed: {ev.get('reason') or ev.get('error') or 'error'}"
    if k == "submit_fail":
        rc = ev.get("rc")
        rc_txt = f" (code {rc})" if rc is not None and rc != 0 else ""
        return "err", f"Failed: submit {ev.get('problem') or ev.get('failed_item') or '?'}{rc_txt}"
    if k == "atomic_bundle_fail":
        rc = ev.get("rc")
        rc_txt = f" (code {rc})" if rc is not None and rc != 0 else ""
        return "err", f"Failed: bundle {ev.get('failed_item') or ev.get('problem') or 'bundle'}{rc_txt}"
    if "_fail" in k:
        prob = str(ev.get("problem") or ev.get("failed_item") or "").strip()
        return "err", f"Failed: {k.replace('_', ' ')}{f' {prob}' if prob else ''}"
    if k == "raced_mid_flight":
        return "warn", f"Solved elsewhere: {ev.get('problem') or '?'}"
    if k == "nudge_sent":
        s_val = str(ev.get("severity") or "warn").lower()
        sev = "err" if s_val == "urgent" else ("warn" if s_val in ("warn", "warning") else "info")
        return sev, f"Nudged solver-{ev.get('target_worker') or '?'} [{s_val}]"
    if k == "hygiene_soundness_alert":
        tw = ev.get("target_worker")
        ft = str(ev.get("file") or ev.get("problem") or "").strip()
        iss = ev.get("issues")
        iss_txt = ", ".join(str(x) for x in iss[:2]) if isinstance(iss, list) else str(iss or "")
        return "err", f"Soundness alert{f' solver-{tw}' if tw else ''}{f' {ft}' if ft else ''}{f': {iss_txt}' if iss_txt else ''}"
    if k == "race_check":
        api_ok = bool(ev.get("api_ok", True))
        raced = int(ev.get("raced") or 0)
        active = int(ev.get("active") or 0)
        clean = int(ev.get("clean") or 0)
        sev = "warn" if raced > 0 or not api_ok else "ok"
        if not api_ok:
            return sev, f"Conflict check unavailable ({active} active checked)"
        if raced > 0:
            return sev, f"Conflict check: {raced} solved elsewhere, {clean} still open ({active} checked)"
        return sev, f"Conflict check ok: {clean} still open ({active} checked)"
    if k == "race_check_ownerless_lock":
        return "warn", f"Stale unclaimed lock: {ev.get('problem') or '?'}"
    if k == "hygiene_reap":
        return "info", f"Cleaned up {ev.get('kind_reaped') or ev.get('target') or 'stale state'}"
    if k == "sys_nudge":
        tw = ev.get("target_worker")
        return "warn", f"Recurring issue noted{f' for solver-{tw}' if tw else ''} ({ev.get('category') or '?'})"
    if k == "sys_fix":
        rung_lvl = _RUNG_LABELS.get(str(ev.get("rung") or "").strip(), "")
        lvl_txt = f" ({rung_lvl})" if rung_lvl else ""
        return "ok", f"Preventive fix added{lvl_txt} ({ev.get('category') or '?'})"
    if k == "sys_harvest":
        sw = ev.get("source_worker")
        pat = str(ev.get("pattern") or "").strip()
        src_txt = f" from solver-{sw}" if sw else ""
        pat_txt = f": {pat}" if pat else ""
        return "ok", f"Shared win{src_txt}{pat_txt}"
    if k == "pool_cooldown":
        return "warn", f"Cooldown: {ev.get('target') or ev.get('pool') or '?'}"
    if k == "pool_cooldown_expired":
        return "info", f"Cooldown ended: {ev.get('target') or ev.get('pool') or '?'}"
    if k == "bus_advisory":
        topic = str(ev.get("event_type") or ev.get("topic") or "").strip()
        summary = str(ev.get("summary") or ev.get("message") or "").strip()
        tag = f" [{topic}]" if topic else ""
        body = f": {summary}" if summary else ""
        return "info", f"Cross-harness advisory{tag}{body}"[:140]
    if k == "throughput_asymmetry":
        return "warn", f"Throughput asymmetry: {ev.get('detail') or ''}"[:140]
    if k == "backlog_pressure":
        return "warn", f"Backlog pressure (pending={ev.get('pending', '?')})"
    if k == "queue_exhaustion_approaching":
        return "warn", f"Low queue ({ev.get('unclaimed', '?')} left)"
    if k == "block_external":
        return "err", f"External blocker: {ev.get('reason') or ''}"[:140]
    if k == "unblock_external":
        return "ok", "External blocker cleared"
    if k == "pause":
        clean = _clean_pause_reason(ev.get("reason"))
        low = clean.lower()
        if low == "gui_owner_pause":
            return "warn", "Paused from Fleet GUI"
        if low == "tray_owner_pause":
            return "warn", "Paused from system tray"
        if not clean or low == "owner_pause":
            return "warn", "Fleet paused"
        return "warn", f"Fleet paused ({clean})"
    if k == "resume":
        return "ok", "Fleet resumed"
    if k in ("prune_scratch", "prune_artifacts"):
        n = int(ev.get("files") or 0)
        mb = _safe_finite_float(ev.get("reclaimed_mb")) or 0.0
        noun = "old scratch file" if k == "prune_scratch" else "old staged file"
        plural = "" if n == 1 else "s"
        size_txt = f" ({mb:g} MiB)" if mb > 0 else ""
        return "info", f"Cleaned up {n} {noun}{plural}{size_txt}"
    return sev, k.replace("_", " ").capitalize()


def _tail_worker_log_lines(log_path: Path, max_lines: int = 6, max_chars: int = 140) -> list[str]:
    """Read-only cached tail of last 4 KiB of a CLI worker log, redacted and compact."""
    if is_link_or_junction(log_path):
        return []
    try:
        st = log_path.stat()
    except OSError:
        return []
    if not log_path.is_file():
        return []
    sig = (int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), int(getattr(st, "st_ino", 0) or 0))
    ck = os.path.normcase(str(log_path))
    with _LOG_TAIL_CACHE_LOCK:
        hit = _LOG_TAIL_CACHE.get(ck)
        if hit is not None and hit[0] == sig:
            return list(hit[1][-max_lines:])
    try:
        with log_path.open("rb") as fh:
            size = int(st.st_size)
            start = max(0, size - 4096)
            fh.seek(start)
            raw = fh.read(4096)
        decoded = redact_text_secrets(raw.decode("utf-8", errors="replace"))
        lines = [ln.strip() for ln in decoded.splitlines()]
        clean = [
            (ln[: max_chars - 1] + "…" if len(ln) > max_chars else ln)
            for ln in lines
            if ln and not ln.startswith("=== lts-fleet pool start @")
        ]
        res = clean[-max(6, max_lines) :]
        with _LOG_TAIL_CACHE_LOCK:
            if len(_LOG_TAIL_CACHE) > 64:
                _LOG_TAIL_CACHE.clear()
            _LOG_TAIL_CACHE[ck] = (sig, res)
        return list(res[-max_lines:])
    except OSError:
        return []


def _overseer_last_cycle_rc(rt_o: dict[str, Any]) -> int | None:
    for key in ("last_cycle_rc", "last_rc", "rc"):
        val = rt_o.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    return None


def build_overview_feeds(
    cfg: FleetConfig,
    *,
    audit: dict[str, Any],
    pools: list[dict[str, Any]],
    realtime_metrics: dict[str, Any],
    raw_events: list[dict[str, Any]],
    overseers_runtime: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build read-only AI `overseers` and `solvers` dropdown feeds grouped/sortable by harness and metrics."""
    now = time.time()
    rt_by_worker_meta: dict[str, dict[str, Any]] = {}
    pool_meta_by_name: dict[str, dict[str, Any]] = {}
    active_harnesses: list[str] = []
    seen_h: set[str] = set()

    for p in pools:
        if not isinstance(p, dict):
            continue
        pname = str(p.get("name") or "default").strip().lower()
        harness = str(p.get("harness") or "generic-mcp").strip().lower()
        pool_meta_by_name[pname] = p
        if harness not in seen_h:
            seen_h.add(harness)
            active_harnesses.append(harness)
        for rw in p.get("runtime_workers") or []:
            if isinstance(rw, dict) and rw.get("worker"):
                rt_by_worker_meta[str(rw["worker"])] = rw

    rt_worker_pts = (
        realtime_metrics.get("by_worker")
        if isinstance(realtime_metrics.get("by_worker"), dict)
        else {}
    )
    audit_halt = audit.get("halt") if isinstance(audit.get("halt"), dict) else {}
    fleet_blocked_ext = (
        bool(audit_halt.get("blocked_external"))
        if "blocked_external" in audit_halt
        else bool(audit.get("blocked_external"))
    )
    fleet_paused = (
        bool(audit_halt.get("paused"))
        if "paused" in audit_halt
        else bool(audit.get("paused"))
    )
    has_claims = cfg.paths.claims_dir.is_dir()

    # Single backward pass over raw_events for both solvers and overseers (avoids O(W*E) + O(H*E))
    configured_workers: list[str] = []
    for _w_obj in audit.get("workers") or []:
        if isinstance(_w_obj, dict):
            _nw = _norm_worker_safe(_w_obj.get("worker"))
            if _nw:
                configured_workers.append(_nw)
    solver_events_map: dict[str, list[dict[str, Any]]] = {w: [] for w in configured_workers}
    pending_solvers = set(solver_events_map.keys())
    worker_to_harness: dict[str, str] = {}
    for _w_obj in audit.get("workers") or []:
        if not isinstance(_w_obj, dict):
            continue
        _nw = _norm_worker_safe(_w_obj.get("worker"))
        if not _nw:
            continue
        _raw_pname = str(_w_obj.get("pool") or "").strip().lower()
        _is_uncfg = "UNCONFIGURED_WORKER" in (_w_obj.get("flags") or [])
        _pname = "" if _is_uncfg else (_raw_pname or ("" if len(pool_meta_by_name) > 1 else "default"))
        _p_rec = pool_meta_by_name.get(_pname) if _pname else {}
        _p_rec = _p_rec or {}
        _rt_rec = rt_by_worker_meta.get(_nw) or {}
        _h = str(_rt_rec.get("harness") or _w_obj.get("harness") or _p_rec.get("harness") or "generic-mcp").strip().lower()
        worker_to_harness[_nw] = _h
    overseer_raw_events_map: dict[str, list[dict[str, Any]]] = {h: [] for h in active_harnesses}
    pending_overseers = set(overseer_raw_events_map.keys())
    for ev in reversed(raw_events):
        if not pending_solvers and not pending_overseers:
            break
        if not isinstance(ev, dict):
            continue
        k = str(ev.get("kind") or "")
        if _is_empty_prune_event(ev):
            continue
        in_solver = k in _SOLVER_EVENT_KINDS
        in_ov = k in _OVERSEER_HARNESS_KINDS
        if not in_solver and not in_ov:
            continue
        ew = _norm_worker_safe(ev.get("worker"))
        tw = _norm_worker_safe(ev.get("target_worker"))
        sw = _norm_worker_safe(ev.get("source_worker"))
        ev_h = str(ev.get("source_harness") or ev.get("harness") or "").strip().lower()
        if in_solver and pending_solvers:
            matched_ws: set[str] = set()
            if ew in pending_solvers:
                matched_ws.add(ew)
            if tw in pending_solvers:
                matched_ws.add(tw)
            if matched_ws:
                ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts")) or 0.0
                sev, summary = _format_feed_entry_summary(ev)
                entry_s = {
                    "ts": str(ev.get("ts") or ""),
                    "ts_epoch": float(ts_ep),
                    "kind": k,
                    "severity": sev,
                    "summary": redact_text_secrets(summary),
                }
                for mw in matched_ws:
                    lst = solver_events_map[mw]
                    lst.append(entry_s)
                    if len(lst) >= 20:
                        pending_solvers.discard(mw)
        if in_ov and pending_overseers:
            matched_hs: set[str] = set()
            if ev_h in pending_overseers:
                matched_hs.add(ev_h)
            if tw and worker_to_harness.get(tw) in pending_overseers:
                matched_hs.add(worker_to_harness[tw])
            if sw and worker_to_harness.get(sw) in pending_overseers:
                matched_hs.add(worker_to_harness[sw])
            for mh in matched_hs:
                lst_h = overseer_raw_events_map[mh]
                lst_h.append(ev)
                if len(lst_h) >= 40:
                    pending_overseers.discard(mh)

    # Build solver feeds
    solvers: list[dict[str, Any]] = []
    workers_by_harness: dict[str, list[dict[str, Any]]] = {}

    for w_obj in audit.get("workers") or []:
        if not isinstance(w_obj, dict):
            continue
        w = _norm_worker_safe(w_obj.get("worker"))
        if not w:
            continue
        raw_pname = str(w_obj.get("pool") or "").strip().lower()
        is_uncfg = "UNCONFIGURED_WORKER" in (w_obj.get("flags") or [])
        pname = "" if is_uncfg else (raw_pname or ("" if len(pool_meta_by_name) > 1 else "default"))
        p_rec = (pool_meta_by_name.get(pname) or {}) if pname else {}
        rt_rec = rt_by_worker_meta.get(w) or {}
        harness = str(rt_rec.get("harness") or w_obj.get("harness") or p_rec.get("harness") or "generic-mcp").strip().lower()
        mode = str(rt_rec.get("mode") or p_rec.get("mode") or "mcp_attached")
        cli_running = bool(rt_rec.get("running"))

        claims = w_obj.get("active_claims") if isinstance(w_obj.get("active_claims"), list) else []
        cur_prob = str(claims[0].get("problem") or "") if (claims and isinstance(claims[0], dict)) else ""
        cur_age = claims[0].get("age_min") if (claims and isinstance(claims[0], dict)) else None

        w_vel = w_obj.get("verified_solves_per_hour") if isinstance(w_obj.get("verified_solves_per_hour"), dict) else {}
        w_stats = w_obj.get("window_stats") if isinstance(w_obj.get("window_stats"), dict) else {}
        w_pts = rt_worker_pts.get(w) if isinstance(rt_worker_pts.get(w), dict) else {}
        real_flags = [str(f) for f in (w_obj.get("flags") or []) if _is_real_flag(f)]

        compiles = int(w_stats.get("compile") or 0)
        compile_fails = int(w_stats.get("compile_fail") or 0)
        handoffs = int(w_stats.get("handoff") or 0)
        raw_solves_1h = float(w_vel.get("1h") or 0.0)
        raw_solves_4h = float(w_vel.get("4h") or 0.0)
        raw_solves_24h = float(w_vel.get("24h") or 0.0)
        raw_total_solves = int(w_vel.get("total") or 0)
        closing_1h = float(w_vel["closing_1h"]) if w_vel.get("closing_1h") is not None else raw_solves_1h
        closing_4h = float(w_vel["closing_4h"]) if w_vel.get("closing_4h") is not None else raw_solves_4h
        closing_24h = float(w_vel["closing_24h"]) if w_vel.get("closing_24h") is not None else raw_solves_24h
        closing_total = int(w_vel["closing_total"]) if w_vel.get("closing_total") is not None else raw_total_solves
        direct_roots_total = int(w_vel.get("direct_roots_total") or 0)
        unclosed_partial_total = int(w_vel.get("unclosed_partial_total") or 0)
        total_solves = closing_total

        ev_list = list(solver_events_map.get(w) or [])

        last_ev_ep = max((float(x["ts_epoch"]) for x in ev_list), default=0.0)
        last_ev_ts = next((x["ts"] for x in ev_list if float(x["ts_epoch"]) == last_ev_ep), "") if last_ev_ep > 0 else ""

        hb_age_min = w_obj.get("hb_age_min")
        if last_ev_ep == 0.0 and isinstance(hb_age_min, (int, float)):
            last_ev_ep = max(0.0, now - float(hb_age_min) * 60.0)

        has_ever_run = (
            cli_running
            or hb_age_min is not None
            or w_obj.get("idle_min") is not None
            or bool(w_obj.get("last_action"))
            or bool(claims)
            or bool(w_obj.get("active_compile_slot"))
            or total_solves > 0
            or compiles > 0
            or handoffs > 0
            or bool(ev_list)
        )
        w_state_raw = str(w_obj.get("state") or "").strip().upper()
        is_stalled = any(f.startswith("IDLE_OR_STALLED") for f in real_flags)
        if w_state_raw == "QUOTA_COOLDOWN" or w_obj.get("cooldown"):
            state_key = "cooldown"
        elif mode == "cli_dispatch" and not cli_running:
            state_key = "not_started" if not has_ever_run else "stopped"
        elif fleet_blocked_ext or w_state_raw == "BLOCKED_EXTERNAL":
            state_key = "blocked_external"
        elif fleet_paused or w_state_raw == "PAUSED":
            state_key = "paused"
        elif w_state_raw == "COMPILING" or w_obj.get("active_compile_slot"):
            state_key = "compiling"
        elif claims and is_stalled:
            state_key = "stalled"
        elif claims:
            state_key = "working"
        elif cli_running:
            state_key = "running"
        elif not has_ever_run:
            state_key = "not_started"
        else:
            state_key = "idle"

        log_daemon = f"pool_{pname}_{w}" if mode == "cli_dispatch" else ""
        log_tail: list[str] = []
        if mode == "cli_dispatch":
            lp_raw = rt_rec.get("log_path")
            lp = Path(str(lp_raw)) if lp_raw else (cfg.paths.daemon_logs_dir / f"pool_{pname}_{w}.log")
            log_tail = _tail_worker_log_lines(lp, max_lines=6)

        rec = {
            "id": f"solver:{w}",
            "worker": w,
            "label": f"solver-{w}",
            "pool": pname,
            "harness": harness,
            "mode": mode,
            "effective_model": str(rt_rec.get("effective_model") or ""),
            "effective_effort": str(rt_rec.get("effective_effort") or ""),
            "model_source": str(rt_rec.get("model_source") or "app_default"),
            "effort_source": str(rt_rec.get("effort_source") or "app_default"),
            "state": state_key,
            "cooldown": w_obj.get("cooldown"),
            "current_problem": cur_prob,
            "current_problem_age_min": cur_age,
            "flags": real_flags,
            "flag_count": len(real_flags),
            "alert_count": len(real_flags),
            "solves_1h": closing_1h,
            "solves_4h": closing_4h,
            "solves_24h": closing_24h,
            "total_solves": closing_total,
            "closing_1h": closing_1h,
            "closing_4h": closing_4h,
            "closing_24h": closing_24h,
            "closing_total": closing_total,
            "direct_roots_total": direct_roots_total,
            "unclosed_partial_total": unclosed_partial_total,
            "raw_solves_1h": raw_solves_1h,
            "raw_total_solves": raw_total_solves,
            "pending_points": int(w_pts.get("pending_points") or 0),
            "pending_points_has_estimates": bool(w_pts.get("pending_points_has_estimates")),
            "total_points": int(w_pts.get("total_points") or 0),
            "pts_1h": float(w_pts.get("pts_1h") or 0.0),
            "pts_1h_has_estimates": bool(w_pts.get("pts_1h_has_estimates")),
            "compiles": compiles,
            "compile_fails": compile_fails,
            "compile_pass": max(0, compiles - compile_fails),
            "checks_1h": int(w_stats.get("checks_1h") or 0),
            "checks_pass_1h": int(w_stats.get("checks_pass_1h") or 0),
            "reductions_total": int(w_vel.get("reductions_total") or 0),
            "active_compile_file": str(w_obj.get("active_compile_file") or ""),
            "active_compile_age_sec": int(w_obj.get("active_compile_age_sec") or 0),
            "handoffs": handoffs,
            "activity_score": compiles + handoffs + len(ev_list),
            "last_event_ts": last_ev_ts,
            "last_event_epoch": round(last_ev_ep, 2),
            "unread_inbox": int(w_obj.get("unread_inbox") or 0),
            "unread_inbox_ids": [str(x) for x in (w_obj.get("unread_inbox_ids") or []) if str(x)],
            "log_daemon": log_daemon,
            "log_tail": log_tail,
            "events": ev_list,
        }
        solvers.append(rec)
        workers_by_harness.setdefault(harness, []).append(rec)

    # Build per-harness AI Overseers reusing shared events readers and harness labels
    bus_entries = read_bus_events(cfg, limit=25) if has_claims else []
    ready_dir = cfg.paths.ready_prompts_dir
    ov_rt_by_harness = {
        str(o.get("harness") or "").strip().lower(): o
        for o in (overseers_runtime or [])
        if isinstance(o, dict)
    }
    overseers: list[dict[str, Any]] = []

    for h in active_harnesses:
        h_workers = workers_by_harness.get(h, [])
        h_worker_ids = {x["worker"] for x in h_workers}
        h_events: list[dict[str, Any]] = []
        seen_msg_ids: set[str] = set()
        seen_bus_keys: list[tuple[str, float]] = []

        if has_claims:
            for wid in sorted(h_worker_ids):
                try:
                    msgs = read_inbox(cfg, wid, unread_only=False, limit=4)
                except ValueError:
                    msgs = []
                parsed_msgs: list[tuple[float, dict[str, Any]]] = []
                for obj in msgs:
                    if not isinstance(obj, dict):
                        continue
                    ts_ep = _parse_iso_epoch(obj.get("ts_epoch")) or _parse_iso_epoch(obj.get("ts")) or 0.0
                    parsed_msgs.append((float(ts_ep), obj))
                parsed_msgs.sort(key=lambda pair: pair[0], reverse=True)
                for ts_ep, obj in parsed_msgs[:4]:
                    mid = str(obj.get("id") or "").strip()
                    if mid:
                        seen_msg_ids.add(mid)
                    sev_raw = str(obj.get("severity") or "info").lower()
                    sev = "err" if sev_raw == "urgent" else ("warn" if sev_raw in ("warn", "warning") else "info")
                    msg = redact_text_secrets(str(obj.get("message") or "").strip())
                    h_events.append(
                        {
                            "ts": str(obj.get("ts") or ""),
                            "ts_epoch": float(ts_ep),
                            "kind": "inbox_advisory",
                            "severity": sev,
                            "summary": f"Inbox [{sev_raw}] solver-{wid}: {msg[:110]}" if msg else f"Inbox advisory -> solver-{wid}",
                        }
                    )

        for be in bus_entries:
            if not isinstance(be, dict):
                continue
            be_h = str(be.get("source_harness") or be.get("harness") or "").strip().lower()
            be_w = _norm_worker_safe(be.get("worker") or be.get("target_worker"))
            if (be_h and be_h == h) or (be_w and be_w in h_worker_ids):
                ts_ep = _parse_iso_epoch(be.get("ts_epoch")) or _parse_iso_epoch(be.get("ts")) or 0.0
                btype = str(be.get("event_type") or be.get("type") or "BUS")
                bsum = redact_text_secrets(str(be.get("summary") or be.get("message") or btype))[:130]
                seen_bus_keys.append((btype.upper(), float(ts_ep)))
                h_events.append(
                    {
                        "ts": str(be.get("ts") or ""),
                        "ts_epoch": float(ts_ep),
                        "kind": "bus_advisory",
                        "severity": "info",
                        "summary": (
                            f"Cross-harness advisory [{btype}]: {bsum}"[:140]
                            if bsum
                            else f"Cross-harness advisory [{btype}]"
                        ),
                    }
                )

        for ev in overseer_raw_events_map.get(h) or []:
            k = str(ev.get("kind") or "")
            if k == "nudge_sent":
                mid = str(ev.get("msg_id") or "").strip()
                if mid:
                    if mid in seen_msg_ids:
                        continue
                    seen_msg_ids.add(mid)
            ts_ep = _parse_iso_epoch(ev.get("ts_epoch")) or _parse_iso_epoch(ev.get("ts")) or 0.0
            if k == "bus_advisory":
                btype_u = str(ev.get("event_type") or ev.get("topic") or "BUS").upper()
                if any(bt == btype_u and abs(bt_ep - float(ts_ep)) <= 5.0 for bt, bt_ep in seen_bus_keys):
                    continue
                seen_bus_keys.append((btype_u, float(ts_ep)))
            sev, summary = _format_feed_entry_summary(ev)
            h_events.append(
                {
                    "ts": str(ev.get("ts") or ""),
                    "ts_epoch": float(ts_ep),
                    "kind": k,
                    "severity": sev,
                    "summary": redact_text_secrets(summary),
                }
            )

        h_events.sort(key=lambda x: float(x["ts_epoch"]), reverse=True)
        h_events = h_events[:20]

        h_last_ep = max((float(x["ts_epoch"]) for x in h_events), default=0.0)
        h_last_ts = h_events[0]["ts"] if h_events else ""
        h_prompt_cand = ready_dir / f"overseer-{h}.md"
        prompt_file = f"overseer-{h}.md" if h_prompt_cand.is_file() else "overseer.md"
        has_prompt = (ready_dir / prompt_file).is_file()
        h_alert_count = sum(int(x["flag_count"]) for x in h_workers) + sum(
            int(x["unread_inbox"]) for x in h_workers
        )
        rt_o = ov_rt_by_harness.get(h) or {}
        ov_mode = str(rt_o.get("mode") or ("cli_dispatch" if h in CLI_DISPATCH_HARNESSES else "mcp_attached"))
        ov_running = bool(rt_o.get("running"))
        ov_bin_ok = bool(rt_o.get("binary_available"))
        ov_last_rc = _overseer_last_cycle_rc(rt_o)
        ov_rt_status = str(rt_o.get("status") or "").strip().lower()
        running_w = sum(1 for x in h_workers if x["state"] in ("working", "compiling", "running"))
        if ov_running:
            if (ov_last_rc is not None and ov_last_rc != 0) or ov_rt_status in ("degraded", "error", "failed"):
                ov_status = "degraded"
            else:
                ov_status = "live"
        elif ov_mode == "cli_dispatch" and (
            (ov_last_rc is not None and ov_last_rc != 0) or ov_rt_status in ("error", "failed")
        ):
            ov_status = "error"
        elif h_last_ep > 0 and (now - h_last_ep) <= 1800.0 and ov_mode != "cli_dispatch":
            ov_status = "active"
        elif ov_mode == "cli_dispatch":
            ov_status = "stopped"
        elif has_prompt:
            ov_status = "ready"
        else:
            ov_status = "idle"

        overseers.append(
            {
                "id": f"overseer:{h}",
                "label": f"{_HARNESS_LABELS.get(h, h.title())} Overseer",
                "harness": h,
                "kind": "harness_overseer",
                "mode": ov_mode,
                "running": ov_running,
                "binary_available": ov_bin_ok,
                "effective_model": str(rt_o.get("effective_model") or ""),
                "effective_effort": str(rt_o.get("effective_effort") or ""),
                "status": ov_status,
                "last_cycle_rc": ov_last_rc,
                "worker_count": len(h_workers),
                "running_workers": running_w,
                "solves_1h": round(sum(float(x["closing_1h"]) for x in h_workers), 1),
                "total_solves": sum(int(x["closing_total"]) for x in h_workers),
                "closing_1h": round(sum(float(x["closing_1h"]) for x in h_workers), 1),
                "closing_4h": round(sum(float(x["closing_4h"]) for x in h_workers), 1),
                "closing_total": sum(int(x["closing_total"]) for x in h_workers),
                "unclosed_partial_total": sum(int(x["unclosed_partial_total"]) for x in h_workers),
                "pending_points": sum(int(x["pending_points"]) for x in h_workers),
                "total_points": sum(int(x["total_points"]) for x in h_workers),
                "pts_1h": round(sum(float(x["pts_1h"]) for x in h_workers), 1),
                "alert_count": h_alert_count,
                "activity_score": len(h_events) + sum(int(x["compiles"]) for x in h_workers),
                "last_event_ts": h_last_ts,
                "last_event_epoch": round(h_last_ep, 2),
                "prompt_file": prompt_file,
                "log_daemon": f"overseer_{h}" if ov_mode == "cli_dispatch" else "",
                "events": h_events,
            }
        )

    return {"overseers": overseers, "solvers": solvers}
