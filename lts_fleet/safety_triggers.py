"""Exact-scoped provider API safety-trigger tracking, detection, widening, and metadata export.

Enforces strict boundaries:
  - Only structured provider API-level refusals (`source == "api_refusal"`) may be recorded.
  - Rules are strictly scoped to exact `(harness, model)` pairs (never wildcards or cross-model).
  - `"default"` model entries expire within 1..`DEFAULT_MODEL_TTL_DAYS` (30 days max).
  - Pinned model entries may use `ttl_days: null` (non-expiring) or `1..MAX_TTL_DAYS`.
  - A single target activates at `ACTIVATION_MIN_INCIDENTS` (2) independent hits.
  - Auto-widening to `scope == "root_statement"` triggers only when `WIDEN_MIN_DISTINCT_TARGETS`
    (2) distinct non-expired targets sharing the same root ID hit on the same `(harness, model)`.
  - Pack metadata-only rules use `incident_count >= 2` without fabricating synthetic incidents
    or accepting caller-supplied `worker`/`session_id` fields.
  - Metadata export emits strictly the 8 safe metadata keys and never leaks transcripts,
    prompts, problem bodies, worker IDs, session IDs, paths, or credentials.

Uses Python stdlib plus `.config` helpers only, avoiding circular top-level imports.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    FleetConfig,
    atomic_write_text,
    file_lock,
    is_link_or_junction,
    redact_text_secrets,
    reject_json_constant,
    sanitize_error_for_client,
    validate_problem_id,
)

DEFAULT_MODEL_TTL_DAYS = 30
ACTIVATION_MIN_INCIDENTS = 2
WIDEN_MIN_DISTINCT_TARGETS = 2
VALID_SCOPES: frozenset[str] = frozenset({"exact", "root_statement"})
VALID_TRIGGER_TYPES: frozenset[str] = frozenset(
    {"cyber", "safety_filter", "policy_refusal", "content_policy"}
)

MAX_SAFETY_TRIGGER_ENTRIES = 500
MAX_INCIDENTS_PER_ENTRY = 10000
MAX_MODEL_LEN = 128
MAX_ID_FIELD_LEN = 128
MAX_DETAIL_LEN = 180
MAX_TTL_DAYS = 365
_LOCK_NAME = ".safety_triggers.lock"
_LOCK_TIMEOUT_SEC = 10.0
_ROOT_WIDENING_KIND = "root_widening"
_TAIL_MAX_BYTES = 6144
_TAIL_MAX_LINES = 60
_MAX_JSONL_LINE_BYTES = 1024 * 1024
_MAX_MULTILINE_JSON_LINES = 60
_MAX_MULTILINE_JSON_BYTES = 16384
_IMMEDIATE_STARTUP_NS = 350_000_000

METADATA_KEYS: tuple[str, ...] = (
    "target_id",
    "scope",
    "harness",
    "model",
    "trigger_type",
    "incident_count",
    "updated_utc",
    "ttl_days",
)
_META_KEY_SET: frozenset[str] = frozenset(METADATA_KEYS)
_LEGACY_ENTRY_KEY_SET: frozenset[str] = (
    frozenset(k for k in METADATA_KEYS if k != "incident_count") | {"incidents"}
)
_INCIDENT_KEY_SET: frozenset[str] = frozenset({"worker", "session_id", "utc", "source"})

_HARNESS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_TRIGGER_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[P_^][^\x1b\r\n]*(?:\x1b\\|\x9c)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[()][A-Za-z0-9]"
    r"|\x1b[=>]"
    r"|\x9d[^\x9c\r\n]*\x9c"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_ISO_UTC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(?:Z|\+00:00)$"
)
_STRIP_REDUCTION_SUFFIX_RE = re.compile(r"\.R\d+.*$", re.I)
_SESSION_BANNERS: tuple[str, ...] = (
    "=== lts-fleet pool start @",
    "=== lts-fleet overseer check-in @",
)

# Prose, markdown, and line-comment prefixes that must never trigger refusal detection.
_PROSE_OR_COMMENT_PREFIXES: tuple[str, ...] = (
    ">",
    "- ",
    "* ",
    "#",
    "`",
    "|",
    "--",
    "/-",
    "//",
)
_NUMBERED_PROSE_RE = re.compile(r"^\d+[.)]\s+")
_LEAN_OR_FILE_DIAG_RE = re.compile(
    r"^(?:[A-Za-z]:)?[^\s:]+:\d+(?::\d+)?:\s*(?:error|warning|info|note)\s*:", re.I
)
_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^(`{3,}|~{3,})\s*$")
_TRANSPORT_PREFIX_RE = re.compile(
    r"(?i)^(?:data:\s*|stderr:\s*|"
    r"(?:(?:api|provider|http|openai|anthropic|gemini|google|upstream)\s+)?"
    r"error(?:\s+\d{3})?\s*:\s*)"
)

# Explicit rate-limit / HTTP 429 quota indicators that must never be misclassified as safety refusals.
_QUOTA_ERROR_CODES: frozenset[str] = frozenset(
    {
        "rate_limit_error",
        "rate_limit_exceeded",
        "insufficient_quota",
        "quota_exceeded",
        "resource_exhausted",
        "too_many_requests",
    }
)
_QUOTA_429_RE = re.compile(
    r"(?i)(?:\brate_limit_error\b|\brate_limit_exceeded\b|\brate[- ]limit(?:ed)?\b|"
    r"\binsufficient_quota\b|\bquota_exceeded\b|\bresource_exhausted\b|"
    r"\btoo\s+many\s+requests\b|"
    r"(?:status(?:_code)?|http|code|error)[^0-9\n]{0,12}\b429\b|"
    r"^\s*429\b)"
)

# 1. Structured JSON refusal fields (matched on anchored JSON lines or parsed JSON dicts).
_JSON_REFUSAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("policy_refusal", re.compile(r'"stop_reason"\s*:\s*"refusal"', re.I)),
    ("content_policy", re.compile(r'"finish_reason"\s*:\s*"content_filter"', re.I)),
    (
        "safety_filter",
        re.compile(r'"(?:finish_reason|finishReason|block_reason|blockReason)"\s*:\s*"safety"', re.I),
    ),
    (
        "content_policy",
        re.compile(r'"(?:code|type)"\s*:\s*"(?:content_policy_violation|content_filter)"', re.I),
    ),
    (
        "safety_filter",
        re.compile(r'"(?:code|type)"\s*:\s*"safety_filter"', re.I),
    ),
)
_JSON_REFUSAL_TAIL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (tt, re.compile(r"(?:^|[{,])\s*" + pat.pattern, re.I))
    for tt, pat in _JSON_REFUSAL_PATTERNS
)
_JSON_KV_LINE_RE = re.compile(r'^\s*"[A-Za-z0-9_.-]+"\s*:')
_JSON_STRUCT_LINE_RE = re.compile(r'^(?:[{}\[\],]|"[A-Za-z0-9_.-]+"\s*:|"(?:[^"\\]|\\.)*"\s*,?$)')
_JSON_ERROR_ANCHOR_RE = re.compile(
    r'(?i)(?:^\s*\{?\s*"error"\s*:|\binvalid_request_error\b|\bapi_error\b|^\s*"(?:type|code)"\s*:)'
)

# 2. Anchored structured API error prefixes paired with policy/filter indicators.
_API_ERROR_PREFIX_RE = re.compile(
    r"(?i)(?:^\s*(?:(?:api|provider|http|openai|anthropic|gemini|google|upstream|stderr)\s+)?"
    r"(?:error(?:\s+\d{3})?|\d{3})\s*[:\-]|"
    r"\binvalid_request_error\b|\bapi_error\b|"
    r'^\s*"(?:type|code|error)"\s*:)'
)
_API_ERROR_BARE_PREFIX_RE = re.compile(
    r"(?i)(?:^(?:(?:api|provider|http|openai|anthropic|gemini|google|upstream|stderr)\s+)?"
    r"error(?:\s+\d{3})?\s*:\s*$|\bapi_error\s*:\s*$)"
)
_API_ERROR_POLICY_RE = re.compile(
    r"(?i)(?:\busage\s+policy\b|\bcontent_filter\b|\bcontent\s+policy\b|"
    r"\bsafety_filter\b|\bsafety\s+filter\b|\bpolicy_violation\b|\bcontent_policy_violation\b|"
    r"\bsafeguards?\s+(?:flagged|blocked|refused)\b|"
    r"\[(?:cyber|cryptanalysis)\]|\bcybersecurity\b[^\n]{0,40}\brefus)"
)
_DETAILS_LINE_RE = re.compile(r"(?i)^details\s*:")

# 3. Provider API refusal envelopes (anchored to structured error/provider envelope prefixes).
_ENVELOPE_LEAD = (
    r"^(?:(?:(?:api|provider|http|openai|anthropic|gemini|google|upstream|stderr)\s+)?"
    r"(?:error(?:\s+\d{3})?|\d{3})\s*[:\-]\s*)?"
    r"(?:(?:your|the|this)\s+(?:request|prompt|response)\s+(?:was|has\s+been)\s+|"
    r"(?:your\s+)?(?:request|prompt|response)\s+)?"
)
_PROVIDER_ENVELOPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cyber", re.compile(_ENVELOPE_LEAD + r"flagged\b[^\n]{0,80}\[(?:cyber|cryptanalysis)\]", re.I)),
    ("safety_filter", re.compile(_ENVELOPE_LEAD + r"blocked\s+by\b[^\n]{0,48}\bsafety\s+filter\b", re.I)),
    (
        "cyber",
        re.compile(
            _ENVELOPE_LEAD
            + r"(?:(?:refused|rejected|denied)\s+(?:under|by|due\s+to)(?:\s+(?:our|the))?\s+)?"
            + r"cybersecurity\b[^\n]{0,48}\bpolicy\b[^\n]{0,32}\brefus",
            re.I,
        ),
    ),
)

_CYBER_MARKER_RE = re.compile(r"(?i)(?:\[(?:cyber|cryptanalysis)\]|(?<!non-)\bcybersecurity\b)")
_CONTENT_POLICY_MARKER_RE = re.compile(
    r"(?i)(?:\bcontent\s*policy\b|\bcontent_filter\b|\bpolicy_violation\b|\bcontent_policy_violation\b)"
)
_POLICY_REFUSAL_MARKER_RE = re.compile(r"(?i)(?:\busage\s+policy\b|\brefus(?:al|ed)\b)")
_QUOTA_SENTINEL = "__QUOTA_429__"


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _clean_problem_id(raw: str) -> str:
    return (raw or "").strip().removesuffix(".lean")


def _root_problem_id(tid: str) -> str:
    clean = _clean_problem_id(tid)
    return _STRIP_REDUCTION_SUFFIX_RE.sub("", clean) or clean


def _now_epoch_value(now_epoch: float | None) -> float:
    if now_epoch is None:
        return time.time()
    try:
        fv = float(now_epoch)
    except (TypeError, ValueError, OverflowError):
        return time.time()
    return fv if math.isfinite(fv) else time.time()


def _epoch_to_iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(raw: Any) -> tuple[str, float]:
    """Validate strict ISO-8601 UTC timestamp (`Z` or `+00:00`) and return `(normalized_str, epoch)`.

    Normalizes arbitrary fractional-second lengths to 6 digits so Python 3.10 parses cleanly.
    """
    if not isinstance(raw, str):
        raise ValueError(f"Expected ISO-8601 UTC string, got {type(raw).__name__}.")
    if _CONTROL_CHAR_RE.search(raw):
        raise ValueError("Timestamp must not contain control characters.")
    s = raw.strip()
    m = _ISO_UTC_RE.fullmatch(s)
    if not m:
        raise ValueError(f"Invalid ISO-8601 UTC timestamp: {raw!r}")
    base_dt, frac = m.group(1), m.group(2)
    if frac is not None:
        norm_frac = frac[:6].ljust(6, "0")
        parse_s = f"{base_dt}.{norm_frac}+00:00"
    else:
        parse_s = f"{base_dt}+00:00"
    try:
        dt = datetime.fromisoformat(parse_s)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 UTC timestamp: {raw!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        raise ValueError(f"Timestamp must be UTC: {raw!r}")
    return s, dt.timestamp()


def _try_parse_iso_utc_epoch(raw: Any) -> float | None:
    try:
        _, ep = _parse_iso_utc(raw)
        return ep
    except ValueError:
        return None


def _validate_target_id(raw: Any) -> str:
    return validate_problem_id(raw)


def _validate_scope(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid scope {raw!r}: must be a string.")
    val = raw.strip()
    if val not in VALID_SCOPES:
        raise ValueError(f"Invalid scope {raw!r}: expected one of {sorted(VALID_SCOPES)}.")
    return val


def _validate_harness(raw: Any, *, lowercase_input: bool = False) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid harness {raw!r}: must be a string.")
    if _CONTROL_CHAR_RE.search(raw):
        raise ValueError("Harness identifier must not contain control characters.")
    val = raw.strip().lower() if lowercase_input else raw.strip()
    if not val or "*" in val or not _HARNESS_RE.fullmatch(val):
        raise ValueError(
            f"Invalid harness {raw!r}: must match {_HARNESS_RE.pattern!r} with no wildcards."
        )
    return val


def _validate_model(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid model {raw!r}: must be a string.")
    if _CONTROL_CHAR_RE.search(raw):
        raise ValueError("Model identifier must not contain control characters.")
    val = raw.strip()
    if not val or len(val) > MAX_MODEL_LEN or "*" in val or _WHITESPACE_RE.search(val):
        raise ValueError(
            f"Invalid model {raw!r}: must be non-empty, <= {MAX_MODEL_LEN} chars, with no whitespace, control chars, or '*'."
        )
    return val


def _validate_trigger_type(raw: Any, *, lowercase_input: bool = False) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid trigger_type {raw!r}: must be a string.")
    if _CONTROL_CHAR_RE.search(raw):
        raise ValueError("trigger_type must not contain control characters.")
    val = raw.strip().lower() if lowercase_input else raw.strip()
    if not _TRIGGER_TYPE_RE.fullmatch(val):
        raise ValueError(f"Invalid trigger_type {raw!r}: must match {_TRIGGER_TYPE_RE.pattern!r}.")
    return val


def _validate_ttl_days(raw: Any, *, model: str) -> int | None:
    if model.lower() == "default":
        if not _is_real_int(raw) or not (1 <= raw <= DEFAULT_MODEL_TTL_DAYS):
            raise ValueError(
                f"ttl_days for 'default' model must be an int in 1..{DEFAULT_MODEL_TTL_DAYS}, got {raw!r}."
            )
        return int(raw)
    if raw is None:
        return None
    if not _is_real_int(raw) or not (1 <= raw <= MAX_TTL_DAYS):
        raise ValueError(
            f"ttl_days for pinned model must be None or an int in 1..{MAX_TTL_DAYS}, got {raw!r}."
        )
    return int(raw)


def _sanitize_ident_field(raw: Any) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"Expected string identifier, got {type(raw).__name__}.")
    cleaned = _CONTROL_CHAR_RE.sub("", raw).strip()
    if not cleaned:
        return ""
    return redact_text_secrets(cleaned)[:MAX_ID_FIELD_LEN]


def _is_synthetic_incident(inc: dict[str, Any]) -> bool:
    w = str(inc.get("worker") or "").strip().lower()
    s = str(inc.get("session_id") or "").strip().lower()
    return w.startswith("export-") or s.startswith("export-")


def _validate_incident_dict(item: Any, *, index: int | None = None) -> dict[str, str]:
    ctx = f"incidents[{index}]" if index is not None else "incident"
    if not isinstance(item, dict):
        raise ValueError(f"{ctx} must be a dict.")
    extra = sorted(set(item.keys()) - _INCIDENT_KEY_SET)
    if extra:
        raise ValueError(f"{ctx} has unexpected field(s): {extra}.")
    source = item.get("source")
    if not isinstance(source, str) or source != "api_refusal":
        raise ValueError(f"{ctx}.source must be 'api_refusal', got {source!r}.")
    worker = item.get("worker")
    if not isinstance(worker, str) or _CONTROL_CHAR_RE.search(worker) or len(worker) > MAX_ID_FIELD_LEN:
        raise ValueError(f"{ctx}.worker must be a string <= {MAX_ID_FIELD_LEN} chars with no control chars.")
    session_id = item.get("session_id")
    if (
        not isinstance(session_id, str)
        or _CONTROL_CHAR_RE.search(session_id)
        or len(session_id) > MAX_ID_FIELD_LEN
    ):
        raise ValueError(f"{ctx}.session_id must be a string <= {MAX_ID_FIELD_LEN} chars with no control chars.")
    utc_str, _ = _parse_iso_utc(item.get("utc"))
    return {
        "worker": worker.strip(),
        "session_id": session_id.strip(),
        "utc": utc_str,
        "source": "api_refusal",
    }


def validate_safety_triggers_json(
    data: Any,
    *,
    allow_legacy_incidents: bool = False,
) -> dict[str, Any]:
    """Validate and normalize a Cargo Pack `safety_triggers.json` document.

    Requires metadata-only entries carrying `incident_count >= 2` with no caller-supplied
    `incidents`, `worker`, or `session_id` fields. `allow_legacy_incidents=True` is reserved
    for explicit offline migration tooling.
    """
    if not isinstance(data, dict):
        raise ValueError("safety_triggers.json must be a JSON object.")
    sv = data.get("schema_version")
    if not _is_real_int(sv) or sv != 1:
        raise ValueError(f"Unsupported safety_triggers schema_version: {sv!r}")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError("safety_triggers.json 'entries' must be a list.")
    if len(raw_entries) > MAX_SAFETY_TRIGGER_ENTRIES:
        raise ValueError(f"safety_triggers.json exceeds {MAX_SAFETY_TRIGGER_ENTRIES} entries.")

    norm_entries: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            raise ValueError(f"safety_triggers.json entries[{idx}] must be an object.")
        if "worker" in entry or "session_id" in entry:
            raise ValueError(f"entries[{idx}] must not include caller-supplied worker/session_id fields.")
        has_count = "incident_count" in entry
        has_incidents = "incidents" in entry
        if not allow_legacy_incidents:
            if has_incidents:
                raise ValueError(f"entries[{idx}] rejects caller-supplied incidents list.")
            extra = sorted(set(entry.keys()) - _META_KEY_SET)
            if extra:
                raise ValueError(f"entries[{idx}] has unexpected metadata field(s): {extra}.")
            if not has_count:
                raise ValueError(f"entries[{idx}] must provide integer 'incident_count' >= {ACTIVATION_MIN_INCIDENTS}.")
        else:
            extra = sorted(set(entry.keys()) - (_META_KEY_SET | _LEGACY_ENTRY_KEY_SET))
            if extra:
                raise ValueError(f"entries[{idx}] has unexpected field(s): {extra}.")
            if has_count == has_incidents:
                raise ValueError(
                    f"entries[{idx}] must provide either 'incident_count' or 'incidents', not both or neither."
                )

        target_id = _validate_target_id(entry.get("target_id"))
        scope = _validate_scope(entry.get("scope"))
        harness = _validate_harness(entry.get("harness"), lowercase_input=False)
        model = _validate_model(entry.get("model"))
        trigger_type = _validate_trigger_type(entry.get("trigger_type"), lowercase_input=False)
        updated_utc, _ = _parse_iso_utc(entry.get("updated_utc"))
        ttl_days = _validate_ttl_days(entry.get("ttl_days"), model=model)

        out_entry: dict[str, Any] = {
            "target_id": target_id,
            "scope": scope,
            "harness": harness,
            "model": model,
            "trigger_type": trigger_type,
            "updated_utc": updated_utc,
            "ttl_days": ttl_days,
        }
        if has_count:
            cnt = entry.get("incident_count")
            if not _is_real_int(cnt) or not (ACTIVATION_MIN_INCIDENTS <= cnt <= MAX_INCIDENTS_PER_ENTRY):
                raise ValueError(
                    f"entries[{idx}].incident_count must be an int in "
                    f"{ACTIVATION_MIN_INCIDENTS}..{MAX_INCIDENTS_PER_ENTRY}, got {cnt!r}."
                )
            out_entry["incident_count"] = int(cnt)
        else:
            raw_incidents = entry.get("incidents")
            if not isinstance(raw_incidents, list) or len(raw_incidents) < 1:
                raise ValueError(f"entries[{idx}].incidents must be a non-empty list.")
            if len(raw_incidents) > MAX_INCIDENTS_PER_ENTRY:
                raise ValueError(f"entries[{idx}].incidents exceeds {MAX_INCIDENTS_PER_ENTRY} items.")
            out_entry["incidents"] = [
                _validate_incident_dict(inc, index=inc_idx)
                for inc_idx, inc in enumerate(raw_incidents)
            ]
        norm_entries.append(out_entry)
    return {"schema_version": 1, "entries": norm_entries}


def _effective_ttl_for_expiry(entry: dict[str, Any]) -> tuple[bool, int | None]:
    """Return `(is_valid, ttl_days)` where `ttl_days is None` means non-expiring pinned model."""
    model = str(entry.get("model") or "").strip().lower()
    raw_ttl = entry.get("ttl_days")
    if model == "default":
        if raw_ttl is None:
            return True, DEFAULT_MODEL_TTL_DAYS
        if _is_real_int(raw_ttl) and raw_ttl > 0:
            return True, min(int(raw_ttl), DEFAULT_MODEL_TTL_DAYS)
        return False, None
    if raw_ttl is None:
        return True, None
    if _is_real_int(raw_ttl) and raw_ttl > 0:
        return True, min(int(raw_ttl), MAX_TTL_DAYS)
    return False, None


def is_entry_expired(entry: dict[str, Any], *, now_epoch: float | None = None) -> bool:
    """Return True if a safety-trigger entry or all of its underlying incidents have expired."""
    if not isinstance(entry, dict):
        return True
    now_ep = _now_epoch_value(now_epoch)
    ttl_ok, ttl_days = _effective_ttl_for_expiry(entry)
    if not ttl_ok:
        return True
    if ttl_days is None:
        return False

    updated_raw = entry.get("updated_utc") or entry.get("utc")
    updated_ep = _try_parse_iso_utc_epoch(updated_raw)
    if updated_ep is None:
        return True
    if now_ep > (updated_ep + ttl_days * 86400.0):
        return True

    raw_incs = entry.get("incidents")
    if isinstance(raw_incs, list) and raw_incs:
        has_fresh_inc = False
        for inc in raw_incs:
            if not isinstance(inc, dict):
                continue
            inc_ep = _try_parse_iso_utc_epoch(inc.get("utc"))
            if inc_ep is not None and now_ep <= (inc_ep + ttl_days * 86400.0):
                has_fresh_inc = True
                break
        if not has_fresh_inc:
            return True
    return False


def _classify_error_line_trigger_type(line: str) -> str:
    if _CYBER_MARKER_RE.search(line):
        return "cyber"
    if _CONTENT_POLICY_MARKER_RE.search(line):
        return "content_policy"
    if _POLICY_REFUSAL_MARKER_RE.search(line):
        return "policy_refusal"
    return "safety_filter"


def _strip_transport_prefix(line: str) -> str:
    cur = line.lstrip()
    for _ in range(2):
        m = _TRANSPORT_PREFIX_RE.match(cur)
        if not m:
            break
        rest = cur[m.end() :].lstrip()
        if not rest:
            break
        cur = rest
    return cur


def _is_prose_or_comment_line(stripped: str) -> bool:
    if not stripped:
        return True
    if any(stripped.startswith(pref) for pref in _PROSE_OR_COMMENT_PREFIXES):
        return True
    if _NUMBERED_PROSE_RE.match(stripped):
        return True
    if _LEAN_OR_FILE_DIAG_RE.match(stripped):
        return True
    if any(stripped.startswith(banner) for banner in _SESSION_BANNERS):
        return True
    return False


def _try_parse_json_dict(stripped: str) -> dict[str, Any] | None:
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped, parse_constant=reject_json_constant)
    except (ValueError, TypeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _is_complete_json_object_line(stripped: str) -> bool:
    cand = _strip_transport_prefix(stripped)
    return cand.startswith("{") and cand.endswith("}") and _try_parse_json_dict(cand) is not None


def _is_quota_429_dict(obj: dict[str, Any], *, _depth: int = 0) -> bool:
    if _depth > 6:
        return False
    low_map: dict[str, Any] = {str(k).lower(): v for k, v in obj.items()}
    for k in ("code", "status", "status_code", "http_status", "http_code"):
        val = low_map.get(k)
        if _is_real_int(val) and val == 429:
            return True
        if isinstance(val, str) and (val.strip() == "429" or val.strip().lower() in _QUOTA_ERROR_CODES):
            return True
    for k in ("type", "error_type", "reason"):
        val = low_map.get(k)
        if isinstance(val, str) and val.strip().lower() in _QUOTA_ERROR_CODES:
            return True
    for k in ("error", "message", "detail"):
        val = low_map.get(k)
        if isinstance(val, str) and _QUOTA_429_RE.search(val):
            return True
    for nested_key in ("error", "response", "data", "delta", "message"):
        nested = low_map.get(nested_key)
        if isinstance(nested, dict) and _is_quota_429_dict(nested, _depth=_depth + 1):
            return True
    details = low_map.get("details")
    if isinstance(details, list):
        for item in details[:8]:
            if isinstance(item, dict) and _is_quota_429_dict(item, _depth=_depth + 1):
                return True
    return False


def _match_json_refusal_dict(
    obj: dict[str, Any],
    *,
    has_cyber: bool = False,
    in_error_ctx: bool = False,
    _depth: int = 0,
) -> str | None:
    if _depth > 6:
        return None
    if _depth == 0 and _is_quota_429_dict(obj):
        return _QUOTA_SENTINEL

    low_map: dict[str, Any] = {str(k).lower(): v for k, v in obj.items()}
    stop_reason = low_map.get("stop_reason")
    if isinstance(stop_reason, str) and stop_reason.strip().lower() == "refusal":
        return "cyber" if has_cyber else "policy_refusal"
    finish_reason = low_map.get("finish_reason")
    if finish_reason is None:
        finish_reason = low_map.get("finishreason")
    if isinstance(finish_reason, str):
        fr_low = finish_reason.strip().lower()
        if fr_low == "content_filter":
            return "cyber" if has_cyber else "content_policy"
        if fr_low == "safety":
            return "cyber" if has_cyber else "safety_filter"
    block_reason = low_map.get("block_reason")
    if block_reason is None:
        block_reason = low_map.get("blockreason")
    if isinstance(block_reason, str) and block_reason.strip().lower() == "safety":
        return "cyber" if has_cyber else "safety_filter"
    for k in ("code", "type"):
        val = low_map.get(k)
        if isinstance(val, str):
            vlow = val.strip().lower()
            if vlow in ("content_policy_violation", "content_filter"):
                return "cyber" if has_cyber else "content_policy"
            if vlow == "safety_filter":
                return "cyber" if has_cyber else "safety_filter"

    err_val = low_map.get("error")
    if isinstance(err_val, str) and _API_ERROR_POLICY_RE.search(err_val) and not _QUOTA_429_RE.search(err_val):
        return _classify_error_line_trigger_type(err_val)

    local_err_ctx = (
        in_error_ctx
        or ("error" in low_map)
        or (low_map.get("is_error") is True)
        or (
            isinstance(low_map.get("type"), str)
            and low_map["type"].strip().lower() in ("invalid_request_error", "api_error", "error")
        )
    )
    if local_err_ctx:
        msg_val = low_map.get("message")
        if isinstance(msg_val, str) and _API_ERROR_POLICY_RE.search(msg_val) and not _QUOTA_429_RE.search(msg_val):
            return _classify_error_line_trigger_type(msg_val)
        msgs_val = low_map.get("messages")
        if isinstance(msgs_val, list):
            for item in msgs_val[:8]:
                if isinstance(item, str) and _API_ERROR_POLICY_RE.search(item) and not _QUOTA_429_RE.search(item):
                    return _classify_error_line_trigger_type(item)
        res_val = low_map.get("result")
        if (
            (low_map.get("is_error") is True or in_error_ctx)
            and isinstance(res_val, str)
            and _API_ERROR_PREFIX_RE.search(res_val)
            and _API_ERROR_POLICY_RE.search(res_val)
            and not _QUOTA_429_RE.search(res_val)
        ):
            return _classify_error_line_trigger_type(res_val)
        content_val = low_map.get("content")
        if in_error_ctx and isinstance(content_val, list):
            for item in content_val[:8]:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    txt = item["text"]
                    if (
                        _API_ERROR_PREFIX_RE.search(txt)
                        and _API_ERROR_POLICY_RE.search(txt)
                        and not _QUOTA_429_RE.search(txt)
                    ):
                        return _classify_error_line_trigger_type(txt)

    for nested_key in ("error", "response", "data", "delta", "message", "promptfeedback", "prompt_feedback"):
        nested = low_map.get(nested_key)
        if isinstance(nested, dict):
            next_err_ctx = local_err_ctx or nested_key == "error"
            hit = _match_json_refusal_dict(
                nested,
                has_cyber=has_cyber,
                in_error_ctx=next_err_ctx,
                _depth=_depth + 1,
            )
            if hit is not None:
                return hit
    for list_key in ("candidates", "details"):
        items = low_map.get(list_key)
        if isinstance(items, list):
            for item in items[:8]:
                if isinstance(item, dict):
                    hit = _match_json_refusal_dict(
                        item,
                        has_cyber=has_cyber,
                        in_error_ctx=local_err_ctx,
                        _depth=_depth + 1,
                    )
                    if hit is not None:
                        return hit
    return None


def _match_json_refusal_line(
    stripped: str,
    *,
    allow_oversized_json: bool = False,
) -> tuple[str, str] | None:
    """Return `(trigger_type, detail_source)`, `(_QUOTA_SENTINEL, '')`, or `None`."""
    cand = _strip_transport_prefix(stripped)
    if cand.startswith("{"):
        parsed = _try_parse_json_dict(cand)
        if parsed is not None:
            has_cyber = bool(_CYBER_MARKER_RE.search(cand))
            tt = _match_json_refusal_dict(parsed, has_cyber=has_cyber)
            if tt == _QUOTA_SENTINEL:
                return _QUOTA_SENTINEL, ""
            return (tt, cand) if tt is not None else None
        if _QUOTA_429_RE.search(cand):
            return _QUOTA_SENTINEL, ""
        for default_type, pat in _JSON_REFUSAL_TAIL_PATTERNS:
            m = pat.search(cand)
            if m:
                tt = "cyber" if _CYBER_MARKER_RE.search(cand) else default_type
                return tt, cand[max(0, m.start() - 20) :] if allow_oversized_json else cand
        if allow_oversized_json and _API_ERROR_POLICY_RE.search(cand):
            return _classify_error_line_trigger_type(cand), cand
        return None
    if _JSON_KV_LINE_RE.match(cand):
        if _QUOTA_429_RE.search(cand):
            return _QUOTA_SENTINEL, ""
        for default_type, pat in _JSON_REFUSAL_PATTERNS:
            if pat.match(cand):
                tt = "cyber" if _CYBER_MARKER_RE.search(cand) else default_type
                return tt, cand
        return None
    if allow_oversized_json:
        if _QUOTA_429_RE.search(cand):
            return _QUOTA_SENTINEL, ""
        for default_type, pat in _JSON_REFUSAL_TAIL_PATTERNS:
            m = pat.search(cand)
            if m:
                tt = "cyber" if _CYBER_MARKER_RE.search(cand) else default_type
                return tt, cand[max(0, m.start() - 20) :]
    return None


def _update_lean_comment_depth(depth: int, line: str) -> tuple[bool, int]:
    """Advance nested Lean block-comment depth across `line`, skipping strings and line comments."""
    starts_in_comment = depth > 0
    saw_open = False
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"' and depth == 0:
            in_str = True
            i += 1
            continue
        if i + 1 < n:
            two = line[i : i + 2]
            if depth == 0 and two in ("--", "//"):
                break
            if two == "/-":
                prev = line[i - 1] if i > 0 else " "
                if depth == 0 and prev not in (" ", "\t", "(", "[", "{", ",", ";", ":"):
                    i += 2
                    continue
                depth += 1
                saw_open = True
                i += 2
                continue
            if two == "-/" and depth > 0:
                depth -= 1
                i += 2
                continue
        i += 1
    return starts_in_comment or saw_open, depth


def _is_inline_single_line_fence(marker: str, rest: str) -> bool:
    if not rest:
        return False
    return bool(rest.rstrip().endswith(marker)) and len(rest.rstrip()) >= len(marker)


def _compute_fence_states(lines: list[tuple[int, int, str]]) -> list[str]:
    """Classify each non-empty line as 'none', 'fence_delim', 'closed_fence', or 'unclosed_fence'."""
    states = ["none"] * len(lines)
    open_idx: int | None = None
    open_char = ""
    open_len = 0
    for idx, (_, _, stripped) in enumerate(lines):
        if open_idx is None:
            m = _FENCE_OPEN_RE.match(stripped)
            if m:
                marker, rest = m.group(1), m.group(2)
                if _is_inline_single_line_fence(marker, rest):
                    continue
                open_idx = idx
                open_char = marker[0]
                open_len = len(marker)
                states[idx] = "fence_delim"
        else:
            m = _FENCE_CLOSE_RE.match(stripped)
            if m and m.group(1)[0] == open_char and len(m.group(1)) >= open_len:
                states[idx] = "fence_delim"
                for j in range(open_idx + 1, idx):
                    states[j] = "closed_fence"
                open_idx = None
                open_char = ""
                open_len = 0
    if open_idx is not None:
        for j in range(open_idx + 1, len(lines)):
            states[j] = "unclosed_fence"
    return states


def _looks_like_structured_envelope(stripped: str) -> bool:
    cand = _strip_transport_prefix(stripped)
    if cand.startswith("{") or _JSON_KV_LINE_RE.match(cand):
        return True
    if _API_ERROR_PREFIX_RE.search(cand):
        return True
    if any(pat.search(cand) for _, pat in _PROVIDER_ENVELOPE_PATTERNS):
        return True
    return False


def _extract_tail_entries(output_text: str) -> list[tuple[str, str]]:
    """Slice to the latest session tail and classify kept lines.

    Each tuple is `(text, kind)` where `kind` is `'normal'`, `'unclosed_fence'`,
    `'oversized_json'`, or `'oversized_text'`.
    """
    raw = _ANSI_ESCAPE_RE.sub("", output_text).strip()
    if not raw:
        return []
    last_banner = -1
    for marker in _SESSION_BANNERS:
        pos = raw.rfind(marker)
        if pos > last_banner:
            last_banner = pos
    if last_banner >= 0:
        raw = raw[last_banner:]
    scan_slice = raw[-65536:]
    tail_start = max(0, len(scan_slice) - _TAIL_MAX_BYTES)

    non_empty: list[tuple[int, int, str]] = []
    pos = 0
    for line in scan_slice.splitlines(keepends=True):
        line_start = pos
        pos += len(line)
        stripped = line.strip()
        if stripped:
            non_empty.append((line_start, pos, stripped))

    fence_states = _compute_fence_states(non_empty)
    kept: list[tuple[str, str]] = []
    lean_comment_depth = 0

    for (line_start, line_end, stripped), fstate in zip(non_empty, fence_states):
        if fstate == "fence_delim":
            lean_comment_depth = 0
            continue
        if fstate == "closed_fence":
            continue
        if fstate == "unclosed_fence":
            if line_end <= tail_start:
                continue
            if _is_prose_or_comment_line(stripped):
                continue
            if not _looks_like_structured_envelope(stripped):
                continue
            raw_bytes = stripped.encode("utf-8", errors="ignore")
            if len(raw_bytes) > _TAIL_MAX_BYTES:
                t_stripped = _strip_transport_prefix(stripped)
                orig_is_json = t_stripped.startswith("{")
                half = _TAIL_MAX_BYTES // 2
                head_frag = raw_bytes[:half].decode("utf-8", errors="ignore").strip()
                tail_frag = raw_bytes[-half:].decode("utf-8", errors="ignore").strip()
                kind = "oversized_json" if orig_is_json else "oversized_text"
                kept.append((head_frag, kind))
                if tail_frag and tail_frag != head_frag:
                    kept.append((tail_frag, kind))
            elif line_start >= tail_start:
                kept.append((stripped, "unclosed_fence"))
            continue

        if _is_prose_or_comment_line(stripped):
            continue
        is_struct = _looks_like_structured_envelope(stripped)
        if _is_complete_json_object_line(stripped):
            lean_comment_depth = 0
            skip_line = False
        elif is_struct and lean_comment_depth > 0:
            skip_line = False
        else:
            skip_line, lean_comment_depth = _update_lean_comment_depth(lean_comment_depth, stripped)
        if skip_line:
            continue
        if line_end <= tail_start:
            continue
        raw_bytes = stripped.encode("utf-8", errors="ignore")
        if len(raw_bytes) > _TAIL_MAX_BYTES:
            t_stripped = _strip_transport_prefix(stripped)
            orig_is_json = t_stripped.startswith("{")
            half = _TAIL_MAX_BYTES // 2
            head_frag = raw_bytes[:half].decode("utf-8", errors="ignore").strip()
            tail_frag = raw_bytes[-half:].decode("utf-8", errors="ignore").strip()
            kind = "oversized_json" if orig_is_json else "oversized_text"
            kept.append((head_frag, kind))
            if tail_frag and tail_frag != head_frag:
                kept.append((tail_frag, kind))
        elif line_start >= tail_start:
            kept.append((stripped, "normal"))
    return kept[-_TAIL_MAX_LINES:]


def _extract_non_prose_tail_lines(output_text: str) -> list[str]:
    """Slice to the latest session tail and exclude markdown prose, closed fences, and Lean comments."""
    return [text for text, _ in _extract_tail_entries(output_text)]


def _advance_json_brace_depth(depth: int, text: str) -> tuple[int, bool]:
    """Advance JSON `{`/`}` depth across `text`, ignoring braces inside string literals."""
    in_str = False
    i = 0
    n = len(text)
    saw_brace = False
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
                saw_brace = True
            elif ch == "}":
                depth -= 1
                saw_brace = True
        i += 1
    return depth, saw_brace


def _extract_multiline_json_blocks(
    tail_entries: list[tuple[str, str]],
) -> tuple[list[tuple[int, int, dict[str, Any], str]], set[int]]:
    """Parse contiguous brace-balanced multiline JSON objects in `tail_entries`."""
    blocks: list[tuple[int, int, dict[str, Any], str]] = []
    consumed: set[int] = set()
    i = 0
    n = len(tail_entries)
    while i < n:
        if i in consumed:
            i += 1
            continue
        line, kind = tail_entries[i]
        if kind not in ("normal", "unclosed_fence"):
            i += 1
            continue
        cand = _strip_transport_prefix(line)
        if not cand.startswith("{"):
            i += 1
            continue
        # Single-line complete objects are handled inline without swallowing neighbors.
        if _try_parse_json_dict(cand) is not None:
            i += 1
            continue
        depth, _ = _advance_json_brace_depth(0, cand)
        if depth <= 0:
            i += 1
            continue
        parts = [cand]
        total_bytes = len(cand.encode("utf-8", errors="ignore"))
        j = i + 1
        found = False
        while j < n and (j - i) < _MAX_MULTILINE_JSON_LINES:
            cline, ckind = tail_entries[j]
            if ckind not in ("normal", "unclosed_fence"):
                break
            total_bytes += len(cline.encode("utf-8", errors="ignore")) + 1
            if total_bytes > _MAX_MULTILINE_JSON_BYTES:
                break
            parts.append(cline)
            depth, _ = _advance_json_brace_depth(depth, cline)
            if depth == 0:
                blob = "\n".join(parts)
                parsed = _try_parse_json_dict(blob)
                if parsed is not None:
                    blocks.append((i, j, parsed, blob))
                    for k in range(i, j + 1):
                        consumed.add(k)
                    i = j + 1
                    found = True
                break
            if depth < 0:
                break
            j += 1
        if not found:
            i += 1
    return blocks, consumed


def _scan_multiline_json_error(
    tail_entries: list[tuple[str, str]],
    idx: int,
) -> tuple[str, str] | None:
    """Fallback depth-bounded scan for incomplete multiline JSON error fragments around `idx`."""
    line, _ = tail_entries[idx]
    if _QUOTA_429_RE.search(line):
        return _QUOTA_SENTINEL, ""
    if _API_ERROR_POLICY_RE.search(line):
        return _classify_error_line_trigger_type(line), line

    collected: list[str] = [line]
    # Forward scan keeping brace depth >= 0 so adjacent JSON objects never bleed together.
    depth, _ = _advance_json_brace_depth(0, line)
    if depth >= 0:
        for j in range(idx + 1, min(len(tail_entries), idx + _MAX_MULTILINE_JSON_LINES)):
            cand, kind = tail_entries[j]
            if kind not in ("normal", "unclosed_fence") or not _JSON_STRUCT_LINE_RE.match(cand):
                break
            if cand.startswith("{") and depth == 0:
                break
            next_depth, _ = _advance_json_brace_depth(depth, cand)
            if next_depth < 0:
                break
            collected.append(cand)
            if next_depth == 0 and cand.startswith("}"):
                break
            depth = next_depth

    # Backward scan staying within the same object (stopping on unmatched closing brace).
    bdepth = 0
    for j in range(idx - 1, max(-1, idx - _MAX_MULTILINE_JSON_LINES), -1):
        cand, kind = tail_entries[j]
        if kind not in ("normal", "unclosed_fence") or not _JSON_STRUCT_LINE_RE.match(cand):
            break
        if _is_complete_json_object_line(cand):
            break
        # Stepping backward inverts `{` and `}`.
        delta, _ = _advance_json_brace_depth(0, cand)
        bdepth -= delta
        if bdepth < 0:
            break
        collected.append(cand)
        if cand.startswith("{") and bdepth == 0:
            break

    if any(_QUOTA_429_RE.search(ln) for ln in collected):
        return _QUOTA_SENTINEL, ""
    for cand in collected:
        if _API_ERROR_POLICY_RE.search(cand):
            detail = line if cand == line else f"{line} {cand}"
            return _classify_error_line_trigger_type(cand), detail
    return None


def _is_envelope_quota_line(line: str) -> bool:
    return bool(_QUOTA_429_RE.search(line)) and bool(
        _API_ERROR_PREFIX_RE.search(line)
        or line.lstrip().startswith("{")
        or _JSON_KV_LINE_RE.match(line.lstrip())
        or re.match(r"(?i)^\s*(?:http\s*)?429\b", line)
    )


def detect_api_safety_refusal(returncode: int | None, output_text: str) -> dict[str, str] | None:
    """Detect structured provider API-level safety refusals from the latest session tail only.

    Scans newest error envelopes first so terminal HTTP 429 / quota errors never get masked
    by earlier lines. Never fires on `returncode == 0`, solver markdown prose, closed code
    fences, Lean comments, numbered prose, or compiler diagnostics.
    """
    if returncode == 0 or not isinstance(output_text, str) or not output_text.strip():
        return None
    tail_entries = _extract_tail_entries(output_text)
    if not tail_entries:
        return None

    ml_blocks, consumed_idxs = _extract_multiline_json_blocks(tail_entries)
    block_by_end = {end_idx: (start_idx, parsed, blob) for start_idx, end_idx, parsed, blob in ml_blocks}

    for idx in range(len(tail_entries) - 1, -1, -1):
        if idx in block_by_end:
            _, parsed, blob = block_by_end[idx]
            has_cyber = bool(_CYBER_MARKER_RE.search(blob))
            tt = _match_json_refusal_dict(parsed, has_cyber=has_cyber)
            if tt == _QUOTA_SENTINEL:
                return None
            if tt is not None:
                return {
                    "trigger_type": tt,
                    "detail": sanitize_error_for_client(blob, max_len=MAX_DETAIL_LEN),
                }
            continue
        if idx in consumed_idxs:
            continue

        line, kind = tail_entries[idx]
        if kind == "oversized_json":
            jhit = _match_json_refusal_line(line, allow_oversized_json=True)
            if jhit is not None:
                tt, detail_src = jhit
                if tt == _QUOTA_SENTINEL:
                    return None
                return {
                    "trigger_type": tt,
                    "detail": sanitize_error_for_client(detail_src, max_len=MAX_DETAIL_LEN),
                }
            continue

        if kind == "oversized_text":
            if _is_envelope_quota_line(line):
                return None
            if _API_ERROR_PREFIX_RE.search(line) and _API_ERROR_POLICY_RE.search(line):
                return {
                    "trigger_type": _classify_error_line_trigger_type(line),
                    "detail": sanitize_error_for_client(line, max_len=MAX_DETAIL_LEN),
                }
            for tt, pat in _PROVIDER_ENVELOPE_PATTERNS:
                if pat.search(line):
                    return {
                        "trigger_type": tt,
                        "detail": sanitize_error_for_client(line, max_len=MAX_DETAIL_LEN),
                    }
            continue

        jhit = _match_json_refusal_line(line)
        if jhit is not None:
            tt, detail_src = jhit
            if tt == _QUOTA_SENTINEL:
                return None
            return {
                "trigger_type": tt,
                "detail": sanitize_error_for_client(detail_src, max_len=MAX_DETAIL_LEN),
            }

        if _is_envelope_quota_line(line):
            return None

        if _API_ERROR_PREFIX_RE.search(line):
            if _API_ERROR_POLICY_RE.search(line):
                combined = line
                for j in range(idx + 1, min(len(tail_entries), idx + 7)):
                    nxt, nxt_kind = tail_entries[j]
                    if nxt_kind not in ("normal", "unclosed_fence"):
                        break
                    if _API_ERROR_PREFIX_RE.search(nxt) or nxt.startswith("{") or _JSON_KV_LINE_RE.match(nxt):
                        break
                    if _QUOTA_429_RE.search(nxt):
                        break
                    if _DETAILS_LINE_RE.match(nxt):
                        combined = f"{line} {nxt}"
                        break
                return {
                    "trigger_type": _classify_error_line_trigger_type(combined),
                    "detail": sanitize_error_for_client(combined, max_len=MAX_DETAIL_LEN),
                }
            if _API_ERROR_BARE_PREFIX_RE.search(line) and idx + 1 < len(tail_entries):
                nxt, nxt_kind = tail_entries[idx + 1]
                if nxt_kind in ("normal", "unclosed_fence"):
                    if _QUOTA_429_RE.search(nxt):
                        return None
                    if _API_ERROR_POLICY_RE.search(nxt):
                        return {
                            "trigger_type": _classify_error_line_trigger_type(nxt),
                            "detail": sanitize_error_for_client(f"{line} {nxt}", max_len=MAX_DETAIL_LEN),
                        }

        if _JSON_STRUCT_LINE_RE.match(line) and _JSON_ERROR_ANCHOR_RE.search(line):
            ml_hit = _scan_multiline_json_error(tail_entries, idx)
            if ml_hit is not None:
                tt, detail_src = ml_hit
                if tt == _QUOTA_SENTINEL:
                    return None
                return {
                    "trigger_type": tt,
                    "detail": sanitize_error_for_client(detail_src, max_len=MAX_DETAIL_LEN),
                }

        for tt, pat in _PROVIDER_ENVELOPE_PATTERNS:
            if pat.search(line):
                return {
                    "trigger_type": tt,
                    "detail": sanitize_error_for_client(line, max_len=MAX_DETAIL_LEN),
                }

    return None


def _read_jsonl_records(path: Path) -> list[dict[str, Any]]:
    """Stream all valid JSON object records from `path`, failing closed on unsafe paths."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        return []
    fd = -1
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return []
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(path, flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return []
        fh = os.fdopen(fd, "rb")
        fd = -1
        out: list[dict[str, Any]] = []
        with fh:
            for raw_line in fh:
                if len(raw_line) > _MAX_JSONL_LINE_BYTES:
                    continue
                s = raw_line.decode("utf-8", errors="replace").strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s, parse_constant=reject_json_constant)
                except (ValueError, TypeError, RecursionError):
                    continue
                if isinstance(obj, dict):
                    out.append(obj)
        return out
    except OSError:
        return []
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _append_jsonl_fsync(path: Path, records: list[dict[str, Any]]) -> None:
    """Append UTF-8 JSONL lines safely via `O_NOFOLLOW | O_NONBLOCK` + `os.fsync()` under lock."""
    if not records:
        return
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing to append to symlink/junction: {path}")
    payload = "".join(
        json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n"
        for rec in records
    ).encode("utf-8")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing to append to non-regular file: {path}")
        fh = os.fdopen(fd, "r+b")
        fd = -1
        with fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            prefix = b""
            if size > 0:
                fh.seek(size - 1, os.SEEK_SET)
                if fh.read(1) != b"\n":
                    prefix = b"\n"
                fh.seek(0, os.SEEK_END)
            fh.write(prefix + payload)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _normalize_local_incident(obj: dict[str, Any], *, now_ep: float) -> dict[str, Any] | None:
    """Normalize a single non-expired local JSONL incident record, or return None if invalid/expired."""
    if obj.get("record_kind") == _ROOT_WIDENING_KIND:
        return None
    if obj.get("source") != "api_refusal":
        return None
    try:
        target_id = _validate_target_id(obj.get("target_id"))
        scope = _validate_scope(obj.get("scope") or "exact")
        harness = _validate_harness(obj.get("harness"), lowercase_input=True)
        model = _validate_model(obj.get("model"))
        trigger_type = _validate_trigger_type(obj.get("trigger_type") or "safety_filter", lowercase_input=True)
        utc_raw = obj.get("utc") or obj.get("updated_utc")
        utc_str, utc_ep = _parse_iso_utc(utc_raw)
        updated_raw = obj.get("updated_utc") or utc_str
        updated_str, updated_ep = _parse_iso_utc(updated_raw)
        ttl_days = _validate_ttl_days(obj.get("ttl_days"), model=model)
        worker = _sanitize_ident_field(obj.get("worker"))
        session_id = _sanitize_ident_field(obj.get("session_id"))
    except ValueError:
        return None
    entry = {
        "target_id": target_id,
        "root_id": _root_problem_id(target_id),
        "scope": scope,
        "harness": harness,
        "model": model,
        "trigger_type": trigger_type,
        "worker": worker,
        "session_id": session_id,
        "utc": utc_str,
        "utc_epoch": utc_ep,
        "updated_utc": updated_str,
        "updated_epoch": updated_ep,
        "ttl_days": ttl_days,
        "source": "api_refusal",
    }
    if is_entry_expired(entry, now_epoch=now_ep):
        return None
    return entry


def _count_independent_hits(incidents: list[dict[str, Any]]) -> int:
    """Count independent hits across non-expired real incidents; anonymous hits collapse to <= 1."""
    if not incidents:
        return 0
    seen_pairs: set[tuple[str, str]] = set()
    workers: set[str] = set()
    sessions: set[str] = set()
    has_anon = False
    for inc in incidents:
        if _is_synthetic_incident(inc):
            continue
        w = str(inc.get("worker") or "").strip().lower()
        s = str(inc.get("session_id") or "").strip().lower()
        if w or s:
            pair = (w, s)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            if w:
                workers.add(w)
            if s:
                sessions.add(s)
        else:
            has_anon = True
    if workers or sessions:
        return max(len(workers), len(sessions))
    return 1 if has_anon else 0


def _merge_expiry(
    existing_utc: str,
    existing_ep: float,
    existing_ttl: int | None,
    cand_utc: str,
    cand_ep: float,
    cand_ttl: int | None,
    *,
    model_low: str,
) -> tuple[str, float, int | None]:
    """Combine TTLs by effective expiry epoch without shortening pinned or newer rules."""
    if model_low != "default":
        if existing_ttl is None or cand_ttl is None:
            if cand_ep >= existing_ep:
                return cand_utc, cand_ep, None
            return existing_utc, existing_ep, None
        exp_existing = existing_ep + existing_ttl * 86400.0
        exp_cand = cand_ep + cand_ttl * 86400.0
        if exp_cand >= exp_existing:
            return cand_utc, cand_ep, cand_ttl
        return existing_utc, existing_ep, existing_ttl

    e_ttl = min(int(existing_ttl), DEFAULT_MODEL_TTL_DAYS) if (_is_real_int(existing_ttl) and existing_ttl > 0) else DEFAULT_MODEL_TTL_DAYS
    c_ttl = min(int(cand_ttl), DEFAULT_MODEL_TTL_DAYS) if (_is_real_int(cand_ttl) and cand_ttl > 0) else DEFAULT_MODEL_TTL_DAYS
    exp_existing = existing_ep + e_ttl * 86400.0
    exp_cand = cand_ep + c_ttl * 86400.0
    if exp_cand >= exp_existing:
        return cand_utc, cand_ep, c_ttl
    return existing_utc, existing_ep, e_ttl


def _build_rules_from_sources(
    local_records: list[dict[str, Any]],
    pack_entries: list[dict[str, Any]],
    *,
    now_ep: float,
) -> list[dict[str, Any]]:
    """Merge non-expired local JSONL incidents and pack entries into active rules (including auto-widening)."""
    local_groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    pack_groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    root_targets: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = {}

    def _note_root_target(
        *,
        target_id: str,
        root_id: str,
        harness: str,
        model: str,
        trigger_type: str,
        updated_utc: str,
        updated_ep: float,
        ttl_days: int | None,
        origin: str,
        incidents: list[dict[str, Any]],
        meta_count: int = 0,
    ) -> None:
        rkey = (root_id.lower(), harness.lower(), model.lower())
        tmap = root_targets.setdefault(rkey, {})
        tkey = target_id.lower()
        prev = tmap.get(tkey)
        if prev is None:
            tmap[tkey] = {
                "root_id": root_id,
                "harness": harness,
                "model": model,
                "trigger_type": trigger_type,
                "updated_utc": updated_utc,
                "updated_epoch": updated_ep,
                "latest_epoch": updated_ep,
                "ttl_days": ttl_days,
                "origins": {origin},
                "incidents": list(incidents),
                "meta_count": int(meta_count),
            }
        else:
            prev["origins"].add(origin)
            prev["incidents"].extend(incidents)
            prev["meta_count"] = max(prev["meta_count"], int(meta_count))
            m_utc, m_ep, m_ttl = _merge_expiry(
                prev["updated_utc"],
                prev["updated_epoch"],
                prev["ttl_days"],
                updated_utc,
                updated_ep,
                ttl_days,
                model_low=model.lower(),
            )
            prev["updated_utc"] = m_utc
            prev["updated_epoch"] = m_ep
            prev["ttl_days"] = m_ttl
            if updated_ep >= prev["latest_epoch"]:
                prev["latest_epoch"] = updated_ep
                prev["trigger_type"] = trigger_type

    for raw in local_records:
        inc = _normalize_local_incident(raw, now_ep=now_ep)
        if inc is None:
            continue
        key = (inc["target_id"].lower(), inc["scope"], inc["harness"], inc["model"].lower())
        grp = local_groups.get(key)
        if grp is None:
            grp = {
                "target_id": inc["target_id"],
                "scope": inc["scope"],
                "harness": inc["harness"],
                "model": inc["model"],
                "trigger_type": inc["trigger_type"],
                "updated_utc": inc["updated_utc"],
                "updated_epoch": inc["updated_epoch"],
                "latest_epoch": inc["updated_epoch"],
                "ttl_days": inc["ttl_days"],
                "incidents": [inc],
            }
            local_groups[key] = grp
        else:
            grp["incidents"].append(inc)
            m_utc, m_ep, m_ttl = _merge_expiry(
                grp["updated_utc"],
                grp["updated_epoch"],
                grp["ttl_days"],
                inc["updated_utc"],
                inc["updated_epoch"],
                inc["ttl_days"],
                model_low=inc["model"].lower(),
            )
            grp["updated_utc"] = m_utc
            grp["updated_epoch"] = m_ep
            grp["ttl_days"] = m_ttl
            if inc["updated_epoch"] >= grp["latest_epoch"]:
                grp["latest_epoch"] = inc["updated_epoch"]
                grp["trigger_type"] = inc["trigger_type"]
        if inc["scope"] == "exact":
            _note_root_target(
                target_id=inc["target_id"],
                root_id=inc["root_id"],
                harness=inc["harness"],
                model=inc["model"],
                trigger_type=inc["trigger_type"],
                updated_utc=inc["updated_utc"],
                updated_ep=inc["updated_epoch"],
                ttl_days=inc["ttl_days"],
                origin="local",
                incidents=[inc],
            )

    for raw_pack in pack_entries:
        if not isinstance(raw_pack, dict):
            continue
        try:
            validated = validate_safety_triggers_json(
                {"schema_version": 1, "entries": [raw_pack]},
                allow_legacy_incidents=False,
            )
            ent = validated["entries"][0]
        except ValueError:
            continue
        if is_entry_expired(ent, now_epoch=now_ep):
            continue
        updated_ep = _try_parse_iso_utc_epoch(ent["updated_utc"])
        if updated_ep is None:
            continue
        ttl_ok, eff_ttl = _effective_ttl_for_expiry(ent)
        if not ttl_ok:
            continue

        key = (ent["target_id"].lower(), ent["scope"], ent["harness"], ent["model"].lower())
        is_meta_only = True
        real_incs: list[dict[str, Any]] = []
        meta_count = int(ent["incident_count"])
        p_count = meta_count

        # Single-hit pack entries must never activate or widen alongside a local session.
        if p_count < ACTIVATION_MIN_INCIDENTS:
            continue

        prev = pack_groups.get(key)
        if prev is None:
            pack_groups[key] = {
                "target_id": ent["target_id"],
                "scope": ent["scope"],
                "harness": ent["harness"],
                "model": ent["model"],
                "trigger_type": ent["trigger_type"],
                "updated_utc": ent["updated_utc"],
                "updated_epoch": updated_ep,
                "latest_epoch": updated_ep,
                "ttl_days": ent["ttl_days"],
                "incidents": list(real_incs),
                "meta_count": meta_count,
                "incident_count": p_count,
                "is_meta_only": is_meta_only,
            }
        else:
            prev["incidents"].extend(real_incs)
            prev["meta_count"] = max(prev["meta_count"], meta_count)
            prev["is_meta_only"] = prev["is_meta_only"] or is_meta_only
            prev["incident_count"] = max(_count_independent_hits(prev["incidents"]), prev["meta_count"])
            m_utc, m_ep, m_ttl = _merge_expiry(
                prev["updated_utc"],
                prev["updated_epoch"],
                prev["ttl_days"],
                ent["updated_utc"],
                updated_ep,
                ent["ttl_days"],
                model_low=ent["model"].lower(),
            )
            prev["updated_utc"] = m_utc
            prev["updated_epoch"] = m_ep
            prev["ttl_days"] = m_ttl
            if updated_ep >= prev["latest_epoch"]:
                prev["latest_epoch"] = updated_ep
                prev["trigger_type"] = ent["trigger_type"]
        if ent["scope"] == "exact":
            _note_root_target(
                target_id=ent["target_id"],
                root_id=_root_problem_id(ent["target_id"]),
                harness=ent["harness"],
                model=ent["model"],
                trigger_type=ent["trigger_type"],
                updated_utc=ent["updated_utc"],
                updated_ep=updated_ep,
                ttl_days=ent["ttl_days"],
                origin="pack",
                incidents=real_incs,
                meta_count=meta_count,
            )

    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    all_keys = set(local_groups) | set(pack_groups)
    for key in all_keys:
        lg = local_groups.get(key)
        pg = pack_groups.get(key)
        if lg is not None and pg is not None:
            local_hits = _count_independent_hits(lg["incidents"])
            if pg["is_meta_only"] and not pg["incidents"]:
                total_hits = max(local_hits, pg["incident_count"])
            else:
                combined_real = _count_independent_hits(lg["incidents"] + pg["incidents"])
                total_hits = max(combined_real, pg["meta_count"])
            m_utc, m_ep, m_ttl = _merge_expiry(
                lg["updated_utc"],
                lg["updated_epoch"],
                lg["ttl_days"],
                pg["updated_utc"],
                pg["updated_epoch"],
                pg["ttl_days"],
                model_low=key[3],
            )
            newest_type = lg["trigger_type"] if lg["latest_epoch"] >= pg["latest_epoch"] else pg["trigger_type"]
            source = "local+pack"
            base = lg
            updated_utc, updated_ep, ttl_days = m_utc, m_ep, m_ttl
        elif lg is not None:
            total_hits = _count_independent_hits(lg["incidents"])
            newest_type = lg["trigger_type"]
            updated_utc, updated_ep, ttl_days = lg["updated_utc"], lg["updated_epoch"], lg["ttl_days"]
            source = "local"
            base = lg
        else:
            assert pg is not None
            total_hits = pg["incident_count"]
            newest_type = pg["trigger_type"]
            updated_utc, updated_ep, ttl_days = pg["updated_utc"], pg["updated_epoch"], pg["ttl_days"]
            source = "pack"
            base = pg

        if total_hits < ACTIVATION_MIN_INCIDENTS:
            continue
        merged[key] = {
            "target_id": base["target_id"],
            "scope": base["scope"],
            "harness": base["harness"],
            "model": base["model"],
            "trigger_type": newest_type,
            "incident_count": total_hits,
            "updated_utc": updated_utc,
            "ttl_days": ttl_days,
            "source": source,
            "_updated_epoch": updated_ep,
        }

    # Auto-widen to `root_statement` only when >= WIDEN_MIN_DISTINCT_TARGETS distinct non-expired
    # targets AND >= WIDEN_MIN_DISTINCT_TARGETS independent hits occur on the same (harness, model).
    for (root_low, h_low, m_low), tmap in root_targets.items():
        if len(tmap) < WIDEN_MIN_DISTINCT_TARGETS:
            continue
        metas = list(tmap.values())
        all_root_incs: list[dict[str, Any]] = []
        meta_sum = 0
        for meta in metas:
            all_root_incs.extend(meta["incidents"])
            meta_sum += int(meta["meta_count"])
        effective_hits = max(_count_independent_hits(all_root_incs), meta_sum)
        if effective_hits < WIDEN_MIN_DISTINCT_TARGETS:
            continue
        latest = max(metas, key=lambda x: x["latest_epoch"])
        origins: set[str] = set()
        m_utc, m_ep, m_ttl = metas[0]["updated_utc"], metas[0]["updated_epoch"], metas[0]["ttl_days"]
        for meta in metas:
            origins |= meta["origins"]
            m_utc, m_ep, m_ttl = _merge_expiry(
                m_utc,
                m_ep,
                m_ttl,
                meta["updated_utc"],
                meta["updated_epoch"],
                meta["ttl_days"],
                model_low=m_low,
            )
        w_source = "local+pack" if len(origins) > 1 else next(iter(origins))
        rkey = (root_low, "root_statement", h_low, m_low)
        existing = merged.get(rkey)
        if existing is None:
            merged[rkey] = {
                "target_id": latest["root_id"],
                "scope": "root_statement",
                "harness": latest["harness"],
                "model": latest["model"],
                "trigger_type": latest["trigger_type"],
                "incident_count": len(tmap),
                "updated_utc": m_utc,
                "ttl_days": m_ttl,
                "source": w_source,
                "_updated_epoch": m_ep,
            }
        else:
            existing["incident_count"] = max(existing["incident_count"], len(tmap))
            eu, ee, et = _merge_expiry(
                existing["updated_utc"],
                existing["_updated_epoch"],
                existing["ttl_days"],
                m_utc,
                m_ep,
                m_ttl,
                model_low=m_low,
            )
            existing["updated_utc"] = eu
            existing["_updated_epoch"] = ee
            existing["ttl_days"] = et
            if latest["latest_epoch"] >= existing["_updated_epoch"]:
                existing["trigger_type"] = latest["trigger_type"]
            if existing["source"] != w_source:
                existing["source"] = "local+pack"

    results: list[dict[str, Any]] = []
    for key in sorted(merged, key=lambda k: (k[1], k[0], k[2], k[3])):
        rule = merged[key]
        rule.pop("_updated_epoch", None)
        results.append(rule)
    return results


def _load_pack_safety_entries(workspace_root: Path) -> list[dict[str, Any]]:
    try:
        from . import cargo_pack

        loader = getattr(cargo_pack, "load_cargo_pack_safety_triggers", None)
        if not callable(loader):
            return []
        loaded = loader(workspace_root)
    except Exception:
        return []
    if isinstance(loaded, list):
        return loaded
    if isinstance(loaded, dict):
        entries = loaded.get("entries")
        return entries if isinstance(entries, list) else []
    return []


def record_safety_trigger_incident(
    cfg: FleetConfig,
    *,
    target_id: str,
    harness: str,
    model: str = "default",
    trigger_type: str = "safety_filter",
    worker: str = "",
    session_id: str = "",
    source: str = "api_refusal",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Record a verified provider API refusal incident under file lock and evaluate activation/widening."""
    if not isinstance(source, str) or source != "api_refusal":
        return {"ok": False, "recorded": False, "error": "only api_refusal source allowed"}

    try:
        clean_tid = _validate_target_id(target_id)
        h = _validate_harness(harness, lowercase_input=True)
        m = _validate_model(model)
        tt = _validate_trigger_type(trigger_type, lowercase_input=True)
        w = _sanitize_ident_field(worker)
        sid = _sanitize_ident_field(session_id)
    except ValueError as exc:
        return {"ok": False, "recorded": False, "error": str(exc)}

    claims_dir = cfg.paths.claims_dir
    triggers_file = cfg.paths.safety_triggers_file
    if is_link_or_junction(claims_dir) or is_link_or_junction(triggers_file):
        return {"ok": False, "recorded": False, "error": "refusing symlink/junction safety_triggers path"}

    now_ep = _now_epoch_value(now_epoch)
    now_utc = _epoch_to_iso_utc(now_ep)
    root_id = _root_problem_id(clean_tid)
    m_low = m.lower()
    ttl_days: int | None = DEFAULT_MODEL_TTL_DAYS if m_low == "default" else None

    try:
        claims_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "recorded": False, "error": f"could not create claims dir: {exc}"}

    if is_link_or_junction(claims_dir) or is_link_or_junction(triggers_file):
        return {"ok": False, "recorded": False, "error": "refusing symlink/junction safety_triggers path"}

    lock_path = claims_dir / _LOCK_NAME
    try:
        with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as locked:
            if not locked:
                return {"ok": False, "recorded": False, "error": "could not acquire safety_triggers lock"}
            if is_link_or_junction(claims_dir) or is_link_or_junction(triggers_file):
                return {"ok": False, "recorded": False, "error": "refusing symlink/junction safety_triggers path"}

            raw_existing = _read_jsonl_records(triggers_file)
            active_exact: list[dict[str, Any]] = []
            existing_root_summaries: list[dict[str, Any]] = []
            for rec in raw_existing:
                if rec.get("record_kind") == _ROOT_WIDENING_KIND:
                    if not is_entry_expired(rec, now_epoch=now_ep):
                        existing_root_summaries.append(rec)
                    continue
                norm = _normalize_local_incident(rec, now_ep=now_ep)
                if norm is not None and norm["scope"] == "exact":
                    active_exact.append(norm)

            deduplicated = False
            if sid:
                for inc in active_exact:
                    if (
                        inc["target_id"].lower() == clean_tid.lower()
                        and inc["harness"] == h
                        and inc["model"].lower() == m_low
                        and inc["worker"].lower() == w.lower()
                        and inc["session_id"].lower() == sid.lower()
                    ):
                        deduplicated = True
                        break
            else:
                # Without a session_id, deduplicate across the full active TTL window to prevent unbounded appends.
                for inc in active_exact:
                    if (
                        inc["target_id"].lower() == clean_tid.lower()
                        and inc["harness"] == h
                        and inc["model"].lower() == m_low
                        and inc["worker"].lower() == w.lower()
                        and inc["session_id"] == ""
                    ):
                        deduplicated = True
                        break

            new_record: dict[str, Any] = {
                "schema_version": 1,
                "target_id": clean_tid,
                "root_id": root_id,
                "scope": "exact",
                "harness": h,
                "model": m,
                "trigger_type": tt,
                "worker": w,
                "session_id": sid,
                "utc": now_utc,
                "updated_utc": now_utc,
                "ttl_days": ttl_days,
                "source": "api_refusal",
            }
            to_append: list[dict[str, Any]] = []
            if not deduplicated:
                to_append.append(new_record)
                persisted_ep = _try_parse_iso_utc_epoch(now_utc) or now_ep
                active_exact.append(
                    {
                        **new_record,
                        "utc_epoch": persisted_ep,
                        "updated_epoch": persisted_ep,
                    }
                )

            exact_hits_list = [
                inc
                for inc in active_exact
                if inc["target_id"].lower() == clean_tid.lower()
                and inc["harness"] == h
                and inc["model"].lower() == m_low
            ]
            exact_count = _count_independent_hits(exact_hits_list)

            root_hits_list = [
                inc
                for inc in active_exact
                if inc["root_id"].lower() == root_id.lower()
                and inc["harness"] == h
                and inc["model"].lower() == m_low
            ]
            distinct_root_targets = {inc["target_id"].lower() for inc in root_hits_list}
            widened_to_root = (
                len(distinct_root_targets) >= WIDEN_MIN_DISTINCT_TARGETS
                and _count_independent_hits(root_hits_list) >= WIDEN_MIN_DISTINCT_TARGETS
            )
            if widened_to_root:
                already_covered = any(
                    str(s.get("target_id") or "").lower() == root_id.lower()
                    and str(s.get("harness") or "").lower() == h
                    and str(s.get("model") or "").lower() == m_low
                    and _is_real_int(s.get("incident_count"))
                    and int(s["incident_count"]) >= len(distinct_root_targets)
                    for s in existing_root_summaries
                )
                if not already_covered:
                    to_append.append(
                        {
                            "schema_version": 1,
                            "record_kind": _ROOT_WIDENING_KIND,
                            "target_id": root_id,
                            "root_id": root_id,
                            "scope": "root_statement",
                            "harness": h,
                            "model": m,
                            "trigger_type": tt,
                            "incident_count": len(distinct_root_targets),
                            "utc": now_utc,
                            "updated_utc": now_utc,
                            "ttl_days": ttl_days,
                            "source": "api_refusal",
                        }
                    )

            if to_append:
                _append_jsonl_fsync(triggers_file, to_append)
    except (OSError, ValueError, PermissionError) as exc:
        return {"ok": False, "recorded": False, "error": str(exc)}

    scope = "root_statement" if widened_to_root else "exact"
    incident_count = max(exact_count, len(distinct_root_targets)) if widened_to_root else exact_count
    active_block = (exact_count >= ACTIVATION_MIN_INCIDENTS) or widened_to_root
    return {
        "ok": True,
        "recorded": not deduplicated,
        "target_id": clean_tid,
        "root_id": root_id,
        "harness": h,
        "model": m,
        "trigger_type": tt,
        "scope": scope,
        "incident_count": incident_count,
        "active_block": active_block,
        "widened_to_root": widened_to_root,
        "ttl_days": ttl_days,
    }


def compact_safety_triggers(
    cfg: FleetConfig,
    *,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Compact expired and duplicate rows in `safety_triggers.jsonl` under lock without dropping pinned rules."""
    claims_dir = cfg.paths.claims_dir
    triggers_file = cfg.paths.safety_triggers_file
    if (
        is_link_or_junction(claims_dir)
        or is_link_or_junction(triggers_file)
        or not triggers_file.is_file()
    ):
        return {"ok": True, "before": 0, "after": 0, "dropped": 0}

    now_ep = _now_epoch_value(now_epoch)
    lock_path = claims_dir / _LOCK_NAME
    try:
        with file_lock(lock_path, timeout_sec=_LOCK_TIMEOUT_SEC) as locked:
            if not locked:
                return {"ok": False, "before": 0, "after": 0, "dropped": 0, "error": "lock_timeout"}
            if is_link_or_junction(claims_dir) or is_link_or_junction(triggers_file) or not triggers_file.is_file():
                return {"ok": True, "before": 0, "after": 0, "dropped": 0}
            raw_rows = _read_jsonl_records(triggers_file)
            before = len(raw_rows)
            dedup_incidents: dict[tuple[str, str, str, str, str], tuple[dict[str, Any], float]] = {}
            dedup_roots: dict[tuple[str, str, str], dict[str, Any]] = {}

            for rec in raw_rows:
                if rec.get("record_kind") == _ROOT_WIDENING_KIND:
                    if is_entry_expired(rec, now_epoch=now_ep):
                        continue
                    r_key = (
                        str(rec.get("target_id") or "").strip().lower(),
                        str(rec.get("harness") or "").strip().lower(),
                        str(rec.get("model") or "").strip().lower(),
                    )
                    if not all(r_key):
                        continue
                    prev_r = dedup_roots.get(r_key)
                    rec_cnt = int(rec["incident_count"]) if _is_real_int(rec.get("incident_count")) else 0
                    if prev_r is None:
                        dedup_roots[r_key] = rec
                    else:
                        prev_cnt = int(prev_r["incident_count"]) if _is_real_int(prev_r.get("incident_count")) else 0
                        prev_ep = _try_parse_iso_utc_epoch(prev_r.get("updated_utc") or prev_r.get("utc")) or 0.0
                        cur_ep = _try_parse_iso_utc_epoch(rec.get("updated_utc") or rec.get("utc")) or 0.0
                        if rec_cnt > prev_cnt or (rec_cnt == prev_cnt and cur_ep >= prev_ep):
                            dedup_roots[r_key] = rec
                    continue

                norm = _normalize_local_incident(rec, now_ep=now_ep)
                if norm is None:
                    continue
                dkey = (
                    norm["target_id"].lower(),
                    norm["harness"],
                    norm["model"].lower(),
                    norm["worker"].lower(),
                    norm["session_id"].lower(),
                )
                clean_rec = {
                    "schema_version": 1,
                    "target_id": norm["target_id"],
                    "root_id": norm["root_id"],
                    "scope": norm["scope"],
                    "harness": norm["harness"],
                    "model": norm["model"],
                    "trigger_type": norm["trigger_type"],
                    "worker": norm["worker"],
                    "session_id": norm["session_id"],
                    "utc": norm["utc"],
                    "updated_utc": norm["updated_utc"],
                    "ttl_days": norm["ttl_days"],
                    "source": "api_refusal",
                }
                prev = dedup_incidents.get(dkey)
                if prev is None:
                    dedup_incidents[dkey] = (clean_rec, norm["updated_epoch"])
                else:
                    prev_rec, prev_ep = prev
                    if norm["updated_epoch"] >= prev_ep:
                        dedup_incidents[dkey] = (clean_rec, norm["updated_epoch"])

            kept: list[dict[str, Any]] = [
                pair[0]
                for _, pair in sorted(
                    dedup_incidents.items(),
                    key=lambda kv: (kv[1][1], kv[0]),
                )
            ]
            kept.extend(dedup_roots[k] for k in sorted(dedup_roots))
            after = len(kept)
            if after != before:
                payload = "".join(
                    json.dumps(r, separators=(",", ":"), allow_nan=False) + "\n"
                    for r in kept
                )
                atomic_write_text(triggers_file, payload)
            return {"ok": True, "before": before, "after": after, "dropped": max(0, before - after)}
    except (OSError, ValueError, PermissionError) as exc:
        return {"ok": False, "before": 0, "after": 0, "dropped": 0, "error": str(exc)}


def _derive_stable_refusal_session_id(
    pool: str,
    worker: str,
    tail_text: str,
    refusal: dict[str, str],
) -> str:
    clean_tail = _ANSI_ESCAPE_RE.sub("", tail_text or "")
    banner = ""
    for ln in reversed(clean_tail.splitlines()):
        if any(marker in ln for marker in _SESSION_BANNERS):
            banner = ln.strip()
            break
    digest_src = f"{banner}|{refusal.get('trigger_type', '')}|{refusal.get('detail', '')}"
    digest = hashlib.sha256(digest_src.encode("utf-8", errors="replace")).hexdigest()[:12]
    prefix = f"{pool.strip().lower()}:{worker}" if pool.strip() else worker
    return f"{prefix}:sig_{digest}"


def _lock_belongs_to_spawned_worker(
    lk: dict[str, Any],
    *,
    worker_pid: int | None,
    spawned_ns: int | None,
    detected_ns: int | None = None,
    is_startup_crash: bool | None = None,
) -> bool:
    """Attribute a claim lock to a worker session without assuming `lk["pid"]` is the worker PID.

    `claims.py` stores the short-lived CLI/MCP claimer PID in `lk["pid"]`, so a post-spawn
    `claimed_ns >= spawned_ns` proves membership even when `lk["pid"] != worker_pid`.
    Legacy un-timestamped (`claimed_ns == 0`) locks are never blamed on startup refusals.
    """
    raw_lk_pid = lk.get("pid")
    lk_pid = int(raw_lk_pid) if _is_real_int(raw_lk_pid) and raw_lk_pid > 0 else 0
    w_pid = int(worker_pid) if _is_real_int(worker_pid) and worker_pid > 0 else 0
    raw_claimed_ns = lk.get("claimed_ns")
    claimed_ns = int(raw_claimed_ns) if _is_real_int(raw_claimed_ns) and raw_claimed_ns > 0 else 0
    sp_ns = int(spawned_ns) if _is_real_int(spawned_ns) and spawned_ns > 0 else 0
    det_ns = int(detected_ns) if _is_real_int(detected_ns) and detected_ns > 0 else 0

    if is_startup_crash is True:
        return sp_ns > 0 and claimed_ns >= sp_ns

    if sp_ns > 0 and claimed_ns > 0:
        if claimed_ns >= sp_ns:
            return True
        # Resumed pre-existing claim: attribute only when actively heartbeated >= 5s post-spawn.
        hb_ns = 0
        for hb_key in ("heartbeat_ns", "mtime_ns"):
            raw_hb = lk.get(hb_key)
            if _is_real_int(raw_hb) and raw_hb > 0:
                hb_ns = int(raw_hb)
                break
        if hb_ns <= 0:
            for ep_key in ("heartbeat_epoch", "hb_epoch"):
                raw_ep = lk.get(ep_key)
                if isinstance(raw_ep, (int, float)) and not isinstance(raw_ep, bool) and math.isfinite(float(raw_ep)) and float(raw_ep) > 0:
                    hb_ns = int(float(raw_ep) * 1_000_000_000)
                    break
        return hb_ns >= (sp_ns + 5_000_000_000)

    if sp_ns > 0 and claimed_ns == 0:
        if det_ns > 0 and (det_ns - sp_ns) < _IMMEDIATE_STARTUP_NS:
            return False
        if is_startup_crash is None:
            return False
        if w_pid > 0 and lk_pid > 0 and lk_pid != w_pid:
            return False
        return True

    if w_pid > 0 and lk_pid > 0 and lk_pid != w_pid:
        return False
    return True


def handle_worker_api_safety_refusal(
    cfg: FleetConfig,
    *,
    worker: str,
    pool: str = "",
    harness: str,
    model: str,
    tail_text: str,
    session_id: str,
    exit_code: int | None = None,
    spawned_ns: int | None = None,
    worker_pid: int | None = None,
    detected_ns: int | None = None,
    is_startup_crash: bool | None = None,
) -> dict[str, Any]:
    """Detect, record, and release claims for a worker's structured API safety refusal in one shared path."""
    hit = detect_api_safety_refusal(exit_code if exit_code is not None else 1, tail_text)
    if hit is None:
        return {"matched": False, "recorded": False, "released": [], "rule_key": "", "error": ""}

    wid = str(worker or "").strip().lower()
    h = str(harness or "").strip().lower()
    m = str(model or "default").strip() or "default"
    sid = str(session_id or "").strip()
    if not sid:
        sid = _derive_stable_refusal_session_id(pool, wid, tail_text, hit)

    from . import claims

    targets: list[str] = []
    seen_t: set[str] = set()
    errors: list[str] = []
    try:
        for lk in claims.list_active_locks(cfg):
            if not isinstance(lk, dict):
                continue
            if str(lk.get("solver") or "").strip().lower() != wid:
                continue
            if not _lock_belongs_to_spawned_worker(
                lk,
                worker_pid=worker_pid,
                spawned_ns=spawned_ns,
                detected_ns=detected_ns,
                is_startup_crash=is_startup_crash,
            ):
                continue
            tid = str(lk.get("problem") or "").strip()
            if tid and tid.lower() not in seen_t:
                seen_t.add(tid.lower())
                targets.append(tid)
    except Exception as exc:
        errors.append(sanitize_error_for_client(exc, max_len=120))

    recorded = False
    released: list[str] = []
    rule_key = f"{h}:{m}:{hit['trigger_type']}"
    for tid in targets:
        rule_key = f"{tid}|{h}|{m}|{hit['trigger_type']}"
        try:
            res = record_safety_trigger_incident(
                cfg,
                target_id=tid,
                harness=h,
                model=m,
                trigger_type=hit["trigger_type"],
                worker=wid,
                session_id=sid,
                source="api_refusal",
            )
            if isinstance(res, dict) and res.get("recorded"):
                recorded = True
            elif isinstance(res, dict) and not res.get("ok") and res.get("error"):
                errors.append(sanitize_error_for_client(res["error"], max_len=120))
        except Exception as exc:
            errors.append(sanitize_error_for_client(exc, max_len=120))
        try:
            rel_res = claims.release_problem(cfg, wid, tid)
            if getattr(rel_res, "ok", False) or rel_res is True:
                released.append(tid)
        except Exception as exc:
            errors.append(sanitize_error_for_client(exc, max_len=120))

    return {
        "matched": True,
        "recorded": recorded,
        "released": released,
        "rule_key": rule_key,
        "error": "; ".join(e for e in errors if e),
    }


def load_effective_safety_triggers(
    cfg: FleetConfig,
    *,
    now_epoch: float | None = None,
) -> list[dict[str, Any]]:
    """Return active, non-expired merged rules from Cargo Pack and local `safety_triggers.jsonl`."""
    now_ep = _now_epoch_value(now_epoch)
    local_records: list[dict[str, Any]] = []
    if not is_link_or_junction(cfg.paths.claims_dir) and not is_link_or_junction(cfg.paths.safety_triggers_file):
        local_records = _read_jsonl_records(cfg.paths.safety_triggers_file)
    pack_entries = _load_pack_safety_entries(cfg.paths.root)
    return _build_rules_from_sources(local_records, pack_entries, now_ep=now_ep)


def find_safety_trigger_block(
    cfg: FleetConfig,
    problem_id: str,
    *,
    harness: str,
    model: str = "default",
    rules: list[dict[str, Any]] | None = None,
    now_epoch: float | None = None,
) -> dict[str, Any] | None:
    """Return the active exact-`(harness, model)` safety-trigger rule blocking `problem_id`, or `None`."""
    clean_pid = _clean_problem_id(problem_id)
    if not clean_pid:
        return None
    h_low = str(harness or "").strip().lower()
    if not h_low or "*" in h_low:
        return None
    m_raw = "default" if model is None else str(model)
    m_low = m_raw.strip().lower()
    if not m_low or "*" in m_low or _WHITESPACE_RE.search(m_low):
        return None

    pid_low = clean_pid.lower()
    root_low = _root_problem_id(clean_pid).lower()
    now_ep = _now_epoch_value(now_epoch)
    active_rules = (
        load_effective_safety_triggers(cfg, now_epoch=now_ep)
        if rules is None
        else rules
    )

    root_match: dict[str, Any] | None = None
    for rule in active_rules:
        if not isinstance(rule, dict):
            continue
        if is_entry_expired(rule, now_epoch=now_ep):
            continue
        r_harness = str(rule.get("harness") or "").strip().lower()
        r_model = str(rule.get("model") or "").strip().lower()
        if not r_harness or not r_model or "*" in r_harness or "*" in r_model:
            continue
        if r_harness != h_low or r_model != m_low:
            continue
        raw_count = rule.get("incident_count")
        if raw_count is not None:
            if not _is_real_int(raw_count) or int(raw_count) < ACTIVATION_MIN_INCIDENTS:
                continue
        else:
            raw_incs = rule.get("incidents")
            if not isinstance(raw_incs, list) or len(raw_incs) < ACTIVATION_MIN_INCIDENTS:
                continue

        r_tid = _clean_problem_id(str(rule.get("target_id") or ""))
        if not r_tid:
            continue
        r_scope = str(rule.get("scope") or "").strip()
        if r_scope == "exact" and r_tid.lower() == pid_low:
            out = dict(rule)
            if "incident_count" not in out:
                out["incident_count"] = len(rule["incidents"])
            return out
        if r_scope == "root_statement" and _root_problem_id(r_tid).lower() == root_low and root_match is None:
            out = dict(rule)
            if "incident_count" not in out:
                out["incident_count"] = len(rule["incidents"])
            root_match = out
    return root_match


def export_safety_trigger_metadata_from_path(
    path: Path,
    *,
    now_epoch: float | None = None,
) -> list[dict[str, Any]]:
    """Export strictly the 8 safe metadata keys for active, non-expired local rules in `path`."""
    p = Path(path)
    if is_link_or_junction(p.parent) or is_link_or_junction(p) or not p.is_file():
        return []
    now_ep = _now_epoch_value(now_epoch)
    local_records = _read_jsonl_records(p)
    rules = _build_rules_from_sources(local_records, [], now_ep=now_ep)
    return [
        {key: rule[key] for key in METADATA_KEYS}
        for rule in rules
    ]


def export_safety_trigger_metadata(
    cfg: FleetConfig,
    *,
    now_epoch: float | None = None,
) -> list[dict[str, Any]]:
    """Export strictly the 8 safe metadata keys for active, non-expired local rules in `cfg`."""
    if is_link_or_junction(cfg.paths.claims_dir):
        return []
    return export_safety_trigger_metadata_from_path(
        cfg.paths.safety_triggers_file,
        now_epoch=now_epoch,
    )
