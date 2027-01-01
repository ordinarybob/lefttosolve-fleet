"""Zero-cost (Tier 0+1) pre-flight statement auditor for lts-fleet.

Performs static Lean statement linting combined with cached metadata checks to
block unfaithful, placeholder, closed, or junk statements before solver workers
spend compile or LLM budget on them, using family-calibrated risk thresholds.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import threading
from pathlib import Path
from typing import Any

from .config import (
    is_link_or_junction,
    is_unc_or_network_path,
    reject_json_constant,
    validate_problem_id,
)
from .lean_syntax import (
    scan_banned_lean_constructs,
    strip_and_mask_lean_text,
    strip_lean_comments,
)

MAX_STATEMENT_BYTES = 262144  # 256 KiB
_MAX_CATALOG_BYTES = 64 * 1024 * 1024  # 64 MiB
_MAX_COMPANION_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
_CACHE_LOCK = threading.Lock()
_CATALOG_CACHE_MAX_ENTRIES = 4
_CATALOG_INDEX_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, dict[str, Any]]]] = {}
_OPEN_REVIEW_FLAGGED_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, Any]]] = {}
_DIR_STEMS_CACHE_MAX_ENTRIES = 16
_DIR_STEMS_CACHE: dict[str, tuple[tuple[int, int], frozenset[str]]] = {}
_COMPANION_JSON_CACHE_MAX_ENTRIES = 256
_COMPANION_JSON_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, Any]]] = {}

FAMILY_BLOCK_THRESHOLDS: dict[str, float] = {
    "oeis": 0.65,
    "mo": 0.80,
    "mse": 0.80,
    "arxiv": 0.82,
    "opg": 0.78,
    "erdos": 0.85,
    "catalog": 0.85,
}

WARN_SCORE_THRESHOLD = 0.35

# Hard-block structural & metadata patterns.
_DECL_KEYWORD_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:theorem|def|lemma)\b")
_PLACEHOLDER_TRUE_COLON_RE = re.compile(
    r"(?::|,)\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?True(?:\s*\))*\s*:="
)
_EXEMPT_CONCLUSION_KWS: frozenset[str] = frozenset({"have", "let", "suffices", "show", "example"})
_TRUE_ALIAS_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:def|abbrev)\s+(?P<name>(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)(?:\.(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*))*)"
    r"\s*(?::\s*(?:\(\s*)*(?:Prop|Type(?:\s+\d+)?)(?:\s*\))*)?\s*:=\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?True(?:\s*\))*(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;])"
)
_FALSE_ALIAS_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:def|abbrev)\s+(?P<name>(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)(?:\.(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*))*)"
    r"\s*(?::\s*(?:\(\s*)*(?:Prop|Type(?:\s+\d+)?)(?:\s*\))*)?\s*:=\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?False(?:\s*\))*(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;])"
)
_THM_CONCL_NAME_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma)\b[^{}\[\]()\n:;]*?(?::|,)\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?(?P<concl>(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)(?:\.(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*))*)(?:\s*\))*\s*:="
)
_PLACEHOLDER_TRUE_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma)\b[^{}\[\]()\n;]*?:=\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?True(?:\s*\))*(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;]|by\b)"
)
_SORRY_AX_RE = re.compile(r"(?<![A-Za-z0-9_])sorryAx(?![A-Za-z0-9_'])")
_ADMIT_RE = re.compile(r"(?<![A-Za-z0-9_])admit(?![A-Za-z0-9_'])")
_SORRY_RE = re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")
_AXIOM_DECL_RE = re.compile(r"(?<![A-Za-z0-9_.])axioms?(?=\s)")

# Declaration starter (line-start or after `;`) used to isolate declaration bodies.
_TOP_DECL_START_RE = re.compile(
    r"(?m)(?:^|;)[ \t]*"
    r"(?:"
    r"@\[[^\]]*\][ \t]*"
    r"|set_option[ \t]+[^\s;]+[ \t]+(?:\"[^\"]*\"|\S+)[ \t]+in[ \t]+"
    r"|attribute[ \t]+\[[^\]]*\][ \t]+in[ \t]+"
    r"|(?:open|variable|variables|universe|universes|include|omit)[ \t]+[^\n;]*?\bin[ \t]+"
    r"|(?:local|scoped|private|protected|public|meta|noncomputable|unsafe|partial)[ \t]+"
    r")*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|class|inductive|coinductive|instance|example|axiom|"
    r"namespace|section|end|open|variable|universe|set_option|#)\b"
)
_NON_THEOREM_SORRY_KWS: frozenset[str] = frozenset(
    {"def", "abbrev", "instance", "structure", "class", "inductive", "coinductive"}
)

_ZFC_INDEP_RE = re.compile(
    r"\b(?:independent\s+of\s+(?:the\s+axioms\s+of\s+)?zfc|"
    r"undecidable\s+in\s+zfc|"
    r"unprovable\s+in\s+zfc|"
    r"zfc[-\s]+independent)\b",
    re.I,
)
_CLOSED_STATUS_RE = re.compile(
    r"(?<!\bnot[\s_-])(?<!\bnever[\s_-])(?<!\bnon[\s_-])(?<!\bun[\s_-])(?<!\bun)\bclosed\b",
    re.I,
)

# Soft-warning patterns.
_TRIVIAL_FALSE_COLON_RE = re.compile(r"(?::|,)\s*False\s*:=")
_TRIVIAL_FALSE_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma)\b[^{}\[\]()\n;]*?:=\s*(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?False(?:\s*\))*(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;]|by\b)"
)
_MATHLIB_IMPORT_RE = re.compile(
    r"(?m)^[ \t]*import[ \t]+(?:Mathlib|FormalConjectures)(?:\.|\b)"
)
_UNBOUNDED_META_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?m)^[ \t]*import[ \t]+Lean\b"),
    re.compile(r"\bLean\.(?:Expr|Meta|Elab|Syntax|Name|Environment)\b"),
    re.compile(r"(?:∀|forall)\s*\(?([A-Za-z_]\w*)\s*:\s*Prop\)?\s*,\s*\1(?![A-Za-z0-9_'])\s*(?:$|[\n;]|:=)"),
    re.compile(r"(?:∀|forall)\s*\(?[A-Za-z_]\w*\s*:\s*Sort\b"),
    re.compile(r"(?:∀|forall)\s*\(?[A-Za-z_]\w*\s*:\s*Type\s*\*\)?\s*,"),
)

_SOFT_WEIGHTS: dict[str, float] = {
    "trivial_false_conjecture": 0.45,
    "heavy_sorry_axioms": 0.40,
    "unbounded_universal_meta": 0.38,
    "missing_mathlib_import": 0.25,
}

_OEIS_BAD_KEYWORDS: frozenset[str] = frozenset({"dead", "uned", "dumb"})
_MO_REF_REQ_TAGS: frozenset[str] = frozenset({"reference-request", "reference_request", "ref-request"})
_MO_SOFT_TAGS: frozenset[str] = frozenset({"soft-question", "soft_question"})

# Family-stratified 10-feature Tier-0 logistic risk model (disjoint open_review.json fit).
_TIER0_RISK_BIAS = 8.253662
_TIER0_RISK_FAMILIES: frozenset[str] = frozenset({"mo", "mse", "oeis", "arxiv", "opg"})
_TIER0_RISK_MIN_CODE_BYTES = 120
_TIER0_RISK_BLOCK_THRESHOLD = 0.85
_TIER0_RISK_WARN_THRESHOLD = 0.75
_TIER0_RISK_WEIGHTS: dict[str, float] = {
    "log_code_bytes": -1.254633,
    "def_count_log": 0.318358,
    "has_zero_defs": 0.342382,
    "noncomputable": -0.652987,
    "has_nat_sub_unguarded": 0.712700,
    "has_nat_div_in_thm": 0.157560,
    "has_exists_fn": -0.445193,
    "has_finite_only": 0.343277,
    "has_thm_title_doc": 1.491768,
    "has_unbounded_nat": -0.501273,
}
_RISK_DECL_DEF_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:private|protected|local|scoped|noncomputable|unsafe|partial)\s+)*"
    r"(?:def|abbrev|structure|class|inductive)\s+"
)
_RISK_NONCOMP_RE = re.compile(r"\bnoncomputable\b")
_RISK_NAT_SUB_RE = re.compile(r"(?:Nat|ℕ)[^:\n]{0,80}\s-\s")
_RISK_NAT_DIV_RE = re.compile(r"(?:Nat|ℕ)[^:\n]{0,80}\s/\s|/\s*\d+")
_RISK_EXISTS_FN_RE = re.compile(r"(?:∃|Exists)\s+[^,\n]{1,60}→")
_RISK_FINITE_ONLY_RE = re.compile(r"\bFin\s+\d+\b|Finset\.range\s+\d+|≤\s*(?:100|50|20|10)\b")
_RISK_THM_TITLE_RE = re.compile(r"\b(?:theorem|proposition|corollary|lemma)\s+\d", re.I)
_RISK_UNBOUNDED_NAT_RE = re.compile(r"(?:∀|forall)\s*\(?[a-zA-Z_]\w*\s*:\s*(?:ℕ|Nat)\)?")
_RISK_DOC_RE = re.compile(r"/--[\s\S]*?-/|--[^\n]*")
_RISK_MAIN_RE = re.compile(r"\btheorem\s+(?:main|OMA\.statement)\b[\s\S]*")
_SRC_CACHE_MO_RE = re.compile(r"^mo-(\d+)$", re.I)
_SRC_CACHE_MSE_RE = re.compile(r"^mse-(\d+)$", re.I)
_SRC_CACHE_OEIS_RE = re.compile(r"^oeis-[aA](\d+)$")
_SRC_CACHE_ARXIV_RE = re.compile(r"^arxiv-([A-Za-z0-9._-]+)$", re.I)


_strip_lean_comments = strip_lean_comments


def _has_top_level_assign(text: str) -> bool:
    """Return True if `text` contains `:=` outside `(...)`, `[...]`, and `{...}` binder/default groups."""
    depth = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and ch == ":" and i + 1 < n and text[i + 1] == "=":
            return True
        i += 1
    return False


def _is_exempt_const_clause(code: str, match_start: int, decl_kw: str, decl_start: int) -> bool:
    """Return True if a `: True/False :=` match belongs to `example` or a local `have`/`let`/`suffices`/`show`."""
    if decl_kw == "example":
        return True
    semi_pos = code.rfind(";", decl_start, match_start)
    seg_start = semi_pos + 1 if semi_pos >= decl_start else decl_start
    nl_pos = code.rfind("\n", seg_start, match_start)
    line_start = nl_pos + 1 if nl_pos >= seg_start else seg_start
    first_line = code[line_start:match_start].lstrip()
    head_m = re.match(r"([A-Za-z_][A-Za-z0-9_']*)\b", first_line)
    if head_m and head_m.group(1) in _EXEMPT_CONCLUSION_KWS:
        return True
    # Check whether we are inside the proof/value body (after a top-level `:=`).
    prefix = code[seg_start:match_start]
    if _has_top_level_assign(prefix):
        cur_end = match_start
        while cur_end > seg_start:
            nl_p = code.rfind("\n", seg_start, cur_end)
            ls = nl_p + 1 if nl_p >= seg_start else seg_start
            ln = code[ls:cur_end].lstrip()
            hm = re.match(r"([A-Za-z_][A-Za-z0-9_']*)\b", ln)
            if hm and hm.group(1) in _EXEMPT_CONCLUSION_KWS:
                return True
            if ":=" in ln:
                return True
            if ls <= seg_start:
                break
            cur_end = ls - 1
    return False


def _matches_conclusion_const(
    code: str,
    colon_re: re.Pattern[str],
    def_re: re.Pattern[str],
    alias_re: re.Pattern[str] | None = None,
) -> bool:
    """Detect `: True :=` / `:= True` (or `False`) conclusions while ignoring `example`, `have`/`let`/`suffices`/`show`, and unrelated helper defs."""
    matches = list(_TOP_DECL_START_RE.finditer(code))
    has_thm_or_lemma = any(m.group("kw") in ("theorem", "lemma") for m in matches)

    def _enclosing_decl(pos: int) -> tuple[str, int, int]:
        for idx, dm in enumerate(matches):
            start = dm.start()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
            if start <= pos < end:
                return dm.group("kw"), start, end
        return "", 0, len(code)

    for m in colon_re.finditer(code):
        decl_kw, decl_start, _ = _enclosing_decl(m.start())
        if _is_exempt_const_clause(code, m.start(), decl_kw, decl_start):
            continue
        return True

    const_aliases: set[str] = set()
    for idx, m in enumerate(matches):
        kw = m.group("kw")
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
        decl_text = code[start:end]
        if kw in ("theorem", "lemma"):
            if def_re.search(decl_text) and ":=" in decl_text:
                after_eq = decl_text.split(":=", 1)[1].lstrip()
                val_word = re.match(
                    r"(?:\(\s*)*(?:(?:«_root_»|_root_)\s*\.\s*)?(True|False)(?:\s*\))*(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;]|by\b)",
                    after_eq,
                )
                if val_word:
                    return True
        elif alias_re is not None and kw in ("def", "abbrev"):
            am = alias_re.search(decl_text)
            if am:
                def_name = am.group("name").replace("«", "").replace("»", "")
                tail = def_name.rsplit(".", 1)[-1]
                if not has_thm_or_lemma or tail in ("main", "statement"):
                    return True
                const_aliases.add(def_name)

    if const_aliases:
        for idx, m in enumerate(matches):
            if m.group("kw") not in ("theorem", "lemma"):
                continue
            start = m.start()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
            tm = _THM_CONCL_NAME_RE.search(code[start:end])
            if tm:
                concl = tm.group("concl").replace("«", "").replace("»", "")
                if concl in const_aliases:
                    return True
    return False


def _has_sorry_in_def(code: str) -> bool:
    """Return True if any non-theorem declaration body contains `sorry`."""
    matches = list(_TOP_DECL_START_RE.finditer(code))
    for idx, m in enumerate(matches):
        if m.group("kw") not in _NON_THEOREM_SORRY_KWS:
            continue
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
        if _SORRY_RE.search(code[start:end]):
            return True
    return False


def _normalize_token_set(val: Any) -> set[str]:
    tokens: set[str] = set()
    if isinstance(val, str):
        for part in re.split(r"[,;\s]+", val):
            t = part.strip().lower()
            if t:
                tokens.add(t)
    elif isinstance(val, (list, tuple, set, frozenset)):
        for item in val:
            if isinstance(item, str):
                for part in re.split(r"[,;\s]+", item):
                    t = part.strip().lower()
                    if t:
                        tokens.add(t)
    return tokens


def _iter_meta_strings(obj: Any, *, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_meta_strings(v, depth=depth + 1))
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for v in obj:
            out.extend(_iter_meta_strings(v, depth=depth + 1))
    return out


def _extract_tags(meta: dict[str, Any]) -> set[str]:
    tags: set[str] = set()
    for key in ("tags", "mo_tags", "mse_tags"):
        tags.update(_normalize_token_set(meta.get(key)))
    for nested_key in ("question", "source", "mo", "mse"):
        nested = meta.get(nested_key)
        if isinstance(nested, dict):
            tags.update(_normalize_token_set(nested.get("tags")))
    return tags


def _extract_oeis_keywords(meta: dict[str, Any]) -> set[str]:
    kws: set[str] = set()
    for key in ("keywords", "keyword", "oeis_keywords", "oeis_keyword"):
        kws.update(_normalize_token_set(meta.get(key)))
    for nested_key in ("oeis", "source", "sequence"):
        nested = meta.get(nested_key)
        if isinstance(nested, dict):
            for key in ("keywords", "keyword"):
                kws.update(_normalize_token_set(nested.get(key)))
    return kws


def _is_mo_closed(family: str, meta: dict[str, Any]) -> bool:
    for key in ("closed_reason", "closed_date"):
        if meta.get(key):
            return True
    if meta.get("is_closed") is True:
        return True
    if family in ("mo", "mse") and meta.get("closed") is True:
        return True

    question = meta.get("question")
    if isinstance(question, dict):
        if (
            question.get("closed") is True
            or question.get("is_closed") is True
            or bool(question.get("closed_reason"))
            or bool(question.get("closed_date"))
        ):
            return True
        q_status = " ".join(str(question.get("status") or "").split())
        if q_status and _CLOSED_STATUS_RE.search(q_status):
            return True

    mo_status = " ".join(str(meta.get("mo_status") or "").split())
    if mo_status and _CLOSED_STATUS_RE.search(mo_status):
        return True

    if family in ("mo", "mse"):
        for key in ("status", "state"):
            st = " ".join(str(meta.get(key) or "").split())
            if st and _CLOSED_STATUS_RE.search(st):
                return True
    return False


def _is_open_review_flagged(meta: dict[str, Any]) -> bool:
    val = meta.get("open_review")
    if isinstance(val, str):
        return val.strip().lower() == "flagged"
    if isinstance(val, dict):
        return str(val.get("status") or val.get("verdict") or "").strip().lower() == "flagged"
    return False


def _is_open_review_confirmed(meta: dict[str, Any]) -> bool:
    val = meta.get("open_review")
    if isinstance(val, str):
        return val.strip().lower() == "confirmed"
    if isinstance(val, dict):
        return str(val.get("status") or val.get("verdict") or "").strip().lower() == "confirmed"
    return False


def _source_cache_stem(root_id: str) -> str | None:
    m_mo = _SRC_CACHE_MO_RE.match(root_id)
    if m_mo:
        return f"se_mathoverflow_{m_mo.group(1)}"
    m_mse = _SRC_CACHE_MSE_RE.match(root_id)
    if m_mse:
        return f"se_math_{m_mse.group(1)}"
    m_oeis = _SRC_CACHE_OEIS_RE.match(root_id)
    if m_oeis:
        return f"oeis_A{m_oeis.group(1)}"
    m_arx = _SRC_CACHE_ARXIV_RE.match(root_id)
    if m_arx:
        return f"arxiv_{m_arx.group(1)}"
    return None


def _extract_source_cache_metadata(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract compact auditable fields from cached MO/MSE/OEIS/arXiv JSON payloads."""
    out: dict[str, Any] = {}
    candidate_dicts: list[dict[str, Any]] = [raw]
    for list_key in ("items", "results"):
        seq = raw.get(list_key)
        if isinstance(seq, list) and seq and isinstance(seq[0], dict):
            candidate_dicts.append(seq[0])
    for nested_key in ("question", "data", "entry"):
        sub = raw.get(nested_key)
        if isinstance(sub, dict):
            candidate_dicts.append(sub)

    tags: set[str] = set()
    keywords: set[str] = set()
    for d in candidate_dicts:
        if d.get("closed_reason") and "closed_reason" not in out:
            out["closed_reason"] = str(d["closed_reason"])[:200]
        if d.get("closed_date") and "closed_date" not in out:
            out["closed_date"] = d["closed_date"]
        if d.get("is_closed") is True or d.get("closed") is True:
            out["is_closed"] = True
        for tk in ("tags", "mo_tags", "mse_tags"):
            tags.update(_normalize_token_set(d.get(tk)))
        for kk in ("keywords", "keyword", "oeis_keywords", "oeis_keyword"):
            keywords.update(_normalize_token_set(d.get(kk)))
    if tags:
        out["tags"] = sorted(tags)
    if keywords:
        out["keywords"] = sorted(keywords)
    return out


def score_statement_risk(raw_text: str, stripped_code: str) -> float:
    """Compute calibrated Tier-0 offline probability of a statement being flagged."""
    norm = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    code = stripped_code if isinstance(stripped_code, str) else ""
    code_bytes = len(code.encode("utf-8"))
    def_cnt = len(_RISK_DECL_DEF_RE.findall(code))
    doc = "\n".join(_RISK_DOC_RE.findall(norm))
    m_main = _RISK_MAIN_RE.search(code)
    thm_code = m_main.group(0) if m_main else code

    feats = {
        "log_code_bytes": math.log1p(max(0, code_bytes)),
        "def_count_log": math.log1p(def_cnt),
        "has_zero_defs": 1.0 if def_cnt == 0 else 0.0,
        "noncomputable": 1.0 if _RISK_NONCOMP_RE.search(code) else 0.0,
        "has_nat_sub_unguarded": 1.0 if _RISK_NAT_SUB_RE.search(thm_code) else 0.0,
        "has_nat_div_in_thm": 1.0 if _RISK_NAT_DIV_RE.search(thm_code) else 0.0,
        "has_exists_fn": 1.0 if _RISK_EXISTS_FN_RE.search(thm_code) else 0.0,
        "has_finite_only": 1.0 if _RISK_FINITE_ONLY_RE.search(thm_code) else 0.0,
        "has_thm_title_doc": 1.0 if _RISK_THM_TITLE_RE.search(doc) else 0.0,
        "has_unbounded_nat": 1.0 if _RISK_UNBOUNDED_NAT_RE.search(thm_code) else 0.0,
    }
    z = _TIER0_RISK_BIAS + sum(_TIER0_RISK_WEIGHTS[k] * v for k, v in feats.items())
    z = max(-30.0, min(30.0, z))
    return round(1.0 / (1.0 + math.exp(-z)), 3)


_MERGE_TOKEN_KEYS: frozenset[str] = frozenset(
    {"tags", "mo_tags", "mse_tags", "keywords", "keyword", "oeis_keywords", "oeis_keyword"}
)


def _merge_metadata(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in overlay.items():
        if val is None:
            continue
        if key in _MERGE_TOKEN_KEYS and merged.get(key) is not None:
            merged[key] = sorted(_normalize_token_set(merged.get(key)) | _normalize_token_set(val))
            continue
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_metadata(merged[key], val)
        else:
            merged[key] = val
    return merged


def _read_json_file_safe(path: Path, *, max_bytes: int) -> Any | None:
    if is_link_or_junction(path):
        return None
    try:
        st = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return json.loads(raw.decode("utf-8"), parse_constant=reject_json_constant)
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def load_catalog_index(oma_root: Path) -> dict[str, dict[str, Any]]:
    """Thread-safe bounded LRU loader for `data/catalog.json` with symlink checks and size cap."""
    data_dir = oma_root / "data"
    if is_unc_or_network_path(data_dir) or is_link_or_junction(data_dir):
        return {}
    cat_path = data_dir / "catalog.json"
    if is_unc_or_network_path(cat_path) or is_link_or_junction(cat_path):
        return {}
    try:
        st = cat_path.lstat()
    except OSError:
        return {}
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CATALOG_BYTES:
        return {}
    try:
        if cat_path.resolve().parent != data_dir.resolve():
            return {}
    except OSError:
        return {}

    stat_key = (st.st_mtime_ns, st.st_size, st.st_ino)
    cache_key = os.path.normcase(os.path.abspath(str(cat_path)))
    with _CACHE_LOCK:
        cached = _CATALOG_INDEX_CACHE.get(cache_key)
        if cached and cached[0] == stat_key:
            return cached[1]

    raw = _read_json_file_safe(cat_path, max_bytes=_MAX_CATALOG_BYTES)
    index: dict[str, dict[str, Any]] = {}
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("problems"), list):
            items = raw["problems"]
        else:
            for k, v in raw.items():
                if isinstance(k, str) and isinstance(v, dict):
                    index[k] = v
            items = []
    else:
        items = []

    for item in items:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]:
            index[item["id"]] = item

    with _CACHE_LOCK:
        _CATALOG_INDEX_CACHE.pop(cache_key, None)
        while len(_CATALOG_INDEX_CACHE) >= _CATALOG_CACHE_MAX_ENTRIES:
            _CATALOG_INDEX_CACHE.pop(next(iter(_CATALOG_INDEX_CACHE)), None)
        _CATALOG_INDEX_CACHE[cache_key] = (stat_key, index)
    return index


_load_catalog_index = load_catalog_index


def _load_contained_companion_json(base_dir: Path, stem: str) -> dict[str, Any] | None:
    if is_unc_or_network_path(base_dir) or is_link_or_junction(base_dir):
        return None
    try:
        resolved_base = base_dir.resolve()
        cand = base_dir / f"{stem}.json"
        if is_unc_or_network_path(cand) or is_link_or_junction(cand):
            return None
        if cand.resolve().parent != resolved_base:
            return None
        st = cand.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_COMPANION_JSON_BYTES:
        return None
    stat_key = (st.st_mtime_ns, st.st_size, st.st_ino)
    cache_key = os.path.normcase(os.path.abspath(str(cand)))
    with _CACHE_LOCK:
        cached = _COMPANION_JSON_CACHE.get(cache_key)
        if cached and cached[0] == stat_key:
            return cached[1]
    data = _read_json_file_safe(cand, max_bytes=_MAX_COMPANION_JSON_BYTES)
    if not isinstance(data, dict):
        return None
    with _CACHE_LOCK:
        _COMPANION_JSON_CACHE.pop(cache_key, None)
        while len(_COMPANION_JSON_CACHE) >= _COMPANION_JSON_CACHE_MAX_ENTRIES:
            _COMPANION_JSON_CACHE.pop(next(iter(_COMPANION_JSON_CACHE)), None)
        _COMPANION_JSON_CACHE[cache_key] = (stat_key, data)
    return data


def _cached_dir_json_stems(base_dir: Path) -> frozenset[str]:
    """Return cached set of `.json` file stems inside `base_dir`, keyed by `(st_mtime_ns, st_ino)`."""
    if is_unc_or_network_path(base_dir) or is_link_or_junction(base_dir):
        return frozenset()
    try:
        st = base_dir.lstat()
    except OSError:
        return frozenset()
    if not stat.S_ISDIR(st.st_mode):
        return frozenset()
    stat_key = (st.st_mtime_ns, st.st_ino)
    cache_key = os.path.normcase(os.path.abspath(str(base_dir)))
    with _CACHE_LOCK:
        cached = _DIR_STEMS_CACHE.get(cache_key)
        if cached and cached[0] == stat_key:
            return cached[1]
    stems: set[str] = set()
    try:
        with os.scandir(base_dir) as it:
            for entry in it:
                name = entry.name
                if name.endswith(".json"):
                    stems.add(name[:-5])
    except OSError:
        return frozenset()
    frozen = frozenset(stems)
    with _CACHE_LOCK:
        _DIR_STEMS_CACHE.pop(cache_key, None)
        while len(_DIR_STEMS_CACHE) >= _DIR_STEMS_CACHE_MAX_ENTRIES:
            _DIR_STEMS_CACHE.pop(next(iter(_DIR_STEMS_CACHE)), None)
        _DIR_STEMS_CACHE[cache_key] = (stat_key, frozen)
    return frozen


def _load_open_review_flagged_map(oma_root: Path) -> dict[str, Any]:
    content_dir = oma_root / "content"
    if is_unc_or_network_path(content_dir) or is_link_or_junction(content_dir):
        return {}
    or_path = content_dir / "open_review.json"
    if is_unc_or_network_path(or_path) or is_link_or_junction(or_path):
        return {}
    try:
        st = or_path.lstat()
    except OSError:
        return {}
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CATALOG_BYTES:
        return {}
    stat_key = (st.st_mtime_ns, st.st_size, st.st_ino)
    cache_key = os.path.normcase(os.path.abspath(str(or_path)))
    with _CACHE_LOCK:
        cached = _OPEN_REVIEW_FLAGGED_CACHE.get(cache_key)
        if cached and cached[0] == stat_key:
            return cached[1]
    try:
        if or_path.resolve().parent != content_dir.resolve():
            return {}
    except OSError:
        return {}
    raw = _read_json_file_safe(or_path, max_bytes=_MAX_CATALOG_BYTES)
    if not isinstance(raw, dict):
        return {}
    flagged = raw.get("flagged")
    out: dict[str, Any] = {}
    if isinstance(flagged, dict):
        for k, v in flagged.items():
            if isinstance(k, str) and k.strip():
                out[k.strip()] = v
    elif isinstance(flagged, list):
        for item in flagged:
            if isinstance(item, str) and item.strip():
                out[item.strip()] = True
            elif isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip():
                out[item["id"].strip()] = item
    with _CACHE_LOCK:
        _OPEN_REVIEW_FLAGGED_CACHE.pop(cache_key, None)
        while len(_OPEN_REVIEW_FLAGGED_CACHE) >= _CATALOG_CACHE_MAX_ENTRIES:
            _OPEN_REVIEW_FLAGGED_CACHE.pop(next(iter(_OPEN_REVIEW_FLAGGED_CACHE)), None)
        _OPEN_REVIEW_FLAGGED_CACHE[cache_key] = (stat_key, out)
    return out


def load_statement_metadata(
    problem_id: str,
    statement_path: Path | None = None,
    *,
    oma_root: Path | None = None,
    catalog_index: dict[str, dict[str, Any]] | None = None,
    flagged_map: dict[str, Any] | set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Load local companion metadata from catalog, proposals, physics, or open_review JSON files.

    Purely local and fail-soft: returns `{}` if IDs are invalid, files are absent,
    or JSON is malformed, so offline audits and discovery refreshes never crash.
    """
    try:
        pid = validate_problem_id(problem_id)
    except ValueError:
        return {}
    root_id = re.sub(r"\.R\d+.*$", "", pid)
    if not root_id:
        return {}

    repo_root = oma_root
    if repo_root is None and statement_path is not None:
        if is_unc_or_network_path(statement_path):
            return {}
        try:
            sp = Path(statement_path).resolve()
        except OSError:
            return {}
        if sp.parent.name == "statements":
            repo_root = sp.parent.parent
    if repo_root is None or is_unc_or_network_path(repo_root):
        return {}

    merged: dict[str, Any] = {}
    ids_to_check = [root_id] if root_id == pid else [root_id, pid]

    cat_index = catalog_index if catalog_index is not None else _load_catalog_index(repo_root)
    for cid in ids_to_check:
        entry = cat_index.get(cid)
        if isinstance(entry, dict):
            merged = _merge_metadata(merged, entry)

    for rel_dir in (("content", "proposals"), ("content", "physics", "problems")):
        base_dir = repo_root.joinpath(*rel_dir)
        stems = _cached_dir_json_stems(base_dir)
        if not stems:
            continue
        for cid in ids_to_check:
            if cid not in stems:
                continue
            comp = _load_contained_companion_json(base_dir, cid)
            if comp:
                merged = _merge_metadata(merged, comp)

    sc_stem = _source_cache_stem(root_id)
    if sc_stem:
        cache_dirs: list[Path] = []
        if repo_root.parent != repo_root:
            cache_dirs.append(repo_root.parent / "source_cache")
        cache_dirs.append(repo_root / "source_cache")
        for cdir in cache_dirs:
            stems = _cached_dir_json_stems(cdir)
            if sc_stem not in stems:
                continue
            sc_raw = _load_contained_companion_json(cdir, sc_stem)
            if sc_raw:
                sc_meta = _extract_source_cache_metadata(sc_raw)
                if sc_meta:
                    merged = _merge_metadata(merged, sc_meta)
                break

    eff_flagged = flagged_map if flagged_map is not None else _load_open_review_flagged_map(repo_root)
    if isinstance(eff_flagged, dict):
        for cid in ids_to_check:
            if cid in eff_flagged:
                entry = eff_flagged[cid]
                if isinstance(entry, dict):
                    merged = _merge_metadata(merged, {"open_review": {**entry, "status": "flagged"}})
                else:
                    merged = _merge_metadata(merged, {"open_review": "flagged"})
    else:
        for cid in ids_to_check:
            if cid in eff_flagged:
                merged = _merge_metadata(merged, {"open_review": "flagged"})

    return merged


def detect_problem_family(problem_id: str) -> str:
    """Classify a problem ID into its calibrated family."""
    pid = (problem_id or "").strip().lower()
    if pid.startswith("mo-"):
        return "mo"
    if pid.startswith("mse-"):
        return "mse"
    if pid.startswith("arxiv-"):
        return "arxiv"
    if pid.startswith("oeis-"):
        return "oeis"
    if pid.startswith("opg-"):
        return "opg"
    if pid.startswith("erdos"):
        return "erdos"
    return "catalog"


def audit_statement_text(
    problem_id: str,
    text: str,
    *,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run static and cached-metadata pre-flight formalization checks on a Lean statement."""
    family = detect_problem_family(problem_id)
    family_threshold = FAMILY_BLOCK_THRESHOLDS.get(family, 0.85)
    meta = metadata if isinstance(metadata, dict) else {}
    raw_text = text if isinstance(text, str) else ""

    flags: list[str] = []
    reasons: list[str] = []
    hard_blocked = False
    score = 0.0

    def add_flag(flag: str, reason: str, *, hard: bool = False, weight: float = 0.0) -> None:
        nonlocal hard_blocked, score
        if flag not in flags:
            flags.append(flag)
            reasons.append(reason)
            if hard:
                hard_blocked = True
            else:
                score += weight

    # 1. Size and NUL-byte check on raw statement text
    if "\x00" in raw_text:
        add_flag(
            "contains_nul_byte",
            "Statement contains NUL byte.",
            hard=True,
        )
    raw_bytes = len(raw_text.encode("utf-8"))
    if raw_bytes > MAX_STATEMENT_BYTES:
        add_flag(
            "excessive_bytes",
            f"Raw statement size ({raw_bytes} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit.",
            hard=True,
        )

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    stripped, code, _ = strip_and_mask_lean_text(normalized)

    # 2. Empty / comment-only checks
    if not normalized.strip():
        add_flag("empty_statement", "Statement file is empty.", hard=True)
    elif not _DECL_KEYWORD_RE.search(code):
        add_flag(
            "comment_only",
            "Statement contains no theorem, def, or lemma declaration outside comments.",
            hard=True,
        )

    # 3. Placeholder `: True :=` / `:= True`
    if _matches_conclusion_const(code, _PLACEHOLDER_TRUE_COLON_RE, _PLACEHOLDER_TRUE_DEF_RE, _TRUE_ALIAS_DEF_RE):
        add_flag(
            "placeholder_true",
            "Statement concludes with trivial `True` placeholder.",
            hard=True,
        )

    # 4. Broken `sorryAx`, `admit`, or `sorry` inside a `def`/`abbrev`/etc.
    if _SORRY_AX_RE.search(code):
        add_flag(
            "contains_sorry_in_statement",
            "Statement contains forbidden `sorryAx`.",
            hard=True,
        )
    elif _ADMIT_RE.search(code):
        add_flag(
            "contains_sorry_in_statement",
            "Statement contains broken `admit`.",
            hard=True,
        )
    elif _has_sorry_in_def(code):
        add_flag(
            "contains_sorry_in_statement",
            "Statement contains `sorry` inside a `def`/`abbrev`/`instance`/`structure`/`class`/`inductive`/`coinductive` definition.",
            hard=True,
        )

    # 4b. Banned Lean soundness/kernel/meta constructs (allowing `sorry` in theorem statements)
    banned_constructs = scan_banned_lean_constructs(code, allow_sorry=True, precleaned=True)
    if banned_constructs:
        add_flag(
            "banned_lean_construct",
            f"Statement contains forbidden construct(s): {', '.join(banned_constructs)}.",
            hard=True,
        )

    # 5. ZFC independence citations in statement text/header or metadata
    meta_text = "\n".join(_iter_meta_strings(meta))
    if _ZFC_INDEP_RE.search(normalized) or (meta_text and _ZFC_INDEP_RE.search(meta_text)):
        add_flag(
            "zfc_independent",
            "Statement header or metadata indicates ZFC independence/undecidability.",
            hard=True,
        )

    # 6. MathOverflow / MSE metadata traps
    if _is_mo_closed(family, meta):
        add_flag("mo_closed", "Metadata marks question as closed.", hard=True)

    tags = _extract_tags(meta)
    if tags & _MO_REF_REQ_TAGS:
        add_flag("mo_ref_req", "Metadata tags mark question as reference-request.", hard=True)
    if tags & _MO_SOFT_TAGS:
        add_flag("mo_soft", "Metadata tags mark question as soft-question.", hard=True)

    # 7. OEIS dead / uned / dumb keywords
    oeis_kws = _extract_oeis_keywords(meta)
    bad_kws = sorted(oeis_kws & _OEIS_BAD_KEYWORDS)
    if bad_kws:
        add_flag(
            "oeis_kw_dead_uned",
            f"OEIS metadata contains disqualifying keyword(s): {', '.join(bad_kws)}.",
            hard=True,
        )

    # 8. Open review flagged
    if _is_open_review_flagged(meta):
        add_flag(
            "open_review_flagged",
            "Metadata marks statement as `open_review == 'flagged'`.",
            hard=True,
        )

    # --- Soft-warning traps (risk score 0.0..1.0) ---
    code_bytes = len(code.encode("utf-8"))
    risk_p_flagged: float | None = None
    calibrated_blocked = False
    if code.strip():
        if _matches_conclusion_const(code, _TRIVIAL_FALSE_COLON_RE, _TRIVIAL_FALSE_DEF_RE, _FALSE_ALIAS_DEF_RE):
            add_flag(
                "trivial_false_conjecture",
                "Statement concludes directly with `: False`.",
                weight=_SOFT_WEIGHTS["trivial_false_conjecture"],
            )

        sorry_count = len(_SORRY_RE.findall(code))
        axiom_count = len(_AXIOM_DECL_RE.findall(code))
        if axiom_count > 0 or sorry_count >= 3:
            add_flag(
                "heavy_sorry_axioms",
                f"Statement has heavy sorry/axiom footprint (axioms={axiom_count}, sorry={sorry_count}).",
                weight=_SOFT_WEIGHTS["heavy_sorry_axioms"],
            )

        if not _MATHLIB_IMPORT_RE.search(code):
            add_flag(
                "missing_mathlib_import",
                "Statement does not import `Mathlib` or `FormalConjectures`.",
                weight=_SOFT_WEIGHTS["missing_mathlib_import"],
            )

        if any(pat.search(code) for pat in _UNBOUNDED_META_PATTERNS):
            add_flag(
                "unbounded_universal_meta",
                "Statement uses unbounded universal quantification over `Sort`/`Type*`/`Prop` or Lean meta APIs.",
                weight=_SOFT_WEIGHTS["unbounded_universal_meta"],
            )

        risk_p_flagged = score_statement_risk(normalized, code)
        if (
            not hard_blocked
            and code_bytes >= _TIER0_RISK_MIN_CODE_BYTES
            and family in _TIER0_RISK_FAMILIES
            and not _is_open_review_confirmed(meta)
        ):
            if risk_p_flagged >= _TIER0_RISK_BLOCK_THRESHOLD:
                add_flag(
                    "calibrated_high_risk",
                    f"Calibrated Tier-0 risk model flagged statement (p={risk_p_flagged:.3f} >= {_TIER0_RISK_BLOCK_THRESHOLD:.2f}).",
                    weight=0.0,
                )
                calibrated_blocked = True
                score = max(score, risk_p_flagged)
            elif risk_p_flagged >= _TIER0_RISK_WARN_THRESHOLD and score < WARN_SCORE_THRESHOLD:
                add_flag(
                    "calibrated_elevated_risk",
                    f"Calibrated Tier-0 risk model elevated statement risk (p={risk_p_flagged:.3f} >= {_TIER0_RISK_WARN_THRESHOLD:.2f}).",
                    weight=0.0,
                )
                score = max(score, 0.40)

    if hard_blocked:
        score = 1.0
    else:
        score = min(1.0, max(0.0, score))

    if hard_blocked or calibrated_blocked or score >= family_threshold:
        severity = "block"
    elif score >= WARN_SCORE_THRESHOLD:
        severity = "warn"
    else:
        severity = "pass"

    return {
        "ok": severity != "block",
        "problem_id": problem_id,
        "family": family,
        "severity": severity,
        "score": round(score, 3),
        "risk_p_flagged": risk_p_flagged,
        "threshold": family_threshold,
        "flags": flags,
        "reasons": reasons,
    }


def audit_statement_file(
    problem_id: str,
    path: Path,
    *,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read a statement `.lean` file safely and delegate to `audit_statement_text`."""
    family = detect_problem_family(problem_id)
    family_threshold = FAMILY_BLOCK_THRESHOLDS.get(family, 0.85)

    def _blocked(reason: str) -> dict[str, Any]:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "risk_p_flagged": None,
            "threshold": family_threshold,
            "flags": ["empty_statement"],
            "reasons": [reason],
        }

    if is_unc_or_network_path(path):
        return _blocked(f"Refusing UNC/network statement path: {path}")

    p = Path(path)
    if is_unc_or_network_path(p) or is_link_or_junction(p):
        return _blocked(f"Refusing symlink/junction or network statement path: {p}")

    try:
        st = p.lstat()
    except FileNotFoundError:
        return _blocked(f"Statement file not found: {p}")
    except OSError as exc:
        return _blocked(f"Could not stat statement file {p}: {exc}")

    if not stat.S_ISREG(st.st_mode):
        return _blocked(f"Statement path is not a regular file: {p}")

    file_size = st.st_size

    if file_size > MAX_STATEMENT_BYTES:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "risk_p_flagged": None,
            "threshold": family_threshold,
            "flags": ["excessive_bytes"],
            "reasons": [f"Raw statement file size ({file_size} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit."],
        }

    try:
        # Cap read window to avoid exhausting memory on pathological oversized files.
        read_limit = MAX_STATEMENT_BYTES + 1024
        with p.open("rb") as fh:
            raw = fh.read(read_limit)
    except OSError as exc:
        return _blocked(f"Could not read statement file {p}: {exc}")

    if len(raw) > MAX_STATEMENT_BYTES:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "risk_p_flagged": None,
            "threshold": family_threshold,
            "flags": ["excessive_bytes"],
            "reasons": [f"Raw statement file size ({len(raw)} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit."],
        }

    if b"\x00" in raw:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "risk_p_flagged": None,
            "threshold": family_threshold,
            "flags": ["contains_nul_byte"],
            "reasons": [f"Statement file contains NUL byte: {p}"],
        }

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "risk_p_flagged": None,
            "threshold": family_threshold,
            "flags": ["invalid_utf8"],
            "reasons": [f"Statement file is not valid UTF-8 ({exc}): {p}"],
        }

    effective_meta = load_statement_metadata(problem_id, p) if metadata is None else metadata
    return audit_statement_text(problem_id, text, metadata=effective_meta)
