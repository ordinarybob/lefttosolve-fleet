"""Zero-cost (Tier 0+1) pre-flight statement auditor for lts-fleet.

Performs static Lean statement linting combined with cached metadata checks to
block unfaithful, placeholder, closed, or junk statements before solver workers
spend compile or LLM budget on them, using family-calibrated risk thresholds.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

MAX_STATEMENT_BYTES = 262144  # 256 KiB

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
_PLACEHOLDER_TRUE_COLON_RE = re.compile(r"(?::|,)\s*True\s*:=")
_PLACEHOLDER_TRUE_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma|def)\b[^;]*?:=\s*True(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;]|by\b)"
)
_SORRY_AX_RE = re.compile(r"(?<![A-Za-z0-9_])sorryAx(?![A-Za-z0-9_'])")
_ADMIT_RE = re.compile(r"(?<![A-Za-z0-9_])admit(?![A-Za-z0-9_'])")
_SORRY_RE = re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")
_AXIOM_DECL_RE = re.compile(r"(?<![A-Za-z0-9_.])axioms?(?=\s)")

# Top-level declaration starter used to isolate `def`/`abbrev` bodies from subsequent `theorem`s.
_TOP_DECL_START_RE = re.compile(
    r"(?m)^[ \t]*(?:@\[[^\]]*\][ \t]*)*"
    r"(?:(?:private|protected|noncomputable|unsafe|partial)[ \t]+)*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|class|inductive|instance|axiom|"
    r"namespace|section|end|open|variable|universe|set_option|#)\b"
)

_ZFC_INDEP_RE = re.compile(
    r"\b(?:independent\s+of\s+(?:the\s+axioms\s+of\s+)?zfc|"
    r"undecidable\s+in\s+zfc|"
    r"unprovable\s+in\s+zfc|"
    r"zfc[-\s]+independent)\b",
    re.I,
)
_CLOSED_STATUS_RE = re.compile(r"(?<!not\s)(?<!un)\bclosed\b", re.I)

# Soft-warning patterns.
_TRIVIAL_FALSE_COLON_RE = re.compile(r"(?::|,)\s*False\s*:=")
_TRIVIAL_FALSE_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma|def)\b[^;]*?:=\s*False(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;])"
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


def _strip_lean_comments(text: str) -> str:
    """Strip Lean `--` and nested `/- ... -/` comments while preserving string literals and lines."""
    n = len(text)
    out: list[str] = []
    i = 0
    depth = 0
    block_had_newline = False

    while i < n:
        ch = text[i]
        if depth == 0:
            if ch == '"':
                start = i
                i += 1
                while i < n:
                    c = text[i]
                    if c == "\\":
                        i += 2
                        continue
                    i += 1
                    if c == '"':
                        break
                out.append(text[start:i])
                continue

            if ch == "'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                if i + 2 < n and text[i + 1] == "\\" and i + 3 < n and text[i + 3] == "'":
                    out.append(text[i : i + 4])
                    i += 4
                    continue
                if i + 2 < n and text[i + 1] not in ("'", "\\", "\n", "\r") and text[i + 2] == "'":
                    out.append(text[i : i + 3])
                    i += 3
                    continue

            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue

            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                depth = 1
                block_had_newline = False
                i += 2
                continue

            out.append(ch)
            i += 1
        else:
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                depth += 1
                i += 2
            elif ch == "-" and i + 1 < n and text[i + 1] == "/":
                depth -= 1
                i += 2
                if depth == 0 and not block_had_newline:
                    out.append(" ")
            elif ch == "\n":
                block_had_newline = True
                out.append("\n")
                i += 1
            else:
                i += 1

    return "".join(out)


def _matches_conclusion_const(code: str, colon_re: re.Pattern[str], def_re: re.Pattern[str]) -> bool:
    """Detect `: True :=` / `:= True` (or `False`) conclusions while ignoring local `have` steps."""
    for m in colon_re.finditer(code):
        line_start = code.rfind("\n", 0, m.start()) + 1
        line_prefix = code[line_start : m.start()].lstrip()
        if line_prefix.startswith("have ") or line_prefix == "have":
            continue
        return True

    matches = list(_TOP_DECL_START_RE.finditer(code))
    for idx, m in enumerate(matches):
        if m.group("kw") not in ("theorem", "lemma", "def"):
            continue
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
        if def_re.search(code[start:end]):
            return True
    return False


def _has_sorry_in_def(code: str) -> bool:
    """Return True if any `def` or `abbrev` declaration body contains `sorry`."""
    matches = list(_TOP_DECL_START_RE.finditer(code))
    for idx, m in enumerate(matches):
        if m.group("kw") not in ("def", "abbrev"):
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
        q_status = str(question.get("status") or "").strip()
        if q_status and _CLOSED_STATUS_RE.search(q_status):
            return True

    mo_status = str(meta.get("mo_status") or "").strip()
    if mo_status and _CLOSED_STATUS_RE.search(mo_status):
        return True

    if family in ("mo", "mse"):
        for key in ("status", "state"):
            st = str(meta.get(key) or "").strip()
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

    # 1. Size check on raw statement text
    raw_bytes = len(raw_text.encode("utf-8"))
    if raw_bytes > MAX_STATEMENT_BYTES:
        add_flag(
            "excessive_bytes",
            f"Raw statement size ({raw_bytes} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit.",
            hard=True,
        )

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    code = _strip_lean_comments(normalized)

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
    if _matches_conclusion_const(code, _PLACEHOLDER_TRUE_COLON_RE, _PLACEHOLDER_TRUE_DEF_RE):
        add_flag(
            "placeholder_true",
            "Statement concludes with trivial `True` placeholder.",
            hard=True,
        )

    # 4. Broken `sorryAx`, `admit`, or `sorry` inside a `def`/`abbrev`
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
            "Statement contains `sorry` inside a `def`/`abbrev` definition.",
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
    if code.strip():
        if _matches_conclusion_const(code, _TRIVIAL_FALSE_COLON_RE, _TRIVIAL_FALSE_DEF_RE):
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

    if hard_blocked:
        score = 1.0
    else:
        score = min(1.0, max(0.0, score))

    if hard_blocked or score >= family_threshold:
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
    p = Path(path)
    family = detect_problem_family(problem_id)
    family_threshold = FAMILY_BLOCK_THRESHOLDS.get(family, 0.85)

    if not p.is_file():
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "threshold": family_threshold,
            "flags": ["empty_statement"],
            "reasons": [f"Statement file not found: {p}"],
        }

    try:
        file_size = p.stat().st_size
    except OSError as exc:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "threshold": family_threshold,
            "flags": ["empty_statement"],
            "reasons": [f"Could not stat statement file {p}: {exc}"],
        }

    try:
        # Cap read window to avoid exhausting memory on pathological oversized files.
        read_limit = MAX_STATEMENT_BYTES + 1024
        with p.open("rb") as fh:
            raw = fh.read(read_limit)
    except OSError as exc:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
            "threshold": family_threshold,
            "flags": ["empty_statement"],
            "reasons": [f"Could not read statement file {p}: {exc}"],
        }

    text = raw.decode("utf-8", errors="replace")
    result = audit_statement_text(problem_id, text, metadata=metadata)
    if file_size > MAX_STATEMENT_BYTES and "excessive_bytes" not in result["flags"]:
        result["flags"].append("excessive_bytes")
        result["reasons"].append(
            f"Raw statement file size ({file_size} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit."
        )
        result["severity"] = "block"
        result["ok"] = False
        result["score"] = 1.0
    return result
