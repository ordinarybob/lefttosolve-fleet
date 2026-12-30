"""Zero-cost (Tier 0+1) pre-flight statement auditor for lts-fleet.

Performs static Lean statement linting combined with cached metadata checks to
block unfaithful, placeholder, closed, or junk statements before solver workers
spend compile or LLM budget on them, using family-calibrated risk thresholds.
"""
from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any

from .config import (
    is_link_or_junction,
    is_unc_or_network_path,
    reject_json_constant,
    validate_problem_id,
)
from .lean_syntax import mask_lean_string_literals, strip_lean_comments

MAX_STATEMENT_BYTES = 262144  # 256 KiB
_MAX_CATALOG_BYTES = 64 * 1024 * 1024  # 64 MiB
_MAX_COMPANION_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
_CATALOG_CACHE_MAX_ENTRIES = 4
_CATALOG_INDEX_CACHE: dict[str, tuple[int, int, dict[str, dict[str, Any]]]] = {}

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
_PLACEHOLDER_TRUE_DEF_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma|def|abbrev)\b[^;]*?:=\s*True(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;]|by\b)"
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
    r"|set_option[ \t]+[A-Za-z_][A-Za-z0-9_.']*[ \t]+(?:\"[^\"]*\"|\S+)[ \t]+in[ \t]+"
    r"|(?:local|scoped|private|protected|public|meta|noncomputable|unsafe|partial)[ \t]+"
    r")*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|class|inductive|instance|example|axiom|"
    r"namespace|section|end|open|variable|universe|set_option|#)\b"
)
_NON_THEOREM_SORRY_KWS: frozenset[str] = frozenset(
    {"def", "abbrev", "instance", "structure", "class", "inductive"}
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
    r"(?<![A-Za-z0-9_.])(?:theorem|lemma|def|abbrev)\b[^;]*?:=\s*False(?![A-Za-z0-9_'])[ \t]*(?:$|[\n;])"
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


_strip_lean_comments = strip_lean_comments


def _matches_conclusion_const(code: str, colon_re: re.Pattern[str], def_re: re.Pattern[str]) -> bool:
    """Detect `: True :=` / `:= True` (or `False`) conclusions while ignoring local `have` clauses."""
    for m in colon_re.finditer(code):
        line_start = code.rfind("\n", 0, m.start()) + 1
        semi_pos = code.rfind(";", line_start, m.start())
        clause_start = semi_pos + 1 if semi_pos >= line_start else line_start
        clause_prefix = code[clause_start : m.start()].lstrip()
        if (
            clause_prefix.startswith("have ")
            or clause_prefix.startswith("have\t")
            or clause_prefix == "have"
        ):
            continue
        return True

    matches = list(_TOP_DECL_START_RE.finditer(code))
    for idx, m in enumerate(matches):
        if m.group("kw") not in ("theorem", "lemma", "def", "abbrev"):
            continue
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(code)
        if def_re.search(code[start:end]):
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


def _load_catalog_index(oma_root: Path) -> dict[str, dict[str, Any]]:
    cat_path = oma_root / "data" / "catalog.json"
    if is_link_or_junction(cat_path):
        return {}
    try:
        st = cat_path.lstat()
    except OSError:
        return {}
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CATALOG_BYTES:
        return {}

    cache_key = str(cat_path.resolve()) if cat_path.exists() else str(cat_path)
    cached = _CATALOG_INDEX_CACHE.get(cache_key)
    if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return cached[2]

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

    if len(_CATALOG_INDEX_CACHE) >= _CATALOG_CACHE_MAX_ENTRIES:
        oldest_key = next(iter(_CATALOG_INDEX_CACHE))
        _CATALOG_INDEX_CACHE.pop(oldest_key, None)
    _CATALOG_INDEX_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, index)
    return index


def _load_contained_companion_json(base_dir: Path, stem: str) -> dict[str, Any] | None:
    if is_link_or_junction(base_dir):
        return None
    try:
        resolved_base = base_dir.resolve()
        cand = base_dir / f"{stem}.json"
        if is_link_or_junction(cand):
            return None
        if cand.resolve().parent != resolved_base:
            return None
    except OSError:
        return None
    data = _read_json_file_safe(cand, max_bytes=_MAX_COMPANION_JSON_BYTES)
    return data if isinstance(data, dict) else None


def _load_open_review_flagged_map(oma_root: Path) -> dict[str, Any]:
    content_dir = oma_root / "content"
    if is_unc_or_network_path(content_dir) or is_link_or_junction(content_dir):
        return {}
    or_path = content_dir / "open_review.json"
    if is_unc_or_network_path(or_path) or is_link_or_junction(or_path):
        return {}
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
    return out


def load_statement_metadata(
    problem_id: str,
    statement_path: Path | None = None,
    *,
    oma_root: Path | None = None,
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

    cat_index = _load_catalog_index(repo_root)
    for cid in ids_to_check:
        entry = cat_index.get(cid)
        if isinstance(entry, dict):
            merged = _merge_metadata(merged, entry)

    for rel_dir in (("content", "proposals"), ("content", "physics", "problems")):
        base_dir = repo_root.joinpath(*rel_dir)
        for cid in ids_to_check:
            comp = _load_contained_companion_json(base_dir, cid)
            if comp:
                merged = _merge_metadata(merged, comp)

    flagged_map = _load_open_review_flagged_map(repo_root)
    for cid in ids_to_check:
        if cid in flagged_map:
            entry = flagged_map[cid]
            if isinstance(entry, dict):
                merged = _merge_metadata(merged, {"open_review": {**entry, "status": "flagged"}})
            else:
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

    # 1. Size check on raw statement text
    raw_bytes = len(raw_text.encode("utf-8"))
    if raw_bytes > MAX_STATEMENT_BYTES:
        add_flag(
            "excessive_bytes",
            f"Raw statement size ({raw_bytes} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit.",
            hard=True,
        )

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = strip_lean_comments(normalized)
    code = mask_lean_string_literals(stripped)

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
            "Statement contains `sorry` inside a `def`/`abbrev`/`instance`/`structure`/`class`/`inductive` definition.",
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
    family = detect_problem_family(problem_id)
    family_threshold = FAMILY_BLOCK_THRESHOLDS.get(family, 0.85)

    def _blocked(reason: str) -> dict[str, Any]:
        return {
            "ok": False,
            "problem_id": problem_id,
            "family": family,
            "severity": "block",
            "score": 1.0,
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

    try:
        # Cap read window to avoid exhausting memory on pathological oversized files.
        read_limit = MAX_STATEMENT_BYTES + 1024
        with p.open("rb") as fh:
            raw = fh.read(read_limit)
    except OSError as exc:
        return _blocked(f"Could not read statement file {p}: {exc}")

    text = raw.decode("utf-8", errors="replace")
    effective_meta = load_statement_metadata(problem_id, p) if metadata is None else metadata
    result = audit_statement_text(problem_id, text, metadata=effective_meta)
    if file_size > MAX_STATEMENT_BYTES and "excessive_bytes" not in result["flags"]:
        result["flags"].append("excessive_bytes")
        result["reasons"].append(
            f"Raw statement file size ({file_size} bytes) exceeds {MAX_STATEMENT_BYTES}-byte limit."
        )
        result["severity"] = "block"
        result["ok"] = False
        result["score"] = 1.0
    return result
