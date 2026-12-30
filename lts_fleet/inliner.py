"""Deterministic atomic root proof inliner for lts-fleet.

Inlines verified internal helper proofs `H1..Hk` together with a root combining
reduction/proof file into a single standalone `proofs/<root>.lean` file (capped
at `max_bytes`, defaulting to 1,600 KiB) so submissions land atomically without
`filed-early` rejections or leaf sniping.
"""
from __future__ import annotations

import re
import stat
from collections.abc import Collection
from pathlib import Path
from typing import Any

from .config import atomic_write_text, is_link_or_junction
from .lean_syntax import (
    extract_lean_imports,
    mask_lean_string_literals,
    match_lean_char_literal,
    match_lean_double_quoted_string,
    match_lean_interpolated_string,
    match_lean_raw_string,
    scan_banned_lean_constructs,
    strip_lean_comments,
)

DEFAULT_MAX_INLINED_BYTES = 1_638_400  # 1,600 KiB
HARD_MAX_FRAGMENT_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap per input file
HARD_MAX_TOTAL_INPUT_BYTES = 8 * 1024 * 1024  # 8 MiB hard cap across all inputs
_STRICT_REQUIRED_IMPORT_RE = re.compile(
    r"\Aimport [A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*\Z"
)

_ROOT_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_])(?:«_root_»|_root_)\s*\.")

_LEAN_IDENT_SEG = r"(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)"
_LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")
_LEAN_IDENT_SEG_RE = re.compile(_LEAN_IDENT_SEG)
_LEAN_MOD_SEG_RE = re.compile(r"«[^«»\r\n]+»|[A-Za-z0-9_'-]+")
_SCAN_TOKEN_RE = re.compile(
    r"(?P<guil>«[^«»\r\n]+»)|(?P<ident>[A-Za-z_][A-Za-z0-9_']*)|"
    r"(?P<num>[0-9]+)|(?P<dot>\.)|(?P<semi>;)|(?P<punct>[^\sA-Za-z0-9_.;«]+)"
)

_SET_OPTION_START_RE = re.compile(r"(?<![A-Za-z0-9_.])set_option\b")
_SET_OPTION_SCOPED_RE = re.compile(
    r'^set_option\s+[A-Za-z_][A-Za-z0-9_.\']*\s+(?:"[^"]*"|\S+)\s+in(?:\s+(.*))?$'
)
_IMPORT_LINE_RE = re.compile(
    r"^[ \t]*(?P<mods>(?:(?:public|meta|private)\s+)*)import\s+(?P<all>(?:all\s+)?)"
    r"(?P<mod>(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+)(?:\.(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+))*)[ \t]*(?=\n|$)",
    re.MULTILINE,
)

_UNSCOPED_NEXT_BLOCK_RE = re.compile(r"^[ \t]*(?:namespace|section|end)\b")

_DECL_KEYWORDS: frozenset[str] = frozenset(
    {
        "theorem",
        "lemma",
        "def",
        "abbrev",
        "structure",
        "class",
        "inductive",
        "coinductive",
        "instance",
        "alias",
    }
)
_NON_BLOCK_NAME_KEYWORDS: frozenset[str] = frozenset(
    {
        "theorem",
        "lemma",
        "def",
        "abbrev",
        "structure",
        "class",
        "inductive",
        "coinductive",
        "instance",
        "namespace",
        "section",
        "mutual",
        "end",
        "open",
        "export",
        "variable",
        "variables",
        "universe",
        "universes",
        "set_option",
        "attribute",
        "example",
        "noncomputable",
        "private",
        "protected",
        "scoped",
        "local",
        "deriving",
        "where",
        "by",
        "import",
        "public",
        "meta",
        "all",
        "axiom",
        "opaque",
        "unsafe",
        "partial",
        "macro",
        "macro_rules",
        "elab",
        "elab_rules",
        "syntax",
        "run_cmd",
        "initialize",
        "builtin_initialize",
        "include",
        "omit",
        "in",
        "let",
        "have",
        "show",
        "from",
        "match",
        "if",
        "then",
        "else",
        "do",
        "return",
        "for",
        "while",
        "repeat",
        "try",
        "catch",
        "finally",
        "fun",
        "forall",
        "exists",
        "calc",
        "suffices",
        "rename_i",
        "notation",
        "infix",
        "infixl",
        "infixr",
        "prefix",
        "postfix",
        "declare_syntax_cat",
        "declare_aesop_rule_sets",
        "aesop",
        "register_option",
        "add_decl_doc",
        "add_tactic_doc",
        "add_aesop_rules",
        "alias",
        "binder_predicate",
        "recommended_spelling",
    }
)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _find_unclosed_block_comment_line(text: str) -> int | None:
    """Return the 1-based line number of an unclosed `/-` block comment, else `None`."""
    n = len(text)
    i = 0
    depth = 0
    open_line = 0

    while i < n:
        ch = text[i]
        if depth == 0:
            if ch == "r":
                end_idx = match_lean_raw_string(text, i)
                if end_idx > i:
                    i = end_idx
                    continue
            if ch == '"':
                i = match_lean_double_quoted_string(text, i)
                continue
            if ch == "!" and i + 1 < n and text[i + 1] == '"':
                end_idx = match_lean_interpolated_string(text, i)
                if end_idx > i:
                    i = end_idx
                    continue
            if ch == "'":
                end_idx = match_lean_char_literal(text, i)
                if end_idx > i:
                    i = end_idx
                    continue
            if ch == "«":
                gm = _LEAN_GUILLEMET_RE.match(text, i)
                if gm is not None:
                    i = gm.end()
                    continue
            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i += 2
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                depth = 1
                open_line = _line_number_at(text, i)
                i += 2
                continue
            i += 1
        else:
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                depth += 1
                i += 2
            elif ch == "-" and i + 1 < n and text[i + 1] == "/":
                depth -= 1
                i += 2
            else:
                i += 1

    return open_line if depth > 0 else None


def _check_set_options(name: str, code_lines: list[str]) -> list[str]:
    violations: list[str] = []
    total_lines = len(code_lines)

    for idx, line in enumerate(code_lines):
        matches = list(_SET_OPTION_START_RE.finditer(line))
        if not matches:
            continue
        for pos_i, m in enumerate(matches):
            seg_end = matches[pos_i + 1].start() if pos_i + 1 < len(matches) else len(line)
            seg = line[m.start() : seg_end].strip()
            scoped_m = _SET_OPTION_SCOPED_RE.match(seg)
            if not scoped_m:
                violations.append(
                    f"{name}: unscoped global set_option at line {idx + 1}: {seg!r}"
                )
                continue

            trailing = (scoped_m.group(1) or "").strip()
            if trailing:
                if _UNSCOPED_NEXT_BLOCK_RE.match(trailing):
                    violations.append(
                        f"{name}: set_option at line {idx + 1} scopes a block rather than a single declaration"
                    )
                continue

            # `set_option ... in` at end of line: verify it precedes a declaration (not EOF or a block open/close).
            if pos_i + 1 < len(matches):
                # Chained `set_option ... in` followed by another `set_option` on the same line.
                continue

            next_nonempty = ""
            for j in range(idx + 1, total_lines):
                cand = code_lines[j].strip()
                if cand:
                    next_nonempty = cand
                    break
            if not next_nonempty or _UNSCOPED_NEXT_BLOCK_RE.match(next_nonempty):
                violations.append(
                    f"{name}: set_option at line {idx + 1} is not clearly scoped to a single declaration"
                )

    return violations


def _split_lean_name_parts(name: str) -> list[str]:
    """Split a dotted Lean identifier into normalized segment names (stripping `«»` quoting)."""
    raw_parts = _LEAN_IDENT_SEG_RE.findall(name)
    out: list[str] = []
    for seg in raw_parts:
        if len(seg) >= 2 and seg[0] == "«" and seg[-1] == "»":
            out.append(seg[1:-1])
        else:
            out.append(seg)
    return out


def _strip_module_guillemets(mod: str) -> str:
    """Remove Lean guillemet delimiters from each segment of a dotted module name."""
    raw_parts = _LEAN_MOD_SEG_RE.findall(mod)
    if not raw_parts:
        return mod.replace("«", "").replace("»", "")
    parts = [
        seg[1:-1] if (len(seg) >= 2 and seg[0] == "«" and seg[-1] == "»") else seg
        for seg in raw_parts
    ]
    return ".".join(parts)


def _tokenize_lean_code(masked: str) -> list[tuple[str, str, int]]:
    return [(m.lastgroup or "", m.group(0), m.start()) for m in _SCAN_TOKEN_RE.finditer(masked)]


def _consume_qualified_name(
    tokens: list[tuple[str, str, int]],
    start_idx: int,
) -> tuple[str, list[str], int]:
    """Consume an optional qualified Lean identifier starting at `start_idx`."""
    n = len(tokens)
    if start_idx >= n:
        return "", [], start_idx
    kind, val, _ = tokens[start_idx]
    if kind == "ident" and val in _NON_BLOCK_NAME_KEYWORDS:
        return "", [], start_idx
    if kind not in ("ident", "guil"):
        return "", [], start_idx

    raw_parts = [val]
    norm_parts = [val[1:-1] if kind == "guil" else val]
    j = start_idx + 1
    while j + 1 < n and tokens[j][0] == "dot" and tokens[j + 1][0] in ("ident", "guil"):
        n_kind, n_val, _ = tokens[j + 1]
        raw_parts.append(n_val)
        norm_parts.append(n_val[1:-1] if n_kind == "guil" else n_val)
        j += 2
    return ".".join(raw_parts), norm_parts, j


def _is_forbidden_oma_parts(parts: list[str], *, is_helper: bool) -> bool:
    if not parts:
        return False
    first = parts[0]
    if first in ("OMAStatements", "OMAReductions"):
        return True
    if first == "OMA" and len(parts) >= 2:
        second = parts[1]
        if second.startswith("S_"):
            return True
        if is_helper and second.startswith("R_"):
            return True
    return False


def _format_lean_name_parts(parts: list[str]) -> str:
    return ".".join(
        p if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", p) else f"«{p}»"
        for p in parts
    )


def _check_blocks_and_oma_collisions(
    name: str,
    masked: str,
    *,
    is_helper: bool,
) -> list[str]:
    """Token-scan `masked` for unbalanced blocks, wrapper escapes, and OMA namespace collisions."""
    violations: list[str] = []
    tokens = _tokenize_lean_code(masked)
    stack: list[tuple[str, str, list[str], int]] = []  # (kind, raw_name, norm_parts, line_no)

    def _current_ns_parts() -> list[str]:
        out: list[str] = []
        for s_kind, _, s_parts, _ in stack:
            if s_kind == "namespace":
                out.extend(s_parts)
        return out

    i = 0
    n = len(tokens)
    while i < n:
        kind, val, pos = tokens[i]
        prev_kind = tokens[i - 1][0] if i > 0 else ""
        prev_val = tokens[i - 1][1] if i > 0 else ""
        if kind != "ident" or prev_kind == "dot":
            i += 1
            continue

        if val in ("namespace", "section", "mutual"):
            line_no = _line_number_at(masked, pos)
            if val == "mutual":
                stack.append(("mutual", "", [], line_no))
                i += 1
                continue
            bname, parts, next_i = _consume_qualified_name(tokens, i + 1)
            stack.append((val, bname, parts, line_no))
            if val == "namespace" and parts:
                eff = _current_ns_parts()
                if _is_forbidden_oma_parts(eff, is_helper=is_helper):
                    if is_helper and len(eff) >= 2 and eff[0] == "OMA" and eff[1].startswith("R_"):
                        label = "helper OMA reduction namespace"
                    else:
                        label = "OMA collision"
                    violations.append(
                        f"{name}: forbidden {label} 'namespace {'.'.join(eff)}' at line {line_no}"
                    )
            i = next_i
            continue

        if val == "end":
            if prev_kind == "ident" and prev_val == "noncomputable":
                i += 1
                continue
            line_no = _line_number_at(masked, pos)
            bname, end_parts, next_i = _consume_qualified_name(tokens, i + 1)
            if not stack:
                label = f"end {bname}" if bname else "end"
                violations.append(f"{name}: unmatched '{label}' at line {line_no}")
                i = next_i
                continue

            top_kind, top_name, top_parts, top_line = stack[-1]
            if not bname:
                stack.pop()
                i = next_i
                continue

            if top_kind == "mutual":
                violations.append(
                    f"{name}: mismatched 'end {bname}' at line {line_no} closing 'mutual' opened at line {top_line}"
                )
                stack.pop()
                i = next_i
                continue

            if top_name == bname or (top_parts and top_parts == end_parts):
                stack.pop()
                i = next_i
                continue

            # Support Lean 4 closing a suffix of a dotted `namespace A.B` via `end B` then `end A`.
            if (
                top_kind == "namespace"
                and end_parts
                and len(end_parts) < len(top_parts)
                and top_parts[-len(end_parts) :] == end_parts
            ):
                rem_parts = top_parts[: -len(end_parts)]
                stack[-1] = (top_kind, _format_lean_name_parts(rem_parts), rem_parts, top_line)
                i = next_i
                continue

            expected = f"{top_kind} {top_name}".strip()
            violations.append(
                f"{name}: mismatched 'end {bname}' at line {line_no} (expected end of '{expected}' opened at line {top_line})"
            )
            stack.pop()
            i = next_i
            continue

        if val in _DECL_KEYWORDS:
            line_no = _line_number_at(masked, pos)
            _, dparts, next_i = _consume_qualified_name(tokens, i + 1)
            if dparts:
                eff = _current_ns_parts() + dparts
                if _is_forbidden_oma_parts(eff, is_helper=is_helper):
                    if is_helper and len(eff) >= 2 and eff[0] == "OMA" and eff[1].startswith("R_"):
                        label = "helper OMA reduction declaration"
                    else:
                        label = "OMA declaration"
                    violations.append(
                        f"{name}: forbidden {label} '{'.'.join(eff)}' at line {line_no}"
                    )
            i = next_i
            continue

        i += 1

    for s_kind, bname, _, line_no in stack:
        label = f"{s_kind} {bname}".strip()
        violations.append(f"{name}: unclosed '{label}' opened at line {line_no}")

    return violations


def _find_banned_label_line(masked: str, label: str) -> int | None:
    if label == "import Lean":
        m = re.search(
            r"(?m)^[ \t]*(?:(?:public|meta|private)\s+)*import\s+(?:all\s+)?(?:«Lean»|Lean)(?![A-Za-z0-9_'-])",
            masked,
        )
        return _line_number_at(masked, m.start()) if m else None
    m = re.search(rf"(?<![A-Za-z0-9_]){re.escape(label)}(?![A-Za-z0-9_'])", masked)
    return _line_number_at(masked, m.start()) if m else None


def _validate_lean_fragment_impl(
    name: str,
    normalized: str,
    *,
    is_helper: bool = False,
    stripped: str,
) -> list[str]:
    violations: list[str] = []
    if "\x00" in normalized:
        violations.append(f"{name}: contains NUL byte")

    unclosed_line = _find_unclosed_block_comment_line(normalized)
    if unclosed_line is not None:
        violations.append(f"{name}: unclosed block comment opened at line {unclosed_line}")

    masked = mask_lean_string_literals(stripped)

    # 1. Forbidden soundness, kernel, and metaprogramming constructs outside comments/string text
    for tok_label in scan_banned_lean_constructs(masked, allow_sorry=False):
        line_no = _find_banned_label_line(masked, tok_label)
        if line_no is not None:
            violations.append(f"{name}: forbidden token '{tok_label}' at line {line_no}")
        else:
            violations.append(f"{name}: forbidden token '{tok_label}'")

    root_m = _ROOT_PREFIX_RE.search(masked)
    if root_m:
        line_no = _line_number_at(masked, root_m.start())
        violations.append(f"{name}: forbidden token '{root_m.group(0)}' at line {line_no}")

    code_lines = masked.split("\n")

    # 2. Unscoped global set_option
    violations.extend(_check_set_options(name, code_lines))

    # 3. Unbalanced namespace / section / mutual vs end and OMA namespace collisions
    violations.extend(_check_blocks_and_oma_collisions(name, masked, is_helper=is_helper))

    return violations


def validate_lean_fragment(name: str, text: str, *, is_helper: bool = False) -> list[str]:
    """Validate a Lean 4 proof or reduction fragment for hard soundness and inlining violations.

    Returns a list of human-readable hard violation strings (empty when valid).
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = strip_lean_comments(normalized)
    return _validate_lean_fragment_impl(name, normalized, is_helper=is_helper, stripped=stripped)


def _extract_imports_and_body_impl(
    normalized: str,
    stripped: str,
) -> tuple[list[str], str, str]:
    raw_lines = normalized.split("\n")
    stripped_lines = stripped.split("\n")

    imports: list[str] = []
    last_import_idx = -1
    pos = 0
    s_len = len(stripped)

    while pos < s_len:
        line_end = stripped.find("\n", pos)
        if line_end == -1:
            line_end = s_len
        if not stripped[pos:line_end].strip():
            if line_end == s_len:
                break
            pos = line_end + 1
            continue
        m = _IMPORT_LINE_RE.match(stripped, pos)
        if m:
            mod = m.group("mod")
            mods_raw = " ".join((m.group("mods") or "").split())
            all_raw = " ".join((m.group("all") or "").split())
            prefix_parts = [p for p in (mods_raw, "import", all_raw) if p]
            imports.append(" ".join(prefix_parts + [mod]))
            last_import_idx = stripped.count("\n", 0, m.end())
            pos = m.end()
            if pos < s_len and stripped[pos] == "\n":
                pos += 1
            continue
        # First non-empty, non-comment, non-import line marks the start of the body.
        break

    if last_import_idx < 0:
        return [], normalized.strip("\n"), stripped.strip("\n")

    # If the last import line opened a multi-line `/- ... -/` block comment, advance past its closing `-/`.
    body_start_idx = last_import_idx + 1
    tail_depth = 0
    i = 0
    last_raw = raw_lines[last_import_idx]
    while i < len(last_raw):
        if tail_depth == 0 and last_raw[i] == "-" and i + 1 < len(last_raw) and last_raw[i + 1] == "-":
            break
        if last_raw[i] == "/" and i + 1 < len(last_raw) and last_raw[i + 1] == "-":
            tail_depth += 1
            i += 2
        elif tail_depth > 0 and last_raw[i] == "-" and i + 1 < len(last_raw) and last_raw[i + 1] == "/":
            tail_depth -= 1
            i += 2
        else:
            i += 1
    while tail_depth > 0 and body_start_idx < len(raw_lines):
        ln = raw_lines[body_start_idx]
        j = 0
        while j < len(ln) and tail_depth > 0:
            if ln[j] == "/" and j + 1 < len(ln) and ln[j + 1] == "-":
                tail_depth += 1
                j += 2
            elif ln[j] == "-" and j + 1 < len(ln) and ln[j + 1] == "/":
                tail_depth -= 1
                j += 2
            else:
                j += 1
        if tail_depth == 0:
            rem = ln[j:].strip()
            if rem:
                raw_lines[body_start_idx] = ln[j:]
                break
        body_start_idx += 1

    body_lines = raw_lines[body_start_idx:]
    stripped_body_lines = stripped_lines[body_start_idx:]
    # Trim leading blank lines between imports and body while keeping doc comments intact.
    start = 0
    while start < len(body_lines) and not body_lines[start].strip():
        start += 1
    body = "\n".join(body_lines[start:]).rstrip("\n")
    stripped_body = "\n".join(stripped_body_lines[start:]).rstrip("\n")
    return imports, body, stripped_body


def extract_imports_and_body(text: str) -> tuple[list[str], str]:
    """Split leading `import ...` statements (preserving order) from the remaining Lean body."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = strip_lean_comments(normalized)
    imports, body, _ = _extract_imports_and_body_impl(normalized, stripped)
    return imports, body


def _safe_ident(raw: str, fallback: str = "helper") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    return cleaned or fallback


def _module_variants_for_stem(stem: str) -> set[str]:
    clean = stem.strip()
    if not clean:
        return set()
    safe_flat = re.sub(r"[^A-Za-z0-9]", "_", clean)
    safe_dotted = ".".join(re.sub(r"[^A-Za-z0-9]", "_", seg) for seg in clean.split("."))
    variants = {clean, safe_flat, f"R_{safe_flat}", safe_dotted}
    if safe_dotted != safe_flat:
        variants.add(f"R_{safe_dotted}")
    return {v for v in variants if v}


def _is_internal_inlined_import(
    imp_line: str,
    root_id: str,
    reduction_stem: str,
    *,
    inlined_stems: Collection[str] = (),
) -> bool:
    """Return True if `imp_line` imports one of the exact inlined `OMAReductions` modules."""
    mods = extract_lean_imports(imp_line)
    if not mods:
        return False
    mod = _strip_module_guillemets(mods[0])
    if not mod.startswith("OMAReductions."):
        return False
    rest = mod[len("OMAReductions.") :]

    exact_mods: set[str] = set()
    if reduction_stem:
        exact_mods.update(_module_variants_for_stem(reduction_stem))
    # Only include root_id when reduction_stem is empty or equals root_id so sibling
    # reductions (e.g. `R_erdos_1_R2` when inlining `erdos-1.R1`) are never stripped.
    if root_id and (not reduction_stem or reduction_stem == root_id):
        exact_mods.update(_module_variants_for_stem(root_id))
    for st in inlined_stems:
        if not st:
            continue
        norm_st = _strip_module_guillemets(st)
        if norm_st.startswith("OMAReductions."):
            norm_st = norm_st[len("OMAReductions.") :]
        exact_mods.update(_module_variants_for_stem(norm_st))

    return rest in exact_mods


def _normalize_required_import(required_import: str) -> str:
    if required_import is None:
        return ""
    if not isinstance(required_import, str):
        raise ValueError(f"Invalid required_import {required_import!r}: must be a string.")
    if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in required_import):
        raise ValueError(
            f"Invalid required_import {required_import!r}: control characters, newlines, and NUL bytes are not allowed."
        )
    req = required_import.strip()
    if not req:
        return ""
    if req == "import":
        raise ValueError(f"Invalid required_import {required_import!r}: missing Lean module path.")
    if req.startswith("import ") or req.startswith("import\t"):
        mod = req[len("import") :].strip()
        if not mod:
            raise ValueError(f"Invalid required_import {required_import!r}: missing Lean module path.")
        normalized = f"import {mod}"
    else:
        normalized = f"import {req}"
    if not _STRICT_REQUIRED_IMPORT_RE.fullmatch(normalized):
        raise ValueError(
            f"Invalid required_import {required_import!r}: must be a single-line Lean module path "
            "(matching 'import [A-Za-z_][A-Za-z0-9_.]*' with no trailing tokens, semicolons, or comments)."
        )
    return normalized


def _read_utf8_fragment_ex(
    path: Path,
    *,
    max_read_bytes: int | None = None,
) -> tuple[str | None, str | None, int | None]:
    if is_link_or_junction(path):
        return None, f"{path.name}: symlinks/junctions are not allowed ({path})", None
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None, f"{path.name}: file not found ({path})", None
    except OSError as exc:
        return None, f"{path.name}: could not stat file ({exc})", None

    if not stat.S_ISREG(st.st_mode):
        return None, f"{path.name}: not a regular file ({path})", None

    if max_read_bytes is not None and st.st_size > max_read_bytes:
        return (
            None,
            f"{path.name}: file size ({st.st_size} bytes) exceeds maximum input limit ({max_read_bytes} bytes)",
            st.st_size,
        )

    try:
        if max_read_bytes is not None:
            with path.open("rb") as fh:
                raw = fh.read(max_read_bytes + 1)
            if len(raw) > max_read_bytes:
                return (
                    None,
                    f"{path.name}: file size exceeded maximum input limit ({max_read_bytes} bytes) during read",
                    len(raw),
                )
        else:
            raw = path.read_bytes()
    except OSError as exc:
        return None, f"{path.name}: could not read file ({exc})", None
    try:
        return raw.decode("utf-8"), None, None
    except UnicodeDecodeError as exc:
        return None, f"{path.name}: invalid UTF-8 ({exc})", None


def _read_utf8_fragment(
    path: Path,
    *,
    max_read_bytes: int | None = None,
) -> tuple[str | None, str | None]:
    text, err, _ = _read_utf8_fragment_ex(path, max_read_bytes=max_read_bytes)
    return text, err


def inline_root_proof(
    root_id: str,
    root_reduction_path: Path,
    helper_proof_paths: list[Path],
    *,
    out_path: Path | None = None,
    max_bytes: int = DEFAULT_MAX_INLINED_BYTES,
    required_import: str = "",
) -> dict[str, Any]:
    """Deterministically inline helper proofs `H1..Hk` and a root reduction/combining file.

    Returns:
      - Validation error: `{"ok": False, "fallback": "none", "errors": [...], "bytes": 0}`
      - Cap exceeded:     `{"ok": False, "fallback": "atomic_bundle", "reason": ..., "bytes": size}`
      - Success:          `{"ok": True, "root_id": ..., "bytes": size, "helper_count": ...,
                            "imports": [...], "out_path": ..., "content": ...}`
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        return {
            "ok": False,
            "fallback": "none",
            "errors": [f"max_bytes must be a positive integer (got {max_bytes!r})"],
            "bytes": 0,
        }

    root_path = Path(root_reduction_path)
    helper_paths = [Path(p) for p in helper_proof_paths]

    errors: list[str] = []

    req_imp = ""
    try:
        req_imp = _normalize_required_import(required_import)
    except ValueError as exc:
        errors.append(str(exc))

    if out_path is not None and is_link_or_junction(Path(out_path)):
        errors.append(f"{Path(out_path).name}: refusing to write through symlink/junction ({out_path})")

    if errors:
        return {
            "ok": False,
            "fallback": "none",
            "errors": errors,
            "bytes": 0,
        }

    max_fragment_bytes = min(max(max_bytes, 1) * 4, HARD_MAX_FRAGMENT_BYTES)
    max_total_input_bytes = min(max(max_bytes, 1) * 16, HARD_MAX_TOTAL_INPUT_BYTES)
    remaining_budget = max_total_input_bytes
    oversize_errors: list[str] = []
    oversize_total_bytes = 0

    root_text, root_read_err, root_oversize = _read_utf8_fragment_ex(
        root_path,
        max_read_bytes=min(max_fragment_bytes, remaining_budget),
    )
    if root_oversize is not None:
        oversize_errors.append(root_read_err or f"{root_path.name}: file size exceeds cap")
        oversize_total_bytes += root_oversize
    elif root_read_err:
        errors.append(root_read_err)
    elif root_text is not None:
        remaining_budget = max(0, remaining_budget - len(root_text.encode("utf-8")))

    helper_texts: list[tuple[Path, str]] = []
    for hp in helper_paths:
        htext, herr, hoversize = _read_utf8_fragment_ex(
            hp,
            max_read_bytes=min(max_fragment_bytes, remaining_budget),
        )
        if hoversize is not None:
            oversize_errors.append(herr or f"{hp.name}: file size exceeds cap")
            oversize_total_bytes += hoversize
        elif herr:
            errors.append(herr)
        elif htext is not None:
            remaining_budget = max(0, remaining_budget - len(htext.encode("utf-8")))
            helper_texts.append((hp, htext))

    if errors:
        return {
            "ok": False,
            "fallback": "none",
            "errors": errors,
            "bytes": 0,
        }

    if oversize_errors:
        return {
            "ok": False,
            "fallback": "atomic_bundle",
            "reason": (
                f"{'; '.join(oversize_errors)}; use atomic-submit."
            ),
            "bytes": oversize_total_bytes,
        }

    assert root_text is not None
    root_norm = root_text.replace("\r\n", "\n").replace("\r", "\n")
    root_stripped = strip_lean_comments(root_norm)
    errors.extend(
        _validate_lean_fragment_impl(
            root_path.name,
            root_norm,
            is_helper=False,
            stripped=root_stripped,
        )
    )

    helper_prepped: list[tuple[Path, str, str]] = []
    for hp, htext in helper_texts:
        h_norm = htext.replace("\r\n", "\n").replace("\r", "\n")
        h_stripped = strip_lean_comments(h_norm)
        errors.extend(
            _validate_lean_fragment_impl(
                hp.name,
                h_norm,
                is_helper=True,
                stripped=h_stripped,
            )
        )
        helper_prepped.append((hp, h_norm, h_stripped))

    if errors:
        return {
            "ok": False,
            "fallback": "none",
            "errors": errors,
            "bytes": 0,
        }

    root_imports, root_body, root_body_stripped = _extract_imports_and_body_impl(
        root_norm,
        root_stripped,
    )
    parsed_helpers: list[tuple[Path, list[str], str, str]] = []
    for hp, h_norm, h_stripped in helper_prepped:
        h_imports, h_body, h_body_stripped = _extract_imports_and_body_impl(
            h_norm,
            h_stripped,
        )
        parsed_helpers.append((hp, h_imports, h_body, h_body_stripped))

    # Deduplicate imports with `required_import` strictly on line 1, stripping internal inlined OMAReductions imports.
    imports: list[str] = []
    seen_imports: set[str] = set()
    helper_stems = tuple(hp.stem for hp, _, _, _ in parsed_helpers)

    if req_imp:
        imports.append(req_imp)
        seen_imports.add(req_imp)

    for imp in root_imports:
        if imp in seen_imports:
            continue
        if _is_internal_inlined_import(imp, root_id, root_path.stem, inlined_stems=helper_stems):
            continue
        imports.append(imp)
        seen_imports.add(imp)

    for _, h_imports, _, _ in parsed_helpers:
        for imp in h_imports:
            if imp in seen_imports:
                continue
            if _is_internal_inlined_import(imp, root_id, root_path.stem, inlined_stems=helper_stems):
                continue
            imports.append(imp)
            seen_imports.add(imp)

    # Wrap each helper in a deterministic `Internal_<safe_helper_name>` namespace.
    used_ns_names: set[str] = set()
    helper_namespaces: list[str] = []
    helper_blocks: list[str] = []
    helper_stripped_blocks: list[str] = []

    for idx, (hp, _, h_body, h_body_stripped) in enumerate(parsed_helpers, start=1):
        base_name = _safe_ident(hp.stem, fallback=f"H{idx}")
        candidate = base_name
        suffix = 2
        while candidate in used_ns_names:
            candidate = f"{base_name}_{suffix}"
            suffix += 1
        used_ns_names.add(candidate)

        ns = f"Internal_{candidate}"
        helper_namespaces.append(ns)
        if h_body.strip():
            helper_blocks.append(f"namespace {ns}\n{h_body}\nend {ns}")
            helper_stripped_blocks.append(f"namespace {ns}\n{h_body_stripped}\nend {ns}")
        else:
            helper_blocks.append(f"namespace {ns}\nend {ns}")
            helper_stripped_blocks.append(f"namespace {ns}\nend {ns}")

    sections: list[str] = []
    stripped_sections: list[str] = []
    if imports:
        joined_imports = "\n".join(imports)
        sections.append(joined_imports)
        stripped_sections.append(joined_imports)
    if helper_blocks:
        open_line = f"open {' '.join(helper_namespaces)}"
        sections.extend(helper_blocks)
        sections.append(open_line)
        stripped_sections.extend(helper_stripped_blocks)
        stripped_sections.append(open_line)
    if root_body.strip():
        sections.append(root_body)
        stripped_sections.append(root_body_stripped)

    assembled = "\n\n".join(sections).rstrip("\n") + "\n"
    assembled_stripped = "\n\n".join(stripped_sections).rstrip("\n") + "\n"
    final_errors = _validate_lean_fragment_impl(
        f"{root_id}.lean",
        assembled,
        is_helper=False,
        stripped=assembled_stripped,
    )
    if final_errors:
        return {
            "ok": False,
            "fallback": "none",
            "errors": final_errors,
            "bytes": 0,
        }

    size = len(assembled.encode("utf-8"))

    if size > max_bytes:
        return {
            "ok": False,
            "fallback": "atomic_bundle",
            "reason": (
                f"Inlined proof ({size} bytes) exceeds {max_bytes}-byte cap; "
                "use atomic-submit."
            ),
            "bytes": size,
        }

    out_str = ""
    if out_path is not None:
        resolved_out = Path(out_path)
        if is_link_or_junction(resolved_out):
            return {
                "ok": False,
                "fallback": "none",
                "errors": [f"{resolved_out.name}: refusing to write through symlink/junction ({resolved_out})"],
                "bytes": 0,
            }
        atomic_write_text(resolved_out, assembled)
        out_str = str(resolved_out)

    return {
        "ok": True,
        "root_id": root_id,
        "bytes": size,
        "helper_count": len(helper_paths),
        "imports": imports,
        "out_path": out_str,
        "content": assembled,
    }
