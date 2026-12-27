"""Deterministic atomic root proof inliner for lts-fleet.

Inlines verified internal helper proofs `H1..Hk` together with a root combining
reduction/proof file into a single standalone `proofs/<root>.lean` file (capped
at `max_bytes`, defaulting to 480 KiB) so submissions land atomically without
`filed-early` rejections or leaf sniping.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .config import atomic_write_text

DEFAULT_MAX_INLINED_BYTES = 491520  # 480 KiB

# Forbidden code tokens outside comments and string literals.
_FORBIDDEN_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sorry", re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")),
    ("admit", re.compile(r"(?<![A-Za-z0-9_])admit(?![A-Za-z0-9_'])")),
    ("sorryAx", re.compile(r"(?<![A-Za-z0-9_])sorryAx(?![A-Za-z0-9_'])")),
    ("native_decide", re.compile(r"(?<![A-Za-z0-9_])native_decide(?![A-Za-z0-9_'])")),
    ("axiom", re.compile(r"(?<![A-Za-z0-9_.])axiom(?=\s)")),
    ("opaque", re.compile(r"(?<![A-Za-z0-9_.])opaque(?=\s)")),
    ("_root_.", re.compile(r"(?<![A-Za-z0-9_])_root_\.")),
)

_LEAN_IDENT_SEG = r"(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)"
_LEAN_QUAL_IDENT = rf"{_LEAN_IDENT_SEG}(?:\.{_LEAN_IDENT_SEG})*"
_LEAN_QUAL_TAIL = rf"(?:\.{_LEAN_IDENT_SEG})*"
_LEAN_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[^\r\n])|[^'\\\r\n])'"
)
_LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")

_OMA_STMT_OR_RED_ROOT = r"(?:«(?:OMAStatements|OMAReductions)»|OMAStatements|OMAReductions)"
_OMA_ROOT = r"(?:«OMA»|OMA)"
_OMA_S_SEG = r"(?:«S_[^«»\r\n]*»|S_[A-Za-z0-9_']*)"
_OMA_R_SEG = r"(?:«R_[^«»\r\n]*»|R_[A-Za-z0-9_']*)"

_SET_OPTION_START_RE = re.compile(r"(?<![A-Za-z0-9_.])set_option\b")
_SET_OPTION_SCOPED_RE = re.compile(
    r'^set_option\s+[A-Za-z_][A-Za-z0-9_.\']*\s+(?:"[^"]*"|\S+)\s+in(?:\s+(.*))?$'
)
_BLOCK_OPEN_CLOSE_RE = re.compile(
    r"^[ \t]*(?:(?P<noncomp>noncomputable[ \t]+)?(?P<kind>section|namespace|mutual|end))"
    rf"(?:[ \t]+(?P<name>{_LEAN_QUAL_IDENT}))?[ \t]*$"
)
_IMPORT_LINE_RE = re.compile(
    r"^[ \t]*import[ \t]+(?P<mod>(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_'-]*)(?:\.(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+))*)[ \t]*$"
)

# Forbidden OMA namespace / declaration collisions.
_OMA_FORBIDDEN_NS_RE = re.compile(
    rf"^[ \t]*namespace[ \t]+(?P<ns>{_OMA_STMT_OR_RED_ROOT}{_LEAN_QUAL_TAIL}"
    rf"|{_OMA_ROOT}\.{_OMA_S_SEG}{_LEAN_QUAL_TAIL})(?=[ \t]|$)",
    re.M,
)
_OMA_FORBIDDEN_DECL_RE = re.compile(
    r"(?<![A-Za-z0-9_.»])(?:theorem|lemma|def|abbrev|structure|class|inductive|instance)\s+"
    rf"(?P<target>{_OMA_STMT_OR_RED_ROOT}\.{_LEAN_IDENT_SEG}{_LEAN_QUAL_TAIL}"
    rf"|{_OMA_ROOT}\.{_OMA_S_SEG}{_LEAN_QUAL_TAIL})"
)
_HELPER_OMA_RED_NS_RE = re.compile(
    rf"^[ \t]*namespace[ \t]+(?P<ns>{_OMA_ROOT}\.{_OMA_R_SEG}{_LEAN_QUAL_TAIL})(?=[ \t]|$)",
    re.M,
)
_HELPER_OMA_RED_DECL_RE = re.compile(
    r"(?<![A-Za-z0-9_.»])(?:theorem|lemma|def|abbrev|structure|class|inductive|instance)\s+"
    rf"(?P<target>{_OMA_ROOT}\.{_OMA_R_SEG}{_LEAN_QUAL_TAIL})"
)

_UNSCOPED_NEXT_BLOCK_RE = re.compile(r"^[ \t]*(?:namespace|section|end)\b")


def _is_lean_ident_prefix_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'", "»")


def _match_lean_raw_string(text: str, pos: int) -> tuple[int, int, int] | None:
    """Match a Lean 4 raw string literal `r#*"..."#*` at `pos`.

    Returns `(body_start, close_idx, end_idx)` if a raw string starts at `pos`, else `None`.
    """
    n = len(text)
    if pos >= n or text[pos] != "r":
        return None
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return None
    j = pos + 1
    while j < n and text[j] == "#":
        j += 1
    if j >= n or text[j] != '"':
        return None
    hashes = j - (pos + 1)
    body_start = j + 1
    closing = '"' + ("#" * hashes)
    close_idx = text.find(closing, body_start)
    if close_idx == -1:
        return body_start, n, n
    return body_start, close_idx, close_idx + len(closing)


def _match_lean_char_literal(text: str, pos: int) -> int:
    """Return end index (> pos) if a Lean 4 character literal starts at `pos`, else -1."""
    if pos >= len(text) or text[pos] != "'":
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1
    m = _LEAN_CHAR_LIT_RE.match(text, pos)
    return m.end() if m is not None else -1


def strip_lean_comments(text: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments while preserving line structure.

    Double-quoted strings (`"..."`), Lean 4 raw strings (`r#*"..."#*`), single-character
    literals (e.g. `'"'`, `'\\''`, `'\\x22'`, `'\\u0022'`), and guillemeted identifiers
    (`«...»`) are preserved verbatim so comment delimiters inside literals do not corrupt stripping.
    """
    n = len(text)
    out: list[str] = []
    i = 0
    depth = 0
    block_had_newline = False

    while i < n:
        ch = text[i]
        if depth == 0:
            # Lean 4 raw string literal `r#*"..."#*`
            if ch == "r":
                raw_m = _match_lean_raw_string(text, i)
                if raw_m is not None:
                    _, _, end_idx = raw_m
                    out.append(text[i:end_idx])
                    i = end_idx
                    continue

            # Double-quoted string literal
            if ch == '"':
                start = i
                i += 1
                while i < n:
                    c = text[i]
                    if c == "\\":
                        i = min(n, i + 2)
                        continue
                    i += 1
                    if c == '"':
                        break
                out.append(text[start:i])
                continue

            # Single-character literal (only when not preceded by an identifier character,
            # so primed identifiers like `x'` are untouched).
            if ch == "'":
                char_end = _match_lean_char_literal(text, i)
                if char_end > i:
                    out.append(text[i:char_end])
                    i = char_end
                    continue

            # Guillemeted Lean identifier `«...»`
            if ch == "«":
                gm = _LEAN_GUILLEMET_RE.match(text, i)
                if gm is not None:
                    out.append(text[i : gm.end()])
                    i = gm.end()
                    continue

            # Line comment `-- ...` (preserve trailing newline)
            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue

            # Start of (possibly nested) block comment `/- ... -/`
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                depth = 1
                block_had_newline = False
                i += 2
                continue

            out.append(ch)
            i += 1
        else:
            # Inside `/- ... -/`: only nested `/-`, `-/`, and newlines matter.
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


def _mask_lean_strings(code: str) -> str:
    """Replace contents of Lean string and raw-string literals with spaces (preserving newlines).

    Properly skips single-character literals (`'"'`, `'\\''`, `'\\x22'`, `'\\u0022'`) and
    guillemeted identifiers (`«...»`) so `def q : Char := '"'` never opens a string.
    """
    n = len(code)
    out: list[str] = []
    i = 0
    while i < n:
        ch = code[i]
        if ch == "r":
            raw_m = _match_lean_raw_string(code, i)
            if raw_m is not None:
                body_start, close_idx, end_idx = raw_m
                out.append(code[i:body_start])
                for c in code[body_start:close_idx]:
                    out.append("\n" if c == "\n" else " ")
                if close_idx < end_idx:
                    out.append(code[close_idx:end_idx])
                i = end_idx
                continue

        if ch == "'":
            char_end = _match_lean_char_literal(code, i)
            if char_end > i:
                out.append(code[i:char_end])
                i = char_end
                continue

        if ch == "«":
            gm = _LEAN_GUILLEMET_RE.match(code, i)
            if gm is not None:
                out.append(code[i : gm.end()])
                i = gm.end()
                continue

        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = code[i]
                if c == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        out.append("\n" if code[i + 1] == "\n" else " ")
                    i = min(n, i + 2)
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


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


_LEAN_IDENT_SEG_RE = re.compile(_LEAN_IDENT_SEG)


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


def _check_block_balance(name: str, code_lines: list[str]) -> list[str]:
    violations: list[str] = []
    stack: list[tuple[str, str, list[str], int]] = []  # (kind, raw_name, norm_parts, line_no)

    for idx, line in enumerate(code_lines):
        m = _BLOCK_OPEN_CLOSE_RE.match(line)
        if not m:
            continue
        kind = m.group("kind")
        bname = m.group("name") or ""
        noncomp = bool(m.group("noncomp"))
        line_no = idx + 1

        if noncomp and kind != "section":
            continue

        if kind in ("namespace", "section", "mutual"):
            stack.append((kind, bname, _split_lean_name_parts(bname) if bname else [], line_no))
            continue

        # kind == "end"
        if not stack:
            label = f"end {bname}" if bname else "end"
            violations.append(f"{name}: unmatched '{label}' at line {line_no}")
            continue

        top_kind, top_name, top_parts, top_line = stack[-1]
        if not bname:
            stack.pop()
            continue

        if top_kind == "mutual":
            violations.append(
                f"{name}: mismatched 'end {bname}' at line {line_no} closing 'mutual' opened at line {top_line}"
            )
            stack.pop()
            continue

        end_parts = _split_lean_name_parts(bname)
        if top_name == bname or (top_parts and top_parts == end_parts):
            stack.pop()
            continue

        # Support Lean 4 closing a suffix of a dotted `namespace A.B` via `end B` then `end A`.
        if (
            top_kind == "namespace"
            and end_parts
            and len(end_parts) < len(top_parts)
            and top_parts[-len(end_parts) :] == end_parts
        ):
            rem_parts = top_parts[: -len(end_parts)]
            rem_raw = ".".join(
                p if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", p) else f"«{p}»"
                for p in rem_parts
            )
            stack[-1] = (top_kind, rem_raw, rem_parts, top_line)
            continue

        expected = f"{top_kind} {top_name}".strip()
        violations.append(
            f"{name}: mismatched 'end {bname}' at line {line_no} (expected end of '{expected}' opened at line {top_line})"
        )
        stack.pop()

    for kind, bname, _, line_no in stack:
        label = f"{kind} {bname}".strip()
        violations.append(f"{name}: unclosed '{label}' opened at line {line_no}")

    return violations


def validate_lean_fragment(name: str, text: str, *, is_helper: bool = False) -> list[str]:
    """Validate a Lean 4 proof or reduction fragment for hard soundness and inlining violations.

    Returns a list of human-readable hard violation strings (empty when valid).
    """
    violations: list[str] = []
    if "\x00" in text:
        violations.append(f"{name}: contains NUL byte")

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = strip_lean_comments(normalized)
    masked = _mask_lean_strings(stripped)

    # 1. Forbidden tokens outside comments
    for tok_label, pat in _FORBIDDEN_TOKEN_PATTERNS:
        m = pat.search(masked)
        if m:
            line_no = _line_number_at(masked, m.start())
            violations.append(f"{name}: forbidden token '{tok_label}' at line {line_no}")

    code_lines = masked.split("\n")

    # 2. Unscoped global set_option
    violations.extend(_check_set_options(name, code_lines))

    # 3. Unbalanced namespace / section / mutual vs end
    violations.extend(_check_block_balance(name, code_lines))

    # 4. Forbidden OMA. / OMAStatements / OMAReductions collisions
    for m in _OMA_FORBIDDEN_NS_RE.finditer(masked):
        line_no = _line_number_at(masked, m.start())
        violations.append(
            f"{name}: forbidden OMA collision 'namespace {m.group('ns')}' at line {line_no}"
        )
    for m in _OMA_FORBIDDEN_DECL_RE.finditer(masked):
        line_no = _line_number_at(masked, m.start())
        violations.append(
            f"{name}: forbidden OMA declaration '{m.group('target')}' at line {line_no}"
        )
    if is_helper:
        for m in _HELPER_OMA_RED_NS_RE.finditer(masked):
            line_no = _line_number_at(masked, m.start())
            violations.append(
                f"{name}: forbidden helper OMA reduction namespace '{m.group('ns')}' at line {line_no}"
            )
        for m in _HELPER_OMA_RED_DECL_RE.finditer(masked):
            line_no = _line_number_at(masked, m.start())
            violations.append(
                f"{name}: forbidden helper OMA reduction declaration '{m.group('target')}' at line {line_no}"
            )

    return violations


def extract_imports_and_body(text: str) -> tuple[list[str], str]:
    """Split leading `import ...` statements (preserving order) from the remaining Lean body."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")
    stripped_lines = strip_lean_comments(normalized).split("\n")

    imports: list[str] = []
    last_import_idx = -1

    for idx, sline in enumerate(stripped_lines):
        trimmed = sline.strip()
        if not trimmed:
            continue
        m = _IMPORT_LINE_RE.match(sline)
        if m:
            imports.append(f"import {m.group('mod')}")
            last_import_idx = idx
            continue
        # First non-empty, non-comment, non-import line marks the start of the body.
        break

    if last_import_idx < 0:
        return [], normalized.strip("\n")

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
    # Trim leading blank lines between imports and body while keeping doc comments intact.
    start = 0
    while start < len(body_lines) and not body_lines[start].strip():
        start += 1
    body = "\n".join(body_lines[start:]).rstrip("\n")
    return imports, body


def _safe_ident(raw: str, fallback: str = "helper") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    return cleaned or fallback


def _is_internal_inlined_import(imp_line: str, root_id: str, reduction_stem: str) -> bool:
    """Return True if `imp_line` imports an `OMAReductions` module belonging to `root_id`."""
    if not imp_line.startswith("import "):
        return False
    mod = imp_line[len("import ") :].strip()
    if not mod.startswith("OMAReductions."):
        return False
    rest = mod[len("OMAReductions.") :]

    safe_root = re.sub(r"[^A-Za-z0-9]", "_", root_id)
    safe_stem = re.sub(r"[^A-Za-z0-9]", "_", reduction_stem)
    prefixes = {
        root_id,
        safe_root,
        f"R_{safe_root}",
        reduction_stem,
        safe_stem,
        f"R_{safe_stem}",
    }
    for pref in prefixes:
        if not pref:
            continue
        if rest == pref or rest.startswith(f"{pref}.") or rest.startswith(f"{pref}_"):
            return True
    return False


def _normalize_required_import(required_import: str) -> str:
    req = (required_import or "").strip()
    if not req:
        return ""
    if req.startswith("import "):
        mod = req[len("import ") :].strip()
        return f"import {mod}" if mod else ""
    return f"import {req}"


def _read_utf8_fragment(path: Path) -> tuple[str | None, str | None]:
    if not path.is_file():
        return None, f"{path.name}: file not found ({path})"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"{path.name}: could not read file ({exc})"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, f"{path.name}: invalid UTF-8 ({exc})"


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
    root_path = Path(root_reduction_path)
    helper_paths = [Path(p) for p in helper_proof_paths]

    errors: list[str] = []

    root_text, root_read_err = _read_utf8_fragment(root_path)
    if root_read_err:
        errors.append(root_read_err)

    helper_texts: list[tuple[Path, str]] = []
    for hp in helper_paths:
        htext, herr = _read_utf8_fragment(hp)
        if herr:
            errors.append(herr)
        elif htext is not None:
            helper_texts.append((hp, htext))

    if root_text is not None:
        errors.extend(validate_lean_fragment(root_path.name, root_text, is_helper=False))
    for hp, htext in helper_texts:
        errors.extend(validate_lean_fragment(hp.name, htext, is_helper=True))

    if errors:
        return {
            "ok": False,
            "fallback": "none",
            "errors": errors,
            "bytes": 0,
        }

    assert root_text is not None
    root_imports, root_body = extract_imports_and_body(root_text)
    parsed_helpers: list[tuple[Path, list[str], str]] = []
    for hp, htext in helper_texts:
        h_imports, h_body = extract_imports_and_body(htext)
        parsed_helpers.append((hp, h_imports, h_body))

    # Deduplicate imports with `required_import` strictly on line 1, stripping internal inlined OMAReductions imports.
    imports: list[str] = []
    seen_imports: set[str] = set()

    req_imp = _normalize_required_import(required_import)
    if req_imp:
        imports.append(req_imp)
        seen_imports.add(req_imp)

    for imp in root_imports:
        if imp in seen_imports:
            continue
        if _is_internal_inlined_import(imp, root_id, root_path.stem):
            continue
        imports.append(imp)
        seen_imports.add(imp)

    for _, h_imports, _ in parsed_helpers:
        for imp in h_imports:
            if imp in seen_imports:
                continue
            if _is_internal_inlined_import(imp, root_id, root_path.stem):
                continue
            imports.append(imp)
            seen_imports.add(imp)

    # Wrap each helper in a deterministic `Internal_<safe_helper_name>` namespace.
    used_ns_names: set[str] = set()
    helper_namespaces: list[str] = []
    helper_blocks: list[str] = []

    for idx, (hp, _, h_body) in enumerate(parsed_helpers, start=1):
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
        else:
            helper_blocks.append(f"namespace {ns}\nend {ns}")

    sections: list[str] = []
    if imports:
        sections.append("\n".join(imports))
    if helper_blocks:
        sections.extend(helper_blocks)
        sections.append(f"open {' '.join(helper_namespaces)}")
    if root_body.strip():
        sections.append(root_body)

    assembled = "\n\n".join(sections).rstrip("\n") + "\n"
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
