"""Canonical zero-dependency Lean 4 lexical and syntax scanning helpers.

Provides shared comment stripping, literal matching (double-quoted strings,
raw strings, interpolated strings, character literals, and guillemeted
identifiers), string masking that preserves interpolation expressions,
single-pass strip-and-mask scanning, comment extraction, unclosed block-comment
detection, import extraction (full and preamble-stopping), and banned-construct
scanning. Uses only the Python standard library so it can be imported anywhere
or bundled standalone into remote drivers.
"""
from __future__ import annotations

import re

__all__ = [
    "match_lean_raw_string",
    "match_lean_char_literal",
    "match_lean_interpolated_string",
    "match_lean_double_quoted_string",
    "strip_lean_comments",
    "mask_lean_string_literals",
    "strip_and_mask_lean_text",
    "extract_lean_comments",
    "find_unclosed_block_comment_line",
    "extract_lean_imports",
    "extract_lean_imports_preamble",
    "scan_banned_lean_constructs",
]

_LEAN_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[^\r\n])|[^'\\\r\n])'"
)
_LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")
_LEAN_MOD_PAT = r"(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+)(?:\.(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+))*"
_LEAN_IMPORT_RE = re.compile(
    rf"^[ \t]*(?:(?:public|meta|private)\s+)*import\s+(?:all\s+)?(?P<mod>{_LEAN_MOD_PAT})",
    re.MULTILINE,
)
_LEAN_IMPORT_AT_POS_RE = re.compile(
    rf"(?:(?:public|meta|private)[ \t]+)*import[ \t]+(?:all[ \t]+)?(?P<mod>{_LEAN_MOD_PAT})(?![A-Za-z0-9_'-])"
)
_OPEN_CLAUSE_RE = re.compile(
    r"(?<![A-Za-z0-9_.])open(?![A-Za-z0-9_'])\s+(?:scoped\s+)?([^\n;]+)"
)
_OPEN_STOP_RE = re.compile(r"(?:\b(?:in|renaming|hiding)\b|[:=|,])")
_OPEN_TOKEN_RE = re.compile(
    r"(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)(?:\s*\.\s*(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*))*"
)
_ATTR_START_RE = re.compile(r"@\[|(?<![A-Za-z0-9_.])attribute\s*\[")
_ATTR_HEAD_RE = re.compile(r"(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)")
_SET_OPTION_RE = re.compile(r"(?<![A-Za-z0-9_.])set_option(?![A-Za-z0-9_'])")

_BANNED_ATTR_TO_LABEL: dict[str, str] = {
    "init": "@[init]",
    "builtin_init": "@[builtin_init]",
    "command_elab": "@[command_elab]",
    "term_elab": "@[term_elab]",
    "export": "@[export]",
    "extern": "extern",
    "implemented_by": "implemented_by",
}
_BANNED_OPEN_ROOTS: frozenset[str] = frozenset({"IO", "System", "Lean", "Lake"})

# Order defines deterministic output order for scan_banned_lean_constructs().
_BANNED_CONSTRUCT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe", re.compile(r"(?<![A-Za-z0-9_])unsafe(?![A-Za-z0-9_'])")),
    ("partial", re.compile(r"(?<![A-Za-z0-9_])partial(?![A-Za-z0-9_'])")),
    ("opaque", re.compile(r"(?<![A-Za-z0-9_])opaque(?![A-Za-z0-9_'])")),
    ("implemented_by", re.compile(r"(?<![A-Za-z0-9_])implemented_by(?![A-Za-z0-9_'])")),
    ("extern", re.compile(r"(?<![A-Za-z0-9_])extern(?![A-Za-z0-9_'])")),
    ("ofReduceBool", re.compile(r"(?<![A-Za-z0-9_])ofReduceBool(?![A-Za-z0-9_'])")),
    ("ofReduceNat", re.compile(r"(?<![A-Za-z0-9_])ofReduceNat(?![A-Za-z0-9_'])")),
    ("trustCompiler", re.compile(r"(?<![A-Za-z0-9_])trustCompiler(?![A-Za-z0-9_'])")),
    ("macro", re.compile(r"(?<![A-Za-z0-9_])macro(?![A-Za-z0-9_'])")),
    ("macro_rules", re.compile(r"(?<![A-Za-z0-9_])macro_rules(?![A-Za-z0-9_'])")),
    ("elab", re.compile(r"(?<![A-Za-z0-9_])elab(?![A-Za-z0-9_'])")),
    ("elab_rules", re.compile(r"(?<![A-Za-z0-9_])elab_rules(?![A-Za-z0-9_'])")),
    ("syntax", re.compile(r"(?<![A-Za-z0-9_])syntax(?![A-Za-z0-9_'])")),
    ("declare_syntax_cat", re.compile(r"(?<![A-Za-z0-9_])declare_syntax_cat(?![A-Za-z0-9_'])")),
    ("run_cmd", re.compile(r"(?<![A-Za-z0-9_])run_cmd(?![A-Za-z0-9_'])")),
    ("run_tac", re.compile(r"(?<![A-Za-z0-9_])run_tac(?![A-Za-z0-9_'])")),
    ("#eval", re.compile(r"(?<![A-Za-z0-9_])#eval(?![A-Za-z0-9_'])")),
    ("#reduce", re.compile(r"(?<![A-Za-z0-9_])#reduce(?![A-Za-z0-9_'])")),
    ("#exit", re.compile(r"(?<![A-Za-z0-9_])#exit(?![A-Za-z0-9_'])")),
    (
        "debug.skipKernelTC",
        re.compile(r"(?<![A-Za-z0-9_])(?:«debug»|debug)\s*\.\s*(?:«skipKernelTC»|skipKernelTC)(?![A-Za-z0-9_'])"),
    ),
    (
        "debug.byAsSorry",
        re.compile(r"(?<![A-Za-z0-9_])(?:«debug»|debug)\s*\.\s*(?:«byAsSorry»|byAsSorry)(?![A-Za-z0-9_'])"),
    ),
    ("initialize", re.compile(r"(?<![A-Za-z0-9_])initialize(?![A-Za-z0-9_'])")),
    ("builtin_initialize", re.compile(r"(?<![A-Za-z0-9_])builtin_initialize(?![A-Za-z0-9_'])")),
    (
        "_root_.IO",
        re.compile(r"(?<![A-Za-z0-9_.»])(?:«_root_»|_root_)\s*\.\s*(?:«IO»|IO)(?![A-Za-z0-9_'])"),
    ),
    ("IO.", re.compile(r"(?<![A-Za-z0-9_.»])(?:«IO»|IO)\s*\.")),
    (
        "_root_.System",
        re.compile(r"(?<![A-Za-z0-9_.»])(?:«_root_»|_root_)\s*\.\s*(?:«System»|System)(?![A-Za-z0-9_'])"),
    ),
    ("System.", re.compile(r"(?<![A-Za-z0-9_.»])(?:«System»|System)\s*\.")),
    ("sorryAx", re.compile(r"(?<![A-Za-z0-9_])sorryAx(?![A-Za-z0-9_'])")),
    ("admit", re.compile(r"(?<![A-Za-z0-9_])admit(?![A-Za-z0-9_'])")),
    ("axiom", re.compile(r"(?<![A-Za-z0-9_])axiom(?![A-Za-z0-9_'])")),
    ("native_decide", re.compile(r"(?<![A-Za-z0-9_])native_decide(?![A-Za-z0-9_'])")),
    ("sorry", re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")),
)


def _is_lean_ident_prefix_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'", "»")


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_seg_guillemets(seg: str) -> str:
    if len(seg) >= 2 and seg[0] == "«" and seg[-1] == "»":
        return seg[1:-1]
    return seg


def _mask_span(text: str, start: int, end: int, out: list[str]) -> None:
    """Append spaces for `[start, end)` while preserving `\\n` and `\\r` line breaks."""
    for ch in text[start:end]:
        out.append(ch if ch in ("\n", "\r") else " ")


def _raw_string_bounds(text: str, pos: int) -> tuple[int, int, int] | None:
    """Return `(body_start, close_idx, end_idx)` for `r#+"..."#+` at `pos`, else `None`.

    Lean 4 raw string literals require at least one `#` delimiter; zero-hash `r"..."`
    is intentionally rejected so `r` is scanned as an identifier followed by a regular
    escaped double-quoted string.
    """
    n = len(text)
    if pos < 0 or pos >= n or text[pos] != "r":
        return None
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return None
    j = pos + 1
    while j < n and text[j] == "#":
        j += 1
    hashes = j - (pos + 1)
    if hashes < 1 or j >= n or text[j] != '"':
        return None
    body_start = j + 1
    closing = '"' + ("#" * hashes)
    close_idx = text.find(closing, body_start)
    if close_idx == -1:
        return body_start, n, n
    return body_start, close_idx, close_idx + len(closing)


def match_lean_raw_string(text: str, pos: int) -> int:
    """Return end index (`> pos`) if a Lean 4 raw string `r#+"..."#+` starts at `pos`, else `-1`."""
    bounds = _raw_string_bounds(text, pos)
    return bounds[2] if bounds is not None else -1


def match_lean_char_literal(text: str, pos: int) -> int:
    """Return end index (`> pos`) if a Lean 4 character literal starts at `pos`, else `-1`."""
    if pos < 0 or pos >= len(text) or text[pos] != "'":
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1
    m = _LEAN_CHAR_LIT_RE.match(text, pos)
    return m.end() if m is not None else -1


def _double_quoted_string_info(text: str, pos: int) -> tuple[int, bool]:
    """Return `(end_idx, closed)` for a double-quoted string starting at `pos`."""
    n = len(text)
    i = pos + 1
    while i < n:
        c = text[i]
        if c == "\\":
            i = min(n, i + 2)
            continue
        i += 1
        if c == '"':
            return i, True
    return n, False


def match_lean_double_quoted_string(text: str, pos: int) -> int:
    """Return end index (`> pos`) for `"..."` starting at `pos`, `len(text)` if unterminated, else `-1`."""
    if pos < 0 or pos >= len(text) or text[pos] != '"':
        return -1
    end_idx, _ = _double_quoted_string_info(text, pos)
    return end_idx


def _emit_both(stripped_out: list[str] | None, masked_out: list[str] | None, chunk: str) -> None:
    if stripped_out is not None:
        stripped_out.append(chunk)
    if masked_out is not None:
        masked_out.append(chunk)


def _consume_line_comment(
    text: str,
    pos: int,
    stripped_out: list[str] | None,
    masked_out: list[str] | None,
    comments_out: list[str] | None,
    *,
    strip: bool,
) -> int:
    """Consume a `-- ...` line comment starting at `pos`, stopping before `\\n` or `\\r`."""
    n = len(text)
    i = pos + 2
    while i < n and text[i] not in ("\n", "\r"):
        i += 1
    if comments_out is not None:
        comments_out.append(text[pos:i])
    if not strip:
        _emit_both(stripped_out, masked_out, text[pos:i])
    return i


def _consume_block_comment(
    text: str,
    pos: int,
    stripped_out: list[str] | None,
    masked_out: list[str] | None,
    comments_out: list[str] | None,
    *,
    strip: bool,
) -> tuple[int, int | None]:
    """Consume a nested `/- ... -/` block comment starting at `pos`.

    Returns `(end_idx, unclosed_open_line)` where `unclosed_open_line` is the
    1-based line number of `pos` if EOF is reached before closing `-/` else `None`.
    """
    n = len(text)
    i = pos + 2
    depth = 1
    had_newline = False
    while i < n and depth > 0:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            depth += 1
            i += 2
        elif ch == "-" and i + 1 < n and text[i + 1] == "/":
            depth -= 1
            i += 2
        elif ch == "\r":
            had_newline = True
            if strip:
                if i + 1 < n and text[i + 1] == "\n":
                    _emit_both(stripped_out, masked_out, "\r\n")
                    i += 2
                else:
                    _emit_both(stripped_out, masked_out, "\r")
                    i += 1
            else:
                i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
        elif ch == "\n":
            had_newline = True
            if strip:
                _emit_both(stripped_out, masked_out, "\n")
            i += 1
        else:
            i += 1
    if comments_out is not None:
        comments_out.append(text[pos:i])
    if strip:
        if depth == 0 and not had_newline:
            _emit_both(stripped_out, masked_out, " ")
    else:
        _emit_both(stripped_out, masked_out, text[pos:i])
    unclosed = _line_number_at(text, pos) if depth > 0 else None
    return i, unclosed


def _scan_interpolated_body(
    text: str,
    quote_pos: int,
    stripped_out: list[str] | None,
    masked_out: list[str] | None,
    comments_out: list[str] | None,
    *,
    strip: bool,
) -> tuple[int, int | None, int | None]:
    """Scan an interpolated string starting at its opening `"` (immediately after `!`).

    Uses an explicit stack so nested `{ ... }` interpolation blocks and nested
    interpolated strings are processed in linear time without recursion.
    Returns `(end_idx, first_unclosed_comment_line, first_unclosed_string_line)`.
    """
    n = len(text)
    i = quote_pos + 1
    _emit_both(stripped_out, masked_out, '"')
    interp_stack: list[int] = []
    interp_open_lines: list[int] = [_line_number_at(text, quote_pos)]
    brace_depth = 0
    unclosed_comment_line: int | None = None
    unclosed_string_line: int | None = None

    while i < n:
        ch = text[i]
        if brace_depth == 0:
            if ch == "\\":
                end = min(n, i + 2)
                if stripped_out is not None:
                    stripped_out.append(text[i:end])
                if masked_out is not None:
                    _mask_span(text, i, end, masked_out)
                i = end
                continue
            if ch == "{":
                brace_depth = 1
                _emit_both(stripped_out, masked_out, "{")
                i += 1
                continue
            if ch == '"':
                _emit_both(stripped_out, masked_out, '"')
                i += 1
                interp_open_lines.pop()
                if not interp_stack:
                    return i, unclosed_comment_line, unclosed_string_line
                brace_depth = interp_stack.pop()
                continue
            if stripped_out is not None:
                stripped_out.append(ch)
            if masked_out is not None:
                masked_out.append(ch if ch in ("\n", "\r") else " ")
            i += 1
        else:
            if ch == "r":
                bounds = _raw_string_bounds(text, i)
                if bounds is not None:
                    body_start, close_idx, end_idx = bounds
                    if close_idx == end_idx and unclosed_string_line is None:
                        unclosed_string_line = _line_number_at(text, i)
                    if stripped_out is not None:
                        stripped_out.append(text[i:end_idx])
                    if masked_out is not None:
                        masked_out.append(text[i:body_start])
                        _mask_span(text, body_start, close_idx, masked_out)
                        if close_idx < end_idx:
                            masked_out.append(text[close_idx:end_idx])
                    i = end_idx
                    continue
            if ch == "!" and i + 1 < n and text[i + 1] == '"':
                _emit_both(stripped_out, masked_out, '!"')
                interp_stack.append(brace_depth)
                interp_open_lines.append(_line_number_at(text, i + 1))
                brace_depth = 0
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] == '"':
                _emit_both(stripped_out, masked_out, '\\"')
                i += 2
                continue
            if ch == '"':
                end_idx, closed = _double_quoted_string_info(text, i)
                if not closed and unclosed_string_line is None:
                    unclosed_string_line = _line_number_at(text, i)
                if stripped_out is not None:
                    stripped_out.append(text[i:end_idx])
                if masked_out is not None:
                    masked_out.append('"')
                    body_end = end_idx - 1 if closed else end_idx
                    if body_end > i + 1:
                        _mask_span(text, i + 1, body_end, masked_out)
                    if closed:
                        masked_out.append('"')
                i = end_idx
                continue
            if ch == "'":
                char_end = match_lean_char_literal(text, i)
                if char_end > i:
                    _emit_both(stripped_out, masked_out, text[i:char_end])
                    i = char_end
                    continue
            if ch == "«":
                gm = _LEAN_GUILLEMET_RE.match(text, i)
                if gm is not None:
                    _emit_both(stripped_out, masked_out, text[i : gm.end()])
                    i = gm.end()
                    continue
            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i = _consume_line_comment(text, i, stripped_out, masked_out, comments_out, strip=strip)
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                i, uc = _consume_block_comment(text, i, stripped_out, masked_out, comments_out, strip=strip)
                if uc is not None and unclosed_comment_line is None:
                    unclosed_comment_line = uc
                continue
            if ch == "{":
                brace_depth += 1
                _emit_both(stripped_out, masked_out, "{")
                i += 1
                continue
            if ch == "}":
                brace_depth -= 1
                _emit_both(stripped_out, masked_out, "}")
                i += 1
                continue
            _emit_both(stripped_out, masked_out, ch)
            i += 1

    if unclosed_string_line is None and interp_open_lines:
        unclosed_string_line = interp_open_lines[0]
    return n, unclosed_comment_line, unclosed_string_line


def match_lean_interpolated_string(text: str, pos: int) -> int:
    """Return end index (`> pos`) for a Lean 4 interpolated string at `pos`, else `-1`.

    Matches `s!"..."`, `m!"..."`, `f!"..."`, `<ident>!"..."`, and bare `!"..."`
    when not preceded by an identifier character. Returns `len(text)` if
    unterminated so callers make guaranteed forward progress.
    """
    n = len(text)
    if pos < 0 or pos >= n:
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1

    ch = text[pos]
    if ch == "!":
        if pos + 1 >= n or text[pos + 1] != '"':
            return -1
        end_idx, _, _ = _scan_interpolated_body(text, pos + 1, None, None, None, strip=False)
        return end_idx

    if ch == "«":
        gm = _LEAN_GUILLEMET_RE.match(text, pos)
        if gm is None:
            return -1
        j = gm.end()
    elif ch.isalpha() or ch == "_":
        j = pos + 1
        while j < n and (text[j].isalnum() or text[j] in ("_", "'")):
            j += 1
    else:
        return -1

    if j + 1 >= n or text[j] != "!" or text[j + 1] != '"':
        return -1
    end_idx, _, _ = _scan_interpolated_body(text, j + 1, None, None, None, strip=False)
    return end_idx


_SPECIAL_SCAN_RE = re.compile(r'r#|!"|--|/-|["\'«]')


def _scan_lean_text_ex(
    text: str,
    *,
    strip_comments: bool,
    want_stripped: bool,
    want_masked: bool,
    want_comments: bool = False,
) -> tuple[str, str, list[str], int | None, int | None]:
    n = len(text)
    stripped_out: list[str] | None = [] if want_stripped else None
    masked_out: list[str] | None = [] if want_masked else None
    comments_out: list[str] | None = [] if want_comments else None
    unclosed_comment_line: int | None = None
    unclosed_string_line: int | None = None
    i = 0
    find_special = _SPECIAL_SCAN_RE.search

    while i < n:
        m = find_special(text, i)
        if m is None:
            _emit_both(stripped_out, masked_out, text[i:])
            break
        ms = m.start()
        if ms > i:
            _emit_both(stripped_out, masked_out, text[i:ms])
            i = ms
        ch = text[i]
        if ch == "r":
            bounds = _raw_string_bounds(text, i)
            if bounds is not None:
                body_start, close_idx, end_idx = bounds
                if close_idx == end_idx and unclosed_string_line is None:
                    unclosed_string_line = _line_number_at(text, i)
                if stripped_out is not None:
                    stripped_out.append(text[i:end_idx])
                if masked_out is not None:
                    masked_out.append(text[i:body_start])
                    _mask_span(text, body_start, close_idx, masked_out)
                    if close_idx < end_idx:
                        masked_out.append(text[close_idx:end_idx])
                i = end_idx
                continue

        if ch == "!" and i + 1 < n and text[i + 1] == '"':
            _emit_both(stripped_out, masked_out, "!")
            i, uc, us = _scan_interpolated_body(
                text,
                i + 1,
                stripped_out,
                masked_out,
                comments_out,
                strip=strip_comments,
            )
            if uc is not None and unclosed_comment_line is None:
                unclosed_comment_line = uc
            if us is not None and unclosed_string_line is None:
                unclosed_string_line = us
            continue

        if ch == '"':
            end_idx, closed = _double_quoted_string_info(text, i)
            if not closed and unclosed_string_line is None:
                unclosed_string_line = _line_number_at(text, i)
            if stripped_out is not None:
                stripped_out.append(text[i:end_idx])
            if masked_out is not None:
                masked_out.append('"')
                body_end = end_idx - 1 if closed else end_idx
                if body_end > i + 1:
                    _mask_span(text, i + 1, body_end, masked_out)
                if closed:
                    masked_out.append('"')
            i = end_idx
            continue

        if ch == "'":
            char_end = match_lean_char_literal(text, i)
            if char_end > i:
                _emit_both(stripped_out, masked_out, text[i:char_end])
                i = char_end
                continue

        if ch == "«":
            gm = _LEAN_GUILLEMET_RE.match(text, i)
            if gm is not None:
                _emit_both(stripped_out, masked_out, text[i : gm.end()])
                i = gm.end()
                continue

        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i = _consume_line_comment(text, i, stripped_out, masked_out, comments_out, strip=strip_comments)
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            i, uc = _consume_block_comment(text, i, stripped_out, masked_out, comments_out, strip=strip_comments)
            if uc is not None and unclosed_comment_line is None:
                unclosed_comment_line = uc
            continue

        _emit_both(stripped_out, masked_out, ch)
        i += 1

    return (
        "".join(stripped_out) if stripped_out is not None else "",
        "".join(masked_out) if masked_out is not None else "",
        comments_out if comments_out is not None else [],
        unclosed_comment_line,
        unclosed_string_line,
    )


def strip_lean_comments(text: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments.

    Preserves line breaks, double-quoted strings, raw strings (`r#+"..."#+`),
    interpolated strings (`s!"..."`, `m!"..."`, `f!"..."`, `<ident>!"..."`),
    character literals, and guillemeted identifiers (`«...»`).
    """
    stripped, _, _, _, _ = _scan_lean_text_ex(
        text, strip_comments=True, want_stripped=True, want_masked=False
    )
    return stripped


def mask_lean_string_literals(text: str) -> str:
    """Replace string literal contents with spaces while keeping line breaks and offsets.

    Double-quoted and raw string bodies are masked with spaces. For interpolated
    strings, literal text spans are masked while `{ ... }` code expressions
    remain visible (with nested string literals recursively masked). Character
    literals, guillemets, and comments are preserved verbatim so calling this
    directly on unstripped source keeps quote parity intact.
    """
    _, masked, _, _, _ = _scan_lean_text_ex(
        text, strip_comments=False, want_stripped=False, want_masked=True
    )
    return masked


def strip_and_mask_lean_text(text: str) -> tuple[str, str, int | None]:
    """Strip comments and mask string literal bodies in a single lexical pass.

    Returns `(stripped_code, masked_code, unclosed_block_comment_line)`, where
    `unclosed_block_comment_line` is the 1-based line number of the first
    unclosed `/-` comment (including inside `{ ... }` interpolations), else `None`.
    """
    stripped, masked, _, unclosed_comment, _ = _scan_lean_text_ex(
        text, strip_comments=True, want_stripped=True, want_masked=True
    )
    return stripped, masked, unclosed_comment


def extract_lean_comments(text: str) -> tuple[str, list[str]]:
    """Return `(code_without_comments, comments)` preserving raw and interpolated strings."""
    stripped, _, comments, _, _ = _scan_lean_text_ex(
        text, strip_comments=True, want_stripped=True, want_masked=False, want_comments=True
    )
    return stripped, comments


def find_unclosed_block_comment_line(text: str) -> int | None:
    """Return the 1-based line number of the first unclosed `/-` comment, else `None`."""
    _, _, _, unclosed_comment, _ = _scan_lean_text_ex(
        text, strip_comments=True, want_stripped=False, want_masked=False
    )
    return unclosed_comment


def extract_lean_imports(text: str) -> list[str]:
    """Extract Lean 4 module names from import declarations outside comments and strings."""
    _, masked, _, _, _ = _scan_lean_text_ex(
        text, strip_comments=True, want_stripped=False, want_masked=True
    )
    cleaned = masked.replace("\r\n", "\n").replace("\r", "\n") if "\r" in masked else masked
    return [m.group("mod") for m in _LEAN_IMPORT_RE.finditer(cleaned)]


def extract_lean_imports_preamble(text: str) -> list[str]:
    """Extract leading Lean 4 import module names, stopping at the first non-import token.

    Skips whitespace, `--` line comments, and nested `/- ... -/` block comments
    so multi-MiB proof bodies are never scanned when only imports are needed.
    """
    n = len(text)
    i = 0
    imports: list[str] = []
    at_line_start = True

    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            i += 1
            continue
        if ch == "\r":
            i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
            at_line_start = True
            continue
        if ch == "\n":
            i += 1
            at_line_start = True
            continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            i, uc = _consume_block_comment(text, i, None, None, None, strip=False)
            if uc is not None:
                break
            continue
        if not at_line_start:
            break
        m = _LEAN_IMPORT_AT_POS_RE.match(text, i)
        if m is None:
            break
        imports.append(m.group("mod"))
        i = m.end()
        at_line_start = False

    return imports


def _scan_banned_attributes(cleaned: str) -> list[str]:
    """Scan `@[...]` and `attribute [...]` lists for banned import-time/FFI/elab attributes."""
    hits: list[str] = []
    n = len(cleaned)
    for m in _ATTR_START_RE.finditer(cleaned):
        i = m.end()
        depth = 1
        start = i
        while i < n and depth > 0:
            ch = cleaned[i]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = cleaned[start:i]
        # Split top-level comma-separated attribute entries.
        entries: list[str] = []
        seg_start = 0
        sub_depth = 0
        for idx, ch in enumerate(body):
            if ch in "([{":
                sub_depth += 1
            elif ch in ")]}":
                sub_depth = max(0, sub_depth - 1)
            elif ch == "," and sub_depth == 0:
                entries.append(body[seg_start:idx])
                seg_start = idx + 1
        entries.append(body[seg_start:])
        for entry in entries:
            s = entry.strip()
            if s.startswith("-"):
                s = s[1:].strip()
            while True:
                if s.startswith("local") and (len(s) == 5 or s[5].isspace()):
                    s = s[5:].strip()
                elif s.startswith("scoped") and (len(s) == 6 or s[6].isspace()):
                    s = s[6:].strip()
                else:
                    break
            hm = _ATTR_HEAD_RE.match(s)
            if hm is None:
                continue
            head = _strip_seg_guillemets(hm.group(0))
            label = _BANNED_ATTR_TO_LABEL.get(head)
            if label is not None:
                hits.append(label)
    return hits


def _scan_banned_opens(cleaned: str) -> list[str]:
    hits: list[str] = []
    for m in _OPEN_CLAUSE_RE.finditer(cleaned):
        clause = m.group(1)
        stop_m = _OPEN_STOP_RE.search(clause)
        if stop_m is not None:
            clause = clause[: stop_m.start()]
        for tok_m in _OPEN_TOKEN_RE.finditer(clause):
            raw_parts = [p.strip() for p in tok_m.group(0).split(".")]
            norm_parts = [_strip_seg_guillemets(p) for p in raw_parts if p.strip()]
            if norm_parts and norm_parts[0] == "_root_":
                norm_parts = norm_parts[1:]
            if norm_parts and norm_parts[0] in _BANNED_OPEN_ROOTS:
                hits.append(f"open {norm_parts[0]}")
    return hits


def scan_banned_lean_constructs(
    text: str,
    *,
    allow_sorry: bool = False,
    precleaned: bool = False,
    include_pack_policy: bool = False,
) -> list[str]:
    """Return a deduplicated, ordered list of banned kernel/meta/soundness labels in `text`.

    Strips comments and masks string literal contents first (keeping `{ ... }`
    expressions inside interpolated strings visible) unless `precleaned=True`.
    When `allow_sorry=True`, omits `"sorry"` while still flagging `"admit"`,
    `"axiom"`, `"native_decide"`, `"sorryAx"`, and all kernel/meta bypasses.
    When `include_pack_policy=True`, also flags `"set_option"` and unclosed
    comments/strings.
    """
    if precleaned:
        cleaned = text.replace("\r\n", "\n").replace("\r", "\n") if "\r" in text else text
        unclosed_comment: int | None = None
        unclosed_string: int | None = None
    else:
        _, masked, _, unclosed_comment, unclosed_string = _scan_lean_text_ex(
            text, strip_comments=True, want_stripped=False, want_masked=True
        )
        cleaned = masked.replace("\r\n", "\n").replace("\r", "\n") if "\r" in masked else masked

    findings: list[str] = []
    seen: set[str] = set()

    def _add(label: str) -> None:
        if label not in seen:
            seen.add(label)
            findings.append(label)

    for m in _LEAN_IMPORT_RE.finditer(cleaned):
        raw_segs = m.group("mod").split(".")
        norm_segs = [_strip_seg_guillemets(s) for s in raw_segs]
        root_seg = norm_segs[0] if norm_segs else ""
        if root_seg == "Lean":
            _add("import Lean")
        elif root_seg == "Lake":
            _add("import Lake")
        elif norm_segs[:2] == ["Init", "System"]:
            _add("import Init.System")

    for label, pat in _BANNED_CONSTRUCT_PATTERNS:
        if allow_sorry and label == "sorry":
            continue
        if pat.search(cleaned):
            _add(label)

    for label in _scan_banned_attributes(cleaned):
        _add(label)

    for label in _scan_banned_opens(cleaned):
        _add(label)

    if include_pack_policy:
        if _SET_OPTION_RE.search(cleaned):
            _add("set_option")
        if unclosed_comment is not None:
            _add("unclosed_comment")
        if unclosed_string is not None:
            _add("unclosed_string")

    return findings
