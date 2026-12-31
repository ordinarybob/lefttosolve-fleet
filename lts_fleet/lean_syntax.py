"""Canonical zero-dependency Lean 4 lexical and syntax scanning helpers.

Provides shared comment stripping, literal matching (double-quoted strings,
raw strings, interpolated strings, character literals, and guillemeted
identifiers), string masking that preserves interpolation expressions, import
extraction, and banned-construct scanning. Uses only the Python standard
library so it can be imported anywhere or bundled standalone into remote
drivers.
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
    "extract_lean_imports",
    "scan_banned_lean_constructs",
]

_LEAN_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[^\r\n])|[^'\\\r\n])'"
)
_LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")
_LEAN_IMPORT_RE = re.compile(
    r"^[ \t]*(?:(?:public|meta|private)\s+)*import\s+(?:all\s+)?"
    r"(?P<mod>(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+)(?:\.(?:«[^«»\r\n]+»|[A-Za-z0-9_'-]+))*)",
    re.MULTILINE,
)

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
    ("run_cmd", re.compile(r"(?<![A-Za-z0-9_])run_cmd(?![A-Za-z0-9_'])")),
    ("run_tac", re.compile(r"(?<![A-Za-z0-9_])run_tac(?![A-Za-z0-9_'])")),
    ("#eval", re.compile(r"(?<![A-Za-z0-9_])#eval(?![A-Za-z0-9_'])")),
    ("#reduce", re.compile(r"(?<![A-Za-z0-9_])#reduce(?![A-Za-z0-9_'])")),
    ("debug.skipKernelTC", re.compile(r"(?<![A-Za-z0-9_])debug\.skipKernelTC(?![A-Za-z0-9_'])")),
    ("debug.byAsSorry", re.compile(r"(?<![A-Za-z0-9_])debug\.byAsSorry(?![A-Za-z0-9_'])")),
    ("initialize", re.compile(r"(?<![A-Za-z0-9_])initialize(?![A-Za-z0-9_'])")),
    ("builtin_initialize", re.compile(r"(?<![A-Za-z0-9_])builtin_initialize(?![A-Za-z0-9_'])")),
    ("sorryAx", re.compile(r"(?<![A-Za-z0-9_])sorryAx(?![A-Za-z0-9_'])")),
    ("admit", re.compile(r"(?<![A-Za-z0-9_])admit(?![A-Za-z0-9_'])")),
    ("axiom", re.compile(r"(?<![A-Za-z0-9_])axiom(?![A-Za-z0-9_'])")),
    ("native_decide", re.compile(r"(?<![A-Za-z0-9_])native_decide(?![A-Za-z0-9_'])")),
    ("sorry", re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")),
)


def _is_lean_ident_prefix_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'", "»")


def _mask_span(text: str, start: int, end: int, out: list[str]) -> None:
    """Append spaces for `[start, end)` while preserving `\\n` and `\\r` line breaks."""
    for ch in text[start:end]:
        out.append(ch if ch in ("\n", "\r") else " ")


def _raw_string_bounds(text: str, pos: int) -> tuple[int, int, int] | None:
    """Return `(body_start, close_idx, end_idx)` for `r#*"..."#*` at `pos`, else `None`."""
    n = len(text)
    if pos < 0 or pos >= n or text[pos] != "r":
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


def match_lean_raw_string(text: str, pos: int) -> int:
    """Return end index (`> pos`) if a Lean 4 raw string `r#*"..."#*` starts at `pos`, else `-1`."""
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


def match_lean_double_quoted_string(text: str, pos: int) -> int:
    """Return end index (`> pos`) for `"..."` starting at `pos`, `len(text)` if unterminated, else `-1`."""
    n = len(text)
    if pos < 0 or pos >= n or text[pos] != '"':
        return -1
    i = pos + 1
    while i < n:
        c = text[i]
        if c == "\\":
            i = min(n, i + 2)
            continue
        i += 1
        if c == '"':
            return i
    return n


def _consume_line_comment(text: str, pos: int, out: list[str] | None, *, strip: bool) -> int:
    """Consume a `-- ...` line comment starting at `pos`, stopping before `\\n` or `\\r`."""
    n = len(text)
    i = pos + 2
    while i < n and text[i] not in ("\n", "\r"):
        i += 1
    if out is not None and not strip:
        out.append(text[pos:i])
    return i


def _consume_block_comment(text: str, pos: int, out: list[str] | None, *, strip: bool) -> int:
    """Consume a nested `/- ... -/` block comment starting at `pos`."""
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
            if out is not None and strip:
                if i + 1 < n and text[i + 1] == "\n":
                    out.append("\r\n")
                    i += 2
                else:
                    out.append("\r")
                    i += 1
            else:
                i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
        elif ch == "\n":
            had_newline = True
            if out is not None and strip:
                out.append("\n")
            i += 1
        else:
            i += 1
    if out is not None:
        if strip:
            if depth == 0 and not had_newline:
                out.append(" ")
        else:
            out.append(text[pos:i])
    return i


def _scan_interpolated_body(
    text: str,
    quote_pos: int,
    out: list[str] | None,
    *,
    strip: bool,
    mask: bool,
) -> int:
    """Scan an interpolated string starting at its opening `"` (immediately after `!`).

    Uses an explicit stack so nested `{ ... }` interpolation blocks and nested
    interpolated strings are processed in linear time without recursion.
    """
    n = len(text)
    i = quote_pos + 1
    if out is not None:
        out.append('"')
    interp_stack: list[int] = []
    brace_depth = 0

    while i < n:
        ch = text[i]
        if brace_depth == 0:
            # Literal span inside an interpolated string.
            if ch == "\\":
                end = min(n, i + 2)
                if out is not None:
                    if mask:
                        _mask_span(text, i, end, out)
                    else:
                        out.append(text[i:end])
                i = end
                continue
            if ch == "{":
                brace_depth = 1
                if out is not None:
                    out.append("{")
                i += 1
                continue
            if ch == '"':
                if out is not None:
                    out.append('"')
                i += 1
                if not interp_stack:
                    return i
                brace_depth = interp_stack.pop()
                continue
            if out is not None:
                if mask and ch not in ("\n", "\r"):
                    out.append(" ")
                else:
                    out.append(ch)
            i += 1
        else:
            # Code expression inside `{ ... }` interpolation braces.
            if ch == "r":
                bounds = _raw_string_bounds(text, i)
                if bounds is not None:
                    body_start, close_idx, end_idx = bounds
                    if out is not None:
                        if mask:
                            out.append(text[i:body_start])
                            _mask_span(text, body_start, close_idx, out)
                            if close_idx < end_idx:
                                out.append(text[close_idx:end_idx])
                        else:
                            out.append(text[i:end_idx])
                    i = end_idx
                    continue
            if ch == "!" and i + 1 < n and text[i + 1] == '"':
                if out is not None:
                    out.append('!"')
                interp_stack.append(brace_depth)
                brace_depth = 0
                i += 2
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] == '"':
                # Preserve quote parity if an escaped quote appears inside braces.
                if out is not None:
                    out.append('\\"')
                i += 2
                continue
            if ch == '"':
                end_idx = match_lean_double_quoted_string(text, i)
                if out is not None:
                    if mask:
                        out.append('"')
                        has_close = end_idx > i + 1 and text[end_idx - 1] == '"'
                        body_end = end_idx - 1 if has_close else end_idx
                        if body_end > i + 1:
                            _mask_span(text, i + 1, body_end, out)
                        if has_close:
                            out.append('"')
                    else:
                        out.append(text[i:end_idx])
                i = end_idx
                continue
            if ch == "'":
                char_end = match_lean_char_literal(text, i)
                if char_end > i:
                    if out is not None:
                        out.append(text[i:char_end])
                    i = char_end
                    continue
            if ch == "«":
                gm = _LEAN_GUILLEMET_RE.match(text, i)
                if gm is not None:
                    if out is not None:
                        out.append(text[i : gm.end()])
                    i = gm.end()
                    continue
            if ch == "-" and i + 1 < n and text[i + 1] == "-":
                i = _consume_line_comment(text, i, out, strip=strip)
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "-":
                i = _consume_block_comment(text, i, out, strip=strip)
                continue
            if ch == "{":
                brace_depth += 1
                if out is not None:
                    out.append("{")
                i += 1
                continue
            if ch == "}":
                brace_depth -= 1
                if out is not None:
                    out.append("}")
                i += 1
                continue
            if out is not None:
                out.append(ch)
            i += 1

    return n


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
        return _scan_interpolated_body(text, pos + 1, None, strip=False, mask=False)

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
    return _scan_interpolated_body(text, j + 1, None, strip=False, mask=False)


def _scan_lean_text(text: str, *, strip_comments: bool, mask_strings: bool) -> str:
    n = len(text)
    out: list[str] = []
    i = 0

    while i < n:
        ch = text[i]
        if ch == "r":
            bounds = _raw_string_bounds(text, i)
            if bounds is not None:
                body_start, close_idx, end_idx = bounds
                if mask_strings:
                    out.append(text[i:body_start])
                    _mask_span(text, body_start, close_idx, out)
                    if close_idx < end_idx:
                        out.append(text[close_idx:end_idx])
                else:
                    out.append(text[i:end_idx])
                i = end_idx
                continue

        if ch == "!" and i + 1 < n and text[i + 1] == '"':
            out.append("!")
            i = _scan_interpolated_body(
                text,
                i + 1,
                out,
                strip=strip_comments,
                mask=mask_strings,
            )
            continue

        if ch == '"':
            end_idx = match_lean_double_quoted_string(text, i)
            if mask_strings:
                out.append('"')
                has_close = end_idx > i + 1 and text[end_idx - 1] == '"'
                body_end = end_idx - 1 if has_close else end_idx
                if body_end > i + 1:
                    _mask_span(text, i + 1, body_end, out)
                if has_close:
                    out.append('"')
            else:
                out.append(text[i:end_idx])
            i = end_idx
            continue

        if ch == "'":
            char_end = match_lean_char_literal(text, i)
            if char_end > i:
                out.append(text[i:char_end])
                i = char_end
                continue

        if ch == "«":
            gm = _LEAN_GUILLEMET_RE.match(text, i)
            if gm is not None:
                out.append(text[i : gm.end()])
                i = gm.end()
                continue

        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            i = _consume_line_comment(text, i, out, strip=strip_comments)
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            i = _consume_block_comment(text, i, out, strip=strip_comments)
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_lean_comments(text: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments.

    Preserves line breaks, double-quoted strings, raw strings (`r#*"..."#*`),
    interpolated strings (`s!"..."`, `m!"..."`, `f!"..."`, `<ident>!"..."`),
    character literals, and guillemeted identifiers (`«...»`).
    """
    return _scan_lean_text(text, strip_comments=True, mask_strings=False)


def mask_lean_string_literals(text: str) -> str:
    """Replace string literal contents with spaces while keeping line breaks and offsets.

    Double-quoted and raw string bodies are masked with spaces. For interpolated
    strings, literal text spans are masked while `{ ... }` code expressions
    remain visible (with nested string literals recursively masked). Character
    literals, guillemets, and comments are preserved verbatim so calling this
    directly on unstripped source keeps quote parity intact.
    """
    return _scan_lean_text(text, strip_comments=False, mask_strings=True)


def extract_lean_imports(text: str) -> list[str]:
    """Extract Lean 4 module names from import declarations outside comments and strings."""
    cleaned = _scan_lean_text(text, strip_comments=True, mask_strings=True).replace("\r\n", "\n").replace("\r", "\n")
    return [m.group("mod") for m in _LEAN_IMPORT_RE.finditer(cleaned)]


def scan_banned_lean_constructs(text: str, *, allow_sorry: bool = False) -> list[str]:
    """Return a deduplicated, ordered list of banned kernel/meta/soundness labels in `text`.

    Strips comments and masks string literal contents first (keeping `{ ... }`
    expressions inside interpolated strings visible). When `allow_sorry=True`,
    omits `"sorry"` while still flagging `"admit"`, `"axiom"`, `"native_decide"`,
    `"sorryAx"`, and all kernel/meta bypasses.
    """
    cleaned = _scan_lean_text(text, strip_comments=True, mask_strings=True).replace("\r\n", "\n").replace("\r", "\n")
    findings: list[str] = []
    seen: set[str] = set()

    def _add(label: str) -> None:
        if label not in seen:
            seen.add(label)
            findings.append(label)

    for m in _LEAN_IMPORT_RE.finditer(cleaned):
        root_seg = m.group("mod").split(".", 1)[0].replace("«", "").replace("»", "")
        if root_seg == "Lean":
            _add("import Lean")
            break

    for label, pat in _BANNED_CONSTRUCT_PATTERNS:
        if allow_sorry and label == "sorry":
            continue
        if pat.search(cleaned):
            _add(label)

    return findings
