"""Remote compile-offload backends (`ssh`, `http`, `hybrid`) and shared cache/transfer utilities."""
from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from ..backend import CompileRequest
from ..config import FleetConfig, atomic_write_bytes
from ..resources import host_boot_id, lock_owner_is_alive, process_start_id

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_OMA_WRITE_REL_RE = re.compile(r"^(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.lean\Z")
_FC_WRITE_REL_RE = re.compile(r"^(?:OMAStatements|OMAReductions|\.lts_remote_targets)/[A-Za-z0-9_./«»-]+\.lean\Z")
_OLEAN_OUT_REL_RE = re.compile(r"^\.lake/build/lib/lean/[A-Za-z0-9_./-]+\.olean\Z")
_EXTRA_ARG_RE = re.compile(r"^-D[A-Za-z][A-Za-z0-9_.]*=[A-Za-z0-9_.-]+\Z")
_FC_MODULE_RE = re.compile(r"^FormalConjectures\.[A-Za-z0-9_.«»]+\Z")
_PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
_QUEUE_ROW_PATH_RE = re.compile(r"^(?:proofs|reductions|statements)/[A-Za-z0-9][A-Za-z0-9._-]*\.lean\Z")
_FC_IMPORT_RE = re.compile(r"^[ \t]*import[ \t]+(FormalConjectures\.[A-Za-z0-9_.«»]+)", re.M)
_OMA_IMPORT_RE = re.compile(r"^[ \t]*import[ \t]+((?:OMAStatements|OMAReductions)\.[A-Za-z0-9_.«»]+)", re.M)
_LEAN_OUTSIDE_RE = re.compile(r'"(?:\\.|[^"\\])*"|--[^\n]*|/-')
_LEAN_INSIDE_RE = re.compile(r'/-|-/')
_HARD_LEAN_ERROR_RE = re.compile(r"(?::\d+:\d+:\s*error:|^\s*error:|\(kernel\)\s)")
_DIAG_LINE_RE = re.compile(r":\d+:\d+:\s*(?:error|warning):")


def strip_lean_guillemets(module_name: str) -> str:
    """Strip Lean guillemet escapes (« and ») when mapping module names to filesystem paths."""
    return str(module_name).replace("«", "").replace("»", "")


def oma_root_lock_name(module_or_rel: str) -> str:
    """Map an OMAStatements/OMAReductions/FormalConjectures module or path to a per-problem-root lock filename.

    Unifies `OMAStatements.S_<X>` and `OMAReductions.R_<X>_R*` under `oma_lake_build_<X>.lock`
    while isolating disjoint problem roots (and `FormalConjectures.*` under `oma_lake_build_fc.lock`)
    so independent problem families build `.olean` prerequisites in parallel without cross-blocking.
    """
    raw = strip_lean_guillemets(str(module_or_rel or "").strip()).replace("\\", "/")
    if not raw:
        return "oma_lake_build_global.lock"
    if raw.startswith("FormalConjectures.") or raw.startswith("FormalConjectures/"):
        return "oma_lake_build_fc.lock"
    if raw.endswith(".lean"):
        raw = raw[:-5]
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    elif raw.startswith("OMAStatements."):
        raw = raw[len("OMAStatements.") :]
    elif raw.startswith("OMAReductions."):
        raw = raw[len("OMAReductions.") :]
    root = re.sub(r"^[RS]_", "", raw)
    root = re.sub(r"_R\d+.*$", "", root)
    root = re.sub(r"[^A-Za-z0-9_]", "_", root).strip("_")[:80]
    if not root:
        root = "global"
    return f"oma_lake_build_{root}.lock"


def extract_hard_lean_errors(output: str) -> list[str]:
    """Return hard Lean/kernel error lines (excluding warnings) in source order."""
    if not output:
        return []
    return [ln for ln in output.splitlines() if _HARD_LEAN_ERROR_RE.search(ln)]


def format_lean_diagnostics(
    output: str,
    exit_code: int,
    *,
    diagnostics: list[str] | None = None,
    max_errors: int = 40,
    tail_lines: int = 120,
) -> dict[str, Any]:
    """Structure Lean compiler output with error-first summaries and tail-window fallback.

    Separates hard Lean/kernel `error:` lines so long warning preambles never bury the root cause,
    and returns the trailing `tail_lines` lines on failure instead of truncating at the top.
    """
    lines = output.splitlines() if output else []
    diag_list = list(diagnostics) if diagnostics is not None else [ln for ln in lines if _DIAG_LINE_RE.search(ln)]
    hard_errors = extract_hard_lean_errors(output)
    if not hard_errors and diag_list:
        hard_errors = [ln for ln in diag_list if _HARD_LEAN_ERROR_RE.search(ln)]
    max_e = max(1, int(max_errors))
    max_t = max(1, int(tail_lines))
    return {
        "exit_code": int(exit_code),
        "hard_errors": hard_errors[:max_e],
        "error_count": len(hard_errors),
        "diagnostics": diag_list[:max_e],
        "diagnostic_count": len(diag_list),
        "tail_lines": lines[-max_t:] if lines else [],
        "total_lines": len(lines),
    }


def compute_remote_slots(ram_gb: float, *, max_slots_override: int | None = None) -> int:
    """Compute zero-swap safe Lean compile slot count from node RAM.

    Formula: `max(1, int((ram_gb - 6.0) // 8.5))` unless `max_slots_override` is explicitly > 0.
    """
    if max_slots_override is not None and not isinstance(max_slots_override, bool):
        try:
            override_int = int(max_slots_override)
            if override_int > 0:
                return override_int
        except (TypeError, ValueError):
            pass
    try:
        ram = float(ram_gb)
    except (TypeError, ValueError):
        return 1
    if not math.isfinite(ram) or ram <= 6.0:
        return 1
    return max(1, int((ram - 6.0) // 8.5))


def write_if_changed(path: Path, data: bytes) -> bool:
    """Atomically write `data` to `path` only if missing or content differs.

    Preserves mtime on unchanged prerequisite files so Lake `.olean` caches are never invalidated.
    """
    dst = Path(path)
    if dst.is_file():
        try:
            st = dst.stat()
            if st.st_size == len(data) and dst.read_bytes() == data:
                return False
        except OSError:
            pass
    atomic_write_bytes(dst, data)
    return True


def has_functional_local_lake(fc_dir: Path) -> bool:
    """Return True only when `fc_dir` contains a real Lake manifest (`lakefile.toml` or `lakefile.lean`)."""
    try:
        root = Path(fc_dir)
        return root.is_dir() and (
            (root / "lakefile.toml").is_file() or (root / "lakefile.lean").is_file()
        )
    except OSError:
        return False


def _git_blob_sha1(raw: bytes) -> str:
    """Compute canonical Git blob SHA-1 digest in pure Python."""
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def _validate_lower_sha40(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not _LOWER_HEX40_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} (expected 40 lowercase hex chars): {value!r}")
    return value


def _extract_blob_b64(mapping: dict[str, Any], *, label: str) -> str:
    for field in ("b64", "content_b64", "data_b64"):
        if field in mapping and mapping[field] is not None:
            val = mapping[field]
            if not isinstance(val, str):
                raise ValueError(f"{label} field {field!r} must be a base64 string.")
            return val
    raise ValueError(f"{label} is missing base64 data.")


def _iter_transfer_blobs(transfer_batch: dict[str, Any]) -> list[tuple[str | None, str]]:
    """Normalize supported `__TRANSFER_BATCH__` blob encodings into `(expected_sha, b64_str)` pairs."""
    raw_blobs = transfer_batch.get("blobs")
    if raw_blobs is None:
        raw_blobs = transfer_batch.get("objects")
    if raw_blobs is None:
        return []

    out: list[tuple[str | None, str]] = []
    if isinstance(raw_blobs, dict):
        for key, val in raw_blobs.items():
            expected = _validate_lower_sha40(key, label="transfer blob SHA key")
            if isinstance(val, str):
                out.append((expected, val))
            elif isinstance(val, dict):
                b64 = _extract_blob_b64(val, label=f"Transfer blob entry for {key!r}")
                for sha_field in ("sha", "oid"):
                    if sha_field in val and val[sha_field] is not None:
                        field_sha = _validate_lower_sha40(
                            val[sha_field],
                            label=f"transfer blob {sha_field} for {key!r}",
                        )
                        if field_sha != expected:
                            raise ValueError(
                                f"Transfer blob key {expected} disagrees with {sha_field} {field_sha}"
                            )
                out.append((expected, b64))
            else:
                raise ValueError(f"Unsupported transfer blob entry type for {key!r}: {type(val).__name__}")
    elif isinstance(raw_blobs, list):
        for idx, item in enumerate(raw_blobs):
            if isinstance(item, str):
                out.append((None, item))
            elif isinstance(item, dict):
                b64 = _extract_blob_b64(item, label=f"Transfer blob list entry [{idx}]")
                expected_sha: str | None = None
                for sha_field in ("sha", "oid"):
                    if sha_field in item and item[sha_field] is not None:
                        field_sha = _validate_lower_sha40(
                            item[sha_field],
                            label=f"transfer blob list entry [{idx}] {sha_field}",
                        )
                        if expected_sha is not None and field_sha != expected_sha:
                            raise ValueError(
                                f"Transfer blob list entry [{idx}] sha {expected_sha} disagrees with {sha_field} {field_sha}"
                            )
                        expected_sha = field_sha
                out.append((expected_sha, b64))
            else:
                raise ValueError(f"Unsupported transfer blob list entry [{idx}]: {type(item).__name__}")
    else:
        raise ValueError(f"transfer_batch['blobs'] must be a dict or list, got {type(raw_blobs).__name__}")
    return out


def inject_transfer_batch_blobs(
    oma_dir: Path,
    transfer_batch: dict[str, Any],
    *,
    git_bin: str = "git",
) -> int:
    """Inject base64 blobs from a remote `__TRANSFER_BATCH__` into the local git object store.

    Pre-verifies pure-Python Git blob SHA-1 digests and validates every 5-column `queue_rows`
    entry before invoking `git hash-object -w --stdin`, mirroring into `.oma/batch/files/<sha>`,
    and merging into `.oma/batch/queue.tsv` so local `tools/oma.sh send` operates with zero
    remote credentials.
    """
    if not isinstance(transfer_batch, dict):
        raise ValueError("transfer_batch must be a JSON object.")
    oma_root = Path(oma_dir)
    if not oma_root.is_dir():
        raise FileNotFoundError(f"Local open-math-agents directory not found: {oma_root}")

    entries = _iter_transfer_blobs(transfer_batch)

    decoded_blobs: list[tuple[str, bytes]] = []
    verified_shas: set[str] = set()
    for expected_sha, b64_str in entries:
        try:
            raw = base64.b64decode(b64_str.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 payload in transfer_batch: {exc}") from exc
        computed_sha = _git_blob_sha1(raw)
        if expected_sha is not None and computed_sha != expected_sha:
            raise ValueError(
                f"Transfer batch blob SHA mismatch: expected {expected_sha}, got {computed_sha}"
            )
        decoded_blobs.append((computed_sha, raw))
        verified_shas.add(computed_sha)

    raw_rows = transfer_batch.get("queue_rows")
    if raw_rows is None:
        raw_rows = transfer_batch.get("queue_lines")
    queue_rows: list[str] = []
    if raw_rows is not None:
        if not isinstance(raw_rows, list):
            raise ValueError(f"transfer_batch['queue_rows'] must be a list, got {type(raw_rows).__name__}")
        for idx, row in enumerate(raw_rows):
            if not isinstance(row, str):
                raise ValueError(f"transfer_batch queue_rows[{idx}] must be a string.")
            if "\r" in row or "\n" in row or "\x00" in row:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] must not contain CR, LF, or NUL characters."
                )
            cols = row.split("\t")
            if len(cols) != 5:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] must have exactly 5 tab-separated columns (got {len(cols)})."
                )
            if any((not c) or any(ord(ch) < 32 for ch in c) for c in cols):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] contains an empty column or control character."
                )
            rel_path = cols[1]
            if ".." in rel_path or not _QUEUE_ROW_PATH_RE.fullmatch(rel_path):
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] has disallowed target path: {rel_path!r}"
                )
            row_sha = cols[2]
            if not _LOWER_HEX40_RE.fullmatch(row_sha) or row_sha not in verified_shas:
                raise ValueError(
                    f"transfer_batch queue_rows[{idx}] SHA {row_sha!r} is not a verified blob in this batch."
                )
            queue_rows.append(row)

    batch_dir = oma_root / ".oma" / "batch"
    mirror_batch_files = bool(queue_rows) or batch_dir.is_dir()

    written = 0
    for computed_sha, raw in decoded_blobs:
        proc = subprocess.run(
            [git_bin, "-C", str(oma_root), "hash-object", "-w", "--stdin"],
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git hash-object -w failed (rc={proc.returncode}): {err}")
        actual_sha = proc.stdout.decode("utf-8", errors="replace").strip().lower()
        if actual_sha != computed_sha:
            raise ValueError(
                f"Transfer batch git hash-object SHA mismatch: expected {computed_sha}, got {actual_sha}"
            )
        if mirror_batch_files:
            write_if_changed(batch_dir / "files" / actual_sha, raw)
        written += 1

    if queue_rows:
        queue_tsv = batch_dir / "queue.tsv"
        existing_lines: list[str] = []
        if queue_tsv.is_file():
            try:
                existing_lines = [
                    ln.rstrip("\r\n")
                    for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip()
                ]
            except OSError:
                existing_lines = []
        seen = set(existing_lines)
        merged = list(existing_lines)
        changed = False
        for row in queue_rows:
            if row not in seen:
                merged.append(row)
                seen.add(row)
                changed = True
        if changed or not queue_tsv.is_file():
            atomic_write_bytes(queue_tsv, ("\n".join(merged) + "\n").encode("utf-8"))

    return written


def is_oma_tree_fresh(fc_dir: Path, rel_lean_path: Path) -> bool:
    """Return True iff non-empty `.olean` AND `.trace` both exist and are >= source `.lean` mtime.

    Automatically strips Lean guillemets (`«`, `»`) when mapping module paths to build outputs.
    """
    try:
        root = Path(fc_dir)
        raw_rel = str(rel_lean_path).replace("\\", "/").strip()
        if not raw_rel or "\x00" in raw_rel:
            return False
        if raw_rel.startswith("/") or (len(raw_rel) >= 2 and raw_rel[1] == ":"):
            return False
        clean_parts = [p for p in strip_lean_guillemets(raw_rel).split("/") if p]
        if not clean_parts or any(p in (".", "..") for p in clean_parts):
            return False

        clean_rel = Path(*clean_parts)
        if clean_rel.suffix != ".lean":
            clean_rel = clean_rel.with_suffix(".lean")

        src = root / clean_rel
        if not src.is_file():
            alt_parts = [p for p in raw_rel.split("/") if p]
            if not any(p in (".", "..") for p in alt_parts):
                alt_rel = Path(*alt_parts)
                if alt_rel.suffix != ".lean":
                    alt_rel = alt_rel.with_suffix(".lean")
                alt_src = root / alt_rel
                if alt_src.is_file():
                    src = alt_src
        if not src.is_file():
            return False
        src_st = src.stat()
        if src_st.st_size <= 0:
            return False

        build_lib = root / ".lake" / "build" / "lib" / "lean"
        olean = build_lib / clean_rel.with_suffix(".olean")
        trace = build_lib / clean_rel.with_suffix(".trace")
        if not olean.is_file() or not trace.is_file():
            return False
        ol_st = olean.stat()
        tr_st = trace.stat()
        if ol_st.st_size <= 0 or tr_st.st_size <= 0:
            return False
        return ol_st.st_mtime_ns >= src_st.st_mtime_ns and tr_st.st_mtime_ns >= src_st.st_mtime_ns
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Internal helpers shared across ssh_offload, http_worker, and hybrid modules
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token!r}")


def _safe_rel_path(rel: str | Path) -> Path:
    """Validate and normalize a relative POSIX path with no traversal or drive prefix."""
    raw = str(rel).replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid empty or NUL relative path: {rel!r}")
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Absolute path not permitted: {rel!r}")
    parts = [p for p in raw.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Path traversal not permitted: {rel!r}")
    return Path(*parts)


def _resolve_within(root: Path, rel: str | Path) -> Path:
    """Resolve `root / rel` and guarantee the destination stays strictly inside `root`."""
    base = Path(root).resolve()
    safe = _safe_rel_path(rel)
    target = (base / safe).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path escapes root directory: {rel!r}") from exc
    return target


def _validate_oma_write_rel(rel: Any) -> str:
    """Validate a relative write path inside `oma_dir` against the strict Lean allowlist."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid oma_dir relative write path: {rel!r}")
    norm = rel.replace("\\", "/")
    if ".." in norm or not _OMA_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed oma_dir write path: {rel!r}")
    return norm


def _validate_fc_write_rel(rel: Any) -> str:
    """Validate a relative source write path inside `fc_dir` against the strict Lean allowlist."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid fc_dir relative write path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or any(p in ("", ".", "..") for p in parts) or not _FC_WRITE_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed fc_dir write path: {rel!r}")
    return norm


def _validate_olean_out_rel(rel: Any) -> str:
    """Validate `olean_out_rel` strictly under `.lake/build/lib/lean/*.olean`."""
    if not isinstance(rel, str) or "\x00" in rel or "\r" in rel or "\n" in rel:
        raise ValueError(f"Invalid olean_out_rel path: {rel!r}")
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if ".." in norm or any(p in ("", ".", "..") for p in parts) or not _OLEAN_OUT_REL_RE.fullmatch(norm):
        raise ValueError(f"Disallowed olean_out_rel path: {rel!r}")
    return norm


def _validate_extra_args(raw_args: Any) -> list[str]:
    """Allowlist Lean `extra_args` strictly to safe `-D<opt>=<val>` flags."""
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError("'extra_args' must be a list of allowed -D<opt>=<val> flags.")
    out: list[str] = []
    for arg in raw_args:
        if not isinstance(arg, str) or not _EXTRA_ARG_RE.fullmatch(arg):
            raise ValueError(f"Disallowed extra_args flag: {arg!r}")
        out.append(arg)
    return out


def _validate_fc_module(mod: Any) -> str:
    """Validate a `FormalConjectures.*` module name before passing to `lake build`."""
    if not isinstance(mod, str) or not mod or mod.startswith("-") or ".." in mod or mod.endswith("."):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    if not _FC_MODULE_RE.fullmatch(mod):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    clean_parts = strip_lean_guillemets(mod).split(".")
    if any((not p) or p in (".", "..") for p in clean_parts):
        raise ValueError(f"Disallowed FormalConjectures module name: {mod!r}")
    return mod


def _validate_problem_id(problem_id: Any) -> str:
    """Validate a verification `problem_id` against strict identifier rules (no `..`, no leading `-`)."""
    if not isinstance(problem_id, str) or ".." in problem_id or not _PROBLEM_ID_RE.fullmatch(problem_id):
        raise ValueError(f"Disallowed problem_id: {problem_id!r}")
    return problem_id


def _resolve_oma_write(oma_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check a write destination inside `oma_dir`."""
    norm = _validate_oma_write_rel(rel)
    base = Path(oma_dir).resolve()
    target = _resolve_within(base, norm)
    top_dir = norm.split("/", 1)[0]
    expected_prefix = base / top_dir
    if expected_prefix.is_symlink():
        raise ValueError(f"Refusing write through symlinked oma_dir subdirectory: {top_dir!r}")
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"Write path escapes allowed oma_dir subdirectory {top_dir!r}: {rel!r}") from exc
    return target


def _resolve_fc_write(fc_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check a source write destination inside `fc_dir`."""
    norm = _validate_fc_write_rel(rel)
    base = Path(fc_dir).resolve()
    target = _resolve_within(base, norm)
    top_dir = norm.split("/", 1)[0]
    expected_prefix = base / top_dir
    if expected_prefix.is_symlink():
        raise ValueError(f"Refusing write through symlinked fc_dir subdirectory: {top_dir!r}")
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"Write path escapes allowed fc_dir subdirectory {top_dir!r}: {rel!r}") from exc
    return target


def _resolve_olean_out(fc_dir: Path, rel: Any) -> Path:
    """Resolve and allowlist-check an `.olean` output destination inside `fc_dir/.lake/build/lib/lean/`."""
    norm = _validate_olean_out_rel(rel)
    base = Path(fc_dir).resolve()
    target = _resolve_within(base, norm)
    expected_prefix = base / ".lake" / "build" / "lib" / "lean"
    try:
        target.relative_to(expected_prefix)
    except ValueError as exc:
        raise ValueError(f"olean_out_rel escapes .lake/build/lib/lean: {rel!r}") from exc
    return target


def _toolchain_sha256(fc_dir: Path | None) -> str:
    """Return normalized SHA-256 of `fc_dir/lean-toolchain` (ignoring CRLF vs LF differences)."""
    if fc_dir is None:
        return ""
    tc = Path(fc_dir) / "lean-toolchain"
    if not tc.is_file():
        return ""
    try:
        normalized = tc.read_text(encoding="utf-8", errors="replace").strip()
        if not normalized:
            return ""
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    except OSError:
        return ""


def _local_toolchain_sha256(cfg: FleetConfig, fc_dir: Path | None = None) -> str:
    if fc_dir is not None:
        h = _toolchain_sha256(fc_dir)
        if h:
            return h
    return _toolchain_sha256(cfg.paths.fc_root)


def _strip_lean_comments_minimal(text: str) -> str:
    """Two-state Lean comment stripper handling string literals, `--` comments, and nested `/- ... -/`."""
    out: list[str] = []
    pos = 0
    n = len(text)
    depth = 0
    while pos < n:
        if depth == 0:
            m = _LEAN_OUTSIDE_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            start, end = m.span()
            if start > pos:
                out.append(text[pos:start])
            tok = m.group(0)
            if tok.startswith('"'):
                out.append(tok)
            elif tok == "/-":
                depth = 1
            pos = end
        else:
            m = _LEAN_INSIDE_RE.search(text, pos)
            if m is None:
                seg = text[pos:]
                if "\n" in seg:
                    out.append("\n" * seg.count("\n"))
                break
            start, end = m.span()
            seg = text[pos:start]
            if "\n" in seg:
                out.append("\n" * seg.count("\n"))
            if m.group(0) == "/-":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    out.append(" ")
            pos = end
    return "".join(out)


def _extract_fc_imports(lean_text: str) -> list[str]:
    clean = _strip_lean_comments_minimal(lean_text)
    seen: list[str] = []
    for m in _FC_IMPORT_RE.finditer(clean):
        mod = m.group(1).strip()
        if not mod or mod in seen:
            continue
        try:
            _validate_fc_module(mod)
        except ValueError:
            continue
        seen.append(mod)
    return seen


def _extract_oma_imports(lean_text: str) -> list[str]:
    clean = _strip_lean_comments_minimal(lean_text)
    seen: list[str] = []
    for m in _OMA_IMPORT_RE.finditer(clean):
        mod = m.group(1).strip()
        if mod and mod not in seen:
            seen.append(mod)
    return seen


def _fallback_local_enabled(cfg: FleetConfig, options: dict[str, Any] | None = None, node_cfg: dict[str, Any] | None = None) -> bool:
    for src in (node_cfg, options):
        if isinstance(src, dict) and "fallback_local" in src and isinstance(src["fallback_local"], bool):
            return src["fallback_local"]
    bcfg = cfg.data.get("backend") if isinstance(cfg.data, dict) else {}
    if isinstance(bcfg, dict) and isinstance(bcfg.get("fallback_local"), bool):
        return bcfg["fallback_local"]
    return True


def _collect_compile_bundle(
    req: CompileRequest,
    *,
    lean_threads: int,
    lean_memory_mb: int,
    remote_fc_dir: str = "",
    remote_oma_dir: str = "",
) -> dict[str, Any]:
    """Pack a `CompileRequest` and all prerequisite sources into a single-roundtrip JSON bundle."""
    target_path = Path(req.file_path).resolve()
    target_bytes = target_path.read_bytes()
    fc_resolved = Path(req.fc_dir).resolve()
    oma_resolved = Path(req.oma_dir).resolve()

    try:
        rel_fc = target_path.relative_to(fc_resolved).as_posix()
    except ValueError:
        rel_fc = ""
    try:
        target_rel = _validate_fc_write_rel(rel_fc)
    except ValueError:
        safe_worker = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(req.worker or "worker")).strip("._") or "worker"
        safe_name = re.sub(r"[^A-Za-z0-9_.«»-]+", "_", target_path.name).replace("..", "_")
        if not safe_name.endswith(".lean"):
            safe_name = f"{safe_name}.lean"
        try:
            oma_rel = target_path.relative_to(oma_resolved).as_posix()
            cand_rel = f".lts_remote_targets/{safe_worker}/{oma_rel}"
            target_rel = _validate_fc_write_rel(cand_rel)
        except ValueError:
            target_rel = f".lts_remote_targets/{safe_worker}/{safe_name}"

    olean_out_rel: str | None = None
    if req.olean_out is not None:
        ol_path = Path(req.olean_out).resolve()
        try:
            olean_out_rel = ol_path.relative_to(fc_resolved).as_posix()
        except ValueError:
            olean_out_rel = f".lake/build/lib/lean/{ol_path.name}"

    prereq_map: dict[str, bytes] = {}

    def _add_prereq(src_path: Path) -> None:
        if not src_path.is_file():
            return
        try:
            sp = src_path.resolve()
            rel = _validate_fc_write_rel(sp.relative_to(fc_resolved).as_posix())
        except ValueError:
            return
        if rel == target_rel or rel in prereq_map:
            return
        try:
            prereq_map[rel] = sp.read_bytes()
        except OSError:
            pass

    for p in req.prerequisites:
        _add_prereq(Path(p))

    # Auto-discover transitively imported OMAStatements/OMAReductions modules under fc_dir
    queue: list[str] = [target_bytes.decode("utf-8", errors="replace")]
    visited_mods: set[str] = set()
    while queue:
        txt = queue.pop(0)
        for mod in _extract_oma_imports(txt):
            if mod in visited_mods:
                continue
            visited_mods.add(mod)
            rel_mod = Path(*strip_lean_guillemets(mod).split(".")).with_suffix(".lean")
            cand = fc_resolved / rel_mod
            if cand.is_file():
                _add_prereq(cand)
                try:
                    queue.append(cand.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass

    # Topologically order prerequisites (OMAStatements before OMAReductions, parents before children)
    rel_to_mod: dict[str, str] = {}
    mod_to_rel: dict[str, str] = {}
    for rel in prereq_map:
        p_no_ext = rel[:-5] if rel.endswith(".lean") else rel
        mod = ".".join(p_no_ext.split("/"))
        rel_to_mod[rel] = mod
        mod_to_rel[mod] = rel

    ordered_rels: list[str] = []
    visiting: set[str] = set()
    visited_order: set[str] = set()

    def _visit(rel: str) -> None:
        if rel in visited_order or rel in visiting:
            return
        visiting.add(rel)
        txt = prereq_map[rel].decode("utf-8", errors="replace")
        for dep_mod in _extract_oma_imports(txt):
            dep_rel = mod_to_rel.get(strip_lean_guillemets(dep_mod))
            if dep_rel and dep_rel in prereq_map:
                _visit(dep_rel)
        visiting.discard(rel)
        visited_order.add(rel)
        ordered_rels.append(rel)

    for rel in sorted(
        prereq_map.keys(),
        key=lambda r: (0 if r.startswith("OMAStatements/") else 1 if r.startswith("OMAReductions/") else 2, r),
    ):
        _visit(rel)

    prereqs = [
        {"rel": rel, "b64": base64.b64encode(prereq_map[rel]).decode("ascii")}
        for rel in ordered_rels
    ]

    return {
        "action": "compile",
        "worker": str(req.worker or ""),
        "target_rel": target_rel,
        "target_b64": base64.b64encode(target_bytes).decode("ascii"),
        "prereqs": prereqs,
        "max_heartbeats": int(req.max_heartbeats or 0),
        "timeout_sec": int(req.timeout_sec or 600),
        "lean_threads": max(1, int(lean_threads)),
        "lean_memory_mb": max(1024, int(lean_memory_mb)),
        "olean_out_rel": olean_out_rel,
        "extra_args": list(req.extra_args),
        "check_only": False,
        "problem_id": target_path.stem,
        "remote_fc_dir": str(remote_fc_dir or ""),
        "remote_oma_dir": str(remote_oma_dir or ""),
    }


def _collect_verify_prereqs(oma_dir: Path, fc_dir: Path, proof_path: Path) -> list[dict[str, str]]:
    """Collect OMAStatements/OMAReductions sources referenced by `proof_path` for remote verify."""
    if not proof_path.is_file():
        return []
    fc_resolved = Path(fc_dir).resolve()
    oma_resolved = Path(oma_dir).resolve()
    out_map: dict[str, bytes] = {}
    queue: list[str] = [proof_path.read_text(encoding="utf-8", errors="replace")]
    seen: set[str] = set()
    while queue:
        txt = queue.pop(0)
        for mod in _extract_oma_imports(txt):
            if mod in seen:
                continue
            seen.add(mod)
            rel_mod = Path(*strip_lean_guillemets(mod).split(".")).with_suffix(".lean")
            cand = fc_resolved / rel_mod
            if cand.is_file():
                rel_posix = rel_mod.as_posix()
                try:
                    raw = cand.read_bytes()
                    out_map[rel_posix] = raw
                    queue.append(raw.decode("utf-8", errors="replace"))
                except OSError:
                    pass

    # Also carry statement/reduction source files from oma_dir when present
    stem = proof_path.stem
    m_step = re.match(r"^(.+\.R\d+)\.H\d+$", stem)
    cur = m_step.group(1) if m_step else stem
    reds: list[str] = []
    while True:
        mr = re.match(r"^(.+)\.R\d+$", cur)
        if not mr:
            break
        reds.append(cur)
        parent = mr.group(1)
        mp = re.match(r"^(.+\.R\d+)\.H\d+$", parent)
        cur = mp.group(1) if mp else parent
    root_id = cur
    for rel_oma in [f"statements/{root_id}.lean", *[f"reductions/{r}.lean" for r in reversed(reds)]]:
        cand = oma_resolved / rel_oma
        if cand.is_file():
            try:
                out_map[f"oma:{rel_oma}"] = cand.read_bytes()
            except OSError:
                pass

    return [{"rel": rel, "b64": base64.b64encode(raw).decode("ascii")} for rel, raw in out_map.items()]


def _acquire_lake_build_lock(lock_path: Path, *, timeout_sec: float = 300.0, stale_sec: float = 1800.0) -> str:
    """Acquire an atomic cross-platform `oma_lake_build.lock` file, returning ownership token."""
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    payload = (
        f'{{"pid":{os.getpid()},"boot_id":"{host_boot_id()}",'
        f'"proc_start":"{process_start_id(os.getpid())}",'
        f'"token":"{token}","ts":{time.time():.3f}}}\n'
    ).encode("utf-8")

    while True:
        try:
            fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            return token
        except FileExistsError:
            try:
                st = lp.stat()
                age = time.time() - st.st_mtime
                raw = lp.read_text(encoding="utf-8", errors="replace").strip()
                dead = False
                if raw.startswith("{"):
                    import json as _json

                    try:
                        meta = _json.loads(raw)
                        if isinstance(meta, dict):
                            dead = (not lock_owner_is_alive(meta)) or age > stale_sec
                    except Exception:
                        dead = age > 15.0
                else:
                    dead = age > 15.0
                if dead:
                    lp.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for lake build lock: {lp}")
            time.sleep(0.25)


def _release_lake_build_lock(lock_path: Path, token: str | None) -> None:
    if not token:
        return
    lp = Path(lock_path)
    try:
        if lp.is_file():
            import json as _json

            meta = _json.loads(lp.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict) and meta.get("token") == token:
                lp.unlink(missing_ok=True)
    except Exception:
        pass


def _extract_root_key(problem_or_path: str | Path) -> str:
    """Normalize a problem ID or Lean file path into a stable root prefix for warm node affinity."""
    raw = Path(str(problem_or_path)).stem if ("/" in str(problem_or_path) or "\\" in str(problem_or_path) or str(problem_or_path).endswith(".lean")) else str(problem_or_path)
    s = strip_lean_guillemets(raw).strip()
    if s.startswith(("S_", "R_")):
        s = s[2:]
    s = re.sub(r"\.R\d+(?:\.H\d+)?.*$", "", s)
    return s or "default"


def _package_local_transfer_batch(
    oma_dir: Path,
    problem_id: str,
    target_path: Path,
    pre_queue_lines: set[str],
    *,
    git_bin: str = "git",
) -> dict[str, Any]:
    """Collect newly queued `.oma/batch` blobs & rows after a verified run (zero credentials)."""
    batch_dir = oma_dir / ".oma" / "batch"
    queue_tsv = batch_dir / "queue.tsv"
    new_rows: list[str] = []
    blobs: dict[str, str] = {}

    if queue_tsv.is_file():
        try:
            for ln in queue_tsv.read_text(encoding="utf-8", errors="replace").splitlines():
                clean = ln.rstrip("\r\n")
                if clean and clean not in pre_queue_lines:
                    new_rows.append(clean)
                    cols = clean.split("\t")
                    if len(cols) >= 3 and _HEX40_RE.fullmatch(cols[2].strip()):
                        sha = cols[2].strip().lower()
                        bf = batch_dir / "files" / sha
                        if bf.is_file():
                            blobs[sha] = base64.b64encode(bf.read_bytes()).decode("ascii")
                        elif (oma_dir / ".git").exists():
                            p = subprocess.run(
                                [git_bin, "-C", str(oma_dir), "cat-file", "blob", sha],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                timeout=15,
                                check=False,
                            )
                            if p.returncode == 0:
                                blobs[sha] = base64.b64encode(p.stdout).decode("ascii")
        except OSError:
            pass

    if not blobs and target_path.is_file():
        raw = target_path.read_bytes()
        sha = ""
        if (oma_dir / ".git").exists():
            p = subprocess.run(
                [git_bin, "-C", str(oma_dir), "hash-object", "--stdin"],
                input=raw,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
                check=False,
            )
            if p.returncode == 0:
                sha = p.stdout.decode("utf-8", errors="replace").strip().lower()
        if not _HEX40_RE.fullmatch(sha):
            # Pure git blob SHA-1 fallback when target dir has no .git
            header = f"blob {len(raw)}\x00".encode("ascii")
            sha = hashlib.sha1(header + raw).hexdigest()
        blobs[sha] = base64.b64encode(raw).decode("ascii")

    return {
        "problem_id": problem_id,
        "blobs": blobs,
        "queue_rows": new_rows,
    }


from .http_worker import CompileWorkerServer, HTTPCompileBackend, run_compile_worker_server
from .hybrid import HybridBackend
from .ssh_offload import SSHCompileBackend

__all__ = [
    "CompileWorkerServer",
    "HTTPCompileBackend",
    "HybridBackend",
    "SSHCompileBackend",
    "compute_remote_slots",
    "extract_hard_lean_errors",
    "format_lean_diagnostics",
    "has_functional_local_lake",
    "inject_transfer_batch_blobs",
    "is_oma_tree_fresh",
    "oma_root_lock_name",
    "run_compile_worker_server",
    "strip_lean_guillemets",
    "write_if_changed",
]
