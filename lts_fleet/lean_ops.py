"""Fast upstream prerequisite staging, brief/skeleton generation, lint parity, and resource-gated Lean compilation."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from pathlib import Path

from typing import Any

from .backend import CompileRequest, load_backend
from .claims import (
    add_raced_cache,
    check_live_race_status,
    clean_problem_id,
    find_raced_cache,
    heartbeat_worker_locks,
    list_active_locks,
    resolve_upstream_sha,
)
from .config import FleetConfig, atomic_write_bytes, atomic_write_text, normalize_worker_id
from .events import log_event, surface_unread_notices
from .http_util import RAW_BASE, SITE_BASE, download_file, http_get_text
from .resources import CompileSlotGate, compute_budget, run_managed_subprocess

_FC_IMPORT_RE = re.compile(
    r"^[ \t]*import[ \t]+(FormalConjectures(?:\.(?:«[^«»\r\n.]+»|[A-Za-z0-9_']+))+)",
    re.M,
)
_LARGE_PROOF_MAX_BYTES = 4096 * 1024
_LEAN_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|[^\r\n])|[^'\\\r\n])'"
)
_LEAN_GUILLEMET_RE = re.compile(r"«[^«»\r\n]+»")
_STARTER_PROOF_RE = re.compile(
    r"^theorem\s+OMA\.(?:solution|disproof)\b[\s\S]{0,240}:=\s*(?:by\s+)?sorry$",
    re.S,
)


def lean_mod_name(prefix: str, item_id: str) -> str:
    return prefix + re.sub(r"[^A-Za-z0-9]", "_", item_id)


def _strip_lean_guillemets(segment: str) -> str:
    """Strip Lean 4 guillemet delimiters (`«` and `»`) from a module segment."""
    return segment.replace("«", "").replace("»", "")


def _module_to_rel_path(module_name: str, suffix: str = ".lean") -> Path:
    """Map a Lean module name to a relative filesystem path, stripping `«»` from path segments.

    For example, `FormalConjectures.ErdosProblems.«1182»` resolves to
    `FormalConjectures/ErdosProblems/1182.lean` (or `.olean` when `suffix=".olean"`).
    """
    parts = [
        cleaned
        for seg in (module_name or "").strip().split(".")
        if (cleaned := _strip_lean_guillemets(seg).strip())
    ]
    if not parts:
        return Path()
    ext = ""
    if suffix:
        ext = suffix if suffix.startswith(".") else f".{suffix}"
    parts[-1] = f"{parts[-1]}{ext}"
    return Path(*parts)


def _is_lean_ident_prefix_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'", "»")


def _match_lean_raw_string(text: str, pos: int) -> int:
    """Return end index (> pos) if a Lean 4 raw string `r#*"..."#*` starts at `pos`, else -1."""
    n = len(text)
    if pos >= n or text[pos] != "r":
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1
    j = pos + 1
    while j < n and text[j] == "#":
        j += 1
    if j >= n or text[j] != '"':
        return -1
    hashes = j - (pos + 1)
    closing = '"' + ("#" * hashes)
    close_idx = text.find(closing, j + 1)
    return n if close_idx == -1 else close_idx + len(closing)


def _match_lean_char_literal(text: str, pos: int) -> int:
    """Return end index (> pos) if a Lean 4 character literal starts at `pos`, else -1."""
    if pos >= len(text) or text[pos] != "'":
        return -1
    if pos > 0 and _is_lean_ident_prefix_char(text[pos - 1]):
        return -1
    m = _LEAN_CHAR_LIT_RE.match(text, pos)
    return m.end() if m is not None else -1


def strip_lean_comments(txt: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments while preserving literals.

    Uses a strict two-state scanner:
      - Outside block comments (`depth == 0`): preserves double-quoted strings (`"..."`),
        Lean 4 raw strings (`r#*"..."#*`), single-character literals (`'"'`, `'\\''`, `'\\x22'`,
        `'\\u0022'`), and guillemeted identifiers (`«...»`), while stripping `-- ...` and entering `/-`.
      - Inside block comments (`depth > 0`): scans strictly for nested `/-`, `-/`, and newlines
        (preserving line numbers) so `--` or `"` inside a block comment can never swallow `-/`.
    """
    n = len(txt)
    out: list[str] = []
    i = 0
    depth = 0
    block_had_newline = False

    while i < n:
        ch = txt[i]
        if depth == 0:
            if ch == "r":
                raw_end = _match_lean_raw_string(txt, i)
                if raw_end > i:
                    out.append(txt[i:raw_end])
                    i = raw_end
                    continue

            if ch == '"':
                start = i
                i += 1
                while i < n:
                    c = txt[i]
                    if c == "\\":
                        i = min(n, i + 2)
                        continue
                    i += 1
                    if c == '"':
                        break
                out.append(txt[start:i])
                continue

            if ch == "'":
                char_end = _match_lean_char_literal(txt, i)
                if char_end > i:
                    out.append(txt[i:char_end])
                    i = char_end
                    continue

            if ch == "«":
                gm = _LEAN_GUILLEMET_RE.match(txt, i)
                if gm is not None:
                    out.append(txt[i : gm.end()])
                    i = gm.end()
                    continue

            if ch == "-" and i + 1 < n and txt[i + 1] == "-":
                i += 2
                while i < n and txt[i] not in ("\n", "\r"):
                    i += 1
                continue

            if ch == "/" and i + 1 < n and txt[i + 1] == "-":
                depth = 1
                block_had_newline = False
                i += 2
                continue

            out.append(ch)
            i += 1
        else:
            if ch == "/" and i + 1 < n and txt[i + 1] == "-":
                depth += 1
                i += 2
            elif ch == "-" and i + 1 < n and txt[i + 1] == "/":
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


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_if_changed(src: Path, dst: Path) -> bool:
    """Atomically copy `src` -> `dst` if missing or content differs (always refreshing `dst` mtime on change)."""
    if dst.is_file() and _sha256_file(src) == _sha256_file(dst):
        return False
    atomic_write_bytes(dst, src.read_bytes())
    return True


def _load_large_proof_allowlist(oma_dir: Path) -> set[str]:
    lp = oma_dir / "tools" / "large_proofs.txt"
    out: set[str] = set()
    if not lp.is_file():
        return out
    try:
        for line in lp.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                out.add(s.replace("\\", "/"))
    except OSError:
        pass
    return out


def check_max_proof_bytes(cfg: FleetConfig, oma_dir: Path, path: Path) -> tuple[bool, str]:
    """Enforce `overseer.max_proof_bytes` consistently while honoring upstream `tools/large_proofs.txt`."""
    max_bytes = int(cfg.data.get("overseer", {}).get("max_proof_bytes", 524288))
    sz = path.stat().st_size
    allow = _load_large_proof_allowlist(oma_dir)
    try:
        rel = path.resolve().relative_to(oma_dir.resolve()).as_posix()
    except ValueError:
        rel = path.name
    limit = _LARGE_PROOF_MAX_BYTES if rel in allow else max_bytes
    if sz > limit:
        return False, f"OVER_MAX_BYTES ({sz / 1024:.1f} KiB > {limit / 1024:.0f} KiB)"
    return True, ""


def index_track_upstream_statement(cfg: FleetConfig, oma_dir: Path, root_id: str) -> None:
    """Register a materialized already-merged `statements/<root_id>.lean` in the detached worktree's git index.

    Prevents upstream `tools/oma.sh:pending_statement()` from mistaking an untracked post-init statement
    for a brand-new statement submission and discarding `proofs/<root_id>.lean` as `submit_raced`!
    """
    if not (oma_dir / ".git").exists():
        return
    rel = f"statements/{root_id}.lean"
    if not (oma_dir / rel).is_file():
        return
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    run_managed_subprocess([git_bin, "-C", str(oma_dir), "add", "--", rel], timeout=10)


def _is_valid_json_file(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size == 0:
        return False
    try:
        json.loads(path.read_text(encoding="utf-8"))
        return True
    except Exception:
        return False


def _load_catalog_entry(oma_dir: Path, root_id: str) -> dict | None:
    cat_path = oma_dir / "data" / "catalog.json"
    if not cat_path.is_file():
        return None
    try:
        raw = json.loads(cat_path.read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else raw.get("problems", [])
        for it in items:
            if isinstance(it, dict) and str(it.get("id", "")) == root_id:
                return it
    except Exception:
        pass
    return None


def prerequisite_chain(target_id: str) -> tuple[str, list[str]]:
    """Return `(root_id, [ordered_reduction_ids])` for a target step or reduction."""
    cur = clean_problem_id(target_id)
    m = re.match(r"^(.+\.R\d+)\.H\d+$", cur)
    if m:
        cur = m.group(1)
    reds: list[str] = []
    while True:
        mr = re.match(r"^(.+)\.R\d+$", cur)
        if not mr:
            break
        reds.append(cur)
        parent = mr.group(1)
        mp = re.match(r"^(.+\.R\d+)\.H\d+$", parent)
        cur = mp.group(1) if mp else parent
    reds.reverse()
    return cur, reds


def _extract_fc_modules(files: list[Path], extra_module: str = "") -> list[str]:
    mods: list[str] = []
    seen_rel: set[Path] = set()

    def _add(mod_name: str) -> None:
        m = (mod_name or "").strip()
        if not m.startswith("FormalConjectures."):
            return
        rel = _module_to_rel_path(m, "")
        if not rel.parts or rel in seen_rel:
            return
        seen_rel.add(rel)
        mods.append(m)

    if extra_module:
        _add(extra_module)
    for fp in files:
        if not fp.is_file():
            continue
        try:
            txt = strip_lean_comments(fp.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        for m in _FC_IMPORT_RE.finditer(txt):
            _add(m.group(1))
    return mods


def ensure_fc_imports_built(
    cfg: FleetConfig,
    worker: str,
    fc_dir: Path,
    lean_files: list[Path],
    *,
    catalog_module: str = "",
) -> int:
    """Build any missing `FormalConjectures.<Mod>` `.olean`s inside `fc_dir` under CompileSlotGate."""
    mods = _extract_fc_modules(lean_files, extra_module=catalog_module)
    missing: list[str] = []
    for mod in mods:
        rel_ol = _module_to_rel_path(mod, ".olean")
        if not rel_ol.parts:
            continue
        ol = fc_dir / ".lake" / "build" / "lib" / "lean" / rel_ol
        if not ol.is_file() or ol.stat().st_size == 0:
            missing.append(mod)
    if not missing:
        return 0
    if not fc_dir.is_dir():
        return 0

    budget = compute_budget(cfg.aggressiveness, overrides=cfg.data.get("resources"))
    env = cfg.resolve_elan_env()
    lake_bin = cfg.resolve_lake(env)
    if not lake_bin:
        print("ERROR: `lake` binary not found to build FormalConjectures prerequisites. Run `lts-fleet doctor`.", file=sys.stderr)
        return 127

    gate = CompileSlotGate(cfg, budget=budget, label=f"fc-build:{worker}")
    try:
        gate.acquire()
    except TimeoutError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 124
    try:
        timeout = int(cfg.data.get("resources", {}).get("compile_timeout_sec", 600))
        for mod in missing:
            t0 = time.monotonic()
            print(f"[lake-build] Building prerequisite {mod}...")
            res = run_managed_subprocess(
                [lake_bin, "build", mod],
                cwd=fc_dir,
                env=env,
                timeout=timeout,
                budget=budget,
            )
            if res.returncode != 0:
                print(f"ERROR: `lake build {mod}` failed (exit {res.returncode}):", file=sys.stderr)
                print((res.stdout + "\n" + res.stderr).strip()[:2000], file=sys.stderr)
                return res.returncode
            print(f"[ok] Built {mod} in {time.monotonic() - t0:.1f}s")
    finally:
        gate.release()
    return 0


def _run_merged_lint(oma_dir: Path, fc_dir: Path, mod_label: str) -> tuple[int, str]:
    """Run upstream `tools/lint.py --merged` before unsandboxed Lean compilation of downloaded modules."""
    lint_py = oma_dir / "tools" / "lint.py"
    if not lint_py.is_file():
        if (oma_dir / ".git").exists():
            return 2, f"ERROR: tools/lint.py missing in {oma_dir}; refusing unsandboxed compile of {mod_label}."
        return 0, ""
    res = run_managed_subprocess(
        [sys.executable, "-I", "-X", "utf8", str(lint_py), "--merged", str(fc_dir), mod_label],
        cwd=oma_dir,
        timeout=120,
    )
    out = (res.stdout + "\n" + res.stderr).strip()
    return res.returncode, out


def _generate_proof_skeleton(
    oma_dir: Path,
    target_id: str,
    root_id: str,
    reds: list[str],
    cat_entry: dict | None,
) -> Path | None:
    """Materialize a starter `proofs/<target_id>.lean` skeleton if absent."""
    pid = clean_problem_id(target_id)
    if re.search(r"\.R\d+$", pid):
        return None  # Reductions are authored into reductions/, not proofs/
    dst = oma_dir / "proofs" / f"{pid}.lean"
    if dst.is_file():
        return dst

    m_step = re.match(r"^(.+\.R\d+)\.(H\d+)$", pid)
    if m_step:
        rid, hyp = m_step.group(1), m_step.group(2)
        rmod = lean_mod_name("R_", rid)
        imp = f"OMAReductions.{rmod}"
        target_sym = f"OMA.{rmod}.{hyp}"
    elif cat_entry and cat_entry.get("module") and (cat_entry.get("theorem") or cat_entry.get("decl")):
        imp = str(cat_entry["module"])
        target_sym = str(cat_entry.get("theorem") or cat_entry.get("decl"))
    elif (oma_dir / "statements" / f"{root_id}.lean").is_file():
        smod = lean_mod_name("S_", root_id)
        imp = f"OMAStatements.{smod}"
        target_sym = f"OMA.{smod}.main"
    else:
        return None

    skeleton = (
        f"import {imp}\n"
        f"import Mathlib\n\n"
        f"theorem OMA.solution : type_of% @{target_sym} := by\n"
        f"  sorry\n"
    )
    atomic_write_text(dst, skeleton)
    return dst


def _is_starter_proof_draft(path: Path) -> bool:
    """Return True if `path` is absent, empty, or only contains a starter `sorry` proof skeleton."""
    if not path.is_file():
        return True
    try:
        if path.stat().st_size == 0:
            return True
        txt = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    stripped = strip_lean_comments(txt)
    non_import_lines = [
        ln.strip()
        for ln in stripped.splitlines()
        if ln.strip() and not re.match(r"^import\s+", ln.strip())
    ]
    if not non_import_lines:
        return True
    body = "\n".join(non_import_lines).strip()
    return bool(_STARTER_PROOF_RE.fullmatch(body))


def _resolve_rescue_lean_path(cfg: FleetConfig, raw_path: Any) -> Path | None:
    s = str(raw_path or "").strip()
    if not s:
        return None
    cand = Path(s).expanduser()
    candidates = [cand] if cand.is_absolute() else [cand, cfg.paths.root / cand, cfg.paths.rescue_dir / cand]
    for p in candidates:
        try:
            if p.is_file() and p.stat().st_size > 0:
                return p.resolve()
        except OSError:
            continue
    return None


def _count_bundle_metric(bundle: dict[str, Any], keys: tuple[str, ...]) -> int:
    sources = [bundle]
    analysis = bundle.get("analysis")
    if isinstance(analysis, dict):
        sources.append(analysis)
    for src in sources:
        for key in keys:
            if key not in src or src[key] is None:
                continue
            val = src[key]
            if isinstance(val, list):
                return len(val)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return max(0, int(val))
    return 0


def _try_hydrate_rescue_bundle(cfg: FleetConfig, worker: str, oma: Path, target_id: str) -> Path | None:
    """Lazily check `rescue.py` for an open partial-work rescue bundle and hydrate `proofs/<pid>.lean`."""
    try:
        from . import rescue as rescue_mod
    except ImportError:
        return None

    pid = clean_problem_id(target_id)
    if not pid:
        return None

    try:
        bundle = rescue_mod.get_rescue_bundle(cfg, pid)
    except Exception as exc:
        print(f"[warn] Could not read rescue bundle for {pid}: {exc}", file=sys.stderr)
        return None

    if not isinstance(bundle, dict):
        return None
    if str(bundle.get("status") or "").strip().lower() != "open":
        return None

    rescue_lean = _resolve_rescue_lean_path(cfg, bundle.get("lean_path"))
    if rescue_lean is None:
        return None

    area = "reductions" if re.search(r"\.R\d+$", pid) else "proofs"
    dst = oma / area / f"{pid}.lean"
    if not _is_starter_proof_draft(dst):
        print(f"[rescue] Open rescue bundle exists for {pid}, preserving existing non-starter draft at {dst}")
        return None

    atomic_write_bytes(dst, rescue_lean.read_bytes())
    claimed_bundle: dict[str, Any] | None = None
    try:
        res = rescue_mod.claim_rescue_bundle(cfg, worker, pid)
        if isinstance(res, dict):
            claimed_bundle = res
    except Exception as exc:
        print(f"[warn] Rescue draft copied to {dst}, but claim_rescue_bundle failed: {exc}", file=sys.stderr)

    meta = claimed_bundle or bundle
    src_worker = str(
        meta.get("source_worker")
        or meta.get("worker")
        or meta.get("from_worker")
        or bundle.get("source_worker")
        or bundle.get("worker")
        or "unknown"
    )
    proven_count = _count_bundle_metric(meta, ("proven_helper_count", "proven_helpers", "proven_count", "proven_lemmas"))
    if proven_count == 0 and meta is not bundle:
        proven_count = _count_bundle_metric(bundle, ("proven_helper_count", "proven_helpers", "proven_count", "proven_lemmas"))
    sorry_count = _count_bundle_metric(meta, ("sorry_count", "sorries_remaining", "sorries"))
    if sorry_count == 0 and meta is not bundle:
        sorry_count = _count_bundle_metric(bundle, ("sorry_count", "sorries_remaining", "sorries"))

    print(
        f"RESCUE_HYDRATED: loaded partial proof from worker '{src_worker}' "
        f"({proven_count} proven helpers, {sorry_count} sorry remaining)"
    )

    notes = (
        meta.get("attempted_notes")
        or bundle.get("attempted_notes")
        or meta.get("notes")
        or bundle.get("notes")
        or meta.get("reason")
        or bundle.get("reason")
        or meta.get("blocker")
        or bundle.get("blocker")
        or ""
    )
    if isinstance(notes, list):
        notes = "; ".join(str(x).strip() for x in notes if str(x).strip())
    if str(notes).strip():
        print(f"  [rescue notes] {str(notes).strip()}")

    diags = meta.get("diagnostics") or bundle.get("diagnostics") or meta.get("last_diagnostics") or bundle.get("last_diagnostics") or []
    if isinstance(diags, str):
        diags = [ln for ln in diags.splitlines() if ln.strip()]
    if isinstance(diags, list) and diags:
        print("  [rescue diagnostics]")
        for d in diags[:15]:
            print(f"    {d}")

    log_event(
        cfg,
        worker,
        "rescue_hydrate",
        problem=pid,
        source_worker=src_worker,
        proven=proven_count,
        sorries=sorry_count,
    )
    return dst


def _fetch_agent_brief(cfg: FleetConfig, w: str, target_id: str) -> Path | None:
    pid = clean_problem_id(target_id)
    code, body = http_get_text(f"{SITE_BASE}/p/{pid}/agent.txt", timeout=8, cfg=cfg)
    if code == 200 and body.strip():
        brief_path = cfg.paths.worker_scratch(w) / f"{pid}.brief.txt"
        atomic_write_text(brief_path, body)
        return brief_path
    return None


def _acquire_target_lease(cfg: FleetConfig, oma_dir: Path, fc_dir: Path, target_id: str) -> None:
    """Optionally call `tools/oma.sh next --problem <id>` with clean lease-free fallback on reported_solved_elsewhere."""
    bash = cfg.resolve_bash()
    oma_sh = oma_dir / "tools" / "oma.sh"
    if not bash or not oma_sh.is_file():
        return
    env = cfg.resolve_oma_env(fc_dir, bash_bin=bash)
    res = run_managed_subprocess(
        [bash, str(oma_sh), "next", "--problem", clean_problem_id(target_id)],
        cwd=oma_dir,
        env=env,
        timeout=25,
    )
    out = (res.stdout + "\n" + res.stderr).strip()
    if res.returncode == 0:
        print(f"[lease] Acquired desk lease for {target_id}")
    elif "reported_solved_elsewhere" in out.lower():
        print(f"[lease] Desk reports 'reported_solved_elsewhere' for {target_id} — proceeding lease-free (full points eligible).")
    else:
        print(f"[lease] Desk lease unavailable (rc={res.returncode}): {out[:200]}")


def stage_target(
    cfg: FleetConfig,
    worker: str,
    target_id: str,
    *,
    compile_oleans: bool = True,
    fetch_brief: bool = True,
    acquire_lease: bool = False,
) -> int:
    """Download prerequisites, run merged lint, build `.olean`s via backend, fetch brief, and create skeleton."""
    w = normalize_worker_id(worker, allow_empty=False)
    surface_unread_notices(cfg, w)
    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)
    backend = load_backend(cfg)

    if not oma.is_dir() or (backend.name == "local" and not fc.is_dir()):
        print(f"ERROR: Worker '{w}' is not provisioned ({oma}). Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    root_id, reds = prerequisite_chain(target_id)
    cat_entry = _load_catalog_entry(oma, root_id) or _load_catalog_entry(cfg.paths.oma_root, root_id)
    in_catalog = cat_entry is not None
    to_compile: list[tuple[str, Path, Path, bool]] = []
    staged_sources: list[Path] = []

    # 1. Statement file (skip guaranteed-404 fetch when root_id is already a FormalConjectures catalog problem)
    stmt_local = oma / "statements" / f"{root_id}.lean"
    if (not stmt_local.is_file() or stmt_local.stat().st_size == 0) and not in_catalog:
        root_stmt = cfg.paths.oma_root / "statements" / f"{root_id}.lean"
        if root_stmt.is_file() and root_stmt.stat().st_size > 0:
            _copy_if_changed(root_stmt, stmt_local)
            index_track_upstream_statement(cfg, oma, root_id)
        elif download_file(f"{RAW_BASE}/statements/{root_id}.lean", stmt_local, cfg=cfg):
            index_track_upstream_statement(cfg, oma, root_id)
            print(f"[fetch] Materialized statements/{root_id}.lean")

    if stmt_local.is_file() and stmt_local.stat().st_size > 0:
        index_track_upstream_statement(cfg, oma, root_id)
        smod = lean_mod_name("S_", root_id)
        dst_src = fc / "OMAStatements" / f"{smod}.lean"
        dst_olean = fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements" / f"{smod}.olean"
        changed = _copy_if_changed(stmt_local, dst_src)
        staged_sources.append(dst_src)
        to_compile.append((f"OMAStatements.{smod}", dst_src, dst_olean, changed))

        # Auto-fetch content/proposals/<root>.json OR content/physics/problems/<root>.json for non-catalog statements
        if not in_catalog:
            prop_local = oma / "content" / "proposals" / f"{root_id}.json"
            phys_local = oma / "content" / "physics" / "problems" / f"{root_id}.json"
            if not _is_valid_json_file(prop_local) and not _is_valid_json_file(phys_local):
                root_prop = cfg.paths.oma_root / "content" / "proposals" / f"{root_id}.json"
                root_phys = cfg.paths.oma_root / "content" / "physics" / "problems" / f"{root_id}.json"
                if _is_valid_json_file(root_prop):
                    _copy_if_changed(root_prop, prop_local)
                elif _is_valid_json_file(root_phys):
                    _copy_if_changed(root_phys, phys_local)
                elif download_file(f"{RAW_BASE}/content/proposals/{root_id}.json", prop_local, cfg=cfg):
                    print(f"[fetch] Materialized content/proposals/{root_id}.json")
                elif download_file(f"{RAW_BASE}/content/physics/problems/{root_id}.json", phys_local, cfg=cfg):
                    print(f"[fetch] Materialized content/physics/problems/{root_id}.json")

    # 2. Reduction files in dependency order
    for rid in reds:
        red_local = oma / "reductions" / f"{rid}.lean"
        if not red_local.is_file() or red_local.stat().st_size == 0:
            root_red = cfg.paths.oma_root / "reductions" / f"{rid}.lean"
            if root_red.is_file() and root_red.stat().st_size > 0:
                _copy_if_changed(root_red, red_local)
            elif download_file(f"{RAW_BASE}/reductions/{rid}.lean", red_local, cfg=cfg):
                print(f"[fetch] Materialized reductions/{rid}.lean")
            else:
                print(f"ERROR: Could not fetch reductions/{rid}.lean", file=sys.stderr)
                return 2
        rmod = lean_mod_name("R_", rid)
        dst_src = fc / "OMAReductions" / f"{rmod}.lean"
        dst_olean = fc / ".lake" / "build" / "lib" / "lean" / "OMAReductions" / f"{rmod}.olean"
        changed = _copy_if_changed(red_local, dst_src)
        staged_sources.append(dst_src)
        to_compile.append((f"OMAReductions.{rmod}", dst_src, dst_olean, changed))

    # 2b. Hydrate open partial-work rescue bundle if available (before starter skeleton generation)
    hydrated_draft = _try_hydrate_rescue_bundle(cfg, w, oma, target_id)

    # 3. Fetch agent brief, create starter proofs/<id>.lean skeleton, and optionally acquire desk lease
    if fetch_brief:
        brief_p = _fetch_agent_brief(cfg, w, target_id)
        if brief_p is not None:
            print(f"[brief] Saved agent brief to {brief_p}")
        skel = _generate_proof_skeleton(oma, target_id, root_id, reds, cat_entry)
        if skel is not None and hydrated_draft is None:
            print(f"[skeleton] Ready at {skel}")
    if acquire_lease:
        _acquire_target_lease(cfg, oma, fc, target_id)

    # 4. Build any missing FormalConjectures.* prerequisites on local backend
    cat_mod = str(cat_entry.get("module") or "") if cat_entry else ""
    if compile_oleans and backend.name == "local":
        fc_scan_files = list(staged_sources)
        if hydrated_draft is not None:
            fc_scan_files.append(hydrated_draft)
        fc_rc = ensure_fc_imports_built(cfg, w, fc, fc_scan_files, catalog_module=cat_mod)
        if fc_rc != 0:
            return fc_rc

    if not to_compile:
        print(f"[ok] No OMAStatements/OMAReductions prerequisites needed for {target_id}.")
        return 0
    if not compile_oleans:
        print(f"[ok] Staged {len(to_compile)} prerequisite source file(s) for {target_id}.")
        return 0

    # 5. Cascade staleness across ordered prerequisites (treat 0-byte .oleans and changed sources as stale!)
    stale: list[tuple[str, Path, Path]] = []
    upstream_dirty = False
    for lbl, src, ol, changed in to_compile:
        ol_bad = (not ol.is_file()) or (ol.stat().st_size == 0) or (ol.stat().st_mtime < src.stat().st_mtime)
        if upstream_dirty or changed or ol_bad:
            upstream_dirty = True
            stale.append((lbl, src, ol))

    if not stale:
        print(f"[cached] All {len(to_compile)} prerequisite .olean(s) up to date for {target_id}.")
        return 0

    # 6. Lint merged modules before unsandboxed compilation and compile via ComputeBackend
    timeout_sec = int(cfg.data.get("resources", {}).get("compile_timeout_sec", 600))
    for lbl, src, ol in stale:
        mrc, mout = _run_merged_lint(oma, fc, lbl)
        if mrc != 0:
            print(f"ERROR: tools/lint.py --merged rejected {lbl} (exit {mrc}):\n{mout}", file=sys.stderr)
            return mrc
        print(f"[compile] {lbl} (backend={backend.name})...")
        cres = backend.compile(
            CompileRequest(
                worker=w,
                file_path=src,
                fc_dir=fc,
                oma_dir=oma,
                timeout_sec=timeout_sec,
                olean_out=ol,
                extra_args=("-DautoImplicit=true", "-DrelaxedAutoImplicit=true"),
                prerequisites=tuple(staged_sources),
            )
        )
        if cres.exit_code != 0:
            print(f"ERROR: Failed building {lbl} (exit {cres.exit_code} in {cres.elapsed_sec:.1f}s):", file=sys.stderr)
            if cres.output:
                print(cres.output[:2000], file=sys.stderr)
            return cres.exit_code
        print(f"[ok] {lbl} built in {cres.elapsed_sec:.1f}s")

    log_event(cfg, w, "stage", target=target_id, built=len(stale))
    return 0


def run_upstream_lint(cfg: FleetConfig, oma_dir: Path, target_file: Path) -> tuple[int, str]:
    """Run upstream `tools/lint.py` in ~0.3s with POSIX path, `OMA_LINT_BASE`, fail-closed check, and 120s timeout."""
    lint_py = oma_dir / "tools" / "lint.py"
    cat_json = oma_dir / "data" / "catalog.json"
    is_real_checkout = (oma_dir / ".git").exists()
    if not lint_py.is_file():
        if is_real_checkout:
            return 2, f"ERROR: tools/lint.py missing in {oma_dir}; refusing unlinted submission."
        return 0, "(tools/lint.py not present; skipped)"
    if not cat_json.is_file():
        if is_real_checkout:
            return 2, f"ERROR: data/catalog.json missing in {oma_dir}; tools/lint.py requires it."
        return 0, "(data/catalog.json not present; skipped)"

    try:
        rel = target_file.resolve().relative_to(oma_dir.resolve()).as_posix()
    except ValueError:
        rel = target_file.resolve().as_posix()

    env = cfg.resolve_elan_env()
    git_bin = cfg.tool_bin("git_bin", ("git",)) or "git"
    lint_base = resolve_upstream_sha(cfg.paths.oma_root, git_bin=git_bin) or resolve_upstream_sha(oma_dir, git_bin=git_bin)
    if lint_base:
        env["OMA_LINT_BASE"] = lint_base

    args = [sys.executable, "-I", "-X", "utf8", str(lint_py), rel, str(cat_json)]
    proc = run_managed_subprocess(args, cwd=oma_dir, env=env, timeout=120)
    out = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.timed_out:
        return 124, f"LINT_TIMEOUT: tools/lint.py exceeded 120s\n{out}".strip()
    return proc.returncode, out


def _production_area(oma_dir: Path, abs_file: Path) -> str:
    """Return `'proofs' | 'reductions' | 'statements'` if `abs_file` is directly inside a production subdir of `oma_dir`, else `''`."""
    try:
        rel_parts = abs_file.resolve().relative_to(oma_dir.resolve()).parts
    except ValueError:
        return ""
    if len(rel_parts) == 2 and rel_parts[0] in ("proofs", "reductions", "statements"):
        return rel_parts[0]
    return ""


def _is_scratch_file(cfg: FleetConfig, worker: str, abs_file: Path) -> bool:
    """Return True if `abs_file` resides inside the worker's or workspace's `scratch/` directory."""
    resolved = abs_file.resolve()
    for base in (
        cfg.paths.worker_scratch(worker),
        cfg.paths.worker_oma(worker) / "scratch",
        cfg.paths.root / "scratch",
    ):
        try:
            resolved.relative_to(base.resolve())
            return True
        except ValueError:
            continue
    return False


def compile_lean_file(
    cfg: FleetConfig,
    worker: str,
    file_arg: str,
    *,
    max_heartbeats: int = 0,
    skip_lint: bool = False,
    ignore_race: bool = False,
) -> int:
    """Fast inner-loop lint + mid-flight race check + resource-gated Lean 4 compile."""
    w = normalize_worker_id(worker, allow_empty=False)
    surface_unread_notices(cfg, w)
    oma = cfg.paths.worker_oma(w)
    fc = cfg.paths.worker_fc(w)
    backend = load_backend(cfg)

    if not oma.is_dir() or (backend.name == "local" and not fc.is_dir()):
        print(f"ERROR: Worker '{w}' worktree missing ({oma} / {fc}). Run `lts-fleet init` first.", file=sys.stderr)
        return 2

    cand = Path(file_arg).expanduser()
    if cand.is_file():
        abs_file = cand.resolve()
    elif (oma / file_arg).is_file():
        abs_file = (oma / file_arg).resolve()
    elif (cfg.paths.worker_base(w) / file_arg).is_file():
        abs_file = (cfg.paths.worker_base(w) / file_arg).resolve()
    elif (cfg.paths.root / file_arg).is_file():
        abs_file = (cfg.paths.root / file_arg).resolve()
    else:
        print(f"ERROR: File not found: {file_arg}", file=sys.stderr)
        return 2

    # Auto-heartbeat worker's active claim locks (preserves immutable claimed_utc for age_min!)
    heartbeat_worker_locks(cfg, w)

    prod_area = _production_area(oma, abs_file)
    if prod_area:
        # Enforce max_proof_bytes & upstream lint on ALL production proofs/, reductions/, statements/
        ok_sz, sz_msg = check_max_proof_bytes(cfg, oma, abs_file)
        if not ok_sz:
            log_event(cfg, w, "compile_lint_fail", file=abs_file.name, rc=2, reason=sz_msg)
            print(f"LINT FAILED ({sz_msg}) — split or compact {abs_file.name} before compiling.", file=sys.stderr)
            return 2
        if skip_lint:
            print(f"[guard] Ignoring --skip-lint on production {prod_area}/ file.")
            skip_lint = False
        print(f"=== 1. LINT CHECK (worker={w}, area={prod_area}) ===")
        lrc, lout = run_upstream_lint(cfg, oma, abs_file)
        if lout:
            print(lout)
        if lrc != 0:
            log_event(cfg, w, "compile_lint_fail", file=abs_file.name, rc=lrc)
            print(f"LINT FAILED (exit {lrc}) — fix lint errors before compiling.")
            return lrc
    else:
        # Automatically skip submission-path lint on scratch/probe files so `#check` & modular builds work!
        print(f"[lint] Non-submission file ({abs_file.name}); skipping submission-mode tools/lint.py.")

    # Fast mid-flight race guard on production proofs/ and reductions/, plus active claims during scratch/ compiles
    if not ignore_race:
        race_targets: list[str] = []
        if prod_area in ("proofs", "reductions"):
            race_targets = [clean_problem_id(abs_file.stem)]
        elif not prod_area and _is_scratch_file(cfg, w, abs_file):
            race_targets = list(
                dict.fromkeys(
                    clean_problem_id(str(lk.get("problem") or ""))
                    for lk in list_active_locks(cfg)
                    if lk.get("solver") == w and lk.get("problem")
                )
            )
            race_targets = [pid for pid in race_targets if pid]

        if race_targets:
            for prob_id in race_targets:
                cached = find_raced_cache(cfg, prob_id)
                if cached:
                    log_event(cfg, w, "raced_mid_flight", problem=prob_id, reason=cached)
                    print("=" * 72)
                    print(f"RACED_MID_FLIGHT (cached): {prob_id} — {cached}!")
                    print("STOP & PIVOT NOW (release claim & pick next target).")
                    print("=" * 72)
                    return 4
            raced, _, _ = check_live_race_status(
                cfg,
                race_targets,
                timeout=4,
                include_desk_taken=True,
                update_cache=True,
            )
            for prob_id in race_targets:
                if prob_id in raced:
                    reason = raced[prob_id]
                    log_event(cfg, w, "raced_mid_flight", problem=prob_id, reason=reason)
                    src_note = f" (active claim {prob_id} while compiling {abs_file.name})" if not prod_area else ""
                    print("=" * 72)
                    print(f"RACED_MID_FLIGHT: {reason}!{src_note}")
                    print("STOP & PIVOT NOW (release claim & pick next target).")
                    print("=" * 72)
                    return 4

    # Auto-build missing FormalConjectures.* imports if `stage` was skipped on a catalog target
    if backend.name == "local":
        fc_rc = ensure_fc_imports_built(cfg, w, fc, [abs_file])
        if fc_rc != 0:
            return fc_rc

    print(f"=== 2. LEAN COMPILE (worker={w}, backend={backend.name}, mode={cfg.aggressiveness}) ===")
    res = backend.compile(
        CompileRequest(
            worker=w,
            file_path=abs_file,
            fc_dir=fc,
            oma_dir=oma,
            max_heartbeats=max_heartbeats,
            timeout_sec=int(cfg.data.get("resources", {}).get("compile_timeout_sec", 600)),
        )
    )
    from .backends import format_lean_diagnostics

    diag_view = format_lean_diagnostics(
        res.output,
        res.exit_code,
        diagnostics=res.diagnostics,
        max_errors=40,
        tail_lines=120,
    )
    print(
        f"EXIT={res.exit_code} ELAPSED={res.elapsed_sec:.2f}s WAIT={res.wait_sec:.2f}s "
        f"DIAGNOSTICS={len(res.diagnostics)} ERRORS={diag_view['error_count']} (backend={res.backend_name})"
    )
    if diag_view["hard_errors"]:
        print("--- ERROR SUMMARY (first 40 errors) ---")
        for d in diag_view["hard_errors"]:
            print(d)
    elif diag_view["diagnostics"]:
        print("--- DIAGNOSTIC SUMMARY (first 40) ---")
        for d in diag_view["diagnostics"]:
            print(d)
    if res.exit_code != 0 and diag_view["tail_lines"]:
        print(f"--- OUTPUT TAIL (last {len(diag_view['tail_lines'])} of {diag_view['total_lines']} lines) ---")
        for line in diag_view["tail_lines"]:
            print(line)
    elif res.exit_code == 0 and res.output:
        # Surface #check / #print / info: output cleanly on exit 0
        lines = res.output.splitlines()
        print("--- INFO OUTPUT (first 60 lines) ---")
        for line in lines[:60]:
            print(line)

    log_event(
        cfg,
        w,
        "compile",
        file=abs_file.name,
        rc=res.exit_code,
        elapsed_sec=res.elapsed_sec,
        wait_sec=res.wait_sec,
        diagnostics=len(res.diagnostics),
        backend=res.backend_name,
    )
    return res.exit_code
