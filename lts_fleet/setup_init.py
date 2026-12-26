"""Interactive single-system `init` wizard and `doctor` preflight checks."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .backend import load_backend
from .config import (
    FleetConfig,
    MAX_WORKERS,
    SERVER_LEASE_CAP,
    atomic_write_text,
    default_worker_names,
    is_valid_github_handle,
    worker_dir_name,
)
from .resources import AGGRESSIVENESS_PROFILES, compute_budget, probe_host

OMA_UPSTREAM_URL = "https://github.com/lefttosolve2/open-math-agents.git"
FC_UPSTREAM_URL = "https://github.com/google-deepmind/formal-conjectures.git"


def _run(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=capture,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _git_win_flags() -> list[str]:
    if sys.platform == "win32":
        return ["-c", "core.longpaths=true", "-c", "core.autocrlf=false"]
    return []


def _configure_git_repo_win(git_bin: str, repo: Path) -> None:
    if sys.platform != "win32":
        return
    _run([git_bin, "-C", str(repo), "config", "core.longpaths", "true"], check=False, capture=True)
    _run([git_bin, "-C", str(repo), "config", "core.autocrlf", "false"], check=False, capture=True)


def _remove_path(p: Path) -> None:
    """Safely remove a file, symlink, Windows junction, or directory."""
    if not os.path.lexists(str(p)):
        return
    try:
        if p.is_symlink() or p.is_file():
            p.unlink(missing_ok=True)
            return
        # On Windows, NTFS junctions are removed via os.rmdir without descending into target
        if sys.platform == "win32":
            try:
                os.rmdir(str(p))
                return
            except OSError:
                pass
        shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass


def _create_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a symlink (or NTFS junction on Windows without Developer Mode), replacing dangling links."""
    if os.path.lexists(str(link_path)):
        if link_path.exists():
            return
        # Dangling symlink or broken Windows NTFS junction — clean up before recreating
        _remove_path(link_path)

    link_path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        # Guard against cmd.exe %VAR% expansion when calling mklink /J
        lp_s = str(link_path)
        tp_s = str(target_path)
        if "%" not in lp_s and "%" not in tp_s:
            res = subprocess.run(
                ["cmd", "/c", "mklink", "/J", lp_s, tp_s],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if res.returncode == 0:
                return
    try:
        os.symlink(str(target_path), str(link_path), target_is_directory=True)
    except OSError as exc:
        raise RuntimeError(
            f"Could not link {link_path} -> {target_path}: {exc}. "
            "On Windows, ensure the workspace is on an NTFS volume (or enable Developer Mode)."
        ) from exc


def _hardlink_or_copy_tree(src: Path, dst: Path) -> None:
    """Create a self-contained directory tree using CoW reflinks / same-FS hardlinks (fallback to copy)."""
    if dst.is_symlink():
        dst.unlink(missing_ok=True)
    if dst.is_dir():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)

    # Try fast CoW reflink or hardlink copy on Linux first
    if sys.platform != "win32" and shutil.which("cp"):
        for flags in (["-a", "--reflink=auto"], ["-al"]):
            res = subprocess.run(
                ["cp", *flags, str(src), str(tmp)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and tmp.is_dir():
                tmp.replace(dst)
                return
            shutil.rmtree(tmp, ignore_errors=True)

    # Pure-Python portable hardlink-with-copy fallback
    def _link_or_copy(s: str, d: str) -> None:
        try:
            os.link(s, d)
        except OSError:
            shutil.copy2(s, d)

    shutil.copytree(src, tmp, symlinks=True, copy_function=_link_or_copy)
    tmp.replace(dst)


def _needs_self_contained_bwrap_checkout(cfg: FleetConfig) -> bool:
    """True on Linux/WSL2 when bubblewrap is installed and oma_sandbox is not explicitly 'off'."""
    if not sys.platform.startswith("linux"):
        return False
    mode = str(cfg.data.get("submission", {}).get("oma_sandbox") or "auto").strip().lower()
    if mode == "off":
        return False
    return bool(shutil.which("bwrap"))


def _read_pinned_fc_commit(oma_root: Path) -> str:
    cat = oma_root / "data" / "catalog.json"
    if not cat.is_file():
        return ""
    try:
        raw = json.loads(cat.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            meta = raw.get("meta")
            if isinstance(meta, dict):
                return str(meta.get("upstreamCommit") or "").strip()
    except Exception:
        pass
    return ""


def _git_rev_parse(git_bin: str, repo: Path, ref: str = "HEAD") -> str:
    if not (repo / ".git").exists():
        return ""
    res = _run([git_bin, "-C", str(repo), "rev-parse", ref], check=False, capture=True)
    return res.stdout.strip() if res.returncode == 0 else ""


def _resolve_bundled_asset_root() -> Path | None:
    """Locate prompts/docs/extras either in repo root (editable/source) or installed share/ dir."""
    pkg_parent = Path(__file__).resolve().parent.parent
    if (pkg_parent / "prompts" / "SOLVER_PROMPT.md").is_file():
        return pkg_parent
    share_dir = Path(sys.prefix) / "share" / "lefttosolve-fleet"
    if (share_dir / "prompts" / "SOLVER_PROMPT.md").is_file():
        return share_dir
    return None


def _materialize_workspace_assets(cfg: FleetConfig) -> None:
    """Ensure prompts/ and docs/ exist in external workspace directories for non-editable installs."""
    src_root = _resolve_bundled_asset_root()
    if src_root is None or src_root.resolve() == cfg.paths.root.resolve():
        return
    for folder in ("prompts", "docs"):
        sdir = src_root / folder
        ddir = cfg.paths.root / folder
        if not sdir.is_dir():
            continue
        ddir.mkdir(parents=True, exist_ok=True)
        for src_file in sdir.iterdir():
            if not src_file.is_file():
                continue
            dst_file = ddir / src_file.name
            if not dst_file.exists():
                try:
                    shutil.copy2(src_file, dst_file)
                except OSError:
                    pass


def generate_ready_prompts(cfg: FleetConfig, *, out_dir: str | Path | None = None) -> dict[str, Any]:
    """Generate ready-to-paste per-worker solver prompts and the required Overseer prompt."""
    local_prompts = cfg.paths.root / "prompts"
    bundled_root = _resolve_bundled_asset_root()
    bundled_prompts = (bundled_root / "prompts") if bundled_root is not None else None

    def _load_template(name: str) -> str:
        for base in (local_prompts, bundled_prompts):
            if base is not None:
                cand = base / name
                if cand.is_file():
                    return cand.read_text(encoding="utf-8", errors="replace")
        raise FileNotFoundError(
            f"Prompt template '{name}' not found under {local_prompts} or installed package assets."
        )

    solver_tpl = _load_template("SOLVER_PROMPT.md")
    overseer_tpl = _load_template("OVERSEER_PROMPT.md")

    target_dir = Path(out_dir).expanduser().resolve() if out_dir else cfg.paths.ready_prompts_dir
    target_dir.mkdir(parents=True, exist_ok=True)

    workers = list(cfg.worker_names)
    lease_note = (
        f"\n> **Fleet note ({len(workers)} configured workers):** LeftToSolve.com caps active server desk "
        f"leases at {SERVER_LEASE_CAP} per GitHub handle. If `--lease` reports lease-cap contention, "
        "proceed lease-free — your local `lts-fleet claim` lock and live race checks still protect your work "
        "and `/api/submit` awards full realized points.\n"
        if len(workers) > SERVER_LEASE_CAP
        else ""
    )

    solver_files: list[str] = []
    expected_names: set[str] = set()
    for w in workers:
        rendered = solver_tpl.replace(
            " (replace `<WORKER_ID>` with your assigned letter, e.g. `a`, `b`, `c`, `d`)",
            "",
        )
        rendered = rendered.replace("<WORKER_ID>", w)
        header = (
            f"<!-- Generated by `lts-fleet prompts` for worker `{w}` -->\n"
            f"> **Ready-to-paste prompt for Solver `{w}`** | Workspace: `{cfg.paths.root}` | "
            f"Mode: `{cfg.aggressiveness}` | Fleet: `{len(workers)}` worker(s)"
            f"{lease_note}\n"
        )
        # Insert generated metadata right after the top H1 heading when present
        if rendered.startswith("# "):
            first_nl = rendered.find("\n")
            if first_nl != -1:
                rendered = rendered[: first_nl + 1] + "\n" + header + rendered[first_nl + 1 :].lstrip("\n")
            else:
                rendered = rendered + "\n\n" + header
        else:
            rendered = header + "\n" + rendered

        fname = f"solver-{w}.md"
        expected_names.add(fname)
        dst = target_dir / fname
        atomic_write_text(dst, rendered)
        solver_files.append(str(dst))

    overseer_header = (
        "<!-- Generated by `lts-fleet prompts` for the required Built-In Active Overseer -->\n"
        f"> **Ready-to-paste prompt for the Built-In Active Overseer (Core Pillar)** | "
        f"Workspace: `{cfg.paths.root}` | Workers (`{len(workers)}`): `{', '.join(workers)}` | "
        f"Submitters: `{', '.join(cfg.submitter_names)}` | Mode: `{cfg.aggressiveness}`\n\n"
    )
    if overseer_tpl.startswith("# "):
        first_nl = overseer_tpl.find("\n")
        if first_nl != -1:
            overseer_rendered = (
                overseer_tpl[: first_nl + 1]
                + "\n"
                + overseer_header
                + overseer_tpl[first_nl + 1 :].lstrip("\n")
            )
        else:
            overseer_rendered = overseer_tpl + "\n\n" + overseer_header
    else:
        overseer_rendered = overseer_header + overseer_tpl

    overseer_dst = target_dir / "overseer.md"
    atomic_write_text(overseer_dst, overseer_rendered)

    # Prune stale solver-*.md files if worker count was reduced (never touch symlinks or non-solver files)
    pruned_stale: list[str] = []
    for existing in sorted(target_dir.glob("solver-*.md")):
        if existing.name in expected_names or existing.is_symlink() or not existing.is_file():
            continue
        try:
            existing.unlink()
            pruned_stale.append(existing.name)
        except OSError:
            pass

    return {
        "out_dir": str(target_dir),
        "worker_count": len(workers),
        "workers": workers,
        "solver_files": solver_files,
        "overseer_file": str(overseer_dst),
        "pruned_stale": pruned_stale,
    }


def _sync_fc_to_pinned_commit(git_bin: str, fc_root: Path, want_commit: str) -> bool:
    if not want_commit:
        return True
    have = _git_rev_parse(git_bin, fc_root, "HEAD")
    if have == want_commit:
        return True
    print(f"[pin] Aligning formal-conjectures to catalog upstreamCommit {want_commit[:12]}...")
    r_fetch = _run(
        [git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "--depth", "1", "origin", want_commit],
        check=False,
        capture=True,
    )
    if r_fetch.returncode != 0:
        _run([git_bin, *_git_win_flags(), "-C", str(fc_root), "fetch", "origin"], check=False, capture=True)
    r_co = _run([git_bin, *_git_win_flags(), "-C", str(fc_root), "checkout", "--detach", want_commit], check=False, capture=True)
    return r_co.returncode == 0 and _git_rev_parse(git_bin, fc_root, "HEAD") == want_commit


def _ensure_oma_remotes_and_upstream(git_bin: str, oma_root: Path, github_handle: str, gh_bin: str | None) -> None:
    """Configure `origin` -> user's writable fork (when handle valid) and `upstream` -> official repo."""
    # Ensure `upstream` points to official repo
    r_up = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "upstream"], check=False, capture=True)
    if r_up.returncode != 0:
        _run([git_bin, "-C", str(oma_root), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True)
    elif r_up.stdout.strip() != OMA_UPSTREAM_URL:
        _run([git_bin, "-C", str(oma_root), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True)

    # Point `origin` at user's fork if handle is valid and distinct from upstream org
    if is_valid_github_handle(github_handle) and github_handle.lower() != "lefttosolve2":
        fork_url = f"https://github.com/{github_handle}/open-math-agents.git"
        cur_origin = _run([git_bin, "-C", str(oma_root), "remote", "get-url", "origin"], check=False, capture=True).stdout.strip()
        if "lefttosolve2/open-math-agents" in cur_origin.lower() or not cur_origin:
            if gh_bin:
                # Create fork lazily if it doesn't exist yet
                chk = _run([gh_bin, "repo", "view", f"{github_handle}/open-math-agents"], check=False, capture=True)
                if chk.returncode != 0:
                    print(f"[fork] Creating fork {github_handle}/open-math-agents via gh...")
                    _run(
                        [gh_bin, "repo", "fork", "lefttosolve2/open-math-agents", "--clone=false", "--remote=false"],
                        check=False,
                        capture=True,
                    )
            _run([git_bin, "-C", str(oma_root), "remote", "set-url", "origin", fork_url], check=False, capture=True)

    # Non-shallow blobless fetch of upstream/main so git merge-base works without transferring proof blobs
    r_fetch = _run(
        [
            git_bin,
            *_git_win_flags(),
            "-C",
            str(oma_root),
            "fetch",
            "--filter=blob:none",
            "--no-tags",
            "upstream",
            "+refs/heads/main:refs/remotes/upstream/main",
        ],
        check=False,
        capture=True,
    )
    if r_fetch.returncode != 0:
        print(f"[warn] Could not fetch upstream/main: {(r_fetch.stderr or r_fetch.stdout).strip()[:200]}", file=sys.stderr)


def run_doctor(cfg: FleetConfig) -> int:
    """Preflight diagnostic verifying OS resources, toolchain, backend plugin, clones, worktrees, and submission config."""
    snap = probe_host()
    budget = compute_budget(cfg.aggressiveness, host=snap, overrides=cfg.data.get("resources"))
    errors = 0
    warns = 0

    def ok(msg: str) -> None:
        print(f"  [OK]   {msg}")

    def warn(msg: str) -> None:
        nonlocal warns
        warns += 1
        print(f"  [WARN] {msg}")

    def err(msg: str) -> None:
        nonlocal errors
        errors += 1
        print(f"  [ERR]  {msg}")

    print("=== LeftToSolve Fleet Doctor ===")
    print(
        f"Host: {snap.platform} | {snap.logical_cpus} logical CPUs | "
        f"RAM {snap.avail_ram_gb:.1f} / {snap.total_ram_gb:.1f} GiB free ({snap.ram_used_pct}% used)"
    )
    print(
        f"Aggressiveness: '{budget.aggressiveness}' -> max_concurrent_compiles={budget.max_concurrent_compiles}, "
        f"lean -j {budget.lean_threads} -M {budget.lean_memory_mb}, ram_reserve={budget.ram_reserve_gb} GiB, "
        f"recommended_workers={budget.recommended_workers}, submitters={cfg.submitter_count}"
    )

    if cfg.load_error:
        err(cfg.load_error)

    # 0. Backend plugin validation
    is_local_backend = True
    try:
        be = load_backend(cfg)
        is_local_backend = be.name == "local"
        ok(f"Compute backend: {be.name}")
    except Exception as exc:
        err(f"Configured backend.provider failed to load: {exc}")

    # 1. Python
    if sys.version_info >= (3, 10):
        ok(f"Python {sys.version.split()[0]} ({sys.executable})")
        if sys.platform == "win32" and "windowsapps" in sys.executable.lower():
            warn(
                "Python executable is inside WindowsApps (MSIX alias) — cancelled subprocesses can orphan. "
                "Prefer a non-MSIX Python (e.g., `uv python install 3.12`) and run `extras/windows/local_orphan_guard.ps1`."
            )
    else:
        err(f"Python >= 3.10 required (found {sys.version.split()[0]})")

    # 2. Core binaries
    git_bin = cfg.tool_bin("git_bin", ("git",))
    if git_bin:
        ok(f"git: {git_bin}")
        u_name = _run([git_bin, "config", "user.name"], check=False, capture=True).stdout.strip()
        u_email = _run([git_bin, "config", "user.email"], check=False, capture=True).stdout.strip()
        if u_name and u_email:
            ok(f"git identity configured: {u_name} <{u_email}>")
        else:
            warn("git user.name or user.email is unset (needed by upstream oma.sh PR fallback commits)")
    else:
        err("git not found in PATH")

    gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
    if gh_bin:
        res = subprocess.run(
            [gh_bin, "auth", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if res.returncode == 0:
            ok(f"gh authenticated: {gh_bin}")
        else:
            err(f"gh found ({gh_bin}) but not logged in — run `gh auth login` (required by tools/oma.sh in both site and pr modes)")
    else:
        err("gh CLI not found — install GitHub CLI and run `gh auth login` (required by tools/oma.sh in both site and pr modes)")

    curl_bin = cfg.tool_bin("curl_bin", ("curl.exe", "curl"))
    if curl_bin:
        ok(f"curl: {curl_bin}")
    else:
        warn("curl not found; falling back to Python urllib (may hit Cloudflare challenges on lefttosolve.com)")

    bash_bin = cfg.resolve_bash()
    if bash_bin:
        ok(f"bash: {bash_bin}")
        # Verify python3 >= 3.10 and GNU timeout inside bash using the exact runtime oma.sh env
        oma_env = cfg.resolve_oma_env(cfg.paths.fc_root, bash_bin=bash_bin)
        probe_cmd = "python3 -c 'import sys; assert sys.version_info >= (3, 10)' && command -v timeout >/dev/null"
        p_res = subprocess.run(
            [bash_bin, "-c", probe_cmd],
            env=oma_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if p_res.returncode == 0:
            ok("bash runtime has python3 >= 3.10 and timeout (required by oma.sh/check.sh)")
        else:
            hint = (
                "Install Homebrew coreutils (`brew install coreutils` for gtimeout)"
                if sys.platform == "darwin"
                else "Ensure python3 >= 3.10 and GNU timeout are available in bash PATH"
            )
            err(f"bash runtime missing working python3 >= 3.10 or timeout ({hint})")
    else:
        err("bash not found (required by upstream tools/oma.sh). On Windows, install Git for Windows.")

    env = cfg.resolve_elan_env()
    lake_bin = cfg.resolve_lake(env)
    if lake_bin:
        ok(f"lake/elan: {lake_bin}")
    elif is_local_backend:
        err("lake not found — install Lean 4 via elan (https://elan.lean-lang.org)")
    else:
        warn("local lake not found (okay if remote compile backend handles all compilation)")

    # 3. Config & workspace
    if cfg.config_path.is_file():
        ok(f"Config loaded: {cfg.config_path}")
    else:
        warn(f"Config not created yet ({cfg.config_path}) — run `lts-fleet init`")

    if is_valid_github_handle(cfg.github_handle):
        ok(f"GitHub handle: @{cfg.github_handle}")
    else:
        warn("github_handle is unset or invalid in fleet.config.json")

    sub_mode = str(cfg.data.get("submission", {}).get("mode", "site")).strip().lower()
    want_fc = ""
    if (cfg.paths.oma_root / ".git").exists() and (cfg.paths.oma_root / "tools" / "oma.sh").is_file():
        ok(f"open-math-agents clone present: {cfg.paths.oma_root}")
        want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
        if git_bin:
            up_sha = _git_rev_parse(git_bin, cfg.paths.oma_root, "refs/remotes/upstream/main")
            if up_sha:
                ok(f"upstream/main ref present ({up_sha[:12]})")
            else:
                err("open-math-agents missing refs/remotes/upstream/main — re-run `lts-fleet init`")

            orig_url = _run([git_bin, "-C", str(cfg.paths.oma_root), "remote", "get-url", "origin"], check=False, capture=True).stdout.strip()
            if "lefttosolve2/open-math-agents" in orig_url.lower():
                msg = (
                    f"open-math-agents origin points to read-only upstream ({orig_url}). "
                    "Point origin to your writable fork https://github.com/<handle>/open-math-agents.git"
                )
                if sub_mode == "pr":
                    err(msg)
                else:
                    warn(msg + " (required for PR fallback and --allow-shorter)")
            elif orig_url:
                ok(f"open-math-agents origin fork: {orig_url}")

            shallow = _run([git_bin, "-C", str(cfg.paths.oma_root), "rev-parse", "--is-shallow-repository"], check=False, capture=True).stdout.strip()
            if shallow == "true":
                warn("open-math-agents is a shallow clone (`--depth 1`); unshallow with `git fetch --unshallow` for merge-base support")

            # Check for stale git ref locks
            git_dir = cfg.paths.oma_root / ".git"
            if git_dir.is_dir():
                stale_locks = list(git_dir.glob("refs/remotes/upstream/*.lock")) + list(git_dir.glob("refs/oma/**/*.lock"))
                if stale_locks:
                    warn(f"Stale git ref lockfile(s) detected: {[p.name for p in stale_locks[:5]]}")
    else:
        warn(f"open-math-agents not cloned/complete at {cfg.paths.oma_root} (run `lts-fleet init`)")

    if (cfg.paths.fc_root / ".git").exists():
        ok(f"formal-conjectures clone present: {cfg.paths.fc_root}")
        if git_bin and want_fc:
            have_fc = _git_rev_parse(git_bin, cfg.paths.fc_root, "HEAD")
            if have_fc == want_fc:
                ok(f"formal-conjectures pinned to catalog upstreamCommit ({want_fc[:12]})")
            else:
                err(
                    f"formal-conjectures HEAD is {have_fc[:12] or 'unknown'}, expected catalog upstreamCommit {want_fc[:12]} — re-run `lts-fleet init`"
                )
        if (cfg.paths.fc_root / ".lake" / "packages" / "mathlib").is_dir():
            ok("Shared Mathlib .lake/packages cache present")
        elif is_local_backend:
            err("Shared Mathlib cache missing at formal-conjectures/.lake/packages/mathlib — run `lake exe cache get` or `lts-fleet init`")
    else:
        warn(f"formal-conjectures not cloned yet at {cfg.paths.fc_root} (run `lts-fleet init`)")

    # Worker worktree checks
    good_workers: list[str] = []
    bad_workers: list[str] = []
    for w in cfg.worker_names:
        w_oma = cfg.paths.worker_oma(w)
        w_fc = cfg.paths.worker_fc(w)
        oma_ok = (w_oma / ".git").exists() and (w_oma / "tools" / "oma.sh").is_file()
        fc_ok = (not is_local_backend) or ((w_fc / ".git").exists() and (w_fc / ".lake" / "packages" / "mathlib").is_dir())
        if oma_ok and fc_ok:
            good_workers.append(w)
            if git_bin and want_fc and (w_fc / ".git").exists():
                wh = _git_rev_parse(git_bin, w_fc, "HEAD")
                if wh and wh != want_fc:
                    err(f"worker-{w} formal-conjectures at {wh[:12]}, expected {want_fc[:12]}")
        else:
            bad_workers.append(w)
    if good_workers and not bad_workers:
        ok(f"All {len(good_workers)}/{len(cfg.worker_names)} worker worktrees ready: {', '.join(good_workers)}")
    elif good_workers:
        warn(f"Partial worker provisioning ({len(good_workers)}/{len(cfg.worker_names)} ready; missing/incomplete: {', '.join(bad_workers)})")
    else:
        warn("No worker worktrees provisioned yet (run `lts-fleet init`)")

    # Submitter checkout checks (all 1..submitter_count)
    bwrap_needed = _needs_self_contained_bwrap_checkout(cfg)
    for sname in cfg.submitter_names:
        s_oma = cfg.paths.submitter_oma(sname)
        s_fc = cfg.paths.submitter_fc(sname)
        if (s_oma / ".git").exists() and (s_oma / "tools" / "oma.sh").is_file() and (s_fc / ".git").exists():
            ok(f"Submitter '{sname}' checkout ready: {s_oma}")
            if git_bin and want_fc:
                sh = _git_rev_parse(git_bin, s_fc, "HEAD")
                if sh and sh != want_fc:
                    err(f"submitter '{sname}' formal-conjectures at {sh[:12]}, expected {want_fc[:12]}")
            if not (s_fc / ".lake" / "packages" / "mathlib").is_dir():
                err(f"submitter '{sname}' missing .lake/packages/mathlib — re-run `lts-fleet init`")
            if bwrap_needed:
                # Verify self-contained layout for bwrap --tmpfs "$HOME"
                if (s_oma / ".git").is_file() or (s_fc / ".git").is_file() or (s_fc / ".lake" / "packages").is_symlink():
                    err(
                        f"Linux bwrap is enabled, but submitter '{sname}' uses worktree/symlink indirection "
                        "that bwrap --tmpfs $HOME hides. Re-run `lts-fleet init` to convert to a self-contained hardlinked checkout."
                    )
                else:
                    ok(f"Submitter '{sname}' is self-contained for Linux bwrap sandbox")
        else:
            warn(f"Submitter '{sname}' checkout not provisioned yet (run `lts-fleet init`)")

    if len(cfg.worker_names) > SERVER_LEASE_CAP:
        ok(
            f"Configured {len(cfg.worker_names)} workers (>{SERVER_LEASE_CAP}): extra workers beyond "
            f"LeftToSolve's {SERVER_LEASE_CAP}-lease cap operate cleanly lease-free via local claims and live race checks"
        )

    # SSH key & ssh-keygen checks for site/shadow modes
    if sub_mode in ("site", "shadow"):
        ssh_key = cfg.resolve_ssh_key_path()
        if ssh_key and ssh_key.is_file():
            ok(f"OMA_SUBMIT={sub_mode} SSH key present: {ssh_key}")
        else:
            warn(f"submission.mode='{sub_mode}' enabled, but submission.ssh_key_path is unset or missing")
        skg = cfg.resolve_ssh_keygen()
        if skg:
            ok(f"ssh-keygen: {skg}")
        else:
            err(f"ssh-keygen not found (required by oma.sh for OMA_SUBMIT={sub_mode} signing)")

    print(f"\nDoctor summary: {errors} error(s), {warns} warning(s).")
    return 1 if errors > 0 else 0


def _configure_sparse_oma(git_bin: str, repo: Path, *, include_content_dirs: bool) -> None:
    dirs = ["tools", "data"]
    if include_content_dirs:
        dirs.extend(["statements", "reductions"])
    _run([git_bin, *_git_win_flags(), "-C", str(repo), "sparse-checkout", "set", "--cone", *dirs], check=False, capture=True)


def _provision_worktree(
    cfg: FleetConfig,
    name: str,
    git_bin: str,
    fc_packages_target: Path | None,
    *,
    is_submitter: bool = False,
    want_fc_commit: str = "",
) -> None:
    base = cfg.paths.workers_dir / name
    w_oma = base / "open-math-agents"
    w_fc = base / "formal-conjectures"
    w_scratch = base / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    w_scratch.mkdir(parents=True, exist_ok=True)

    self_contained = is_submitter and _needs_self_contained_bwrap_checkout(cfg)

    # 1. open-math-agents checkout (self-contained local clone for Linux bwrap submitters; worktree otherwise)
    if self_contained and (w_oma / ".git").is_file():
        # Convert legacy worktree to self-contained local clone for bwrap
        shutil.rmtree(w_oma, ignore_errors=True)
        _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True)

    if not ((w_oma / ".git").exists() and (w_oma / "tools" / "oma.sh").is_file()):
        if w_oma.exists():
            shutil.rmtree(w_oma, ignore_errors=True)
        _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "prune"], check=False, capture=True)
        if self_contained:
            print(f"  [clone-bwrap] Creating self-contained {w_oma}...")
            _run(
                [
                    git_bin,
                    *_git_win_flags(),
                    "clone",
                    "--local",
                    "--sparse",
                    str(cfg.paths.oma_root),
                    str(w_oma),
                ]
            )
            # Copy configured origin and upstream URLs from root clone
            orig_u = _run([git_bin, "-C", str(cfg.paths.oma_root), "remote", "get-url", "origin"], check=False, capture=True).stdout.strip()
            if orig_u:
                _run([git_bin, "-C", str(w_oma), "remote", "set-url", "origin", orig_u], check=False, capture=True)
            _run([git_bin, "-C", str(w_oma), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False, capture=True)
            _run([git_bin, "-C", str(w_oma), "remote", "set-url", "upstream", OMA_UPSTREAM_URL], check=False, capture=True)
            _configure_sparse_oma(git_bin, w_oma, include_content_dirs=False)
        else:
            print(f"  [worktree] Creating {w_oma}...")
            _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.oma_root), "worktree", "add", "--detach", str(w_oma), "HEAD"])
            _configure_sparse_oma(git_bin, w_oma, include_content_dirs=False)
        _configure_git_repo_win(git_bin, w_oma)

    # 2. formal-conjectures checkout at pinned upstreamCommit
    if (cfg.paths.fc_root / ".git").exists():
        if self_contained and (w_fc / ".git").is_file():
            shutil.rmtree(w_fc, ignore_errors=True)
            _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True)

        if not (w_fc / ".git").exists():
            if w_fc.exists():
                shutil.rmtree(w_fc, ignore_errors=True)
            _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "prune"], check=False, capture=True)
            target_ref = want_fc_commit or "HEAD"
            if self_contained:
                print(f"  [clone-bwrap] Creating self-contained {w_fc}...")
                _run([git_bin, *_git_win_flags(), "clone", "--local", str(cfg.paths.fc_root), str(w_fc)])
                if want_fc_commit:
                    _run([git_bin, *_git_win_flags(), "-C", str(w_fc), "checkout", "--detach", want_fc_commit], check=False, capture=True)
            else:
                print(f"  [worktree] Creating {w_fc}...")
                _run([git_bin, *_git_win_flags(), "-C", str(cfg.paths.fc_root), "worktree", "add", "--detach", str(w_fc), target_ref])
            _configure_git_repo_win(git_bin, w_fc)
        elif want_fc_commit:
            cur_h = _git_rev_parse(git_bin, w_fc, "HEAD")
            if cur_h != want_fc_commit:
                _run([git_bin, *_git_win_flags(), "-C", str(w_fc), "checkout", "--detach", want_fc_commit], check=False, capture=True)

    if w_fc.is_dir():
        (w_fc / "OMAStatements").mkdir(parents=True, exist_ok=True)
        (w_fc / "OMAReductions").mkdir(parents=True, exist_ok=True)
        if fc_packages_target and fc_packages_target.is_dir():
            dst_pkgs = w_fc / ".lake" / "packages"
            if self_contained:
                _hardlink_or_copy_tree(fc_packages_target, dst_pkgs)
            else:
                _create_dir_link(dst_pkgs, fc_packages_target)


def _write_submit_env(cfg: FleetConfig) -> None:
    """Write optional manual-shell `submit.env` helper (lts-fleet itself reads fleet.config.json)."""
    sub = cfg.data.get("submission", {})
    mode = str(sub.get("mode", "site"))
    ssh_key = cfg.resolve_ssh_key_path()
    lines = [
        "# Optional manual shell helper auto-generated by `lts-fleet init` (gitignored — do not commit).",
        "# Note: `lts-fleet` commands read `fleet.config.json` directly.",
        f"export OMA_SUBMIT={shlex.quote(mode)}",
    ]
    if ssh_key is not None:
        key_str = ssh_key.as_posix() if sys.platform == "win32" else str(ssh_key)
        lines.append(f"export OMA_SSH_KEY={shlex.quote(key_str)}")
    atomic_write_text(cfg.paths.submit_env, "\n".join(lines) + "\n")


def _atomic_clone(git_bin: str, args: list[str], dst: Path) -> None:
    """Clone into a sibling .tmp directory and atomically move into place so interrupted clones never poison init."""
    tmp = dst.parent / f".{dst.name}.clone.{os.getpid()}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        _run([git_bin, *_git_win_flags(), "clone", *args, str(tmp)])
        _configure_git_repo_win(git_bin, tmp)
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        tmp.replace(dst)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def run_init(
    cfg: FleetConfig,
    *,
    handle: str = "",
    aggressiveness: str = "",
    workers: int = 0,
    submitters: int = 0,
    non_interactive: bool = False,
    skip_clone: bool = False,
    skip_cache: bool = False,
    generate_ssh_key: bool = False,
) -> int:
    """Initialize a complete single-system LeftToSolve multi-agent workspace idempotently."""
    snap = probe_host()
    print("=== LeftToSolve Fleet Setup Wizard (Single-System Edition) ===")
    print(
        f"Detected host: {snap.platform} | {snap.logical_cpus} logical CPUs | "
        f"{snap.total_ram_gb:.1f} GiB RAM ({snap.avail_ram_gb:.1f} GiB available)\n"
    )
    print("Aggressiveness presets calibrated for this machine:")
    for mode_name in ("quiet", "balanced", "max"):
        b = compute_budget(mode_name, host=snap)
        print(
            f"  - {mode_name:8s}: up to {b.max_concurrent_compiles} concurrent Lean compiles "
            f"(-j {b.lean_threads} -M {b.lean_memory_mb}), reserve {b.ram_reserve_gb} GiB RAM, "
            f"recommended {b.recommended_workers} solver(s) | {AGGRESSIVENESS_PROFILES[mode_name]['description']}"
        )
    print()

    def ask(prompt: str, default: str) -> str:
        if non_interactive:
            return default
        raw = input(f"{prompt} [{default}]: ").strip()
        return raw if raw else default

    gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))

    # 1. Gather choices
    gh_default = handle.strip() if is_valid_github_handle(handle) else cfg.github_handle
    if not is_valid_github_handle(gh_default) and gh_bin:
        try:
            out = subprocess.check_output(
                [gh_bin, "api", "user", "-q", ".login"],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            ).strip()
            if is_valid_github_handle(out):
                gh_default = out
        except Exception:
            pass

    if non_interactive and not is_valid_github_handle(gh_default):
        print(
            "ERROR: Could not resolve a valid GitHub handle in --non-interactive mode. "
            "Pass --handle <your-github-handle> or run `gh auth login` first.",
            file=sys.stderr,
        )
        return 2

    gh_handle = ask("GitHub handle (used on lefttosolve.com)", gh_default or "")
    if not is_valid_github_handle(gh_handle):
        print(f"ERROR: Invalid GitHub handle '{gh_handle}'.", file=sys.stderr)
        return 2

    agg_default = aggressiveness or cfg.aggressiveness or "balanced"
    agg = ask("Aggressiveness profile (quiet / balanced / max)", agg_default).lower()
    if agg not in AGGRESSIVENESS_PROFILES:
        agg = "balanced"

    budget = compute_budget(agg, host=snap)
    saved_w = int(cfg.data.get("worker_count") or 0) if cfg.config_path.is_file() else 0
    saved_s = cfg.submitter_count if cfg.config_path.is_file() else 0
    default_w = workers or saved_w or budget.recommended_workers
    default_s = submitters or saved_s or budget.recommended_submitters

    try:
        w_count = max(
            1,
            min(
                MAX_WORKERS,
                int(ask(f"Number of parallel solver worktrees (1-{MAX_WORKERS}; >{SERVER_LEASE_CAP} runs extra workers lease-free)", str(default_w))),
            ),
        )
        s_count = max(1, min(4, int(ask("Number of background submitters (1-4)", str(default_s)))))
    except ValueError as exc:
        print(f"ERROR: Worker and submitter counts must be integers ({exc}).", file=sys.stderr)
        return 2

    if w_count > SERVER_LEASE_CAP:
        print(
            f"[info] Configured {w_count} workers (>{SERVER_LEASE_CAP}): LeftToSolve.com caps active server desk "
            f"leases at {SERVER_LEASE_CAP} per GitHub handle. Workers beyond {SERVER_LEASE_CAP} solve and submit "
            "cleanly lease-free using local atomic claim locks and live race checks."
        )
    if w_count > max(SERVER_LEASE_CAP, budget.recommended_workers * 2):
        print(
            f"[warn] {w_count} workers is more than 2x the hardware recommendation ({budget.recommended_workers}) "
            f"for {snap.total_ram_gb:.1f} GiB RAM in '{agg}' mode — compile queues may grow during heavy bursts.",
            file=sys.stderr,
        )

    ssh_key_path = str(cfg.data.get("submission", {}).get("ssh_key_path") or "").strip()
    pub_key_reminder = ""
    if not ssh_key_path:
        default_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"
        want_key = generate_ssh_key or (
            not non_interactive
            and ask(f"Generate/use SSH key for fast OMA_SUBMIT=site at {default_key}? (y/n)", "y").lower().startswith("y")
        )
        if want_key:
            if default_key.is_file():
                ssh_key_path = str(default_key)
                pub = default_key.with_suffix(".pub")
                if pub.is_file():
                    pub_key_reminder = pub.read_text(encoding="utf-8", errors="replace").strip()
            else:
                skg = cfg.resolve_ssh_keygen()
                if not skg:
                    print(
                        "[warn] ssh-keygen not found — skipping SSH key generation. "
                        "Install OpenSSH or Git for Windows and re-run `lts-fleet init --generate-ssh-key`.",
                        file=sys.stderr,
                    )
                else:
                    default_key.parent.mkdir(parents=True, exist_ok=True)
                    kres = _run(
                        [skg, "-t", "ed25519", "-N", "", "-C", f"{gh_handle}-lefttosolve-submit", "-f", str(default_key)],
                        check=False,
                        capture=True,
                    )
                    if kres.returncode == 0 and default_key.is_file():
                        ssh_key_path = str(default_key)
                        pub = default_key.with_suffix(".pub")
                        if pub.is_file():
                            pub_key_reminder = pub.read_text(encoding="utf-8", errors="replace").strip()
                    else:
                        print(f"[warn] ssh-keygen failed (rc={kres.returncode}): {(kres.stderr or kres.stdout).strip()[:200]}", file=sys.stderr)

    # 2. Save fleet.config.json & create runtime directories
    cfg.data["github_handle"] = gh_handle
    cfg.data["aggressiveness"] = agg
    cfg.data["worker_count"] = w_count
    cfg.data["worker_names"] = default_worker_names(w_count)
    cfg.data["submitter_count"] = s_count
    cfg.data["submission"]["ssh_key_path"] = ssh_key_path
    cfg.save()
    cfg.paths.ensure_runtime_dirs()
    _write_submit_env(cfg)
    _materialize_workspace_assets(cfg)
    try:
        pr = generate_ready_prompts(cfg)
        print(
            f"[ok] Generated {len(pr['solver_files'])} solver prompt(s) + overseer.md in {pr['out_dir']}"
        )
    except FileNotFoundError as exc:
        print(f"[warn] Could not generate ready prompts: {exc}", file=sys.stderr)

    if not cfg.paths.skip_file.exists():
        atomic_write_text(cfg.paths.skip_file, "")

    print(f"[ok] Saved configuration to {cfg.config_path}")

    if skip_clone:
        print("[skip] Skipped cloning repositories (--skip-clone).")
        return 0

    git_bin = cfg.tool_bin("git_bin", ("git",))
    if not git_bin:
        print("ERROR: git is required to clone repositories.", file=sys.stderr)
        return 1

    # 3. Clone open-math-agents (non-shallow blobless sparse clone — preserves full history for merge-base!)
    if not ((cfg.paths.oma_root / ".git").exists() and (cfg.paths.oma_root / "tools" / "oma.sh").is_file()):
        print(f"[clone] Cloning {OMA_UPSTREAM_URL} (blobless sparse clone)...")
        _atomic_clone(git_bin, ["--filter=blob:none", "--sparse", OMA_UPSTREAM_URL], cfg.paths.oma_root)
    _configure_sparse_oma(git_bin, cfg.paths.oma_root, include_content_dirs=True)
    _ensure_oma_remotes_and_upstream(git_bin, cfg.paths.oma_root, gh_handle, gh_bin)

    # 4. Clone formal-conjectures once, pin strictly to catalog.json["meta"]["upstreamCommit"], & warm Mathlib cache
    want_fc = _read_pinned_fc_commit(cfg.paths.oma_root)
    if not (cfg.paths.fc_root / ".git").exists():
        print(f"[clone] Cloning {FC_UPSTREAM_URL} (blobless)...")
        _atomic_clone(git_bin, ["--filter=blob:none", FC_UPSTREAM_URL], cfg.paths.fc_root)
    if want_fc:
        if not _sync_fc_to_pinned_commit(git_bin, cfg.paths.fc_root, want_fc):
            print(f"ERROR: Failed to align formal-conjectures to pinned upstreamCommit {want_fc}.", file=sys.stderr)
            return 1

    env = cfg.resolve_elan_env()
    lake_bin = cfg.resolve_lake(env)
    if not skip_cache:
        if lake_bin:
            print("[cache] Warming shared Mathlib olean cache via `lake exe cache get` (one-time)...")
            cres = _run([lake_bin, "exe", "cache", "get"], cwd=cfg.paths.fc_root, env=env, check=False)
            if cres.returncode != 0:
                print(
                    f"[warn] `lake exe cache get` exited {cres.returncode}. "
                    "Verify elan/Lean setup and re-run `lts-fleet init` before starting workers.",
                    file=sys.stderr,
                )
        else:
            print(
                "[warn] `lake` not found — Mathlib cache was not warmed yet. "
                "Install Lean 4 via elan and re-run `lts-fleet init`.",
                file=sys.stderr,
            )

    # 5. Provision isolated worker & submitter checkouts
    fc_pkgs = cfg.paths.fc_root / ".lake" / "packages"
    fc_pkgs_arg = fc_pkgs if fc_pkgs.is_dir() else None
    for w in cfg.worker_names:
        _provision_worktree(cfg, worker_dir_name(w), git_bin, fc_pkgs_arg, is_submitter=False, want_fc_commit=want_fc)
    for sub_name in cfg.submitter_names:
        _provision_worktree(cfg, sub_name, git_bin, fc_pkgs_arg, is_submitter=True, want_fc_commit=want_fc)

    print("\n=== Initialization Complete ===")
    if pub_key_reminder:
        print("\nIMPORTANT — Add this SSH Authentication Key at https://github.com/settings/ssh/new for OMA_SUBMIT=site:")
        print(f"  {pub_key_reminder}\n")
    print("Next steps:")
    print("  1. Verify everything with:   lts-fleet doctor")
    print("  2. Start background daemons: lts-fleet up --detach   (stop anytime with `lts-fleet down`)")
    print("  3. Launch solver agents using ready prompts in prompts/ready/solver-<id>.md (" + ", ".join(cfg.worker_names) + ")")
    print("  4. Launch the Built-In Active Overseer session using prompts/ready/overseer.md (core pillar, 15-20m cadence)")
    return 0
