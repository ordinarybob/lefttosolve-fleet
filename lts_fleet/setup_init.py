"""Interactive single-system `init` wizard and `doctor` preflight checks."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import FleetConfig, default_worker_names, worker_dir_name
from .resources import AGGRESSIVENESS_PROFILES, compute_budget, probe_host

OMA_UPSTREAM_URL = "https://github.com/lefttosolve2/open-math-agents.git"
FC_UPSTREAM_URL = "https://github.com/google-deepmind/formal-conjectures.git"


def _run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _create_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a symlink (or NTFS junction on Windows without requiring Developer Mode)."""
    if link_path.exists() or link_path.is_symlink():
        return
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return
    os.symlink(str(target_path), str(link_path), target_is_directory=True)


def run_doctor(cfg: FleetConfig) -> int:
    """Preflight diagnostic verifying OS resources, toolchain, clones, worktrees, and submission config."""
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
        f"recommended_workers={budget.recommended_workers}"
    )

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
    else:
        err("git not found in PATH")

    gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
    if gh_bin:
        res = subprocess.run([gh_bin, "auth", "status"], capture_output=True, text=True, check=False)
        if res.returncode == 0:
            ok(f"gh authenticated: {gh_bin}")
        else:
            warn(f"gh found ({gh_bin}) but not logged in — run `gh auth login`")
    else:
        warn("gh CLI not found (optional for site mode, recommended for PR/commit discovery)")

    curl_bin = cfg.tool_bin("curl_bin", ("curl.exe", "curl"))
    if curl_bin:
        ok(f"curl: {curl_bin}")
    else:
        warn("curl not found; falling back to Python urllib (may hit Cloudflare challenges on lefttosolve.com)")

    bash_bin = cfg.resolve_bash()
    if bash_bin:
        ok(f"bash: {bash_bin}")
    else:
        err("bash not found (required by upstream tools/oma.sh). On Windows, install Git for Windows.")

    env = cfg.resolve_elan_env()
    lake_bin = shutil.which("lake", path=env.get("PATH"))
    if lake_bin:
        ok(f"lake/elan: {lake_bin}")
    else:
        err("lake not found — install Lean 4 via elan (https://elan.lean-lang.org)")

    # 3. Config & workspace
    if cfg.config_path.is_file():
        ok(f"Config loaded: {cfg.config_path}")
    else:
        warn(f"Config not created yet ({cfg.config_path}) — run `lts-fleet init`")

    if cfg.github_handle and cfg.github_handle != "YOUR_GITHUB_HANDLE":
        ok(f"GitHub handle: @{cfg.github_handle}")
    else:
        warn("github_handle is unset in fleet.config.json")

    if cfg.paths.oma_root.is_dir():
        ok(f"open-math-agents clone present: {cfg.paths.oma_root}")
    else:
        warn(f"open-math-agents not cloned yet at {cfg.paths.oma_root} (run `lts-fleet init`)")

    if cfg.paths.fc_root.is_dir():
        ok(f"formal-conjectures clone present: {cfg.paths.fc_root}")
    else:
        warn(f"formal-conjectures not cloned yet at {cfg.paths.fc_root} (run `lts-fleet init`)")

    provisioned = [w for w in cfg.worker_names if cfg.paths.worker_oma(w).is_dir()]
    if provisioned:
        ok(f"Provisioned workers ({len(provisioned)}/{len(cfg.worker_names)}): {', '.join(provisioned)}")
    else:
        warn("No worker worktrees provisioned yet (run `lts-fleet init`)")

    if cfg.paths.submitter_oma("submitter").is_dir():
        ok(f"Submitter worktree ready: {cfg.paths.submitter_oma('submitter')}")
    else:
        warn("Submitter worktree not provisioned yet")

    ssh_key = str(cfg.data.get("submission", {}).get("ssh_key_path") or "").strip()
    if cfg.data.get("submission", {}).get("mode") == "site":
        if ssh_key and Path(ssh_key).expanduser().is_file():
            ok(f"OMA_SUBMIT=site SSH key present: {ssh_key}")
        else:
            warn("submission.mode='site' enabled, but submission.ssh_key_path is unset or missing")

    print(f"\nDoctor summary: {errors} error(s), {warns} warning(s).")
    return 1 if errors > 0 else 0


def _provision_worktree(
    cfg: FleetConfig,
    name: str,
    git_bin: str,
    fc_packages_target: Path | None,
) -> None:
    base = cfg.paths.workers_dir / name
    w_oma = base / "open-math-agents"
    w_fc = base / "formal-conjectures"
    w_scratch = base / "scratch"
    base.mkdir(parents=True, exist_ok=True)
    w_scratch.mkdir(parents=True, exist_ok=True)

    # 1. Isolated open-math-agents git worktree (shares object store, isolated .oma/ and proofs/)
    if not w_oma.is_dir():
        print(f"  [worktree] Creating {w_oma}...")
        _run([git_bin, "-C", str(cfg.paths.oma_root), "worktree", "add", "--detach", str(w_oma), "HEAD"])

    # 2. Isolated formal-conjectures worktree + shared read-only .lake/packages link
    if cfg.paths.fc_root.is_dir() and not w_fc.is_dir():
        print(f"  [worktree] Creating {w_fc}...")
        _run([git_bin, "-C", str(cfg.paths.fc_root), "worktree", "add", "--detach", str(w_fc), "HEAD"])

    if w_fc.is_dir():
        (w_fc / "OMAStatements").mkdir(parents=True, exist_ok=True)
        (w_fc / "OMAReductions").mkdir(parents=True, exist_ok=True)
        if fc_packages_target and fc_packages_target.is_dir():
            _create_dir_link(w_fc / ".lake" / "packages", fc_packages_target)
        # Share compiled Mathlib/FormalConjectures core oleans if present
        root_build_lib = cfg.paths.fc_root / ".lake" / "build" / "lib" / "lean"
        dst_build_lib = w_fc / ".lake" / "build" / "lib" / "lean"
        if root_build_lib.is_dir() and not dst_build_lib.exists():
            dst_build_lib.mkdir(parents=True, exist_ok=True)
            for item in root_build_lib.iterdir():
                if item.name in ("OMAStatements", "OMAReductions"):
                    continue
                target = dst_build_lib / item.name
                if item.is_dir():
                    _create_dir_link(target, item)
                elif not target.exists():
                    shutil.copy2(item, target)


def _write_submit_env(cfg: FleetConfig) -> None:
    sub = cfg.data.get("submission", {})
    mode = str(sub.get("mode", "site"))
    batch_max = int(sub.get("batch_max", 5))
    ssh_key = str(sub.get("ssh_key_path") or "").strip()
    lines = [
        "# Auto-generated by `lts-fleet init` (gitignored — do not commit)",
        f'export OMA_SUBMIT="{mode}"',
        f'export OMA_BATCH_MAX="{batch_max}"',
    ]
    if ssh_key:
        posix_key = ssh_key.replace("\\", "/")
        lines.append(f'export OMA_SSH_KEY="{posix_key}"')
        lines.append(f'export OMA_SUBMIT_KEY="{posix_key}"')
    cfg.paths.submit_env.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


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
    """Initialize a complete single-system LeftToSolve multi-agent workspace."""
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

    # 1. Gather choices
    gh_default = handle or cfg.github_handle or ""
    if not gh_default:
        gh_bin = cfg.tool_bin("gh_bin", ("gh", "gh.exe"))
        if gh_bin:
            try:
                out = subprocess.check_output([gh_bin, "api", "user", "-q", ".login"], text=True, timeout=5).strip()
                if out:
                    gh_default = out
            except Exception:
                pass
    gh_handle = ask("GitHub handle (used on lefttosolve.com)", gh_default or "YOUR_GITHUB_HANDLE")

    agg_default = aggressiveness or cfg.aggressiveness or "balanced"
    agg = ask("Aggressiveness profile (quiet / balanced / max)", agg_default).lower()
    if agg not in AGGRESSIVENESS_PROFILES:
        agg = "balanced"

    budget = compute_budget(agg, host=snap)
    w_count = int(ask("Number of parallel solver worktrees (1-10)", str(workers or budget.recommended_workers)))
    w_count = max(1, min(10, w_count))
    s_count = int(ask("Number of background submitters (1-2)", str(submitters or budget.recommended_submitters)))
    s_count = max(1, min(2, s_count))

    ssh_key_path = str(cfg.data.get("submission", {}).get("ssh_key_path") or "").strip()
    if not ssh_key_path:
        default_key = Path.home() / ".ssh" / "oma_lefttosolve_ed25519"
        if generate_ssh_key or (not non_interactive and ask(f"Generate/use SSH key for fast OMA_SUBMIT=site at {default_key}? (y/n)", "y").lower().startswith("y")):
            ssh_key_path = str(default_key)
            if not default_key.is_file() and shutil.which("ssh-keygen"):
                default_key.parent.mkdir(parents=True, exist_ok=True)
                _run(
                    ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", f"{gh_handle}-lefttosolve-submit", "-f", str(default_key)],
                    check=False,
                )
                pub = default_key.with_suffix(".pub")
                if pub.is_file():
                    print("\nAdd this SSH Authentication Key to https://github.com/settings/ssh/new for OMA_SUBMIT=site:")
                    print("  " + pub.read_text(encoding="utf-8").strip() + "\n")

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

    # Create empty skip_targets.jsonl template
    if not cfg.paths.skip_file.exists():
        cfg.paths.skip_file.write_text("", encoding="utf-8", newline="\n")

    print(f"[ok] Saved configuration to {cfg.config_path}")

    if skip_clone:
        print("[skip] Skipped cloning repositories (--skip-clone).")
        return 0

    git_bin = cfg.tool_bin("git_bin", ("git",))
    if not git_bin:
        print("ERROR: git is required to clone repositories.", file=sys.stderr)
        return 1

    # 3. Clone open-math-agents (shallow partial clone — fast & lightweight)
    if not cfg.paths.oma_root.is_dir():
        print(f"[clone] Cloning {OMA_UPSTREAM_URL} (partial blobless clone)...")
        _run(
            [
                git_bin,
                "clone",
                "--filter=blob:none",
                "--depth",
                "1",
                OMA_UPSTREAM_URL,
                str(cfg.paths.oma_root),
            ]
        )
        # Ensure `upstream` remote points to official repo (expected by upstream tools/oma.sh)
        _run([git_bin, "-C", str(cfg.paths.oma_root), "remote", "add", "upstream", OMA_UPSTREAM_URL], check=False)
        _run(
            [
                git_bin,
                "-C",
                str(cfg.paths.oma_root),
                "fetch",
                "--depth",
                "1",
                "--filter=blob:none",
                "upstream",
                "+refs/heads/main:refs/remotes/upstream/main",
            ],
            check=False,
        )

    # 4. Clone formal-conjectures once & warm Mathlib cache
    if not cfg.paths.fc_root.is_dir():
        print(f"[clone] Cloning {FC_UPSTREAM_URL}...")
        _run([git_bin, "clone", "--depth", "1", FC_UPSTREAM_URL, str(cfg.paths.fc_root)])

    env = cfg.resolve_elan_env()
    if not skip_cache and shutil.which("lake", path=env.get("PATH")):
        print("[cache] Warming shared Mathlib olean cache via `lake exe cache get` (one-time)...")
        _run(["lake", "exe", "cache", "get"], cwd=cfg.paths.fc_root, env=env, check=False)

    # 5. Provision isolated worker & submitter worktrees sharing .lake/packages
    fc_pkgs = cfg.paths.fc_root / ".lake" / "packages"
    for w in cfg.worker_names:
        _provision_worktree(cfg, worker_dir_name(w), git_bin, fc_pkgs if fc_pkgs.is_dir() else None)
    for idx in range(1, s_count + 1):
        sub_name = "submitter" if idx == 1 else f"submitter-{idx}"
        _provision_worktree(cfg, sub_name, git_bin, fc_pkgs if fc_pkgs.is_dir() else None)

    print("\n=== Initialization Complete ===")
    print("Next steps:")
    print("  1. Verify everything with:   lts-fleet doctor")
    print("  2. Start background daemons: lts-fleet submitter   (and `lts-fleet refresher`)")
    print("  3. Launch solver agents using prompts/SOLVER_PROMPT.md (workers: " + ", ".join(cfg.worker_names) + ")")
    print("  4. Launch an overseer agent using prompts/OVERSEER_PROMPT.md (or run `lts-fleet overseer audit`)")
    return 0
