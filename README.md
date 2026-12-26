# LeftToSolve Fleet

**Single-system multi-agent orchestration, empirical resource control, and active oversight for [lefttosolve.com](https://lefttosolve.com) (Lean 4).**

Run multiple parallel coding agents (Claude Code, Codex, Antigravity, Gemini CLI, Cursor, or any CLI-capable agent) on **one machine** without duplicate work, partial-clone Git hangs, OOM swap spirals, held-point traps, or submission bottlenecks.

- **Pure Python 3.10+ stdlib (zero third-party runtime dependencies):** Runs identically on Linux, macOS, WSL2, and native Windows.
- **Empirical Aggressiveness Controller (`quiet` | `balanced` | `max`):** Closed-loop real-time RAM admission gate + FIFO compile-slot semaphore calibrated from 637 verified Lean 4 Mathlib proof runs — run passively in the background or pin a dedicated box to the wall without triggering the OOM-killer.
- **Built-In Active Overseer:** First-class `lts-fleet overseer` (`audit`, `spot-check`, `race-check`, `nudge`, `prune-scratch`, `prune-artifacts`) + top-level `lts-fleet pause` / `resume` + Maildir file-inbox messaging so an overseer agent catches oversized proofs, `sorry`/axiom leaks, external PR races, and sunk-cost discovery shopping in real time.
- **Collision-Proof Multi-Agent Coordination:** Atomic `O_CREAT|O_EXCL` claim locks, parallel-reduction self-competition blocks, `upstream/main` + `data/twins.json` checks, live `/api/pending?view=earliest` + `/api/desk/taken` mid-flight race guards, shared fleet skip/raced registries, and per-worker isolated git worktrees sharing one Mathlib `.lake/packages` cache.
- **Non-Blocking Decoupled Submitter:** Solvers hand off lint-clean proofs (and atomic multi-file reduction+leaves bundles) in `<1s` and move immediately to the next sibling leaf while background submitter daemon(s) verify and flush `OMA_SUBMIT=site` batches (with CRLF->LF normalization, blobless upstream ref pre-sync, 300s send watchdog, and adaptive outage backoff).
- **Compile-Offload Extension Seam (v1):** Isolates Lean 4 compilation (including prerequisite `.olean` builds from `stage`) behind a clean `ComputeBackend` plugin seam defaulting to `"local"`, keeping verification, `.oma/batch/`, and submission credentials local on the host until a future remote add-on is added.

---

## Architecture

```
                     ┌────────────────────────────────────────┐
                     │        Built-In Fleet Overseer         │
                     │  audit · spot-check · race-check ·     │
                     │  nudge (file inbox) · pause / resume   │
                     └───────────────────┬────────────────────┘
                                         │ claims/events.jsonl + claims/inbox/
      ┌──────────────────────────────────┼──────────────────────────────────┐
      ▼                                  ▼                                  ▼
┌──────────────┐                  ┌──────────────┐                  ┌──────────────┐
│  Solver A    │                  │  Solver B    │       ...        │  Solver N    │
│ (worktree A) │                  │ (worktree B) │                  │ (worktree N) │
└──────┬───────┘                  └──────┬───────┘                  └──────┬───────┘
       └──────────────┬──────────────────┴──────────────────┬──────────────┘
                      ▼                                     ▼
        ┌───────────────────────────┐         ┌───────────────────────────┐
        │   CompileSlotGate (RAM)   │         │  handoff/pending/*.json   │
        │ quiet | balanced | max    │         │  (<1s non-blocking handoff)│
        │ shared .lake/packages     │         └─────────────┬─────────────┘
        └─────────────┬─────────────┘                       ▼
                      ▼                       ┌───────────────────────────┐
        ┌───────────────────────────┐         │  Background Submitter(s)  │
        │  ComputeBackend (compile) │         │  oma.sh submit + send     │
        │  default: LocalBackend    │         │  CRLF fix + adaptive retry│
        └───────────────────────────┘         └───────────────────────────┘
```

---

## Prerequisites

Before running `lts-fleet init`, ensure these host tools are installed:

- **Python 3.10+** (standard install or `uv`; on Windows, avoid the Microsoft Store MSIX `WindowsApps\python.exe` alias)
- **Git** (`git`)
- **GitHub CLI (`gh`)** signed in via `gh auth login`, with a fork of `lefttosolve2/open-math-agents` (`lts-fleet init` can create/connect your fork automatically)
- **Lean 4 toolchain (`elan` / `lake`)** on `PATH` (or under `~/.elan/bin`)
- **Bash & utilities:**
  - **Linux / WSL2:** `bash`, `curl`, `python3 >= 3.10`, `timeout`, `ssh-keygen`, and `bwrap` (`bubblewrap`, optional — `init` provisions self-contained submitter checkouts automatically so `bwrap` stays enabled)
  - **macOS:** `brew install coreutils` (for `gtimeout`, shimmed automatically as `timeout`), `curl`, `ssh-keygen`
  - **Native Windows:** **Git for Windows** (provides Git Bash; WSL `System32\bash.exe` is rejected automatically), `curl`, `ssh-keygen`
- **Fast `OMA_SUBMIT=site` uploads:** Upload your SSH public key as a GitHub **Authentication Key** (`https://github.com/settings/ssh/new`) so `https://github.com/<your-handle>.keys` serves it (`lts-fleet init --generate-ssh-key` generates one for you).

---

## Quick Start

### 1. Install in a Virtual Environment (PEP 668 Safe)

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
python3 -m venv .venv
# Linux / macOS / WSL2:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1
pip install -e .
```

*(Zero third-party dependencies are installed. You can also install globally with `pipx install .` or `uv tool install .`. If you skip installing and invoke `python -m lts_fleet` directly, note that agent prompts expect `lts-fleet` on `PATH` — add a shell alias or venv wrapper first.)*

### 2. Initialize & Preflight-Check Your Single-System Workspace

```bash
lts-fleet init
lts-fleet doctor
```

For headless / automated provisioning, pass flags explicitly:

```bash
lts-fleet init --non-interactive --handle <YOUR_GITHUB_HANDLE> --aggressiveness balanced --workers 4 --submitters 1 --generate-ssh-key
```

`lts-fleet init` auto-probes your host's RAM and CPU cores, shows exact `quiet` / `balanced` / `max` compile budgets for your hardware, writes `fleet.config.json`, clones `open-math-agents` (blobless partial clone pointing `origin` to your fork and `upstream` to `lefttosolve2/open-math-agents`) and `formal-conjectures` pinned to `data/catalog.json`'s exact `upstreamCommit`, warms the Mathlib `.olean` cache, provisions isolated per-worker git worktrees sharing one `.lake/packages` cache, and writes `submit.env`.

### 3. Start Background Daemons

Run these lightweight background processes in separate terminals (or `tmux` / `screen`):

```bash
lts-fleet submitter      # drains handoff/pending/, verifies via oma.sh submit, auto-flushes batches
lts-fleet refresher      # fetches upstream & refreshes shallow-tree + direct-root queues every 8 min
```

If `submitter_count` is `2` in `fleet.config.json` (recommended on 32–64 GiB hosts), also launch the second submitter daemon:

```bash
lts-fleet submitter --name submitter-2
```

### 4. Launch Solver Agents & Your Overseer

Open **N** sessions in your coding agent of choice (Claude Code, Codex, Antigravity, Gemini CLI, Cursor, etc.):
- Give each solver session [`prompts/SOLVER_PROMPT.md`](prompts/SOLVER_PROMPT.md) (replacing `<WORKER_ID>` with `a`, `b`, `c`, ...).
- Give one dedicated session [`prompts/OVERSEER_PROMPT.md`](prompts/OVERSEER_PROMPT.md) on a 15–20 minute schedule to audit primary artifacts, catch mid-flight races, and nudge drifting workers via `lts-fleet overseer`.

---

## Aggressiveness Profiles (`quiet` | `balanced` | `max`)

Inspect live hardware budgets anytime:

```bash
lts-fleet resources --compare
```

| Profile | Intended Use | RAM Reserved | CPU Target | `lean -j / -M` | Typical Slots (32 GB / 64 GB) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`quiet`** | Passive background task while you work | `max(6.0 GB, 35%)` | `35%` | `-j 1 -M 6144` | `1–2` slots (`2–3` solvers) |
| **`balanced`** | Daily driver (default) | `max(4.0 GB, 20%)` | `70%` | `-j 1..2 -M 8192` | `2–6` slots (`4–10` solvers) |
| **`max`** | Dedicated box pinned to the wall | `max(2.5 GB, 10%)` | `100%` | `-j 1..3 -M 10240` | `4–10` slots (up to `10` solvers) |

Switch profiles dynamically by editing `"aggressiveness"` in `fleet.config.json` (reloaded automatically on mtime change by running daemons and `LocalBackend`) or per-command via `LTS_AGGRESSIVENESS=quiet`. See [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) for the empirical model.

---

## Core CLI Reference

| Command | Purpose |
| :--- | :--- |
| `lts-fleet init` / `doctor` | Provision workspace, pinned repos, worktrees, and preflight-check host & toolchain |
| `lts-fleet resources --compare` | Show real-time RAM/CPU, active backend, and `quiet`/`balanced`/`max` budgets |
| `lts-fleet discover next --worker a [--mode tree\|root]` | Pull sharded uncontested targets (filtered against live `/api/pending` + `/api/desk/taken`) |
| `lts-fleet claim claim\|renew\|release\|skip\|list\|prune` | Atomic claim locks, parallel-branch guard, skip/raced registries (`--force` for overseer overrides) |
| `lts-fleet stage --worker a --target <id> [--lease]` | Download prerequisites + `agent.txt` brief, scaffold `proofs/<id>.lean`, and build `.olean`s |
| `lts-fleet compile --worker a --file <path>` | 0.3s `lint.py` + mid-flight race check + resource-gated Lean 4 compile (auto-skips lint on `scratch/`) |
| `lts-fleet handoff --worker a --problem <id>` | `<1s` non-blocking handoff to background submitter |
| `lts-fleet atomic-submit --worker a --items <R1> <H1> ...` | Side-effect-free `--verify-only` check or daemon-queued atomic multi-file reduction + leaves bundle |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts` | Active fleet oversight, primary-file verification, race detection, inbox nudges, cleanup |
| `lts-fleet inbox read\|ack --worker a [--id <msg_id>]` | Read or selectively acknowledge Overseer Maildir inbox messages |
| `lts-fleet pause [--project] \| resume [--project]` | Clean mechanical drain-and-pause across local fleet or project-wide |

### Optional External Nudge Hook (`overseer.nudge_command_argv`)

To forward Overseer nudges to a desktop notifier, webhook wrapper, or tmux pane safely without shell injection, configure an argv list in `fleet.config.json`:

```json
{
  "overseer": {
    "nudge_command_argv": ["python3", "my_notify.py"]
  }
}
```

`lts-fleet` executes `nudge_command_argv` with `shell=False`, passes `LTS_WORKER`, `LTS_SEVERITY`, and `LTS_MESSAGE` via environment variables, suppresses execution while paused, and logs `nudge_hook_fail` on non-zero exit or timeout.

---

## Documentation & Playbooks

- [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — Complete battle-tested multi-agent workflow (survival laws, target tiers, 3m/5m/20m gates, sibling sweeps, atomic splits).
- [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — 14 live-proven Lean 4 kernel speedup and certificate techniques (Kronecker GMP-SIMD, `Nat.div` vs bitwise shifts, primorial primality, SWAR, ECPP, orbit SOS/LP, Morton `GF(2)` squaring, etc.).
- [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — Empirical measurements and closed-loop RAM/slot admission design.
- [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — v1 compile-offload `ComputeBackend` plugin contract for future remote SSH or cloud offload add-ons.
- [`extras/windows/local_orphan_guard.ps1`](extras/windows/local_orphan_guard.ps1) — Optional Windows safety daemon guarding against orphaned Microsoft Store MSIX Python processes.

---

## License

MIT — see [`LICENSE`](LICENSE).
