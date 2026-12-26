# LeftToSolve Fleet

**Single-system multi-agent orchestration, empirical resource control, and active oversight for [lefttosolve.com](https://lefttosolve.com) (Lean 4).**

Run multiple parallel coding agents (Claude Code, Codex, Antigravity, Gemini CLI, Cursor, or any CLI-capable agent) on **one machine** without duplicate work, partial-clone Git hangs, OOM swap spirals, held-point traps, or submission bottlenecks.

- **Pure Python 3.10+ stdlib (zero third-party runtime dependencies):** Runs identically on Linux, macOS, WSL2, and native Windows.
- **Empirical Aggressiveness Controller (`quiet` | `balanced` | `max`):** Closed-loop real-time RAM admission gate + FIFO compile-slot semaphore calibrated from 637 verified Lean 4 Mathlib proof runs — run passively in the background or pin a dedicated box to the wall without triggering the OOM-killer.
- **Built-In Active Overseer:** First-class `lts-fleet overseer` (`audit`, `spot-check`, `race-check`, `nudge`, `pause`, `prune-scratch`) + universal file-inbox messaging so an overseer agent catches `>512 KiB` files, `sorry`/axiom leaks, external PR races, and sunk-cost discovery shopping in real time.
- **Collision-Proof Multi-Agent Coordination:** Atomic `O_CREAT|O_EXCL` claim locks, parallel-reduction self-competition blocks, `upstream/main` + `data/twins.json` checks, live `/api/pending?view=earliest` mid-flight race guards, shared fleet skip/raced registries, and per-worker isolated git worktrees sharing one Mathlib `.lake/packages` cache.
- **Non-Blocking Decoupled Submitter:** Solvers hand off lint-clean proofs in `<1s` and move immediately to the next sibling leaf while the background submitter verifies and flushes `OMA_SUBMIT=site` batches (with CRLF->LF normalization, shallow upstream ref pre-sync, 120s watchdog, and adaptive `30s -> 180s` outage backoff).
- **Clean Remote/Cloud Extension Seam:** Built around a 3-hook `ComputeBackend` protocol (`compile`, `verify`, `refresh_queues`) defaulting to `"local"` so future SSH or cloud offload add-ons plug straight into `fleet.config.json` with zero core changes.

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
        ┌───────────────────────────┐         │  Background Submitter     │
        │  ComputeBackend (3 hooks) │◄────────┤  oma.sh submit + send     │
        │  default: LocalBackend    │         │  CRLF fix + 30s-180s retry│
        └───────────────────────────┘         └───────────────────────────┘
```

---

## Quick Start

### 1. Install (Editable or Direct)

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
pip install -e .
```

*(Zero dependencies installed — you can also run directly via `python -m lts_fleet` without `pip`.)*

### 2. Initialize Your Single-System Workspace

```bash
lts-fleet init
lts-fleet doctor
```

`lts-fleet init` auto-probes your host's RAM and CPU cores, shows exact `quiet` / `balanced` / `max` compile budgets for your hardware, writes `fleet.config.json`, clones `open-math-agents` (lightweight blobless partial clone) and `formal-conjectures` once, warms the Mathlib `.olean` cache, provisions isolated per-worker git worktrees sharing one `.lake/packages` link, and optionally generates an SSH key for fast `OMA_SUBMIT=site` uploads.

### 3. Start Background Daemons

Run these two lightweight background processes in separate terminals (or tmux/screen):

```bash
lts-fleet submitter      # drains handoff/pending/, verifies via oma.sh submit, auto-flushes batches
lts-fleet refresher      # keeps shallow-tree & direct-root discovery queues warm every 8 min
```

### 4. Launch Solver Agents & Your Overseer

Open **N** sessions in your coding agent of choice (Claude Code, Codex, Antigravity, Gemini CLI, Cursor, etc.):
- Give each solver session [`prompts/SOLVER_PROMPT.md`](prompts/SOLVER_PROMPT.md) (replacing `<worker>` with `a`, `b`, `c`, ...).
- Give one dedicated session [`prompts/OVERSEER_PROMPT.md`](prompts/OVERSEER_PROMPT.md) on a 15–20 minute schedule to audit primary artifacts, catch mid-flight races, and nudge drifting workers via `lts-fleet overseer`.

---

## Aggressiveness Profiles (`quiet` | `balanced` | `max`)

Inspect live hardware budgets anytime:

```bash
lts-fleet resources --compare
```

| Profile | Intended Use | RAM Reserved | CPU Target | `lean -j / -M` | Typical Slots (32 GB / 64 GB) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`quiet`** | Passive background task while you work | `max(6 GB, 35%)` | `35%` | `-j 1 -M 6144` | `1–2` slots (`2–3` solvers) |
| **`balanced`** | Daily driver (default) | `max(4 GB, 20%)` | `70%` | `-j 1..2 -M 8192` | `2–4` slots (`4–8` solvers) |
| **`max`** | Dedicated box pinned to the wall | `max(2.5 GB, 10%)` | `100%` | `-j 2..3 -M 10240` | `4–10` slots (`6–10` solvers) |

Switch profiles dynamically via `fleet.config.json` (`"aggressiveness": "max"`) or per-command via `LTS_AGGRESSIVENESS=quiet`. See [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) for the empirical model.

---

## Core CLI Reference

| Command | Purpose |
| :--- | :--- |
| `lts-fleet init` / `doctor` | Provision workspace, worktrees, and preflight-check host & toolchain |
| `lts-fleet resources --compare` | Show real-time RAM/CPU and `quiet`/`balanced`/`max` budgets |
| `lts-fleet discover next --worker a [--mode tree\|root]` | Pull sharded uncontested targets (filtered against live `/api/pending`) |
| `lts-fleet claim claim\|renew\|release\|skip\|list\|prune` | Atomic claim locks, parallel-branch guard, skip/raced registries |
| `lts-fleet stage --worker a --target <id>` | Download missing statements/reductions via HTTPS + incremental `.olean` build |
| `lts-fleet compile --worker a --file <path>` | 0.3s `lint.py` + mid-flight race check + resource-gated Lean 4 compile |
| `lts-fleet handoff --worker a --problem <id>` | `<1s` non-blocking handoff to background submitter |
| `lts-fleet atomic-submit --worker a --items <R1> <H1> ...` | SHA256-cached atomic multi-file reduction + leaves submission |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch` | Active fleet oversight, primary-file verification, race detection, inbox nudges |
| `lts-fleet pause [--reason ...] \| resume` | Clean mechanical drain-and-pause across all workers |

---

## Documentation & Playbooks

- [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — Complete battle-tested multi-agent workflow (survival laws, target tiers, 3m/5m/20m gates, sibling sweeps, atomic splits).
- [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — 14 live-proven Lean 4 kernel speedup and certificate techniques (Kronecker GMP-SIMD, `Nat.div` vs bitwise shifts, primorial primality, SWAR, ECPP, orbit SOS/LP, Morton `GF(2)` squaring, etc.).
- [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — Empirical measurements and closed-loop RAM/slot admission design.
- [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — How to implement a 3-hook `ComputeBackend` plugin for future remote SSH or cloud offload add-ons.
- [`extras/windows/local_orphan_guard.ps1`](extras/windows/local_orphan_guard.ps1) — Optional Windows safety daemon guarding against orphaned Microsoft Store MSIX Python processes.

---

## License

MIT — see [`LICENSE`](LICENSE).
