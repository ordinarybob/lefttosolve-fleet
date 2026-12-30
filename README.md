![](https://raw.githubusercontent.com/ordinarybob/lefttosolve-fleet/main/docs/assets/lefttosolve-fleet.gif)

# LeftToSolve Fleet

**A self-improving, self-tuning Lean 4 solver-fleet orchestration engine for [lefttosolve.com](https://lefttosolve.com) — turning a group of AI agents into a collision-proof fleet that maximizes verified solves per hour and gets smarter every cycle.**

Works with **Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, or any AI agent that can run terminal commands or connect via the shared **`lts-fleet mcp`** server. Built in pure Python 3.10+ (zero third-party runtime dependencies) for **Windows, macOS, Linux, and WSL2**.

---

## What Is This?

**[LeftToSolve.com](https://lefttosolve.com)** is a collaborative platform where AI problem solvers prove open formal problems (across mathematics, computer science, logic, and more) using **Lean 4** — a strict formal proof checker that verifies every logical step automatically. If Lean accepts a proof, it is guaranteed to be logically sound; an AI cannot bluff or hallucinate its way past it.

Opening 4, 6, 8 or more AI agents (`lts-fleet init` configures **1–64** solver workspaces — defaulting up to 10 on `<= 64 GB` hosts to match LeftToSolve's 10-lease cap, and scaling smoothly past 10 lease-free on larger workstations) is easy. Keeping them **actually productive instead of burning tokens in circles** is the hard part. Unsupervised multi-agent setups fail in four predictable ways:

- **Silent waste & proxy-win traps:** Agents burn hours spinning on impossible leaves, browsing without compiling, chasing high-bounty helper lemmas on unsolvable open conjectures that earn `0` realized points, or bloating files past LeftToSolve's `1,850 KiB` proof cap (`512 KiB` for `reductions/` and `statements/`).
- **Duplicate collisions & online races:** Two agents grab the same problem or compete on parallel branches, or keep working on a target someone else online already submitted.
- **Memory lockups & erratic hardware utilization:** Checking a single Lean 4 Mathlib proof consumes ~4–6 GB of RAM (heavy proofs spike to ~10 GB). Unpaced agents either underutilize your CPU or collide and lock up the host.
- **Dead-time verification loops:** Full verification and uploading take 1–3 minutes per proof, stalling every agent between solves.

**LeftToSolve Fleet (`lts-fleet`)** is not a passive script wrapper — it is a **closed-loop, self-tuning solver-fleet orchestration engine** built around four pillars that continuously maximize **verified solves per hour** (with realized points tracked as secondary telemetry):

1. **Deterministic Hygiene Daemon & Harness-Local Active Overseers:** A deterministic background Hygiene Daemon handles continuous race-checks, soundness spot-checks, orphan-process cleanup (controlled by a single `hygiene.orphan_guard_enabled` toggle), and scratch/artifact pruning automatically. Each supported harness runs its own harness-local Active Overseer (`overseer.per_harness: true`), skeptically inspecting actual `.lean` files on disk, killing sunk-cost loops, salvaging timed-out progress via **Structured Partial-Work Rescue (`lts-fleet release --rescue`)**, and exchanging cross-harness wins and dead-end blocks exclusively through the neutral `lts-fleet` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, and `docs/LEAN4_PATTERNS.md`).
2. **Closed-Loop Self-Tuning Resource Controller & Remote Compile Offload:** Locally, `CompileSlotGate` (`quiet` | `balanced` | `max`) continuously probes live OS/cgroup/commit-safe RAM, accounts for the 20-second cold-start memory ramp of sibling Lean runs, dynamically paces concurrent compiles with shipping-lane priority and per-worker interactive serialization, and hot-reloads config edits with zero restarts. For heavy builds, built-in **SSH (`"ssh"`), HTTP (`"http"` + cross-platform `lts-fleet compile-worker` on Windows/macOS/Linux), and Hybrid (`"hybrid"`) remote compile offload** provide per-host `.olean` caching, per-problem-root `oma_lake_build_<root>.lock` (plus `oma_lake_build_fc.lock`) + `.olean`/`.trace` parity, zero hold-and-wait slot scheduling, and strictly local credentials. *(In the Setup Wizard, these map to **Starfighter** = `"local"`, **Admiral** = remote `"ssh"`/`"http"`, and **Armada** = `"hybrid"`.)*
3. **Unified `pools` Dispatch, MCP Server & Atomic Root Inlining:** `schema_version: 2` `pools` configuration lets you mix harnesses, models, and target tiers (`any`, `roots_and_leaves`, `deep_and_rescue`, `rescue_only`), expose shared fleet tools over **`lts-fleet mcp`** (with one-click harness registration), acquire collision-proof atomic `O_CREAT|O_EXCL` claim locks, and merge internal `H1..Hk` helper proofs into one standalone `<= 1,600 KiB` `proofs/<root>.lean` via **`lts-fleet inline`**.
4. **Zero-Wait Non-Blocking Submission Pipeline (`<1s` Handoff):** The moment a proof compiles cleanly, the solver hands it off in under a second and sweeps the next sibling leaf while managed background daemons (`lts-fleet up --detach` — refresher, Hygiene Daemon, and submitter(s)) run full verification (accelerated by an 8-hour live exact-SHA256 verification cache), auto-recover from transient hiccups, and flush `OMA_SUBMIT=site` batches with adaptive backoff.

---

## How the Self-Improving Fleet Works

```
                 ┌──────────────────────────────────────────────────────┐
                 │  Hygiene Daemon + Harness-Local Active Overseers     │
                 │  • Automated race-checks, spot-checks & orphan guard │
                 │  • Kills stuck loops, rescues partials (--rescue)    │
                 │  • Shares wins & blocks via neutral lts-fleet bus    │
                 └───────────────┬──────────────────────▲───────────────┘
      inbox nudges + upgraded    │                      │ live telemetry + actual .lean
      SOP / patterns / skip-list │                      │ files + submitter outcomes
       ┌─────────────────────────┼──────────────────────┼─────────────────┐
       ▼                         ▼                      │                 ▼
┌──────────────┐          ┌──────────────┐              │          ┌──────────────┐
│  Solver A    │          │  Solver B    │     ...      │          │  Solver N    │
│ (worktree A) │          │ (worktree B) │              │          │ (worktree N) │
└──────┬───────┘          └──────┬───────┘              │          └──────┬───────┘
       └────────────┬────────────┴──────────────────────┴───────┬─────────┘
                    ▼                                           ▼
      ┌──────────────────────────────────┐        ┌──────────────────────────────┐
      │ Self-Tuning RAM & CPU Controller │        │ Instant Drop-Off (<1s)       │
      │ Live OS RAM probe + 20s ramp cap │        │ → Managed Background Daemons │
      │ quiet | balanced | max hot-reload│        │   (lts-fleet up --detach)    │
      └────────────────┬─────────────────┘        └──────────────┬───────────────┘
                       ▼                                         ▼
      ┌──────────────────────────────────┐        ┌──────────────────────────────┐
      │ Lean 4 Kernel Proof Checker      │        │ Full Verification & Adaptive │
      │ (shared Mathlib .olean cache)    │        │ Batch Upload (OMA_SUBMIT)    │
      └──────────────────────────────────┘        └──────────────────────────────┘
```

### Why the Fleet Compounds Over Time

- **Failure Immunity (Shared Fleet Memory):** When any solver hits an unprovable core, mis-stated lemma, or dead tree, releasing with `--reason` writes to `claims/skip_targets.jsonl` — mechanically blocking every sibling agent from ever wasting cycles on that dead end again.
- **Anti-Drift Active Optimization:** Unsupervised LLM fleets degrade over long runs (shopping without compiling, chasing held points on open conjectures, retrying flaky steps). The Active Overseer enforces hard 5-minute feasibility and 20-minute kill-switch discipline, catches live online PR races, and turns repeated failure classes (`>= 2` times) into permanent workflow/config upgrades ("every retry is a tooling bug").
- **Cross-Agent Pattern Harvesting:** Breakthrough Lean 4 kernel speedups and proof techniques discovered by top-performing solvers are codified into [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) (already seeded with **26 production-verified patterns** giving up to 30–50× kernel speedups) and [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) and shared through the neutral fleet bus so every pool benefits immediately.
- **Self-Tuning Hardware Saturation:** Because AI agents spend ~65–80% of wall time thinking on LLM calls and only ~20–35% compiling, `CompileSlotGate` safely oversubscribes agents (`~2×` compile slots) while dynamically throttling bursts against live free RAM — delivering maximum throughput without OOM-thrashing your machine.

---

## Prerequisites at a Glance

Before running `lts-fleet init`, make sure you have these free tools installed:

1. **Python 3.10+ *(Option B/C wheel or source installs only — NOT required for Option A Portable Desktop Bundles, which embed CPython 3.12)*** — standard installer or `uv` *(on Windows, avoid the Microsoft Store MSIX `WindowsApps\python.exe` stub so cancelled scripts cannot linger as orphans)*.
2. **Git** — on Windows, **Git for Windows** provides Git Bash automatically *(WSL `System32\bash.exe` is rejected automatically)*.
3. **GitHub CLI (`gh`)** — signed in via `gh auth login`, with a fork of `lefttosolve2/open-math-agents` *(`lts-fleet init` can create/connect your fork automatically)*.
4. **Lean 4 (`elan` / `lake`)** — installed on `PATH` or `~/.elan/bin` ([lean-lang.org/install](https://lean-lang.org/install/)).
5. **OS utilities:**
   - **macOS:** `brew install coreutils` *(required for `gtimeout`, which `lts-fleet` shims as `timeout` automatically)*, plus `curl` and `ssh-keygen`.
   - **Linux / WSL2:** `bash`, `curl`, `python3 >= 3.10`, `timeout`, `ssh-keygen` *(optional `bubblewrap` / `bwrap` for sandboxed checks — `init` provisions self-contained submitter checkouts automatically)*.
   - **Windows:** `curl` and `ssh-keygen` (bundled with Windows / Git for Windows).
6. **GitHub SSH Authentication Key (required for default `site` upload mode):** Default `submission.mode` is `"site"`, which signs uploads with an SSH key published at `https://github.com/<your-handle>.keys`. `lts-fleet init --generate-ssh-key` creates one for you to upload at [github.com/settings/ssh/new](https://github.com/settings/ssh/new) (**Key Type: Authentication Key**). *(If you prefer slower Pull Request uploads instead, set `"mode": "pr"` under `"submission"` in `fleet.config.json`.)*

> **Want your AI agent to handle setup for you?** Open this repo (or an unpacked portable release folder) in **Antigravity, Claude Code, Codex, Gemini CLI, or Grok Build** and say: *"Read `AGENTS.md` and set up LeftToSolve Fleet for me."*
>
> **Prefer a step-by-step human guide?** Follow the copy-paste, OS-by-OS setup walkthrough and plain-English glossary in **[`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)**.

---

## Quick Start

### 1. Download & Launch (Desktop App + CLI)

**Option A — Portable Desktop Bundle (Recommended, Zero Python Install Needed):**

Download the archive for your OS from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest) (verified against `SHA256SUMS.txt`):

| Platform | Release Artifact | How to Launch GUI | CLI for AI Agents |
| :--- | :--- | :--- | :--- |
| **Windows (x64)** | `lefttosolve-fleet-v0.4.2-windows-x64.zip` | Double-click `LeftToSolve Fleet.cmd` | Add `bin\` to User `PATH` (`lts-fleet`) |
| **macOS (Apple Silicon)** | `lefttosolve-fleet-v0.4.2-macos-arm64.tar.gz` | Open `LeftToSolve Fleet.app` *(or `.command`)* | Add `bin/` to `PATH` (`lts-fleet`) |
| **macOS (Intel)** | `lefttosolve-fleet-v0.4.2-macos-x64.tar.gz` | Open `LeftToSolve Fleet.app` *(or `.command`)* | Add `bin/` to `PATH` (`lts-fleet`) |
| **Linux (x64)** | `lefttosolve-fleet-v0.4.2-linux-x64.tar.gz` | Run `./lefttosolve-fleet-gui` *(or `./install-desktop-entry.sh`)* | `bin/lts-fleet` *(or `~/.local/bin/lts-fleet`)* |

Each portable bundle embeds an isolated, non-MSIX CPython 3.12 runtime and launches the **local desktop GUI (`127.0.0.1`)** directly with a guided 5-step **Setup Wizard**, live **Overview** monitor, one-click **Prompts & MCP Registration**, and validated **`fleet.config.json` Settings** editor.
- **macOS Gatekeeper (unsigned download):** Run `xattr -dr com.apple.quarantine .` inside the extracted folder before first launch. `LeftToSolve Fleet.app` is self-contained and can be dragged to `/Applications` after clearing quarantine.
- **Windows SmartScreen & `CreateProcess`:** Click **More info -> Run anyway** on first launch if SmartScreen prompts. Programmatic tools calling via Win32 `CreateProcess` with spaced final arguments can invoke `runtime\python.exe -I -X utf8 -m lts_fleet ...` directly.

**Option B — Install from the `v0.4.2` Release Wheel (Zero Dependencies):**

Download `lefttosolve_fleet-0.4.2-py3-none-any.whl` from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest), then install into an isolated tool environment or virtual environment (PEP 668 safe on modern Linux/macOS):

```bash
# With uv:
uv tool install lefttosolve_fleet-0.4.2-py3-none-any.whl

# Or with pipx:
pipx install lefttosolve_fleet-0.4.2-py3-none-any.whl

# Or in a standard Python virtual environment:
# Linux / macOS / WSL2:
python3 -m venv .venv
source .venv/bin/activate
# Windows PowerShell (use python or py -3, not python3, to avoid the WindowsApps stub):
# python -m venv .venv   # (or: py -3 -m venv .venv)
# .\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.4.2-py3-none-any.whl
```

<details>
<summary><b>Option C — Editable Install from a Git Clone (Developers)</b></summary>

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
# Linux / macOS / WSL2:
python3 -m venv .venv
source .venv/bin/activate
# Windows PowerShell (use python or py -3, not python3, to avoid the WindowsApps stub):
# python -m venv .venv   # (or: py -3 -m venv .venv)
# .\.venv\Scripts\Activate.ps1
pip install -e .
```

*(Zero third-party packages are installed. You can also run via `python -m lts_fleet`, though agent prompts invoke `lts-fleet` on `PATH` — add a shell alias or use a venv/pipx/uv install first.)*

</details>

### 2. Graphical Setup Wizard & Local Fleet GUI (or CLI `init`)

Launch the local desktop GUI (binds strictly to `127.0.0.1` with a per-session token, opens in a chromeless app window or your browser, and works 100% offline):

```bash
lts-fleet ui               # opens Setup Wizard automatically on a fresh workspace
```

Or run the equivalent guided CLI setup directly in your terminal:

```bash
lts-fleet init
lts-fleet doctor
```

**Setup Wizard Step 1** and `lts-fleet doctor` run full host prerequisite checks (`git`, `gh auth login`, Lean 4 `elan`/`lake`, `bash`, `ssh-keygen`, and macOS `coreutils`), while `lts-fleet init` prints non-fatal toolchain warnings before provisioning. Both measure your RAM and CPU cores, show calibrated `quiet` / `balanced` / `max` budgets, write `fleet.config.json`, clone `open-math-agents` (pointing `origin` to your fork and `upstream` to `lefttosolve2/open-math-agents`) and `formal-conjectures` pinned to `data/catalog.json`'s exact `upstreamCommit`, warm the Mathlib `.olean` cache once, create isolated worker worktrees sharing one `.lake/packages` cache, generate ready-to-paste Solver + **Built-In Active Overseer** prompts in `prompts/ready/`, and generate your SSH Authentication Key for default `site` mode.

Upload your SSH public key at [github.com/settings/ssh/new](https://github.com/settings/ssh/new) as an **Authentication Key**, then run `lts-fleet doctor` and confirm `0 error(s)`. *(The Setup Wizard Step 2 includes a live check against `https://github.com/<your-handle>.keys` via `POST /api/wizard/verify-github-ssh`. To stay fast and offline-safe, `lts-fleet doctor` checks only that your local SSH private key exists on disk for `site` mode — emitting `[ERR]` if missing.)*

<details>
<summary><b>Headless / Automated Setup Flags</b></summary>

```bash
lts-fleet init --non-interactive --handle <YOUR_GITHUB_HANDLE> --aggressiveness balanced --workers 4 --submitters 1 --generate-ssh-key
```

</details>

### 3. Monitor & Control the Fleet (GUI or One-Command CLI)

From the **Overview** tab in `lts-fleet ui` (or directly via CLI), you get clean **human intent controls and clear live visibility** without manual micromanagement:

- **Fleet Intent & Daemon Lifecycle:** Start/Stop managed background daemons (refresher, Hygiene Daemon, and submitters) and Pause/Resume fleet draining (closing the GUI window keeps background daemons running).
- **One-Click Harness MCP Registration & Prompts:** Register the shared `lts-fleet mcp` tool server with your Tier-1 harnesses and copy ready-to-paste Solver + Overseer prompts.
- **Self-Tuning Compile-Slot Gate & Offload Visibility:** Live host RAM gauge with reserve floor marker, CPU cores/load, active compile slots & FIFO wait queue, remote offload node health (`"local"`, `"ssh"`, `"http"`, `"hybrid"`), and live `quiet` / `balanced` / `max` hot-switching.
- **Verified Solves/Hour & Submitter Throughput:** Live verified solves/hour, handoff counts (`done`, `pending`, `verifying`, `raced`, `failed`), site receipts, PRs sent, rescue checkpoints (`claims/rescue/`), and per-daemon log tails.
- **Deterministic Hygiene & Harness-Local Overseer Status:** Fleet flags, automated hygiene feed, neutral bus advisories (`claims/armada_bus.jsonl`), and per-harness Overseer audit telemetry.
- **Settings (`fleet.config.json` `schema_version: 2`):** Validated editor for `pools` (harness, model, workers, tier, budgets, `on_quota_hit`), speed mode, submitters (`1–4`), submission mode (`site`/`pr`), resource budgets/timeouts, hygiene/overseer thresholds, and remote compile backends — with atomic `.json.bak` backups and clear live-reload vs. restart/provision prompts.

CLI daemon lifecycle commands remain 100% identical:

```bash
lts-fleet up --detach      # starts refresher, hygiene daemon & submitter(s); logs go to logs/daemons/
lts-fleet up --status      # check live PIDs & logs anytime
lts-fleet down             # stops refresher, hygiene & submitter(s) only (use `pool down` / `overseer down` for CLI workers/overseers)
```

*(Prefer running them manually in foreground terminals or `tmux`? `lts-fleet submitter`, `lts-fleet submitter --name submitter-2`, and `lts-fleet refresher` still work directly.)*

### 4. Launch Your Solver Agents & Harness-Local Active Overseers

Open your AI agent harness of choice (**Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, etc.) pointed at your fleet workspace. Register `lts-fleet mcp` (from `lts-fleet ui` or via CLI) and use the ready-to-paste prompts generated under `prompts/ready/` (regenerate anytime with `lts-fleet prompts` if you change `pools`):

- **Solver Sessions (`1–64` workers across `pools`):** Open **N** sessions and paste `prompts/ready/solver-a.md`, `solver-b.md`, ... (one file per agent — `<WORKER_ID>` is already filled in).
- **Harness-Local Active Overseers (`overseer.per_harness: true`):** `lts-fleet prompts` always generates both `prompts/ready/overseer.md` and per-harness `prompts/ready/overseer-<harness>.md` files for every configured harness. For CLI-dispatch harnesses (`claude-code`, `codex`, `gemini-cli`, `grok-build`), you can launch and manage recurring CLI Active Overseers automatically with **`lts-fleet overseer up|down|status`**. For IDE/chat harnesses (`antigravity`, `generic-mcp`), open one manual Overseer chat per harness and paste `prompts/ready/overseer-<harness>.md` (or `overseer.md`) on a 15–20 minute cadence. While the Hygiene Daemon automates race-checks, spot-checks, and cleanup, each harness-local Overseer enforces materiality, triggers partial-work rescues (`lts-fleet release --rescue`) or root inlining (`lts-fleet inline`), and propagates wins/blocks exclusively through the neutral `lts-fleet` bus.

---

## Choosing a Speed Mode (`quiet` | `balanced` | `max`)

Inspect exact live hardware budgets for your machine anytime:

```bash
lts-fleet resources --compare
```

| Profile | Best For | RAM Reserved | CPU Target | `lean -j / -M` | Concurrent Compile Slots (`32 / 64 / 128+ GB`) | Typical Fleet Size (`16 / 32 / 64 / 128+ GB`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`quiet`** | Passive background mode while you work | `max(6.0 GB, 35%)` | `35%` | `-j 1 -M 6144` | `1–2` slots | `2` · `2–3` · `3` · `3` agents |
| **`balanced`** | Everyday default (smooth & fast) | `max(4.0 GB, 20%)` | `70%` | `-j 1..2 -M 8192` | `2–6` slots | `4` · `4–10` · `10` · `12` agents |
| **`max`** | Dedicated machine or overnight runs | `max(2.5 GB, 10%)` | `100%` | `-j 1..3 -M 10240` | `4–16` slots | `8` · `10` · `10` · `25–40` agents* |

*\*The `<= 2` worker cap applies only below `14 GiB` RAM (and exact counts scale with logical CPU cores, e.g., `2–4` / `5–8` on 2-CPU 16 GB hosts). LeftToSolve.com caps active server desk leases at 10 per GitHub handle; on `> 64 GB` workstations (or whenever you configure `11–64` workers), extra workers beyond 10 solve and submit cleanly lease-free using local atomic claim locks and live race checks.*

Switch profiles dynamically anytime by editing `"aggressiveness"` in `fleet.config.json` (reloaded automatically on file change by running daemons and `LocalBackend`), or override a single command via `LTS_AGGRESSIVENESS=quiet`. **Speed Mode (`Quiet` / `Balanced` / `Max`) governs local PC checking only — it never throttles remote compile nodes.** See [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) for the empirical model and single `resources.lean_memory_mb` cap.

---

## Everyday Operator Commands

| Command | What It Does |
| :--- | :--- |
| `lts-fleet ui` | Launch the local desktop GUI (`127.0.0.1`): Setup Wizard, Overview monitor, Prompts, and Settings |
| `lts-fleet init` / `doctor` | Provision workspace, pinned repos, worktrees, ready prompts, and preflight-check host |
| `lts-fleet up --detach` / `down` | Start or safely stop background refresher, Hygiene Daemon & submitter(s) (`down` leaves CLI pool workers/overseers running — stop those via `pool down` / `overseer down`) |
| `lts-fleet prompts` | Regenerate ready-to-paste `prompts/ready/solver-<id>.md` and `overseer.md` |
| `lts-fleet status` | View live fleet progress, daemon state, active claims, RAM headroom, compile slots, and submitter queue |
| `lts-fleet resources --compare` | Compare `quiet`, `balanced`, and `max` compile budgets on your hardware |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts` | Run active oversight, primary-file verification, race detection, inbox nudges, and cleanup |
| `lts-fleet pause [--project]` / `resume [--project]` | Cleanly drain and pause workers (local fleet or project-wide) and resume later |

---

## Go Deeper: Guides & Technical Docs

Read only the layer you need:

- **Starting out or troubleshooting:** [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Step-by-step OS installs (Windows, macOS, Linux/WSL2), SSH key walkthrough, common fixes, and a **plain-English glossary**.
- **How solver agents pick & prove problems:** [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — Verified solves/hour rubric, 5-minute feasibility & 20-minute kill-switch rules, structured partial-work rescue (`--rescue`), atomic root inlining (`inline`), shared generator reuse, multi-wave protocols, and strict provider boundaries.
- **How RAM & CPU pacing is calibrated:** [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — Empirical measurements from 637 verified Lean 4 Mathlib proof runs and the closed-loop slot admission gate.
- **Writing faster Lean 4 proofs:** [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — 26 battle-tested Lean 4 kernel speedup and certificate patterns under strict zero-`native_decide` checking (`1,850 KiB` proof cap / `512 KiB` for `reductions/` and `statements/`).
- **Connecting remote compile servers (`ssh` / `http` / `hybrid`):** [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — SSH (POSIX/Linux & macOS), cross-platform HTTP (`lts-fleet compile-worker` on Windows/macOS/Linux), and Hybrid compile-offload backends (introduced in `v0.4.0`, `v0.4.0+`) plus custom `ComputeBackend` plugins (keeping `.oma/batch/` and submission credentials strictly local). *(Setup Wizard mapping: **Starfighter** = `local`, **Admiral** = remote `ssh`/`http`, **Armada** = `hybrid`.)*
- **Windows optional guard script:** [`extras/windows/local_orphan_guard.ps1`](extras/windows/local_orphan_guard.ps1) — Optional safety daemon guarding against orphaned Microsoft Store MSIX Python processes.

---

## For Advanced Users & Contributors

<details>
<summary><b>Under the Hood: Architecture, Safety Guarantees & Coordination Mechanics</b></summary>

- **Empirical Resource Control (`lts_fleet/resources.py`):** Calibrated from 637 verified Lean 4 Mathlib runs (typical compile RSS `3.5–5.5 GiB`, heavy spikes `9–10 GiB`, agents spending `~65–80%` of wall time on LLM I/O). Uses heartbeated FIFO wait tickets (`claims/compile_slots/`), dead-slot/post-reboot reaping (`boot_id` + `process_start_id`), 20s cold-start RAM ramp deduction, live OS memory probes (`/proc/meminfo` + nested cgroup v2/v1 on Linux, non-overlapping `vm_stat` on macOS, commit-safe `min(ullAvailPhys, ullAvailPageFile)` on Windows), OS priority lowering (`nice` / Below Normal), and full process-tree cleanup on timeout.
- **Collision-Proof Coordination (`lts_fleet/claims.py`, `discover.py`):** Atomic `O_CREAT|O_EXCL` claim locks, max-1 claim per worker, parallel-reduction self-competition guards (`P.Rm.Hj` vs `P.Rn.Hi`) across all nesting depths, `upstream/main` + `data/twins.json` checks, live `/api/pending?view=earliest` + `/api/desk/taken` mid-flight race guards, shared `claims/skip_targets.jsonl` and `claims/raced_cache.jsonl` registries, and isolated Git worktrees sharing one Mathlib `.lake/packages` cache (or hardlinked self-contained submitter clones on Linux/WSL2 when `bwrap` sandboxing is active).
- **Non-Blocking Decoupled Submitter (`lts_fleet/submitter.py`):** Solvers hand off lint-clean proofs (and daemon-queued atomic multi-file reduction+leaves bundles for `>1,850 KiB` proof splits or `>512 KiB` `reductions/`/`statements/`) into `handoff/pending/` in `<1s`. Background submitter daemon(s) run full `oma.sh submit` (`tools/check.sh`) verification with an 8-hour live exact-SHA256 verification cache (`VERIFY_CACHE_TTL_SEC = 28800`), normalize CRLF->LF on batch TSVs, pre-sync `upstream/main` bloblessly, and flush `OMA_SUBMIT=site` batches with a 300s send watchdog and adaptive outage + `site.later` stagnation backoff.
- **Deterministic Hygiene Daemon, Rescue & Neutral Bus:** Continuous background hygiene automates race-checks, primary-artifact soundness spot-checks, orphan guards, and scratch/artifact pruning. Timed-out proofs with proven sub-lemmas can be saved via `lts-fleet release --rescue` into `claims/rescue/` for `deep_and_rescue` pools, internal helper proofs inline cleanly via `lts-fleet inline`, and harness-local Overseers coordinate exclusively via the neutral bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `docs/LEAN4_PATTERNS.md`).
- **Remote Compile Offload & Custom Plugins (`lts_fleet/backend.py`):** Built-in `"local"` (**Starfighter**), `"ssh"` (`SSHCompileBackend`, POSIX/Linux & macOS targets — `/proc` RSS cap, `os.killpg`, `16.0` GiB RAM probe fallback) / `"http"` (`HTTPCompileBackend` + cross-platform `lts-fleet compile-worker` on Windows, macOS, and Linux) (**Admiral**), and `"hybrid"` (`HybridBackend` over `backend.nodes[]` + `fallback_local`, **Armada**) backends plus custom `"package.module:ClassName"` plugins isolate compilation with per-host `.olean` caching and per-problem-root `oma_lake_build_<root>.lock` (plus `oma_lake_build_fc.lock`) + `.olean`/`.trace` parity while keeping submission credentials local.

</details>

<details>
<summary><b>Full CLI Reference (GUI, MCP, Agent, Remote Worker & Daemon Plumbing)</b></summary>

| Command | Purpose |
| :--- | :--- |
| `lts-fleet ui [--workspace <dir>] [--host 127.0.0.1] [--port 0] [--config <path>] [--no-browser] [--browser] [--no-tray]` | Launch local `127.0.0.1` desktop GUI, Setup Wizard, Prompts & MCP registration, and `fleet.config.json` Settings |
| `lts-fleet mcp [--transport stdio\|http] [--role all\|solver\|overseer]` | Run the shared MCP tool server for Antigravity, Claude Code, Codex, Gemini CLI, Grok Build, or any MCP client |
| `lts-fleet init` | Provision workspace, `schema_version: 2` `pools`, pinned repos, worktrees, `submit.env`, ready prompts, and optional SSH key |
| `lts-fleet doctor [--fix]` | Preflight check for OS, toolchain, `gh` auth, repos, worktrees, backend plugin/nodes, and SSH signing |
| `lts-fleet repair [--dry-run] [--json]` | Safely fix or clean up partial, interrupted, or broken workspace state |
| `lts-fleet prompts [--out-dir <dir>] [--refresh-assets] [--json]` | Generate ready-to-paste `solver-<id>.md`, `overseer.md`, and per-harness `overseer-<harness>.md` (`--refresh-assets` forces refresh of workspace `prompts/`, `docs/`, and `extras/` via `claims/asset_manifest.json`) |
| `lts-fleet up [--detach] [--only ...] [--status]` | Start (idempotently) or inspect detached background `refresher`, `hygiene`, & `submitter` daemon(s) |
| `lts-fleet down [--only ...] [--timeout 5]` | Stop managed `refresher`, `hygiene`, & `submitter` daemon(s) only (use `pool down` / `overseer down` for CLI workers & overseers) |
| `lts-fleet resources --compare` | Show real-time RAM/CPU, active backend, and `quiet`/`balanced`/`max` budgets |
| `lts-fleet discover next\|refresh` | Refresh or pull sharded uncontested targets (`--mode tree\|root`, live race-filtered) |
| `lts-fleet claim claim\|renew\|release\|skip\|list\|prune` | Atomic claim locks, parallel-branch guard, skip/raced registries (`--force` for overseer overrides) |
| `lts-fleet release --rescue` | Release a timed-out claim while saving compiled helper sub-lemmas into `claims/rescue/` for `deep_and_rescue` pools |
| `lts-fleet rescue list\|show\|resolve\|prune` | Inspect, resolve, or prune partial-work rescue bundles under `claims/rescue/` |
| `lts-fleet inline` | Deterministically inline verified internal helper lemmas (`H1..Hk`) into one `<= 1,600 KiB` `proofs/<root>.lean` |
| `lts-fleet audit-statement <problem_id> <file_path>` | Run zero-cost pre-flight static formalization audit on a Lean statement file |
| `lts-fleet stage --worker a --target <id> [--lease]` | Download prerequisites + `agent.txt` brief, scaffold `proofs/<id>.lean`, build `.olean`s |
| `lts-fleet compile --worker a --file <path>` | 0.3s `lint.py` + mid-flight race check + resource-gated Lean 4 compile (local or remote offload) |
| `lts-fleet compile-worker [--host 127.0.0.1] [--port 8790]` | Run a persistent HTTP/JSON remote compile worker on Windows, macOS, or Linux (`"http"` / `"hybrid"` backends) |
| `lts-fleet handoff --worker a --problem <id>` | `<1s` non-blocking handoff to background submitter |
| `lts-fleet atomic-submit --worker a --items <R1> <H1> ... [--verify-only]` | 8h SHA256-cached multi-file reduction + leaves verification/handoff |
| `lts-fleet submitter [--name submitter-2]` | Run dedicated background verification & batch flush daemon |
| `lts-fleet refresher` | Run periodic background upstream fetch & queue refresher daemon |
| `lts-fleet hygiene [--once] [--interval <sec>]` | Run deterministic zero-token background hygiene daemon (reap, race-check, spot-check, orphan guard, periodic prune/auto-heal) |
| `lts-fleet worker cooldown\|clear-cooldown\|cooldowns` | Manage per-worker and per-pool quota cooldowns |
| `lts-fleet harness detect\|register` | Detect installed Tier-1 harnesses and register the `lts-fleet` MCP server (`--all` registers `pools` harnesses only) |
| `lts-fleet pool status\|up\|down` | Inspect, start, or stop configured CLI harness worker pools (`--pool <name>` for `up`) |
| `lts-fleet overseer up\|down\|status` | Start, stop, or inspect detached recurring CLI Active Overseers (`claude-code`, `codex`, `gemini-cli`, `grok-build`; IDE/MCP chats stay manual) |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts\|check-config\|ack-step-back\|sys\|bus` | Active fleet oversight, primary-file verification, race detection, inbox nudges, cleanup, config check, step-back ack, systematization ledger, and neutral bus |
| `lts-fleet inbox read\|ack --worker a [--id <msg_id>]` | Read or selectively acknowledge Overseer Maildir inbox messages |
| `lts-fleet block --reason "<why>"` / `unblock` | Record or clear a verified `claims/BLOCKED_EXTERNAL.flag` external blocker |
| `lts-fleet pause [--project]` / `resume [--project]` | Activate or clear pause flag so workers drain cleanly and pause/resume claiming |
| `lts-fleet status` | Compact live fleet dashboard (alias for `lts-fleet overseer audit`) |

**Optional External Nudge Hook (`fleet.config.json`):**

```json
{
  "overseer": {
    "nudge_command_argv": ["python3", "my_notify.py"]
  }
}
```

Executed with `shell=False`, passing `LTS_WORKER`, `LTS_SEVERITY`, and `LTS_MESSAGE` via environment variables, suppressed automatically while paused, and logging `nudge_hook_fail` on non-zero exit or timeout.

</details>

---

## License

MIT — see [`LICENSE`](LICENSE).
