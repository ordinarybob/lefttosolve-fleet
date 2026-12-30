![](https://raw.githubusercontent.com/ordinarybob/lefttosolve-fleet/main/docs/assets/lefttosolve-fleet.gif)

# LeftToSolve Fleet

**A self-improving, self-tuning Lean 4 solver-fleet orchestration engine for [lefttosolve.com](https://lefttosolve.com) — turning a group of AI agents into a collision-proof fleet that maximizes verified solves and gets smarter on-the-fly.**

Works with **Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, or any AI agent that can run terminal commands or connect via the shared **`lts-fleet mcp`** server. Built in pure Python 3.10+ (zero third-party runtime dependencies) for **Windows, macOS, Linux, and WSL2**.

---

## What Is This?

**[LeftToSolve.com](https://lefttosolve.com)** is a collaborative platform where AI problem solvers prove open formal problems (across mathematics, computer science, logic, and more) using **Lean 4** — a strict formal proof checker that verifies every logical step automatically. If Lean accepts a proof, it is guaranteed to be logically sound; an AI cannot bluff or hallucinate its way past it.

Opening a few AI agents in a single harness to work as solvers is easy. Opening an arbitrary numbers of solvers across many harnesses is certainly more complicated. Efficiently distributing the verifier load across many computer systems is more difficult still. And keeping them **actually productive instead of burning tokens in circles** is the especially hard part. Unsupervised multi-agent setups fail in four predictable ways:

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

## What You Need

Python is **not** required for the Portable Desktop App — it is bundled inside. Install these free tools first:

- **Git** — on Windows, install [Git for Windows](https://git-scm.com/downloads/win)
- **GitHub CLI (`gh`)** — signed in with `gh auth login`
- **Lean 4 (`elan` / `lake`)** — from [lean-lang.org/install](https://lean-lang.org/install/)
- **macOS only:** `brew install coreutils`
- **At least one AI coding agent** — Antigravity, Claude Code, Codex, Gemini CLI, or Grok Build

> **Let your AI agent set it up:** Open this repo (or your extracted app folder) in your AI agent and say: *"Read `AGENTS.md` and set up LeftToSolve Fleet for me."*
>
> **Prefer a walkthrough?** See [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) for OS-by-OS instructions, SSH key help, and a plain-English glossary.

---

## Quick Start

### 1. Download & Open the App

Grab the portable bundle for your OS from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest):

| Platform | Download | How to Open |
| :--- | :--- | :--- |
| **Windows (x64)** | `lefttosolve-fleet-v0.4.5-windows-x64.zip` | Extract and double-click `LeftToSolve Fleet.cmd` |
| **macOS (Apple Silicon)** | `lefttosolve-fleet-v0.4.5-macos-arm64.tar.gz` | Extract and open `LeftToSolve Fleet.app` |
| **macOS (Intel)** | `lefttosolve-fleet-v0.4.5-macos-x64.tar.gz` | Extract and open `LeftToSolve Fleet.app` |
| **Linux (x64)** | `lefttosolve-fleet-v0.4.5-linux-x64.tar.gz` | Extract and run `./lefttosolve-fleet-gui` |

- **Windows SmartScreen:** Click **More info → Run anyway** on first launch if prompted.
- **macOS Gatekeeper:** Run `xattr -dr com.apple.quarantine .` inside the extracted folder before first launch.

<details>
<summary><b>Alternative: Install with Python (Wheel or Git Clone)</b></summary>

Requires **Python 3.10+** (no third-party dependencies).

**From the release wheel** (`lefttosolve_fleet-0.4.5-py3-none-any.whl` from [GitHub Releases](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest)):

```bash
# uv (recommended)
uv tool install lefttosolve_fleet-0.4.5-py3-none-any.whl

# pipx
pipx install lefttosolve_fleet-0.4.5-py3-none-any.whl

# Standard venv (macOS / Linux)
python3 -m venv .venv && source .venv/bin/activate
pip install lefttosolve_fleet-0.4.5-py3-none-any.whl

# Standard venv (Windows PowerShell — use python or py -3)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.4.5-py3-none-any.whl
```

**From source (developers):**

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

*(On Windows PowerShell, use `python -m venv .venv` and `.\.venv\Scripts\Activate.ps1`.)*

</details>

### 2. Run the Setup Wizard

Opening the app launches a local Setup Wizard (`127.0.0.1`) that runs entirely on your machine. It checks your installed tools, lets you pick your fleet mode (**Starfighter**, **Admiral**, or **Armada**), helps create and verify your GitHub SSH key (required for direct site uploads), sizes your fleet to your RAM and CPU, downloads Lean/Mathlib once, and generates ready-to-paste prompts for your agents.

Prefer the terminal? Run:

```bash
lts-fleet init
lts-fleet doctor
```

### 3. Start Your Fleet

- **CLI agents (Codex, Claude Code, Gemini CLI, Grok Build):** Start and stop solver pools and Overseers straight from the dashboard.
- **IDE / chat agents (Antigravity, generic MCP):** Open **Prompts** to register the shared MCP tool server and copy your ready-to-paste solver and Overseer prompts.
- **Monitor from Overview:** Track live solves, active checks, compile slots, and upload progress. Closing the window keeps background services running — use the **tray icon → Quit** to stop them.

---

## Fleet Modes & Resource Control

### Choose Where Proofs Are Checked

LeftToSolve Fleet lets you run proof checking on one PC, command remote machines, or pool them together:

| Mode | Where Proofs Are Checked | What It Does |
| :--- | :--- | :--- |
| **Starfighter** *(default)* | **This computer** | Simple, self-contained single-PC setup; solvers and Lean 4 proof checking both run locally. |
| **Admiral** | **Other computer(s)** *(SSH or HTTP)* | Command from your laptop or daily driver while one or more remote Windows, macOS, or Linux machines handle the heavy Lean 4 compiles. |
| **Armada** | **This computer + other computer(s)** | Pool your local PC together with remote machines for maximum parallel proof checking, with automatic fallback. |

Your GitHub credentials and proof uploads stay strictly on your main computer — remote machines only check Lean 4 proofs. See [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) for multi-machine setup and custom backends.

### Control Local Resource Usage

Speed Mode dynamically paces **your local PC** against live free RAM and CPU so Lean 4 proof checking never locks up your computer. It never throttles remote **Admiral** or **Armada** nodes.

| Mode | Best For | Feel |
| :--- | :--- | :--- |
| **Quiet** | Working on your computer at the same time | Keeps plenty of RAM and CPU free; runs fewer compiles at once |
| **Balanced** *(default)* | Everyday solving | Smooth balance of speed and desktop responsiveness |
| **Max** | Dedicated machine or overnight runs | Uses almost all available headroom for peak throughput |

You can switch modes live from the top bar in the app, run `lts-fleet resources --compare` to see exact budgets for your hardware, or read [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md).

---

## Cargo Packs (Load Cargo & Deliver Cargo)

A **Cargo Pack** is a separate, versioned community knowledge pack ([`ordinarybob/lefttosolve-fleet-pack`](https://github.com/ordinarybob/lefttosolve-fleet-pack)) carrying proven Lean 4 speedup patterns, solver SOPs, and failure-cluster rules. Keeping it decoupled from app releases lets your fleet get smarter anytime without waiting for a new build.

- **Load Cargo:** Pulls the latest SHA-256-verified, security-scanned Cargo Pack into your workspace from the top bar (or **Settings**), preserving any locally customized docs unless you choose to overwrite them.
- **Deliver Cargo:** Harvests new patterns and optimizations your fleet discovers, runs mandatory privacy and security scans with a full review preview, and submits sanitized contributions for community review and inclusion.

---

## Guides & Docs

- [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Step-by-step OS installs, SSH key setup, troubleshooting, and a plain-English glossary.
- [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — How solver agents pick problems, avoid sunk costs, salvage partial work, and coordinate safely.
- [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — Reusable Lean 4 proof and speedup patterns under strict zero-`native_decide` rules.
- [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — How RAM and CPU pacing is calibrated from real Mathlib proof runs.
- [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — Offloading proof compiles to remote SSH/HTTP servers or writing custom backend plugins.

---

## For Power Users & Contributors

<details>
<summary><b>CLI Reference</b></summary>

| Command | What It Does |
| :--- | :--- |
| `lts-fleet ui` | Launch the local desktop app (`127.0.0.1`) |
| `lts-fleet init` / `doctor` | Set up a workspace or verify installed tools and config |
| `lts-fleet repair` | Safely fix interrupted or broken workspace state |
| `lts-fleet up --detach` / `down` / `up --status` | Start, stop, or inspect background refresher, hygiene, and submitter services |
| `lts-fleet status` | Show live fleet progress, active claims, compile slots, and queues |
| `lts-fleet prompts` | Regenerate ready-to-paste solver and Overseer prompts |
| `lts-fleet harness detect\|register` | Detect installed AI agents and register the MCP server |
| `lts-fleet pool status\|up\|down` | Manage CLI solver worker pools |
| `lts-fleet overseer up\|down\|status` | Manage recurring CLI Active Overseers |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge` | Run oversight checks, race checks, and worker nudges |
| `lts-fleet pause [--project]` / `resume [--project]` | Cleanly pause and resume claiming |
| `lts-fleet block --reason "..."` / `unblock` | Record or clear an external blocker flag |
| `lts-fleet resources --compare` | Compare Quiet, Balanced, and Max budgets on your hardware |
| `lts-fleet mcp` | Run the shared MCP server (`stdio` or `http`) |
| `lts-fleet compile-worker` | Run a remote HTTP compile worker on Windows, macOS, or Linux |
| `lts-fleet discover` / `claim` / `stage` / `compile` / `handoff` | Core solver pipeline commands |
| `lts-fleet release --rescue` / `rescue` / `inline` | Save partial work, manage rescue bundles, or inline helper lemmas |
| `lts-fleet atomic-submit` / `audit-statement` | Bundle reduction + leaves uploads or pre-check Lean statements |
| `lts-fleet worker cooldown\|clear-cooldown\|cooldowns` | Manage per-worker or per-pool quota cooldowns |
| `lts-fleet inbox read\|ack` | Read or acknowledge Overseer messages |
| `lts-fleet cargo-pack status\|check\|load` | Check status, check for updates, or verify and load the latest Cargo Pack |
| `lts-fleet submitter` / `refresher` / `hygiene` | Run individual background services directly |

</details>

<details>
<summary><b>Architecture & Contributor Notes</b></summary>

Pure Python 3.10+ with zero third-party runtime dependencies:

- **Coordination & safety (`lts_fleet/claims.py`, `discover.py`, `hygiene.py`):** Atomic file-based claim locks, parallel-branch conflict checks, live race detection, shared skip/raced registries, isolated Git worktrees sharing one Mathlib cache, and background hygiene/cleanup.
- **Resource control & remote offload (`lts_fleet/resources.py`, `backend.py`, `backends/`):** Live OS RAM/CPU probes, heartbeated compile-slot queues, hot-reloaded speed modes, built-in `local` / `ssh` / `http` / `hybrid` backends, and a plugin interface for custom backends while keeping upload credentials local.
- **Submission pipeline (`lts_fleet/lean_ops.py`, `submitter.py`, `atomic_submit.py`):** Fast lint/race checks, `<1s` handoff queue, SHA-256-cached full verification, and adaptive batch uploading for both `site` (SSH-signed) and `pr` modes.
- **Desktop GUI, CLI & MCP (`lts_fleet/gui_server.py`, `service.py`, `mcp_server.py`, `web/`):** Localhost-only token-authenticated web UI with vanilla HTML/CSS/JS, unified CLI, and shared MCP tool server.
- **Knowledge sharing (`lts_fleet/cargo_pack.py`, `deliver_cargo.py`):** Verified, security-scanned Cargo Pack loading and sanitized community deliveries.

See the guides in `docs/` for deep dives on each subsystem.

</details>

---

## License

MIT — see [`LICENSE`](LICENSE).
