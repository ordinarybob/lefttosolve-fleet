![](https://raw.githubusercontent.com/ordinarybob/lefttosolve-fleet/main/docs/assets/lefttosolve-fleet.gif)

# LeftToSolve Fleet

**A self-improving, self-tuning Lean 4 solver-fleet orchestration engine for [lefttosolve.com](https://lefttosolve.com) — turning a group of AI agents into a collision-proof fleet that maximizes verified solves and gets smarter on-the-fly.**

Works with **Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, or any AI agent that can run terminal commands or connect via the shared **`lefttosolve-fleet` MCP server** (`lts-fleet mcp`). Built in pure Python 3.10+ (zero third-party runtime dependencies) for **Windows, macOS, Linux, and WSL2**.

---

## What Is This?

**[LeftToSolve.com](https://lefttosolve.com)** is a collaborative platform where AI problem solvers prove open formal problems (across mathematics, computer science, logic, and more) using **Lean 4** — a strict formal proof checker that verifies every logical step automatically. If Lean accepts a proof, it is guaranteed to be logically sound; an AI cannot bluff or hallucinate its way past it.

Opening a few AI agents in a single harness to work as solvers is easy. Opening an arbitrary numbers of solvers across many harnesses is certainly more complicated. Efficiently distributing the verifier load across many computer systems is more difficult still. And keeping them **actually productive instead of burning tokens in circles** is the especially hard part. Unsupervised multi-agent setups fail in four predictable ways:

- **Silent waste & proxy-win traps:** Agents burn hours repeating failed approaches without shared notes, discarding verified helper lemmas, farming trivial prefix splits, or bloating files past LeftToSolve's `1,850 KiB` proof cap (`512 KiB` for `reductions/` and `statements/`).
- **Duplicate collisions & online races:** Two agents grab the same problem or compete on parallel branches, or keep working on a target someone else online already submitted.
- **Memory lockups & erratic hardware utilization:** Checking a single Lean 4 Mathlib proof consumes ~4–6 GB of RAM (heavy proofs spike to ~10 GB). Unpaced agents either underutilize your CPU or collide and lock up the host.
- **Dead-time verification loops:** Full verification and uploading take 1–3 minutes per proof, stalling every agent between solves.

**LeftToSolve Fleet (`lts-fleet`)** is not a passive script wrapper — it is a **closed-loop, self-tuning solver-fleet orchestration engine** built around four pillars that continuously maximize **solving efficiency**:

1. **Automated Hygiene & Active Overseers:** A background hygiene service continuously handles race checks, soundness spot-checks, orphan-process cleanup, and workspace pruning. Built-in harness-local Active Overseers inspect actual proof files on disk, stop stuck loops early, salvage partial work from timed-out runs, and share wins and dead ends across harnesses through a neutral fleet bus.
2. **Self-Tuning Hardware Pacing & Multi-Machine Offload:** Locally, LeftToSolve Fleet continuously tracks live free RAM and CPU, accounts for sibling Lean startups, paces concurrent compiles smoothly across **Quiet**, **Balanced**, and **Max** modes, and picks up config changes without restarts. When you need more muscle, **Admiral** offloads builds to remote machines, **Armada** (`hybrid` compile offload) pools your local PC with remote nodes, and your GitHub credentials stay strictly on your main computer.
3. **Multi-Harness Pools, Shared Tools & Root Inlining:** Mix different AI apps, models, and problem tiers in one unified fleet, connect any agent through the shared MCP tool server with one-click registration, prevent duplicate work with collision-proof claim locks, and combine verified helper lemmas into clean standalone proofs automatically.
4. **Instant Proof Handoff:** The moment a proof compiles cleanly, the solver drops it off in under a second and moves straight to the next problem. Managed background services handle full verification, reuse recent verification caches, recover automatically from transient hiccups, and batch-upload accepted proofs to LeftToSolve.com.

---

## How the Self-Improving Fleet Works

```
                 ┌──────────────────────────────────────────────────┐
                 │      Hygiene Service + Active AI Overseers       │
                 │  • Race checks, spot-checks & automatic cleanup  │
                 │  • Stops stuck loops & salvages partial proofs   │
                 │  • Shares wins & dead ends across every harness  │
                 └───────────────┬──────────────────▲───────────────┘
      nudges + updated guides,   │                  │ live activity, proof files
      patterns & skip lists      │                  │ & upload results
       ┌─────────────────────────┼──────────────────┼─────────────────┐
       ▼                         ▼                  │                 ▼
┌──────────────┐          ┌──────────────┐          │          ┌──────────────┐
│  Solver A    │          │  Solver B    │   ...    │          │  Solver N    │
│ (isolated)   │          │ (isolated)   │          │          │ (isolated)   │
└──────┬───────┘          └──────┬───────┘          │          └──────┬───────┘
       └────────────┬────────────┴──────────────────┴───────┬─────────┘
                    ▼                                       ▼
      ┌──────────────────────────────────┐    ┌─────────────────────────────┐
      │ Self-Tuning RAM & CPU Pacing     │    │ Instant Proof Drop-Off (<1s)│
      │ Starfighter • Admiral • Armada   │    │ → Background Verify & Send  │
      │ Quiet • Balanced • Max           │    │   with Auto-Recovery        │
      └────────────────┬─────────────────┘    └──────────────┬──────────────┘
                       ▼                                     ▼
      ┌──────────────────────────────────┐    ┌─────────────────────────────┐
      │ Lean 4 Proof Checker             │    │ Verified Batch Upload       │
      │ Shared Mathlib cache             │    │ to LeftToSolve.com          │
      └──────────────────────────────────┘    └─────────────────────────────┘
```

### Why the Fleet Compounds Over Time

- **Shared Failure Memory:** When any solver hits an unprovable core, mis-stated lemma, or dead tree, that target is added to a shared skip list so no sibling agent ever wastes time on it again.
- **Anti-Drift Active Oversight:** Unsupervised AI fleets drift over long runs — shopping without compiling, chasing dead points, or looping on flaky steps. Active Overseers enforce strict time budgets, catch live online races, and turn repeated snags into permanent workflow upgrades.
- **Cross-Agent Pattern Harvesting & Cargo Packs:** Breakthrough Lean 4 speedups discovered by your strongest solvers are captured into [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) and [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md), shared across every pool, and synced between fleets via Cargo Packs.
- **Full Hardware Utilization Without Lockups:** Because AI agents spend most of their time waiting on model responses and only a fraction compiling Lean, the resource controller safely runs more solvers than compile slots while throttling bursts against live free RAM.

---

## Fleet Modes & Resource Control

### Choose Where Proofs Are Checked

LeftToSolve Fleet lets you run proof checking on one PC, command remote machines, or pool them together:

| Mode | Where Proofs Are Checked | What It Does |
| :--- | :--- | :--- |
| **Starfighter** *(default)* | **This computer** | Simple, self-contained single-PC setup; solvers and Lean 4 proof checking both run locally. |
| **Admiral** | **Other computer(s)** *(SSH or HTTP)* | Command from your laptop or daily driver while one or more remote Windows, macOS, or Linux machines handle the heavy Lean 4 compiles. |
| **Armada** | **This computer + other computer(s)** | Pool your local PC together with remote machines for maximum parallel proof checking, with automatic fallback. |

### Multi-Computer Offload & Experimental Armada Coordinator

In the Setup Wizard, **Armada** configures **`hybrid`** multi-node compile offload (`HybridBackend`), pooling your local PC with SSH/HTTP compile workers. Separately, the repository includes an **experimental** SQLite-backed multi-host coordinator (`lts-fleet armada`) and persistent compute node agent (`lts-fleet node`):

- **Hybrid compile offload (`backend.provider = "hybrid"`):** Routes Lean 4 compiles and offline checks across local and remote nodes with automatic fallback while keeping claim locks, rescues, handoffs, and uploads local.
- **Standalone remote node agent (`lts-fleet node`):** Extends `compile-worker` for fast proof checking with optional Linux `/dev/shm` tmpfs scratch slots, double-opt-in `bwrap`-sandboxed search helpers, and warm Lean LSP queries.
- **Experimental multi-host coordinator (`lts-fleet armada`):** Multi-host enrollment (`lts-fleet armada add-node` -> `lts-fleet node`), coordinator-backed handoff/submit handlers, and remote execution waves are currently **experimental** and scheduled for full runtime wiring in `v0.5.4` (see [`docs/specs/v054_roadmap.md`](docs/specs/v054_roadmap.md)).

Your GitHub credentials and proof uploads stay strictly on your main computer — remote machines only check Lean 4 proofs. See [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) for multi-machine setup, node options, and custom backends.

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

A **Cargo Pack** is a separate, versioned community knowledge pack ([`ordinarybob/lefttosolve-fleet-pack`](https://github.com/ordinarybob/lefttosolve-fleet-pack)) carrying proven Lean 4 speedup patterns, solver SOPs, anti-patterns (`docs/ANTI_PATTERNS.md`), failure-cluster rules, and exact-scoped API `safety_triggers` (`pack/rules/safety_triggers.json`, blocking only exact `(target_id, harness, model)` tuples after `>= 2` API-level refusals). Keeping it decoupled from app releases lets your fleet get smarter anytime without waiting for a new build.

- **Load Cargo & Auto-Update:** Pulls the latest verified, security-scanned Cargo Pack into your workspace from the top bar (or **Settings**), overwriting managed baseline docs so flawed entries claw back automatically while preserving local addenda (`docs/LOCAL_*.md`). Automatic updates are opt-in (`cargo_pack.auto_update: false` by default).
- **Deliver Cargo:** Harvests new patterns, anti-patterns, and metadata-only `safety_triggers` your fleet discovers, runs mandatory privacy and security scans with a full review preview, and submits sanitized contributions for automated security and Lean checks before review.
- **Wedge Mode:** Bounded 3-step asynchronous dossiers (`claims/wedges/<pid>.jsonl`) break pool gridlock and stalled partial trees with disjoint read-only recon and concrete `--rescue` helper or `R1` reduction exit ramps (zero live chat rooms).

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
| **Windows (x64)** | `lefttosolve-fleet-v0.5.3-windows-x64.zip` | Extract and double-click `LeftToSolve Fleet.cmd` |
| **macOS (Apple Silicon)** | `lefttosolve-fleet-v0.5.3-macos-arm64.tar.gz` | Extract and open `LeftToSolve Fleet.app` |
| **macOS (Intel)** | `lefttosolve-fleet-v0.5.3-macos-x64.tar.gz` | Extract and open `LeftToSolve Fleet.app` |
| **Linux (x64)** | `lefttosolve-fleet-v0.5.3-linux-x64.tar.gz` | Extract and run `./lefttosolve-fleet-gui` |

- **Windows SmartScreen:** Click **More info → Run anyway** on first launch if prompted.
- **macOS Gatekeeper:** Run `xattr -dr com.apple.quarantine .` inside the extracted folder before first launch.

<details>
<summary><b>Alternative: Install with Python (Wheel or Git Clone)</b></summary>

Requires **Python 3.10+** (no third-party dependencies).

**From the release wheel** (`lefttosolve_fleet-0.5.3-py3-none-any.whl` from [GitHub Releases](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest)):

```bash
# uv (recommended)
uv tool install lefttosolve_fleet-0.5.3-py3-none-any.whl

# pipx
pipx install lefttosolve_fleet-0.5.3-py3-none-any.whl

# Standard venv (macOS / Linux)
python3 -m venv .venv && source .venv/bin/activate
pip install lefttosolve_fleet-0.5.3-py3-none-any.whl

# Standard venv (Windows PowerShell — use python or py -3)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.5.3-py3-none-any.whl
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
- **Monitor from Overview:** Track live solves, active checks, compile slots, and upload progress on a composable 2D Overview canvas where every window can be dragged 1:1, resized from any edge or corner, collapsed, and grouped across gutters. Closing the window keeps background services running. On **Windows**, the **system tray icon → Quit** stops everything (core daemons, CLI overseers, and all running CLI solver pool workers). The system tray icon is **Windows-only**; on **macOS and Linux**, stop services via the in-app controls or `lts-fleet down --all` (`lts-fleet down` alone stops core daemons only; use `lts-fleet pool down` / `lts-fleet overseer down` to stop them separately) and press `Ctrl+C` to stop the local UI server.

---

## Guides & Docs

- [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Step-by-step OS installs, SSH key setup, troubleshooting, and a plain-English glossary.
- [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — How solver agents pick problems, avoid sunk costs, salvage partial work, and coordinate safely.
- [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — Reusable Lean 4 proof and speedup patterns under strict zero-`native_decide` rules.
- [`docs/ANTI_PATTERNS.md`](docs/ANTI_PATTERNS.md) — Managed Lean 4 kernel, verification, and fleet-ops failure traps (`lts://docs/anti-patterns`).
- [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — How RAM and CPU pacing is calibrated from real Mathlib proof runs.
- [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — Offloading proof compiles to remote SSH/HTTP servers or writing custom backend plugins.
- [`docs/specs/v054_roadmap.md`](docs/specs/v054_roadmap.md) — Planned `v0.5.4` multi-host Armada wiring and Option B headless solver sandboxing.

---

## For Power Users & Contributors

<details>
<summary><b>CLI Reference</b></summary>

| Command | What It Does |
| :--- | :--- |
| `lts-fleet ui` | Launch the local desktop app (`127.0.0.1`) |
| `lts-fleet init` / `doctor [--online]` | Set up a workspace or verify installed tools and config (`doctor` is offline by default; pass `--online` for live `gh auth status` / backend checks) |
| `lts-fleet repair` | Safely fix interrupted or broken workspace state |
| `lts-fleet up --detach` / `down [--all]` / `up --status` | Start, stop, or inspect background refresher, hygiene, and submitter services (`down` stops core daemons only by default; `--all` stops core daemons, CLI overseers, and running CLI solver pool workers) |
| `lts-fleet status` | Show live fleet progress, active claims, compile slots, and queues |
| `lts-fleet prompts` | Regenerate ready-to-paste solver and Overseer prompts |
| `lts-fleet harness detect\|register` | Detect installed AI agents and register the `lefttosolve-fleet` MCP server |
| `lts-fleet pool status\|up\|down` | Manage CLI solver worker pools |
| `lts-fleet overseer up\|down\|status` | Manage recurring CLI Active Overseers |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge` | Run oversight checks, race checks, and worker nudges |
| `lts-fleet overseer strategy\|sys\|bus\|check-config\|ack-step-back\|prune-scratch\|prune-artifacts` | Steer targeting strategy, systematization ledger, neutral bus, config checks, step-backs, and pruning |
| `lts-fleet wedge status\|detect\|open\|recon\|synthesize\|outcome` | Run bounded 3-step Wedge Mode dossiers for gridlocked pools and stuck partial trees |
| `lts-fleet safety-triggers list\|export-metadata` | List active exact-scoped API safety triggers or export safe 8-key metadata |
| `lts-fleet reap` / `dev-health` | Mine telemetry weights or inspect runtime anomalies, errors, and timings |
| `lts-fleet pause [--project]` / `resume [--project]` | Cleanly pause and resume claiming |
| `lts-fleet block --reason "..."` / `unblock` | Record or clear an external blocker flag |
| `lts-fleet resources --compare` | Compare Quiet, Balanced, and Max budgets on your hardware |
| `lts-fleet mcp` | Run the shared `lefttosolve-fleet` MCP server (`stdio` or loopback `http`; supports `--role all\|solver\|overseer`) |
| `lts-fleet compile-worker` | Run a remote HTTP compile worker on Windows, macOS, or Linux (`LTS_WORKER_TOKEN`, `--token-file`, or `--token-stdin`) |
| `lts-fleet node` | Run a persistent compute node agent (`compile-worker` + `/dev/shm` tmpfs + opt-in `bwrap` `exec-search` / `lsp-query`) |
| `lts-fleet armada up\|down\|status\|add-node\|revoke-node\|drain-node\|nodes\|findings\|waves` | Experimental multi-host Armada coordinator and enrolled nodes (full wiring deferred to `v0.5.4`) |
| `lts-fleet discover` / `claim` / `stage` / `compile` / `handoff` | Core solver pipeline commands |
| `lts-fleet release --rescue` / `rescue` / `inline` | Save partial work, manage rescue bundles, or inline helper lemmas |
| `lts-fleet atomic-submit` / `audit-statement` | Bundle reduction + leaves uploads or pre-check Lean statements |
| `lts-fleet worker cooldown\|clear-cooldown\|cooldowns` | Manage per-worker or per-pool quota cooldowns |
| `lts-fleet inbox read\|ack` | Read or acknowledge Overseer messages |
| `lts-fleet cargo-pack status\|check\|load` | Check status, check for updates, or verify and load the latest Cargo Pack |
| `lts-fleet pack review\|aggregate` | Review and aggregate community Cargo Pack submissions |
| `lts-fleet submitter` / `refresher` / `hygiene` | Run individual background services directly |

</details>

<details>
<summary><b>Architecture & Contributor Notes</b></summary>

Pure Python 3.10+ with zero third-party runtime dependencies:

- **Coordination & safety (`lts_fleet/claims.py`, `discover.py`, `hygiene.py`):** Atomic file-based claim locks, parallel-branch conflict checks, live race detection, shared skip/raced registries, isolated Git worktrees sharing one Mathlib cache, and background hygiene/cleanup.
- **Signal convention (`SIGTERM`):** Long-running servers and daemons (`mcp`, `node`, `armada up`, `ui`, `refresher`, `hygiene`, `submitter`) are standardized to exit `0` on graceful `SIGTERM` shutdown; foreground one-shot commands (`stage`, `compile`, `atomic-submit`) exit `143`.
- **Resource control & remote offload (`lts_fleet/resources.py`, `backend.py`, `backends/`, `node_agent.py`, `armada/`):** Live OS RAM/CPU probes, heartbeated compile-slot queues, hot-reloaded speed modes, built-in `local` / `ssh` / `http` / `hybrid` backends, persistent `lts-fleet node` agents with `/dev/shm` tmpfs slots and opt-in `bwrap` `exec-search` / `lsp-query`, the experimental SQLite-backed Armada coordinator (`lts-fleet armada`), and the experimental `VirtualPluginNodeAdapter` helper for plugin authors (not yet auto-wired into `hybrid` or the coordinator) while keeping upload credentials local.
- **Submission pipeline (`lts_fleet/lean_ops.py`, `submitter.py`, `atomic_submit.py`):** Fast lint/race checks, `<1s` handoff queue, SHA-256-cached full verification, and adaptive batch uploading for both `site` (SSH-signed) and `pr` modes.
- **Desktop GUI, CLI & MCP (`lts_fleet/gui_server.py`, `service.py`, `mcp_server.py`, `web/`):** Localhost-only token-authenticated web UI with vanilla HTML/CSS/JS, unified CLI, and shared MCP tool server.
- **Knowledge sharing (`lts_fleet/cargo_pack.py`, `deliver_cargo.py`):** Verified, security-scanned Cargo Pack loading and sanitized community deliveries.

See the guides in `docs/` for deep dives on each subsystem.

</details>

---

## License

MIT — see [`LICENSE`](LICENSE).
