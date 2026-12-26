# LeftToSolve Fleet

**A self-improving, self-tuning Lean 4 solver-fleet orchestration engine for [lefttosolve.com](https://lefttosolve.com) — turning a group of AI coding agents into a collision-proof fleet that maximizes realized points per hour and gets smarter every cycle.**

Works with **Claude Code, Codex, Antigravity, Gemini CLI, Cursor**, or any coding agent that can run terminal commands. Built in pure Python 3.10+ (zero third-party runtime dependencies) for **Windows, macOS, Linux, and WSL2**.

---

## What Is This?

**[LeftToSolve.com](https://lefttosolve.com)** is a collaborative platform where humans and AI agents prove open math problems using **Lean 4** — a strict mathematical proof checker that verifies every logical step automatically. If Lean accepts a proof, it is guaranteed to be mathematically sound; an AI cannot bluff or hallucinate its way past it.

Opening 4, 6, 8 or more AI coding agents (`lts-fleet init` configures **1–64** solver workspaces — defaulting up to 10 on `<= 64 GB` hosts to match LeftToSolve's 10-lease cap, and scaling smoothly past 10 lease-free on larger workstations) is easy. Keeping them **actually productive instead of burning tokens in circles** is the hard part. Unsupervised multi-agent setups fail in four predictable ways:

- **Silent waste & proxy-win traps:** Agents burn hours spinning on impossible leaves, browsing without compiling, chasing high-bounty helper lemmas on unsolvable open conjectures that earn `0` realized points, or bloating files past LeftToSolve's 512 KiB cap.
- **Duplicate collisions & online races:** Two agents grab the same problem or compete on parallel branches, or keep working on a target someone else online already submitted.
- **Memory lockups & erratic hardware utilization:** Checking a single Lean 4 Mathlib proof consumes ~4–6 GB of RAM (heavy proofs spike to ~10 GB). Unpaced agents either underutilize your CPU or collide and lock up the host.
- **Dead-time verification loops:** Full verification and uploading take 1–3 minutes per proof, stalling every agent between solves.

**LeftToSolve Fleet (`lts-fleet`)** is not a passive script wrapper — it is a **closed-loop, self-tuning solver-fleet orchestration engine** built around four pillars that continuously maximize realized points per hour:

1. **Built-In Active Overseer (Self-Improving Optimality Maximizer):** The brain of the fleet (`prompts/OVERSEER_PROMPT.md` + `lts-fleet overseer`). Every 15–20 minutes, it skeptically audits actual `.lean` proof files on disk (never trusting agent self-reports), catches external online races mid-flight, kills sunk-cost loops and zero-realized-point proxy traps, sends surgical inbox corrections, and **compounds every lesson across the whole fleet**: dead ends logged by one solver immediately inoculate every sibling via `claims/skip_targets.jsonl`, recurring friction (`>= 2` times) gets converted into durable guardrail/config/SOP fixes instead of repeated reminders, and winning proof or kernel-speedup patterns get harvested into `docs/FLEET_SOP.md` and `docs/LEAN4_PATTERNS.md` so the fleet gets faster and sharper over time.
2. **Closed-Loop Self-Tuning Resource Controller (`CompileSlotGate` + `quiet` | `balanced` | `max`):** Calibrated from 637 verified Mathlib runs. Rather than using brittle static caps, it continuously probes live OS/cgroup/commit-safe RAM, accounts for the 20-second cold-start memory ramp of sibling Lean runs, dynamically paces concurrent compiles through a FIFO slot gate so 9–10 GiB spikes never freeze your machine, auto-reaps dead/post-reboot locks, and hot-reloads profile changes from `fleet.config.json` with zero restarts.
3. **Collision-Proof Desks & Realized-Points Dispatch:** Every agent works in an isolated Git worktree sharing one Mathlib cache, pulls sharded queues biased toward **realized points/hour** (direct depth-0 roots, own partial trees, and shallow closable trees), and acquires atomic `O_CREAT|O_EXCL` claim locks that block teammate collisions, twin overlap, and parallel-branch self-competition.
4. **Zero-Wait Non-Blocking Submission Pipeline (`<1s` Handoff):** The moment a proof compiles cleanly, the solver hands it off in under a second and sweeps the next sibling leaf while managed background daemons (`lts-fleet up --detach`) run full verification, auto-recover from transient hiccups, and flush `OMA_SUBMIT=site` batches with adaptive backoff.

---

## How the Self-Improving Fleet Works

```
                 ┌──────────────────────────────────────────────────────┐
                 │  Built-In Active Overseer (Optimality Maximizer)     │
                 │  • Independently audits actual .lean files on disk   │
                 │  • Kills stuck loops, online races & 0-pt proxy wins │
                 │  • Harvests wins & fixes into shared SOP / patterns  │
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
- **Cross-Agent Pattern Harvesting:** Breakthrough Lean 4 kernel speedups and proof techniques discovered by top-performing solvers are codified into [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) (already seeded with 14 production-verified patterns giving 30–50× kernel speedups) and [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) so every solver benefits immediately.
- **Self-Tuning Hardware Saturation:** Because AI agents spend ~65–80% of wall time thinking on LLM calls and only ~20–35% compiling, `CompileSlotGate` safely oversubscribes agents (`~2×` compile slots) while dynamically throttling bursts against live free RAM — delivering maximum throughput without OOM-thrashing your machine.

---

## Prerequisites at a Glance

Before running `lts-fleet init`, make sure you have these free tools installed:

1. **Python 3.10+** — standard installer or `uv` *(on Windows, avoid the Microsoft Store MSIX `WindowsApps\python.exe` stub so cancelled scripts cannot linger as orphans)*.
2. **Git** — on Windows, **Git for Windows** provides Git Bash automatically *(WSL `System32\bash.exe` is rejected automatically)*.
3. **GitHub CLI (`gh`)** — signed in via `gh auth login`, with a fork of `lefttosolve2/open-math-agents` *(`lts-fleet init` can create/connect your fork automatically)*.
4. **Lean 4 (`elan` / `lake`)** — installed on `PATH` or `~/.elan/bin` ([elan.lean-lang.org](https://elan.lean-lang.org)).
5. **OS utilities:**
   - **macOS:** `brew install coreutils` *(required for `gtimeout`, which `lts-fleet` shims as `timeout` automatically)*, plus `curl` and `ssh-keygen`.
   - **Linux / WSL2:** `bash`, `curl`, `python3 >= 3.10`, `timeout`, `ssh-keygen` *(optional `bubblewrap` / `bwrap` for sandboxed checks — `init` provisions self-contained submitter checkouts automatically)*.
   - **Windows:** `curl` and `ssh-keygen` (bundled with Windows / Git for Windows).
6. **GitHub SSH Authentication Key (required for default `site` upload mode):** Default `submission.mode` is `"site"`, which signs uploads with an SSH key published at `https://github.com/<your-handle>.keys`. `lts-fleet init --generate-ssh-key` creates one for you to upload at [github.com/settings/ssh/new](https://github.com/settings/ssh/new) (**Key Type: Authentication Key**). *(If you prefer slower Pull Request uploads instead, set `"mode": "pr"` under `"submission"` in `fleet.config.json`.)*

> **New to any of these?** Follow the copy-paste, OS-by-OS setup walkthrough and plain-English glossary in **[`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)**.

---

## Quick Start

### 1. Install `lts-fleet`

**Option A — Install from the `v0.2.0` Release Wheel (Recommended, Zero Dependencies):**

Download `lefttosolve_fleet-0.2.0-py3-none-any.whl` from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest) (or install directly from Git), then install into an isolated tool environment or virtual environment (PEP 668 safe on modern Linux/macOS):

```bash
# With uv:
uv tool install lefttosolve_fleet-0.2.0-py3-none-any.whl

# Or with pipx:
pipx install lefttosolve_fleet-0.2.0-py3-none-any.whl

# Or in a standard Python virtual environment:
python3 -m venv .venv
# Linux / macOS / WSL2:  source .venv/bin/activate
# Windows PowerShell:    .\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.2.0-py3-none-any.whl
```

<details>
<summary><b>Option B — Editable Install from a Git Clone (Developers)</b></summary>

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
python3 -m venv .venv
# Linux / macOS / WSL2:  source .venv/bin/activate
# Windows PowerShell:    .\.venv\Scripts\Activate.ps1
pip install -e .
```

*(Zero third-party packages are installed. You can also run via `python -m lts_fleet`, though agent prompts invoke `lts-fleet` on `PATH` — add a shell alias or use a venv/pipx/uv install first.)*

</details>

### 2. Guided Setup & Health Check (One Time)

```bash
lts-fleet init
lts-fleet doctor
```

`lts-fleet init` measures your computer's RAM and CPU cores, shows exact `quiet` / `balanced` / `max` compile budgets for your hardware, writes `fleet.config.json`, clones `open-math-agents` (blobless partial clone pointing `origin` to your fork and `upstream` to `lefttosolve2/open-math-agents`) and `formal-conjectures` pinned to `data/catalog.json`'s exact `upstreamCommit`, warms the Mathlib `.olean` cache once, creates isolated worker worktrees sharing one `.lake/packages` cache, writes `submit.env`, generates ready-to-paste prompts in `prompts/ready/`, and optionally generates your SSH upload key.

Upload your SSH public key at [github.com/settings/ssh/new](https://github.com/settings/ssh/new) as an **Authentication Key**, then confirm `lts-fleet doctor` reports `0 error(s)`.

<details>
<summary><b>Headless / Automated Setup Flags</b></summary>

```bash
lts-fleet init --non-interactive --handle <YOUR_GITHUB_HANDLE> --aggressiveness balanced --workers 4 --submitters 1 --generate-ssh-key
```

</details>

### 3. Start the Background Daemons (One Command)

Start the queue refresher and all configured background submitter daemon(s) in detached mode with a single command:

```bash
lts-fleet up --detach      # starts refresher + configured submitter(s); logs go to logs/daemons/
lts-fleet up --status      # check live PIDs & logs anytime
lts-fleet down             # cleanly stop managed daemons using exact PID+boot verification
```

*(Prefer running them manually in foreground terminals or `tmux`? `lts-fleet submitter`, `lts-fleet submitter --name submitter-2`, and `lts-fleet refresher` still work directly.)*

### 4. Launch Your Solver Agents & Built-In Active Overseer

Open your coding agent of choice (**Claude Code, Codex, Antigravity, Gemini CLI, Cursor**, etc.) pointed at your fleet workspace. `lts-fleet init` already generated ready-to-paste prompts under `prompts/ready/` (regenerate anytime with `lts-fleet prompts` if you change worker count):

- **Solver Sessions (`1–64` workers):** Open **N** sessions and paste `prompts/ready/solver-a.md`, `solver-b.md`, ... (one file per agent — `<WORKER_ID>` is already filled in).
- **Active Overseer Session (Core Pillar):** Open one dedicated session with `prompts/ready/overseer.md` running on a 15–20 minute cadence so it independently inspects `.lean` files on disk (`spot-check`), catches online races (`race-check --auto-nudge`), and nudges stuck or drifting solvers before compute is wasted.

---

## Choosing a Speed Mode (`quiet` | `balanced` | `max`)

Inspect exact live hardware budgets for your machine anytime:

```bash
lts-fleet resources --compare
```

| Profile | Best For | RAM Reserved | CPU Target | `lean -j / -M` | Concurrent Compile Slots (`32 / 64 / 128+ GB`) | Typical Fleet Size (`16 / 32 / 64 / 128+ GB`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`quiet`** | Passive background mode while you work | `max(6.0 GB, 35%)` | `35%` | `-j 1 -M 6144` | `1–2` slots | `1–2` · `2` · `3` · `3` agents |
| **`balanced`** | Everyday default (smooth & fast) | `max(4.0 GB, 20%)` | `70%` | `-j 1..2 -M 8192` | `2–6` slots | `2` · `4–6` · `8–10` · `12` agents |
| **`max`** | Dedicated machine or overnight runs | `max(2.5 GB, 10%)` | `100%` | `-j 1..3 -M 10240` | `4–16` slots | `2` · `6–8` · `10` · `16–40` agents* |

*\*LeftToSolve.com caps active server desk leases at 10 per GitHub handle. On >64 GB workstations (or whenever you configure `11–64` workers), extra workers beyond 10 solve and submit cleanly lease-free using local atomic claim locks and live race checks.*

Switch profiles dynamically anytime by editing `"aggressiveness"` in `fleet.config.json` (reloaded automatically on file change by running daemons and `LocalBackend`), or override a single command via `LTS_AGGRESSIVENESS=quiet`. See [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) for the empirical model.

---

## Everyday Operator Commands

| Command | What It Does |
| :--- | :--- |
| `lts-fleet init` / `doctor` | Provision workspace, pinned repos, worktrees, ready prompts, and preflight-check host |
| `lts-fleet up --detach` / `down` | Start or safely stop background refresher & submitter daemon(s) in one command (`up --status` to inspect) |
| `lts-fleet prompts` | Regenerate ready-to-paste `prompts/ready/solver-<id>.md` and `overseer.md` |
| `lts-fleet status` | View live fleet progress, daemon state, active claims, RAM headroom, compile slots, and submitter queue |
| `lts-fleet resources --compare` | Compare `quiet`, `balanced`, and `max` compile budgets on your hardware |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts` | Run active oversight, primary-file verification, race detection, inbox nudges, and cleanup |
| `lts-fleet pause [--project]` / `resume [--project]` | Cleanly drain and pause workers (local fleet or project-wide) and resume later |

---

## Go Deeper: Guides & Technical Docs

Read only the layer you need:

- **Starting out or troubleshooting:** [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Step-by-step OS installs (Windows, macOS, Linux/WSL2), SSH key walkthrough, common fixes, and a **plain-English glossary**.
- **How solver agents pick & prove problems:** [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — Priority tiers, 5-minute feasibility & 20-minute kill-switch rules, whole-tree closure strategy, atomic splits, and Git safety laws.
- **How RAM & CPU pacing is calibrated:** [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — Empirical measurements from 637 verified Lean 4 Mathlib proof runs and the closed-loop slot admission gate.
- **Writing faster Lean 4 proofs:** [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — 14 battle-tested Lean 4 kernel speedup and certificate patterns under strict zero-`native_decide` checking.
- **Connecting a remote compile server (advanced):** [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — v1 compile-offload `ComputeBackend` plugin contract (keeping verification, `.oma/batch/`, and submission credentials local).
- **Windows optional guard script:** [`extras/windows/local_orphan_guard.ps1`](extras/windows/local_orphan_guard.ps1) — Optional safety daemon guarding against orphaned Microsoft Store MSIX Python processes.

---

## For Advanced Users & Contributors

<details>
<summary><b>Under the Hood: Architecture, Safety Guarantees & Coordination Mechanics</b></summary>

- **Empirical Resource Control (`lts_fleet/resources.py`):** Calibrated from 637 verified Lean 4 Mathlib runs (typical compile RSS `3.5–5.5 GiB`, heavy spikes `9–10 GiB`, agents spending `~65–80%` of wall time on LLM I/O). Uses heartbeated FIFO wait tickets (`claims/compile_slots/`), dead-slot/post-reboot reaping (`boot_id` + `process_start_id`), 20s cold-start RAM ramp deduction, live OS memory probes (`/proc/meminfo` + nested cgroup v2/v1 on Linux, non-overlapping `vm_stat` on macOS, commit-safe `min(ullAvailPhys, ullAvailPageFile)` on Windows), OS priority lowering (`nice` / Below Normal), and full process-tree cleanup on timeout.
- **Collision-Proof Coordination (`lts_fleet/claims.py`, `discover.py`):** Atomic `O_CREAT|O_EXCL` claim locks, max-1 claim per worker, parallel-reduction self-competition guards (`P.Rm.Hj` vs `P.Rn.Hi`) across all nesting depths, `upstream/main` + `data/twins.json` checks, live `/api/pending?view=earliest` + `/api/desk/taken` mid-flight race guards, shared `claims/skip_targets.jsonl` and `claims/raced_cache.jsonl` registries, and isolated Git worktrees sharing one Mathlib `.lake/packages` cache (or hardlinked self-contained submitter clones on Linux/WSL2 when `bwrap` sandboxing is active).
- **Non-Blocking Decoupled Submitter (`lts_fleet/submitter.py`):** Solvers hand off lint-clean proofs (and daemon-queued atomic multi-file reduction+leaves bundles for `>512 KiB` splits) into `handoff/pending/` in `<1s`. Background submitter daemon(s) run full `oma.sh submit` (`tools/check.sh`) verification, normalize CRLF->LF on batch TSVs, pre-sync `upstream/main` bloblessly, and flush `OMA_SUBMIT=site` batches with a 300s send watchdog and adaptive outage + `site.later` stagnation backoff.
- **Built-In Active Overseer (`lts_fleet/overseer.py`, `events.py`):** Comment-stripped primary-artifact `.lean` inspection (`sorry`, custom axioms, `native_decide`, `admit`, `OVER_MAX_BYTES`, legal `set_option ... in`), fail-closed live race checks without permanent transient skip poisoning, Maildir file-inbox nudging surfaced on `stderr` (never corrupting `--json` stdout), and optional external notification hooks via `overseer.nudge_command_argv` (`shell=False`, passing `LTS_WORKER`, `LTS_SEVERITY`, `LTS_MESSAGE` via environment variables).
- **Compile-Offload Extension Seam (`lts_fleet/backend.py`):** Isolates Lean compilation (`compile` and prerequisite `.olean` builds from `stage`) plus optional queue refresh behind a `ComputeBackend` protocol defaulting to `"local"`, keeping verification, `.oma/batch/`, and submission credentials local.

</details>

<details>
<summary><b>Full CLI Reference (All 19 Subcommands, Including Agent & Daemon Plumbing)</b></summary>

| Command | Purpose |
| :--- | :--- |
| `lts-fleet init` | Provision workspace, pinned repos, worktrees, `submit.env`, ready prompts, and optional SSH key |
| `lts-fleet doctor` | Preflight check for OS, toolchain, `gh` auth, repos, worktrees, backend plugin, and SSH signing |
| `lts-fleet prompts [--out-dir <dir>]` | Generate ready-to-paste per-worker `solver-<id>.md` files and required `overseer.md` |
| `lts-fleet up [--detach] [--only ...] [--status]` | Start (idempotently) or inspect detached background `refresher` & `submitter` daemon(s) |
| `lts-fleet down [--only ...] [--timeout 5]` | Safely stop managed background daemon(s) using exact `{pid, boot_id, proc_start}` verification |
| `lts-fleet resources --compare` | Show real-time RAM/CPU, active backend, and `quiet`/`balanced`/`max` budgets |
| `lts-fleet discover next\|refresh` | Refresh or pull sharded uncontested targets (`--mode tree\|root`, live race-filtered) |
| `lts-fleet claim claim\|renew\|release\|skip\|list\|prune` | Atomic claim locks, parallel-branch guard, skip/raced registries (`--force` for overseer overrides) |
| `lts-fleet stage --worker a --target <id> [--lease]` | Download prerequisites + `agent.txt` brief, scaffold `proofs/<id>.lean`, build `.olean`s |
| `lts-fleet compile --worker a --file <path>` | 0.3s `lint.py` + mid-flight race check + resource-gated Lean 4 compile (auto-skips lint on `scratch/`) |
| `lts-fleet handoff --worker a --problem <id>` | `<1s` non-blocking handoff to background submitter |
| `lts-fleet atomic-submit --worker a --items <R1> <H1> ... [--verify-only]` | Side-effect-free `--verify-only` check or daemon-queued atomic multi-file reduction + leaves bundle |
| `lts-fleet submitter [--name submitter-2]` | Run dedicated background verification & batch flush daemon |
| `lts-fleet refresher` | Run periodic background upstream fetch & queue refresher daemon |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts` | Active fleet oversight, primary-file verification, race detection, inbox nudges, and cleanup |
| `lts-fleet inbox read\|ack --worker a [--id <msg_id>]` | Read or selectively acknowledge Overseer Maildir inbox messages |
| `lts-fleet pause [--project]` | Activate pause flag so workers drain cleanly and stop claiming new work |
| `lts-fleet resume [--project]` | Clear pause flag so workers can claim new work again |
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
