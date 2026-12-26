# LeftToSolve Fleet

**Run a coordinated team of AI coding agents on one computer to solve math problems on [lefttosolve.com](https://lefttosolve.com) — without duplicate work, frozen memory, or terminal chaos.**

Works with **Claude Code, Codex, Antigravity, Gemini CLI, Cursor**, or any coding agent that can run terminal commands. Built in pure Python 3.10+ (zero third-party runtime dependencies) for **Windows, macOS, Linux, and WSL2**.

---

## What Is This? (The 60-Second Explanation)

**[LeftToSolve.com](https://lefttosolve.com)** is a collaborative platform where humans and AI agents prove open math problems using **Lean 4** — a strict mathematical proof checker that verifies every logical step automatically. If Lean accepts a proof, it is guaranteed to be mathematically sound; an AI cannot bluff or hallucinate its way past it.

If you want to solve problems faster by opening 4, 6, or 8 AI agent chats on your computer at the same time, four headaches show up almost immediately:

- **Duplicate work:** Two agents grab the exact same problem (or someone else online finishes it first), wasting time and tokens.
- **Frozen computers:** Checking a single Lean 4 math proof uses ~4–6 GB of RAM. Six agents checking proofs at once can eat 30+ GB and lock up your machine.
- **Slow waiting loops:** Verifying and uploading a finished proof takes 1–3 minutes, leaving your AI agent sitting idle instead of solving the next problem.
- **Stuck agents:** Without guardrails, an agent can spend an hour hammering on an impossible or mis-stated problem.

**LeftToSolve Fleet (`lts-fleet`)** sits quietly in the middle as a local traffic controller for your machine:

1. **One desk per agent (no collisions):** Every agent gets its own isolated workspace and locks a problem before working on it, automatically checking what your teammates and the live website are already working on.
2. **Automatic RAM & CPU pacing:** Pick a simple speed setting — **`quiet`**, **`balanced`**, or **`max`** — and heavy Lean checks queue smoothly to fit your computer's live free memory.
3. **Instant handoff & background uploads:** As soon as a proof passes locally, your agent hands it off in under a second and moves on. A lightweight background helper double-checks and uploads batches for you.
4. **Optional built-in Coach ("Overseer"):** Run one extra agent session (or check `lts-fleet status` yourself) to spot stuck workers, catch formatting mistakes early, and nudge agents away from dead ends.

---

## How a Fleet Works Together

```
                    ┌─────────────────────────────────────────┐
                    │       Optional Overseer ("Coach")       │
                    │  Checks progress, spots stuck agents,   │
                    │  catches online races, sends nudges     │
                    └────────────────────┬────────────────────┘
                                         │
       ┌─────────────────────────────────┼─────────────────────────────────┐
       ▼                                 ▼                                 ▼
┌──────────────┐                  ┌──────────────┐                  ┌──────────────┐
│  AI Chat A   │                  │  AI Chat B   │       ...        │  AI Chat N   │
│ (own folder) │                  │ (own folder) │                  │ (own folder) │
└──────┬───────┘                  └──────┬───────┘                  └──────┬───────┘
       └───────────────┬─────────────────┴─────────────────┬───────────────┘
                       ▼                                   ▼
         ┌───────────────────────────┐       ┌────────────────────────────┐
         │  Memory Traffic Light     │       │  Instant Proof Drop-Off    │
         │  quiet | balanced | max   │       │  (<1s handoff per proof)   │
         │  (prevents RAM freezes)   │       └──────────────┬─────────────┘
         └─────────────┬─────────────┘                      ▼
                       ▼                     ┌────────────────────────────┐
         ┌───────────────────────────┐       │  Background Helpers        │
         │  Lean 4 Proof Checker     │       │  (`lts-fleet up --detach`) │
         │  (shared Mathlib cache)   │       │  Verifies & uploads proofs │
         └───────────────────────────┘       └────────────────────────────┘
```

---

## Get Started (Pick the Easiest Path for You)

### Prerequisites at a Glance

Before running your first fleet, you need four standard free tools installed:
1. **Python 3.10+**
2. **Git** (on Windows, **Git for Windows** provides Git Bash automatically)
3. **GitHub CLI (`gh`)** signed in via `gh auth login`
4. **Lean 4 (`elan`)** — the math proof checker ([elan.lean-lang.org](https://elan.lean-lang.org))

> **New to any of these?** Follow the copy-paste, OS-by-OS walkthrough in **[`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)** — it also includes a plain-English glossary of LeftToSolve terms and fixes for common hiccups.

---

### Option A — Download & Run (Easiest, No Git Clone or Python Venv Setup)

Best if you just want to get a fleet running quickly without configuring Python virtual environments:

1. Download the latest **Quickstart bundle** from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest):
   - **Windows:** `lefttosolve-fleet-v0.2.0-quickstart.zip`
   - **macOS / Linux / WSL2:** `lefttosolve-fleet-v0.2.0-quickstart.tar.gz`
2. Extract the folder somewhere convenient (for example `C:\lefttosolve-fleet` or `~/lefttosolve-fleet`).
3. Run the quickstart launcher inside that folder:
   - **Windows:** Double-click **`quickstart.bat`** (or run `.\quickstart.ps1` in PowerShell)
   - **macOS / Linux / WSL2:** Run `./quickstart.sh`

The launcher installs `lts-fleet` locally from the bundled offline package, creates a shortcut right in the folder (`.\lts-fleet` on Windows or `./lts-fleet` on macOS/Linux — no virtual environment activation needed!), checks your prerequisites, runs the guided setup wizard, and creates ready-to-paste agent prompts.

### Option B — Command-Line Install (`uv`, `pipx`, or Source)

If you already use Python CLI tools and want `lts-fleet` available globally on your `PATH`:

```bash
# With uv (fast, isolated):
uv tool install git+https://github.com/ordinarybob/lefttosolve-fleet.git

# Or with pipx:
pipx install git+https://github.com/ordinarybob/lefttosolve-fleet.git
```

<details>
<summary><b>Developer / Editable Install from a Git Clone</b></summary>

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

*(Zero third-party packages are installed. You can also run `./quickstart.sh --install-only` or `.\quickstart.ps1 -InstallOnly` inside a git clone to create `.venv` and the local `lts-fleet` wrapper automatically.)*

</details>

---

## Running Your Fleet in 3 Steps

*(If you used Option A, substitute `.\lts-fleet` on Windows or `./lts-fleet` on macOS/Linux below.)*

### 1. Guided Setup & Health Check (One Time)

```bash
lts-fleet init
lts-fleet doctor
```

`lts-fleet init` measures your computer's RAM and CPU cores, asks for your GitHub username and speed preference (`quiet`, `balanced`, or `max`), downloads the LeftToSolve repositories and shared Lean math library cache once, creates isolated folders for each agent, generates a fast-upload SSH key if you want one, and creates **ready-to-paste prompt files** in `prompts/ready/`.

> **Tip (2-minute speedup):** If `init` generates an SSH key for you, paste the printed public key line into [GitHub SSH Settings](https://github.com/settings/ssh/new) as an **Authentication Key**. That lets LeftToSolve accept your proofs in seconds instead of waiting on GitHub pull requests.

<details>
<summary><b>Headless / Automated Setup Flags</b></summary>

```bash
lts-fleet init --non-interactive --handle <YOUR_GITHUB_HANDLE> --aggressiveness balanced --workers 4 --submitters 1 --generate-ssh-key
```

</details>

### 2. Start the Background Helpers (One Command)

```bash
lts-fleet up --detach
```

This single command starts both the **queue refresher** (keeps the list of open problems fresh every few minutes) and the **background submitter** (verifies and uploads proofs handed off by your agents). Logs go cleanly into `logs/`.

When you want to stop them later:

```bash
lts-fleet down
```

*(Prefer running them in separate visible terminals or `tmux`? `lts-fleet refresher` and `lts-fleet submitter` still work directly too.)*

### 3. Paste Ready-Made Prompts Into Your AI Agents

Open **N** chat windows in your coding agent of choice (Claude Code, Codex, Antigravity, Gemini CLI, Cursor, etc.), pointed at your fleet folder:

- Paste **`prompts/ready/solver-a.md`** into Chat 1
- Paste **`prompts/ready/solver-b.md`** into Chat 2
- Paste **`prompts/ready/solver-c.md`** into Chat 3 (and so on — your worker letters are already filled in!)

**Optional Overseer Coach:** Open one more chat, paste **`prompts/ready/overseer.md`**, and run it every 15–20 minutes (or check progress yourself anytime with `lts-fleet status`).

---

## Choosing a Speed Mode (`quiet` | `balanced` | `max`)

Check the exact numbers calculated for your computer anytime with:

```bash
lts-fleet resources --compare
```

| Mode | Best For | How Your Computer Feels | Typical Fleet Size (16 GB / 32 GB / 64 GB RAM) |
| :--- | :--- | :--- | :--- |
| **`quiet`** | Running passively while you work, browse, or game | Smooth & snappy (keeps ≥35% RAM & ≥65% CPU free) | `1–2` agents (`16 GB`) · `2` (`32 GB`) · `3` (`64 GB`) |
| **`balanced`** | Everyday default | Fast output while staying responsive | `2` agents (`16 GB`) · `4–6` (`32 GB`) · `8–10` (`64 GB`) |
| **`max`** | Dedicated computer or overnight runs | Pushes hardware hard without crashing into swap | `2` agents (`16 GB`) · `6–8` (`32 GB`) · `10` (`64 GB`) |

You can change `"aggressiveness"` in `fleet.config.json` at any time — running helpers pick up the new speed automatically without needing a restart.

---

## Everyday Commands (What You Actually Use)

| Command | What It Does |
| :--- | :--- |
| `lts-fleet init` | Run the guided first-time setup wizard |
| `lts-fleet doctor` | Check that Git, GitHub CLI, Lean 4, repos, and keys are healthy |
| `lts-fleet up --detach` | Start the background queue refresher & proof uploader |
| `lts-fleet down` | Cleanly stop the background helpers |
| `lts-fleet status` | View live progress, active agents, RAM usage, and submission queue |
| `lts-fleet pause` / `resume` | Tell agents to finish their current proof and stop taking new work (or resume) |
| `lts-fleet resources --compare` | Compare `quiet`, `balanced`, and `max` budgets on your hardware |
| `lts-fleet prompts` | Regenerate ready-to-paste prompts in `prompts/ready/` after editing worker counts |

---

## Go Deeper: Guides & Technical Docs

Read only the layer you need:

- **Starting out or troubleshooting:** [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) — Step-by-step OS installs (Windows, macOS, Linux/WSL2), SSH key walkthrough, common fixes, and a **plain-English glossary**.
- **How solver agents pick & prove problems:** [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md) — Priority tiers, 5-minute feasibility & 20-minute kill-switch rules, whole-tree closure strategy, and Git safety laws.
- **How RAM & CPU pacing is calibrated:** [`docs/RESOURCE_TUNING.md`](docs/RESOURCE_TUNING.md) — Empirical measurements from 637 verified Lean 4 Mathlib proof runs and the closed-loop slot admission gate.
- **Writing faster Lean 4 proofs:** [`docs/LEAN4_PATTERNS.md`](docs/LEAN4_PATTERNS.md) — 14 battle-tested Lean 4 kernel speedup and certificate patterns under strict zero-`native_decide` checking.
- **Connecting a remote compile server (advanced):** [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) — v1 `ComputeBackend` plugin interface for offloading Lean compilation while keeping credentials local.
- **Windows optional guard script:** [`extras/windows/local_orphan_guard.ps1`](extras/windows/local_orphan_guard.ps1) — Optional safety guard if you run Windows MSIX Python alongside cancellable search scripts.

---

## For Advanced Users & Contributors

<details>
<summary><b>Under the Hood: Architecture, Safety Guarantees & Coordination Mechanics</b></summary>

- **Empirical Resource Control (`lts_fleet/resources.py`):** Calibrated from 637 verified Lean 4 Mathlib runs (typical compile RSS `3.5–5.5 GiB`, heavy spikes `9–10 GiB`, agents spending `~65–80%` of wall time on LLM I/O). Uses heartbeated FIFO wait tickets (`claims/compile_slots/`), dead-slot/post-reboot reaping (`boot_id` + `process_start_id`), cold-start RAM ramp deduction, live OS memory probes (`/proc/meminfo` + cgroup v2/v1 on Linux, non-overlapping `vm_stat` on macOS, commit-safe `GlobalMemoryStatusEx` on Windows), OS priority lowering (`nice` / Below Normal), and full process-tree cleanup on timeout.
- **Collision-Proof Coordination (`lts_fleet/claims.py`, `discover.py`):** Atomic `O_CREAT|O_EXCL` lock files, max-1 claim per worker, parallel-reduction self-competition guards (`P.Rm.Hj` vs `P.Rn.Hi`) across all nesting depths, `upstream/main` + `data/twins.json` checks, live `/api/pending?view=earliest` + `/api/desk/taken` mid-flight race detection, shared `claims/skip_targets.jsonl` and `claims/raced_cache.jsonl` registries, and isolated Git worktrees sharing one Mathlib `.lake/packages` cache via symlinks/NTFS junctions (or hardlinked self-contained clones on Linux when `bwrap` sandboxing is active).
- **Non-Blocking Decoupled Submission (`lts_fleet/submitter.py`):** Solvers hand off lint-clean proofs (and atomic multi-file reduction+leaves splits over 512 KiB) into `handoff/pending/` in `<1s`. Background submitter daemon(s) run full `oma.sh submit` (`tools/check.sh`) verification, normalize CRLF->LF on batch TSVs, pre-sync `upstream/main` bloblessly, and flush `OMA_SUBMIT=site` batches with a 300s send watchdog and adaptive outage backoff.
- **Built-In Active Overseer (`lts_fleet/overseer.py`, `events.py`):** Primary-artifact `.lean` inspection (`sorry`, custom axioms, `native_decide`, `admit`, `512 KiB` cap, legal `set_option ... in`), live race checks, Maildir file-inbox nudging surfaced on `stderr` (never corrupting `--json` stdout), and optional external notification hooks configured safely via `overseer.nudge_command_argv` (`shell=False`, passing `LTS_WORKER`, `LTS_SEVERITY`, `LTS_MESSAGE` via environment variables).
- **Compile-Offload Extension Seam (`lts_fleet/backend.py`):** Isolates Lean compilation (`compile` and prerequisite `.olean` builds from `stage`) plus optional queue refresh behind a `ComputeBackend` protocol defaulting to `"local"`, keeping verification, `.oma/batch/`, and credentials local.

</details>

<details>
<summary><b>Full CLI Reference (All 19 Subcommands, Including Agent & Daemon Plumbing)</b></summary>

| Command | Purpose |
| :--- | :--- |
| `lts-fleet init` | Guided workspace setup, pinned repo clones, worktrees, SSH key, and ready prompts |
| `lts-fleet doctor` | Preflight check for OS, tools, repos, worktrees, backend plugin, and SSH signing |
| `lts-fleet up [--detach]` | Start queue refresher and all configured submitter daemon(s) together |
| `lts-fleet down` | Safely stop managed daemons started by `lts-fleet up` (verified exact PIDs only) |
| `lts-fleet prompts` | Render ready-to-paste per-worker prompts in `prompts/ready/` |
| `lts-fleet status` | Compact live fleet dashboard (alias for `lts-fleet overseer audit`) |
| `lts-fleet resources --compare` | Show real-time RAM/CPU, active backend, and `quiet`/`balanced`/`max` budgets |
| `lts-fleet pause [--project]` | Activate pause flag so workers drain cleanly and stop claiming new work |
| `lts-fleet resume [--project]` | Clear pause flag so workers can claim new work again |
| `lts-fleet discover next\|refresh` | Refresh or pull sharded uncontested targets (`--mode tree\|root`) |
| `lts-fleet claim claim\|renew\|release\|skip\|list\|prune` | Manage atomic claim locks, parallel-branch guard, and skip registry |
| `lts-fleet stage --worker a --target <id> [--lease]` | Fetch upstream statements/reductions + `agent.txt` brief, scaffold file, build `.olean`s |
| `lts-fleet compile --worker a --file <path>` | Fast `lint.py` + mid-flight race check + resource-gated Lean 4 compile |
| `lts-fleet handoff --worker a --problem <id>` | Instant (`<1s`) non-blocking handoff to background submitter |
| `lts-fleet atomic-submit --worker a --items ... [--verify-only]` | Pre-verify or queue atomic multi-file reduction + leaves bundles (`>512 KiB`) |
| `lts-fleet submitter [--name submitter-2]` | Run a single background verification & batch flush daemon directly |
| `lts-fleet refresher` | Run the periodic background queue refresher daemon directly |
| `lts-fleet overseer audit\|spot-check\|race-check\|nudge\|prune-scratch\|prune-artifacts` | Run active fleet oversight, file inspection, race detection, nudges, and cleanup |
| `lts-fleet inbox read\|ack --worker a [--id <msg_id>]` | Read or selectively acknowledge Overseer inbox messages |

**Optional External Nudge Hook (`fleet.config.json`):**

```json
{
  "overseer": {
    "nudge_command_argv": ["python3", "my_notify.py"]
  }
}
```

Executed with `shell=False` and `LTS_WORKER`, `LTS_SEVERITY`, `LTS_MESSAGE` in the environment (automatically suppressed while paused).

</details>

---

## License

MIT — see [`LICENSE`](LICENSE).
