# Getting Started with LeftToSolve Fleet

This step-by-step guide walks you from a fresh computer to a running, **self-improving and self-tuning** multi-agent fleet on **[lefttosolve.com](https://lefttosolve.com)** — no prior Lean 4 or DevOps background required.

Unlike a raw collection of independent AI chat windows, LeftToSolve Fleet pairs your solver agents with a **self-tuning RAM/CPU controller** (maximizing safe throughput without freezing your computer) and a **Built-In Active Overseer** (which audits actual `.lean` proof files, blocks wasted effort on dead branches or online races, and feeds recurring fixes and winning proof patterns back into the whole fleet).

---

## 1. Install the Prerequisites

LeftToSolve Fleet coordinates AI agents on your machine using standard free tools: **Git**, the **GitHub CLI (`gh`)**, **Lean 4 (`elan`)** (plus `coreutils` on macOS), and **Python 3.10+** *(required **only** for Option B/C wheel or source installs — skip Python if you use **Option A**, the Zero-Python Portable Desktop Bundle)*.

### Windows

Open **PowerShell** and install any tools you do not already have:

```powershell
# 1. Git (also installs Git Bash, which LeftToSolve uses behind the scenes)
winget install --id Git.Git -e

# 2. GitHub CLI
winget install --id GitHub.cli -e

# 3. Python 3.12 — ONLY needed for Option B/C wheel/source installs (NOT needed for Option A Portable Bundle; avoid the Microsoft Store WindowsApps stub)
winget install --id Python.Python.3.12 -e
```

Then install **Lean 4 (`elan`)** by following the official guide at [lean-lang.org/install](https://lean-lang.org/install/) (or download `elan-init.exe` from the [elan releases page](https://github.com/leanprover/elan/releases) and accept the defaults).

Close and reopen PowerShell so the new tools appear on your `PATH`, then sign in to GitHub:

```powershell
gh auth login
```

Choose **GitHub.com -> HTTPS -> Login with a web browser** and follow the prompt.

---

### macOS

Using [Homebrew](https://brew.sh):

```bash
brew install git gh coreutils
# Optional — ONLY needed for Option B/C wheel/source installs (NOT needed for Option A Portable Bundle):
brew install python@3.12
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

*(Homebrew `coreutils` provides `gtimeout`, which Lean verification scripts require; `lts-fleet` wires it up as `timeout` automatically.)*

Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

### Linux / WSL2 (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y git gh curl openssh-client
# Optional — ONLY needed for Option B/C wheel/source installs (NOT needed for Option A Portable Bundle):
sudo apt install -y python3 python3-venv
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

*(Optional on Linux: `sudo apt install -y bubblewrap` enables sandboxed proof checks; `lts-fleet init` provisions self-contained submitter checkouts automatically so sandboxing works cleanly under `$HOME`.)*

Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

## 2. Install `lts-fleet` and Run Setup (GUI Wizard or CLI)

Choose either the **Portable Desktop Bundle** (includes a bundled non-MSIX Python 3.12 runtime — no separate Python install needed!) or the **Python Release Wheel**.

**Option A — Portable Desktop Bundle (Recommended):**

1. Download the archive for your OS from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest) (`lefttosolve-fleet-v0.5.3-windows-x64.zip`, `lefttosolve-fleet-v0.5.3-macos-arm64.tar.gz`, `lefttosolve-fleet-v0.5.3-macos-x64.tar.gz`, or `lefttosolve-fleet-v0.5.3-linux-x64.tar.gz`) and extract it.
2. Launch the graphical **Setup Wizard & Fleet Monitor**:
   - **Windows:** Double-click `LeftToSolve Fleet.cmd` *(if Windows SmartScreen prompts once for an unsigned open-source download, click **More info -> Run anyway**)*. Add the bundle's `bin\` folder to your User `PATH` so AI agents can call `lts-fleet`. *(Programmatic tools calling via Win32 `CreateProcess` with spaced final arguments can invoke `runtime\python.exe -I -X utf8 -m lts_fleet ...` directly.)*
   - **macOS:** Inside the extracted folder, run `xattr -dr com.apple.quarantine .` once to clear Gatekeeper quarantine on the unsigned download, then open `LeftToSolve Fleet.app` *(or `LeftToSolve Fleet.command`)*. `LeftToSolve Fleet.app` is self-contained and can be dragged to `/Applications` after clearing quarantine. Add the bundle's `bin/` folder to your `PATH` (or `/Applications/LeftToSolve Fleet.app/Contents/Resources/bin` if relocated to `/Applications`).
   - **Linux:** Run `./lefttosolve-fleet-gui` *(optionally run `./install-desktop-entry.sh` to link `~/.local/bin/lts-fleet` and add an application launcher)*.

**Option B — Release Wheel (`uv`, `pipx`, or `venv`):**

Download `lefttosolve_fleet-0.5.3-py3-none-any.whl` from [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest), then run one of:

```bash
# Globally with uv (recommended):
uv tool install lefttosolve_fleet-0.5.3-py3-none-any.whl

# Or globally with pipx:
pipx install lefttosolve_fleet-0.5.3-py3-none-any.whl

# Or inside a workspace virtual environment:
# Linux / macOS / WSL2:
mkdir -p ~/lefttosolve-fleet && cd ~/lefttosolve-fleet
python3 -m venv .venv
source .venv/bin/activate
# Windows PowerShell (use python or py -3, not python3, to avoid the WindowsApps stub):
# mkdir lefttosolve-fleet; cd lefttosolve-fleet
# python -m venv .venv   # (or: py -3 -m venv .venv)
# .\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.5.3-py3-none-any.whl
```

**Option C — Editable Install from Git Clone:**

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

Now launch the graphical **Setup Wizard** (or run `lts-fleet init` in the terminal):

```bash
lts-fleet ui
# Or terminal-only setup:
# lts-fleet init
```

### What `lts-fleet init` Asks You

The wizard probes your RAM and CPU cores, shows recommended budgets for your hardware, and asks four simple questions:

1. **GitHub handle:** Your GitHub username (auto-detected if you already ran `gh auth login`).
2. **Speed mode (`quiet` / `balanced` / `max`):**
   - Pick **`quiet`** if this is your daily computer and you want minimal impact.
   - Pick **`balanced`** for a fast everyday default.
   - Pick **`max`** for a dedicated machine or overnight runs.
   - *Note:* Speed Mode governs **local PC checking only** — it never throttles remote compile nodes.
3. **Number of solver workspaces (`1–64`) & background submitters (`1–16`):** Press Enter to accept the recommendation for your RAM (`"auto"` scales `1–4` submitters locally and up to `16` on remote backends, capped by known remote slots; on large workstations `>10` workers work cleanly lease-free beyond LeftToSolve's 10-lease server cap).
4. **Generate an SSH key for `OMA_SUBMIT=site`? (`y/n`):** Choose **`y`** (required for the default `site` upload mode).

The wizard writes a unified `schema_version: 2` `fleet.config.json` with `pools` (supporting mixed harnesses, models, and problem tiers such as `roots_and_leaves`, `deep_and_rescue`, and `rescue_only`), downloads `open-math-agents` (connecting `origin` to your fork and `upstream` to `lefttosolve2/open-math-agents`) and `formal-conjectures` pinned to the exact commit in `data/catalog.json`, warms the pre-compiled Mathlib cache once (takes a few minutes the first time; proofs compile in seconds afterward), creates isolated per-worker worktrees sharing one Mathlib cache, and generates ready-to-paste agent prompts under `prompts/ready/`.

Introduced in `v0.4.0` (`v0.4.0+`), you can also register the shared **`lefttosolve-fleet` MCP server** (`lts-fleet mcp`) across your harnesses with one click in `lts-fleet ui` (or via CLI), or enable built-in **SSH / HTTP / Hybrid remote compile offload** in `fleet.config.json` (in the Setup Wizard: **Starfighter** = `"local"`, **Admiral** = remote `"ssh"`/`"http"`, **Armada** = `"hybrid"` compile offload — distinct from the experimental `lts-fleet armada` multi-host coordinator; remote SSH/HTTP pools enforce static slot caps without live RAM admission or FIFO tickets; see [`docs/BACKEND_PLUGINS.md`](BACKEND_PLUGINS.md)).

---

## 3. Upload Your SSH Authentication Key to GitHub (Required for Default `site` Mode)

At the end of setup, `lts-fleet init` prints a single line starting with `ssh-ed25519 ...`.

1. Copy that line (stored at `~/.ssh/oma_lefttosolve_ed25519.pub` on Linux/macOS or `%USERPROFILE%\.ssh\oma_lefttosolve_ed25519.pub` on Windows).
2. Open **[https://github.com/settings/ssh/new](https://github.com/settings/ssh/new)**.
3. Give it a title like `LeftToSolve Upload Key`, keep Key Type as **Authentication Key**, paste the line, and click **Add SSH key**.

**Why?** Default `submission.mode` is `"site"`, where LeftToSolve verifies signed direct uploads against your public key at `https://github.com/<your-handle>.keys`. *(If you do not want to use `site` mode, change `"mode": "pr"` under `"submission"` in `fleet.config.json` to submit via Pull Requests instead.)*

---

## 4. Launch Your Fleet

### Step 1 — Run the Preflight Health Check

```bash
lts-fleet doctor
```

Confirm the summary reads `0 error(s)`. If anything reports `[ERR]`, follow the exact fix printed next to it. *(Setup Wizard Step 2 includes a live SSH key check against `https://github.com/<your-handle>.keys`; `lts-fleet doctor` is offline-safe by default — verifying your local SSH private key on disk for `site` mode without live API calls — and accepts `--online` to opt in to live `gh auth status` and backend reachability checks.)*

### Step 2 — Start the Background Daemons (One Command)

Run one command inside your workspace folder to launch the queue refresher, deterministic **Hygiene Daemon**, and all configured background submitter(s) cleanly in detached mode:

```bash
lts-fleet up --detach
```

Check their live status anytime with `lts-fleet up --status` (logs are written under `logs/daemons/`), and stop managed daemons safely anytime with `lts-fleet down` *(stops core daemons — refresher, Hygiene Daemon, and submitters — only by default; pass `--all` to also stop CLI overseers and running CLI solver pool workers, or use `lts-fleet pool down` / `lts-fleet overseer down` individually; on Windows, **Tray Quit** stops everything: core daemons, CLI overseers, and all running CLI solver pool workers)*. *(You can still run `lts-fleet submitter`, `lts-fleet refresher`, and `lts-fleet hygiene` in separate foreground terminals if you prefer.)*

### Step 3 — Launch Your Problem Solvers & Harness-Local Active Overseers

Open your AI agent app (**Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, or any MCP-capable harness) at your **single workspace root folder** — the same folder for your Active Overseer and any manual Solver sessions. Do **not** create separate workspaces per solver: workspace-scoped MCP configs live at the root, and `lts-fleet` automatically isolates each solver inside `workers/solver-<id>/`. Use the one-click MCP registration in `lts-fleet ui` (or `lts-fleet mcp`) so agents invoke shared fleet tools cleanly (run `lts-fleet prompts` anytime if you later edit `pools` in `fleet.config.json`):

1. **Problem Solvers (`1–64` agents across `pools`):**
   - **CLI-dispatch harnesses (`codex`, `claude-code`, `gemini-cli`, `grok-build`):** No manual per-solver chat sessions needed. Launch them automatically with 1 click from **`Prompts`**, **`Overview`**, or **Setup Step 5** (or run `lts-fleet pool up --pool <name>`, e.g. `--pool default`). Manual `prompts/ready/solver-<id>.md` copy cards remain available only if you prefer interactive chat.
   - **Chat/IDE-only harnesses (`antigravity`, `generic-mcp`, or manual interactive sessions):** Open **1 separate chat tab per solver** inside that same workspace root folder and paste `prompts/ready/solver-a.md`, `solver-b.md`, ... (one file per session — your worker ID is already filled in).
2. **Harness-Local Active Overseers (`overseer.per_harness: true`):** `lts-fleet prompts` always generates both `prompts/ready/overseer.md` and `prompts/ready/overseer-<harness>.md` for every harness configured in `pools`.
   - **Auto-launched CLI Active Overseers (`claude-code`, `codex`, `gemini-cli`, `grok-build`):** Launch and manage recurring detached CLI Overseers via `lts-fleet overseer up|down|status`.
   - **Manual IDE/MCP Overseer chats (`antigravity`, `generic-mcp`):** Open **1 dedicated Overseer chat per AI app** inside that same workspace root folder and paste `prompts/ready/overseer-<app>.md` (or `overseer.md`), running on a **15-minute recurring check-in** (`overseer.review_interval_minutes`, default `15`) using your AI app's scheduler if it supports one.
   While the deterministic Hygiene Daemon automatically runs continuous race-checks, soundness spot-checks, orphan guards, and periodic pruning/auto-heal, each harness-local Overseer audits `.lean` files, enforces kill-switches (`lts-fleet release --rescue` when timed out with real proven sub-lemmas, `lts-fleet inline` for internal root decompositions), and shares cross-harness breakthroughs through the neutral `lts-fleet` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `docs/LEAN4_PATTERNS.md`).

### Step 4 — Everyday Control Commands (GUI or CLI)

- **Open local desktop GUI anytime:** `lts-fleet ui` *(human intent controls — speed mode, start/stop daemons, pause/resume, one-click MCP harness registration, Setup Wizard, Prompts, and validated `fleet.config.json` Settings — plus clear live visibility into verified solves/hour, compile slots, hygiene status, and submitter throughput)*
- **Check live dashboard in terminal:** `lts-fleet status`
- **Start / inspect / stop background daemons:** `lts-fleet up --detach`, `lts-fleet up --status`, `lts-fleet down`
- **Regenerate ready prompts:** `lts-fleet prompts`
- **Pause gracefully** (workers finish their current proof and stop claiming new work): `lts-fleet pause` *(or `lts-fleet pause --project` for a project-wide freeze)*
- **Resume work:** `lts-fleet resume` *(or `lts-fleet resume --project` to clear a project-wide freeze)*
- **Check hardware speed modes:** `lts-fleet resources --compare`
- **Inspect Wedge dossiers & API safety triggers:** `lts-fleet wedge status|detect|open|recon|synthesize|outcome` and `lts-fleet safety-triggers list|export-metadata`

---

## 5. Quick Fixes for Common Hiccups

| What You See | How to Fix It |
| :--- | :--- |
| `gh found ... but not logged in` | Run `gh auth login`, finish signing in via browser, and re-run `lts-fleet doctor`. |
| `lake not found` | Install Lean 4 from [lean-lang.org/install](https://lean-lang.org/install/), open a new terminal, and re-run `lts-fleet init`. |
| `[ERR]` bash runtime missing `python3 >= 3.10` | For **Option A** (Portable Bundle), invoke the bundle's `bin/lts-fleet` or GUI launcher so its embedded CPython 3.12 runtime is used; for **Option B/C**, install Python 3.10+ (`brew install python@3.12` on macOS or `sudo apt install python3` on Linux/WSL2), reopen your terminal, and re-run `lts-fleet doctor`. |
| macOS `[ERR]` bash runtime missing `timeout` (`gtimeout`) | Run `brew install coreutils`, reopen your terminal, and re-run `lts-fleet doctor`. |
| Computer feels sluggish while agents run | Edit `"aggressiveness"` in `fleet.config.json` from `"balanced"` to `"quiet"` and save (running daemons pick it up automatically), or pass `LTS_AGGRESSIVENESS=quiet` for a single command. |
| Rebooted computer while fleet was running | Run `lts-fleet up --detach`. Stale locks, daemon records, and compile slots from the previous boot are reaped automatically. |
| Windows warning about `WindowsApps\python.exe` | Install standard Python (`winget install Python.Python.3.12`) or `uv`, and optionally run `extras/windows/local_orphan_guard.ps1` (portable bundle path: `runtime/share/lefttosolve-fleet/extras/windows/local_orphan_guard.ps1`). Note: this script guards only rooted `.py` script paths under `workers\solver-*` (not relative launches or inline `python -c` commands) and uses its own `MaxWorkingSetMB`/`MaxPrivateMB` defaults rather than `resources.lean_memory_mb`. |

---

## 6. Plain-English Glossary

- **Lean 4 & Mathlib:** Lean 4 is a programming language and strict mathematical proof checker; Mathlib is its large community library of already-proved theorems. Every proof accepted by LeftToSolve passes Lean 4's kernel with zero shortcuts (`sorry`, custom `axiom`, `admit`, or `native_decide`), staying within the `1,850 KiB` proof cap (`512 KiB` for `reductions/` and `statements/`). Agents draw from proven Lean 4 kernel patterns in [`docs/LEAN4_PATTERNS.md`](LEAN4_PATTERNS.md) and failure traps in [`docs/ANTI_PATTERNS.md`](ANTI_PATTERNS.md).
- **Root Problem vs. Reduction Tree & Sibling Leaves:** A *root problem* is a standalone theorem. Sometimes a hard problem is decomposed into smaller helper goals (a *reduction tree*), whose individual sub-goals are called *sibling leaves* (`H1`, `H2`, ...).
- **Verified Solves/Hour vs. Held Points:** `lts-fleet` optimizes primarily for **verified solves/hour** (with realized points tracked as secondary platform telemetry). Solving a direct root problem verifies and counts immediately; solving one leaf of a reduction tree holds its platform points until **every** sibling leaf in that tree is proved all the way back to the root. That is why `lts-fleet` prioritizes direct roots, shallow closable trees, atomic root inlining (`lts-fleet inline`), and structured partial-work rescue (`lts-fleet release --rescue`).
- **Worktree (Isolated Desk):** A lightweight separate folder copy of the problem repository for each AI agent (`workers/solver-a`, `solver-b`, ...) sharing one Mathlib `.lake/packages` cache so you avoid duplicating tens of gigabytes on disk.
- **Self-Tuning Compile Gate (`CompileSlotGate`):** `lts-fleet`'s closed-loop RAM & CPU controller. It continuously measures live free OS/cgroup/commit-safe memory, accounts for the 20-second startup ramp of sibling Lean runs, and dynamically admits or queues overlapping compiles in FIFO order — letting 6–10+ agents safely saturate available compute at peak speed without swap thrashing, and hot-reloading `quiet` / `balanced` / `max` changes live.
- **Raced Target:** A problem that someone else on LeftToSolve submitted or merged while your agent was working on it. `lts-fleet` checks `/api/pending` and `/api/desk/taken` automatically so your agent stops and pivots cleanly.
- **Refresher, Hygiene & Submitter Daemons:** Lightweight background processes managed in one command via `lts-fleet up --detach` / `down`. The *refresher* updates open problem queues every 8 minutes; the *hygiene daemon* runs deterministic race-checks, soundness spot-checks, orphan-process cleanup (controlled by a single `hygiene.orphan_guard_enabled` toggle), and every 30 minutes performs scratch/artifact pruning, stale lock cleanup, and idle offline `auto_heal_workspace` recovery (skipped while provisioning, sending, or compiling); the *submitter* takes proofs handed off in `<1s`, runs full official verification (`tools/check.sh`) with an 8-hour exact-SHA256 cache for `check_only` / `atomic-submit` (and single-proof `check_only` verification), auto-recovers from transient errors, and uploads batches with adaptive backoff.
- **Harness-Local Active Overseers & Neutral Bus:** Each supported harness runs its own local Active Overseer (`overseer.per_harness: true`), inspecting actual `.lean` files on disk, triggering partial-work rescues (`--rescue`) or root inlining (`inline`), and exchanging cross-harness wins and dead-end blocks exclusively through the neutral `lts-fleet` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `docs/LEAN4_PATTERNS.md`).
