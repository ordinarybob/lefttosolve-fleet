# Getting Started with LeftToSolve Fleet

This guide walks you from a fresh computer to a running multi-agent fleet on **[lefttosolve.com](https://lefttosolve.com)**.

LeftToSolve Fleet pairs your AI solver agents with a self-tuning RAM and CPU gate (so parallel Lean checks stay fast without freezing your computer) and a built-in Active Overseer (which checks actual `.lean` files, avoids wasted effort on dead branches or online races, and shares useful proof patterns across your fleet).

---

## 1. Install the Prerequisites

You need **Git**, the **GitHub CLI**, and **Lean 4** (plus `coreutils` on macOS). You only need **Python 3.10+** if you install from a wheel or source — skip Python if you download a portable desktop bundle.

### Windows

Open **PowerShell** and install any missing tools:

```powershell
# 1. Git (also installs Git Bash)
winget install --id Git.Git -e

# 2. GitHub CLI
winget install --id GitHub.cli -e

# 3. Optional — only for wheel or source installs (not needed for the portable bundle)
winget install --id Python.Python.3.12 -e
```

Then install **Lean 4 (`elan`)** using the guide at [lean-lang.org/install](https://lean-lang.org/install/) (or download `elan-init.exe` from [elan releases](https://github.com/leanprover/elan/releases) and accept the defaults).

Reopen PowerShell so the new tools are on your `PATH`, then sign in to GitHub:

```powershell
gh auth login
```

Choose **GitHub.com -> HTTPS -> Login with a web browser**.

---

### macOS

Using [Homebrew](https://brew.sh):

```bash
brew install git gh coreutils
# Optional — only for wheel or source installs (not needed for the portable bundle):
brew install python@3.12
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

Homebrew `coreutils` provides `gtimeout`, which Lean verification scripts use. Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

### Linux / WSL2 (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y git gh curl openssh-client
# Optional — only for wheel or source installs (not needed for the portable bundle):
sudo apt install -y python3 python3-venv
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

Optional on Linux: `sudo apt install -y bubblewrap` enables sandboxed proof checks. Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

## 2. Install `lts-fleet` and Run Setup

Pick either a **Portable Desktop Bundle** (includes its own Python runtime) or the **Python Release Wheel**.

**Option A — Portable Desktop Bundle (Recommended):**

1. Download the archive for your OS from [GitHub Releases](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest) (`lefttosolve-fleet-v0.7.0-windows-x64.zip`, `lefttosolve-fleet-v0.7.0-macos-arm64.tar.gz`, `lefttosolve-fleet-v0.7.0-macos-x64.tar.gz`, or `lefttosolve-fleet-v0.7.0-linux-x64.tar.gz`) and extract it.
2. Launch the Setup Wizard and Fleet dashboard:
   - **Windows:** Double-click `LeftToSolve Fleet.cmd` (if SmartScreen prompts for an unsigned download, choose **More info -> Run anyway**). Add the bundle's `bin\` folder to your User `PATH` if you want to run `lts-fleet` in terminals.
   - **macOS:** Inside the extracted folder, run `xattr -dr com.apple.quarantine .` once to clear Gatekeeper quarantine, then open `LeftToSolve Fleet.app`. You can drag it to `/Applications` afterward and add its `Contents/Resources/bin` folder to your `PATH`.
   - **Linux:** Run `./lefttosolve-fleet-gui` (optionally run `./install-desktop-entry.sh` to add a launcher and link `lts-fleet` into `~/.local/bin`).

**Option B — Release Wheel (`uv`, `pipx`, or `venv`):**

Download `lefttosolve_fleet-0.7.0-py3-none-any.whl` from [GitHub Releases](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest), then install it:

```bash
# Globally with uv (recommended):
uv tool install lefttosolve_fleet-0.7.0-py3-none-any.whl

# Or globally with pipx:
pipx install lefttosolve_fleet-0.7.0-py3-none-any.whl

# Or inside a virtual environment:
mkdir -p ~/lefttosolve-fleet && cd ~/lefttosolve-fleet
python3 -m venv .venv
source .venv/bin/activate
# On Windows PowerShell, use: python -m venv .venv  and  .\.venv\Scripts\Activate.ps1
pip install lefttosolve_fleet-0.7.0-py3-none-any.whl
```

**Option C — Install from Source:**

```bash
git clone https://github.com/ordinarybob/lefttosolve-fleet.git
cd lefttosolve-fleet
python3 -m venv .venv
source .venv/bin/activate
# On Windows PowerShell, use: python -m venv .venv  and  .\.venv\Scripts\Activate.ps1
pip install -e .
```

Open the graphical Setup Wizard (or run terminal setup):

```bash
lts-fleet ui
# Or terminal-only setup:
# lts-fleet init
```

### What Setup Configures

Setup checks your RAM and CPU cores, suggests safe defaults, and asks four things:

1. **GitHub handle:** Auto-detected if you already signed in with `gh auth login`.
2. **Speed mode (`quiet` / `balanced` / `max`):** Pick `quiet` for light background use, `balanced` for everyday work, or `max` for a dedicated machine. Speed mode applies only to local checking — it never throttles remote compile servers.
3. **Solver workspaces (1–64) and background submitters (1–16):** Press Enter to keep the recommended count for your machine. Automatic submitter scaling uses 1–4 submitters locally and up to 16 on remote backends.
4. **SSH upload key (for default direct uploads):** Say yes if you want signed direct uploads to LeftToSolve.

Setup saves `fleet.config.json` with your worker pools, clones `open-math-agents` (pointing `origin` at your fork and `upstream` at `lefttosolve2/open-math-agents`) and `formal-conjectures`, warms the shared Mathlib cache once, creates one lightweight worktree per worker, and builds ready-to-use prompts under `prompts/ready/`.

You can also connect your AI apps with one click in `lts-fleet ui` (via the shared `lefttosolve-fleet` MCP server) or configure remote SSH, HTTP, or hybrid compile offloading. In the Setup Wizard, **Starfighter** runs locally, **Admiral** offloads compiles to remote SSH or HTTP servers, and **Armada** combines local and remote compile nodes. See [docs/BACKEND_PLUGINS.md](BACKEND_PLUGINS.md) for backend details.

---

## 3. Add Your SSH Authentication Key to GitHub

If you use the default `site` upload mode, setup prints one line starting with `ssh-ed25519 ...`.

1. Copy that public key (saved at `~/.ssh/oma_lefttosolve_ed25519.pub` on Linux/macOS or `%USERPROFILE%\.ssh\oma_lefttosolve_ed25519.pub` on Windows).
2. Open [github.com/settings/ssh/new](https://github.com/settings/ssh/new).
3. Name it `LeftToSolve Upload Key`, keep Key Type as **Authentication Key**, paste the line, and click **Add SSH key**.

LeftToSolve checks signed direct uploads against the public keys on your GitHub account. If you prefer pull requests instead, set `"mode": "pr"` under `"submission"` in `fleet.config.json`.

---

## 4. Launch Your Fleet

### Step 1 — Run the Health Check

```bash
lts-fleet doctor
```

Make sure it reports `0 error(s)`. Follow any printed hint if something is missing. Add `--online` if you also want live GitHub login and remote backend checks.

### Step 2 — Start the Background Services

Inside your workspace folder, start the queue refresher, Health Monitor, and background submitters:

```bash
lts-fleet up --detach
```

Check their status with `lts-fleet up --status` (logs live under `logs/daemons/`). Stop core background services with `lts-fleet down`, or pass `--all` to also stop CLI overseers and running solver pool workers. On Windows, quitting from the system tray stops everything cleanly.

### Step 3 — Start Your Solvers and Overseers

Open your AI apps (**Antigravity, Claude Code, Codex, Gemini CLI, Grok Build**, or any MCP-compatible tool) at your **single workspace root folder** — not inside individual worker subfolders. `lts-fleet` isolates each solver automatically inside `workers/solver-<id>/`.

1. **Solvers (1–64 agents):**
   - **CLI apps (`codex`, `claude-code`, `gemini-cli`, `grok-build`):** Launch them directly from **Prompts**, **Overview**, or **Setup Step 5** in the dashboard (or run `lts-fleet pool up --pool <name>`).
   - **Chat or IDE apps (`antigravity`, `generic-mcp`, or manual chats):** Open one tab per solver in the workspace root and paste `prompts/ready/solver-a.md`, `solver-b.md`, and so on.
2. **Active Overseers:**
   - **CLI apps:** Manage detached overseers with `lts-fleet overseer up|down|status`.
   - **Chat or IDE apps:** Open one dedicated overseer tab per app in the workspace root and paste `prompts/ready/overseer-<app>.md` (or `overseer.md`), checking in on the configured review interval (15 minutes by default).

The background Health Monitor handles race checks, proof spot-checks, orphan cleanup, and periodic workspace housekeeping automatically, while each overseer reviews `.lean` files, guides partial-work rescues, and shares breakthroughs through the neutral fleet bus.

### Step 4 — Everyday Commands

- **Open the desktop dashboard:** `lts-fleet ui`
- **Check terminal status:** `lts-fleet status`
- **Start / inspect / stop services:** `lts-fleet up --detach`, `lts-fleet up --status`, `lts-fleet down`
- **Regenerate agent prompts:** `lts-fleet prompts`
- **Pause gracefully** (workers finish their current proof and stop claiming new work): `lts-fleet pause` (or `lts-fleet pause --project` to pause the whole project)
- **Resume work:** `lts-fleet resume` (or `lts-fleet resume --project`)
- **Compare speed modes on this PC:** `lts-fleet resources --compare`
- **Inspect Wedge dossiers and safety triggers:** `lts-fleet wedge status` and `lts-fleet safety-triggers list`

---

## 5. Quick Fixes for Common Problems

| What You See | How to Fix It |
| :--- | :--- |
| `gh found ... but not logged in` | Run `gh auth login`, finish signing in in your browser, and re-run `lts-fleet doctor`. |
| `lake not found` | Install Lean 4 from [lean-lang.org/install](https://lean-lang.org/install/), reopen your terminal, and re-run `lts-fleet init`. |
| Missing `python3 >= 3.10` | Use the portable bundle's launcher so its built-in Python is used, or install Python 3.10+ (`brew install python@3.12` on macOS or `sudo apt install python3` on Linux/WSL2). |
| macOS missing `timeout` (`gtimeout`) | Run `brew install coreutils`, reopen your terminal, and re-run `lts-fleet doctor`. |
| Computer feels sluggish while agents run | Switch `"aggressiveness"` in `fleet.config.json` from `"balanced"` to `"quiet"` and save (running services pick it up automatically). |
| Computer rebooted mid-run | Run `lts-fleet up --detach`. Leftover locks and slots from the previous boot are cleared automatically. |
| Windows warning about `WindowsApps\python.exe` | Install standard Python (`winget install Python.Python.3.12`) or `uv` instead of the Microsoft Store stub. |

---

## 6. Plain-English Glossary

- **Lean 4 & Mathlib:** Lean 4 is a strict mathematical proof checker, and Mathlib is its shared library of proved theorems. Every accepted proof must pass Lean's kernel without shortcuts (`sorry`, custom `axiom`, `admit`, or `native_decide`) and fit within the proof size limit (`1,850 KiB`, or `512 KiB` for reductions and statements).
- **Root Problem vs. Reduction Tree & Sibling Leaves:** A *root problem* is a standalone theorem. Harder problems can be split into smaller helper goals (a *reduction tree*), and each sub-goal is called a *leaf*.
- **Verified Solves vs. Held Points:** A direct root problem counts immediately once verified. A leaf holds its points until every sibling leaf in the same tree is proved all the way back to the root. That is why the fleet tracks verified solves per hour and saves usable partial progress with rescues instead of throwing work away.
- **Worktree (Isolated Desk):** A lightweight separate checkout for each solver (`workers/solver-a`, `solver-b`, ...) that shares one Mathlib cache so disk usage stays small.
- **Compile Gate:** The traffic controller that checks free RAM and CPU before starting each Lean compile, queues extra checks cleanly when memory gets tight, and picks up speed-mode changes automatically.
- **Raced Target:** A problem that someone else submitted or merged on LeftToSolve while your solver was working on it. The fleet detects races automatically so the solver moves on instead of wasting time.
- **Background Services:** Three lightweight daemons started by `lts-fleet up --detach`. The *refresher* keeps problem queues current, the *Health Monitor* runs race checks, spot-checks, orphan cleanup, and periodic pruning, and the *submitter* verifies handed-off proofs and uploads them in batches.
- **Active Overseers & Fleet Bus:** Each AI app can run its own local overseer that reads actual `.lean` files, checks stalled claims, coordinates rescues, and shares discoveries with every other harness through the shared fleet bus.
