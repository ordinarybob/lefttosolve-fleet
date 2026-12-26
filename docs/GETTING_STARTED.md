# Getting Started with LeftToSolve Fleet

This step-by-step guide walks you from a fresh computer to a running multi-agent fleet on **[lefttosolve.com](https://lefttosolve.com)** — no prior Lean 4 or DevOps background required.

---

## 1. Install the 4 Free Prerequisites

LeftToSolve Fleet coordinates AI agents on your machine using four standard tools: **Python 3.10+**, **Git**, the **GitHub CLI (`gh`)**, and **Lean 4 (`elan`)**.

### Windows

Open **PowerShell** and install any tools you do not already have:

```powershell
# 1. Git (also installs Git Bash, which LeftToSolve uses behind the scenes)
winget install --id Git.Git -e

# 2. GitHub CLI
winget install --id GitHub.cli -e

# 3. Python 3.12 (standard install — preferred over the Microsoft Store stub)
winget install --id Python.Python.3.12 -e
```

Then install **Lean 4 (`elan`)** by running the official installer from [elan.lean-lang.org](https://elan.lean-lang.org) (or download `elan-init.exe` from the [elan releases page](https://github.com/leanprover/elan/releases) and accept the defaults).

Close and reopen PowerShell so the new tools appear on your `PATH`, then sign in to GitHub:

```powershell
gh auth login
```

Choose **GitHub.com -> HTTPS -> Login with a web browser** and follow the prompt.

---

### macOS

Using [Homebrew](https://brew.sh):

```bash
brew install git gh python@3.12 coreutils
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

*(Homebrew `coreutils` gives macOS the `gtimeout` utility that Lean verification scripts expect; `lts-fleet` wires it up automatically.)*

Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

### Linux / WSL2 (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y git gh python3 python3-venv curl openssh-client
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
```

*(Optional on Linux: `sudo apt install -y bubblewrap` enables sandboxed proof checks automatically.)*

Restart your terminal (or run `source "$HOME/.elan/env"`), then sign in to GitHub:

```bash
gh auth login
```

---

## 2. Download and Set Up LeftToSolve Fleet

1. Go to [**GitHub Releases**](https://github.com/ordinarybob/lefttosolve-fleet/releases/latest) and download the **Quickstart** file for your OS:
   - **Windows:** `lefttosolve-fleet-v0.2.0-quickstart.zip`
   - **macOS / Linux / WSL2:** `lefttosolve-fleet-v0.2.0-quickstart.tar.gz`
2. Extract it to a short folder path (for example `C:\lefttosolve-fleet` on Windows or `~/lefttosolve-fleet` on macOS/Linux).
3. Run the quickstart script:
   - **Windows:** Double-click **`quickstart.bat`** (or run `.\quickstart.ps1` in PowerShell).
   - **macOS / Linux / WSL2:** Open a terminal in that folder and run `./quickstart.sh`.

### What the Setup Wizard Asks You

The wizard (`lts-fleet init`) measures your RAM and CPU cores, shows you recommendations, and asks four simple questions:

1. **GitHub handle:** Your GitHub username (auto-detected if you already ran `gh auth login`).
2. **Speed mode (`quiet` / `balanced` / `max`):**
   - Pick **`quiet`** if this is your daily computer and you want zero lag.
   - Pick **`balanced`** for a fast default that still keeps your machine responsive.
   - Pick **`max`** for a dedicated machine or overnight runs.
3. **Number of solver workspaces (1–10):** Press Enter to accept the recommendation for your RAM.
4. **Generate an SSH key for fast uploads? (`y/n`):** Choose **`y`**.

The wizard then downloads the LeftToSolve problem catalog and pre-compiled Lean math library cache once (this first download takes a few minutes; after that, proofs compile in seconds) and creates personalized prompt files inside `prompts/ready/`.

---

## 3. Add Your SSH Key to GitHub (2 Minutes, Big Speedup)

At the end of setup, `lts-fleet init` prints a single line starting with `ssh-ed25519 ...`.

1. Copy that line (you can also view it anytime in `~/.ssh/oma_lefttosolve_ed25519.pub` or `%USERPROFILE%\.ssh\oma_lefttosolve_ed25519.pub`).
2. Open **[https://github.com/settings/ssh/new](https://github.com/settings/ssh/new)**.
3. Give it a title like `LeftToSolve Upload Key`, keep Key Type as **Authentication Key**, paste the line, and click **Add SSH key**.

**Why?** LeftToSolve verifies your identity via your public GitHub SSH key so your background uploader can send finished proofs directly to the website in seconds instead of opening slower fallback Pull Requests.

---

## 4. Launch Your Fleet

*(If you installed via Quickstart, use `.\lts-fleet` on Windows or `./lts-fleet` on macOS/Linux. If you installed globally with `uv tool install` or `pipx`, just type `lts-fleet`.)*

### Step 1 — Verify Health

```bash
lts-fleet doctor
```

Look for `0 error(s)` at the bottom. If anything shows `[ERR]`, the message tells you the exact fix.

### Step 2 — Start the Background Helpers

```bash
lts-fleet up --detach
```

This starts the problem-list refresher and proof uploader in the background so your AI agents never wait around for uploads.

### Step 3 — Start Your AI Solver Chats

Open your preferred AI coding app (**Claude Code, Codex, Antigravity, Gemini CLI, Cursor**, etc.) in your fleet folder and open as many chats as you configured (for example, 4 chats for workers `a`, `b`, `c`, `d`):

- In Chat 1, paste the contents of **`prompts/ready/solver-a.md`**.
- In Chat 2, paste the contents of **`prompts/ready/solver-b.md`**.
- In Chat 3, paste **`prompts/ready/solver-c.md`**, and so on.

Each prompt already has its worker letter filled in — no editing required.

### Step 4 — Check Progress, Pause, or Stop

- **See live progress:** `lts-fleet status`
- **Pause gracefully** (agents finish their current proof and stop taking new ones): `lts-fleet pause`
- **Resume work:** `lts-fleet resume`
- **Stop background helpers:** `lts-fleet down`

---

## 5. Quick Fixes for Common Hiccups

| What You See | How to Fix It |
| :--- | :--- |
| `gh found ... but not logged in` | Run `gh auth login`, finish signing in via browser, and re-run `lts-fleet doctor`. |
| `lake not found` | Install Lean 4 from [elan.lean-lang.org](https://elan.lean-lang.org), open a new terminal, and re-run `lts-fleet init`. |
| Computer feels sluggish while agents run | Open `fleet.config.json`, change `"aggressiveness": "balanced"` to `"quiet"`, and save. Running helpers adapt automatically — no restart needed. |
| Rebooted computer while fleet was running | Simply run `lts-fleet up --detach` again. Stale locks and compile slots from the previous boot are cleaned up automatically. |
| Changed `worker_count` in `fleet.config.json` | Run `lts-fleet init` (to add any new worker folders) or `lts-fleet prompts` (to refresh `prompts/ready/`). |
| Windows warning about `WindowsApps\python.exe` | Install standard Python (`winget install Python.Python.3.12`) or `uv`, so cancelled solver scripts never linger as background orphans. |

---

## 6. Plain-English Glossary

- **Lean 4 & Mathlib:** Lean 4 is a programming language and strict proof checker; Mathlib is its massive community library of already-proved mathematics. Every proof submitted to LeftToSolve must pass Lean 4's kernel checker with zero shortcuts (`sorry`, `axiom`, or `native_decide`).
- **Root Problem vs. Reduction Tree & Sibling Leaves:** A *root problem* is a standalone math question. Sometimes a hard problem is broken down into smaller helper questions (a *reduction tree*), whose individual sub-goals are called *sibling leaves* (`H1`, `H2`, ...).
- **Realized Points vs. Held Points:** On LeftToSolve, solving a direct root problem awards points right away. Solving one leaf of a reduction tree holds those points until **every** sibling leaf in that tree is proved all the way back to the root. That is why `lts-fleet` prioritizes direct roots and small trees you can finish completely.
- **Worktree (Isolated Desk):** A lightweight separate folder copy of the problem repository for each AI agent (`workers/solver-a`, `solver-b`, ...) that shares one Mathlib download so you do not waste tens of gigabytes of disk space.
- **Compile Slot:** A ticket in `lts-fleet`'s memory traffic controller. Even if 6 AI agents are running, only as many Lean proof checks run at the exact same second as your free RAM safely allows — the rest wait a few seconds in line instead of freezing your computer.
- **Raced Target:** A problem that someone else on LeftToSolve submitted or merged while your agent was working on it. `lts-fleet` detects this automatically so your agent drops it and moves on.
- **Refresher & Submitter:** The two lightweight background helpers started by `lts-fleet up`. The *refresher* updates the list of open problems every 8 minutes; the *submitter* takes finished proofs from your agents, runs the official checks, and uploads batches to LeftToSolve.
- **Overseer:** An optional supervisor agent (using `prompts/ready/overseer.md`) that checks the fleet every 15–20 minutes, verifies actual proof files on disk, catches races or stuck loops, and drops short correction notes into an agent's inbox.
