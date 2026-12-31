# LeftToSolve Fleet — AI Agent Setup & Operating Guide

If a user opened this repository (or an extracted portable release bundle) and asked you to **"set up LeftToSolve Fleet"** (or **"get me solving on lefttosolve.com"**), follow this playbook step by step.

**What this project is:** LeftToSolve Fleet (`lts-fleet`) orchestrates a group of AI problem solvers proving open Lean 4 problems on [lefttosolve.com](https://lefttosolve.com), built around four core pillars:
1. **Deterministic Hygiene Daemon & Built-In Harness-Local Active Overseers (Pillar #1):** A background Hygiene Daemon runs routine lock reaping, race-checks, spot-checks, orphan guards, and periodic pruning/compaction (`skip_targets.jsonl`, `attempt_notes.jsonl`, `raced_cache.jsonl`, `armada_bus.jsonl`, `events.jsonl`) and auto-heal. It auto-recycles hung CLI solvers after 10 minutes of total silence across logs, heartbeats, and compile slots, uses bounded crash-loop backoff, respects clean `idle_no_supply` exits with a 15-minute backoff (cleared immediately on operational `strategy.json` changes or actionable queue updates), ignores prose mentions of upstream/GitHub/site rate-limited APIs in quota detection, auto-recovers solvers and Overseers after account switches, and auto-guards remote compile blackouts. Built-in harness-local Active Overseers (`overseer.md` / `overseer-<harness>.md`) dynamically govern search depth, near-closure exemptions, and family priorities via `claims/strategy.json` (`fleet_overseer_strategy_set` / `lts-fleet overseer strategy set`), audit `.lean` proofs on disk (tracking `closure_breakdown` and `PARTIAL_SPLIT_FARMING`), preserve verified helper-bearing rescues (`include_rescues=true` by default), record non-defect barriers in `claims/attempt_notes.jsonl` (progressive 2h/6h/24h cooldown surfaced on `claim` & `stage`), and reserve `skip_targets.jsonl` strictly for objective defects (`false`/counterexample, `sorryAx`, `ZFC`-independent, `misstated`/`unfaithful`, `OOM`, `already merged`). Never skip or treat oversight as optional.
2. **Self-Tuning Compile-Slot Gate & Multi-Machine Offload (Pillar #2):** Live local RAM/CPU pacing (`quiet` | `balanced` | `max` — local PC only, never throttles remote nodes) plus **Starfighter** (local), **Admiral** (remote `ssh` on POSIX/Linux & macOS or cross-platform `http` `compile-worker` on Windows/macOS/Linux), and **Armada** (`hybrid` / multi-host `lts-fleet armada` coordinator + persistent `lts-fleet node` compute agents with Linux `/dev/shm` tmpfs slots and opt-in `exec-search` / `lsp-query`). Remote backends default to offline check-only verification with automatic catalog sync and self-tuned remote Lean 4 threads.
3. **Unified `pools` Dispatch, MCP Server, Atomic Inlining & Managed-vs-Local Cargo Packs (Pillar #3):** `schema_version: 2` `pools` configuration (with per-pool `account_group` quota isolation and federation), shared `lts-fleet mcp` tool server (including Armada/node tools `fleet_armada_status`, `fleet_exec_search`, `fleet_lsp_query`, `fleet_findings_list`, `fleet_findings_report`), collision-proof atomic `O_CREAT|O_EXCL` claim locks (with Windows unlink retry and `git safe.directory=*` sandbox hygiene), deterministic `lts-fleet inline` root merging (`<= 1,600 KiB`), and verified data-only **Cargo Packs** (`ordinarybob/lefttosolve-fleet-pack`, loaded via **Load Cargo** / `lts-fleet cargo-pack load` or optional `cargo_pack.auto_update`, with 3-stage community intake via **Deliver Cargo** and `lts-fleet pack review|aggregate`). Cargo Pack updates always overwrite managed baselines (`docs/LEAN4_PATTERNS.md`, `docs/FLEET_SOP.md`) so flawed entries claw back automatically, while migrating any local additions safely into `docs/LOCAL_PATTERNS.md` and `docs/LOCAL_SOP_NOTES.md`.
4. **Zero-Wait Non-Blocking Submission Pipeline & Degenerate-Split Gate (Pillar #4):** `<1s` handoff into elastic auto-scaling background submitters (`"submitters": "auto"`, cap `16`, with automatic scale-up on backlog, scale-down when drained/idle, and orphan reaping above target count) backed by an 8-hour exact-SHA256 verification cache, parallel per-root remote verification, adaptive `HTTP 429` git fetch backoff, and an objective degenerate-split gate (`DEGENERATE_REDUCTION_REFUSED`, exit `2`) allowing genuine structural multi-lemma decompositions while refusing single-hypothesis re-wraps, trivial `True` splits, and small finite-prefix peel-offs leaving the complementary tail unreduced.

---

## Safety & Consent Rules (Follow Strictly)

- **Ask before making global changes:** Confirm with the user before installing global tools (`elan`, `gh`, `git`, `coreutils`), modifying shell `PATH` profiles, or uploading an SSH key to GitHub.
- **Never leak secrets:** Never commit, print into shared files, or expose SSH private keys, GitHub tokens, or `compile-worker` auth tokens. Only share `.pub` public keys when instructing the user to paste them into GitHub.
- **Keep workspaces isolated:** Create the fleet workspace in a dedicated folder chosen by the user — never dump cloned problem repos inside an unrelated project or inside the `lefttosolve-fleet` source repo unless explicitly requested.
- **Never kill processes by generic name:** Never run `pkill python`, `taskkill /IM lean.exe`, etc. Use `lts-fleet down` / `lts-fleet pool down`, which verify exact PID ownership.
- **Windows Python rule:** Avoid the Microsoft Store MSIX `WindowsApps\python.exe` stub. Prefer the bundled `runtime\python.exe` (portable bundle) or standard python.org / `uv` Python 3.10+.

---

## Guided Setup Playbook (Run for the User)

### Step 0 — Clarify 4 Quick Decisions (Ask Once, Concisely)

Before provisioning, confirm (auto-detecting what you can first, such as `gh api user --jq .login` and installed AI apps):
1. **Workspace folder:** Where should fleet files, cloned repos, solver folders, and prompts live? (e.g., `~/lefttosolve-fleet` or `D:\lefttosolve-fleet` — avoid filling a tight system drive).
2. **Where should Lean 4 proof checking run?**
   - **Starfighter (this computer only)** *(best for most users)* — ask if they already have Lean 4 (`elan`/`lake`) in a custom folder before installing a second copy.
   - **Admiral (other computer(s))** *(1+ Windows, macOS, or Linux machines)* — **Paired Helper** (`lts-fleet compile-worker`, easiest, zero SSH/path setup) or **SSH**.
   - **Armada (this computer + others)** — combine this computer + one or more other machines.
3. **GitHub account & upload mode:** Confirm GitHub username and upload mode:
   - `site` *(recommended — fast signed batched uploads; requires an SSH Authentication Key on `https://github.com/<handle>.keys`)*.
   - `pr` *(Pull Requests — slower, requires no SSH key)*.
4. **Machine pace & AI apps:**
   - Pace: `quiet` (Passive Background, >=35% RAM free), `balanced` (Daily Driver, >=20% RAM free — recommended), or `max` (Dedicated Machine, >=10% RAM free).
   - AI app(s) to connect via MCP: `antigravity`, `claude-code`, `codex`, `gemini-cli`, `grok-build`, or `generic-mcp`.

### Step 1 — Ensure `lts-fleet` Is Runnable

- **Portable bundle:** Use `<bundle>/bin/lts-fleet` (or `<bundle>\bin\lts-fleet.cmd` on Windows; for `CreateProcess` tools with spaced args, `<bundle>\runtime\python.exe -I -X utf8 -m lts_fleet ...`). Offer to add `<bundle>/bin` to User `PATH` so solver terminals can call `lts-fleet` directly.
- **Git clone / wheel install:** Install in an isolated venv or tool env (zero third-party runtime dependencies):
  ```bash
  # From a git clone:
  python3 -m venv .venv && source .venv/bin/activate   # Windows: python -m venv .venv; .\.venv\Scripts\Activate.ps1
  pip install -e .
  # Verify:
  lts-fleet --version
  ```

### Step 2 — Check & Resolve Host Prerequisites

Run diagnostics first:
```bash
lts-fleet --config "<workspace>/fleet.config.json" doctor
```
Resolve any blocking errors before provisioning:
- **Git / Git Bash:** Required on all OSes (on Windows, Git for Windows provides Git Bash; WSL `System32\bash.exe` is rejected).
- **GitHub CLI (`gh`):** Must be installed (`https://cli.github.com`) and signed in (`gh auth login`).
- **macOS `coreutils`:** Required for `gtimeout` (`brew install coreutils`).
- **Lean 4 (`elan` / `lake`)** *(required for local or hybrid checking; not required on this PC for remote-only pools)*:
  - If the user already has Lean 4 installed in a custom directory (not on `PATH` or `~/.elan`), record that directory — you will set `"tools": {"elan_home": "<path-to-elan-root>"}` in `fleet.config.json` instead of reinstalling.
  - Otherwise, install via the official guide ([lean-lang.org/install](https://lean-lang.org/install/)):
    - **Windows PowerShell:** `irm https://elan.lean-lang.org/elan-init.ps1 | iex`
    - **macOS / Linux:** `curl https://elan.lean-lang.org/elan-init.sh -sSf | sh`

### Step 3 — Verify GitHub Signing Key (For `site` Mode)

Skip this step if the user chose `--mode pr`.
1. Check whether `~/.ssh/oma_lefttosolve_ed25519.pub` exists. If not, `--generate-ssh-key` in Step 4 creates it automatically (or generate with `ssh-keygen -t ed25519 -N "" -C "lefttosolve-<handle>" -f ~/.ssh/oma_lefttosolve_ed25519`).
2. Compare the `.pub` key token against `https://github.com/<handle>.keys`.
3. If it is not listed yet:
   - Print the single-line `.pub` key cleanly for the user.
   - Direct them to [github.com/settings/ssh/new](https://github.com/settings/ssh/new), choose **Key type: Authentication Key**, paste the key, and save.
   - Re-check `https://github.com/<handle>.keys` once they confirm it is added.

### Step 4 — Provision the Workspace Non-Interactively

Run `init` with the user's confirmed choices (add `--skip-cache` when using a remote-only compile pool so local Mathlib cache download is skipped):
```bash
lts-fleet --config "<workspace>/fleet.config.json" init \
  --non-interactive \
  --handle "<github-handle>" \
  --aggressiveness "<quiet|balanced|max>" \
  --workers "<N>" \
  --submitters "auto" \
  --harness "<primary-harness>" \
  --mode "<site|pr>" \
  --generate-ssh-key   # site mode only — omit for --mode pr
```
*(Optional: omit `--workers` / `--submitters` to let `lts-fleet` size them automatically — `"auto"` scales submitters 1–3 from worker count and local vs remote backend.)*

- **Custom `elan` folder:** If Lean 4 lives outside `~/.elan` / `PATH`, set `"tools": { "elan_home": "<path>" }` in `<workspace>/fleet.config.json`.
- **Multi-machine remote or hybrid compile offload (any OS — Windows, macOS, or Linux):**
  - **Paired Helper (recommended — loopback + SSH tunnel or encrypted VPN):** On each remote machine with Lean 4 & LeftToSolve Fleet set up (ideally under a dedicated unprivileged OS user/container without GitHub SSH keys or `gh` credentials), pass the shared token via `LTS_WORKER_TOKEN` (or `--token-file`, never `--token` on command-line `argv`) and bind to loopback:
    ```bash
    export LTS_WORKER_TOKEN="<shared-secret>"
    lts-fleet compile-worker --host 127.0.0.1 --port 8790
    ```
    Then forward port `8790` over an SSH tunnel (`ssh -N -L 127.0.0.1:8790:127.0.0.1:8790 <user>@<remote-host>`) or connect over an encrypted private VPN (such as Tailscale or WireGuard), and configure `"backend"` in `<workspace>/fleet.config.json` with `"provider": "http"` (1 machine) or `"provider": "hybrid"` (2+ machines or local + remote):
    ```json
    "backend": {
      "provider": "hybrid",
      "fallback_local": false,
      "nodes": [
        {"id": "office-pc", "transport": "http", "url": "http://127.0.0.1:8790", "token": "$LTS_WORKER_TOKEN", "ram_gb": 64, "tags": ["compile", "verify"]}
      ]
    }
    ```
    *(**Trusted-LAN plaintext-HTTP warning:** Only use `--host 0.0.0.0 --port 8790` with `LTS_WORKER_TOKEN` or `--token-file` on a strictly trusted private LAN or encrypted VPN like Tailscale/WireGuard — `compile-worker` and `node` speak plaintext HTTP, so bearer tokens and `.lean` proof sources are unencrypted on the wire; never expose `0.0.0.0` on untrusted networks or the public internet. For Armada multi-host setups, use `lts-fleet armada up` on the coordinator, `lts-fleet armada add-node --node-id <id>` to issue a one-time join code, and `lts-fleet node --host 127.0.0.1 --port 8790` on compute hosts with optional `--tmpfs`, `--enable-exec-search`, and `--lsp-pool <n>`. For SSH nodes, use `"transport": "ssh"`, `"host": "<user@host-or-alias>"`, and `"remote_fc_dir": "<path-to-formal-conjectures>"` (plus optional `"remote_oma_dir"`). See [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md).)*

### Step 5 — Connect AI Apps (MCP), Verify & Start the Fleet

1. **Detect and register MCP server** into the user's chosen AI app(s) (`harness register --all` registers only harnesses already configured in `pools`, so run `harness register <app> --scope workspace` for each additional chosen app):
   ```bash
   lts-fleet --config "<workspace>/fleet.config.json" harness detect --json
   lts-fleet --config "<workspace>/fleet.config.json" harness register --all --scope workspace
   # For each additional chosen app not in `pools`:
   lts-fleet --config "<workspace>/fleet.config.json" harness register <app> --scope workspace
   ```
2. **Run final preflight check** and confirm 0 errors:
   ```bash
   lts-fleet --config "<workspace>/fleet.config.json" doctor
   ```
3. **Check/load the latest verified Cargo Pack** (optional, keeps Lean 4 patterns, SOP rules, and discovery priors fresh without reinstalling the app; set `cargo_pack.auto_update: true` to automate scheduled checks and loads):
   ```bash
   lts-fleet --config "<workspace>/fleet.config.json" cargo-pack load
   ```
   *(Or click **Load Cargo** in the desktop GUI; community contributions go through **Deliver Cargo** and maintainer review via `lts-fleet pack review` / `lts-fleet pack aggregate`.)*
4. **Start managed background daemons** (queue refresher, submitter(s), hygiene):
   ```bash
   lts-fleet --config "<workspace>/fleet.config.json" up --detach
   ```
5. **Launch the desktop GUI dashboard** (optional, stays strictly on `127.0.0.1` with customizable palettes, High Contrast mode, Animations toggle, and **Load Cargo** / **Deliver Cargo** controls; closing it keeps daemons alive):
   ```bash
   lts-fleet --config "<workspace>/fleet.config.json" ui
   ```
   - **Pool & Armada controls:** Set `"account_group"` on `pools[]` to isolate or federate provider quota cooldowns across pools without crossing harness boundaries. Use `lts-fleet armada status|nodes|drain-node|revoke-node|findings|waves` to manage multi-host Armada state, and MCP tools `fleet_armada_status`, `fleet_exec_search`, `fleet_lsp_query`, `fleet_findings_list`, and `fleet_findings_report` when enabled.
6. **Hand off ready-to-launch agent prompts** in `<workspace>/prompts/ready/` (both `overseer.md` and per-harness `overseer-<harness>.md` are always generated):
   - Start **Active Overseer FIRST** (Required Core Pillar #1): for CLI-dispatch harnesses (`claude-code`, `codex`, `gemini-cli`, `grok-build`), you can launch and manage recurring CLI Active Overseers automatically via `lts-fleet --config "<workspace>/fleet.config.json" overseer up|down|status`; for IDE/chat harnesses (`antigravity`, `generic-mcp`), open a manual Overseer chat and paste `overseer-<harness>.md` (or `overseer.md`).
   - Then start **`solver-a.md`, `solver-b.md`, …** (one AI session per solver, or run CLI harnesses directly via `lts-fleet --config "<workspace>/fleet.config.json" pool up --pool default`).

---

## Contributing / Modifying This Repository

If the user is developing `lefttosolve-fleet` itself rather than setting up a solver fleet:
- Keep runtime dependencies at **zero** (Python 3.10+ stdlib only) and preserve 100% backward compatibility on CLI subcommands.
- Maintain strict zero-leak hygiene: never commit personal usernames, local machine paths, private hostnames, or tokens.
- Run the full offline test suite matching CI (`.github/workflows/ci.yml`) before finishing:
  ```bash
  python -W error -m unittest discover -s tests -v
  node --check lts_fleet/web/app.js && node --test tests/test_web_ui_phase6b.mjs
  ```
- **Mandatory per-release checklist:**
  1. Review and refresh `AGENTS.md`, `CLAUDE.md`, and `prompts/AGENT_INSTRUCTIONS.md` so agent instructions match current behavior (`scripts/release_harvest.py` enforces freshness automatically).
  2. Consolidate and sanitize new Lean 4 patterns and SOP rules directly into `ordinarybob/lefttosolve-fleet-pack` (do not use community **Deliver Cargo** intake for official pack releases) and sync via `python scripts/sync_pack_snapshot.py`.
  3. Verify harvest & full-repo privacy scan before tagging:
     ```bash
     python scripts/release_harvest.py --verify --version <ver> --require-receipt
     python scripts/release_harvest.py --scan-only
     ```
- See [`README.md`](README.md), [`docs/FLEET_SOP.md`](docs/FLEET_SOP.md), [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md), and [`docs/BACKEND_PLUGINS.md`](docs/BACKEND_PLUGINS.md) for deep design references.
