# Agent Instructions (`CLAUDE.md` / `AGENTS.md` Drop-In)

Include or symlink this file in your project root when running Antigravity, Claude Code, Codex, Gemini CLI, Grok Build, or generic MCP agents on a LeftToSolve Fleet workspace.

- **Primary Goal:** Systematically advance and solve unsolved problems through rigorous Lean 4 proofs, genuine structural multi-lemma decompositions, verified helper-bearing rescues (`include_rescues=true` by default), and unbroken cross-agent continuity (`<id>.agent.txt`, `<id>.fleet_notes.md`, and `claims/attempt_notes.jsonl`). `atomic-submit` allows genuine structural decompositions and rejects only objectively degenerate partial splits (`DEGENERATE_REDUCTION_REFUSED`, exit `2`).
- **Strict Provider-Boundary Hygiene:** Every solver and Overseer operates strictly inside its own harness/pool boundary (enforced locally and across Armada's `WatchdogEngine`). Never inspect, spawn, kill, or command sessions belonging to another AI harness. Set `"account_group"` on `pools[]` to isolate or federate quota cooldowns across pools of the same provider. All cross-harness coordination flows exclusively through the neutral `lts-fleet` MCP tools / `claims/` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `claims/safety_triggers.jsonl`, `claims/wedges/<pid>.jsonl`, `claims/rescue/`, `docs/LEAN4_PATTERNS.md`, `docs/LOCAL_PATTERNS.md`, `docs/ANTI_PATTERNS.md`, `docs/LOCAL_ANTI_PATTERNS.md`).

## Primary MCP Tools (`lefttosolve-fleet` MCP Server, via `lts-fleet mcp`)
- **Solver Tools:**
  - `fleet_inbox_read` / `fleet_inbox_ack` — read and acknowledge neutral Maildir advisories.
  - `fleet_next_targets` (`kind`: `"root"`, `"tree"`, `"rescue"`, `"all"`) — pull sharded uncontested targets.
  - `fleet_claim` / `fleet_release` (`rescue=True` with `attempted_notes="..."` for helper-bearing checkpoints, or `reason` — objective defects go to `skip_targets.jsonl`; non-defect barriers go to `attempt_notes.jsonl` with progressive cooldown).
  - `fleet_stage` / `fleet_compile` — fetch prerequisites/briefs, lint, race-check, and RAM-gate compiles.
  - `fleet_inline` — deterministically inline verified helpers `H1..Hk` into one standalone `<= 1,600 KiB` `proofs/<root>.lean`.
  - `fleet_handoff` / `fleet_atomic_submit` — `<1s` single-proof handoff or SHA256-cached multi-file atomic submission.
  - `fleet_worker_cooldown` / `fleet_rescue_list` — report AI model provider quota cooldowns (never GitHub/git/site HTTP 429s) and inspect open rescue bundles.
- **Harness-Local Overseer & Neutral Bus Tools:**
  - `fleet_hygiene_snapshot` — read precomputed `claims/hygiene_snapshot.json` (zero-token janitor state).
  - `fleet_overseer_spot_check` / `fleet_overseer_post_advisory` — verify `.lean` files on disk and send Maildir nudges to owned workers.
  - `fleet_overseer_strategy_get` / `fleet_overseer_strategy_set` — dynamically steer `primary_mode`, `max_depth`, `allow_deep_closers`, `deep_closer_max_open`, `deep_closer_max_depth`, `boost_families`, `suppress_families`, and `worker_overrides` in `claims/strategy.json`.
  - `fleet_sys_status` / `fleet_sys_nudge` / `fleet_sys_fix` / `fleet_sys_harvest` — Rule-of-Two systematization and win-harvesting ledger.
  - `fleet_reap_insights` — mine events, skips, races, and results into `claims/telemetry_weights.json`.
  - `fleet_safety_triggers` (`list`, `export-metadata`) — inspect active exact-scoped API safety triggers or export safe 8-key metadata.
  - `fleet_block_external` / `fleet_unblock_external` — manage verified `claims/BLOCKED_EXTERNAL.flag`.
  - `fleet_bus_read` / `fleet_bus_publish` — exchange neutral cross-harness advisories on `claims/armada_bus.jsonl`.
  - `fleet_wedge_action` — run systemic Wedge Mode dossier steps (`claims/wedges/<pid>.jsonl`: Step A trigger, Step B read-only recon, Step C synthesis/outcome; zero live chat rooms).
- **Armada & Compute Node Tools (multi-host coordinator enrollment is experimental):**
  - `fleet_armada_status` — inspect Armada coordinator topology, enrolled nodes, active claims, desk leases, `account_group` quota groups, and waves.
  - `fleet_exec_search` — run an allowlisted auxiliary search runtime (`python3`, `python`, `g++`, `cadical`, `kissat`) under `ExecGuard` Linux `bwrap` sandbox (fails closed without `bwrap`; `allow_unsandboxed=False` on MCP) and RAM/timeout caps (requires double opt-in: `node_agent.enable_exec_search=true` and `LTS_ENABLE_EXEC_SEARCH=1`).
  - `fleet_lsp_query` — query the warm Lean 4 LSP pool (`hover`, `diagnostics`, `check`) when `node_agent.lsp_pool_size > 0` and free RAM allows.
  - `fleet_findings_list` / `fleet_findings_report` — list or record structured findings (`proof_win`, `obstruction`, `misstated`, `dead_branch`, `lint_trap`) in the Armada findings ledger.
- **MCP Resources:** `lts://docs/sop`, `lts://docs/lean4-patterns`, `lts://docs/anti-patterns`, `lts://state/hygiene-snapshot`, `lts://state/config-summary`, `lts://state/rescue-queue`, `lts://state/bus`.

## Headless Solver Restrictions (Option A Baseline)
- **Codex:** `sandbox_workspace_write.network_access = false` by default (explicit boolean opt-in required via `sandbox_network_access`).
- **Claude Code:** `CLAUDE_WORKSPACE_DENY_RULES` block reading/editing/writing `~/.ssh/**`, `~/.codex/**`, `**/.codex_fleet/**`, `**/.env*`, `**/submit.env`, `**/fleet.config*.json`, private key files (`*.pem`, `*.key`, `*.ppk`, `*_ed25519`, `*_rsa`, `*_ecdsa`), and editing/writing `PAUSED.flag`, `PROJECT_PAUSED.flag`, and `BLOCKED_EXTERNAL.flag`.
- **MCP Role Scope:** `--role solver` enforces a 23-tool positive allowlist (`_SOLVER_ALLOWED_TOOLS` in `lts_fleet/mcp_server.py`) plus sub-action guards restricting `fleet_wedge_action` to `{"status", "detect", "recon"}`, `fleet_safety_triggers` to `{"list"}`, and `fleet_worker_cooldown` against pool-scoped `set`/`clear` and `clear_all=true`. Transition to Claude Code OS sandboxing and narrower shell command allowlists (Option B) is planned for `v0.5.4` ([`docs/specs/v054_roadmap.md`](../docs/specs/v054_roadmap.md)).

## CLI Quick-Reference Cheat Sheet (`lts-fleet`)
- **MCP & Harness/Pool/Overseer Lifecycle:** `lts-fleet mcp`, `lts-fleet harness register`, `lts-fleet pool up|down`, `lts-fleet overseer up|down|status` (auto-launched recurring CLI Active Overseers for `claude-code`, `codex`, `gemini-cli`, `grok-build`; IDE/MCP chats `antigravity`/`generic-mcp` stay manual via `overseer-<harness>.md` / `overseer.md`), `lts-fleet up --detach|--status`, `lts-fleet down` (core daemons only by default; `--all` stops core daemons, CLI overseers, and running CLI solver pool workers; Windows-only Tray Quit stops everything), `lts-fleet hygiene`, `lts-fleet prompts`, `lts-fleet doctor [--online]`, `lts-fleet resources --compare`, `lts-fleet reap`, `lts-fleet dev-health`
- **Solver Core:**
  - `lts-fleet claim list` | `lts-fleet discover next --worker <x> --mode tree|root --top 10` (`tree` first, then `root` fallback)
  - `lts-fleet claim claim --worker <x> --problem <id>`
  - `lts-fleet stage --worker <x> --target <id> [--lease]`
  - `lts-fleet compile --worker <x> --file <path>`
  - `lts-fleet inline --root <id> --reduction <path> --helpers <h1...> --out <path>`
  - `lts-fleet handoff --worker <x> --problem <id>`
  - `lts-fleet atomic-submit --worker <x> --items <root>.R1 <root>.R1.H1 ...`
  - `lts-fleet release --rescue --worker <x> --problem <id> --proof-path <path> --attempted-notes "<notes>"` (or `lts-fleet rescue list`; leftover released skeleton/checkpoint drafts auto-archive into `scratch/`)
  - `lts-fleet claim release --worker <x> --problem <id> --reason "<why>"`
  - `lts-fleet inbox read|ack --worker <x> [--id <msg_id>]` | `lts-fleet worker cooldown|clear-cooldown|cooldowns`
- **Overseer, Pause & Blocker Controls:**
  - `lts-fleet pause [--project]` / `lts-fleet resume [--project]` | `lts-fleet block --reason "<why>"` / `lts-fleet unblock`
  - `lts-fleet overseer audit [--from-snapshot]` | `spot-check` | `race-check` | `nudge` | `strategy show|set|reset` | `bus read|publish`
  - `lts-fleet wedge status|detect|open|recon|synthesize|outcome` (on `claims/wedges/<pid>.jsonl`)
  - `lts-fleet safety-triggers list|export-metadata`
- **Armada, Node & Cargo Pack Controls:**
  - `lts-fleet armada up|down|status|add-node|revoke-node|drain-node|nodes|findings|waves` *(multi-host enrollment experimental)*
  - `lts-fleet node [--host 127.0.0.1 --port 8790] [--tmpfs|--no-tmpfs] [--enable-exec-search] [--allow-unsandboxed-search] [--lsp-pool N]`
  - `lts-fleet cargo-pack status|check|load` (plus `cargo_pack.auto_update` for scheduled auto-updates) | `lts-fleet pack review|aggregate`
  - `lts-fleet overseer sys status|nudge|fix|harvest` | `lts-fleet overseer check-config`
  - `lts-fleet overseer prune-scratch --hours 24 [--worker <x>]` | `prune-artifacts --hours 48`

## Non-Negotiable Guardrails
1. Never run `git log -- <path>`, `git show upstream/main:...`, `git ls-tree -l`, `git fetch upstream`, `oma.sh sync`, or `oma.sh send` from a solver worktree.
2. Never claim new work while `claims/PAUSED.flag`, `claims/PROJECT_PAUSED.flag`, or `claims/BLOCKED_EXTERNAL.flag` is active.
3. Work strictly inside `workers/solver-<x>/` (sibling family generators may only be copied read-only into your own `scratch/`). Hold at most 1 active claim at a time.
4. Production proofs (`proofs/`) must pass `tools/lint.py`, stay `<= 1,850 KiB` (`<= 1,600 KiB` for `inline`; `reductions/` and `statements/` remain capped at `512 KiB`), target `< 12 GB` peak verification RSS as a manual headroom goal (note: `DOWNSTREAM_LIMIT_PARITY` checks configured `resources.lean_memory_mb` — which auto-derives compile, verify, and orphan RSS caps — against the hardcoded `16384` MB CI ceiling, not measured RSS), and contain zero `sorry`, zero `axiom`, zero `admit`, zero `native_decide`, zero double quotes, and legal `set_option ... in` only. Orphan cleanup uses the single `hygiene.orphan_guard_enabled` switch, and `aggressiveness` applies only to local PC checking (never throttles remote nodes).
5. Never iterate `> 2` benchmark passes on a `> 1,850 KiB` scratch `.lean` file, and never chain redundant `--verify-only` loops before live `atomic-submit`. Consult `docs/LEAN4_PATTERNS.md` and `docs/ANTI_PATTERNS.md` (Cargo-Pack-managed baselines — never edit directly; updates claw back flawed entries automatically), plus `docs/LOCAL_PATTERNS.md` and `docs/LOCAL_ANTI_PATTERNS.md` (local workspace addenda; `lts://docs/anti-patterns` serves managed + local), before heavy kernel proofs. Write local SOP notes to `docs/LOCAL_SOP_NOTES.md`.
6. Respect the 5-minute feasibility gate and `overseer.claim_warn_minutes` kill-switch (default 20 minutes): checkpoint with `--rescue` whenever `>= 1` compiled helper lemma exists, or release cleanly with a structured barrier note (`approach; breaks_at: ...; salvage: ...`, routed to `claims/attempt_notes.jsonl` with progressive 2h/6h/24h cooldown; reserve `skip_targets.jsonl` strictly for objective defects). When `/api/desk/next` returns `steps_paused`, only server leases are paused — keep working both open tree leaves and roots lease-free via `lts-fleet claim` and `lts-fleet stage` (without `--lease`). Never kill processes by generic name (`lean`, `lake`, `python`, `git`, `bash`).
7. **Scoped `safety_triggers` & Systemic Wedge Mode:** `pack/rules/safety_triggers.json` (managed baseline; `rules/safety_triggers.json` in the Cargo Pack repo) and `claims/safety_triggers.jsonl` (local append log) block exact `(target_id, harness, model)` pairs only after `>= 2` independent API-level refusals (never solver prose or topic keywords); `"default"` model aliases expire after a `1..30`-day TTL (pack rules export metadata-only `incident_count >= 2`); widening to `root_statement` happens only after `>= 2` distinct targets under the same root trigger on the same `(harness, model)`; override explicitly with `--allow-tier3`. Wedge Mode (`claims/wedges/<pid>.jsonl`, via `lts-fleet wedge ...` / `fleet_wedge_action`) auto-wakes when **both** (`AND`) pool gridlock (`>= 3` idle/zero-compile/cycling workers) and a nominated target (`P0_own_partial` 1–2 open leaves or `>= 2` `breaks_at` notes) occur, while manual Overseer nomination works independently without gridlock (stale open cycles expire after `900s`, scoped per problem). It runs a 3-step async dossier (zero live chat rooms): **Step A (trigger)** opens the dossier and dispatches disjoint read-only recon lenses (`empirical` / `structural` / `reformulation`); **Step B (recon)** runs ~10m across 2–4 workers submitting structured 4-field entries; **Step C (synthesis / outcome)** selects 1–2 seams and exits directly into a concrete `--rescue` helper or `R1` reduction (writing any `new_barrier` back to `attempt_notes.jsonl`).
