# Agent Instructions (`CLAUDE.md` / `AGENTS.md` Drop-In)

Include or symlink this file in your project root when running Antigravity, Claude Code, Codex, Gemini CLI, Grok Build, or generic MCP agents on a LeftToSolve Fleet workspace.

- **Primary Goal:** Systematically advance and solve unsolved problems through rigorous Lean 4 proofs, genuine structural multi-lemma decompositions, verified helper-bearing rescues (`include_rescues=true` by default), and unbroken cross-agent continuity (`<id>.agent.txt`, `<id>.fleet_notes.md`, and `claims/attempt_notes.jsonl`). `atomic-submit` allows genuine structural decompositions and rejects only objectively degenerate partial splits (`DEGENERATE_REDUCTION_REFUSED`, exit `2`).
- **Strict Provider-Boundary Hygiene:** Every solver and Overseer operates strictly inside its own harness/pool boundary (enforced locally and across Armada's `WatchdogEngine`). Never inspect, spawn, kill, or command sessions belonging to another AI harness. Set `"account_group"` on `pools[]` to isolate or federate quota cooldowns across pools of the same provider. All cross-harness coordination flows exclusively through the neutral `lts-fleet` MCP tools / `claims/` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `claims/rescue/`, `docs/LEAN4_PATTERNS.md`, `docs/LOCAL_PATTERNS.md`).

## Primary MCP Tools (`lts-fleet mcp`)
- **Solver Tools:**
  - `fleet_inbox_read` / `fleet_inbox_ack` — read and acknowledge neutral Maildir advisories.
  - `fleet_next_targets` (`kind`: `"root"`, `"tree"`, `"rescue"`, `"all"`) — pull sharded uncontested targets.
  - `fleet_claim` / `fleet_release` (`rescue=True` for helper-bearing checkpoints, or `reason` — objective defects go to `skip_targets.jsonl`; non-defect barriers go to `attempt_notes.jsonl` with progressive cooldown).
  - `fleet_stage` / `fleet_compile` — fetch prerequisites/briefs, lint, race-check, and RAM-gate compiles.
  - `fleet_inline` — deterministically inline verified helpers `H1..Hk` into one standalone `<= 1,600 KiB` `proofs/<root>.lean`.
  - `fleet_handoff` / `fleet_atomic_submit` — `<1s` single-proof handoff or SHA256-cached multi-file atomic submission.
  - `fleet_worker_cooldown` / `fleet_rescue_list` — report AI model provider quota cooldowns (never GitHub/git/site HTTP 429s) and inspect open rescue bundles.
- **Harness-Local Overseer & Neutral Bus Tools:**
  - `fleet_hygiene_snapshot` — read precomputed `claims/hygiene_snapshot.json` (zero-token janitor state).
  - `fleet_overseer_spot_check` / `fleet_overseer_post_advisory` — verify `.lean` files on disk and send Maildir nudges to owned workers.
  - `fleet_overseer_strategy_get` / `fleet_overseer_strategy_set` — dynamically steer `primary_mode`, `max_depth`, `allow_deep_closers`, `deep_closer_max_open`, `deep_closer_max_depth`, `boost_families`, `suppress_families`, and `worker_overrides` in `claims/strategy.json`.
  - `fleet_sys_status` / `fleet_sys_nudge` / `fleet_sys_fix` / `fleet_sys_harvest` — Rule-of-Two systematization and win-harvesting ledger.
  - `fleet_block_external` / `fleet_unblock_external` — manage verified `claims/BLOCKED_EXTERNAL.flag`.
  - `fleet_bus_read` / `fleet_bus_publish` — exchange neutral cross-harness advisories on `claims/armada_bus.jsonl`.
- **Armada & Compute Node Tools:**
  - `fleet_armada_status` — inspect Armada coordinator topology, enrolled nodes, active claims, desk leases, `account_group` quota groups, and waves.
  - `fleet_exec_search` — run an allowlisted auxiliary search runtime (`python3`, `python`, `g++`, `cadical`, `kissat`) under `ExecGuard` sandbox and RAM/timeout caps (requires double opt-in: `node_agent.enable_exec_search=true` and `LTS_ENABLE_EXEC_SEARCH=1`).
  - `fleet_lsp_query` — query the warm Lean 4 LSP pool (`hover`, `diagnostics`, `check`) when `node_agent.lsp_pool_size > 0` and free RAM allows.
  - `fleet_findings_list` / `fleet_findings_report` — list or record structured findings (`proof_win`, `obstruction`, `misstated`, `dead_branch`, `lint_trap`) in the Armada findings ledger.
- **MCP Resources:** `lts://docs/sop`, `lts://docs/lean4-patterns`, `lts://state/hygiene-snapshot`, `lts://state/config-summary`, `lts://state/rescue-queue`, `lts://state/bus`.

## CLI Quick-Reference Cheat Sheet (`lts-fleet`)
- **MCP & Harness/Pool/Overseer Lifecycle:** `lts-fleet mcp`, `lts-fleet harness register`, `lts-fleet pool up|down`, `lts-fleet overseer up|down|status` (auto-launched recurring CLI Active Overseers for `claude-code`, `codex`, `gemini-cli`, `grok-build`; IDE/MCP chats `antigravity`/`generic-mcp` stay manual via `overseer-<harness>.md` / `overseer.md`), `lts-fleet up --detach|--status`, `lts-fleet down` (core daemons only), `lts-fleet hygiene`, `lts-fleet prompts`, `lts-fleet doctor`, `lts-fleet resources --compare`
- **Solver Core:**
  - `lts-fleet claim list` | `lts-fleet discover next --worker <x> --mode tree|root --top 10` (`tree` first, then `root` fallback)
  - `lts-fleet claim claim --worker <x> --problem <id>`
  - `lts-fleet stage --worker <x> --target <id> [--lease]`
  - `lts-fleet compile --worker <x> --file <path>`
  - `lts-fleet inline --root <id> --reduction <path> --helpers <h1...> --out <path>`
  - `lts-fleet handoff --worker <x> --problem <id>`
  - `lts-fleet atomic-submit --worker <x> --items <root>.R1 <root>.R1.H1 ...`
  - `lts-fleet release --rescue --worker <x> --problem <id> --proof-path <path>` (or `lts-fleet rescue list`; leftover released skeleton/checkpoint drafts auto-archive into `scratch/`)
  - `lts-fleet claim release --worker <x> --problem <id> --reason "<why>"`
  - `lts-fleet inbox read|ack --worker <x> [--id <msg_id>]` | `lts-fleet worker cooldown|clear-cooldown|cooldowns`
- **Overseer, Pause & Blocker Controls:**
  - `lts-fleet pause [--project]` / `lts-fleet resume [--project]` | `lts-fleet block --reason "<why>"` / `lts-fleet unblock`
  - `lts-fleet overseer audit [--from-snapshot]` | `spot-check` | `race-check` | `nudge` | `strategy show|set|reset` | `bus read|publish`
- **Armada, Node & Cargo Pack Controls:**
  - `lts-fleet armada up|down|status|add-node|revoke-node|drain-node|nodes|findings|waves`
  - `lts-fleet node [--host 127.0.0.1 --port 8790] [--tmpfs|--no-tmpfs] [--enable-exec-search] [--lsp-pool N]`
  - `lts-fleet cargo-pack status|check|load` (plus `cargo_pack.auto_update` for scheduled auto-updates) | `lts-fleet pack review|aggregate`
  - `lts-fleet overseer sys status|nudge|fix|harvest` | `lts-fleet overseer check-config`
  - `lts-fleet overseer prune-scratch --hours 24 [--worker <x>]` | `prune-artifacts --hours 48`

## Non-Negotiable Guardrails
1. Never run `git log -- <path>`, `git show upstream/main:...`, `git ls-tree -l`, `git fetch upstream`, `oma.sh sync`, or `oma.sh send` from a solver worktree.
2. Never claim new work while `claims/PAUSED.flag`, `claims/PROJECT_PAUSED.flag`, or `claims/BLOCKED_EXTERNAL.flag` is active.
3. Work strictly inside `workers/solver-<x>/` (sibling family generators may only be copied read-only into your own `scratch/`). Hold at most 1 active claim at a time.
4. Production proofs (`proofs/`) must pass `tools/lint.py`, stay `<= 1,850 KiB` (`<= 1,600 KiB` for `inline`; `reductions/` and `statements/` remain capped at `512 KiB`), target `< 12 GB` peak verification RSS as a manual headroom goal (note: `DOWNSTREAM_LIMIT_PARITY` checks configured `resources.lean_memory_mb` — which auto-derives compile, verify, and orphan RSS caps — against the hardcoded `16384` MB CI ceiling, not measured RSS), and contain zero `sorry`, zero `axiom`, zero `admit`, zero `native_decide`, zero double quotes, and legal `set_option ... in` only. Orphan cleanup uses the single `hygiene.orphan_guard_enabled` switch, and `aggressiveness` applies only to local PC checking (never throttles remote nodes).
5. Never iterate `> 2` benchmark passes on a `> 1,850 KiB` scratch `.lean` file, and never chain redundant `--verify-only` loops before live `atomic-submit`. Consult `docs/LEAN4_PATTERNS.md` (Cargo-Pack-managed baseline — never edit directly; updates claw back flawed entries automatically) and `docs/LOCAL_PATTERNS.md` (local workspace harvests) before heavy kernel proofs. Write local SOP notes to `docs/LOCAL_SOP_NOTES.md`.
6. Respect the 5-minute feasibility gate and `overseer.claim_warn_minutes` kill-switch (default 20 minutes; 35m for `>= 30 pt` tree closers): checkpoint with `--rescue` whenever `>= 1` compiled helper lemma exists, or release cleanly with a structured barrier note (`approach; breaks_at: ...; salvage: ...`, routed to `claims/attempt_notes.jsonl` with progressive 2h/6h/24h cooldown; reserve `skip_targets.jsonl` strictly for objective defects). When `/api/desk/next` returns `steps_paused`, only server leases are paused — keep working both open tree leaves and roots lease-free via `lts-fleet claim` and `lts-fleet stage` (without `--lease`). Never kill processes by generic name (`lean`, `lake`, `python`, `git`, `bash`).
