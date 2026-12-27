# Agent Instructions (`CLAUDE.md` / `AGENTS.md` Drop-In)

Include or symlink this file in your project root when running Antigravity, Claude Code, Codex, Gemini CLI, Grok Build, or generic MCP agents on a LeftToSolve Fleet workspace.

- **North-Star Metric:** Optimize strictly for **verified solves/hour** (accepted verified submissions/hour, prioritizing direct roots `depth = 0`, `P0_own_partial` tree completions, shallow closable trees `depth <= 2`, and partial-work rescues; realized points are secondary telemetry).
- **Strict Provider-Boundary Hygiene:** Every solver and Overseer operates strictly inside its own harness/pool boundary. Never inspect, spawn, kill, or command sessions belonging to another AI harness. All cross-harness coordination flows exclusively through the neutral `lts-fleet` MCP tools / `claims/` bus (`claims/armada_bus.jsonl`, `claims/skip_targets.jsonl`, `claims/rescue/`, `docs/LEAN4_PATTERNS.md`).

## Primary MCP Tools (`lts-fleet mcp`)
- **Solver Tools:**
  - `fleet_inbox_read` / `fleet_inbox_ack` — read and acknowledge neutral Maildir advisories.
  - `fleet_next_targets` (`kind`: `"root"`, `"tree"`, `"rescue"`, `"all"`) — pull sharded uncontested targets.
  - `fleet_claim` / `fleet_release` (`rescue=True` for partial checkpoints, or `reason` for `skip_targets.jsonl`).
  - `fleet_stage` / `fleet_compile` — fetch prerequisites/briefs, lint, race-check, and RAM-gate compiles.
  - `fleet_inline` — deterministically inline verified helpers `H1..Hk` into one standalone `<= 480 KiB` `proofs/<root>.lean`.
  - `fleet_handoff` / `fleet_atomic_submit` — `<1s` single-proof handoff or SHA256-cached multi-file atomic submission.
  - `fleet_worker_cooldown` / `fleet_rescue_list` — report quota cooldowns and inspect open rescue bundles.
- **Harness-Local Overseer & Neutral Bus Tools:**
  - `fleet_hygiene_snapshot` — read precomputed `claims/hygiene_snapshot.json` (zero-token janitor state).
  - `fleet_overseer_spot_check` / `fleet_overseer_post_advisory` — verify `.lean` files on disk and send Maildir nudges to owned workers.
  - `fleet_sys_status` / `fleet_sys_nudge` / `fleet_sys_fix` / `fleet_sys_harvest` — Rule-of-Two systematization and win-harvesting ledger.
  - `fleet_block_external` / `fleet_unblock_external` — manage verified `claims/BLOCKED_EXTERNAL.flag`.
  - `fleet_bus_read` / `fleet_bus_publish` — exchange neutral cross-harness advisories on `claims/armada_bus.jsonl`.
- **MCP Resources:** `lts://docs/sop`, `lts://docs/lean4-patterns`, `lts://state/hygiene-snapshot`, `lts://state/config-summary`, `lts://state/rescue-queue`, `lts://state/bus`.

## CLI Quick-Reference Cheat Sheet (`lts-fleet`)
- **MCP & Harness/Pool Lifecycle:** `lts-fleet mcp`, `lts-fleet harness register`, `lts-fleet pool up|down`, `lts-fleet up --detach|--status`, `lts-fleet down`, `lts-fleet hygiene`, `lts-fleet prompts`, `lts-fleet doctor`, `lts-fleet resources --compare`
- **Solver Core:**
  - `lts-fleet claim list` | `lts-fleet discover next --worker <x> --mode root|tree --top 10`
  - `lts-fleet claim claim --worker <x> --problem <id>`
  - `lts-fleet stage --worker <x> --target <id> [--lease]`
  - `lts-fleet compile --worker <x> --file <path>`
  - `lts-fleet inline --root <id> --reduction <path> --helpers <h1...> --out <path>`
  - `lts-fleet handoff --worker <x> --problem <id>`
  - `lts-fleet atomic-submit --worker <x> --items <root>.R1 <root>.R1.H1 ...`
  - `lts-fleet release --rescue --worker <x> --problem <id> --proof <path>` (or `lts-fleet rescue list`)
  - `lts-fleet claim release --worker <x> --problem <id> --reason "<why>"`
  - `lts-fleet inbox read|ack --worker <x> [--id <msg_id>]` | `lts-fleet worker cooldown set|clear|status --worker <x>`
- **Overseer, Pause & Blocker Controls:**
  - `lts-fleet pause [--project]` / `lts-fleet resume [--project]` | `lts-fleet block --reason "<why>"` / `lts-fleet unblock`
  - `lts-fleet overseer audit [--from-snapshot]` | `spot-check` | `race-check` | `nudge` | `bus`
  - `lts-fleet overseer sys status|nudge|fix|harvest` | `lts-fleet overseer check-config`
  - `lts-fleet overseer prune-scratch --hours 24 [--worker <x>]` | `prune-artifacts --hours 48`

## Non-Negotiable Guardrails
1. Never run `git log -- <path>`, `git show upstream/main:...`, `git ls-tree -l`, `git fetch upstream`, `oma.sh sync`, or `oma.sh send` from a solver worktree.
2. Never claim new work while `claims/PAUSED.flag`, `claims/PROJECT_PAUSED.flag`, or `claims/BLOCKED_EXTERNAL.flag` is active.
3. Work strictly inside `workers/solver-<x>/` (sibling family generators may only be copied read-only into your own `scratch/`). Hold at most 1 active claim at a time.
4. Production proofs (`proofs/`, `reductions/`, `statements/`) must pass `tools/lint.py`, stay `<= 512 KiB` (`<= 480 KiB` for `inline`, `< 12 GB` peak verification RSS), and contain zero `sorry`, zero `axiom`, zero `admit`, zero `native_decide`, zero double quotes, and legal `set_option ... in` only.
5. Never iterate `> 2` benchmark passes on a `> 512 KiB` scratch `.lean` file, and never chain redundant `--verify-only` loops before live `atomic-submit`.
6. Respect the 5-minute feasibility gate and 20-minute kill-switch (35m for `>= 30 pt` tree closers): use `release --rescue` if compiled helper progress exists, or log concrete skip reasons on release. Never kill processes by generic name (`lean`, `lake`, `python`, `git`, `bash`).
