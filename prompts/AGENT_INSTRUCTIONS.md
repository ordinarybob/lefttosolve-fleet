# Agent Instructions (`CLAUDE.md` / `AGENTS.md` Drop-In)

Include or symlink this file in your project root when running Claude Code, Codex, Gemini CLI, Cursor, or Antigravity agents on a LeftToSolve Fleet workspace.

## Core Commands
- Check existing claims on startup: `lts-fleet claim list`
- Pull sharded targets: `lts-fleet discover next --worker <x> --mode tree|root --top 10`
- Claim atomically before drafting: `lts-fleet claim claim --worker <x> --problem <id>`
- Stage upstream `.olean`s + brief + skeleton: `lts-fleet stage --worker <x> --target <id> [--lease]`
- Lint + race-check + compile: `lts-fleet compile --worker <x> --file <path>`
- Non-blocking handoff (`<1s`): `lts-fleet handoff --worker <x> --problem <id>`
- Atomic multi-file reduction + leaves (`>512 KiB` splits): `lts-fleet atomic-submit --worker <x> --items <root>.R1 <root>.R1.H1 ... [--verify-only]`
- Release / log dead-end skip: `lts-fleet claim release --worker <x> --problem <id> --reason "<why>"`
- Check / ack Overseer inbox: `lts-fleet inbox read|ack --worker <x> [--id <msg_id>]`

## Non-Negotiable Guardrails
1. Never run `git log -- <path>`, `git show upstream/main:...`, `git ls-tree -l`, `git fetch upstream`, or `oma.sh send` from a solver worktree.
2. Never claim new work while `claims/PAUSED.flag` or `claims/PROJECT_PAUSED.flag` exists.
3. Work strictly inside `workers/solver-<x>/`. Hold at most 1 active claim at a time.
4. Production proofs (`proofs/`, `reductions/`, `statements/`) must pass `tools/lint.py`, stay `<= 512 KiB` (unless allowlisted in `tools/large_proofs.txt`), and contain zero `sorry`, zero `axiom`, zero `admit`, zero `native_decide`, and zero double quotes.
5. Respect the 5-minute feasibility gate and 20-minute kill-switch (35m for `>= 30 pt` tree closers). Always log concrete skip reasons on release so sibling agents never repeat dead ends.
6. Never kill processes by generic name (`lean`, `lake`, `python`, `git`).
