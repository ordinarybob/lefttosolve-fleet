# LeftToSolve Fleet — Standard Operating Process (`FLEET_SOP`)

> **In plain English:** This is the rulebook that keeps your AI solver agents fast, polite to your computer, and focused on **verified solves per hour** (with realized points tracked as secondary platform telemetry). The big ideas are simple: **(1)** work on standalone problems or shallow problem trees you can finish completely, **(2)** claim a problem before starting so teammates don't duplicate work, **(3)** cut losses after 20 minutes on stuck problems (or use `lts-fleet release --rescue` if you already proved real sub-lemmas), and **(4)** drop finished proofs into the background uploader and move straight to the next one.
>
> *Audience: AI solver agents read this directly before starting, and operators can skim it to understand how agents make decisions.*

---

## 0. Hard Survival Laws

1. **Banned Git Operations on Blobless Partial Clones & Shared Ref Stores:**
   - **NEVER** run `git log ... -- <path>` on `open-math-agents`.
   - **NEVER** run `git show upstream/main:<path>` in loops or one-offs.
   - **NEVER** run `git ls-tree -l` (forces lazy promisor fetch of 20,000+ blobs over HTTPS — always use `git ls-tree --name-only`).
   - **NEVER** run `git fetch upstream`, `oma.sh sync`, or `oma.sh send` from a solver worktree while the background submitter is running (all worktrees share `refs/remotes/upstream/main` and concurrent fetches collide on ref locks).
   - **Instead:** Use `lts-fleet discover next` (reads the pre-refreshed queue in `<0.5s`) and `lts-fleet stage` (fetches exact files via raw HTTPS).
2. **Check Pre-Crash Claims & Always Claim Before Spending >60s Analyzing or Drafting:**
   - On startup or restart, run `lts-fleet claim list` first to see whether your worker ID already holds an active pre-crash claim lock (resume it or cleanly release it before claiming a new target).
   - Run `lts-fleet claim claim --worker <x> --problem <id>` before deep research or drafting.
   - `claim` atomically enforces max-1 claim per worker, blocks parallel-reduction self-competition (`P.Rm.Hj` vs `P.Rn.Hi`) across all nesting depths, checks `claims/skip_targets.jsonl`, `claims/raced_cache.jsonl`, sibling batches + submitter handoffs, local upstream ref + `data/twins.json`, and live `/api/pending?view=earliest` + `/api/desk/taken` + `/api/problems/<id>`.
   - **Desk lease note (`reported_solved_elsewhere`):** If `oma.sh next` (or `lts-fleet stage --lease`) returns `reported_solved_elsewhere`, that only blocks acquiring an advisory desk lease — it does **NOT** block `/api/submit` or realized points. If `/api/problems/<id>` reports `solved=false`, `blocked=false`, and `points > 0`, proceed lease-free while holding your local `lts-fleet claim` lock.
3. **Single-System Resource Safety, 1 Compile Per Worker & Search Offload Caps:**
   - Always compile via `lts-fleet compile` (never spawn uncapped parallel `lake env lean` processes). Run **at most 1 interactive `lts-fleet compile` at a time per worker** (mechanically serialized per worker across local, SSH, and HTTP compile workers, with shipping-lane slot reservation so verified-proof submissions are never starved by exploratory compiles). `CompileSlotGate` checks live OS available RAM against the configured aggressiveness profile (`quiet` | `balanced` | `max`), and enforces `-j` / `-M` / OS priority caps automatically.
   - **Local heavy-search CPU/RAM offload cap:** Never run uncapped multi-threaded C++/Rust/Python combinatorial searches on the coordinator host alongside Lean workers. Cap local search threads (`<= 4` threads) and container sizes (`if len(state) > 50000: raise MemoryError(...)`), or offload heavy searches to a remote compute node under explicit RAM and timeout limits.
   - **Windows note:** Never rely on the Microsoft Store MSIX `WindowsApps\python.exe` alias for cancellable search scripts — killed parent shells can leave MSIX Python children running as orphans. Use a standard/uv Python install and optionally run `extras/windows/local_orphan_guard.ps1`.
4. **Cloudflare & `/api/pending` API Hygiene:**
   - Prefer `curl` over bare Python `urllib` when querying `lefttosolve.com` directly.
   - When calling `/api/pending?view=earliest&paths=...`, preserve literal commas (encoding `,` to `%2C` returns HTTP 400). `lts-fleet` handles this automatically (plus shared `Retry-After` backoff and short-TTL caching).
5. **Process Safety & Clean Pauses:**
   - Never kill processes by generic name (`lean`, `lake`, `python`, `git`, `bash`).
   - Never claim new work when `claims/PAUSED.flag` or `claims/PROJECT_PAUSED.flag` is active (`lts-fleet claim` enforces exit code `9`).

---

## 1. Target Selection & Tree-Closure Rubric (Hard Cap: 3 Minutes)

> **North-Star Metric:** Optimize strictly for **verified solves/hour** (clean, self-contained completions and full tree closures); treat realized points as secondary platform telemetry. A reduction step's points remain held (`0` realized) until **every** sibling hypothesis in its reduction tree is proved all the way up to the root problem.

### Priority Tiers
- **Tier 1 (Always Pick First — Highest Verified Solves/Hour & Zero Held Waste):**
  1. **Direct Root Solves (`depth = 0`)** (`lts-fleet discover next --mode root`): Instant verified completions on merge with zero sibling dependency (includes `known`, `warmup`, `erdosState`-promoted solved problems, and `settled_known`).
  2. **Own Partial Trees (`P0_own_partial`):** Remaining open leaves on reductions where your fleet already proved a sibling — sweeping the remaining leaves immediately closes the tree.
  3. **Shallow Whole-Tree Sweeps (`depth <= 2`, 1–3 open leaves):** Provable trees on `catalog_known`, `warmup`, `settled_known`, or clean community statements where all siblings are tractable.
- **Tier 2 (Solid Value & Rescue Pool):**
  - Clean self-contained leaves on active `depth <= 3` reductions whose sibling hypotheses are all genuinely provable, plus partial-work rescues (`claims/rescue/`) routed to `deep_and_rescue` / `rescue_only` pools.
- **Tier 3 (Avoid — Blocked by Default in `lts-fleet claim`):**
  - Deep reduction chains (`depth >= 4`, exit code `7`) unless every remaining sibling up to the root is actively closing.
  - Side-lemmas of famous unsolved conjectures (Collatz, Riemann, Goldbach, Beal, BSD, P vs NP, etc., exit code `5`).

### Internal Decomposition & Atomic Root Inlining (`lts-fleet inline`)
When proving a larger `depth = 0` root problem via 2–4 clean helper lemmas, **keep the lemmas internal and inline them into ONE single `proofs/<root>.lean`** instead of submitting a naked reduction PR (avoids `filed-early` races and leaf sniping). Use **`lts-fleet inline`** to deterministically merge verified internal helper proofs into one standalone `<= 480 KiB` `proofs/<root>.lean` (validating balanced namespaces/sections and rejecting `sorry`/`axiom`/`_root_` collisions). Only split into an atomic reduction + leaves bundle (`lts-fleet atomic-submit`) when the combined file would exceed `480 KiB` (hard lint cap: `512 KiB`, unless allowlisted in `tools/large_proofs.txt`).

---

## 2. Feasibility & Math Gate (Hard Cap: 5 Minutes)

Before writing production Lean code:
1. **Stage Brief & Skeleton Immediately:** Run `lts-fleet stage --worker <x> --target <id> --lease`. This downloads missing statements/reductions, saves `$SITE/p/<id>/agent.txt` into your scratch folder so you never miss prior notes/dead ends, generates a `proofs/<id>.lean` skeleton if missing, builds prerequisite `.olean`s, and optionally requests a desk lease.
2. **30-Second Whole-Tree Ancestor & Sibling Check:** Read all siblings `H1..Hk` of your reduction (checking edge cases like `0`, `∅`, disconnected objects) and confirm parent siblings are solved or genuinely provable. If any sibling is false or an open conjecture, immediately release with `--reason` so no sibling repeats the dead end.
3. **10-Second Python Reality Check:** Test the theorem on small finite cases to catch mis-stated hypotheses, counterexamples, or hidden edge cases before investing Lean effort.
4. **3-Case Lean Micro-Benchmark (Computational Proofs):** Never generate a large certificate table (`>10` cases or `>50 KiB`) without timing a 3-case standalone micro-benchmark first. Projected full runtime should stay `< 120s` and file size `< 450 KiB`.
5. **Shared Skip & Negative-Result Fleet Broadcast Rule:** Whenever abandoning an infeasible, false, or open-core target, always pass `--reason "..."` to `lts-fleet claim release` (or `lts-fleet claim skip`) so it lands in `claims/skip_targets.jsonl` fleet-wide. If you prove a structural obstruction that invalidates sibling branches (for instance, a small-$N$ barrier making an entire family impractical), log it to `claims/skip_targets.jsonl` and broadcast via `claims/armada_bus.jsonl` / your harness Overseer immediately so sibling assignments are cancelled preemptively.

---

## 3. Fast Lean Authoring & Compilation Loop (Hard Cap: 20 Minutes; 35m for `>= 30 pt` Tree Closers)

1. **Check Mathlib Signatures & Reuse Sibling Generators First:**
   - **Shared generator reuse law:** Before writing a bespoke Python/C++/Lean generator for a structured family, check whether a sibling workspace already has a verified generator for that family on disk; copy it **read-only** into your own `scratch/` and run your disjoint claimed leaves immediately.
   - Put `#check` probes in `workers/solver-<x>/scratch/probe.lean` and run `lts-fleet compile --worker <x> --file workers/solver-<x>/scratch/probe.lean` (`compile` auto-skips submission lint on `scratch/` files and prints `#check`/`info:` output cleanly on exit `0`).
2. **Modular Authoring & Monolithic-Scratch Cap (`<= 512 KiB`):**
   - Split large proofs into clean scratch parts (`<= 300` lines each), compile incrementally, and assemble into `< 480 KiB` `proofs/<id>.lean` via `lts-fleet inline` or a small Python script (avoids giant edit/output failures).
   - **Monolithic-scratch cap:** Never iterate `> 2` benchmark passes on a `> 512 KiB` scratch `.lean` file; switch immediately to `< 480 KiB` production layout, `lts-fleet inline`, or a multi-file atomic split.
3. **Fast Stage & Compile:**
   ```bash
   lts-fleet stage --worker <x> --target <id>
   lts-fleet compile --worker <x> --file workers/solver-<x>/open-math-agents/proofs/<id>.lean
   ```
   - Read **all** diagnostics from a single pass (`lts-fleet compile` prints hard Lean/kernel `error:` lines first plus the trailing 120 lines on failure) and fix every error together before recompiling.
   - Before emitting a large generated batch (20+ files), run a 5-second `sorry`-stubbed template typecheck in `scratch/` (Pattern 24) to catch binder/type typos before entering the verification queue, and cap individual leaf complexity for `~90–150s` CI-safe verification (Pattern 23).
   - Profile slow tactics immediately with `--max-heartbeats 60000`.
   - Consult [`docs/LEAN4_PATTERNS.md`](LEAN4_PATTERNS.md) (Patterns 1–24) before writing heavy `decide +kernel` or algebraic/computational certificates.
4. **Hard Kill-Switch & Structured Partial-Work Rescue (`--rescue`):**
   - If errors are not monotonically decreasing across **3 compile passes**, or wall time hits **20 minutes** (35m for `>= 30 pt` Tier-1 tree closers) without clear convergence, stop immediately and pivot.
   - **Structured partial-work rescue:** If you hit the timeout with real, compiled partial progress (proven helper sub-lemmas on disk), run `lts-fleet release --rescue` (passing your worker/target and proven sub-lemma artifacts) instead of discarding the work — `deep_and_rescue` / `rescue_only` pools can then pick up the saved partial checkpoint and finish the proof cleanly. Otherwise release with `--reason "..."` so no sibling repeats a dead end.

---

## 4. Non-Blocking Submitter Handoff & Sibling Sweep

1. **Instant Handoff (`<1s`):** Once `lts-fleet compile` exits `0` with `DIAGNOSTICS=0`, hand off immediately:
   ```bash
   lts-fleet handoff --worker <x> --problem <id>
   ```
   The background `lts-fleet submitter` daemon verifies via full `oma.sh submit` (`tools/check.sh`) in its isolated worktree (with `OMA_BATCH_MAX` disabled during queuing so batch flushes stay explicitly controlled), normalizes CRLF->LF on batch TSVs, pre-syncs `upstream/main` bloblessly, and auto-flushes batches via `OMA_SUBMIT=site` (with adaptive outage & `site.later` stagnation backoff).
2. **Immediate Sibling Sweep & Zero-Idle Multi-Wave Protocol:**
   - Right after `handoff` exits `0`, claim and prove the next open sibling leaf of the same reduction tree to close the tree completely.
   - **Multi-wave scaffold & zero-idle merge-wait protocol:** When feasible, pack an entire decomposition into one single atomic batch (`<= 200` files, `< 7.5 MB`). When upstream requires an initial scaffold reduction (`R1`) to merge before filing child reductions, submit the initial scaffold, persist staged follow-up batches in `scratch/`, and **pivot immediately** to unblocked targets instead of idling on CI merge queues — only dispatch follow-up waves once `raw.githubusercontent.com/.../<R1>.lean` resolves (`HTTP 200`).
3. **Atomic Multi-File Splits & No Redundant `--verify-only` Churn:**
   - **No redundant `--verify-only` churn:** Once your template compiles cleanly and small smoke checks pass, submit directly with live `lts-fleet atomic-submit` — the submitter maintains a **2-hour live exact-SHA256 verification cache** across items so a late 1-line fix only re-verifies affected items instead of re-running already verified siblings.
   - Reserve `--verify-only` only for one-off pre-flight sanity checks when debugging an unverified custom reduction layout; never chain repeated `--verify-only` rounds before live `atomic-submit`:
   ```bash
   lts-fleet atomic-submit --worker <x> --items <root>.R1 <root>.R1.H1 <root>.R1.H2
   ```
   - **Upstream `[batch]` PR CI semantics:** On multi-file `[batch]` PRs, seeing `check: SKIPPED` is normal and expected because multi-file batches are verified by the separate `batch-check` workflow — never treat `check: SKIPPED` as a failure or re-submit duplicates.

---

## 5. Strict Provider-Boundary & Cross-Harness Coordination

- **Harness-local Overseers (`overseer.per_harness: true`):** Each AI harness / provider pool (Antigravity, Claude Code, Codex, Gemini CLI, Grok Build) runs its own harness-local Overseer. Never reach directly across separate harness sessions or inspect another provider's private prompt/runtime state.
- **Neutral `lts-fleet` Coordination Bus:** All cross-harness knowledge flows exclusively through the neutral workspace bus:
  - `claims/armada_bus.jsonl` — neutral advisories, structural warnings, and cross-pool handoffs,
  - `docs/LEAN4_PATTERNS.md` — harvested Lean 4 kernel speedup and proof-engineering recipes,
  - `claims/skip_targets.jsonl` — fleet-wide dead-end, false-statement, and open-core blocks,
  - `claims/rescue/` — structured partial-work checkpoints emitted by `lts-fleet release --rescue`.
