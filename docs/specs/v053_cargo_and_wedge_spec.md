# v0.5.3 & Cargo Pack v1.3.0 Specification

**Status:** Implemented in `v0.5.3` (paired with `lefttosolve-fleet-pack` `v1.3.0`)  
**Target:** `lefttosolve-fleet` `v0.5.3` + `lefttosolve-fleet-pack` `v1.3.0`  
**Core principle:** Every problem is either solved or unsolved. The difference is diligence, tactics/methodology, and orchestration/coherency—never subjective labels about a problem's difficulty or tractability.

This spec records three coordinated additions to follow `v0.5.2`:

1. **`ANTI_PATTERNS` Cargo Pack class** — managed knowledge of verified Lean 4 and fleet failure traps, with semi-automated harvesting and automatic claw-back on pack updates.
2. **Scoped `safety_triggers` Cargo Pack class** — incident-backed, exact `(target_id, harness, model)` blocks for provider content-safety refusals, retiring hardcoded topic keyword lists.
3. **Systemic Wedge-Theory subroutine (`Wedge Mode`)** — an asynchronous, bounded dossier workflow for breaking pool gridlock and pushing stuck partial trees forward with concrete Lean seams.

---

## 1. `ANTI_PATTERNS` Cargo Pack Class

### Goal
Capture recurring, concrete failure traps—both Lean 4 kernel pitfalls and fleet orchestration mistakes—in a dedicated, versioned Cargo Pack document separate from positive proof techniques (`LEAN4_PATTERNS.md`) and operating procedures (`FLEET_SOP.md`).

### File Layout & Ownership
| File | Location | Owner | Behavior on Pack Update |
| --- | --- | --- | --- |
| `knowledge/ANTI_PATTERNS.md` | Cargo Pack repo (`v1.3.0`) | Managed baseline | Updated atomically; retracted/fixed entries automatically claw back across fleets |
| `docs/ANTI_PATTERNS.md` | Workspace | Synced managed copy | Overwritten from pinned/latest Cargo Pack; local edits preserved via split below |
| `docs/LOCAL_ANTI_PATTERNS.md` | Workspace | Local fleet | Never overwritten by pack updates; appended automatically when serving the MCP resource |
| `lts://docs/anti-patterns` | MCP resource | Runtime server | Serves managed `docs/ANTI_PATTERNS.md` followed by `docs/LOCAL_ANTI_PATTERNS.md` if present |

### Managed-vs-Local Split & Automatic Claw-Back
Follows the same managed-vs-local contract introduced in `v0.5.1` for `LEAN4_PATTERNS.md` and `FLEET_SOP.md`:
- On Cargo Pack install/update, local-only headings in `docs/ANTI_PATTERNS.md` are migrated safely into `docs/LOCAL_ANTI_PATTERNS.md` before refreshing the managed baseline.
- Fixing or retracting a flawed anti-pattern in a new Cargo Pack release removes or corrects it everywhere automatically when `cargo_pack.auto_update` is enabled or on manual refresh.

### Entry Format
Each entry stays short, falsifiable, and actionable:

```markdown
### AP-XXX: <Concise trap title>
- **Class:** `lean-kernel` | `fleet-ops` | `submission-gate` | `verification`
- **Symptom:** Observable error, timeout, exit code, or wasted loop signature.
- **Root cause:** Mechanical reason the approach fails.
- **Do instead:** Concrete replacement action or command.
- **Verified by:** Commit, log pattern, or CI check that detects/prevents recurrence.
```

### Semi-Automated Harvesting (`deliver_cargo.py`)
Extend `deliver_cargo.py` to stage candidate `ANTI_PATTERNS` entries from existing structured sources (never raw transcripts or unverified prose):
1. **Rule-of-Two `systematization_ledger.jsonl`:** Recurring fixes or repeat nudges (2+ occurrences of the same failure class).
2. **`claims/dev_anomalies.jsonl`:** Runtime anomaly signatures that recur across sessions or workers.
3. **`handoff/failed/` rejections:** Repeated submission-gate or verification failure patterns.
4. **`docs/LOCAL_ANTI_PATTERNS.md`:** Operator-authored local sections not already present in the managed baseline.

**Promotion gate (mandatory):** Harvesting produces draft candidates only. Promotion into `lefttosolve-fleet-pack/knowledge/ANTI_PATTERNS.md` requires:
1. Automated privacy and banned-shortcut scan (no absolute local paths, usernames, hostnames, secrets, or bare forbidden Lean keywords outside explicit prohibition text).
2. Pack CI schema and lint checks.
3. Explicit human maintainer review before tagging a pack release.

### Initial Seed Catalog (Pack `v1.3.0`)
**Lean 4 kernel & proof traps:**
- Running `decide` over tables exceeding ~1,500 rows (kernel reduction blowup; chunk, compute structurally, or compress the certificate).
- Calling `List.range` inside `decide` (quadratic/unbounded kernel unfolding; use structured recursion, bit-packed rows, or bounded `Fin` indexing).
- Uncontrolled `whnf` blowups from unfolding large definitions or opaque terms during `simp` / `rfl` / definitional equality checks.

**Fleet & orchestration traps:**
- Degenerate prefix peel-offs (1-hypothesis re-wraps, trivial `True` splits, or peeling a small finite prefix while leaving the complementary tail unreduced).
- False-positive permanent skipping based on subjective prose or negated phrases (e.g., treating "no counterexample found" or an approach barrier as a permanent defect instead of logging an `attempt_notes.jsonl` entry).
- Staging or editing target files without holding an atomic claim (`claim_problem`).
- Treating upstream GitHub or LeftToSolve `HTTP 429` rate limits as AI provider quota cooldowns.
- Zero-compile queue shopping, private `seen.txt` suppression lists, or background sleep/poll scripts.
- Redundant `--verify-only` loops on unchanged proofs or unblocked submissions.

---

## 2. Scoped `safety_triggers` Cargo Pack Class

### Goal
Replace fragile, topic-broad keyword heuristics with an exact, incident-backed block list keyed to `(target_id, harness, model)` so only the specific piece that actually tripped a provider content-safety filter is avoided—and only on the harness/model that refused it.

### File Layout
| File | Location | Purpose |
| --- | --- | --- |
| `rules/safety_triggers.json` | Cargo Pack repo (`v1.3.0`) | Managed baseline of verified cross-fleet refusal entries (`pack/rules/safety_triggers.json` inside a fleet workspace) |
| `claims/safety_triggers.jsonl` | Workspace | Local append-only incident log and active local blocks |

### Schema (Metadata-Only Pack Format vs. Local Incident Log)
Pack baseline and `deliver_cargo.py` exports use strictly the 8 safe metadata keys (`METADATA_KEYS`) with integer `incident_count >= 2` (caller-supplied `incidents`, `worker`, and `session_id` fields are rejected unless offline migration calls `validate_safety_triggers_json(..., allow_legacy_incidents=True)`):

```json
{
  "target_id": "mo-104444",
  "scope": "exact",
  "harness": "codex",
  "model": "default",
  "trigger_type": "cyber",
  "incident_count": 2,
  "updated_utc": "2026-12-31T00:00:00Z",
  "ttl_days": 30
}
```

Field rules:
- `scope`: `"exact"` (matches `target_id` only) or `"root_statement"` (matches the root and descendants sharing that triggering statement).
- `harness`: exact harness identifier (e.g., `codex`, `claude-code`).
- `model`: pinned model ID, or `"default"` when the harness uses an unpinned alias.
- `trigger_type`: normalized refusal category from the provider API response (e.g., `cyber`, `safety_filter`, `policy_refusal`, `content_policy`).
- `incident_count`: integer `>= 2` in pack/exported metadata (`ACTIVATION_MIN_INCIDENTS = 2`). Local `claims/safety_triggers.jsonl` records individual deduplicated API-refusal events (`worker`, `session_id`, `utc`, `source: "api_refusal"`).
- `ttl_days`: integer `1..30` (mandatory) when `model == "default"` (`DEFAULT_MODEL_TTL_DAYS = 30`; pack entries may shorten TTL but never exceed `30`); `null` (non-expiring) or `1..365` (`MAX_TTL_DAYS = 365`) for pinned model IDs. `is_entry_expired()` checks both `updated_utc` and individual `incidents[*].utc` timestamps when present so stale incidents expire automatically until re-triggered.

### Detection, Activation & Widening Rules
- **Strict detection source:** Only structured, API-level refusal signals parsed in `lts_fleet/safety_triggers.py` (invoked by `lts_fleet/harnesses/dispatch.py` and `lts_fleet/hygiene.py`) may record incidents. Solver prose mentioning safety terms, words in a problem docstring, or speculative guesses never create a trigger.
- **Hit 1 (log only):** Record the incident in `claims/safety_triggers.jsonl`, release the claim cleanly without blocking the target, and do not place the worker on quota cooldown.
- **Hit >= 2 (exact block):** Once at least `2` independent hits (distinct workers or distinct sessions) occur for the exact `(target_id, harness, model)` tuple, activate a scoped block (`scope: "exact"`) so that specific `(harness, model)` skips claiming that target while other harnesses/models remain free to work on it.
- **Widening (`"exact"` -> `"root_statement"`):** Widen only after at least `2` distinct non-expired targets (`WIDEN_MIN_DISTINCT_TARGETS = 2`) under the same root problem trigger API-level refusals on the same `(harness, model)`.
- **Operator override:** `--allow-tier3` bypasses `safety_triggers` blocks explicitly when a user chooses to re-test a target (e.g., after a model update).

### Retirement of Hardcoded `NON_MATH_KEYWORDS`
- Remove the hardcoded `NON_MATH_KEYWORDS` list from `lts_fleet/claims.py` once `pack/rules/safety_triggers.json` is wired into claim filtering and discovery.
- Migrate `mo-104444` (whose docstring triggered provider `[cyber]` content-safety filters) to **Entry #1** in `rules/safety_triggers.json` with **`scope: "exact"`** (matching the widening rule above — never pre-widened to `"root_statement"` from a single target).

### Cargo Pack Harvesting (`deliver_cargo.py`)
- Add a metadata-only `safety_trigger` category to `deliver_cargo.py` (and `lts-fleet safety-triggers export-metadata`).
- Export strictly the 8 keys `{target_id, scope, harness, model, trigger_type, incident_count, updated_utc, ttl_days}` — never raw problem statements, prompt text, model refusal transcripts, worker IDs, session IDs, paths, or credentials.
- Candidate entries follow the same 3-stage Pack CI and human maintainer promotion gate before entering `rules/safety_triggers.json`.

---

## 3. Systemic Wedge-Theory Subroutine (`Wedge Mode`)

### Goal
Provide a disciplined, bounded escape hatch when normal single-worker solving stops producing progress—either because the active worker pool hits gridlock or because a high-value partial tree is stalled on 1–2 remaining seams—without introducing noisy live chat rooms or open-ended brainstorming loops.

### Durable Artifact
- One append-only JSONL dossier per problem: `claims/wedges/<problem_id>.jsonl`.
- Each record contains a schema marker (`phase`: `"trigger" | "recon" | "synthesis" | "outcome"`), UTC timestamp, worker/overseer attribution, and structured payload.

### Triggers (`AND` for Auto-Wake; `OR` for Manual Nomination) & Stale-Cycle Expiry
1. **Automatic pool gridlock wake (`hygiene.py`, `AND`):** Fires automatically only when **both** pool gridlock (`GRIDLOCK_MIN_WORKERS = 3` active workers concurrently idle, zero-compile, or cycling, excluding unstarted/stopped/auth-waiting/suppressed workers) **AND** at least one nominated target exist.
   - **Scoped stale-cycle suppression:** Auto-wake suppresses only non-stale open wedge dossiers matching the nominated problem ID(s), expiring stale open cycles after `RECON_BUDGET_SEC + WEDGE_STALE_OPEN_GRACE_SEC` (`600 + 300 = 900s`, 15 min) so unrelated or stale dossiers never silence another pool's wake. Per-problem cooldown is `WEDGE_COOLDOWN_SEC = 3600.0` (1 hour).
2. **Explicit Overseer nomination (`lts-fleet wedge open --trigger-kind overseer_nomination`, `OR`):** Works **independently without requiring pool gridlock** for a stuck tree when:
   - it is a `P0_own_partial` tree with `1–2` open leaves remaining, **or**
   - `attempt_notes.jsonl` records `>= 2` structured `breaks_at` entries on the same target or root.

### Three-Step Asynchronous Dossier (Aligned with `wedge.py` & `cli.py`)
All coordination happens through durable files (`claims/wedges/<problem_id>.jsonl`, `attempt_notes.jsonl`, and inbox assignments). There are **no live multi-agent chat rooms**, and every step stays 100% within provider terms and session boundaries.

- **Step A — Trigger (`lts-fleet wedge open`):**  
  Open a wedge cycle (`trigger_kind`: `"gridlock"` | `"overseer_nomination"`) and dispatch `2–4` workers (`RECON_MIN_WORKERS = 2`, `RECON_MAX_WORKERS = 4`) in parallel via Maildir inbox with disjoint, read-only lenses:
  1. **Empirical / Witness Lens (`empirical`):** small-case computation, structure of extremal cases, counterexample/obstruction boundaries.
  2. **Structural Decomposition Lens (`structural`):** lemma boundaries, missing bridge statements, dependency graph of open leaves vs. proven helpers.
  3. **Reformulation / Library Lens (`reformulation`):** equivalent statements, existing Mathlib / upstream APIs, coordinate or invariant changes that bypass the prior bottleneck.

- **Step B — Parallel Read-Only Recon (`lts-fleet wedge recon`, `RECON_BUDGET_SEC = 600`):**  
  Strictly 1 recon round per cycle (~10 min budget). Each assigned worker submits one structured 4-field entry (`entry_point`, `why_prior_attempts_broke`, `proposed_wedge`, `evidence`) appended to `claims/wedges/<problem_id>.jsonl`:
  ```json
  {
    "phase": "recon",
    "worker": "solver-m",
    "lens": "structural",
    "entry_point": "<exact theorem/sub-lemma/case>",
    "why_prior_attempts_broke": "<concrete barrier referencing attempt_notes>",
    "proposed_wedge": "<smallest checkable intermediate claim or transformation>",
    "evidence": "<file/line/computation pointer>",
    "utc": "2026-12-31T00:00:00Z"
  }
  ```

- **Step C — Synthesis & Outcome Exit Ramp (`lts-fleet wedge synthesize` / `outcome`):**  
  1. **Synthesis:** After recon entries land (or the `600s` window closes), the Overseer reads the dossier plus existing `attempt_notes.jsonl` once, discards duplicates and non-concrete ideas, and appends one `synthesis` entry selecting **`1–2` seams** (`SYNTHESIS_MAX_SEAMS = 2`) with action `"rescue_helper"` or `"r1_reduction"` and assigned worker(s).
  2. **Outcome (Hard Exit Ramp):** Assigned worker(s) immediately attempt to compile the selected seam into either a reusable `--rescue` helper lemma or a genuine `R1` reduction (passing the `DEGENERATE_REDUCTION_REFUSED` gate), and close the cycle with `"outcome"` (`"compiled_helper"`, `"accepted_reduction"`, or `"new_barrier"` — writing any new `breaks_at` note back to `claims/attempt_notes.jsonl`). Do **not** chain a second recon round on the same problem inside the same cycle.

---

## 4. Implementation Status (`v0.5.3` Working Tree)
1. **Cargo Pack `v1.3.0`:** Added `knowledge/ANTI_PATTERNS.md` (seed catalog) and `rules/safety_triggers.json` (with `mo-104444` narrowed to `scope: "exact"` as Entry #1, metadata-only `incident_count >= 2`), synced into `pack_pin.json` (`1.3.0`).
2. **`lefttosolve-fleet` `v0.5.3`:**
   - Managed-vs-local sync and `lts://docs/anti-patterns` MCP resource wired.
   - `pack/rules/safety_triggers.json` + `claims/safety_triggers.jsonl`, structured API-level refusal detection in `lts_fleet/safety_triggers.py` (called from `dispatch.py` and `hygiene.py`), `1..30`-day `"default"` TTL (checking both `updated_utc` and individual incident timestamps), `--allow-tier3` override, and retirement of `NON_MATH_KEYWORDS`.
   - `deliver_cargo.py` and `lts-fleet safety-triggers export-metadata` export strictly the 8 safe metadata keys (`incident_count >= 2`).
   - `claims/wedges/<problem_id>.jsonl` helpers, `AND` auto-wake / independent manual Overseer nomination, scoped `900s` stale-cycle expiry, `Step A/B/C` workflow (`wedge.py` + `cli.py` + `fleet_wedge_action`), and `attempt_notes.jsonl` outcome writeback.
   - Deferred `v0.5.4` items (full multi-host Armada wiring and Option B headless solver OS sandboxing) are tracked in [`docs/specs/v054_roadmap.md`](v054_roadmap.md).

## 5. Non-Goals
- No live multi-agent chat rooms or synchronous cross-worker negotiation loops.
- No automatic unreviewed promotion into the public Cargo Pack repo.
- No heuristic topic/keyword bans replacing exact API-level `safety_triggers`.
- No subjective scoring language classifying unsolved problems as impossible or low-value.
