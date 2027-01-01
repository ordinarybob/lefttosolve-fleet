# Single-System Resource Tuning & Speed Modes

> **In plain English:** AI agents spend roughly **70% of their time thinking and talking to the model**, and only about 30% actually running Lean 4. Lean checks happen in short, memory-heavy bursts (~4–6 GB each, occasionally spiking to ~10 GB). Because of that rhythm, one PC can smoothly run roughly **twice as many AI agents as simultaneous Lean compile slots** — as long as a traffic controller queues extra checks whenever free RAM gets tight. That is what the `quiet` / `balanced` / `max` setting handles automatically.
>
> *Most users never need to tweak individual numbers — just pick `quiet`, `balanced`, or `max` in Settings or `fleet.config.json`. Speed mode applies only to local PC checking and never throttles remote compile servers.*

---

## Empirical Baseline (637 Verified Runs, 12h Multi-Agent Telemetry)

Observed across an 8-solver, 2-submitter fleet compiling real `lefttosolve.com` Mathlib proofs:

| Metric | Observed Value | Design Implication |
| :--- | :--- | :--- |
| Typical Lean 4 Mathlib compile RSS | `3.5 – 5.5 GiB` (+ `~0.8 GiB` `lake`) | Budget `4.5 – 5.8 GiB` per concurrent compile slot |
| Heavy kernel-computation spike RSS | `9.2 – 10.0 GiB` | Pause extra compile slots during a spike |
| 8-solver compile cadence | `~40 – 58` compiles / 20 min (`2–3/min`) | Agents spend ~70% of wall time not compiling |
| 8-solver sustained vs. burst CPU | `1.1 – 2.3` avg cores, `6.4 – 7.9` peak threads | Running ~2× as many solvers as slots keeps throughput high without thrashing |
| Full submit verification time | `p50 = 79.7s`, `p90 = 254.7s` | Background submitters save ~15%+ solver wall time |
| Batch upload time | `p50 = 53.5s` (network-bound) | Minimal local CPU/RAM; serialized automatically |

---

## Speed Mode Presets

| Setting | `quiet` (Background) | `balanced` (Default) | `max` (Dedicated Box) |
| :--- | :--- | :--- | :--- |
| OS RAM Reserve | `max(6.0 GiB, 35%)` | `max(4.0 GiB, 20%)` | `max(2.5 GiB, 10%)` |
| Budgeted GiB / Compile Slot | `5.8 GiB` | `5.0 GiB` | `4.5 GiB` |
| Live Admission Headroom Floor | `4.2 GiB` | `3.5 GiB` | `2.8 GiB` |
| Target CPU Fraction | `35%` | `70%` | `100%` |
| `lean -j` (threads/compile) | `1` | `1` (`<8` CPUs) or `2` (`>=8`) | `1` (`<6`) / `2` (`6..15`) / `3` (`>=16`) |
| `lean -M` (heap cap) | `6144 MiB` | `8192 MiB` | `10240 MiB` |
| OS Process Priority | `nice +10` / Below Normal | `nice +5` / Below Normal | Normal |
| Hard Slot Cap | `2` | `6` | `16` |
| Recommended Solvers | `round(1.5 × slots)` | `round(2.0 × slots)` | `round(2.5 × slots)` |

- **Large dedicated hosts:** Auto-sizing stays conservative by default (up to 16 local compile slots, 3 Lean threads per compile, and 40 recommended solvers). If your machine has extra headroom, set explicit values for `max_concurrent_compiles`, `lean_threads`, and pool worker counts in `fleet.config.json`.
- **Automatic submitter scaling:** Setting `"submitters": "auto"` runs 1–4 submitters locally, or up to 16 on remote SSH/HTTP/hybrid backends (capped by available remote compile slots).
- **Submitter memory limits:** Direct `lean -j` and `lean -M` limits apply to solver compiles and staging. Full submitter checks are paced by the compile gate's live RAM headroom check, startup ramp accounting, and lower OS process priority.

---

## How the Compile Gate Works

Whenever a solver or submitter needs to run Lean:

1. **Fair queue ordering:** Callers wait in line using heartbeat tickets so no worker starves and a stricter `quiet` waiter does not block an eligible `balanced` or `max` check.
2. **Automatic stale cleanup:** Slots and tickets left behind by exited processes, crashes, or reboots are cleared automatically.
3. **Live RAM checks with startup ramp:** Before starting a second or later parallel compile, the gate checks real available memory (including container limits on Linux and commit headroom on Windows) and holds back headroom for recently started compiles that are still ramping up. If no compile is currently running, the first slot is always allowed so the fleet never deadlocks.
4. **Full process-tree cleanup on timeout:** Timed-out compiles terminate the whole child process tree so stray Lean processes do not keep burning RAM or CPU.

---

## Overriding Defaults

You can override any default in `fleet.config.json` (running services pick up changes automatically):

```json
{
  "aggressiveness": "balanced",
  "resources": {
    "max_concurrent_compiles": "auto",
    "lean_threads": "auto",
    "lean_memory_mb": "auto",
    "ram_reserve_gb": "auto",
    "max_commit_pct": 87.0,
    "compile_timeout_sec": 600
  },
  "discovery": {
    "allow_reported_solved_elsewhere": false
  },
  "hygiene": {
    "orphan_guard_enabled": true
  },
  "overseer": {
    "claim_warn_minutes": 20,
    "cross_window_retry_threshold": 6,
    "milestone_stall_minutes": 90.0
  }
}
```

Key settings:
- `aggressiveness` (`"quiet"` | `"balanced"` | `"max"`): Controls local PC checking only; never slows down remote SSH or HTTP compile servers.
- `resources.lean_memory_mb` (default `"auto"`, or `2048–262144` MiB): Sets the single Lean memory cap from which compile, verify, and orphan-guard memory limits are derived automatically.
- `resources.max_commit_pct` (default `87.0`, range `50.0–99.0`): Pauses additional parallel compiles before system commit memory runs too high.
- `hygiene.orphan_guard_enabled` (default `true`): Turns automatic orphan-process cleanup on or off.
- `discovery.allow_reported_solved_elsewhere` (default `false`): Leave off to skip problems already reported solved elsewhere; enable only when intentionally re-checking them.
- `overseer.claim_warn_minutes` (default `20`): Time before an open claim triggers a review warning.
- `overseer.cross_window_retry_threshold` (default `6`) & `overseer.milestone_stall_minutes` (default `90.0`): Control retry-burn and stall review flags.

Replace `"auto"` with a number on any field you want to pin, or preview how each mode fits your hardware with `lts-fleet resources --compare`. Proof files are capped at `1,850 KiB` (`512 KiB` for reductions and statements).
