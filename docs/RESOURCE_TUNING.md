# Single-System Resource Tuning & Aggressiveness Model

> **In plain English:** AI coding agents spend roughly **70% of their time thinking and talking to the LLM**, and only ~30% actually running Lean 4. Lean checks are short, memory-hungry bursts (~4–6 GB each, occasionally spiking to ~10 GB). Because of that rhythm, you can smoothly run roughly **twice as many AI agents as simultaneous Lean compile slots** — as long as a traffic controller queues overlapping checks whenever free RAM dips. That is what the `quiet` / `balanced` / `max` setting does automatically.
>
> *Most users never need to tune individual numbers — pick `quiet`, `balanced`, or `max` in `fleet.config.json`. The measurements and mechanics below are for engineers who want to inspect or override the model.*

---

Lean 4 Mathlib proof compilation is **memory-bursty** and **burst-parallel**, whereas LLM coding agents spend **~65–80% of wall time waiting on model API calls and reasoning**. Running `N` solver agents on one machine without coordination either leaves the box underutilized (if you cap at 1 agent) or OOM-thrashes into swap (if 6 agents invoke `lake env lean` simultaneously).

`lts-fleet` solves this with an **empirical aggressiveness profile (`quiet` | `balanced` | `max`)** paired with a **real-time closed-loop RAM/CPU admission gate (`CompileSlotGate`)**.

---

## Empirical Baseline (637 Verified Runs, 12h Multi-Agent Telemetry)

Observed across an 8-solver + 2-submitter fleet compiling real `lefttosolve.com` Mathlib proofs:

| Metric | Observed Value | Design Implication |
| :--- | :--- | :--- |
| Typical Lean 4 Mathlib compile RSS | `3.5 – 5.5 GiB` (+ `~0.8 GiB` `lake`) | Budget `4.5 – 5.8 GiB` per concurrent compile slot |
| Heavy kernel-computation spike RSS | `9.2 – 10.0 GiB` | Live RAM admission check MUST pause slots `2..K` during a spike |
| 8-solver compile cadence | `~40 – 58` compiles / 20 min (`2–3/min`) | Agents spend ~70% of wall time NOT compiling |
| 8-solver sustained vs. burst CPU | `1.1 – 2.3` avg cores, `6.4 – 7.9` peak threads | `N_solvers ≈ 2× compile_slots` saturates without thrashing |
| Full `oma.sh submit` verification time | `p50 = 79.7s`, `p90 = 254.7s` | Decoupled background submitter saves ~15%+ solver wall time |
| `oma.sh send` batch flush time | `p50 = 53.5s` (network-bound) | Negligible local CPU/RAM; serialize via `claims/send.lock` |

---

## Aggressiveness Presets

| Setting | `quiet` (Background) | `balanced` (Default) | `max` (Dedicated Box) |
| :--- | :--- | :--- | :--- |
| OS RAM Reserve | `max(6.0 GiB, 35%)` | `max(4.0 GiB, 20%)` | `max(2.5 GiB, 10%)` |
| Budgeted GiB / Compile Slot | `5.8 GiB` | `5.0 GiB` | `4.5 GiB` |
| Live Admission Headroom Floor | `4.2 GiB` | `3.5 GiB` | `2.8 GiB` |
| Target CPU Fraction | `35%` | `70%` | `100%` |
| `lean -j` (threads/compile) | `1` | `1` (`<8` CPUs) or `2` (`>=8`) | `1` (`<6`) / `2` (`6..15`) / `3` (`>=16`) |
| `lean -M` (heap cap / `compile` & `stage`) | `6144 MiB` | `8192 MiB` | `10240 MiB` |
| OS Process Priority | `nice +10` / Below Normal | `nice +5` / Below Normal | Inherit parent priority |
| Hard Slot Cap | `2` | `6` | `16` |
| Recommended Solvers (`<= 64 GB` capped at 10; `> 64 GB` up to 64 lease-free) | `round(1.5 × slots)` | `round(2.0 × slots)` | `round(2.5 × slots)` |

> **Note on `submitter` (`tools/check.sh`) memory limits:** `lean -j` and `lean -M` flags apply directly to `lts-fleet compile` and `lts-fleet stage` (`lake env lean`). Upstream `open-math-agents/tools/check.sh` does not expose a per-process `-M` or `LEAN_NUM_THREADS` hook; therefore `lts-fleet submitter` verifications are governed by `CompileSlotGate`'s live RAM admission headroom, cold-start ramp-up accounting, and OS process priority (`nice` / Below Normal).

---

## How the Closed-Loop Gate Works

Whenever `lts-fleet compile`, `lts-fleet stage`, or `lts-fleet submitter` needs to run Lean:

1. **Atomic Heartbeated FIFO Ticket:** The caller writes an atomic timestamped ticket in `claims/compile_slots/wait_*.ticket` (recording `pid`, `boot_id`, `proc_start`, and budget criteria) and refreshes its `mtime` on each poll so no worker starves and a stricter `quiet` head waiter never head-of-line blocks an eligible `balanced`/`max` waiter.
2. **Dead-Slot & Post-Reboot Reaping:** Any slot or ticket whose owning PID has exited, turned zombie, exceeded its heartbeat TTL, or came from a prior host boot / recycled PID (`boot_id` + process creation time check) is automatically reaped.
3. **Real-Time RAM Admission + Cold-Start Ramp Deduction:** Before granting slot `2..K`, `CompileSlotGate` probes live OS available RAM (`/proc/meminfo` + nested cgroup v2/v1 limits on Linux, non-overlapping `vm_stat` pages on macOS, `min(ullAvailPhys, ullAvailPageFile)` commit-safe headroom on Windows) and deducts a conservative ramp allowance for any sibling slot acquired within the last 20 seconds whose Lean RSS has not peaked yet.
   - If `effective_avail_ram_gb >= ram_reserve_gb + admit_floor_gb`, the slot is granted immediately.
   - If a heavy proof has spiked to `9 GiB` RSS and dropped free memory below the floor, queued compiles wait cleanly until RAM frees up — preventing swap thrashing and Linux OOM kills.
   - **Deadlock-Free Guarantee:** When `active_slots == 0`, `slot_00.lock` (exclusively) is *always* admitted regardless of momentary OS cache pressure.
4. **Full Process-Tree Cleanup on Timeout:** Timed-out Lean compiles kill the entire process tree (POSIX process groups via `start_new_session` + `killpg`, Windows Win32 Job Objects with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `taskkill /F /T`) so child `lean` processes never linger after a timeout.

---

## Overriding Defaults

All resource knobs can be overridden explicitly in `fleet.config.json` (and running daemons reload `fleet.config.json` automatically when its mtime changes):

```json
{
  "aggressiveness": "balanced",
  "resources": {
    "max_concurrent_compiles": "auto",
    "lean_threads": "auto",
    "lean_memory_mb": "auto",
    "ram_reserve_gb": "auto",
    "compile_timeout_sec": 600
  }
}
```

Replace `"auto"` with an explicit integer/float on any field you want pinned manually, or test profiles live with `lts-fleet resources --compare`.
