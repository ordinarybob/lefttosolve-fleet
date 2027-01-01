# Roadmap

**Status:** Planned  
**Scope:** Upcoming work for multi-host Armada execution and OS-level isolation for headless solvers.

---

## 1. Full Multi-Host Armada Wiring (`lts-fleet node` & Remote Verification)

### Current Boundary
- Choosing **Armada** in the Setup Wizard enables hybrid compile offload across local, SSH, and HTTP workers, while keeping claims, rescues, handoffs, and uploads local.
- The standalone coordinator (`lts-fleet armada`) and node enrollment flow are not yet connected to hybrid offload, the node client loop, or the local submitter pipeline.

### Planned Deliverables
1. **Secret-Safe Node Enrollment & Client Loop:**
   - Add coordinator enrollment flags to `lts-fleet node` using a join-code file, environment variable, or stdin (never command-line arguments).
   - Connect persistent node token storage, heartbeats, and spool flushing using the existing Armada configuration fields.
   - Fall back to the active coordinator URL saved in local coordinator state when no explicit URL is configured.
2. **Unified Coordinator Lifecycle & Submission Bridge:**
   - Manage `lts-fleet armada up|down` with the same restart-safe ownership checks used by the other background daemons.
   - Connect coordinator handoff and submission endpoints to the local submitter pipeline so enrolled nodes trigger real verified submissions.
   - Define a clear single-owner failover boundary between standalone workspace claims and the coordinator database to avoid split-brain state.
3. **Safer Remote Node Adapter & Verification Waves:**
   - Enforce bounded timeouts on health and capacity checks, respect reported slot limits, carry toolchain/CPU/RAM metadata, and honor check-only verification settings.
   - Dispatch and track remote HTTP verification waves across enrolled nodes with end-to-end tests covering enrollment, disconnect grace periods, draining, revocation, handoff, and recovery.

---

## 2. Headless Solver Isolation

### Current Baseline (Path & Tool Restrictions)
- **Codex:** Runs with workspace-write sandboxing and outbound network access turned off by default unless explicitly opted in.
- **Claude Code:** Blocks reading and editing sensitive credentials, configuration files, and sibling harness folders, and blocks editing pause flags and shared coordinator files.
- **MCP Role Scope:** Solver sessions receive only the solver tool allowlist and cannot invoke overseer-only actions, modify safety triggers globally, or clear pool-wide cooldowns.

### Planned Deliverables (OS-Level Sandboxing)
1. **OS-Native Process Sandboxing:**
   - Constrain filesystem writes and network access at the operating-system boundary (such as `bubblewrap` on Linux, Seatbelt on macOS, or equivalent host isolation where available) rather than relying solely on tool-level deny rules.
2. **Narrower Shell Command Allowlists:**
   - Replace broad shell tool access with narrower command prefixes scoped to solver work (`lts-fleet`, `lake`, `lean`, safe read-only `git`, and local scratch scripts).
3. **Cross-Platform Verification:**
   - Test sandboxed solver profiles on Windows, macOS, and Linux so MCP calls, Lean compilation, and local scratch work run cleanly while secret paths, coordinator state, and control flags stay unreachable.
