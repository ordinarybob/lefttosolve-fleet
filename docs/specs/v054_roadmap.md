# v0.5.4 Roadmap

**Status:** Planned (deferred from `v0.5.3`)  
**Scope:** Two owner-deferred runtime and isolation tracks. Core `v0.5.3` behaviors (Cargo Pack `v1.3.0`, exact-scoped `safety_triggers`, bounded Wedge Mode, and Option A solver restrictions) ship independently of this roadmap.

---

## 1. Full Multi-Host Armada Wiring (`lts-fleet node` <-> `ArmadaClient` & Remote Verification Waves)

### Current `v0.5.3` Boundary
- Setup Wizard **Armada** mode configures `backend.provider = "hybrid"` (`HybridBackend`), which offloads Lean 4 compilation and offline checks across local, SSH, and HTTP workers while keeping claim locks, rescues, handoffs, and uploads local.
- The SQLite-backed `lts-fleet armada` coordinator, `lts-fleet armada add-node` enrollment flow, and `VirtualPluginNodeAdapter` are shipped as **experimental** and are not wired to `HybridBackend`, `ArmadaClient`, or the local submitter pipeline.

### Planned `v0.5.4` Deliverables
1. **Secret-Safe Node Enrollment & Client Loop:**
   - Add `--coordinator` and secret-safe join-code input (`--join-code-file`, environment variable, or `--join-code-stdin` — never argv secrets) to `lts-fleet node`.
   - Wire `ArmadaClient.enroll()`, persistent node bearer token storage (`X-LTS-Node-Token`), heartbeat loop, and spool flushing using `armada.token_env`, `armada.token_file`, `armada.grace_disconnect_sec`, `armada.heartbeat_interval_sec`, `armada.claim_lease_sec`, and `armada.shared_prefix_packets`.
   - Fall back to the active coordinator URL recorded in coordinator state when `armada.coordinator_url` is empty.
2. **Unified Coordinator Lifecycle & Submission Bridge:**
   - Move `lts-fleet armada up|down` onto `daemon_ctl.py` (or equivalent `boot_id` + `proc_start` + ownership-token fail-closed shutdown).
   - Wire `ArmadaCoordinatorServer` `handoff_handler` and `submit_handler` to the local submitter pipeline so `/v1/armada/handoff` and `/v1/armada/submit-atomic` perform real verified submission work rather than advisory-only or null responses.
   - Define an explicit single-owner failover boundary between standalone `claims/` state and `armada.db` so multi-host mode avoids split-brain state.
3. **Safe `VirtualPluginNodeAdapter` Wiring:**
   - Respect `capacity()["ok"]`, bound `health_check()`/`capacity()` calls with timeouts, clamp `slots_active <= slots_total`, include `toolchain_sha256`/RAM/CPU metadata, translate RPC payloads into typed `CompileRequest`/`VerifyRequest`, and enforce `check_only=True` when `offline_check_only_verify` is enabled.
4. **HTTP Verification Waves & Integration Coverage:**
   - Wire remote HTTP verification wave dispatch and completion tracking across enrolled nodes with end-to-end multi-host tests covering join, heartbeat loss/grace expiry, drain/revoke, handoff, and recovery.

---

## 2. Headless Solver Isolation: Option A (`v0.5.3`) -> Option B (`v0.5.4`)

### Current `v0.5.3` Baseline (Option A)
- **Codex:** `sandbox_workspace_write.network_access = false` by default in `lts_fleet/harnesses/codex_home.py` (explicit boolean opt-in required via `sandbox_network_access`).
- **Claude Code:** Balanced path deny rules (`CLAUDE_WORKSPACE_DENY_RULES` in `lts_fleet/harnesses/registry.py`) denying read/edit/write on `~/.ssh/**`, `~/.codex/**`, `**/.codex_fleet/**`, `**/.env*`, `**/submit.env`, `**/fleet.config*.json`, private key patterns (`*.pem`, `*.key`, `*.ppk`, `*_ed25519`, `*_rsa`, `*_ecdsa`), and edit/write on `PAUSED.flag`, `PROJECT_PAUSED.flag`, and `BLOCKED_EXTERNAL.flag`.
- **MCP Role Scope:** `--role solver` enforces a 23-tool positive allowlist (`_SOLVER_ALLOWED_TOOLS` in `lts_fleet/mcp_server.py`) plus sub-action guards restricting `fleet_wedge_action` to `{"status", "detect", "recon"}` (`_SOLVER_WEDGE_ALLOWED_ACTIONS`), `fleet_safety_triggers` to `{"list"}` (`_SOLVER_SAFETY_TRIGGERS_ALLOWED_ACTIONS`), and `fleet_worker_cooldown` against pool-scoped `set`/`clear` and `clear_all=true`.

### Planned `v0.5.4` Deliverables (Option B)
1. **Claude Code OS-Level Sandboxing:**
   - Enable OS-native sandboxing (`bubblewrap` on Linux, Seatbelt on macOS, or equivalent host isolation where supported) to constrain filesystem writes and network egress at the process boundary rather than relying solely on tool-level path rules.
2. **Narrower Solver Command Allowlists:**
   - Replace broad `Bash` / `PowerShell` allow rules with narrower, audited command prefixes scoped to required solver operations (`lts-fleet`, `lake`, `lean`, safe read-only `git`, and worker-local scratch tooling).
3. **Cross-Platform Verification Matrix:**
   - Verify Option B profiles across Windows, macOS, and Linux so `lts-fleet` MCP calls, `lake`/`lean` compilation, and worker-local scratch operations succeed without regressions while secret paths, coordinator state, and control flags stay unreachable.
