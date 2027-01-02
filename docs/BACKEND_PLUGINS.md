# Compute Backend & Remote Compile-Offload (`v0.4.0+` / Schema v2)

> **Who this guide is for:** By default, `lefttosolve-fleet` runs everything locally on one computer (`"provider": "local"`) with zero extra setup. Use this guide when you want to offload heavy Lean 4 compilation to remote build hosts (cross-platform HTTP `compile-worker` on Windows/macOS/Linux, POSIX/Linux & macOS SSH offload, or a hybrid pool) or plug in a custom `ComputeBackend` while keeping credentials and submissions safely on your local coordinator machine.

Introduced in `v0.4.0` (`schema_version: 2`), `lefttosolve-fleet` isolates **Lean 4 compilation** (`lts-fleet compile` and prerequisite `.olean` builds from `lts-fleet stage`), queue refreshes, and optional verification behind the `ComputeBackend` protocol in `lts_fleet/backend.py`. *(Setup Wizard mapping: **Starfighter** = `"local"`, **Admiral** = remote `"ssh"`/`"http"`, **Armada** = `"hybrid"` compile offload — separate from the SQLite `lts-fleet armada` multi-host coordinator described below.)*

---

## Built-In Backend Providers (`v0.4.0+`)

Configure `"backend.provider"` in `fleet.config.json`:

| Provider Value | Implementation Class | Transport & Use Case |
| :--- | :--- | :--- |
| **`"local"`** *(default — Starfighter)* | `LocalBackend` (`lts_fleet.backend`) | Single-system execution gated by `CompileSlotGate` (closed-loop RAM/CPU admission). |
| **`"ssh"`** *(Admiral)* | `SSHCompileBackend` (`lts_fleet.backends.ssh_offload`) | Agentless stdin-bundle compile offload to POSIX/Linux (and macOS) build hosts over SSH (uses `/proc` RSS capping on Linux, `os.killpg`, `fcntl` locking, and a `16.0` GiB RAM probe fallback) with automatic fallback. |
| **`"http"`** *(Admiral)* | `HTTPCompileBackend` (`lts_fleet.backends.http_worker`) | Cross-platform persistent HTTP/JSON compile worker client paired with `lts-fleet compile-worker` running on Windows, macOS, or Linux (directly or over an SSH tunnel; default port `8790`). |
| **`"hybrid"`** *(Armada)* | `HybridBackend` (`lts_fleet.backends.hybrid`) | Multi-node capability/affinity router across `backend.nodes[]` (mixing `"local"`, `"ssh"`, and `"http"` nodes) with optional `fallback_local`. |
| **`"package.module:ClassName"`** | Custom plugin class | Dynamically imported user class implementing `ComputeBackend`. |

### Example: `hybrid` Config with `backend.nodes[]` and `fallback_local`

```json
{
  "backend": {
    "provider": "hybrid",
    "fallback_local": true,
    "nodes": [
      {
        "id": "linux-build-01",
        "transport": "ssh",
        "host": "builder.example.net",
        "remote_fc_dir": "/opt/lefttosolve/formal-conjectures",
        "remote_oma_dir": "/opt/lefttosolve/open-math-agents",
        "tags": ["compile", "verify", "search"]
      },
      {
        "id": "http-pool-02",
        "transport": "http",
        "url": "http://127.0.0.1:8790",
        "token": "$LTS_WORKER_TOKEN",
        "tags": ["compile"]
      },
      {
        "id": "local",
        "transport": "local",
        "tags": ["default"]
      }
    ],
    "options": {
      "timeout_sec": 600
    }
  }
}
```

*(For SSH nodes, `"remote_fc_dir"` is required and `"remote_oma_dir"` is optional when offloading `verify`.)*

On a remote Windows, macOS, or Linux host, start the persistent HTTP compile worker bound to loopback (`127.0.0.1:8790`) and supply the shared secret via `LTS_WORKER_TOKEN`, `--token-file`, or `--token-stdin` (avoid passing `--token` on command-line `argv`, which exposes secrets in process listings and shell history):

```bash
# Recommended: pass token via environment variable, --token-file <mode-0600-path>, or --token-stdin
export LTS_WORKER_TOKEN="<shared-secret>"
lts-fleet compile-worker --host 127.0.0.1 --port 8790
# Alternatives:
# lts-fleet compile-worker --host 127.0.0.1 --port 8790 --token-file ~/.lts-fleet/worker.token
# printf '%s\n' "$LTS_WORKER_TOKEN" | lts-fleet compile-worker --host 127.0.0.1 --port 8790 --token-stdin
```

Then forward the loopback port from your coordinator machine over an SSH tunnel (or connect over an encrypted private VPN such as Tailscale or WireGuard):

```bash
ssh -N -L 127.0.0.1:8790:127.0.0.1:8790 builder@builder.example.net
```

*(On loopback binds, omitting `LTS_WORKER_TOKEN`/`--token-file`/`--token-stdin` generates and prints an ephemeral token for that session. Non-loopback binds such as `--host 0.0.0.0` require a token via env/file/stdin and serve **plaintext HTTP** — never expose a compile worker on untrusted networks or the public internet.)*

---

## Ownership & Credential Boundary (Strict Local Isolation)

- **Remote/offloadable operations:**
  - `compile(req: CompileRequest) -> CompileResult`: compiles solver `.lean` files (`lts-fleet compile`) and prerequisite upstream `.olean`s (`lts-fleet stage`), receiving ordered `req.prerequisites` paths.
  - `refresh_queues(req: QueueRefreshRequest) -> QueueRefreshResult`: refreshes shared discovery queues.
  - Remote verification runs **`oma.sh check`** (`offline_check_only_verify = True` by default on `ssh`, `http`, and `hybrid` backends), syncing `data/catalog.json` when changed and staging the verified git blob and `queue.tsv` row **locally** on the coordinator — zero GitHub credentials and zero internet required on the remote server. *(The optional legacy `check_only=False` `transfer_batch` path remains supported for older callers.)*
- **Strictly local on the coordinator host:**
  - SSH submission keys, GitHub (`gh`) tokens, `submit.env`, desk leases, and `handoff/` state **never** leave the coordinating machine.
  - `.oma/batch/` queues (`queue.tsv` / `sending.tsv`) and final `oma.sh send` batch flushes remain strictly local on the coordinator.
- **Dedicated unprivileged OS user / container on remote workers:**
  - Because Lean 4 elaboration (`#eval`, `elab`, `macro`) can execute arbitrary OS commands during compilation, run remote `lts-fleet compile-worker` / SSH build hosts under a **dedicated unprivileged OS user or isolated container** with **no** GitHub SSH keys, **no** `gh` CLI credentials, and **no** sensitive personal or cloud secrets in its home directory or environment. Remote `compile` and `verify` (`check_only=True`) subprocesses also strip worker tokens (`LTS_WORKER_TOKEN`), `OMA_SSH_KEY`, and GitHub/API credential environment variables automatically.

---

## Caching, Lock Parity & Mixed-OS Safety

1. **Automatic Per-Host `.olean` Caching (Mixed-OS Offload):**
   - When Windows or macOS coordinators offload compiles to Linux build hosts, `.olean` binary layouts and paths differ across hosts/OSes. Built-in remote backends isolate `.olean` caches automatically per remote host/OS target so remote Linux builds never overwrite or corrupt local `.olean` artifacts (and vice versa).
2. **Per-Problem-Root `oma_lake_build_<root>.lock` + Zero Hold-and-Wait + `.olean`/`.trace` Parity:**
   - Fast `compile`, `stage`, single-proof verification, and atomic batch verification lock per problem root (`oma_lake_build_<root>.lock`, unifying `OMAStatements.S_<X>` and `OMAReductions.R_<X>_R*`, plus `oma_lake_build_fc.lock` for `FormalConjectures.*`) so disjoint problem families build prerequisites in parallel via `lake build` without colliding or triggering duplicate rebuild storms.
   - All prerequisite builds use zero hold-and-wait scheduling (acquire the per-root lock first, attempt a non-blocking compile slot, and release the root lock before sleeping if busy), pair with per-worker interactive compile serialization and shipping-lane slot priority so exploratory compiles never starve proof verification, and check **both** non-empty `.olean` and non-empty `.trace` files with guillemet (`«`/`»`) stripping and mtime-preserving atomic writes (`write_if_changed`).
3. **Explicit `-j` / `-M`, Single Memory Cap & Local-Only Speed Mode:**
   - Always pass explicit `-j <threads>` and `-M <mb>` on `lean` invocations and terminate remote process groups promptly if the caller disconnects.
   - `aggressiveness` (`quiet` | `balanced` | `max`) applies **only to local PC checking** and never throttles remote `"ssh"` or `"http"` compile nodes (remote nodes honor their own `lean_threads`, `lean_memory_mb`, and `max_slots` settings, or static `max(1, int((ram_gb - 6.0) // 8.5))` capped by CPUs without live RAM admission or FIFO tickets).
   - A single `resources.lean_memory_mb` cap auto-derives compile, verify, and orphan-guard RSS caps (checked against the hardcoded `16384` MB CI ceiling, with `< 12 GB` peak verification RSS as a manual headroom target), while `hygiene.orphan_guard_enabled` is the single orphan-cleanup switch. Proof files are capped at `1,850 KiB` (`512 KiB` for `reductions/` and `statements/`), and solvers share proven Lean 4 kernel patterns via `docs/LEAN4_PATTERNS.md`.

---

## Armada Coordinator & Persistent Node Agent (`lts-fleet armada` / `lts-fleet node`)

> **Note:** Choosing **Armada** in the Setup Wizard configures **`hybrid`** compile offload (`HybridBackend`), which runs independently of the SQLite `lts-fleet armada` coordinator. Full `lts-fleet node` enrollment (`lts-fleet armada add-node` -> `lts-fleet node` via `ArmadaClient`), coordinator-backed handoff/submit handlers, and remote execution waves are on the roadmap (see [`docs/ROADMAP.md`](ROADMAP.md)).

- **Armada coordinator (`lts-fleet armada`, default port `8795`):** SQLite WAL coordinator providing APIs for one-time join-code issuance, drain/revoke node management, claim leases, findings, wave batches, and `account_group` quota federation. Full `lts-fleet node` enrollment CLI wiring (secret-safe `--join-code-file` / env / stdin, never argv secrets) and live `handoff_handler`/`submit_handler` delegation are on the roadmap.
- **Persistent node agent (`lts-fleet node`, default port `8790`):** Extends `compile-worker` (`LTS_WORKER_TOKEN`, `--token-file`, or `--token-stdin`) to serve `stage`, `check-fast`, `verify-full`, and Tier-1.5 `audit-tier15` alongside two optional capabilities:
  - **Linux `/dev/shm` tmpfs scratch slots (`node_agent.tmpfs_enabled`):** Allocates per-compile scratch slots under `/dev/shm/lts-node-<id>/` when free memory meets `node_agent.tmpfs_min_free_gb` (default `8.0` GiB; configurable via `--tmpfs` / `--no-tmpfs` / `--tmpfs-min-free-gb`), automatically falling back to disk and reaping orphan slots.
  - **Double-opt-in `exec-search` & `lsp-query`:**
    - `exec-search` runs only allowlisted runtimes (`python3`, `python`, `g++`, `cadical`, `kissat`) under `ExecGuard` (Linux **bubblewrap** `bwrap --unshare-net` sandbox with PID/IPC/UTS namespace isolation, read-only binds, scrubbed env, and RAM/timeout caps; fails closed when `bwrap` is unavailable). It requires **both** `node_agent.enable_exec_search: true` in config **and** explicit CLI `--enable-exec-search` (or `LTS_ENABLE_EXEC_SEARCH=1` for MCP `fleet_exec_search`, which expects parameter `executable` and enforces `allow_unsandboxed=False`). On `lts-fleet node` only, `--allow-unsandboxed-search` is an explicit opt-in fallback when `bwrap` is absent.
    - `lsp-query` exposes a warm Lean 4 LSP worker pool (`hover`, `diagnostics`, `check`) when `node_agent.lsp_pool_size > 0` (`--lsp-pool N`) and host free RAM meets `node_agent.lsp_min_free_gb` (default `16.0` GiB). Note that MCP `fleet_lsp_query` maintains a separate in-process LSP pool from `lts-fleet node`, so size both pools conservatively against host free RAM.
- **`VirtualPluginNodeAdapter` (`lts_fleet/backends/plugin_adapter.py`):** Helper class for plugin authors wrapping a `ComputeBackend` plugin implementing `compile()` and/or `verify()` as an Armada `virtual_plugin` node (manual wiring only in `v0.5.3`).

---

## `ComputeBackend` Protocol & Health Checks

Custom plugins implement `ComputeBackend` (checked at runtime via `load_backend(cfg)`) plus the optional health/telemetry methods inspected by `lts-fleet doctor`, `lts-fleet resources`, `lts-fleet overseer audit`, and `lts-fleet ui`:

```python
from lts_fleet.backend import (
    BackendHealth,
    CompileRequest, CompileResult,
    VerifyRequest, VerifyResult,
    QueueRefreshRequest, QueueRefreshResult,
)
from lts_fleet.config import FleetConfig


class MyCompileOffloadBackend:
    name = "my-compile-offload"
    offline_check_only_verify = True  # run offline `oma.sh check` remotely; stage `.oma/batch/` locally

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile `req.file_path` (+ `req.prerequisites`, writing `req.olean_out` if requested)."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Offload `oma.sh check` (zero credentials / zero internet on the remote host).

        `submitter.py` passes `check_only=True` when `offline_check_only_verify = True` and
        commits the verified proof blob + `queue.tsv` row locally. Only fall back to
        `LocalBackend(self.cfg).verify(req)` if your remote host lacks `open-math-agents`.
        """
        ...

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Delegate to LocalBackend(self.cfg).refresh_queues(req) or compute remotely and persist atomically."""
        from lts_fleet.backend import LocalBackend
        return LocalBackend(self.cfg).refresh_queues(req)

    def health_check(self) -> BackendHealth:
        return BackendHealth(
            ok=True,
            backend_name=self.name,
            message="remote compile builder reachable",
            total_slots=4,
            free_slots=4,
        )

    def status(self) -> dict:
        return self.health_check().to_dict()
```

Activate a custom plugin in `fleet.config.json` with `"provider": "package.module:ClassName"`, then run `lts-fleet doctor` to verify import, protocol conformance, and `health_check()` / `status()` reporting.

---

## Workspace Plugin Directory (`<workspace>/plugins/`)

Portable bundles invoke Python with `-I` and omit `pip`/`ensurepip` inside the embedded runtime, so plugins installed into `app/runtime` are replaced whenever you upgrade the app bundle. To keep custom plugins across upgrades, install them into `<workspace>/plugins/` using a separate host Python installation or `uv`:

```bash
# Using a separate host Python (3.10+):
python3 -m pip install --target /path/to/workspace/plugins /path/to/my_plugin.whl
# Or with uv:
uv pip install --target /path/to/workspace/plugins /path/to/my_plugin.whl
```

- When `load_backend(cfg)` loads a custom `"package.module:ClassName"` provider, workspace plugin loading is gated behind explicit user trust (`trust_workspace_plugins(workspace_root)` for persisted per-workspace trust outside the workspace, the path-scoped `LTS_FLEET_TRUSTED_PLUGIN_ROOTS` environment variable holding `os.pathsep`-separated local paths — UNC/network paths are always rejected — or `allow_plugins=True`) so inspecting an untrusted workspace never executes arbitrary code. Once trusted and validated, it **appends** `<workspace>/plugins/` to `sys.path` (never prepending ahead of the Python standard library or `lts_fleet`) and **appends** `<workspace>/plugins/bin` and `<workspace>/plugins/Scripts` (when present) to `PATH` (never prepending ahead of system binaries) across CLI, GUI, MCP server, and background services.
- For safety, `<workspace>/plugins/` (as well as `plugins/bin` and `plugins/Scripts`) must be local non-UNC directories with no symlinked or junctioned leaf or ancestor components; on POSIX, they must also be owned by the current user (`st_uid == os.getuid()`), must never be world-writable (`not (st_mode & 0o002)`), and may be group-writable (`st_mode & 0o020`) only for a verified User Private Group matching the current user with no other members (supporting standard `0o775` directories under Linux `umask 0002`). Directories failing any of these checks are refused and ignored.
- Plugin-owned subdirectories under `claims/` (for example `claims/<plugin>_slots/`) are left untouched by hygiene and cleanup sweeps.
- **Tip for plugin authors under `-I`:** when spawning a child Python process from a plugin installed via `--target`, invoke `[sys.executable, "-I", str(Path(__file__).resolve()), ...]` rather than `-m <module>`, and look up bundled helper executables in `Path(__file__).resolve().parent / "bin"`, `PATH`, and `sysconfig.get_path("scripts")`. Finding a pip console script in `plugins/bin` is not enough on its own: when spawned as a new process it cannot import its own package from `<workspace>/plugins/` unless the plugin passes the plugins folder in `PYTHONPATH`.

---

## Stable `SSHCompileBackend` Reusable Transport Contract

Custom plugins with their own transport can reuse `lts_fleet.backends.ssh_offload.SSHCompileBackend(cfg, options)` directly instead of reimplementing remote Lean compilation and prerequisite staging.

### Stable `options` Keys

`id`, `host`, `user`, `port`, `ssh_bin`, `identity_file`, `retries`, `fallback_local`, `ram_gb`, `max_slots`, `lean_threads`, `lean_memory_mb`, `remote_fc_dir`, `remote_oma_dir`, `remote_python`, `connect_timeout_sec`, `ssh_options`.

### `ssh_bin` Invocation & Wire Protocol

- **Command line (`argv`):**
  ```text
  [ssh_bin, "-o", "BatchMode=yes", "-o", "ConnectTimeout=<connect_timeout_sec>",
   "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
   ("-p", "<port>")?, ("-i", "<identity_file>")?, ("-o", "<opt>")*,
   "--", "<target>", "<remote_python>", "-"]
  ```
- **Environment inheritance:** `ssh_bin` is started with the calling process's environment (`subprocess.run(..., env=None)`), so custom plugins may pass variables such as `PYTHONPATH` through to their `ssh_bin` helper.
- **Stdin / stdout:** The UTF-8 Python driver payload (`PAYLOAD_JSON = ...`) is passed on standard input. The remote command prints a final JSON result line prefixed by `__LTS_REMOTE_RESULT__` on stdout.
- **Transient transport exit codes:** When `ssh_bin` exits with `64`, `70`, `75`, or `255` (after `retries` attempts) and `fallback_local` is `False`, `compile()` returns `CompileResult(exit_code=75, output="REMOTE_UNAVAILABLE ...")`.

