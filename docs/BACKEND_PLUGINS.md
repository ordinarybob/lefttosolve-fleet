# Compute Backend & Remote Compile-Offload (`v0.4.0`)

> **Who this guide is for:** By default, `lefttosolve-fleet` runs everything locally on one computer (`"provider": "local"`) with zero extra setup. Use this guide when you want to offload heavy Lean 4 compilation to remote Linux build hosts (over SSH, HTTP, or a hybrid pool) or plug in a custom `ComputeBackend` while keeping credentials and submissions safely on your local coordinator machine.

`lefttosolve-fleet` `v0.4.0` isolates **Lean 4 compilation** (`lts-fleet compile` and prerequisite `.olean` builds from `lts-fleet stage`), queue refreshes, and optional verification behind the `ComputeBackend` protocol in [`lts_fleet/backend.py`](../lts_fleet/backend.py).

---

## Built-In `v0.4.0` Backend Providers

Configure `"backend.provider"` in `fleet.config.json`:

| Provider Value | Implementation Class | Transport & Use Case |
| :--- | :--- | :--- |
| **`"local"`** *(default)* | `LocalBackend` (`lts_fleet.backend`) | Single-system execution gated by `CompileSlotGate` (closed-loop RAM/CPU admission). |
| **`"ssh"`** | `SSHCompileBackend` (`lts_fleet.backends.ssh_offload`) | Agentless stdin-bundle compile offload to a Linux build host over SSH with automatic fallback. |
| **`"http"`** | `HTTPCompileBackend` (`lts_fleet.backends.http_worker`) | Persistent HTTP/JSON compile worker client paired with `lts-fleet compile-worker` running on a Linux build server (directly or over an SSH tunnel). |
| **`"hybrid"`** | `HybridBackend` (`lts_fleet.backends.hybrid`) | Multi-node capability/affinity router across `backend.nodes[]` (mixing `"local"`, `"ssh"`, and `"http"` nodes) with optional `fallback_local`. |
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
        "remote_root": "/opt/lefttosolve",
        "tags": ["compile", "verify", "search"]
      },
      {
        "id": "http-pool-02",
        "transport": "http",
        "url": "http://127.0.0.1:8787",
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

On a remote Linux host, start the persistent HTTP compile worker via:

```bash
lts-fleet compile-worker --host 127.0.0.1 --port 8787
```

*(Bind to `127.0.0.1` and expose over an SSH port-forward or private authenticated tunnel — never expose an unauthenticated compile worker to the public internet.)*

---

## Ownership & Credential Boundary (Strict Local Isolation)

- **Remote/offloadable operations:**
  - `compile(req: CompileRequest) -> CompileResult`: compiles solver `.lean` files (`lts-fleet compile`) and prerequisite upstream `.olean`s (`lts-fleet stage`), receiving ordered `req.prerequisites` paths.
  - `refresh_queues(req: QueueRefreshRequest) -> QueueRefreshResult`: refreshes shared discovery queues.
  - Optional remote verification returning a serialized `transfer_batch` (`__TRANSFER_BATCH__`) payload (`rows` + blobs) so the coordinator can inject objects locally with `git hash-object -w`.
- **Strictly local on the coordinator host:**
  - SSH submission keys, GitHub (`gh`) tokens, `submit.env`, desk leases, and `handoff/` state **never** leave the coordinating machine.
  - `.oma/batch/` queues (`queue.tsv` / `sending.tsv`) and final `oma.sh send` batch flushes remain strictly local on the coordinator.

---

## Caching, Lock Parity & Mixed-OS Safety

1. **Automatic Per-Host `.olean` Caching (Mixed-OS Offload):**
   - When Windows or macOS coordinators offload compiles to Linux build hosts, `.olean` binary layouts and paths differ across hosts/OSes. Built-in remote backends isolate `.olean` caches automatically per remote host/OS target so remote Linux builds never overwrite or corrupt local `.olean` artifacts (and vice versa).
2. **Per-Problem-Root `oma_lake_build_<root>.lock` + Zero Hold-and-Wait + `.olean`/`.trace` Parity:**
   - Fast `compile`, `stage`, single-proof verification, and atomic batch verification lock per problem root (`oma_lake_build_<root>.lock`, unifying `OMAStatements.S_<X>` and `OMAReductions.R_<X>_R*`, plus `oma_lake_build_fc.lock` for `FormalConjectures.*`) so disjoint problem families build prerequisites in parallel via `lake build` without colliding or triggering duplicate rebuild storms.
   - All prerequisite builds use zero hold-and-wait scheduling (acquire the per-root lock first, attempt a non-blocking compile slot, and release the root lock before sleeping if busy), pair with per-worker interactive compile serialization and shipping-lane slot priority so exploratory compiles never starve proof verification, and check **both** non-empty `.olean` and non-empty `.trace` files with guillemet (`«`/`»`) stripping and mtime-preserving atomic writes (`write_if_changed`).
3. **Explicit `-j` / `-M` & Disconnect Cleanup:**
   - Always pass explicit `-j <threads>` and `-M <mb>` on `lean` invocations and terminate remote process groups promptly if the caller disconnects.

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

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile `req.file_path` (+ `req.prerequisites`, writing `req.olean_out` if requested)."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Delegate to LocalBackend(self.cfg).verify(req) to keep .oma/batch/ and credentials local."""
        from lts_fleet.backend import LocalBackend
        return LocalBackend(self.cfg).verify(req)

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
