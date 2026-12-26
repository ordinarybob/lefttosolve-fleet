# Compute Backend Plugin Seam (v1 Compile-Offload Contract)

> **Who this guide is for:** Almost everyone can skip this file — by default, `lefttosolve-fleet` runs everything locally on one computer (`"provider": "local"`) with zero extra setup. This page is an extension contract for advanced developers who want to offload heavy Lean 4 compilation to a separate Linux build server while keeping credentials and submissions safely on their own machine.

`lefttosolve-fleet` v1 ships with a purely local single-system backend (`LocalBackend`) while cleanly isolating **Lean 4 compilation** (both `lts-fleet compile` and prerequisite `.olean` builds from `lts-fleet stage`) behind a `ComputeBackend` protocol in [`lts_fleet/backend.py`](../lts_fleet/backend.py).

## v1 Ownership Boundary (Important)

In v1, remote/custom `ComputeBackend` plugins are **compile-offload backends** (plus optional queue-refresh hooks):

- **Offloadable via `ComputeBackend`:**
  - `compile(req: CompileRequest) -> CompileResult`: compiles both solver `.lean` files (`lts-fleet compile`) and prerequisite upstream `.olean`s (`lts-fleet stage`, when `req.olean_out` is set), receiving ordered `req.prerequisites` paths.
  - `refresh_queues(req: QueueRefreshRequest) -> QueueRefreshResult`: refreshes `workers/.tree_queue.json` and `workers/.root_queue.json` (called by `lts-fleet refresher`, `lts-fleet discover refresh`, and `discover next` on cache miss).
- **Local-only in v1 (by design):**
  - `verify(req: VerifyRequest) -> VerifyResult`: executes `tools/oma.sh check` (`check_only=True`) or `tools/oma.sh submit` against local submitter worktrees (`workers/submitter*/open-math-agents/.oma/batch/`).
  - Batch flushing (`oma.sh send`), SSH submission keys, GitHub credentials, desk leases, and `handoff/` state remain strictly local on the coordinating machine until a dedicated remote-submitter add-on protocol is introduced in a future version.

---

## The Protocol Interface

```python
from lts_fleet.backend import (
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
        """Delegate to LocalBackend(self.cfg).verify(req) in v1 so .oma/batch/ and credentials stay local."""
        from lts_fleet.backend import LocalBackend
        return LocalBackend(self.cfg).verify(req)

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Delegate to LocalBackend(self.cfg).refresh_queues(req) or compute remotely and persist atomically."""
        from lts_fleet.backend import LocalBackend
        return LocalBackend(self.cfg).refresh_queues(req)

    # Optional hooks inspected by `lts-fleet doctor` and `lts-fleet overseer audit`:
    def health_check(self) -> tuple[bool, str]:
        return True, "remote compile builder reachable"

    def resource_status(self) -> dict[str, int]:
        return {"compile_slots_active": 0, "compile_slots_max": 4}
```

---

## Activating a Backend Plugin in `fleet.config.json`

```json
{
  "backend": {
    "provider": "my_addon.ssh_backend:MyCompileOffloadBackend",
    "options": {
      "host": "linux-builder.example.net",
      "remote_root": "/opt/lefttosolve",
      "fallback_to_local": true
    }
  }
}
```

When `"provider"` is `"local"` (the default), `lts_fleet.backend.load_backend(cfg)` instantiates `LocalBackend`. When given `"package.module:ClassName"`, it imports the module dynamically, instantiates the class with `(cfg, options=...)`, and validates compliance against `ComputeBackend`. `lts-fleet doctor` verifies plugin import/instantiation (and calls `health_check()` if defined), and `lts-fleet resources` / `overseer audit` surface the active `backend.name`.

---

## Recommended Add-On Best Practices
1. **Graceful Local Fallback:** If the remote compile host is temporarily unreachable, fall back transparently to `LocalBackend(self.cfg)` so solver agents never stall.
2. **Shared Remote `.olean` Cache:** Sync only tiny prerequisite `.lean` source files (`req.prerequisites`: `OMAStatements/` and `OMAReductions/`) alongside `req.file_path`, compiling each upstream `.olean` once on the remote builder and sharing it across all solver workers.
3. **Hard Per-Process Caps:** Enforce `-M <mb>`, `-j <threads>`, and wall-clock timeouts (`timeout --kill-after=10 ...`) on remote Lean processes so one runaway proof cannot OOM sibling remote compiles.
4. **Never Ship Credentials:** Keep `submit.env`, SSH keys, and `gh` tokens on the local host; delegate `verify()` to `LocalBackend` so submission batches stay atomic and local.
