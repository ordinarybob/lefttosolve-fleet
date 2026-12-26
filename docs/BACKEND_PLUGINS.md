# Compute Backend Plugin Seam (Future Remote / Cloud Offload Add-Ons)

`lefttosolve-fleet` v1 ships with a purely local single-system backend (`LocalBackend`), while cleanly isolating **compute execution** behind a 3-hook `ComputeBackend` protocol in [`lts_fleet/backend.py`](../lts_fleet/backend.py).

This lets future add-on packages bolt on remote Linux SSH offload, container clusters, or cloud worker pools **without modifying** claim locking, queue sharding, submitter handoffs, agent prompts, or the built-in Overseer.

---

## The 3-Hook Interface

```python
from lts_fleet.backend import (
    CompileRequest, CompileResult,
    VerifyRequest, VerifyResult,
    QueueRefreshRequest, QueueRefreshResult,
)
from lts_fleet.config import FleetConfig


class MyRemoteBackend:
    name = "my-remote"

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}

    def compile(self, req: CompileRequest) -> CompileResult:
        """Compile `req.file_path` (+ any staged OMAStatements/OMAReductions prereqs) and return diagnostics."""
        ...

    def verify(self, req: VerifyRequest) -> VerifyResult:
        """Run full upstream `oma.sh submit <req.problem_id>` verification and return output + exit code."""
        ...

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        """Refresh `workers/.tree_queue.json` and/or `workers/.root_queue.json`."""
        ...
```

---

## Activating a Backend Plugin in `fleet.config.json`

```json
{
  "backend": {
    "provider": "my_addon.ssh_backend:MyRemoteBackend",
    "options": {
      "host": "linux-builder.example.net",
      "remote_root": "/opt/lefttosolve",
      "fallback_to_local": true
    }
  }
}
```

When `"provider"` is `"local"` (the default), `lts_fleet.backend.load_backend(cfg)` instantiates `LocalBackend`. When given `"package.module:ClassName"`, it imports the module dynamically, instantiates the class with `(cfg, options=...)`, and validates compliance against the `ComputeBackend` protocol.

---

## Recommended Add-On Best Practices
1. **Graceful Local Fallback:** If the remote host is temporarily unreachable, fall back transparently to `LocalBackend(self.cfg)` so solver agents never stall.
2. **Shared Remote `.olean` Cache:** Sync only tiny prerequisite `.lean` source files (`OMAStatements/` and `OMAReductions/`) alongside the target proof, compiling each upstream `.olean` once on the remote builder and sharing it across all solver workers.
3. **Hard Per-Process Caps:** Enforce `-M <mb>`, `-j <threads>`, and wall-clock timeouts (`timeout --kill-after=10 ...`) on remote Lean processes so one runaway proof cannot OOM sibling remote compiles.
