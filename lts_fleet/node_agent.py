"""Armada compute node agent runtime (stage, fast check, full verify, Tier-1.5 audit, exec-search, LSP).

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from .armada.contracts import ArmadaError, validate_node_id, validate_sha256
from .config import (
    DEFAULT_MAX_NON_PROOF_BYTES,
    DEFAULT_MAX_PROOF_BYTES,
    build_clean_subprocess_env,
    validate_problem_id,
    which_no_cwd,
)
from .exec_guard import ExecGuard, validate_relative_workspace_files, write_validated_files
from .lean_syntax import mask_lean_string_literals, scan_banned_lean_constructs, strip_lean_comments
from .lsp_pool import LeanLspPool
from .resources import run_managed_subprocess
from .tmpfs_slots import TmpfsSlotAllocator

_MAX_STAGE_FILES_BYTES: int = 16 * 1024 * 1024
_NON_PROOF_KINDS: frozenset[str] = frozenset({"statement", "reduction", "non_proof", "non-proof"})
_ALLOWED_STD_AXIOMS: frozenset[str] = frozenset({"propext", "Classical.choice", "Quot.sound"})
_TIMEOUT_MIN_SEC: float = 1.0
_TIMEOUT_MAX_SEC: float = 3600.0

_TOP_DECL_START_RE = re.compile(
    r"(?m)(?:^|;)[ \t]*"
    r"(?:"
    r"@\[[^\]]*\][ \t]*"
    r"|set_option[ \t]+[A-Za-z_][A-Za-z0-9_.']*[ \t]+(?:\"[^\"]*\"|\S+)[ \t]+in[ \t]+"
    r"|(?:local|scoped|private|protected|public|meta|noncomputable|unsafe|partial)[ \t]+"
    r")*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|class|inductive|instance|example|axiom|"
    r"namespace|section|end)\b"
)
_DECL_NAME_RE = re.compile(
    r"(?m)^[ \t]*"
    r"(?P<mods>(?:"
    r"@\[[^\]]*\][ \t]*"
    r"|set_option[ \t]+[A-Za-z_][A-Za-z0-9_.']*[ \t]+(?:\"[^\"]*\"|\S+)[ \t]+in[ \t]+"
    r"|(?:local|scoped|private|protected|public|meta|noncomputable|unsafe|partial)[ \t]+"
    r")*)"
    r"(?P<kw>namespace|section|end|theorem|lemma|def|abbrev|structure|class|inductive|instance|axiom)"
    r"(?:[ \t]+(?P<name>(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)(?:\.(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*))*))?"
)
_NON_THEOREM_SORRY_KWS: frozenset[str] = frozenset(
    {"def", "abbrev", "instance", "structure", "class", "inductive"}
)
_SORRY_WORD_RE = re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")
_AXIOM_OUT_RE = re.compile(r"(?<![A-Za-z0-9_])(?:sorryAx|Lean\.ofReduceBool|Lean\.ofReduceNat|Lean\.trustCompiler)(?![A-Za-z0-9_'])")
_PRINT_AXIOMS_NONE_RE = re.compile(r"^'[^']+'\s+does not depend on any axioms\s*$")
_PRINT_AXIOMS_DEP_RE = re.compile(r"^'[^']+'\s+depends on axioms:\s*\[([^\]]*)\]\s*$")


def _validate_timeout_sec(raw: Any, *, default: float) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ArmadaError(
            400,
            "invalid_timeout",
            f"Invalid timeout_sec {raw!r}; expected finite number in [{_TIMEOUT_MIN_SEC}, {_TIMEOUT_MAX_SEC}].",
        )
    try:
        val = float(raw)
    except OverflowError as exc:
        raise ArmadaError(
            400,
            "invalid_timeout",
            f"Invalid timeout_sec {raw!r}; expected finite number in [{_TIMEOUT_MIN_SEC}, {_TIMEOUT_MAX_SEC}].",
        ) from exc
    if not math.isfinite(val) or val < _TIMEOUT_MIN_SEC or val > _TIMEOUT_MAX_SEC:
        raise ArmadaError(
            400,
            "invalid_timeout",
            f"Invalid timeout_sec {raw!r}; expected finite number in [{_TIMEOUT_MIN_SEC}, {_TIMEOUT_MAX_SEC}].",
        )
    return val


def _extract_lean_decl_names(source_text: str) -> list[tuple[str, str, bool]]:
    """Return deduplicated `(qualified_name, short_name, is_private)` entries for Lean declarations."""
    cleaned = mask_lean_string_literals(strip_lean_comments(source_text)).replace("\r\n", "\n").replace("\r", "\n")
    scopes: list[tuple[str, list[str]]] = []
    decls: list[tuple[str, str, bool]] = []
    seen: set[str] = set()

    for match in _DECL_NAME_RE.finditer(cleaned):
        kw = match.group("kw")
        name = match.group("name") or ""
        if kw == "namespace":
            parts = [p for p in name.split(".") if p]
            scopes.append(("namespace", parts))
            continue
        if kw == "section":
            scopes.append(("section", [name] if name else []))
            continue
        if kw == "end":
            if not scopes:
                continue
            if name:
                target_parts = [p for p in name.split(".") if p]
                popped = False
                for i in range(len(scopes) - 1, -1, -1):
                    _kind, sp = scopes[i]
                    if sp == target_parts:
                        del scopes[i:]
                        popped = True
                        break
                if not popped:
                    scopes.pop()
            else:
                scopes.pop()
            continue
        if not name:
            continue
        ns_parts: list[str] = []
        for kind, sp in scopes:
            if kind == "namespace":
                ns_parts.extend(sp)
        full_name = ".".join([*ns_parts, name]) if ns_parts else name
        is_private = bool(re.search(r"\bprivate\b", match.group("mods") or ""))
        if full_name not in seen:
            seen.add(full_name)
            decls.append((full_name, name, is_private))
    return decls


def _evaluate_axiom_check_output(
    lines: Sequence[str],
    expected_count: int,
) -> tuple[bool, list[str]]:
    """Validate `#print axioms` output against `_ALLOWED_STD_AXIOMS` (fail closed)."""
    if expected_count <= 0:
        return False, ["no declared constants found for #print axioms check"]
    report_count = 0
    bad_axioms: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if _PRINT_AXIOMS_NONE_RE.match(line):
            report_count += 1
            continue
        m_dep = _PRINT_AXIOMS_DEP_RE.match(line)
        if m_dep is not None:
            report_count += 1
            raw_list = m_dep.group(1).strip()
            if raw_list:
                for item in raw_list.split(","):
                    ax = item.strip()
                    if ax and ax not in _ALLOWED_STD_AXIOMS:
                        bad_axioms.append(ax)
    if bad_axioms:
        unique_bad = list(dict.fromkeys(bad_axioms))
        return False, [f"disallowed axioms detected: {', '.join(unique_bad)}"]
    if report_count < expected_count:
        return False, [
            f"incomplete #print axioms output (saw {report_count} of {expected_count} declarations)"
        ]
    return True, []


def _has_sorry_in_non_theorem_decl(cleaned_code: str) -> bool:
    matches = list(_TOP_DECL_START_RE.finditer(cleaned_code))
    for idx, match in enumerate(matches):
        if match.group("kw") not in _NON_THEOREM_SORRY_KWS:
            continue
        start = match.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned_code)
        if _SORRY_WORD_RE.search(cleaned_code[start:end]):
            return True
    return False


def _extract_runner_diagnostics(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [line for line in raw.splitlines() if line.strip()]
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    return [str(raw)]


class NodeAgentRuntime:
    """In-process runtime backing Armada node-agent RPC handlers."""

    def __init__(
        self,
        node_id: str,
        *,
        capabilities: Sequence[str] | None = None,
        tmpfs: TmpfsSlotAllocator,
        exec_guard: ExecGuard | None = None,
        lsp_pool: LeanLspPool | None = None,
        warm_roots: Iterable[str] = (),
        toolchain_sha256: str = "",
        max_proof_bytes: int = DEFAULT_MAX_PROOF_BYTES,
        max_non_proof_bytes: int = DEFAULT_MAX_NON_PROOF_BYTES,
        lean_threads: int = 1,
        lean_memory_mb: int = 4096,
    ) -> None:
        self.node_id = validate_node_id(node_id)
        self.tmpfs = tmpfs
        self.exec_guard = exec_guard
        self.lsp_pool = lsp_pool
        self.toolchain_sha256 = str(toolchain_sha256 or "").strip().lower()
        self.max_proof_bytes = max(1, int(max_proof_bytes))
        self.max_non_proof_bytes = max(1, int(max_non_proof_bytes))
        self.lean_threads = max(1, int(lean_threads))
        self.lean_memory_mb = max(512, int(lean_memory_mb))
        self._lock = threading.Lock()
        self.warm_roots: set[str] = {str(r).strip() for r in warm_roots if str(r).strip()}

        if capabilities is None:
            caps = ["stage", "check_fast", "verify_full", "audit_tier15"]
            if self.exec_guard is not None and self.exec_guard.is_enabled:
                caps.append("exec_search")
            if self.lsp_pool is not None and self.lsp_pool.pool_size > 0:
                caps.append("lsp_query")
            self.capabilities: list[str] = caps
        else:
            seen: set[str] = set()
            deduped: list[str] = []
            for c in capabilities:
                cs = str(c).strip()
                if cs and cs not in seen:
                    seen.add(cs)
                    deduped.append(cs)
            self.capabilities = deduped

    def health_metadata(self) -> dict[str, Any]:
        """Return node capabilities, tmpfs status, LSP pool size, warm roots, and toolchain digest."""
        tmpfs_status = self.tmpfs.status()
        with self._lock:
            warm = sorted(self.warm_roots)
        return {
            "capabilities": list(self.capabilities),
            "tmpfs_active": bool(tmpfs_status["tmpfs_active"]),
            "tmpfs_free_gb": float(tmpfs_status["tmpfs_free_gb"]),
            "lsp_pool_size": int(self.lsp_pool.pool_size) if self.lsp_pool is not None else 0,
            "warm_roots": warm,
            "toolchain_sha256": self.toolchain_sha256,
        }

    def handle_stage(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate a root staging request, compute deterministic cache keys, and mark root warm."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "stage payload must be a dict.")
        raw_root = payload.get("root_id")
        try:
            root_id = validate_problem_id(raw_root)
        except ValueError as exc:
            raise ArmadaError(400, "invalid_root_id", str(exc)) from exc

        validated_files = validate_relative_workspace_files(
            payload.get("files"),
            max_total_bytes=_MAX_STAGE_FILES_BYTES,
        )

        cache_keys: list[str] = []
        seen_keys: set[str] = set()
        raw_keys = payload.get("cache_keys")
        if raw_keys is not None:
            if not isinstance(raw_keys, list) or not all(isinstance(k, str) and k.strip() for k in raw_keys):
                raise ArmadaError(400, "invalid_cache_keys", "cache_keys must be a list of non-empty strings.")
            for k in raw_keys:
                ks = k.strip()
                if ks not in seen_keys:
                    seen_keys.add(ks)
                    cache_keys.append(ks)
        for rel, data in validated_files:
            digest = hashlib.sha256(data).hexdigest()
            key = f"{rel.as_posix()}:{digest}"
            if key not in seen_keys:
                seen_keys.add(key)
                cache_keys.append(key)

        with self._lock:
            was_warm = root_id in self.warm_roots
            self.warm_roots.add(root_id)

        return {
            "ok": True,
            "root_id": root_id,
            "cache_keys": cache_keys,
            "warmed": True,
            "was_warm": was_warm,
        }

    def _run_lean_in_slot(
        self,
        slot_dir: Path,
        target_file: Path,
        timeout_sec: float,
    ) -> tuple[int, list[str]]:
        env = build_clean_subprocess_env(os.environ)
        lean_bin = which_no_cwd("lean", path=env.get("PATH"))
        if lean_bin is None:
            return 127, ["lean executable not found on PATH"]
        cmd = [
            lean_bin,
            "-j",
            str(self.lean_threads),
            "-M",
            str(self.lean_memory_mb),
            str(target_file),
        ]
        try:
            res = run_managed_subprocess(
                cmd,
                cwd=slot_dir,
                env=env,
                timeout=timeout_sec,
            )
        except OSError as exc:
            return 127, [f"failed to execute lean: {exc}"]
        if res.timed_out:
            return 124, [f"lean execution timed out after {timeout_sec:.1f}s"]
        diag_text = "\n".join(part for part in (res.stderr or "", res.stdout or "") if part)
        return int(res.returncode), _extract_runner_diagnostics(diag_text)

    def _materialize_proof_target(
        self,
        slot_dir: Path,
        payload: dict[str, Any],
        *,
        validated: list[tuple[PurePosixPath, bytes]] | None = None,
    ) -> Path | None:
        entries = (
            validated
            if validated is not None
            else validate_relative_workspace_files(
                payload.get("files"),
                max_total_bytes=_MAX_STAGE_FILES_BYTES,
            )
        )
        written = write_validated_files(slot_dir, entries) if entries else set()

        proof_text = payload.get("proof_text")
        if isinstance(proof_text, str):
            raw_id = payload.get("problem_id") or payload.get("root_id") or "target"
            try:
                stem = validate_problem_id(str(raw_id))
            except ValueError:
                stem = "target"
            target = slot_dir / f"{stem}.lean"
            target.write_text(proof_text, encoding="utf-8")
            return target

        for rel in sorted(written):
            if rel.endswith(".lean"):
                return slot_dir / rel
        return None

    def handle_check_fast(
        self,
        payload: dict[str, Any],
        *,
        runner: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """Run a fast Lean check inside a tmpfs-backed (or fallback) scratch slot."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "check-fast payload must be a dict.")
        timeout_sec = _validate_timeout_sec(payload.get("timeout_sec"), default=120.0)
        t0 = time.monotonic()
        with self.tmpfs.acquire_slot() as slot_dir:
            tmpfs_used = self.tmpfs.is_tmpfs_path(slot_dir)
            target = self._materialize_proof_target(slot_dir, payload)
            if runner is not None:
                raw_res = runner(slot_dir, payload)
                if isinstance(raw_res, dict):
                    exit_code = int(raw_res.get("exit_code", 0 if raw_res.get("ok") else 1))
                    diagnostics = _extract_runner_diagnostics(raw_res.get("diagnostics"))
                elif isinstance(raw_res, int) and not isinstance(raw_res, bool):
                    exit_code = int(raw_res)
                    diagnostics = []
                else:
                    exit_code = int(getattr(raw_res, "exit_code", 1))
                    diagnostics = _extract_runner_diagnostics(getattr(raw_res, "diagnostics", None))
            elif target is not None:
                exit_code, diagnostics = self._run_lean_in_slot(slot_dir, target, timeout_sec)
            else:
                exit_code, diagnostics = 2, ["missing proof_text or .lean file in check-fast payload"]

        elapsed = time.monotonic() - t0
        return {
            "ok": (exit_code == 0),
            "exit_code": exit_code,
            "elapsed_sec": round(elapsed, 3),
            "tmpfs_used": bool(tmpfs_used),
            "diagnostics": diagnostics,
        }

    def handle_verify_full(
        self,
        payload: dict[str, Any],
        *,
        runner: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """Run full verification with SHA-256 integrity checking, Tier-1.5 audit, and `#print axioms` check."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "verify-full payload must be a dict.")
        timeout_sec = _validate_timeout_sec(payload.get("timeout_sec"), default=600.0)

        proof_text = payload.get("proof_text")
        expected_sha = payload.get("sha256")
        if isinstance(proof_text, str):
            digest = hashlib.sha256(proof_text.encode("utf-8")).hexdigest()
        elif isinstance(expected_sha, str) and expected_sha.strip():
            try:
                digest = validate_sha256(expected_sha)
            except ValueError as exc:
                raise ArmadaError(400, "invalid_sha256", str(exc)) from exc
        else:
            digest = ""

        if isinstance(proof_text, str) and isinstance(expected_sha, str) and expected_sha.strip():
            try:
                norm_expected = validate_sha256(expected_sha)
            except ValueError as exc:
                raise ArmadaError(400, "invalid_sha256", str(exc)) from exc
            if norm_expected != digest:
                raise ArmadaError(
                    400,
                    "sha256_mismatch",
                    f"proof_text sha256 ({digest}) does not match expected ({norm_expected}).",
                )

        validated_files = validate_relative_workspace_files(
            payload.get("files"),
            max_total_bytes=_MAX_STAGE_FILES_BYTES,
        )

        t0 = time.monotonic()
        deadline = t0 + timeout_sec
        with self.tmpfs.acquire_slot() as slot_dir:
            target = self._materialize_proof_target(slot_dir, payload, validated=validated_files)
            if not digest and target is not None and target.is_file():
                digest = hashlib.sha256(target.read_bytes()).hexdigest()

            if runner is not None:
                raw_res = runner(slot_dir, payload)
                if isinstance(raw_res, dict):
                    exit_code = int(raw_res.get("exit_code", 0 if raw_res.get("ok") else 1))
                    axioms_clean = bool(raw_res.get("axioms_clean", exit_code == 0 and bool(raw_res.get("ok", True))))
                    verdict = str(
                        raw_res.get("verdict")
                        or ("verified" if (exit_code == 0 and axioms_clean) else "rejected")
                    )
                    diagnostics = _extract_runner_diagnostics(raw_res.get("diagnostics"))
                    ok = bool(raw_res.get("ok", exit_code == 0 and axioms_clean))
                    if isinstance(raw_res.get("sha256"), str) and raw_res["sha256"].strip():
                        digest = raw_res["sha256"].strip().lower()
                else:
                    exit_code = int(getattr(raw_res, "exit_code", 1))
                    axioms_clean = bool(getattr(raw_res, "axioms_clean", False))
                    verdict = str(
                        getattr(raw_res, "verdict", "verified" if (exit_code == 0 and axioms_clean) else "rejected")
                    )
                    diagnostics = _extract_runner_diagnostics(getattr(raw_res, "diagnostics", None))
                    ok = (exit_code == 0 and axioms_clean)
            else:
                audit_findings: list[str] = []
                if isinstance(proof_text, str):
                    audit = self.handle_audit_tier15({"proof_text": proof_text})
                    if not audit["clean"]:
                        audit_findings.extend(audit["findings"])
                for rel, data in validated_files:
                    if not rel.as_posix().endswith(".lean"):
                        continue
                    file_text = data.decode("utf-8", errors="replace")
                    if len(data) > self.max_proof_bytes:
                        audit_findings.append(f"{rel.as_posix()}: byte_cap_exceeded")
                    f_audit = self.handle_audit_tier15(
                        {"proof_text": file_text, "max_bytes": self.max_proof_bytes}
                    )
                    if not f_audit["clean"]:
                        for item in f_audit["findings"]:
                            audit_findings.append(f"{rel.as_posix()}: {item}")
                if audit_findings:
                    elapsed = time.monotonic() - t0
                    return {
                        "ok": False,
                        "verdict": "audit_failed",
                        "axioms_clean": False,
                        "sha256": digest,
                        "elapsed_sec": round(elapsed, 3),
                        "diagnostics": list(dict.fromkeys(audit_findings)),
                    }
                if target is None:
                    exit_code, diagnostics = 2, ["missing proof_text or .lean file in verify-full payload"]
                    axioms_clean = False
                    verdict = "invalid_request"
                    ok = False
                else:
                    exit_code, diagnostics = self._run_lean_in_slot(slot_dir, target, timeout_sec)
                    combined_out = "\n".join(diagnostics)
                    bad_axiom = bool(_AXIOM_OUT_RE.search(combined_out))
                    if exit_code == 127:
                        axioms_clean = False
                        verdict = "verifier_unavailable"
                        ok = False
                    elif exit_code != 0 or bad_axiom:
                        axioms_clean = False
                        verdict = "rejected"
                        ok = False
                    else:
                        target_text = target.read_text(encoding="utf-8", errors="replace")
                        decl_names = _extract_lean_decl_names(target_text)
                        if not decl_names:
                            axioms_clean = False
                            verdict = "rejected"
                            ok = False
                            diagnostics = [*diagnostics, "no declared constants found for #print axioms check"]
                        else:
                            print_lines = [
                                f"#print axioms {full_name if is_priv else f'_root_.{full_name}'}"
                                for full_name, _short, is_priv in decl_names
                            ]
                            axiom_check_file = slot_dir / f".__lts_axioms_{target.stem}.lean"
                            axiom_check_file.write_text(
                                target_text + "\n\n" + "\n".join(print_lines) + "\n",
                                encoding="utf-8",
                            )
                            try:
                                rem_timeout = deadline - time.monotonic()
                                if rem_timeout <= 0.0:
                                    ax_exit, ax_diags = 124, [
                                        f"lean axiom check timed out after {timeout_sec:.1f}s"
                                    ]
                                else:
                                    ax_exit, ax_diags = self._run_lean_in_slot(
                                        slot_dir,
                                        axiom_check_file,
                                        max(1.0, rem_timeout),
                                    )
                            finally:
                                try:
                                    axiom_check_file.unlink(missing_ok=True)
                                except OSError:
                                    pass
                            diagnostics = [*diagnostics, *ax_diags]
                            ax_combined = "\n".join(ax_diags)
                            if ax_exit == 127:
                                axioms_clean = False
                                verdict = "verifier_unavailable"
                                ok = False
                            elif ax_exit != 0 or _AXIOM_OUT_RE.search(ax_combined):
                                axioms_clean = False
                                verdict = "rejected"
                                ok = False
                            else:
                                ax_ok, ax_reasons = _evaluate_axiom_check_output(ax_diags, len(decl_names))
                                if ax_ok:
                                    axioms_clean = True
                                    verdict = "verified"
                                    ok = True
                                else:
                                    axioms_clean = False
                                    verdict = "rejected"
                                    ok = False
                                    diagnostics = [*diagnostics, *ax_reasons]

        elapsed = time.monotonic() - t0
        return {
            "ok": ok,
            "verdict": verdict,
            "axioms_clean": axioms_clean,
            "sha256": digest,
            "elapsed_sec": round(elapsed, 3),
            "diagnostics": diagnostics,
        }

    def handle_audit_tier15(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Deterministic Tier-1.5 static soundness and byte-cap audit on proof/statement text."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "audit-tier15 payload must be a dict.")

        proof_text = payload.get("proof_text")
        statement_text = payload.get("statement_text")
        if not isinstance(proof_text, str) and not isinstance(statement_text, str):
            raise ArmadaError(
                400,
                "invalid_audit_payload",
                "audit-tier15 requires proof_text and/or statement_text strings.",
            )

        kind = str(payload.get("kind") or "").strip().lower()
        is_non_proof = kind in _NON_PROOF_KINDS or (proof_text is None and isinstance(statement_text, str))
        default_cap = self.max_non_proof_bytes if is_non_proof else self.max_proof_bytes

        raw_max_bytes = payload.get("max_bytes")
        eff_cap = default_cap
        if raw_max_bytes is not None:
            if isinstance(raw_max_bytes, bool) or not isinstance(raw_max_bytes, int) or raw_max_bytes <= 0:
                raise ArmadaError(400, "invalid_max_bytes", "max_bytes must be a positive integer.")
            eff_cap = min(default_cap, raw_max_bytes)

        findings: list[str] = []
        reasons: list[str] = []
        seen: set[str] = set()

        def _add(code: str, reason: str) -> None:
            if code not in seen:
                seen.add(code)
                findings.append(code)
                reasons.append(reason)

        if isinstance(proof_text, str):
            proof_bytes = len(proof_text.encode("utf-8"))
            if proof_bytes > eff_cap:
                _add("byte_cap_exceeded", f"Proof size ({proof_bytes} bytes) exceeds cap ({eff_cap} bytes).")
            for label in scan_banned_lean_constructs(proof_text, allow_sorry=False):
                _add(label, f"Forbidden construct {label!r} found in proof_text.")
            primary_text = proof_text
            primary_bytes = proof_bytes
        else:
            primary_text = statement_text
            primary_bytes = len(statement_text.encode("utf-8"))

        if isinstance(statement_text, str):
            stmt_cap = min(self.max_non_proof_bytes, eff_cap) if proof_text is None else self.max_non_proof_bytes
            stmt_bytes = len(statement_text.encode("utf-8"))
            if stmt_bytes > stmt_cap:
                _add(
                    "byte_cap_exceeded",
                    f"Statement size ({stmt_bytes} bytes) exceeds cap ({stmt_cap} bytes).",
                )
            for label in scan_banned_lean_constructs(statement_text, allow_sorry=True):
                _add(label, f"Forbidden construct {label!r} found in statement_text.")
            cleaned_stmt = mask_lean_string_literals(strip_lean_comments(statement_text))
            cleaned_stmt = cleaned_stmt.replace("\r\n", "\n").replace("\r", "\n")
            if _has_sorry_in_non_theorem_decl(cleaned_stmt):
                _add("sorry", "Forbidden `sorry` found inside a non-theorem declaration in statement_text.")

        digest = hashlib.sha256(primary_text.encode("utf-8")).hexdigest()
        return {
            "ok": True,
            "clean": (len(findings) == 0),
            "findings": findings,
            "reasons": reasons,
            "bytes": primary_bytes,
            "max_bytes": eff_cap,
            "sha256": digest,
        }

    def handle_exec_search(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Delegate an auxiliary search runtime invocation to the configured `ExecGuard`."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "exec-search payload must be a dict.")
        if self.exec_guard is None:
            raise ArmadaError(403, "exec_search_disabled", "ExecGuard is not configured on this node.")
        executable = payload.get("executable")
        if executable is None:
            executable = payload.get("runtime", "")
        args = payload.get("args", ())
        files = payload.get("files")
        timeout_sec = payload.get("timeout_sec")
        stdin_text = payload.get("stdin_text")
        return self.exec_guard.run(
            executable,
            args,
            files=files,
            timeout_sec=timeout_sec,
            stdin_text=stdin_text,
        )

    def handle_lsp_query(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Delegate an LSP request (`hover`, `diagnostics`, `check`) to the configured `LeanLspPool`."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "lsp-query payload must be a dict.")
        if self.lsp_pool is None:
            raise ArmadaError(403, "lsp_disabled", "LeanLspPool is not configured on this node.")
        method = payload.get("method", "")
        params = payload.get("params")
        if params is None:
            params = {}
        timeout_raw = payload.get("timeout_sec", 30.0)
        if isinstance(timeout_raw, bool):
            raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_raw!r}.")
        try:
            timeout_sec = float(timeout_raw)
        except (TypeError, ValueError) as exc:
            raise ArmadaError(400, "invalid_timeout", f"Invalid timeout_sec {timeout_raw!r}.") from exc
        return self.lsp_pool.query(method, params, timeout_sec=timeout_sec)
