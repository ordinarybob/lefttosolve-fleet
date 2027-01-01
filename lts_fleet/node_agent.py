"""Armada compute node agent runtime (stage, fast check, full verify, Tier-1.5 audit, exec-search, LSP).

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from .armada.contracts import ArmadaError, normalize_capabilities, validate_node_id, validate_sha256
from .config import (
    DEFAULT_MAX_NON_PROOF_BYTES,
    DEFAULT_MAX_PROOF_BYTES,
    build_clean_subprocess_env,
    redact_text_secrets,
    validate_problem_id,
    which_no_cwd,
)
from .exec_guard import ExecGuard, validate_relative_workspace_files, write_validated_files
from .lean_syntax import mask_lean_string_literals, scan_banned_lean_constructs, strip_lean_comments
from .lsp_pool import LeanLspPool
from .resources import run_managed_subprocess
from .tmpfs_slots import TmpfsSlotAllocator

_MAX_STAGE_FILES_BYTES: int = 16 * 1024 * 1024
_MAX_WARM_ROOTS: int = 512
_MAX_LEAN_OUTPUT_BYTES: int = 2 * 1024 * 1024
_NON_PROOF_KINDS: frozenset[str] = frozenset({"statement", "reduction", "non_proof", "non-proof"})
_ALLOWED_STD_AXIOMS: frozenset[str] = frozenset({"propext", "Classical.choice", "Quot.sound"})
_TIMEOUT_MIN_SEC: float = 1.0
_TIMEOUT_MAX_SEC: float = 3600.0

_DECL_MOD_ALT = (
    r"@\[[^\]]*\][ \t]*"
    r"|set_option[ \t]+[A-Za-z_][A-Za-z0-9_.']*[ \t]+(?:\"[^\"]*\"|\S+)[ \t]+in[ \t]+"
    r"|(?:open|variable|universe|include)[ \t]+[^\n;]*?[ \t]+in[ \t]+"
    r"|(?:local|scoped|private|protected|public|meta|noncomputable|unsafe|partial)[ \t]+"
)
_LEAN_IDENT_PART = r"(?:«[^«»\r\n]+»|[A-Za-z_][A-Za-z0-9_']*)"
_LEAN_QUAL_IDENT = rf"{_LEAN_IDENT_PART}(?:\.{_LEAN_IDENT_PART})*"

_TOP_DECL_START_RE = re.compile(
    rf"(?m)(?:^|;)[ \t]*(?:{_DECL_MOD_ALT})*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|class|inductive|instance|example|axiom|"
    r"namespace|section|end)\b"
)
_DECL_NAME_RE = re.compile(
    rf"(?m)(?:^|;)[ \t]*(?P<mods>(?:{_DECL_MOD_ALT})*)"
    r"(?P<kw>namespace|section|end|theorem|lemma|def|abbrev|structure|class|inductive|instance|example|axiom)"
    rf"(?:[ \t]+(?P<name>{_LEAN_QUAL_IDENT}))?"
)
_EXIT_CMD_RE = re.compile(r"(?m)(?:^|;)[ \t]*#exit\b")
_PRINT_AXIOMS_CMD_RE = re.compile(r"(?m)(?:^|;)[ \t]*#print[ \t]+axioms\b")
_NON_THEOREM_SORRY_KWS: frozenset[str] = frozenset(
    {"def", "abbrev", "instance", "structure", "class", "inductive"}
)
_SORRY_WORD_RE = re.compile(r"(?<![A-Za-z0-9_])sorry(?![A-Za-z0-9_'])")
_AXIOM_OUT_RE = re.compile(r"(?<![A-Za-z0-9_])(?:sorryAx|Lean\.ofReduceBool|Lean\.ofReduceNat|Lean\.trustCompiler)(?![A-Za-z0-9_'])")
_PRINT_AXIOMS_NONE_RE = re.compile(r"^'([^']+)'\s+does not depend on any axioms\s*$")
_PRINT_AXIOMS_DEP_RE = re.compile(r"^'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]\s*$")


def _split_lean_ident(name: str) -> list[str]:
    """Split a Lean qualified identifier on `.` outside guillemets `«...»`."""
    parts: list[str] = []
    buf: list[str] = []
    in_guill = False
    for ch in name:
        if ch == "«":
            in_guill = True
            buf.append(ch)
        elif ch == "»":
            in_guill = False
            buf.append(ch)
        elif ch == "." and not in_guill:
            part = "".join(buf)
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf)
    if tail:
        parts.append(tail)
    return parts


def _strip_guillemets(ident: str) -> str:
    return ".".join(
        p[1:-1] if (len(p) >= 2 and p[0] == "«" and p[-1] == "»") else p
        for p in _split_lean_ident(ident)
    )


def _compute_artifact_digest(
    proof_text: str | None,
    validated_files: Sequence[tuple[PurePosixPath, bytes]],
    target: Path | None,
) -> str:
    """Compute a deterministic SHA-256 over proof_text and/or all submitted files."""
    if isinstance(proof_text, str) and not validated_files:
        return hashlib.sha256(proof_text.encode("utf-8")).hexdigest()
    if validated_files and not isinstance(proof_text, str):
        if len(validated_files) == 1:
            return hashlib.sha256(validated_files[0][1]).hexdigest()
        manifest = [
            [rel.as_posix(), hashlib.sha256(data).hexdigest()]
            for rel, data in sorted(validated_files, key=lambda item: item[0].as_posix())
        ]
        return hashlib.sha256(
            json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    if isinstance(proof_text, str) and validated_files:
        manifest = [["<proof_text>", hashlib.sha256(proof_text.encode("utf-8")).hexdigest()]]
        for rel, data in sorted(validated_files, key=lambda item: item[0].as_posix()):
            manifest.append([rel.as_posix(), hashlib.sha256(data).hexdigest()])
        return hashlib.sha256(
            json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
    if target is not None and target.is_file():
        return hashlib.sha256(target.read_bytes()).hexdigest()
    return ""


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


def _extract_lean_decl_names(source_text: str) -> tuple[list[tuple[str, str, bool]], list[tuple[str, str]], list[str]]:
    """Return `(decls, anon_rewrites, unclosed_scopes)` for Lean declarations.

    Each `decls` entry is `(qualified_name, short_name, is_private)`.
    Unnamed `instance` and `example` declarations are returned in `anon_rewrites`
    so the single-pass axiom check copy can attach synthetic names for inspection.
    """
    cleaned = mask_lean_string_literals(strip_lean_comments(source_text)).replace("\r\n", "\n").replace("\r", "\n")
    scopes: list[tuple[str, list[str]]] = []
    decls: list[tuple[str, str, bool]] = []
    seen: set[str] = set()
    anon_decls: list[tuple[str, str]] = []
    anon_idx = 0

    for match in _DECL_NAME_RE.finditer(cleaned):
        kw = match.group("kw")
        name = match.group("name") or ""
        if kw == "namespace":
            parts = _split_lean_ident(name)
            scopes.append(("namespace", parts))
            continue
        if kw == "section":
            scopes.append(("section", _split_lean_ident(name) if name else []))
            continue
        if kw == "end":
            if not scopes:
                continue
            if name:
                target_parts = _split_lean_ident(name)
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
        ns_parts: list[str] = []
        for kind, sp in scopes:
            if kind == "namespace":
                ns_parts.extend(sp)
        if kw == "example" or (kw == "instance" and (not name or name == ":")):
            anon_idx += 1
            synth = f"__lts_anon_{kw}_{anon_idx}"
            full_synth = ".".join([*ns_parts, synth]) if ns_parts else synth
            anon_decls.append((kw, full_synth))
            if full_synth not in seen:
                seen.add(full_synth)
                decls.append((full_synth, synth, False))
            continue
        if not name:
            continue
        full_name = ".".join([*ns_parts, name]) if ns_parts else name
        is_private = bool(re.search(r"\bprivate\b", match.group("mods") or ""))
        if full_name not in seen:
            seen.add(full_name)
            decls.append((full_name, name, is_private))

    unclosed_closes: list[str] = []
    for _kind, sp in reversed(scopes):
        if sp:
            unclosed_closes.append(f"end {'.'.join(sp)}")
        else:
            unclosed_closes.append("end")
    return decls, anon_decls, unclosed_closes


def _prepare_single_pass_axiom_source(
    target_text: str,
    decl_names: Sequence[tuple[str, str, bool]],
    unclosed_closes: Sequence[str],
) -> str:
    """Append scope closures and `#print axioms` commands for one-pass elaboration."""
    parts = [target_text]
    if unclosed_closes:
        parts.append("\n".join(unclosed_closes))
    print_lines = [
        f"#print axioms {full_name if is_priv else f'_root_.{full_name}'}"
        for full_name, _short, is_priv in decl_names
    ]
    parts.append("\n".join(print_lines))
    return "\n\n".join(parts) + "\n"


def _evaluate_axiom_check_output(
    lines: Sequence[str],
    expected_decls: Sequence[tuple[str, str, bool]],
) -> tuple[bool, list[str]]:
    """Validate `#print axioms` output strictly by exact declaration name (fail closed)."""
    if not expected_decls:
        return False, ["no declared constants found for #print axioms check"]
    expected_keys = {_strip_guillemets(full_name) for full_name, _short, _priv in expected_decls}
    matched_keys: set[str] = set()
    bad_axioms: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        m_none = _PRINT_AXIOMS_NONE_RE.match(line)
        if m_none is not None:
            reported = _strip_guillemets(m_none.group(1))
            if reported in expected_keys:
                matched_keys.add(reported)
            continue
        m_dep = _PRINT_AXIOMS_DEP_RE.match(line)
        if m_dep is not None:
            reported = _strip_guillemets(m_dep.group(1))
            if reported in expected_keys:
                matched_keys.add(reported)
            raw_list = m_dep.group(2).strip()
            if raw_list:
                for item in raw_list.split(","):
                    ax = item.strip()
                    if ax and ax not in _ALLOWED_STD_AXIOMS:
                        bad_axioms.append(ax)
    if bad_axioms:
        unique_bad = list(dict.fromkeys(bad_axioms))
        return False, [f"disallowed axioms detected: {', '.join(unique_bad)}"]
    missing = sorted(expected_keys - matched_keys)
    if missing:
        return False, [
            f"incomplete #print axioms output (missing: {', '.join(missing)})"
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
        rss_cap_mb: int = 0,
        fc_dir: Path | str | None = None,
        subprocess_runner: Callable[..., Any] | None = None,
        statement_verifier: Callable[[Path, dict[str, Any]], tuple[bool, list[str]]] | None = None,
        allow_unsandboxed_lean: bool = False,
        max_warm_roots: int = _MAX_WARM_ROOTS,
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
        self.rss_cap_mb = max(0, int(rss_cap_mb)) if rss_cap_mb else self.lean_memory_mb
        self.fc_dir = Path(fc_dir) if fc_dir is not None else None
        self._subprocess_runner = subprocess_runner
        self._statement_verifier = statement_verifier
        self.allow_unsandboxed_lean = bool(allow_unsandboxed_lean)
        self.max_warm_roots = max(1, int(max_warm_roots))
        self._lock = threading.Lock()
        self.warm_roots: OrderedDict[str, None] = OrderedDict()
        for raw_r in warm_roots:
            rs = str(raw_r).strip()
            if rs:
                self.warm_roots[rs] = None
                self.warm_roots.move_to_end(rs)
                while len(self.warm_roots) > self.max_warm_roots:
                    self.warm_roots.popitem(last=False)

        if capabilities is None:
            caps = ["stage", "check_fast", "verify_full", "audit_tier15"]
            if self.exec_guard is not None and self.exec_guard.is_enabled:
                caps.append("exec_search")
            if self.lsp_pool is not None and self.lsp_pool.pool_size > 0:
                caps.append("lsp_query")
            self.capabilities: list[str] = caps
        else:
            self.capabilities = normalize_capabilities(capabilities)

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
            self.warm_roots[root_id] = None
            self.warm_roots.move_to_end(root_id)
            while len(self.warm_roots) > self.max_warm_roots:
                self.warm_roots.popitem(last=False)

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
        use_cwd = slot_dir
        if self.fc_dir is not None and self.fc_dir.is_dir():
            lake_bin = which_no_cwd("lake", path=env.get("PATH"))
            if lake_bin is not None:
                cmd = [
                    lake_bin,
                    "env",
                    "lean",
                    "-j",
                    str(self.lean_threads),
                    "-M",
                    str(self.lean_memory_mb),
                    str(target_file),
                ]
                use_cwd = self.fc_dir
            else:
                lean_bin = which_no_cwd("lean", path=env.get("PATH"))
                if lean_bin is None:
                    return 127, ["lean executable not found on PATH"]
                cmd = [lean_bin, "-j", str(self.lean_threads), "-M", str(self.lean_memory_mb), str(target_file)]
        else:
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
        sub_fn = self._subprocess_runner if self._subprocess_runner is not None else run_managed_subprocess
        try:
            res = sub_fn(
                cmd,
                cwd=use_cwd,
                env=env,
                timeout=timeout_sec,
                rss_cap_mb=self.rss_cap_mb,
                max_output_bytes=_MAX_LEAN_OUTPUT_BYTES,
            )
        except TypeError:
            # Backward compatibility for minimal injected test runners.
            res = sub_fn(cmd, cwd=use_cwd, env=env, timeout=timeout_sec)
        except OSError as exc:
            return 127, [redact_text_secrets(f"failed to execute lean: {exc}")]
        if res.timed_out:
            return 124, [f"lean execution timed out after {timeout_sec:.1f}s"]
        diag_text = "\n".join(part for part in (res.stderr or "", res.stdout or "") if part)
        clean_diag = redact_text_secrets(diag_text)
        return int(res.returncode), _extract_runner_diagnostics(clean_diag)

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
            if rel.lower().endswith(".lean"):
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
        validated_files = validate_relative_workspace_files(
            payload.get("files"),
            max_total_bytes=_MAX_STAGE_FILES_BYTES,
        )
        proof_text = payload.get("proof_text")
        if isinstance(proof_text, str) and len(proof_text.encode("utf-8")) > self.max_proof_bytes:
            return {
                "ok": False,
                "exit_code": 2,
                "elapsed_sec": 0.0,
                "tmpfs_used": False,
                "diagnostics": ["proof_text: byte_cap_exceeded"],
            }
        if runner is None and not self.allow_unsandboxed_lean:
            banned: list[str] = []
            if isinstance(proof_text, str):
                banned.extend(scan_banned_lean_constructs(proof_text, allow_sorry=True))
            for rel, data in validated_files:
                if not rel.as_posix().lower().endswith(".lean"):
                    continue
                if len(data) > self.max_proof_bytes:
                    return {
                        "ok": False,
                        "exit_code": 2,
                        "elapsed_sec": 0.0,
                        "tmpfs_used": False,
                        "diagnostics": [f"{rel.as_posix()}: byte_cap_exceeded"],
                    }
                f_text = data.decode("utf-8", errors="replace")
                for label in scan_banned_lean_constructs(f_text, allow_sorry=True):
                    banned.append(f"{rel.as_posix()}: {label}")
            if banned:
                return {
                    "ok": False,
                    "exit_code": 2,
                    "elapsed_sec": 0.0,
                    "tmpfs_used": False,
                    "diagnostics": [
                        f"unsafe Lean construct rejected for check-fast: {item}"
                        for item in list(dict.fromkeys(banned))
                    ],
                }
        t0 = time.monotonic()
        with self.tmpfs.acquire_slot() as slot_dir:
            tmpfs_used = self.tmpfs.is_tmpfs_path(slot_dir)
            target = self._materialize_proof_target(slot_dir, payload, validated=validated_files)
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
            "diagnostics": [redact_text_secrets(d) for d in diagnostics],
        }

    def handle_verify_full(
        self,
        payload: dict[str, Any],
        *,
        runner: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """Run single-pass full verification with SHA-256 integrity, Tier-1.5 audit, and axiom check."""
        if not isinstance(payload, dict):
            raise ArmadaError(400, "invalid_payload", "verify-full payload must be a dict.")
        timeout_sec = _validate_timeout_sec(payload.get("timeout_sec"), default=600.0)

        proof_text = payload.get("proof_text")
        expected_sha = payload.get("sha256")
        norm_expected = ""
        if isinstance(expected_sha, str) and expected_sha.strip():
            try:
                norm_expected = validate_sha256(expected_sha)
            except ValueError as exc:
                raise ArmadaError(400, "invalid_sha256", str(exc)) from exc

        validated_files = validate_relative_workspace_files(
            payload.get("files"),
            max_total_bytes=_MAX_STAGE_FILES_BYTES,
        )

        # Always compute digest from actual submitted content and verify against expected sha256.
        digest = _compute_artifact_digest(proof_text if isinstance(proof_text, str) else None, validated_files, None)
        if norm_expected and norm_expected != digest:
            raise ArmadaError(
                400,
                "sha256_mismatch",
                f"Submitted artifact sha256 ({digest}) does not match expected ({norm_expected}).",
            )

        t0 = time.monotonic()
        deadline = t0 + timeout_sec
        with self.tmpfs.acquire_slot() as slot_dir:
            target = self._materialize_proof_target(slot_dir, payload, validated=validated_files)
            if not digest and target is not None and target.is_file():
                digest = hashlib.sha256(target.read_bytes()).hexdigest()
                if norm_expected and norm_expected != digest:
                    raise ArmadaError(
                        400,
                        "sha256_mismatch",
                        f"Submitted artifact sha256 ({digest}) does not match expected ({norm_expected}).",
                    )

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
                    if not rel.as_posix().lower().endswith(".lean"):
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
                    if self._statement_verifier is not None:
                        stmt_ok, stmt_diags = self._statement_verifier(target, payload)
                        if not stmt_ok:
                            elapsed = time.monotonic() - t0
                            return {
                                "ok": False,
                                "verdict": "statement_mismatch",
                                "axioms_clean": False,
                                "sha256": digest,
                                "elapsed_sec": round(elapsed, 3),
                                "diagnostics": [redact_text_secrets(d) for d in stmt_diags],
                            }
                    target_text = target.read_text(encoding="utf-8", errors="replace")
                    cleaned_target = mask_lean_string_literals(strip_lean_comments(target_text)).replace("\r\n", "\n").replace("\r", "\n")
                    if _EXIT_CMD_RE.search(cleaned_target):
                        elapsed = time.monotonic() - t0
                        return {
                            "ok": False,
                            "verdict": "audit_failed",
                            "axioms_clean": False,
                            "sha256": digest,
                            "elapsed_sec": round(elapsed, 3),
                            "diagnostics": ["#exit is not permitted in verified proofs"],
                        }
                    if _PRINT_AXIOMS_CMD_RE.search(cleaned_target):
                        elapsed = time.monotonic() - t0
                        return {
                            "ok": False,
                            "verdict": "audit_failed",
                            "axioms_clean": False,
                            "sha256": digest,
                            "elapsed_sec": round(elapsed, 3),
                            "diagnostics": ["#print axioms is not permitted in submitted proof text"],
                        }

                    decl_names, anon_decls, unclosed_closes = _extract_lean_decl_names(target_text)
                    if not decl_names:
                        exit_code = 1
                        axioms_clean = False
                        verdict = "rejected"
                        ok = False
                        diagnostics = ["no declared constants found for #print axioms check"]
                    elif anon_decls:
                        exit_code = 1
                        axioms_clean = False
                        verdict = "rejected"
                        ok = False
                        diagnostics = [
                            "anonymous `instance` and `example` declarations must be named for axiom auditing"
                        ]
                    else:
                        # Single-pass elaboration with appended scope closures and #print axioms.
                        axiom_check_file = slot_dir / f".__lts_axioms_{target.stem}.lean"
                        axiom_check_file.write_text(
                            _prepare_single_pass_axiom_source(target_text, decl_names, unclosed_closes),
                            encoding="utf-8",
                        )
                        try:
                            rem_timeout = deadline - time.monotonic()
                            if rem_timeout <= 0.0:
                                exit_code, diagnostics = 124, [
                                    f"lean verify timed out after {timeout_sec:.1f}s"
                                ]
                            else:
                                exit_code, diagnostics = self._run_lean_in_slot(
                                    slot_dir,
                                    axiom_check_file,
                                    rem_timeout,
                                )
                        finally:
                            try:
                                axiom_check_file.unlink(missing_ok=True)
                            except OSError:
                                pass
                        combined_out = "\n".join(diagnostics)
                        if exit_code == 127:
                            axioms_clean = False
                            verdict = "verifier_unavailable"
                            ok = False
                        elif exit_code != 0 or _AXIOM_OUT_RE.search(combined_out):
                            axioms_clean = False
                            verdict = "rejected"
                            ok = False
                        else:
                            ax_ok, ax_reasons = _evaluate_axiom_check_output(diagnostics, decl_names)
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
            "diagnostics": [redact_text_secrets(d) for d in diagnostics],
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
        timeout_sec = _validate_timeout_sec(payload.get("timeout_sec"), default=30.0)
        return self.lsp_pool.query(method, params, timeout_sec=timeout_sec)
