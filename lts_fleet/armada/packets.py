"""Deterministic KV-cache-friendly packet assembly for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib

from .contracts import PacketAssemblyResult


def _normalize_lf(text: str) -> str:
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n")


class PacketAssembler:
    """Splits static shared rules/patterns from per-worker dynamic context."""

    def assemble_packet(
        self,
        *,
        problem_id: str,
        worker_id: str,
        harness: str,
        static_rules_text: str,
        patterns_text: str,
        dynamic_context: str = "",
    ) -> PacketAssemblyResult:
        """Build a byte-stable LF-normalized prefix and a per-assignment dynamic suffix.

        `prefix_text` contains only normalized static rules and patterns — never timestamps,
        `worker_id`, `problem_id`, or `harness` — so sibling calls share an identical
        `prefix_sha256` for KV-cache reuse.
        """
        rules = _normalize_lf(static_rules_text).strip()
        patterns = _normalize_lf(patterns_text).strip()

        prefix_sections: list[str] = []
        if rules:
            prefix_sections.append(f"## Static Rules\n\n{rules}")
        if patterns:
            prefix_sections.append(f"## Proof Patterns\n\n{patterns}")
        prefix_text = "\n\n".join(prefix_sections)
        if prefix_text:
            prefix_text += "\n"
        prefix_sha256 = hashlib.sha256(prefix_text.encode("utf-8")).hexdigest()

        pid = _normalize_lf(problem_id).strip()
        wid = _normalize_lf(worker_id).strip()
        h = _normalize_lf(harness).strip()
        dyn = _normalize_lf(dynamic_context).strip()

        suffix_lines = [
            "## Assignment Context",
            "",
            f"- problem_id: {pid}",
            f"- worker_id: {wid}",
            f"- harness: {h}",
        ]
        if dyn:
            suffix_lines.extend(["", dyn])
        suffix_text = "\n".join(suffix_lines) + "\n"

        return PacketAssemblyResult(
            prefix_text=prefix_text,
            prefix_sha256=prefix_sha256,
            suffix_text=suffix_text,
        )
