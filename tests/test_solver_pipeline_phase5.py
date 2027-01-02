"""Offline behavioral test suite for solver pipeline hardening and concurrency contracts."""
from __future__ import annotations

import contextlib
import email.utils
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import lts_fleet
from lts_fleet import auditor, claims, discover, events, http_util, inliner, lean_ops, lean_syntax, overseer, rescue, submitter
from lts_fleet.backend import CompileResult, VerifyResult
from lts_fleet.backends import _extract_fc_imports
from lts_fleet.backends import ssh_offload
from lts_fleet.claims import (
    RC_ALREADY_CLAIMED,
    RC_MAX_CLAIMS,
    RC_OK,
    RC_PARALLEL_SIBLING,
    RC_TIER3_BLOCKED,
    add_fleet_skip,
    add_raced_cache,
    check_live_race_status,
    check_local_upstream_merged,
    check_remote_taken,
    claim_problem,
    compact_raced_cache,
    expand_with_twins,
    find_fleet_skip,
    find_raced_cache,
    get_active_cooldowns,
    list_active_locks,
    load_raced_index,
    load_skip_index,
    pause_reason,
    prune_stale,
    release_problem,
    set_worker_cooldown,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig, reject_json_constant, validate_problem_id
from lts_fleet.events import _parse_ts_epoch, read_bus_events, read_events
from lts_fleet.harnesses import registry as harness_registry
from lts_fleet.mcp_server import FleetMcpDispatcher, _resolve_workspace_path
from lts_fleet.rescue import (
    analyze_partial_lean,
    claim_rescue_bundle,
    create_rescue_bundle,
    get_rescue_bundle,
    list_rescue_bundles,
    prune_stale_rescues,
    resolve_rescue_bundle,
)

_ENV_KEYS_TO_ISOLATE = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
    "GH_TOKEN",
    "GITHUB_TOKEN",
)


def _strict_loads(text: str) -> object:
    return json.loads(text, parse_constant=reject_json_constant)


def _make_stub_backend(name: str = "stub-backend") -> mock.Mock:
    stub = mock.Mock()
    stub.name = name
    stub.compile.return_value = CompileResult(0, 0.01, 0.0, "ok", [], name)
    stub.verify.return_value = VerifyResult(0, 0.01, 0.0, "ok", name)
    stub.resource_status.return_value = {"compile_slots_active": 0, "compile_slots_max": 2}
    return stub


def _load_embedded_ssh_driver_imports() -> object:
    """Compile only the lexical helpers from the embedded remote SSH driver without running main."""
    src = ssh_offload._REMOTE_SSH_DRIVER
    marker = "def is_tree_fresh("
    idx = src.find(marker)
    if idx == -1:
        raise AssertionError("Embedded remote SSH driver missing is_tree_fresh marker")
    ns: dict[str, object] = {"__name__": "remote_driver_lex_test"}
    exec(compile(src[:idx], "<remote_ssh_driver_lex>", "exec"), ns)
    return ns["extract_fc_imports"]


class _FleetTestBase(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS_TO_ISOLATE}
        env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name)
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "default",
                        "workers": 4,
                        "worker_names": ["a", "b", "c", "d"],
                    }
                ],
                "submission": {"submitters": 1},
                "aggressiveness": "balanced",
            },
            self.cfg_path,
        )
        self.cfg.save()
        self.cfg.paths.ensure_runtime_dirs()
        self.oma_root = self.cfg.paths.oma_root
        for sub in ("proofs", "reductions", "statements", "data", "content/proposals", "content/physics/problems", "tools"):
            (self.oma_root / sub).mkdir(parents=True, exist_ok=True)
        for w in ("a", "b", "c", "d"):
            for sub in ("proofs", "reductions", "statements", ".oma/leases"):
                (self.cfg.paths.worker_oma(w) / sub).mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_fc(w).mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_scratch(w).mkdir(parents=True, exist_ok=True)
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        for sub in ("proofs", "reductions", "statements", ".oma/batch", ".oma/leases", "tools"):
            (sub_oma / sub).mkdir(parents=True, exist_ok=True)
        self.cfg.paths.submitter_fc("submitter").mkdir(parents=True, exist_ok=True)


class LeanSyntaxTests(unittest.TestCase):
    def test_interpolated_raw_char_and_nested_comments(self) -> None:
        # Interpolated strings keep { ... } code unmasked and preserve quote parity
        for prefix in ("s!", "m!", "f!", "!"):
            src = f'def x : String := {prefix}"{{(by sorry : String)}}"'
            masked = lean_syntax.mask_lean_string_literals(src)
            self.assertIn("sorry", masked)
            self.assertIn("sorry", lean_syntax.scan_banned_lean_constructs(src))

        nested = 'def y : String := s!"{"a"} {sorry} {"b"}"'
        self.assertIn("sorry", lean_syntax.scan_banned_lean_constructs(nested))

        double_interp = 'def z : String := s!"outer {s!"inner {admit}"} tail"'
        self.assertIn("admit", lean_syntax.scan_banned_lean_constructs(double_interp))

        # Raw strings mask body quotes and keywords without corrupting following code
        raw_src = 'def s := r#"x " sorry import Fake.Mod y"#\ntheorem ok : True := by sorryAx\n'
        raw_masked = lean_syntax.mask_lean_string_literals(raw_src)
        self.assertNotIn("import Fake.Mod", raw_masked)
        self.assertIn("sorryAx", raw_masked)
        self.assertEqual(lean_syntax.extract_lean_imports(raw_src), [])
        self.assertEqual(lean_syntax.scan_banned_lean_constructs(raw_src), ["sorryAx"])

        raw_multi = 'def s := r##"quote "# still raw"##\nimport FormalConjectures.MultiHash\n'
        self.assertEqual(lean_syntax.extract_lean_imports(raw_multi), ["FormalConjectures.MultiHash"])

        # Char literals including quotes and hex/unicode escapes do not open strings
        char_src = (
            "def c1 : Char := '\"'\n"
            "def c2 : Char := '\\x22'\n"
            "def c3 : Char := '\\u{22}'\n"
            "def c4 : Char := '\\u0022'\n"
            "def x' : Nat := 1\n"
            "import FormalConjectures.AfterChars\n"
        )
        self.assertEqual(lean_syntax.extract_lean_imports(char_src), ["FormalConjectures.AfterChars"])

        # Nested block comments and CR/LF line comments are stripped while preserving real lines
        comment_src = (
            "/- outer /- nested import Ignored.One -/ still outer import Ignored.Two -/\n"
            "-- line comment import Ignored.Three\r"
            "import FormalConjectures.Kept\n"
        )
        stripped = lean_syntax.strip_lean_comments(comment_src)
        self.assertNotIn("Ignored.", stripped)
        self.assertIn("import FormalConjectures.Kept", stripped)
        self.assertEqual(lean_syntax.extract_lean_imports(comment_src), ["FormalConjectures.Kept"])

    def test_extract_lean_imports_modifiers_multiline_and_guillemets(self) -> None:
        src = (
            "public import all Mathlib.Data.Nat.Basic\n"
            "meta import Lean.Meta\n"
            "private import OMAReductions.«R_erdos_1_R1»\n"
            "  import\n"
            "    FormalConjectures.Multiline\n"
            "def s := \"import Fake.Quoted\"\n"
            "/- import Fake.Commented -/\n"
        )
        mods = lean_syntax.extract_lean_imports(src)
        self.assertIn("Mathlib.Data.Nat.Basic", mods)
        self.assertIn("Lean.Meta", mods)
        self.assertIn("OMAReductions.«R_erdos_1_R1»", mods)
        self.assertIn("FormalConjectures.Multiline", mods)
        self.assertNotIn("Fake.Quoted", mods)
        self.assertNotIn("Fake.Commented", mods)

    def test_scan_banned_lean_constructs_and_allow_sorry(self) -> None:
        bypass_src = (
            "import Lean\n"
            "unsafe def u : Nat := 0\n"
            "partial def p : Nat := p\n"
            "opaque o : Nat\n"
            "@[implemented_by u] def f : Nat := 0\n"
            "@[extern \"c_fn\"] def g : Nat := 0\n"
            "def b1 := Lean.ofReduceBool\n"
            "def b2 := Lean.ofReduceNat\n"
            "set_option compiler.trustCompiler true\n"
            "macro \"m\" : term => `(0)\n"
            "macro_rules | `(m) => `(1)\n"
            "elab \"e\" : term => do pure (Lean.mkNatLit 0)\n"
            "elab_rules : term | `(e) => do pure (Lean.mkNatLit 1)\n"
            "syntax \"syn\" : term\n"
            "run_cmd pure ()\n"
            "initialize x : IO.Ref Nat ← IO.mkRef 0\n"
            "builtin_initialize y : IO.Ref Nat ← IO.mkRef 0\n"
            "theorem t1 : True := sorryAx _ _\n"
            "theorem t2 : True := by admit\n"
            "axiom ax : False\n"
            "theorem t3 : 1 = 1 := by native_decide\n"
            "theorem t4 : True := by sorry\n"
        )
        found = set(lean_syntax.scan_banned_lean_constructs(bypass_src))
        expected = {
            "import Lean",
            "unsafe",
            "partial",
            "opaque",
            "implemented_by",
            "extern",
            "ofReduceBool",
            "ofReduceNat",
            "trustCompiler",
            "macro",
            "macro_rules",
            "elab",
            "elab_rules",
            "syntax",
            "run_cmd",
            "initialize",
            "builtin_initialize",
            "sorryAx",
            "admit",
            "axiom",
            "native_decide",
            "sorry",
        }
        self.assertTrue(expected.issubset(found), f"missing labels: {sorted(expected - found)}")

        # allow_sorry=True removes only "sorry", never other soundness or kernel bypasses
        found_allow = set(lean_syntax.scan_banned_lean_constructs(bypass_src, allow_sorry=True))
        self.assertNotIn("sorry", found_allow)
        self.assertTrue((expected - {"sorry"}).issubset(found_allow))

        # Plain string literal contents are masked and do not false-positive
        clean_src = 'def doc : String := "ofReduceBool unsafe macro sorryAx"\ntheorem ok : 1 = 1 := rfl\n'
        self.assertEqual(lean_syntax.scan_banned_lean_constructs(clean_src), [])


class InlinerAndAuditorTests(_FleetTestBase):
    def test_validate_lean_fragment_interpolated_namespaces_and_bypasses(self) -> None:
        self.assertTrue(inliner.validate_lean_fragment("h.lean", 'def x : String := s!"{(by sorry : String)}"'))
        self.assertTrue(inliner.validate_lean_fragment("h.lean", 'def x : String := s!"{"a"} {sorry} {"b"}"'))
        self.assertTrue(inliner.validate_lean_fragment("h.lean", "end Internal_H1 def leaked := 1; namespace Internal_H1"))
        self.assertTrue(inliner.validate_lean_fragment("h.lean", "namespace\n  OMAStatements\nend OMAStatements"))
        self.assertTrue(
            inliner.validate_lean_fragment(
                "h.lean",
                "namespace OMA\nnamespace S_1\ntheorem main : Prop := True\nend S_1\nend OMA",
            )
        )
        self.assertTrue(
            inliner.validate_lean_fragment(
                "h.lean",
                "namespace OMA\nnamespace R_1\ntheorem h : True := trivial\nend R_1\nend OMA",
                is_helper=True,
            )
        )
        self.assertTrue(inliner.validate_lean_fragment("h.lean", "def x := «_root_».Nat"))

        for snippet in (
            "def x := Lean.ofReduceBool",
            "def x := Lean.ofReduceNat",
            "unsafe def u : Nat := 0",
            "partial def p : Nat := p",
            "@[implemented_by u] def f : Nat := 0",
            'macro "m" : term => `(0)',
            'elab "e" : term => do pure (Lean.mkNatLit 0)',
            "import Lean",
        ):
            violations = inliner.validate_lean_fragment("h.lean", snippet)
            self.assertTrue(violations, f"expected violation for {snippet!r}")

    def test_is_internal_inlined_import_guillemets_and_boundaries(self) -> None:
        self.assertTrue(inliner._is_internal_inlined_import("import OMAReductions.«R_erdos_1_R1»", "erdos-1", "erdos-1.R1"))
        self.assertFalse(inliner._is_internal_inlined_import("import OMAReductions.R_opg_1_ext", "opg-1", "opg-1.R1"))
        self.assertFalse(inliner._is_internal_inlined_import("import OMAReductions.R_foo_bar_R1", "foo", "foo.R1"))

    def test_inline_root_proof_max_bytes_preread_and_single_strip(self) -> None:
        work = self.ws / "inline_work"
        work.mkdir(parents=True, exist_ok=True)
        oversized = work / "huge.lean"
        oversized.write_bytes(b"a" * (inliner.HARD_MAX_FRAGMENT_BYTES + 4096))
        helper_ok = work / "h1.lean"
        helper_ok.write_text("theorem h1 : True := trivial\n", encoding="utf-8")

        real_read_bytes = Path.read_bytes
        read_calls: list[Path] = []

        def _spy_read(p: Path) -> bytes:
            read_calls.append(p)
            return real_read_bytes(p)

        with mock.patch.object(Path, "read_bytes", _spy_read):
            res = inliner.inline_root_proof("p1", oversized, [helper_ok], max_bytes=65536)
        self.assertFalse(res.get("ok", True))
        self.assertEqual(res.get("fallback"), "atomic_bundle")
        self.assertNotIn(oversized, read_calls)

        # Single comment-strip pass per file (1 root + 3 helpers = 4 calls)
        root_f = work / "root.lean"
        root_f.write_text(
            "import Mathlib\n"
            "def H1 : Prop := True\n"
            "def H2 : Prop := True\n"
            "def H3 : Prop := True\n"
            "theorem reduce (h1 : H1) (h2 : H2) (h3 : H3) : True := trivial\n",
            encoding="utf-8",
        )
        helpers = []
        for idx in (1, 2, 3):
            hp = work / f"helper_{idx}.lean"
            hp.write_text(f"theorem helper_{idx} : True := trivial\n", encoding="utf-8")
            helpers.append(hp)

        strip_calls = 0
        orig_strip = inliner.strip_and_mask_lean_text

        def _count_strip(text: str) -> str:
            nonlocal strip_calls
            strip_calls += 1
            return orig_strip(text)

        with mock.patch.object(inliner, "strip_and_mask_lean_text", side_effect=_count_strip):
            out_ok = inliner.inline_root_proof("p1", root_f, helpers)
        self.assertTrue(out_ok.get("ok"), out_ok)
        self.assertEqual(strip_calls, 4)

    def test_auditor_raw_strings_have_abbrev_instance_and_metadata_cli(self) -> None:
        r_raw = auditor.audit_statement_text("p1", 'def s := r#"x " y"#\ntheorem bad : True := by sorryAx\n')
        self.assertEqual(r_raw.get("severity"), "block", r_raw)
        self.assertFalse(r_raw.get("ok"), r_raw)

        r_have = auditor.audit_statement_text("p1", "have _ : Nat := 0; theorem main : True := by trivial\n")
        self.assertEqual(r_have.get("severity"), "block", r_have)

        r_abbrev = auditor.audit_statement_text("p1", "abbrev p : Prop := True\ntheorem main : p := trivial\n")
        self.assertEqual(r_abbrev.get("severity"), "block", r_abbrev)

        r_inst = auditor.audit_statement_text("p1", "instance : Inhabited Nat := sorry\n")
        self.assertEqual(r_inst.get("severity"), "block", r_inst)

        r_clean = auditor.audit_statement_text("p1", 'def s := "sorryAx"\ntheorem real : 1 = 1 := rfl\n')
        self.assertNotEqual(r_clean.get("severity"), "block", r_clean)

        # Metadata hard block on non-catalog community statement via CLI
        meta_path = self.oma_root / "content" / "proposals" / "mo-999.json"
        meta_path.write_text(json.dumps({"tags": ["reference-request"]}), encoding="utf-8")
        stmt_path = self.oma_root / "statements" / "mo-999.lean"
        stmt_path.write_text("theorem mo_999 : 1 = 1 := rfl\n", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--config", str(self.cfg_path), "audit-statement", "mo-999", str(stmt_path), "--json"])
        self.assertNotEqual(rc, 0)
        payload = _strict_loads(buf.getvalue())
        self.assertIsInstance(payload, dict)
        self.assertIn("mo_ref_req", json.dumps(payload))


class HttpUtilAndConfigTests(_FleetTestBase):
    def test_validate_problem_id_rejects_windows_reserved_names(self) -> None:
        for bad in ("CON", "prn", "AUX", "NUL", "COM1", "LPT9", "nul.R1", "CON.R1.H1"):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                validate_problem_id(bad)
        for good in ("console", "erdos-1", "mo-123.R1.H1"):
            self.assertEqual(validate_problem_id(good), good)

        for nonfinite in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                reject_json_constant(nonfinite)

    def test_user_agent_matches_version(self) -> None:
        self.assertIn(f"lefttosolve-fleet/{lts_fleet.__version__}", http_util._USER_AGENT)
        self.assertNotIn("lefttosolve-fleet/0.1 ", http_util._USER_AGENT)
        self.assertNotIn("lefttosolve-fleet/0.4 ", http_util._USER_AGENT)

    def test_release_desk_lease_rejects_malformed_200(self) -> None:
        for bad_body in ('{"ok": tr', "<html>challenge</html>", "[]", "false"):
            with mock.patch.object(http_util, "http_get_text", return_value=(200, bad_body)):
                self.assertFalse(http_util.release_desk_lease("tok-1", cfg=self.cfg), bad_body)
        with mock.patch.object(http_util, "http_get_text", return_value=(200, '{"ok": true}')):
            self.assertTrue(http_util.release_desk_lease("tok-1", cfg=self.cfg))
        with mock.patch.object(http_util, "http_get_text", return_value=(409, '{"error": "not_active"}')):
            self.assertTrue(http_util.release_desk_lease("tok-1", cfg=self.cfg))

    def test_query_desk_taken_schema_chunking_and_early_abort(self) -> None:
        for bad_payload in ({"taken": None}, {"error": "degraded"}, {"ok": False, "details": {"x": 1}}):
            with mock.patch.object(http_util, "http_get_json", return_value=(200, bad_payload)):
                out, ok, err = http_util.query_desk_taken(["p1"], cfg=self.cfg, use_cache=False)
            self.assertFalse(ok, bad_payload)
            self.assertEqual(out, {})
            self.assertTrue(err)

        # Invalid JSON on HTTP 200 reports JSON error
        with mock.patch.object(http_util, "http_get_text", return_value=(200, "{bad")):
            out, ok, err = http_util.query_desk_taken(["p1"], cfg=self.cfg, use_cache=False)
        self.assertFalse(ok)
        self.assertEqual(out, {})
        self.assertIn("JSON", err.upper())

        # URL chunking for 100 long IDs keeps every URL <= 5800 chars
        seen_urls: list[str] = []

        def _fake_get_json(url: str, **kwargs: object) -> tuple[int, dict[str, object]]:
            seen_urls.append(url)
            return 200, {"taken": {}}

        long_ids = [f"prob_{i:03d}_" + ("x" * 81) for i in range(100)]
        with mock.patch.object(http_util, "http_get_json", side_effect=_fake_get_json):
            _, ok, _ = http_util.query_desk_taken(long_ids, cfg=self.cfg, use_cache=False)
        self.assertTrue(ok)
        self.assertGreater(len(seen_urls), 1)
        for u in seen_urls:
            self.assertLessEqual(len(u), 5800)

        # HTTP 403 aborts remaining chunks immediately
        calls_403: list[str] = []

        def _fake_403(url: str, **kwargs: object) -> tuple[int, None]:
            calls_403.append(url)
            return 403, None

        with mock.patch.object(http_util, "http_get_json", side_effect=_fake_403):
            _, ok, err = http_util.query_desk_taken(long_ids, cfg=self.cfg, use_cache=False)
        self.assertFalse(ok)
        self.assertEqual(len(calls_403), 1)
        self.assertIn("403", err)

    def test_retry_after_http_date_monotonic_and_per_host_backoff(self) -> None:
        future_dt = datetime.now(timezone.utc) + timedelta(seconds=95)
        hdr = f"Retry-After: {email.utils.format_datetime(future_dt, usegmt=True)}\r\n"
        parsed = http_util._parse_retry_after(hdr)
        self.assertGreaterEqual(parsed, 70.0)
        self.assertLessEqual(parsed, 120.0)
        self.assertEqual(http_util._parse_retry_after("Retry-After:   42  \r\n"), 42.0)

        # Shorter 30s backoff must not clobber longer 240s backoff
        http_util._record_api_backoff(self.cfg, 240.0, "rate limit", url=http_util.SITE_BASE)
        first_until = http_util._read_api_backoff_until(self.cfg, url=http_util.SITE_BASE)
        http_util._record_api_backoff(self.cfg, 30.0, "transient 503", url=http_util.SITE_BASE)
        second_until = http_util._read_api_backoff_until(self.cfg, url=http_util.SITE_BASE)
        self.assertGreaterEqual(second_until, first_until)

        # Host isolation: raw.githubusercontent.com backoff must not block lefttosolve.com
        iso_ws = self.ws / "iso_ws"
        iso_ws.mkdir(parents=True, exist_ok=True)
        iso_cfg_path = iso_ws / "iso.config.json"
        iso_cfg = FleetConfig({"schema_version": 2, "github_handle": "testuser", "workspace_dir": str(iso_ws)}, iso_cfg_path)
        iso_cfg.paths.ensure_runtime_dirs()
        http_util._record_api_backoff(iso_cfg, 180.0, "raw 429", url=http_util.RAW_BASE)
        self.assertGreater(http_util._read_api_backoff_until(iso_cfg, url=http_util.RAW_BASE), time.time())
        self.assertEqual(http_util._read_api_backoff_until(iso_cfg, url=http_util.SITE_BASE), 0.0)

        # download_file respects active host backoff without firing HTTP
        dst = iso_ws / "sample.lean"
        with mock.patch.object(http_util, "http_get_text", side_effect=AssertionError("should not call HTTP")) as m_http:
            # Call through real http_get_text? Spy on curl/urllib boundary instead
            m_http.side_effect = None
            m_http.return_value = (200, "x")
            http_util.download_file(f"{http_util.RAW_BASE}/reductions/P.R1.lean", dst, cfg=iso_cfg)
            self.assertTrue(m_http.called)
            _, kwargs = m_http.call_args
            self.assertTrue(kwargs.get("respect_backoff", False))

    def test_pending_cache_compaction_merge_and_non_dict_safety(self) -> None:
        paths = [f"proofs/batch_{i}.lean" for i in range(40)]
        big_pr = {
            "number": 77,
            "by": "alice",
            "files": [{"path": p} for p in paths] + [{"path": f"proofs/extra_{i}.lean"} for i in range(110)],
            "statusCheckRollup": [{"name": f"check-{i}", "status": "IN_PROGRESS"} for i in range(20)],
        }
        payload = {"earliest": {p: big_pr for p in paths}}
        with mock.patch.object(http_util, "http_get_json", return_value=(200, payload)):
            res, ok, _ = http_util.query_pending_earliest_status(paths, cfg=self.cfg, use_cache=True)
        self.assertTrue(ok)
        self.assertEqual(len(res), 40)
        cache_file = self.cfg.paths.pending_cache_file
        self.assertTrue(cache_file.is_file())
        self.assertLess(cache_file.stat().st_size, 20 * 1024)

        # Distinct-key concurrent saves both survive via merge lock
        now = time.time()
        http_util._save_pending_cache(self.cfg, {"proofs/k1.lean": {"ts": now, "hit_alive": None, "hit_any": None}})
        http_util._save_pending_cache(self.cfg, {"proofs/k2.lean": {"ts": now, "hit_alive": None, "hit_any": None}})
        merged = http_util._load_pending_cache(self.cfg)
        self.assertIn("proofs/k1.lean", merged)
        self.assertIn("proofs/k2.lean", merged)

        # Non-dict JSON and invalid timestamp in pending cache never crash loader
        cache_file.write_text("[]", encoding="utf-8")
        self.assertEqual(http_util._load_pending_cache(self.cfg), {})
        cache_file.write_text(json.dumps({"proofs/bad.lean": {"ts": "bad"}}), encoding="utf-8")
        loaded = http_util._load_pending_cache(self.cfg)
        self.assertIsInstance(loaded, dict)

    def test_empty_gh_auth_token_is_not_cached(self) -> None:
        http_util._GH_TOKEN_CACHE.clear()
        calls = 0

        def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            if calls == 1:
                return subprocess.CompletedProcess(cmd, 1, "", "timeout")
            return subprocess.CompletedProcess(cmd, 0, "fresh-tok\n", "")

        with mock.patch.object(self.cfg, "tool_bin", return_value="/usr/bin/gh"), mock.patch.object(
            subprocess, "run", side_effect=_fake_run
        ):
            t1 = http_util._get_gh_auth_token(self.cfg)
            t2 = http_util._get_gh_auth_token(self.cfg)
        self.assertEqual(t1, "")
        self.assertEqual(t2, "fresh-tok")
        self.assertEqual(calls, 2)


class ClaimsTests(_FleetTestBase):
    def _write_twins(self, pairs: list[list[str]]) -> None:
        (self.oma_root / "data" / "twins.json").write_text(json.dumps({"pairs": pairs}), encoding="utf-8")

    def test_multithreaded_claim_contention_and_same_worker_tie_breaker(self) -> None:
        # Same-problem contention: 4 workers race, exactly 1 wins
        barrier = threading.Barrier(4)
        results: list[tuple[str, claims.ClaimResult]] = []
        res_lock = threading.Lock()

        def _race_same(w: str) -> None:
            barrier.wait(timeout=5)
            r = claim_problem(self.cfg, w, "race-same.R1.H1", skip_remote_check=True)
            with res_lock:
                results.append((w, r))

        threads = [threading.Thread(target=_race_same, args=(w,)) for w in ("a", "b", "c", "d")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        winners = [w for w, r in results if r.ok]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(sum(1 for _, r in results if r.exit_code == RC_ALREADY_CLAIMED), 3, results)
        release_problem(self.cfg, winners[0], "race-same.R1.H1")

        # Parallel-branch contention: P.R1.H1 vs P.R2.H1
        b2 = threading.Barrier(2)
        branch_res: list[claims.ClaimResult] = []

        def _race_branch(w: str, pid: str) -> None:
            b2.wait(timeout=5)
            r = claim_problem(self.cfg, w, pid, skip_remote_check=True)
            with res_lock:
                branch_res.append(r)

        tb = [
            threading.Thread(target=_race_branch, args=("a", "pbr.R1.H1")),
            threading.Thread(target=_race_branch, args=("b", "pbr.R2.H1")),
        ]
        for t in tb:
            t.start()
        for t in tb:
            t.join(timeout=10)
        self.assertEqual(sum(1 for r in branch_res if r.ok), 1, branch_res)
        self.assertEqual(sum(1 for r in branch_res if r.exit_code == RC_PARALLEL_SIBLING), 1, branch_res)
        for lk in list_active_locks(self.cfg):
            release_problem(self.cfg, lk["solver"], lk["problem"], force=True)

        # Twin contention: mo-100.R1.H1 vs arxiv-200.R1.H1
        self._write_twins([["mo-100", "arxiv-200"]])
        b3 = threading.Barrier(2)
        twin_res: list[claims.ClaimResult] = []

        def _race_twin(w: str, pid: str) -> None:
            b3.wait(timeout=5)
            r = claim_problem(self.cfg, w, pid, skip_remote_check=True)
            with res_lock:
                twin_res.append(r)

        tt = [
            threading.Thread(target=_race_twin, args=("a", "mo-100.R1.H1")),
            threading.Thread(target=_race_twin, args=("b", "arxiv-200.R1.H1")),
        ]
        for t in tt:
            t.start()
        for t in tt:
            t.join(timeout=10)
        self.assertEqual(sum(1 for r in twin_res if r.ok), 1, twin_res)
        for lk in list_active_locks(self.cfg):
            release_problem(self.cfg, lk["solver"], lk["problem"], force=True)

        # Same-worker concurrent claims on distinct targets: tie-breaker keeps exactly 1 lock surviving
        b4 = threading.Barrier(2)
        self_res: list[claims.ClaimResult] = []

        def _race_self(pid: str) -> None:
            b4.wait(timeout=5)
            r = claim_problem(self.cfg, "a", pid, skip_remote_check=True)
            with res_lock:
                self_res.append(r)

        ts = [
            threading.Thread(target=_race_self, args=("self-one",)),
            threading.Thread(target=_race_self, args=("self-two",)),
        ]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=10)
        held_by_a = [lk for lk in list_active_locks(self.cfg) if lk.get("solver") == "a"]
        self.assertEqual(len(held_by_a), 1, (self_res, held_by_a))
        self.assertEqual(sum(1 for r in self_res if r.ok), 1, self_res)
        self.assertEqual(sum(1 for r in self_res if r.exit_code == RC_MAX_CLAIMS), 1, self_res)

    def test_release_lease_preservation_fresh_zero_byte_lock_and_pool_cooldown(self) -> None:
        r = claim_problem(self.cfg, "a", "lease-keep", skip_remote_check=True)
        self.assertTrue(r.ok)
        lease_file = self.cfg.paths.worker_oma("a") / ".oma" / "leases" / "lease-keep"
        lease_file.write_text("lease-uuid-123\n", encoding="utf-8")
        with mock.patch.object(claims, "release_desk_lease", return_value=False):
            release_problem(self.cfg, "a", "lease-keep")
        self.assertTrue(lease_file.is_file())

        # Fresh 0-byte lock (<15s old) is not unlinked without force=True
        zero_lock = self.cfg.paths.claims_dir / "fresh-zero.lock"
        zero_lock.write_bytes(b"")
        release_problem(self.cfg, "b", "fresh-zero", force=False)
        self.assertTrue(zero_lock.is_file())

        # Pool cooldown releases locks with reason="other" (not "too_hard") and refuses swapped owner
        self.assertTrue(claim_problem(self.cfg, "c", "cd-target", skip_remote_check=True).ok)
        c_lease = self.cfg.paths.worker_oma("c") / ".oma" / "leases" / "cd-target"
        c_lease.write_text("cd-lease-1\n", encoding="utf-8")
        reasons: list[str] = []

        def _cap_release(tok: str, reason: str = "other", **kwargs: object) -> bool:
            reasons.append(reason)
            return True

        with mock.patch.object(claims, "release_desk_lease", side_effect=_cap_release):
            set_worker_cooldown(self.cfg, pool="default", seconds=600, reason="quota")
        self.assertIn("other", reasons)
        self.assertNotIn("too_hard", reasons)

        # Direct claim while cooling down is rejected
        r_cd = claim_problem(self.cfg, "a", "blocked-by-cd", skip_remote_check=True)
        self.assertFalse(r_cd.ok)
        self.assertIn("cooldown", r_cd.message.lower())

    def test_pause_reason_concurrent_unlink_and_cooldown_prune_mtime_guard(self) -> None:
        flag = self.cfg.paths.paused_flag
        flag.write_text("temp\n", encoding="utf-8")
        orig_read = Path.read_text

        def _unlink_then_read(p: Path, *args: object, **kwargs: object) -> str:
            if p == flag:
                p.unlink(missing_ok=True)
                raise FileNotFoundError("removed concurrently")
            return orig_read(p, *args, **kwargs)

        with mock.patch.object(Path, "read_text", _unlink_then_read):
            self.assertIsNone(pause_reason(self.cfg))

        # get_active_cooldowns(prune_expired=True) preserves a cooldown replaced mid-prune
        cd_file = self.cfg.paths.cooldowns_dir / "worker_b.json"
        cd_file.parent.mkdir(parents=True, exist_ok=True)
        old_rec = {"scope": "worker", "worker": "b", "target": "b", "until_epoch": time.time() - 60, "reason": "old"}
        cd_file.write_text(json.dumps(old_rec), encoding="utf-8")
        orig_read_cd = claims._read_cooldown_record

        def _replace_after_read(fp: Path) -> dict | None:
            rec = orig_read_cd(fp)
            if fp == cd_file:
                new_rec = {
                    "scope": "worker",
                    "worker": "b",
                    "target": "b",
                    "until_epoch": time.time() + 3600,
                    "reason": "fresh",
                }
                fp.write_text(json.dumps(new_rec), encoding="utf-8")
                os.utime(fp, (time.time() + 2, time.time() + 2))
            return rec

        with mock.patch.object(claims, "_read_cooldown_record", side_effect=_replace_after_read):
            get_active_cooldowns(self.cfg, prune_expired=True)
        self.assertTrue(cd_file.is_file())
        self.assertEqual(json.loads(cd_file.read_text(encoding="utf-8"))["reason"], "fresh")

    def test_transitive_twins_skip_lineage_locking_keywords_and_local_reduction_merged(self) -> None:
        self._write_twins([["A", "B"], ["B", "C"], ["C", "A"]])
        self.assertEqual(expand_with_twins(["A"], self.oma_root), ["A", "B", "C"])

        # Twin-root skip and sorryAx_tainted upgrade hit descendant of twin
        self._write_twins([["mo-100", "arxiv-200"]])
        self.assertTrue(add_fleet_skip(self.cfg, "arxiv-200", "a", "false"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "mo-100.R1.H1"))
        self.assertTrue(add_fleet_skip(self.cfg, "P", "a", "infeasible", permanent=True))
        self.assertTrue(add_fleet_skip(self.cfg, "P", "a", "sorryAx_tainted"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "P.R1.H1"))
        self.assertIn("sorryAx_tainted", str(find_fleet_skip(self.cfg, "P.R1.H1")))

        # Leaf skip must not block root or sibling leaf
        self.assertTrue(add_fleet_skip(self.cfg, "mo-500.R1.H1", "a", "dead leaf", permanent=True))
        self.assertIsNone(find_fleet_skip(self.cfg, "mo-500"))
        self.assertIsNone(find_fleet_skip(self.cfg, "mo-500.R1.H2"))

        # Concurrent add_fleet_skip avoids duplicate rows
        skip_bar = threading.Barrier(4)

        def _add_dup() -> None:
            skip_bar.wait(timeout=5)
            add_fleet_skip(self.cfg, "dup-skip-1", "a", "open conjecture", permanent=True)

        ts = [threading.Thread(target=_add_dup) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=10)
        skip_rows = [
            json.loads(ln)
            for ln in self.cfg.paths.skip_file.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(sum(1 for r in skip_rows if r.get("problem") == "dup-skip-1"), 1)

        # Math and physics/CS targets are allowed by default; only active scoped safety triggers
        # and explicit discovery.exclude_keywords are blocked.
        from lts_fleet.safety_triggers import record_safety_trigger_incident

        for allowed_pid in ("legendre_conjecture_1", "quantum_gravity_toy_1"):
            r_ok = claim_problem(self.cfg, "a", allowed_pid, skip_remote_check=True)
            self.assertTrue(r_ok.ok, (allowed_pid, r_ok.message))
            release_problem(self.cfg, "a", allowed_pid)

        for idx in (1, 2):
            record_safety_trigger_incident(
                self.cfg,
                target_id="mo-104444",
                harness=self.cfg.worker_harness("a"),
                model=self.cfg.worker_model("a"),
                trigger_type="cyber",
                worker=f"w{idx}",
                session_id=f"s{idx}",
                source="api_refusal",
            )
        r_blocked = claim_problem(self.cfg, "a", "mo-104444", skip_remote_check=True)
        self.assertFalse(r_blocked.ok)
        self.assertEqual(r_blocked.exit_code, RC_TIER3_BLOCKED)
        r_ov = claim_problem(self.cfg, "a", "mo-104444", allow_tier3=True, skip_remote_check=True)
        self.assertTrue(r_ov.ok)
        release_problem(self.cfg, "a", "mo-104444")

        orig_excl = self.cfg.data.setdefault("discovery", {}).get("exclude_keywords")
        try:
            self.cfg.data["discovery"]["exclude_keywords"] = ["custom_blocked_tag"]
            r_excl = claim_problem(self.cfg, "a", "custom_blocked_tag_1", skip_remote_check=True)
            self.assertFalse(r_excl.ok)
            self.assertEqual(r_excl.exit_code, RC_TIER3_BLOCKED)
        finally:
            if orig_excl is None:
                self.cfg.data["discovery"].pop("exclude_keywords", None)
            else:
                self.cfg.data["discovery"]["exclude_keywords"] = orig_excl

        # check_local_upstream_merged checks reductions/<cid>.lean
        def _fake_git(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if "ls-tree" in cmd and "reductions/red-1.R1.lean" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "reductions/red-1.R1.lean\n", "")
            if "ls-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "origin/main\n", "")

        (self.oma_root / ".git").mkdir(parents=True, exist_ok=True)
        with mock.patch.object(claims, "resolve_newest_upstream_ref", return_value="origin/main"), mock.patch.object(
            subprocess, "run", side_effect=_fake_git
        ):
            hit = check_local_upstream_merged(self.cfg, "red-1.R1")
        self.assertIsNotNone(hit)

    def test_live_race_api_ok_state_on_main_prune_lock_and_malformed_jsonl(self) -> None:
        with mock.patch.object(claims, "query_pending_earliest_status", return_value=({}, False, "HTTP 503")), mock.patch.object(
            claims, "query_desk_taken", return_value=({}, True, "")
        ):
            _, ok, _ = check_live_race_status(self.cfg, ["p1"], include_desk_taken=True, update_cache=False)
        self.assertFalse(ok)

        with mock.patch.object(claims, "query_pending_earliest_status", return_value=({}, True, "")), mock.patch.object(
            claims, "query_desk_taken", return_value=({}, False, "HTTP 403")
        ):
            _, ok, _ = check_live_race_status(self.cfg, ["p1"], include_desk_taken=True, update_cache=False)
        self.assertFalse(ok)

        # state="on_main" produces "already on main" and caches permanently
        taken = {
            "p3": {"state": "on_main", "by": "testuser"},
            "p4": {"state": "on_main", "by": "alice"},
        }
        with mock.patch.object(claims, "query_pending_earliest_status", return_value=({}, True, "")), mock.patch.object(
            claims, "query_desk_taken", return_value=(taken, True, "")
        ):
            raced, ok, _ = check_live_race_status(self.cfg, ["p3", "p4"], include_desk_taken=True, update_cache=True)
        self.assertTrue(ok)
        self.assertIn("already on main", raced.get("p3", ""))
        self.assertIn("already on main", raced.get("p4", ""))
        self.assertIsNotNone(find_raced_cache(self.cfg, "p3"))
        self.assertIsNotNone(find_raced_cache(self.cfg, "p4"))

        # Malformed non-dict and bad ts_epoch rows do not crash skip/raced loaders or compaction
        self.cfg.paths.skip_file.write_text('[]\n{"problem":"X","ts_epoch":"bad"}\n', encoding="utf-8")
        exact, prop = load_skip_index(self.cfg)
        self.assertIsInstance(exact, dict)
        self.assertIsInstance(prop, dict)
        self.cfg.paths.raced_cache_file.write_text('[]\n{"problem":"Y","ts_epoch":"bad"}\n', encoding="utf-8")
        self.assertIsInstance(load_raced_index(self.cfg), dict)
        self.assertIsInstance(compact_raced_cache(self.cfg), int)

        # Active .prune.lock causes prune_stale to exit without unlinking stale locks
        stale_lk = self.cfg.paths.claims_dir / "old-item.lock"
        stale_lk.write_text(json.dumps({"solver": "a", "problem": "old-item"}), encoding="utf-8")
        old_ts = time.time() - 7200
        os.utime(stale_lk, (old_ts, old_ts))
        prune_lock = self.cfg.paths.claims_dir / ".prune.lock"
        prune_lock.write_text(json.dumps({"pid": os.getpid(), "token": "held"}), encoding="utf-8")
        prune_stale(self.cfg, stale_minutes=1)
        self.assertTrue(stale_lk.is_file())
        prune_lock.unlink(missing_ok=True)

        # check_remote_taken respects lefttosolve.com backoff with 0 HTTP requests
        http_util._record_api_backoff(self.cfg, 180.0, "rate limit", url=http_util.SITE_BASE)
        with mock.patch.object(claims, "check_local_upstream_merged", return_value=None), mock.patch.object(
            claims, "check_live_race_status", side_effect=AssertionError("must skip on backoff")
        ):
            self.assertIsNone(check_remote_taken(self.cfg, "bk-target"))

        # Concurrent add_raced_cache(..., permanent=True) and compact_raced_cache keep all entries
        add_bar = threading.Barrier(4)

        def _write_perm(idx: int) -> None:
            add_bar.wait(timeout=5)
            for j in range(15):
                add_raced_cache(self.cfg, f"perm-{idx}-{j}", "merged", permanent=True)
                if j % 5 == 0:
                    compact_raced_cache(self.cfg)

        wt = [threading.Thread(target=_write_perm, args=(i,)) for i in range(4)]
        for t in wt:
            t.start()
        for t in wt:
            t.join(timeout=15)
        idx_after = load_raced_index(self.cfg)
        for i in range(4):
            for j in range(15):
                self.assertIn(f"perm-{i}-{j}", idx_after)


class DiscoverTests(_FleetTestBase):
    def test_git_ls_tree_error_vs_empty_preserves_queue_files(self) -> None:
        (self.oma_root / ".git").mkdir(exist_ok=True)
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 20)):
            res = discover._git_ls_tree_names(self.oma_root, "proofs", ref="origin/main")
        self.assertIsNone(res)

        with mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess(["git"], 0, "", "")
        ):
            self.assertEqual(discover._git_ls_tree_names(self.oma_root, "proofs", ref="origin/main"), [])

        valid_root = {"generated_utc": "2026-01-01T00:00:00Z", "items": [{"id": "keep-root"}]}
        valid_tree = {"generated_utc": "2026-01-01T00:00:00Z", "items": [{"id": "keep-tree"}]}
        self.cfg.paths.root_queue.write_text(json.dumps(valid_root), encoding="utf-8")
        self.cfg.paths.tree_queue.write_text(json.dumps(valid_tree), encoding="utf-8")

        def _ls_side(oma: Path, subdir: str, **kwargs: object) -> list[str] | None:
            if subdir == "proofs":
                return None
            return ["p1"]

        with mock.patch.object(discover, "resolve_newest_upstream_ref", return_value="origin/main"), mock.patch.object(
            discover, "_git_ls_tree_names", side_effect=_ls_side
        ):
            discover.refresh_queues_coordinated(self.cfg, fetch_upstream=False)

        self.assertEqual(json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8")), valid_root)
        self.assertEqual(json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8")), valid_tree)

    def test_hyp_def_non_contiguous_guard_and_unmaterialized_reduction(self) -> None:
        red_file = self.oma_root / "reductions" / "P.R1.lean"
        red_file.write_text(
            "def H1 : Prop := True\n"
            "private def H2 : Prop := True\n"
            "def H3 : Prop := True\n"
            "abbrev H4 : Prop := True\n"
            "def H5 : Prop := True\n",
            encoding="utf-8",
        )
        # Non-contiguous dict missing H2 must not close P even if H1,H3,H4,H5 observed
        gap_file = self.oma_root / "reductions" / "Gap.R1.lean"
        gap_file.write_text("def H1 : Prop := True\ndef H3 : Prop := True\n", encoding="utf-8")
        scan = {"Gap.R1": (gap_file, gap_file.stat().st_size), "P.R1": (red_file, red_file.stat().st_size)}
        closed, rgraph, _, verified = discover._collect_closure_and_reduction_index(
            self.cfg,
            ["Gap.R1", "P.R1"],
            max_depth=2,
            base_solved={"Gap.R1.H1", "Gap.R1.H3", "P.R1.H1", "P.R1.H2", "P.R1.H3", "P.R1.H4"},
            local_red_scan=scan,
            allow_lazy_fetch=False,
            parse_all_shallow=True,
        )
        self.assertNotIn("Gap", closed)
        self.assertNotIn("Gap.R1", verified)
        self.assertNotIn("P", closed)

        # Unmaterialized 3/4-hyp reduction with H1, H2 proved stays visible (not dropped as 0 open leaves)
        discover._build_tree_queue(
            self.cfg,
            2,
            ["Unmat.R1"],
            {"Unmat.R1.H1", "Unmat.R1.H2"},
            set(),
            {},
            set(),
            {},
            {},
            {},
            set(),
            set(),
            {},
            {},
            set(),
            ({}, {}),
            {},
            set(),
            {},
        )
        tq = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        blob = json.dumps(tq)
        self.assertIn("Unmat.R1", blob)

    def test_corrupt_metadata_preserves_queues_and_lazy_fetch_failure_cap(self) -> None:
        valid_root = {"generated_utc": "2026-01-01T00:00:00Z", "items": [{"id": "safe-root"}]}
        self.cfg.paths.root_queue.write_text(json.dumps(valid_root), encoding="utf-8")
        (self.oma_root / "data" / "catalog.json").write_text("{corrupt", encoding="utf-8")
        (self.oma_root / "content" / "open_review.json").write_text("{corrupt", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            discover.refresh_queues_coordinated(self.cfg, fetch_upstream=False)
        self.assertEqual(json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8")), valid_root)
        self.assertTrue(buf.getvalue().strip())

        # Lazy fetch failure cap stops well before 100 failed attempts
        (self.oma_root / ".git").mkdir(exist_ok=True)
        many_reds = [f"miss{i}.R1" for i in range(100)]
        fetch_calls = 0

        def _fail_dl(*args: object, **kwargs: object) -> bool:
            nonlocal fetch_calls
            fetch_calls += 1
            return False

        with mock.patch.object(discover, "download_file", side_effect=_fail_dl):
            discover._collect_closure_and_reduction_index(
                self.cfg,
                many_reds,
                max_depth=2,
                base_solved=set(),
                local_red_scan={},
                allow_lazy_fetch=True,
                parse_all_shallow=True,
            )
        self.assertLessEqual(fetch_calls, 25)
        self.assertLess(fetch_calls, 100)

    def test_concurrent_load_or_rebuild_serialization_and_lineage_lock_exclusion(self) -> None:
        self.cfg.paths.tree_queue.unlink(missing_ok=True)
        refresh_calls = 0
        rc_lock = threading.Lock()
        stub = _make_stub_backend()

        def _fake_refresh(req: object) -> object:
            nonlocal refresh_calls
            with rc_lock:
                refresh_calls += 1
            time.sleep(0.15)
            data = {
                "generated_utc": "2026-12-29T00:00:00Z",
                "items": [{"id": "P.R1.H1", "tier": 1, "score": 1.0}],
            }
            self.cfg.paths.tree_queue.write_text(json.dumps(data), encoding="utf-8")
            return mock.Mock(tree_counts={"total": 1}, root_counts={})

        stub.refresh_queues.side_effect = _fake_refresh
        bar = threading.Barrier(4)
        outs: list[list[dict]] = []

        def _call_next() -> None:
            bar.wait(timeout=5)
            res = discover.next_targets(self.cfg, "a", mode="tree", live_pending_check=False)
            with rc_lock:
                outs.append(res)

        with mock.patch("lts_fleet.backend.load_backend", return_value=stub):
            threads = [threading.Thread(target=_call_next) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
        self.assertEqual(refresh_calls, 1)
        self.assertEqual(len(outs), 4)

        # Lineage lock exclusion: locking P.R1.H1 omits P, P.R2.H1, and twin T
        (self.oma_root / "data" / "twins.json").write_text(json.dumps({"pairs": [["P", "T"]]}), encoding="utf-8")
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "generated_utc": "2026-12-29T00:00:00Z",
                    "items": [
                        {"rid": "P.R1", "tier": "tier1", "score": 10.0, "targets": ["P"], "open_hs": ["H1"]},
                        {"rid": "P.R2", "tier": "tier1", "score": 9.0, "targets": ["P.R2.H1"], "open_hs": ["H1"]},
                        {"rid": "T.R1", "tier": "tier1", "score": 8.0, "targets": ["T"], "open_hs": ["H1"]},
                        {"rid": "Other.R1", "tier": "tier1", "score": 1.0, "targets": ["Other.R1.H1"], "open_hs": ["H1"]},
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.assertTrue(claim_problem(self.cfg, "b", "P.R1.H1", skip_remote_check=True).ok)
        targets = discover.next_targets(self.cfg, "a", mode="tree", live_pending_check=False, unsharded=True)
        ids = [t.get("target") or t.get("id") for t in targets]
        self.assertNotIn("P", ids)
        self.assertNotIn("P.R2.H1", ids)
        self.assertNotIn("T", ids)
        self.assertIn("Other.R1.H1", ids)

        # Twin of a ZFC-excluded problem is excluded from both tree and root queues
        (self.oma_root / "data" / "twins.json").write_text(json.dumps({"pairs": [["zfc-a", "zfc-b"]]}), encoding="utf-8")
        (self.oma_root / "statements" / "zfc-b.lean").write_text("theorem zfc_b : 1 = 1 := rfl\n", encoding="utf-8")
        discover._build_tree_queue(
            self.cfg,
            2,
            ["zfc-b.R1"],
            set(),
            set(),
            {"zfc-b.R1": {"H1": "True", "H2": "True"}},
            {"zfc-b.R1"},
            {},
            {},
            {},
            set(),
            {"zfc-a"},
            {},
            {"zfc-a": {"zfc-b"}, "zfc-b": {"zfc-a"}},
            set(),
            ({}, {}),
            {},
            set(),
            {},
        )
        discover._build_root_queue(
            self.cfg,
            {"zfc-b"},
            set(),
            {},
            {},
            set(),
            {"zfc-a"},
            {},
            {"zfc-a": {"zfc-b"}, "zfc-b": {"zfc-a"}},
            set(),
            ({}, {}),
            {},
            {},
        )
        self.assertNotIn("zfc-b.R1", self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        self.assertNotIn("zfc-b", self.cfg.paths.root_queue.read_text(encoding="utf-8"))


class RescueTests(_FleetTestBase):
    def _helper_proof(self, name: str, num_helpers: int, sorries: int = 1) -> Path:
        lines = ["import Mathlib"]
        for i in range(num_helpers):
            lines.append(f"lemma h{i} : True := trivial")
        for j in range(sorries):
            lines.append(f"theorem main_{j} : True := by sorry")
        p = self.ws / name
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    def test_comment_only_progress_worse_draft_cas_prune_and_closed_dir(self) -> None:
        stub_text = ("\n".join(["-- comment line"] * 20)) + "\n\nimport Mathlib\ntheorem foo : True := by sorry\n"
        analysis = analyze_partial_lean(stub_text)
        self.assertFalse(analysis["has_meaningful_progress"])

        good = self._helper_proof("good.lean", num_helpers=3, sorries=1)
        worse = self._helper_proof("worse.lean", num_helpers=0, sorries=2)
        c1 = create_rescue_bundle(self.cfg, "a", "res-1", good, reason="timeout")
        self.assertTrue(c1["ok"])
        c2 = create_rescue_bundle(self.cfg, "b", "res-1", worse, reason="timeout")
        self.assertFalse(c2["ok"])
        self.assertEqual(get_rescue_bundle(self.cfg, "res-1")["analysis"]["proven_helper_count"], 3)

        # Multi-threaded CAS: 4 workers compete, only 1 succeeds
        bar = threading.Barrier(4)
        wins: list[str] = []
        wl = threading.Lock()

        def _claim(w: str) -> None:
            bar.wait(timeout=5)
            got = claim_rescue_bundle(self.cfg, w, "res-1")
            if got is not None:
                with wl:
                    wins.append(w)

        ts = [threading.Thread(target=_claim, args=(w,)) for w in ("a", "b", "c", "d")]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=10)
        self.assertEqual(len(wins), 1, wins)
        # Re-claim by the same owner is idempotent
        self.assertIsNotNone(claim_rescue_bundle(self.cfg, wins[0], "res-1"))

        # prune_stale_rescues preserves freshly claimed bundle even when created_epoch is 73h ago
        jpath = self.cfg.paths.rescue_dir / "res-1.json"
        meta = json.loads(jpath.read_text(encoding="utf-8"))
        meta["created_epoch"] = time.time() - (73 * 3600)
        jpath.write_text(json.dumps(meta), encoding="utf-8")
        prune_stale_rescues(self.cfg, max_age_hours=72.0)
        self.assertIsNotNone(get_rescue_bundle(self.cfg, "res-1"))

        # Resolved bundles are skipped cleanly when include_closed=False
        resolve_rescue_bundle(self.cfg, "res-1", status="solved", worker=wins[0])
        self.assertEqual(list_rescue_bundles(self.cfg, include_claimed=False, include_closed=False), [])
        closed_items = list_rescue_bundles(self.cfg, include_claimed=True, include_closed=True)
        self.assertEqual(len(closed_items), 1)
        self.assertEqual(closed_items[0]["problem_id"], "res-1")


class LeanOpsAndBackendsTests(_FleetTestBase):
    def test_fc_imports_after_quote_chars_local_and_remote_driver(self) -> None:
        sample = (
            "def q1 : Char := '\"'\n"
            "def q2 : Char := '\\x22'\n"
            "import FormalConjectures.AfterQuotes\n"
        )
        self.assertIn("FormalConjectures.AfterQuotes", _extract_fc_imports(sample))
        remote_extract = _load_embedded_ssh_driver_imports()
        self.assertIn("FormalConjectures.AfterQuotes", remote_extract(sample))

    def test_lint_base_forwarding_agent_brief_quoting_rse_lease_and_api_ok_warning(self) -> None:
        # _fetch_agent_brief percent-encodes pid and enables respect_backoff
        brief_calls: list[tuple[str, dict]] = []

        def _fake_get_text(url: str, **kwargs: object) -> tuple[int, str]:
            brief_calls.append((url, dict(kwargs)))
            return 200, "brief body"

        with mock.patch.object(lean_ops, "http_get_text", side_effect=_fake_get_text), mock.patch.object(
            lean_ops, "validate_problem_id", return_value="p#1 test"
        ), mock.patch.object(lean_ops, "ensure_contained_path", side_effect=lambda p, *a, **kw: p):
            lean_ops._fetch_agent_brief(self.cfg, "a", "p#1 test")
        self.assertTrue(brief_calls)
        self.assertIn("p%231%20test", brief_calls[0][0])
        self.assertTrue(brief_calls[0][1].get("respect_backoff", False))

        # _acquire_target_lease checks RSE banner via pure-Python acquire_desk_lease (no bash required)
        buf = io.StringIO()
        with mock.patch.object(
            lean_ops,
            "acquire_desk_lease",
            return_value=(False, "reported_solved_elsewhere", "desk said: reported_solved_elsewhere"),
        ), mock.patch.object(
            lean_ops,
            "check_reported_solved_elsewhere",
            return_value="root rse-1 is REPORTED SOLVED ELSEWHERE",
        ), contextlib.redirect_stdout(buf):
            lean_ops._acquire_target_lease(self.cfg, self.cfg.paths.worker_oma("a"), self.cfg.paths.worker_fc("a"), "rse-1")
        self.assertNotIn("full points eligible", buf.getvalue().lower())

        # Pure-Python acquire_desk_lease writes .oma/leases/<id> and .oma/me without spawning bash
        lease_cfg = FleetConfig(
            {"schema_version": 2, "github_handle": "demo-user"},
            self.ws / "lease_fleet.config.json",
        )
        w_oma = self.cfg.paths.worker_oma("a")
        seen_lease_urls: list[str] = []

        def _fake_lease_http(url: str, **kwargs: object) -> tuple[int, str]:
            seen_lease_urls.append(url)
            return 200, json.dumps({"lease": "tok-abc-123", "problem": {"id": "p-lease-1"}})

        ok_buf = io.StringIO()
        with mock.patch.object(
            http_util, "http_get_text", side_effect=_fake_lease_http
        ), mock.patch.object(
            lease_cfg, "resolve_bash", return_value=None
        ), mock.patch.object(
            lean_ops, "run_managed_subprocess", side_effect=AssertionError("must not invoke bash")
        ), contextlib.redirect_stdout(ok_buf):
            lean_ops._acquire_target_lease(lease_cfg, w_oma, self.cfg.paths.worker_fc("a"), "p-lease-1")
        self.assertTrue(seen_lease_urls and "/api/desk/next?" in seen_lease_urls[0])
        self.assertEqual((w_oma / ".oma" / "leases" / "p-lease-1").read_text(encoding="utf-8").strip(), "tok-abc-123")
        self.assertEqual((w_oma / ".oma" / "me").read_text(encoding="utf-8").strip(), "demo-user")
        self.assertIn("Acquired desk lease for p-lease-1", ok_buf.getvalue())

        # Desk error JSON maps cleanly to (False, error_code, detail)
        with mock.patch.object(
            http_util,
            "http_get_text",
            return_value=(409, json.dumps({"error": "reported_solved_elsewhere", "hint": "skip", "url": "https://example.invalid/r"})),
        ):
            ok_rse, err_rse, detail_rse = http_util.acquire_desk_lease(lease_cfg, w_oma, "p-lease-rse")
        self.assertFalse(ok_rse)
        self.assertEqual(err_rse, "reported_solved_elsewhere")
        self.assertIn("reported_solved_elsewhere", detail_rse)

        # run_upstream_lint accepts lint_base kwarg
        lint_py = self.cfg.paths.worker_oma("a") / "tools" / "lint.py"
        lint_py.parent.mkdir(parents=True, exist_ok=True)
        lint_py.write_text("print('ok')\n", encoding="utf-8")
        target = self.cfg.paths.worker_oma("a") / "proofs" / "p1.lean"
        target.write_text("theorem t : True := trivial\n", encoding="utf-8")
        with mock.patch.object(lean_ops, "resolve_upstream_sha", side_effect=AssertionError("should use lint_base")), mock.patch.object(
            lean_ops, "run_managed_subprocess", return_value=subprocess.CompletedProcess(["python"], 0, "ok", "")
        ):
            rc, _ = lean_ops.run_upstream_lint(self.cfg, self.cfg.paths.worker_oma("a"), target, lint_base="deadbeef")
        self.assertEqual(rc, 0)

        # check_remote_taken warns when api_ok is False
        err_buf = io.StringIO()
        with mock.patch.object(claims, "check_local_upstream_merged", return_value=None), mock.patch.object(
            claims, "check_live_race_status", return_value=({}, False, "HTTP 403")
        ), mock.patch.object(claims, "fetch_problem_meta", return_value=None), mock.patch.object(
            claims, "check_reported_solved_elsewhere", return_value=None
        ), contextlib.redirect_stderr(err_buf):
            check_remote_taken(self.cfg, "warn-api")
        self.assertIn("warn", err_buf.getvalue().lower())

        # check_max_proof_bytes and overseer.inspect_lean_artifact agree when max_proof_bytes > 4 MiB
        big_cfg = FleetConfig(
            {
                **self.cfg.data,
                "overseer": {"max_proof_bytes": 6291456},
            },
            self.cfg_path,
        )
        oma_a = big_cfg.paths.worker_oma("a")
        allow_file = oma_a / "tools" / "large_proofs.txt"
        allow_file.parent.mkdir(parents=True, exist_ok=True)
        allow_file.write_text("big_ok.lean\n", encoding="utf-8")
        big_proof = oma_a / "proofs" / "big_ok.lean"
        big_proof.write_bytes(b"-- x\n" * 1000000)  # ~5 MiB (< 6 MiB, > 4 MiB)
        ok_lim, msg_lim = lean_ops.check_max_proof_bytes(big_cfg, oma_a, big_proof)
        self.assertTrue(ok_lim, msg_lim)
        ov_flags = overseer.inspect_lean_artifact(big_proof, max_bytes=6291456, oma_dir=oma_a, cfg=big_cfg)
        self.assertFalse(any("BYTES" in f or "SIZE" in f for f in ov_flags), ov_flags)


class SubmitterTests(_FleetTestBase):
    def test_prune_conflicted_atomic_rows_logs_dropped_children(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        batch = sub_oma / ".oma" / "batch"
        batch.mkdir(parents=True, exist_ok=True)
        (batch / "queue.tsv").write_text(
            "abc\treductions/P.R1.lean\tP.R1\tred\tnone\n"
            "def\tproofs/P.R1.H1.lean\tP.R1.H1\tproof\tnone\n",
            encoding="utf-8",
        )
        with mock.patch.object(submitter, "_check_upstream_conflicts", return_value=["reductions/P.R1.lean"]):
            conflicts = submitter._prune_conflicted_atomic_rows_before_send(self.cfg, sub_oma)
        self.assertIn("reductions/P.R1.lean", conflicts)
        ev_rows = read_events(self.cfg, max_lines=50)
        res_rows = (
            [json.loads(ln) for ln in self.cfg.paths.handoff_results.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if self.cfg.paths.handoff_results.is_file()
            else []
        )
        combined = json.dumps({"events": ev_rows, "results": res_rows})
        self.assertIn("pre_send_upstream_conflict", combined)
        self.assertIn("reductions/P.R1.lean", combined)
        self.assertIn("proofs/P.R1.H1.lean", combined)

    def test_fork_sync_cooldown_and_collect_item_prereq_hashes_cache(self) -> None:
        sync_calls = 0

        def _fake_sync(cfg: FleetConfig) -> dict[str, object]:
            nonlocal sync_calls
            sync_calls += 1
            return {"ok": True, "status": "synced"}

        with mock.patch.object(submitter, "sync_github_fork_upstream", side_effect=_fake_sync):
            submitter._try_sync_fork_upstream(self.cfg, "flush1")
            submitter._try_sync_fork_upstream(self.cfg, "flush2")
        self.assertEqual(sync_calls, 1)

        # Modifying tools/check.sh or tools/large_proofs.txt changes prerequisite hash
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / "tools" / "check.sh").write_text("#!/bin/sh\necho v1\n", encoding="utf-8")
        (sub_oma / "tools" / "large_proofs.txt").write_text("proofs/a.lean\n", encoding="utf-8")
        (sub_oma / "statements" / "P1.lean").write_text("theorem p1 : True := trivial\n", encoding="utf-8")
        (sub_oma / "data").mkdir(parents=True, exist_ok=True)
        (sub_oma / "data" / "catalog.json").write_text('{"problems":[{"id":"P1","module":"M1"}]}', encoding="utf-8")
        h1 = submitter._collect_item_prereq_hashes(sub_oma, "P1", fc_dir=self.cfg.paths.submitter_fc("submitter"))
        (sub_oma / "tools" / "check.sh").write_text("#!/bin/sh\necho v2\n", encoding="utf-8")
        h2 = submitter._collect_item_prereq_hashes(sub_oma, "P1", fc_dir=self.cfg.paths.submitter_fc("submitter"))
        self.assertNotEqual(h1, h2)
        (sub_oma / "tools" / "large_proofs.txt").write_text("proofs/a.lean\nproofs/b.lean\n", encoding="utf-8")
        h3 = submitter._collect_item_prereq_hashes(sub_oma, "P1", fc_dir=self.cfg.paths.submitter_fc("submitter"))
        self.assertNotEqual(h2, h3)

    def test_run_oma_send_skip_pre_fetch(self) -> None:
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cmds: list[list[str]] = []

        from lts_fleet.resources import ManagedProcResult

        def _fake_run(cmd: list[str], **kwargs: object) -> ManagedProcResult:
            cmds.append(list(cmd))
            return ManagedProcResult(returncode=0, stdout="ok", stderr="", timed_out=False)

        bash_fake = self.ws / "bash.exe"
        bash_fake.write_text("", encoding="utf-8")
        with mock.patch.object(self.cfg, "resolve_bash", return_value=str(bash_fake)), mock.patch.object(
            submitter, "run_managed_subprocess", side_effect=_fake_run
        ):
            submitter._run_oma_send(self.cfg, sub_oma, sub_fc, 30, skip_pre_fetch=True)
        self.assertFalse(any("fetch" in c for c in cmds), cmds)

    def test_atomic_hash_object_runtime_error_requeues_and_auto_resolves_rescue(self) -> None:
        # Submitting an accepted proof for a rescued problem auto-resolves its rescue bundle
        draft = self.ws / "resc.lean"
        draft.write_text("lemma h : True := trivial\ntheorem main : True := by sorry\n", encoding="utf-8")
        self.assertTrue(create_rescue_bundle(self.cfg, "a", "auto-res", draft)["ok"])
        self.assertEqual(len(list_rescue_bundles(self.cfg, include_claimed=True, include_closed=False)), 1)

        staged_ok = self.cfg.paths.handoff_pending / "20261229T000000_auto_res.lean"
        staged_ok.write_text("theorem auto_res : True := trivial\n", encoding="utf-8")
        bundle_ok = self.cfg.paths.handoff_pending / "20261229T000000_auto_res.json"
        bundle_ok.write_text(
            json.dumps(
                {
                    "problem": "auto-res",
                    "worker": "a",
                    "proof_stage": staged_ok.name,
                    "rel_path": "proofs/auto-res.lean",
                }
            ),
            encoding="utf-8",
        )
        sub_oma_ok = self.cfg.paths.submitter_oma("submitter")
        (sub_oma_ok / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma_ok / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ok_stub_single = _make_stub_backend()
        ok_stub_single.name = "local"

        def _local_verify_ok(req: object, *args: object, **kwargs: object) -> VerifyResult:
            bdir = sub_oma_ok / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "local.tsv").write_text("2026-12-29T00:00:00Z\tlocal\tproofs/auto-res.lean\n", encoding="utf-8")
            return VerifyResult(0, 0.01, 0.0, "ok", "local")

        ok_stub_single.verify.side_effect = _local_verify_ok
        with mock.patch.object(submitter, "load_backend", return_value=ok_stub_single), mock.patch.object(
            submitter, "check_live_race_status", return_value=({}, True, "")
        ), mock.patch.object(submitter, "_run_oma_send", return_value=(0, "ok")):
            submitter.run_submitter_daemon(self.cfg, once=True)
        closed_res = [
            b for b in list_rescue_bundles(self.cfg, include_claimed=True, include_closed=True)
            if b.get("problem_id") == "auto-res"
        ]
        self.assertEqual(len(closed_res), 1, closed_res)
        self.assertEqual(closed_res[0]["status"], "solved")
        self.assertFalse((self.cfg.paths.rescue_dir / "auto-res.lean").exists())

        # Stage a valid single proof bundle and mock backend verify returning exit 75
        staged = self.cfg.paths.handoff_pending / "20261229T000002_p75.lean"
        staged.write_text("theorem p75 : True := trivial\n", encoding="utf-8")
        bundle = self.cfg.paths.handoff_pending / "20261229T000002_p75.json"
        bundle.write_text(
            json.dumps(
                {
                    "problem": "p75",
                    "worker": "a",
                    "proof_stage": staged.name,
                    "rel_path": "proofs/p75.lean",
                }
            ),
            encoding="utf-8",
        )
        stub = _make_stub_backend()
        stub.verify.return_value = VerifyResult(75, 0.01, 0.0, "REMOTE_UNAVAILABLE", "stub")
        with mock.patch.object(submitter, "load_backend", return_value=stub), mock.patch.object(
            submitter, "check_live_race_status", return_value=({}, True, "")
        ), mock.patch.object(submitter, "_run_oma_send", return_value=(0, "ok")):
            submitter.run_submitter_daemon(self.cfg, once=True)
        self.assertTrue(bundle.is_file())
        self.assertFalse((self.cfg.paths.handoff_failed / bundle.name).exists())
        self.assertFalse((self.cfg.paths.submitter_oma("submitter") / "proofs" / "p75.lean").exists())

        # Invalid/malformed atomic bundle metadata is quarantined cleanly to handoff/failed/
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        item_file = self.cfg.paths.handoff_pending / "20261229T000001_pe.lean"
        item_file.write_text("theorem pe : True := trivial\n", encoding="utf-8")
        claimed = self.cfg.paths.handoff_processing / "20261229T000001_atomic.json"
        claimed.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "bundle_type": "atomic_multi",
            "worker": "a",
            "items": [{"problem": "pe", "kind": "proof", "rel_path": "proofs/pe.lean", "proof_stage": item_file.name}],
        }
        claimed.write_text(json.dumps(meta), encoding="utf-8")
        ok_stub = _make_stub_backend()
        with mock.patch.object(submitter, "_materialize_cached_batch_item", side_effect=RuntimeError("git hash-object -w failed")), mock.patch.object(
            submitter, "_check_upstream_conflicts", return_value=[]
        ):
            ok_b, _ = submitter._process_atomic_multi_bundle(
                self.cfg, ok_stub, "submitter", sub_oma, sub_fc, claimed, claimed.name, meta
            )
        self.assertFalse(ok_b)
        self.assertTrue((self.cfg.paths.handoff_failed / claimed.name).exists())
        self.assertFalse((self.cfg.paths.submitter_oma("submitter") / "proofs" / "pe.lean").exists())


class ControlPlaneTests(_FleetTestBase):
    def test_mcp_unc_rejection_before_lstat_and_reserved_names(self) -> None:
        unc = r"\\127.0.0.1\nonexistent\x.lean"
        with mock.patch.object(os, "lstat", side_effect=AssertionError("lstat called on UNC")) as m_lstat, mock.patch.object(
            Path, "resolve", side_effect=AssertionError("resolve called on UNC")
        ) as m_res:
            with self.assertRaises(ValueError):
                _resolve_workspace_path(self.cfg, unc)
        self.assertEqual(m_lstat.call_count, 0)
        self.assertEqual(m_res.call_count, 0)

        disp = FleetMcpDispatcher(self.cfg)
        for bad_pid in ("CON", "NUL.H1"):
            resp = disp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fleet_claim", "arguments": {"worker": "a", "problem_id": bad_pid}},
                }
            )
            self.assertTrue(resp.get("result", {}).get("isError"), resp)
            self.assertIn("reserved", resp["result"]["content"][0]["text"].lower())

    def test_registry_venv_no_resolve_bom_antigravity_and_msix_sorting(self) -> None:
        # Symlinked venv sys.executable must not be .resolve()'d before locating sibling lts-fleet
        fake_py = self.ws / ".venv" / "bin" / "python"
        fake_py.parent.mkdir(parents=True, exist_ok=True)
        fake_py.write_text("", encoding="utf-8")
        fake_cli = fake_py.parent / "lts-fleet"
        fake_cli.write_text("#!/bin/sh\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(fake_cli, 0o755)
        with mock.patch.object(sys, "executable", str(fake_py)), mock.patch.object(
            Path, "resolve", side_effect=AssertionError("must not resolve venv sys.executable")
        ), mock.patch("shutil.which", return_value=None):
            cmd, _ = harness_registry._resolve_lts_fleet_command(self.cfg)
        self.assertEqual(Path(cmd), fake_cli)

        # UTF-8 BOM JSON and TOML configs merge cleanly
        json_cfg = self.ws / "mcp_bom.json"
        json_cfg.write_bytes(b'\xef\xbb\xbf{"mcpServers": {"other": {"command": "x"}}}\n')
        entry = harness_registry.build_mcp_server_entry(self.cfg)
        res_j = harness_registry._merge_json_mcp_file(json_cfg, entry, dry_run=False)
        self.assertTrue(res_j["ok"] if "ok" in res_j else res_j["written"])
        parsed_j = json.loads(json_cfg.read_text(encoding="utf-8-sig"))
        self.assertIn("other", parsed_j["mcpServers"])

        toml_cfg = self.ws / "codex_bom.toml"
        toml_cfg.write_bytes(b'\xef\xbb\xbfmodel = "o3"\n')
        res_t = harness_registry._merge_toml_mcp_file(toml_cfg, entry, dry_run=False)
        self.assertTrue(res_t["written"])
        self.assertIn('model = "o3"', toml_cfg.read_text(encoding="utf-8-sig"))

        # Antigravity user scope must not return workspace .antigravity/mcp.json as config_path
        ag_res = harness_registry.register_harness_mcp(self.cfg, "antigravity", scope="user", dry_run=True)
        self.assertNotIn(".antigravity", ag_res.get("config_path", ""))
        self.assertNotIn("`snippet`", ag_res.get("message", ""))
        cli_buf = io.StringIO()
        with contextlib.redirect_stdout(cli_buf):
            rc_ag = cli_main(["--config", str(self.cfg_path), "harness", "register", "antigravity", "--scope", "user"])
        self.assertEqual(rc_ag, 0)
        self.assertIn("mcpServers", cli_buf.getvalue())

        # MSIX numeric version sort picks 1.10.0 over 1.9.0
        pf = self.ws / "ProgramFiles"
        for ver in ("1.9.0", "1.10.0"):
            exe = pf / "WindowsApps" / f"OpenAI.Codex_{ver}_x64__abc" / "app" / "resources" / "codex.exe"
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.write_bytes(b"")
        harness_registry._CODEX_APPX_CACHE.clear()
        with mock.patch.object(sys, "platform", "win32"), mock.patch.dict(os.environ, {"ProgramFiles": str(pf)}):
            picked = harness_registry._resolve_windowsapps_codex_binary()
        self.assertIsNotNone(picked)
        self.assertIn("1.10.0", str(picked))

    def test_mcp_rescue_cooldown_overseer_race_audit_and_events_safety(self) -> None:
        draft = self.ws / "r_mcp.lean"
        draft.write_text("lemma h : True := trivial\ntheorem m : True := by sorry\n", encoding="utf-8")
        self.assertTrue(create_rescue_bundle(self.cfg, "b", "r-mcp-1", draft)["ok"])
        set_worker_cooldown(self.cfg, worker="a", seconds=600, reason="quota")
        disp = FleetMcpDispatcher(self.cfg)
        resp = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fleet_next_targets", "arguments": {"worker": "a", "kind": "rescue"}},
            }
        )
        result_text = resp["result"]["content"][0]["text"]
        payload = json.loads(result_text)
        self.assertEqual(payload["targets"], [])

        # overseer.run_race_check: state=on_main, api_ok=False unverified no-touch, refuted=True
        self.assertTrue(claim_problem(self.cfg, "b", "p3", skip_remote_check=True).ok)
        self.assertTrue(claim_problem(self.cfg, "c", "p4", skip_remote_check=True).ok)
        taken = {"p3": {"state": "on_main", "by": "testuser"}, "p4": {"state": "on_main", "by": "alice"}}
        with mock.patch("lts_fleet.claims.query_pending_earliest_status", return_value=({}, True, "")), mock.patch(
            "lts_fleet.claims.query_desk_taken", return_value=(taken, True, "")
        ), mock.patch.object(overseer, "_batch_local_upstream_merged", return_value={}):
            rc_res = overseer.run_race_check(self.cfg, check_problem_meta=False, use_cache=False)
        by_pid = {item["problem"]: item for item in rc_res["raced"]}
        self.assertTrue(by_pid["p3"]["permanent"])
        self.assertTrue(by_pid["p4"]["permanent"])
        self.assertIn("already on main", by_pid["p3"]["reason"])
        self.assertIn("already on main", by_pid["p4"]["reason"])

        self.assertTrue(claim_problem(self.cfg, "d", "p5", skip_remote_check=True).ok)
        p5_lk = self.cfg.paths.claims_dir / "p5.lock"
        old_mt = time.time() - 300
        os.utime(p5_lk, (old_mt, old_mt))
        before_ns = p5_lk.stat().st_mtime_ns
        with mock.patch("lts_fleet.claims.query_pending_earliest_status", return_value=({}, False, "HTTP 503")), mock.patch(
            "lts_fleet.claims.query_desk_taken", return_value=({}, True, "")
        ), mock.patch.object(overseer, "_batch_local_upstream_merged", return_value={}):
            uv_res = overseer.run_race_check(self.cfg, touch_unraced=True, check_problem_meta=False, use_cache=False)
        self.assertFalse(uv_res["api_ok"])
        self.assertTrue(any(u["problem"] == "p5" for u in uv_res["unverified"]))
        self.assertEqual(p5_lk.stat().st_mtime_ns, before_ns)

        # refuted=True from /api/problems flags the lock permanently
        with mock.patch("lts_fleet.claims.query_pending_earliest_status", return_value=({}, True, "")), mock.patch(
            "lts_fleet.claims.query_desk_taken", return_value=({}, True, "")
        ), mock.patch.object(overseer, "_batch_local_upstream_merged", return_value={}), mock.patch.object(
            overseer, "fetch_problem_meta", return_value={"id": "p5", "refuted": True}
        ), mock.patch.object(overseer, "check_reported_solved_elsewhere", return_value=None):
            ref_res = overseer.run_race_check(self.cfg, check_problem_meta=True, use_cache=False)
        ref_by_pid = {item["problem"]: item for item in ref_res["raced"]}
        self.assertIn("p5", ref_by_pid)
        self.assertTrue(ref_by_pid["p5"]["permanent"])
        self.assertIn("refuted", ref_by_pid["p5"]["reason"].lower())

        # overseer.run_audit passes bounded since_epoch > 0
        seen_since: list[float] = []
        orig_re = overseer.read_events

        def _spy_read_events(cfg: FleetConfig, since_epoch: float = 0.0, max_lines: int = 5000) -> list[dict]:
            seen_since.append(since_epoch)
            return orig_re(cfg, since_epoch=since_epoch, max_lines=max_lines)

        with mock.patch.object(overseer, "read_events", side_effect=_spy_read_events):
            overseer.run_audit(self.cfg, read_only=True)
        self.assertTrue(seen_since)
        self.assertTrue(all(s > 0.0 for s in seen_since), seen_since)

        # events.py safely skips non-dict JSON and bool/invalid ts_epoch
        self.assertIsNone(_parse_ts_epoch({"ts_epoch": True}))
        self.assertIsNone(_parse_ts_epoch({"ts_epoch": False}))
        self.assertIsNone(_parse_ts_epoch({"ts_epoch": "bad"}))
        self.assertIsNone(_parse_ts_epoch({"ts_epoch": float("nan")}))
        self.assertEqual(_parse_ts_epoch({"ts_epoch": 123.5}), 123.5)

        ev_file = self.cfg.paths.events_file
        ev_file.write_text(
            '[]\nnull\n{"ts_epoch": true, "kind": "bad"}\n{"ts_epoch": '
            + str(time.time())
            + ', "kind": "ok_ev", "worker": "a"}\n',
            encoding="utf-8",
        )
        evs = read_events(self.cfg, since_epoch=0.0, max_lines=50)
        self.assertTrue(any(e.get("kind") == "ok_ev" for e in evs))

        bus_file = self.cfg.paths.claims_dir / "armada_bus.jsonl"
        bus_file.write_text(
            '[]\n{"ts_epoch": "bad"}\n{"ts_epoch": '
            + str(time.time())
            + ', "type": "notice", "payload": {}}\n',
            encoding="utf-8",
        )
        bus_evs = read_bus_events(self.cfg, since_epoch=0.0, limit=50)
        self.assertIsInstance(bus_evs, list)


class Step4bSolverPipelineRegressions(_FleetTestBase):
    def test_remote_ssh_driver_bare_cr_imports_and_lint_base_ttl(self) -> None:
        src = ssh_offload._REMOTE_SSH_DRIVER
        marker = "def is_tree_fresh("
        idx = src.find(marker)
        ns: dict[str, object] = {"__name__": "remote_cr_test"}
        exec(compile(src[:idx], "<remote_ssh_driver_cr>", "exec"), ns)
        sample = "-- c\rimport FormalConjectures.A\rimport OMAReductions.R_A"
        self.assertEqual(ns["extract_lean_imports"](sample), ["FormalConjectures.A", "OMAReductions.R_A"])

        # _resolve_lint_base_cached expires after 10s TTL even on same-size same-mtime ref rewrite
        git_dir = self.oma_root / ".git"
        ref_dir = git_dir / "refs" / "heads"
        ref_dir.mkdir(parents=True, exist_ok=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (ref_dir / "main").write_text(("a" * 40) + "\n", encoding="utf-8")
        lean_ops._LINT_BASE_CACHE.clear()
        now_mono = [100.0]
        shas = iter(["1" * 40, "2" * 40])
        spy_fn = lambda *a, **k: next(shas)
        with mock.patch.object(lean_ops, "resolve_upstream_sha", spy_fn), mock.patch.object(
            lean_ops, "_ORIG_RESOLVE_UPSTREAM_SHA", spy_fn
        ), mock.patch.object(lean_ops.time, "monotonic", side_effect=lambda: now_mono[0]):
            r1 = lean_ops._resolve_lint_base_cached(self.oma_root, "git")
            now_mono[0] = 105.0
            r2 = lean_ops._resolve_lint_base_cached(self.oma_root, "git")
            now_mono[0] = 111.0
            r3 = lean_ops._resolve_lint_base_cached(self.oma_root, "git")
        self.assertEqual((r1, r2, r3), ("1" * 40, "1" * 40, "2" * 40))

    def test_inliner_and_auditor_step4b_bypasses(self) -> None:
        self.assertFalse(inliner._is_internal_inlined_import("import OMAReductions.R_erdos_1_R2", "erdos-1", "erdos-1.R1"))
        self.assertFalse(inliner._is_internal_inlined_import("import OMAReductions.R_P_R2", "P", "P.R1"))
        self.assertTrue(inliner._is_internal_inlined_import("import OMAReductions.R_erdos_1_R1", "erdos-1", "erdos-1.R1"))
        self.assertTrue(inliner.validate_lean_fragment("H.lean", "alias OMA.S_foo := Nat.add\n", is_helper=True))
        self.assertTrue(inliner.validate_lean_fragment("H.lean", "coinductive OMA.S_foo : Prop\n", is_helper=True))
        self.assertTrue(inliner.validate_lean_fragment("H.lean", "theorem _root_ . foo : True := trivial\n"))
        imps, _ = inliner.extract_imports_and_body("import\nMathlib\ntheorem t : True := trivial")
        self.assertTrue(any("Mathlib" in i for i in imps), imps)

        self.assertEqual(auditor.audit_statement_text("p1", "import Mathlib\npublic def f : Nat := sorry\n")["severity"], "block")
        self.assertEqual(auditor.audit_statement_text("p1", "import Mathlib\nmeta def f : Nat := sorry\n")["severity"], "block")
        self.assertEqual(
            auditor.audit_statement_text("p1", "import Mathlib\nset_option autoImplicit true in def f : Nat := sorry\n")["severity"],
            "block",
        )
        self.assertNotEqual(
            auditor.audit_statement_text("p1", "import Mathlib\ndef f : Nat := 1\nexample : Nat := sorry\n")["severity"],
            "block",
        )
        self.assertEqual(auditor.audit_statement_text("p1", "import Mathlib\ntheorem t : (True) := trivial\n")["severity"], "block")
        self.assertEqual(auditor.audit_statement_text("p1", "import Mathlib\ntheorem t : _root_.True := trivial\n")["severity"], "block")
        self.assertNotIn(
            "mo_closed",
            auditor.audit_statement_text("mo-1", "import Mathlib\ntheorem t : 1 = 1 := rfl\n", metadata={"status": "not-closed"})["flags"],
        )
        res_unc = auditor.audit_statement_file("p1", Path(r"\\server\share\stmt.lean"))
        self.assertFalse(res_unc["ok"])
        (self.oma_root / "content" / "open_review.json").write_text(
            json.dumps({"flagged": ["mo-flag"]}), encoding="utf-8"
        )
        meta_or = auditor.load_statement_metadata("mo-flag", oma_root=self.oma_root)
        self.assertEqual(meta_or.get("open_review"), "flagged")

    def test_http_util_retry_after_pending_by_and_taken_schema(self) -> None:
        self.assertEqual(http_util._parse_retry_after_value("9" * 400), http_util._BACKOFF_MAX_SEC)
        self.assertEqual(http_util._parse_retry_after_value("1" * 5000), http_util._BACKOFF_MAX_SEC)
        self.assertEqual(http_util._parse_retry_after_value("Wed, 01 Jan 2020 00:00:00 GMT"), 0.0)

        # query_desk_taken rejects non-dict taken[pid] without poisoning cache
        with mock.patch.object(
            http_util,
            "http_get_text",
            return_value=(200, json.dumps({"ok": True, "taken": {"P1": "taken"}})),
        ):
            out, ok, err = http_util.query_desk_taken(["P1"], github_handle="alice", cfg=self.cfg, use_cache=True)
        self.assertFalse(ok)
        self.assertTrue(err)
        self.assertEqual(out, {})

        # query_pending_earliest_status isolates empty handle from named handle
        pr_payload = json.dumps({"earliest": {"proofs/p1.lean": {"by": "bob", "pr": 12}}})
        with mock.patch.object(http_util, "http_get_text", return_value=(200, pr_payload)) as m_get:
            http_util.query_pending_earliest_status(["proofs/p1.lean"], github_handle="", cfg=self.cfg, use_cache=True)
            http_util.query_pending_earliest_status(["proofs/p1.lean"], github_handle="alice", cfg=self.cfg, use_cache=True)
        self.assertEqual(m_get.call_count, 2)

    def test_discover_hyp_forms_rescue_sorryax_and_claims_on_main(self) -> None:
        for snippet in (
            "def H1 : Prop := True\ndef H2 : Prop := True\ndef «H3» : Prop := False",
            "def H1 : Prop := True\ndef H2 : Prop := True\npublic def H3 : Prop := False",
            "def H1 : Prop := True; def H3 : Prop := False\ndef H2 : Prop := True",
            "def H1 : Prop := True\ndef H2 : Prop := True\nset_option autoImplicit true in def H3 : Prop := False",
            "def H1 : Prop := True\ndef H2 : Prop := True\nprivate @[simp] def H3 : Prop := False",
            "def H1 : Prop := True\ndef H2 : Prop := True\ninductive H3 : Prop where",
            "def H1 : Prop := True\ndef H2 : Prop := True\nstructure H3 : Prop where",
        ):
            _, clean = discover._extract_hypothesis_bodies_with_status(snippet)
            self.assertFalse(clean, snippet)

        bad_ax = rescue.analyze_partial_lean("theorem h : False := sorryAx _ false\n")
        self.assertEqual(bad_ax["proven_helper_count"], 0)
        self.assertFalse(bad_ax["has_meaningful_progress"])
        with self.assertRaises(ValueError):
            rescue._validate_single_filename("CON.lean")

        # Claimed rescue rejects equal-score overwrite by another worker
        d1 = self.ws / "eq1.lean"
        d1.write_text("lemma h : True := trivial\ntheorem m : True := by sorry\n", encoding="utf-8")
        self.assertTrue(create_rescue_bundle(self.cfg, "a", "eq-resc", d1)["ok"])
        claimed_res = claim_rescue_bundle(self.cfg, "a", "eq-resc")
        self.assertIsNotNone(claimed_res)
        self.assertEqual(claimed_res.get("status"), "claimed")
        d2 = self.ws / "eq2.lean"
        d2.write_text("lemma h : True := trivial\ntheorem m : True := by sorry\n", encoding="utf-8")
        r_eq = create_rescue_bundle(self.cfg, "b", "eq-resc", d2)
        self.assertFalse(r_eq["ok"], r_eq)

        # check_live_race_status recognizes state="on_main" even when kind="taken"
        with mock.patch.object(claims, "query_pending_earliest_status", return_value=({}, True, "")), mock.patch.object(
            claims, "query_desk_taken", return_value=({"m1": {"kind": "taken", "state": "on_main", "by": "bob"}}, True, "")
        ):
            raced, ok, _ = check_live_race_status(self.cfg, ["m1"], include_desk_taken=True, update_cache=True)
        self.assertTrue(ok)
        self.assertIn("m1", raced)
        self.assertTrue(claims._SORRY_AX_REASON_RE.search("depends on sorryAx"))
        self.assertTrue(claims._SORRY_AX_REASON_RE.search("contains sorryAx"))

    def test_submitter_done_index_seed_claimed_ns_and_single_rollback(self) -> None:
        # Unseeded legacy done/*.json is backfilled once even when done_index.txt is 0-byte
        done_dir = self.cfg.paths.handoff_done
        done_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.handoff_done_index.write_text("", encoding="utf-8")
        (done_dir / "1700000000_1_abcdef_solver-a_LegacyDone.json").write_text(
            json.dumps({"bundle_type": "single", "problem": "LegacyDone"}), encoding="utf-8"
        )
        b_idx = claims.load_sibling_batch_index(self.cfg)
        self.assertIsNotNone(claims.find_sibling_batch_hit(self.cfg, "LegacyDone", batch_index=b_idx), b_idx)
        self.assertTrue((done_dir.parent / ".done_index_seeded").is_file())

        # _ensure_atomic_parent_locks writes nanosecond claimed_ns
        ok_p, created, err_p = submitter._ensure_atomic_parent_locks(self.cfg, "a", ["p-ns.R1", "p-ns.R1.H1"])
        self.assertTrue(ok_p, err_p)
        self.assertTrue(created)
        for pid in created:
            lp = self.cfg.paths.claims_dir / f"{pid}.lock"
            meta = json.loads(lp.read_text(encoding="utf-8"))
            self.assertIsInstance(meta.get("claimed_ns"), int)
            self.assertGreater(meta["claimed_ns"], 10**18)

    def test_submitter_skips_conflicting_atomic_root_to_verify_disjoint_item(self) -> None:
        from lts_fleet.resources import host_boot_id, process_start_id

        tdir = self.cfg.paths.atomic_tickets_dir
        tdir.mkdir(parents=True, exist_ok=True)
        now_ns = time.time_ns()
        ticket = tdir / f"{now_ns:020d}_{os.getpid()}_deadbeef.ticket"
        ticket.write_text(
            json.dumps(
                {
                    "label": "atomic:submitter-8:rootA",
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "ts_ns": now_ns,
                    "ts_epoch": time.time(),
                    "conflict_key": "rootA",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertIn("rootA", submitter._active_atomic_conflict_keys(self.cfg))

        # Pending atomic bundle for rootA (older) + disjoint single proof for rootB (newer)
        pend = self.cfg.paths.handoff_pending
        pend.mkdir(parents=True, exist_ok=True)
        a_lean = pend / "1700000001_rootA.lean"
        a_lean.write_text("theorem a : True := trivial\n", encoding="utf-8")
        a_json = pend / "1700000001_1_aaa_solver-c_rootA__atomic.json"
        a_json.write_text(
            json.dumps(
                {
                    "bundle_type": "atomic_multi",
                    "bundle_root": "rootA",
                    "worker": "c",
                    "items": [{"problem_id": "rootA.R1.H1", "rel_path": "proofs/rootA.R1.H1.lean", "stage": a_lean.name}],
                }
            ),
            encoding="utf-8",
        )
        b_lean = pend / "1700000002_rootB.lean"
        b_lean.write_text("theorem b : True := trivial\n", encoding="utf-8")
        b_json = pend / "1700000002_2_bbb_solver-d_rootB.json"
        b_json.write_text(
            json.dumps(
                {
                    "problem": "rootB",
                    "worker": "d",
                    "proof_stage": b_lean.name,
                    "rel_path": "proofs/rootB.lean",
                }
            ),
            encoding="utf-8",
        )

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub = _make_stub_backend()
        stub.name = "local"

        def _ok_verify(req: object, *args: object, **kwargs: object) -> VerifyResult:
            bdir = sub_oma / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / "local.tsv").write_text("2027-01-01T00:00:00Z\tlocal\tproofs/rootB.lean\n", encoding="utf-8")
            return VerifyResult(0, 0.01, 0.0, "ok", "local")

        stub.verify.side_effect = _ok_verify
        with mock.patch.object(submitter, "load_backend", return_value=stub), mock.patch.object(
            submitter, "check_live_race_status", return_value=({}, True, "")
        ), mock.patch.object(submitter, "_run_oma_send", return_value=(0, "ok")):
            submitter.run_submitter_daemon(self.cfg, once=True)

        # rootB was claimed and processed while conflicting atomic bundle rootA stayed in pending/
        self.assertFalse(b_json.exists())
        self.assertTrue(a_json.is_file())

    def test_correction_ancestor_statements_materialized_for_lint_and_remote_verify(self) -> None:
        import base64
        from lts_fleet.backends import _collect_verify_prereqs
        from lts_fleet.lean_ops import correction_ancestor_ids, run_upstream_lint

        self.assertEqual(correction_ancestor_ids("oeis-a347708"), [])
        self.assertEqual(correction_ancestor_ids("oeis-a347708-c1"), [])
        self.assertEqual(correction_ancestor_ids("oeis-a347708-c2"), ["oeis-a347708"])
        self.assertEqual(correction_ancestor_ids("oeis-a347708-c3"), ["oeis-a347708", "oeis-a347708-c2"])

        repo = self.ws / "sparse_oma"
        (repo / "statements").mkdir(parents=True)
        (repo / "proofs").mkdir(parents=True)
        (repo / "tools").mkdir(parents=True)
        (repo / "data").mkdir(parents=True)
        fc = self.ws / "sparse_fc"
        fc.mkdir(parents=True)

        parent_txt = "theorem orig : True := trivial\n"
        parent_p = repo / "statements" / "oeis-a347708.lean"
        parent_p.write_text(parent_txt, encoding="utf-8", newline="\n")
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "add", "statements/oeis-a347708.lean"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "add parent"], check=True, capture_output=True)

        # Simulate sparse checkout: parent exists only in git main, absent from disk
        parent_p.unlink()
        self.assertFalse(parent_p.exists())

        child_txt = "-- corrects: oeis-a347708\ntheorem fixed : True := trivial\n"
        child_p = repo / "statements" / "oeis-a347708-c2.lean"
        child_p.write_text(child_txt, encoding="utf-8", newline="\n")
        proof_p = repo / "proofs" / "oeis-a347708-c2.lean"
        proof_p.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8", newline="\n")

        # 1. _collect_verify_prereqs fetches missing parent from git main
        prereqs = _collect_verify_prereqs(repo, fc, proof_p)
        by_rel = {p["rel"]: base64.b64decode(p["b64"]).decode("utf-8") for p in prereqs}
        self.assertEqual(by_rel.get("oma:statements/oeis-a347708-c2.lean"), child_txt)
        self.assertEqual(by_rel.get("oma:statements/oeis-a347708.lean"), parent_txt)

        # 2. run_upstream_lint temporarily materializes parent and removes it afterward
        (repo / "data" / "catalog.json").write_text("{}", encoding="utf-8")
        (repo / "tools" / "lint.py").write_text(
            "import pathlib, sys\n"
            "assert pathlib.Path('statements/oeis-a347708.lean').is_file(), 'missing parent'\n"
            "print('ok')\n",
            encoding="utf-8",
        )
        rc, out = run_upstream_lint(self.cfg, repo, proof_p, lint_base="")
        self.assertEqual(rc, 0, out)
        self.assertIn("ok", out)
        self.assertFalse(parent_p.exists(), "temporary ancestor statement should be cleaned up after lint")

    def test_remote_verify_tracks_oma_statement_and_agy_prompt_discipline(self) -> None:
        from lts_fleet.backends import http_worker, ssh_offload
        from lts_fleet.config import FleetConfig
        from lts_fleet.setup_init import _render_solver_prompt
        import inspect

        # Both remote verify paths git-index-track materialized oma:statements/*.lean
        ssh_src = inspect.getsource(ssh_offload)
        http_src = inspect.getsource(http_worker)
        for label, src in (("ssh_offload", ssh_src), ("http_worker", http_src)):
            self.assertIn('rel.startswith("oma:statements/")', src, label)
            self.assertIn('"--error-unmatch"', src, label)
            self.assertIn('"--sparse"', src, label)

        # Prompt discipline added for antigravity and omitted for codex
        agy_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "pools": [
                    {"name": "agy", "harness": "antigravity", "workers": 1, "worker_names": ["y"]},
                    {"name": "cdx", "harness": "codex", "workers": 1, "worker_names": ["a"]},
                ],
                "submission": {"mode": "site", "submitters": 1},
            },
            self.cfg.config_path,
        )
        agy_p = _render_solver_prompt(agy_cfg, "# Solver <WORKER_ID>\nbody\n", "y", workers=["y", "a"], lease_note="")
        cdx_p = _render_solver_prompt(agy_cfg, "# Solver <WORKER_ID>\nbody\n", "a", workers=["y", "a"], lease_note="")
        self.assertIn("Antigravity Execution Discipline", agy_p)
        self.assertIn("Do NOT call `search_web` during routine screening", agy_p)
        self.assertNotIn("Antigravity Execution Discipline", cdx_p)


if __name__ == "__main__":
    unittest.main()
