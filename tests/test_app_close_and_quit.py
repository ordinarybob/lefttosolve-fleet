"""Regression tests for unambiguous app close, Quit, and tray stop semantics."""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from lts_fleet import gui_server, service as service_mod, tray
from lts_fleet.config import FleetConfig
from lts_fleet.service import FleetService


def _make_workspace(tmp_dir: Path) -> tuple[Path, Path]:
    ws = tmp_dir / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "fleet.config.json"
    cfg = FleetConfig(
        {
            "schema_version": 2,
            "github_handle": "testuser",
            "workspace_dir": str(ws),
            "pools": [
                {
                    "name": "default",
                    "harness": "antigravity",
                    "model": "default",
                    "workers": 2,
                    "worker_names": ["a", "b"],
                    "tier": "any",
                }
            ],
            "submission": {"mode": "site", "submitters": 1},
            "aggressiveness": "balanced",
        },
        cfg_path,
    )
    cfg.save()
    return ws, cfg_path


def _post_json(
    port: int,
    path: str,
    body: dict[str, object],
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request("POST", path, body=json.dumps(body).encode("utf-8"), headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _get_json(
    port: int,
    path: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class TestAppCloseAndQuit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="lts_close_quit_")
        self.tmp_dir = Path(self._tmp.name)
        self.ws, self.cfg_path = _make_workspace(self.tmp_dir)
        self.prefs_path = self.tmp_dir / "ui_prefs.json"
        self.inst_dir = self.tmp_dir / "ui_inst"
        self.inst_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "LTS_UI_PREFS_PATH": str(self.prefs_path),
                "LTS_GUI_INSTANCE_DIR": str(self.inst_dir),
                "LOCALAPPDATA": str(self.inst_dir),
            },
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def _start_raw_server(self) -> tuple[gui_server.FleetGuiServer, threading.Thread]:
        srv = gui_server.create_gui_server(self.cfg_path, host="127.0.0.1", port=0)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.assertTrue(srv._serving_event.wait(timeout=2.0))
        return srv, t

    def _stop_raw_server(self, srv: gui_server.FleetGuiServer, t: threading.Thread) -> None:
        try:
            srv.shutdown()
        except Exception:
            pass
        t.join(timeout=3.0)
        srv.server_close()

    def test_ui_prefs_close_behavior_sanitization(self) -> None:
        svc = FleetService(self.cfg_path)
        self.assertEqual(service_mod._sanitize_ui_prefs({"close_behavior": "stop_and_quit"}), {"close_behavior": "stop_and_quit"})
        self.assertEqual(service_mod._sanitize_ui_prefs({"close_behavior": "KEEP_RUNNING"}), {"close_behavior": "keep_running"})
        self.assertEqual(service_mod._sanitize_ui_prefs({"close_behavior": "invalid_mode"}), {})
        self.assertEqual(service_mod._sanitize_ui_prefs({"close_behavior": True}), {})

        saved = svc.save_ui_prefs({"close_behavior": "keep_running"})
        self.assertTrue(saved["ok"])
        self.assertEqual(svc.get_ui_prefs()["close_behavior"], "keep_running")
        saved2 = svc.save_ui_prefs({"close_behavior": "stop_and_quit"})
        self.assertTrue(saved2["ok"])
        self.assertEqual(svc.get_ui_prefs()["close_behavior"], "stop_and_quit")

    def test_api_shutdown_defaults_to_stop_fleet_true(self) -> None:
        srv, t = self._start_raw_server()
        try:
            with mock.patch.object(
                srv.service,
                "stop_daemons",
                return_value={"ok": True, "daemons": [], "overseers": {"ok": True}, "pools": {"ok": True}},
            ) as m_stop:
                st, data = _post_json(
                    srv.bound_port,
                    "/api/shutdown",
                    {},
                    headers={"X-LTS-Token": srv.auth_token},
                )
            self.assertEqual(st, 200)
            self.assertTrue(data["ok"])
            self.assertTrue(data["stopping"])
            self.assertTrue(data["stop_fleet"])
            self.assertTrue(srv.stop_event.is_set())
            m_stop.assert_called_once_with(
                only="all",
                timeout_sec=10.0,
                include_overseers=True,
                include_pools=True,
            )
        finally:
            self._stop_raw_server(srv, t)

    def test_api_shutdown_stop_fleet_false_skips_stop_daemons(self) -> None:
        srv, t = self._start_raw_server()
        try:
            with mock.patch.object(srv.service, "stop_daemons") as m_stop:
                st, data = _post_json(
                    srv.bound_port,
                    "/api/shutdown",
                    {"stop_fleet": False},
                    headers={"X-LTS-Token": srv.auth_token},
                )
            self.assertEqual(st, 200)
            self.assertTrue(data["ok"])
            self.assertTrue(data["stopping"])
            self.assertFalse(data["stop_fleet"])
            self.assertTrue(srv.stop_event.is_set())
            m_stop.assert_not_called()
        finally:
            self._stop_raw_server(srv, t)

    def test_api_shutdown_stop_failure_keeps_server_alive(self) -> None:
        srv, t = self._start_raw_server()
        try:
            with mock.patch.object(
                srv.service,
                "stop_daemons",
                return_value={"ok": False, "error": "solver-a refused to stop"},
            ) as m_stop:
                st, data = _post_json(
                    srv.bound_port,
                    "/api/shutdown",
                    {"stop_fleet": True},
                    headers={"X-LTS-Token": srv.auth_token},
                )
            self.assertEqual(st, 200)
            self.assertFalse(data["ok"])
            self.assertFalse(data["stopping"])
            self.assertTrue(data["stop_fleet"])
            self.assertIn("solver-a refused to stop", str(data["error"]))
            self.assertFalse(srv.stop_event.is_set())
            m_stop.assert_called_once()
        finally:
            self._stop_raw_server(srv, t)

    def test_api_shutdown_rejects_non_bool_stop_fleet(self) -> None:
        srv, t = self._start_raw_server()
        try:
            with mock.patch.object(srv.service, "stop_daemons") as m_stop:
                st, data = _post_json(
                    srv.bound_port,
                    "/api/shutdown",
                    {"stop_fleet": "yes"},
                    headers={"X-LTS-Token": srv.auth_token},
                )
            self.assertEqual(st, 400)
            self.assertFalse(data["ok"])
            self.assertFalse(srv.stop_event.is_set())
            m_stop.assert_not_called()
        finally:
            self._stop_raw_server(srv, t)

    def _run_managed_server(
        self,
        *,
        stop_daemons_side_effect: object = None,
        tray_obj: object = None,
        grace_sec: float = 0.35,
    ) -> tuple[
        threading.Thread,
        list[gui_server.FleetGuiServer],
        list[dict[str, object]],
        list[contextlib.AbstractContextManager[object]],
    ]:
        orig_create = gui_server.create_gui_server
        srv_box: list[gui_server.FleetGuiServer] = []
        stop_calls: list[dict[str, object]] = []

        def _wrap_create(*args: object, **kwargs: object) -> gui_server.FleetGuiServer:
            s = orig_create(*args, **kwargs)

            def _fake_stop(**skw: object) -> dict[str, object]:
                stop_calls.append(dict(skw))
                if callable(stop_daemons_side_effect):
                    return stop_daemons_side_effect(**skw)  # type: ignore[misc]
                return {"ok": True, "daemons": [], "overseers": {"ok": True}, "pools": {"ok": True}}

            s.service.stop_daemons = _fake_stop  # type: ignore[method-assign]
            srv_box.append(s)
            return s

        patches: list[contextlib.AbstractContextManager[object]] = [
            mock.patch.object(gui_server, "_WINDOW_CLOSE_RELOAD_GRACE_SEC", grace_sec),
            mock.patch.object(gui_server, "_REOPEN_LAUNCH_GRACE_SEC", 0.05),
            mock.patch.object(gui_server, "create_gui_server", side_effect=_wrap_create),
            mock.patch.object(gui_server, "launch_ui_window", return_value=(True, "default-browser", None)),
            mock.patch.object(gui_server, "close_existing_ui_windows", return_value=0),
            mock.patch.object(gui_server, "_enum_ui_windows", return_value=[]),
            contextlib.redirect_stdout(io.StringIO()),
        ]
        if tray_obj is not None:
            patches.append(mock.patch.object(gui_server, "create_tray_controller", return_value=tray_obj))
        stack = contextlib.ExitStack()
        for p in patches:
            stack.enter_context(p)

        t = threading.Thread(
            target=gui_server.run_gui_server,
            kwargs={
                "config_path": self.cfg_path,
                "host": "127.0.0.1",
                "port": 0,
                "open_browser": True,
                "allow_multiple": False,
                "reuse_existing": False,
                "enable_tray": tray_obj is not None,
            },
            daemon=True,
        )
        t.start()
        dl = time.monotonic() + 5.0
        while (not srv_box or not srv_box[0]._serving_event.is_set()) and time.monotonic() < dl:
            time.sleep(0.02)
        self.assertEqual(len(srv_box), 1)
        msrv = srv_box[0]
        msrv.mark_ui_launch(False)
        msrv.ui_launch_grace_remaining = lambda ttl_sec=0.0: 0.0  # type: ignore[method-assign]
        orig_note_closing = msrv.note_ui_client_closing
        msrv.note_ui_client_closing = (  # type: ignore[method-assign]
            lambda *, tab_id="", grace_sec=None: orig_note_closing(
                tab_id=tab_id,
                grace_sec=(grace_sec if grace_sec is not None else grace_sec_val),
            )
        )
        grace_sec_val = grace_sec
        return t, srv_box, stop_calls, [stack]

    def test_window_close_stops_fleet_and_exits_by_default(self) -> None:
        t, srv_box, stop_calls, stacks = self._run_managed_server(grace_sec=0.35)
        msrv = srv_box[0]
        try:
            st, _ = _get_json(
                msrv.bound_port,
                "/api/bootstrap",
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-1"},
            )
            self.assertEqual(st, 200)
            st2, d2 = _post_json(
                msrv.bound_port,
                "/api/ui/client-closing",
                {"tab_id": "tab-1"},
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-1"},
            )
            self.assertEqual(st2, 200)
            self.assertTrue(d2["ok"])
            t.join(timeout=4.0)
            self.assertFalse(t.is_alive(), "Expected server to exit after window close")
            self.assertEqual(len(stop_calls), 1)
            self.assertTrue(stop_calls[0].get("include_overseers"))
            self.assertTrue(stop_calls[0].get("include_pools"))
        finally:
            msrv.stop_event.set()
            t.join(timeout=3.0)
            for s in stacks:
                s.__exit__(None, None, None)

    def test_window_reload_cancels_pending_shutdown(self) -> None:
        t, srv_box, stop_calls, stacks = self._run_managed_server(grace_sec=0.5)
        msrv = srv_box[0]
        try:
            _get_json(
                msrv.bound_port,
                "/api/bootstrap",
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-r"},
            )
            _post_json(
                msrv.bound_port,
                "/api/ui/client-closing",
                {"tab_id": "tab-r"},
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-r"},
            )
            # Reload hits GET / immediately before grace elapses
            st, _ = _get_json(msrv.bound_port, "/")
            self.assertEqual(st, 200)
            time.sleep(0.85)
            self.assertTrue(t.is_alive(), "Reload must cancel window-close shutdown")
            self.assertEqual(stop_calls, [])
        finally:
            msrv.stop_event.set()
            t.join(timeout=3.0)
            for s in stacks:
                s.__exit__(None, None, None)

    def test_multi_tab_close_waits_for_last_tab(self) -> None:
        t, srv_box, stop_calls, stacks = self._run_managed_server(grace_sec=0.35)
        msrv = srv_box[0]
        try:
            _get_json(
                msrv.bound_port,
                "/api/bootstrap",
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-a"},
            )
            _get_json(
                msrv.bound_port,
                "/api/bootstrap",
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-b"},
            )
            _post_json(
                msrv.bound_port,
                "/api/ui/client-closing",
                {"tab_id": "tab-a"},
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-a"},
            )
            time.sleep(0.65)
            self.assertTrue(t.is_alive(), "Closing one tab must not stop fleet while tab-b is live")
            self.assertEqual(stop_calls, [])

            _post_json(
                msrv.bound_port,
                "/api/ui/client-closing",
                {"tab_id": "tab-b"},
                headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-b"},
            )
            t.join(timeout=4.0)
            self.assertFalse(t.is_alive(), "Closing last tab must stop fleet and exit")
            self.assertEqual(len(stop_calls), 1)
        finally:
            msrv.stop_event.set()
            t.join(timeout=3.0)
            for s in stacks:
                s.__exit__(None, None, None)

    def test_window_close_keep_running_opt_in_shows_tray_notice_once(self) -> None:
        FleetService(self.cfg_path).save_ui_prefs({"close_behavior": "keep_running"})
        balloons: list[tuple[str, str, bool]] = []

        class _FakeTray:
            def start(self) -> bool:
                return True

            def stop(self) -> None:
                return None

            def _queue_balloon(self, title: str, msg: str, *, error: bool = False) -> None:
                balloons.append((title, msg, error))

        fake_snap = tray.TraySnapshot(
            True, "ws", str(self.ws), 2, 2, False, False, False, False, "running",
            pool_running_count=4, overseer_running_count=1,
        )
        t, srv_box, stop_calls, stacks = self._run_managed_server(
            tray_obj=_FakeTray(),
            grace_sec=0.3,
        )
        msrv = srv_box[0]
        try:
            with mock.patch("lts_fleet.tray.collect_tray_snapshot", return_value=fake_snap):
                _get_json(
                    msrv.bound_port,
                    "/api/bootstrap",
                    headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-bg"},
                )
                _post_json(
                    msrv.bound_port,
                    "/api/ui/client-closing",
                    {"tab_id": "tab-bg"},
                    headers={"X-LTS-Token": msrv.auth_token, "X-LTS-Tab-Id": "tab-bg"},
                )
                dl = time.monotonic() + 2.5
                while not balloons and time.monotonic() < dl:
                    time.sleep(0.05)
            self.assertTrue(t.is_alive(), "keep_running opt-in must leave server and tray alive")
            self.assertEqual(stop_calls, [])
            self.assertEqual(len(balloons), 1)
            self.assertIn("running in background", balloons[0][0].lower())
            self.assertIn("4 solvers", balloons[0][1])
            self.assertIn("Stop Fleet & Quit", balloons[0][1])
        finally:
            msrv.stop_event.set()
            t.join(timeout=3.0)
            for s in stacks:
                s.__exit__(None, None, None)

    def test_tray_menu_order_and_stop_fleet_stops_everything(self) -> None:
        # Only CLI solvers running (0 core daemons) still exposes Stop Fleet and Stop Fleet && Quit FIRST
        snap_cli_only = tray.TraySnapshot(
            True, "ws", str(self.ws), 0, 11, False, False, False, False, "running",
            pool_running_count=3, overseer_running_count=1,
        )
        spec = tray.build_tray_menu_spec(snap_cli_only)
        ids = [i.get("id") for i in spec if "id" in i]
        self.assertIn(tray.IDM_STOP_SERVICES, ids)
        stop_item = next(i for i in spec if i.get("id") == tray.IDM_STOP_SERVICES)
        self.assertEqual(stop_item["label"], "Stop Fleet")
        quit_stop_idx = next(idx for idx, i in enumerate(spec) if i.get("id") == tray.IDM_QUIT_STOP)
        quit_keep_idx = next(idx for idx, i in enumerate(spec) if i.get("id") == tray.IDM_QUIT_KEEP)
        self.assertLess(quit_stop_idx, quit_keep_idx, "Stop Fleet && Quit must appear before Close UI Only")
        self.assertEqual(spec[quit_stop_idx]["label"], "Stop Fleet && Quit")
        self.assertEqual(spec[quit_keep_idx]["label"], "Close UI Only (Keep Fleet Running)")

        if sys.platform == "win32":
            svc = mock.Mock()
            svc.stop_daemons.return_value = {"ok": True}
            svc.stop_pool.return_value = {"ok": True}
            svc.stop_overseers.return_value = {"ok": True}
            ctrl = tray.Win32TrayController(svc, on_open_ui=lambda: None, on_quit_gui=lambda: None)
            ctrl._hwnd = 0
            ctrl._safe_snapshot = lambda: snap_cli_only  # type: ignore[method-assign]
            ctrl.refresh_now = lambda: None  # type: ignore[method-assign]
            ctrl._dispatch_command(tray.IDM_STOP_SERVICES, snap_cli_only)
            dl = time.monotonic() + 2.0
            while not svc.stop_daemons.called and time.monotonic() < dl:
                time.sleep(0.02)
            # Wait for action lock release
            self.assertTrue(ctrl._action_lock.acquire(timeout=2.0))
            ctrl._action_lock.release()
            svc.stop_daemons.assert_called_once()
            svc.stop_pool.assert_called_once()
            svc.stop_overseers.assert_called_once()


if __name__ == "__main__":
    unittest.main()
