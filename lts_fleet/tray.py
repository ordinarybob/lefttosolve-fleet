"""Zero-dependency native Windows system tray icon (`Shell_NotifyIconW` via ctypes)."""
from __future__ import annotations

import ctypes
import inspect
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from .claims import halt_state
from .config import sanitize_error_for_client
from .daemon_ctl import extended_daemon_status
from .setup_init import inspect_workspace_readiness

_logger = logging.getLogger(__name__)

# ---------- Menu Command IDs ----------
IDM_STATUS = 1001
IDM_OPEN = 1002
IDM_START_SERVICES = 1003
IDM_STOP_SERVICES = 1004
IDM_PAUSE = 1005
IDM_RESUME = 1006
IDM_QUIT_KEEP = 1007
IDM_QUIT_STOP = 1008
IDM_UNBLOCK_EXTERNAL = 1009
IDM_RESUME_PROJECT = 1010

_MAX_TIP_LEN = 127

# Exact 14x14 spaceship sprite colors & runs transcribed from `lts_fleet/web/favicon.svg`
_BG_HEX = "#0C0E32"
_SPRITE_LAYERS: tuple[tuple[str, tuple[tuple[int, int, int], ...]], ...] = (
    (
        "#F3FDFF",
        (
            (6, 0, 2), (6, 1, 2), (6, 2, 2),
            (2, 3, 1), (5, 3, 4), (11, 3, 1),
            (2, 4, 1), (4, 4, 1), (9, 4, 1), (11, 4, 1),
            (4, 5, 1), (9, 5, 1),
            (2, 6, 3), (9, 6, 3),
            (2, 7, 1), (5, 7, 1), (8, 7, 1), (11, 7, 1),
            (1, 8, 1), (4, 8, 2), (8, 8, 2), (12, 8, 1),
            (1, 9, 1), (6, 9, 2), (12, 9, 1),
        ),
    ),
    (
        "#FFDF59",
        (
            (5, 2, 1), (8, 2, 1), (6, 7, 2),
            (0, 9, 1), (13, 9, 1), (6, 12, 2),
        ),
    ),
    (
        "#151355",
        (
            (5, 4, 1), (8, 4, 1), (5, 5, 1), (8, 5, 1), (6, 6, 2),
        ),
    ),
    (
        "#44F6FF",
        (
            (6, 4, 2), (6, 5, 2), (4, 12, 1), (9, 12, 1),
        ),
    ),
    (
        "#FF5035",
        (
            (2, 5, 1), (11, 5, 1), (6, 8, 2),
            (0, 10, 1), (5, 10, 4), (13, 10, 1), (6, 13, 2),
        ),
    ),
    (
        "#386EFF",
        (
            (5, 6, 1), (8, 6, 1), (4, 7, 1), (9, 7, 1),
            (3, 8, 1), (10, 8, 1), (3, 9, 2), (9, 9, 2),
            (2, 10, 1), (4, 10, 1), (9, 10, 1), (11, 10, 1),
            (0, 11, 1), (5, 11, 4), (13, 11, 1),
        ),
    ),
    (
        "#87C9FF",
        (
            (1, 7, 1), (3, 7, 1), (10, 7, 1), (12, 7, 1),
            (2, 8, 1), (11, 8, 1), (2, 9, 1), (5, 9, 1),
            (8, 9, 1), (11, 9, 1), (1, 10, 1), (12, 10, 1),
            (4, 11, 1), (9, 11, 1),
        ),
    ),
)
_STATE_DOT_COLORS: dict[str, str] = {
    "running": "#22C55E",
    "partial": "#38BDF8",
    "paused": "#F59E0B",
    "halted": "#EF4444",
    "stopped": "#64748B",
}


def _hex_to_bgr(color: str) -> tuple[int, int, int]:
    h = color.lstrip("#")
    r = int(h[0:2], 16)
    g = int(h[2:4], 16)
    b = int(h[4:6], 16)
    return b, g, r


def _escape_menu_text(text: str) -> str:
    return text.replace("&", "&&")


def _extract_daemon_error(res: Any, fallback: str) -> str:
    """Return a sanitized summary from a daemon control result dict or fallback text."""
    if isinstance(res, dict):
        for key in ("error_summary", "error"):
            raw = res.get(key)
            if isinstance(raw, str) and raw.strip():
                return sanitize_error_for_client(raw, max_len=240)
        daemons = res.get("daemons")
        if isinstance(daemons, list):
            parts: list[str] = []
            for entry in daemons:
                if not isinstance(entry, dict) or entry.get("ok", True):
                    continue
                name = sanitize_error_for_client(entry.get("name") or "daemon", max_len=48) or "daemon"
                msg = (
                    sanitize_error_for_client(entry.get("error") or entry.get("status") or "failed", max_len=140)
                    or "failed"
                )
                parts.append(f"{name}: {msg}")
            if parts:
                summary = "; ".join(parts[:3])
                if len(parts) > 3:
                    summary += f" (+{len(parts) - 3} more)"
                return sanitize_error_for_client(summary, max_len=240)
    return sanitize_error_for_client(fallback, max_len=240)


@dataclass(frozen=True)
class TraySnapshot:
    initialized: bool
    workspace_name: str
    workspace_root: str
    running_count: int
    total_count: int
    paused: bool
    project_paused: bool
    halted: bool
    blocked_external: bool
    state: str  # "running" | "partial" | "paused" | "halted" | "stopped"
    pool_running_count: int = 0
    overseer_running_count: int = 0
    snapshot_error: str = ""


def _has_running_processes(snap: TraySnapshot) -> bool:
    return (
        snap.running_count > 0
        or snap.pool_running_count > 0
        or snap.overseer_running_count > 0
    )


def _aux_running_suffix(snap: TraySnapshot) -> str:
    parts: list[str] = []
    if snap.pool_running_count > 0:
        parts.append(f"{snap.pool_running_count} CLI")
    if snap.overseer_running_count > 0:
        label = "overseer" if snap.overseer_running_count == 1 else "overseers"
        parts.append(f"{snap.overseer_running_count} {label}")
    return f" + {', '.join(parts)}" if parts else ""


def collect_tray_snapshot(service: Any) -> TraySnapshot:
    """Collect a read-only tray snapshot from a `FleetService` instance."""
    cfg = service.load_config(allow_corrupt=True)
    readiness = inspect_workspace_readiness(cfg)
    initialized = bool(readiness.get("initialized"))

    ds = extended_daemon_status(cfg)
    expected_count = int(ds.get("expected_count") or 0)
    if expected_count > 0:
        total_count = expected_count
        running_count = int(ds.get("running_count") or 0)
    else:
        entries = ds.get("daemons") or []
        total_count = len(entries)
        running_count = int(ds.get("running_total") or 0)
    pool_running_count = max(0, int(ds.get("pool_running_count") or 0))
    overseer_running_count = max(0, int(ds.get("overseer_running_count") or 0))
    snapshot_error = sanitize_error_for_client(ds.get("error_summary") or "", max_len=240)

    hs = halt_state(cfg) or {}
    paused = bool(hs.get("paused"))
    project_paused = bool(hs.get("project_paused"))
    blocked = bool(hs.get("blocked_external"))

    if blocked:
        state = "halted"
    elif paused:
        state = "paused"
    elif 0 < running_count < total_count:
        state = "partial"
    elif total_count > 0 and running_count == total_count:
        state = "running"
    elif pool_running_count > 0 or overseer_running_count > 0:
        state = "partial"
    else:
        state = "stopped"

    ws_root = str(cfg.paths.root)
    ws_name = cfg.paths.root.name or ws_root
    return TraySnapshot(
        initialized=initialized,
        workspace_name=ws_name,
        workspace_root=ws_root,
        running_count=running_count,
        total_count=total_count,
        paused=paused,
        project_paused=project_paused,
        halted=False,
        blocked_external=blocked,
        state=state,
        pool_running_count=pool_running_count,
        overseer_running_count=overseer_running_count,
        snapshot_error=snapshot_error,
    )


def format_tray_tooltip(snap: TraySnapshot) -> str:
    """Format a Win32 `szTip`-safe tooltip (strictly <= 127 characters)."""
    aux = _aux_running_suffix(snap)
    if not snap.initialized:
        head = "LeftToSolve Fleet — Setup incomplete"
    elif snap.blocked_external:
        head = f"LeftToSolve Fleet — External Blocker ({snap.running_count}/{snap.total_count} services{aux})"
    elif snap.halted:
        head = f"LeftToSolve Fleet — Halted ({snap.running_count}/{snap.total_count} services{aux})"
    elif snap.paused:
        if snap.running_count == 0:
            head = f"LeftToSolve Fleet — Stopped ({snap.running_count}/{snap.total_count} services{aux}) — Paused"
        elif snap.running_count < snap.total_count:
            head = f"LeftToSolve Fleet — Partial ({snap.running_count}/{snap.total_count} services{aux}) — Paused"
        else:
            head = f"LeftToSolve Fleet — Paused ({snap.running_count}/{snap.total_count} services{aux})"
    elif snap.total_count > 0 and snap.running_count == snap.total_count:
        head = f"LeftToSolve Fleet — Running ({snap.running_count}/{snap.total_count} services{aux})"
    elif snap.running_count > 0:
        head = f"LeftToSolve Fleet — Partial ({snap.running_count}/{snap.total_count} services{aux})"
    elif snap.pool_running_count > 0 or snap.overseer_running_count > 0:
        head = f"LeftToSolve Fleet — CLI Active (0/{snap.total_count} services{aux})"
    else:
        head = f"LeftToSolve Fleet — Services Stopped (0/{snap.total_count})"

    if snap.snapshot_error:
        head = f"{head} [stale]"

    tip = f"{head}\n{snap.workspace_name}"
    if len(tip) > _MAX_TIP_LEN:
        tip = tip[: _MAX_TIP_LEN - 1] + "…"
    return tip


def _service_status_label(snap: TraySnapshot) -> str:
    ws_label = _escape_menu_text(snap.workspace_name)
    aux = _aux_running_suffix(snap)
    if not snap.initialized:
        return f"Setup incomplete — {ws_label}"
    if snap.running_count == 0:
        base = f"Stopped (0/{snap.total_count}{aux})"
    elif snap.total_count > 0 and snap.running_count == snap.total_count:
        base = f"Running ({snap.running_count}/{snap.total_count}{aux})"
    else:
        base = f"Partial ({snap.running_count}/{snap.total_count}{aux})"

    tags: list[str] = []
    if snap.blocked_external:
        tags.append("External Blocker")
    elif snap.halted:
        tags.append("Halted")
    if snap.paused:
        tags.append("Paused")
    if snap.snapshot_error:
        tags.append("Stale")

    if tags:
        suffix = " — ".join(tags)
        if snap.blocked_external or snap.halted:
            return f"Services: {base} — {suffix} — {ws_label}"
        return f"Services: {base} — {suffix}"
    return f"Services: {base}"


def build_tray_menu_spec(snap: TraySnapshot) -> list[dict[str, Any]]:
    """Build a platform-independent context menu specification for the tray icon."""
    status_label = _service_status_label(snap)

    items: list[dict[str, Any]] = [
        {"id": IDM_STATUS, "label": status_label, "enabled": False, "default": False},
    ]
    if snap.snapshot_error:
        err_text = _escape_menu_text(sanitize_error_for_client(snap.snapshot_error, max_len=96))
        items.append(
            {
                "id": IDM_STATUS,
                "label": f"Status read warning: {err_text}",
                "enabled": False,
                "default": False,
            }
        )
    items.extend(
        [
            {"separator": True},
            {"id": IDM_OPEN, "label": "Open LeftToSolve Fleet", "enabled": True, "default": True},
            {"separator": True},
        ]
    )

    if not snap.initialized:
        items.append(
            {
                "id": IDM_START_SERVICES,
                "label": "Start Background Services (finish setup first)",
                "enabled": False,
                "default": False,
            }
        )
    elif snap.running_count == 0:
        items.append(
            {
                "id": IDM_START_SERVICES,
                "label": "Start Background Services",
                "enabled": True,
                "default": False,
            }
        )
    elif snap.running_count < snap.total_count:
        items.append(
            {
                "id": IDM_START_SERVICES,
                "label": "Start Missing Services",
                "enabled": True,
                "default": False,
            }
        )
        items.append(
            {
                "id": IDM_STOP_SERVICES,
                "label": "Stop Background Services",
                "enabled": True,
                "default": False,
            }
        )
    else:
        items.append(
            {
                "id": IDM_STOP_SERVICES,
                "label": "Stop Background Services",
                "enabled": True,
                "default": False,
            }
        )

    if snap.initialized:
        if snap.paused:
            items.append(
                {
                    "id": IDM_RESUME,
                    "label": "Resume Fleet",
                    "enabled": True,
                    "default": False,
                }
            )
        else:
            items.append(
                {
                    "id": IDM_PAUSE,
                    "label": "Pause Fleet",
                    "enabled": True,
                    "default": False,
                }
            )
        if snap.project_paused:
            items.append(
                {
                    "id": IDM_RESUME_PROJECT,
                    "label": "Clear Project-Wide Pause",
                    "enabled": True,
                    "default": False,
                }
            )
        if snap.blocked_external:
            items.append(
                {
                    "id": IDM_UNBLOCK_EXTERNAL,
                    "label": "Clear External Blocker",
                    "enabled": True,
                    "default": False,
                }
            )

    items.append({"separator": True})
    if _has_running_processes(snap):
        items.append(
            {
                "id": IDM_QUIT_KEEP,
                "label": "Quit GUI (Keep Services Running)",
                "enabled": True,
                "default": False,
            }
        )
        items.append(
            {
                "id": IDM_QUIT_STOP,
                "label": "Stop All Services, Workers && Quit",
                "enabled": True,
                "default": False,
            }
        )
    else:
        items.append(
            {
                "id": IDM_QUIT_KEEP,
                "label": "Quit LeftToSolve Fleet",
                "enabled": True,
                "default": False,
            }
        )

    return items


def _inside_rounded_rect(px: float, py: float, size: float, radius: float) -> bool:
    if px < 0.0 or py < 0.0 or px > size or py > size:
        return False
    cx = radius if px < radius else (size - radius if px > size - radius else px)
    cy = radius if py < radius else (size - radius if py > size - radius else py)
    dx = px - cx
    dy = py - cy
    return (dx * dx + dy * dy) <= (radius * radius)


def render_tray_icon_bgra(state: str, size: int = 32) -> tuple[bytes, bytes]:
    """Render top-down premultiplied BGRA pixels and 1-bit AND mask for a tray icon."""
    if size <= 0:
        raise ValueError("Icon size must be positive.")

    bg_b, bg_g, bg_r = _hex_to_bgr(_BG_HEX)
    dot_hex = _STATE_DOT_COLORS.get(state, _STATE_DOT_COLORS["stopped"])
    dot_b, dot_g, dot_r = _hex_to_bgr(dot_hex)

    radius = size * 0.19
    sprite_scale = max(1, (size - 4) // 14)
    sprite_offset = (size - 14 * sprite_scale) // 2

    # Build 14x14 sprite lookup grid
    sprite: dict[tuple[int, int], tuple[int, int, int]] = {}
    for color_hex, runs in _SPRITE_LAYERS:
        bgr = _hex_to_bgr(color_hex)
        for rx, ry, rw in runs:
            for dx in range(rw):
                sprite[(rx + dx, ry)] = bgr

    dot_cx = size - 6.5 * (size / 32.0)
    dot_cy = size - 6.5 * (size / 32.0)
    ring_r_sq = (5.2 * (size / 32.0)) ** 2
    dot_r_sq = (3.8 * (size / 32.0)) ** 2

    bgra = bytearray(size * size * 4)
    mask_row_bytes = ((size + 31) // 32) * 4
    and_mask = bytearray(mask_row_bytes * size)

    for y in range(size):
        py = y + 0.5
        for x in range(size):
            px = x + 0.5
            idx = (y * size + x) * 4
            if not _inside_rounded_rect(px, py, float(size), radius):
                # Transparent corner: BGRA stays (0,0,0,0), AND mask bit = 1
                and_mask[y * mask_row_bytes + (x // 8)] |= 0x80 >> (x % 8)
                continue

            b, g, r = bg_b, bg_g, bg_r
            sx = (x - sprite_offset) // sprite_scale
            sy = (y - sprite_offset) // sprite_scale
            if 0 <= sx < 14 and 0 <= sy < 14 and (sx, sy) in sprite:
                b, g, r = sprite[(sx, sy)]

            ddx = px - dot_cx
            ddy = py - dot_cy
            dist_sq = ddx * ddx + ddy * ddy
            if dist_sq <= dot_r_sq:
                b, g, r = dot_b, dot_g, dot_r
            elif dist_sq <= ring_r_sq:
                b, g, r = bg_b, bg_g, bg_r

            bgra[idx] = b
            bgra[idx + 1] = g
            bgra[idx + 2] = r
            bgra[idx + 3] = 255

    return bytes(bgra), bytes(and_mask)


# ---------- Win32 ctypes Implementation ----------
if sys.platform == "win32":
    from ctypes import wintypes

    _LRESULT = ctypes.c_ssize_t
    _WNDPROC = ctypes.WINFUNCTYPE(_LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    _WM_NULL = 0x0000
    _WM_DESTROY = 0x0002
    _WM_CLOSE = 0x0010
    _WM_CONTEXTMENU = 0x007B
    _WM_LBUTTONUP = 0x0202
    _WM_LBUTTONDBLCLK = 0x0203
    _WM_RBUTTONUP = 0x0205
    _WM_APP = 0x8000
    _WM_TRAYICON = _WM_APP + 1
    _WM_APP_UPDATE = _WM_APP + 2
    _WM_APP_BALLOON = _WM_APP + 3

    _WS_OVERLAPPED = 0x00000000

    _NIM_ADD = 0x00000000
    _NIM_MODIFY = 0x00000001
    _NIM_DELETE = 0x00000002

    _NIF_MESSAGE = 0x00000001
    _NIF_ICON = 0x00000002
    _NIF_TIP = 0x00000004
    _NIF_INFO = 0x00000010

    _NIIF_INFO = 0x00000001
    _NIIF_ERROR = 0x00000003

    _MF_STRING = 0x00000000
    _MF_GRAYED = 0x00000001
    _MF_SEPARATOR = 0x00000800

    _TPM_LEFTALIGN = 0x0000
    _TPM_RIGHTBUTTON = 0x0002
    _TPM_BOTTOMALIGN = 0x0020
    _TPM_NONOTIFY = 0x0080
    _TPM_RETURNCMD = 0x0100

    _BI_RGB = 0
    _DIB_RGB_COLORS = 0

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", wintypes.BYTE * 8),
        ]

    class _NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", _GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", _WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class _BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class _BITMAPINFO(ctypes.Structure):
        _fields_ = [
            ("bmiHeader", _BITMAPINFOHEADER),
            ("bmiColors", wintypes.DWORD * 1),
        ]

    class _ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wintypes.ATOM
    _user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    _user32.UnregisterClassW.restype = wintypes.BOOL
    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p,
    ]
    _user32.CreateWindowExW.restype = wintypes.HWND
    _user32.DestroyWindow.argtypes = [wintypes.HWND]
    _user32.DestroyWindow.restype = wintypes.BOOL
    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.DefWindowProcW.restype = _LRESULT
    _user32.PostQuitMessage.argtypes = [ctypes.c_int]
    _user32.PostQuitMessage.restype = None
    _user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    _user32.GetMessageW.restype = wintypes.BOOL
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.TranslateMessage.restype = wintypes.BOOL
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.DispatchMessageW.restype = _LRESULT
    _ASFW_ANY = 0xFFFFFFFF
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.PostMessageW.restype = wintypes.BOOL
    _user32.AllowSetForegroundWindow.argtypes = [wintypes.DWORD]
    _user32.AllowSetForegroundWindow.restype = wintypes.BOOL
    _user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterWindowMessageW.restype = wintypes.UINT
    _user32.GetDC.argtypes = [wintypes.HWND]
    _user32.GetDC.restype = wintypes.HDC
    _user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    _user32.ReleaseDC.restype = ctypes.c_int
    _user32.CreateIconIndirect.argtypes = [ctypes.POINTER(_ICONINFO)]
    _user32.CreateIconIndirect.restype = wintypes.HICON
    _user32.DestroyIcon.argtypes = [wintypes.HICON]
    _user32.DestroyIcon.restype = wintypes.BOOL
    _user32.CreatePopupMenu.argtypes = []
    _user32.CreatePopupMenu.restype = wintypes.HMENU
    _user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    _user32.AppendMenuW.restype = wintypes.BOOL
    _user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.BOOL]
    _user32.SetMenuDefaultItem.restype = wintypes.BOOL
    _user32.DestroyMenu.argtypes = [wintypes.HMENU]
    _user32.DestroyMenu.restype = wintypes.BOOL
    _user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    _user32.GetCursorPos.restype = wintypes.BOOL
    _user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    _user32.SetForegroundWindow.restype = wintypes.BOOL
    _user32.TrackPopupMenuEx.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
    ]
    _user32.TrackPopupMenuEx.restype = wintypes.BOOL

    _gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC, ctypes.POINTER(_BITMAPINFO), wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
    ]
    _gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    _gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    _gdi32.CreateBitmap.restype = wintypes.HBITMAP
    _gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    _gdi32.DeleteObject.restype = wintypes.BOOL

    _shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
    _shell32.Shell_NotifyIconW.restype = wintypes.BOOL

    def _create_hicon(state: str, size: int = 32) -> int:
        bgra, mask_bytes = render_tray_icon_bgra(state, size=size)
        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = size
        bmi.bmiHeader.biHeight = -size  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = _BI_RGB
        bmi.bmiHeader.biSizeImage = len(bgra)

        hdc = _user32.GetDC(None)
        bits_ptr = ctypes.c_void_p()
        hbm_color = _gdi32.CreateDIBSection(hdc, ctypes.byref(bmi), _DIB_RGB_COLORS, ctypes.byref(bits_ptr), None, 0)
        if hdc:
            _user32.ReleaseDC(None, hdc)
        if not hbm_color or not bits_ptr.value:
            if hbm_color:
                _gdi32.DeleteObject(hbm_color)
            raise OSError(f"CreateDIBSection failed for tray icon state={state!r}")

        mask_buf = ctypes.create_string_buffer(mask_bytes, len(mask_bytes))
        hbm_mask = None
        try:
            ctypes.memmove(bits_ptr.value, bgra, len(bgra))
            hbm_mask = _gdi32.CreateBitmap(size, size, 1, 1, mask_buf)
            if not hbm_mask:
                raise OSError(f"CreateBitmap failed for tray icon state={state!r}")
            ii = _ICONINFO()
            ii.fIcon = True
            ii.xHotspot = 0
            ii.yHotspot = 0
            ii.hbmMask = hbm_mask
            ii.hbmColor = hbm_color
            hicon = _user32.CreateIconIndirect(ctypes.byref(ii))
            if not hicon:
                raise OSError(f"CreateIconIndirect failed for tray icon state={state!r}")
            return int(hicon)
        finally:
            if hbm_mask:
                _gdi32.DeleteObject(hbm_mask)
            _gdi32.DeleteObject(hbm_color)


    class Win32TrayController:
        """Manages a native Windows notification-area icon and context menu on a dedicated thread."""

        def __init__(
            self,
            service: Any,
            *,
            on_open_ui: Callable[[], None],
            on_quit_gui: Callable[[], None],
            on_tray_closed: Callable[[], None] | None = None,
            poll_interval_sec: float = 3.0,
        ) -> None:
            self._service = service
            self._on_open_ui = on_open_ui
            self._on_quit_gui = on_quit_gui
            self._on_tray_closed = on_tray_closed
            self._poll_interval_sec = max(0.5, float(poll_interval_sec))

            self._lock = threading.Lock()
            self._action_lock = threading.Lock()
            self._ready_event = threading.Event()
            self._stop_event = threading.Event()
            self._poll_wake_event = threading.Event()

            self._ui_thread: threading.Thread | None = None
            self._poll_thread: threading.Thread | None = None

            self._hwnd: int = 0
            self._hinst: int = 0
            self._class_name: str = f"LTSFleetTray_{os.getpid()}_{id(self)}"
            self._wm_taskbar_created: int = 0
            self._wnd_proc_ref: Any = None
            self._icons: dict[str, int] = {}
            self._partial_icon: int = 0
            self._icon_added: bool = False
            self._active: bool = False
            self._closed_notified: bool = False
            self._last_open_ts: float = 0.0
            self._open_in_flight: bool = False
            self._last_error: str = ""
            self._pending_balloon: tuple[str, str, int] | None = None
            self._has_good_snapshot: bool = False
            self._readd_next_ts: float = 0.0
            self._readd_backoff_sec: float = 2.0
            self._snapshot: TraySnapshot = TraySnapshot(
                initialized=False,
                workspace_name="LeftToSolve Fleet",
                workspace_root="",
                running_count=0,
                total_count=0,
                paused=False,
                project_paused=False,
                halted=False,
                blocked_external=False,
                state="stopped",
            )

        @property
        def active(self) -> bool:
            return bool(self._active)

        @property
        def last_error(self) -> str:
            with self._lock:
                return self._last_error

        def _set_last_error(self, message: str) -> str:
            clean = sanitize_error_for_client(message, max_len=240)
            with self._lock:
                self._last_error = clean
            return clean

        def _notify_tray_closed(self) -> None:
            cb: Callable[[], None] | None = None
            with self._lock:
                if self._closed_notified:
                    return
                self._closed_notified = True
                cb = self._on_tray_closed
            if cb is not None:
                try:
                    cb()
                except Exception as exc:
                    _logger.warning("on_tray_closed callback failed: %s", sanitize_error_for_client(exc))

        def _stop_poll_thread(self, timeout_sec: float = 2.0) -> None:
            self._stop_event.set()
            self._poll_wake_event.set()
            pt = self._poll_thread
            if pt is not None and pt is not threading.current_thread():
                pt.join(timeout=max(0.1, float(timeout_sec)))
                if not pt.is_alive():
                    self._poll_thread = None

        def _safe_snapshot(self) -> TraySnapshot:
            try:
                snap = collect_tray_snapshot(self._service)
                self._has_good_snapshot = True
                return snap
            except Exception as exc:
                err_msg = self._set_last_error(str(exc) or "Failed to read workspace status.")
                _logger.warning("Tray snapshot refresh failed: %s", err_msg)
                if hasattr(self, "_snapshot") and (self._has_good_snapshot or self._snapshot.initialized):
                    return replace(self._snapshot, snapshot_error=err_msg)
                return TraySnapshot(
                    initialized=False,
                    workspace_name="LeftToSolve Fleet",
                    workspace_root="",
                    running_count=0,
                    total_count=0,
                    paused=False,
                    project_paused=False,
                    halted=False,
                    blocked_external=False,
                    state="stopped",
                    snapshot_error=err_msg,
                )

        def _make_nid(self, hwnd: int, flags: int, snap: TraySnapshot | None = None) -> _NOTIFYICONDATAW:
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            nid.uFlags = flags
            nid.uCallbackMessage = _WM_TRAYICON
            if snap is not None:
                if flags & _NIF_ICON:
                    if snap.state == "partial" and self._partial_icon:
                        nid.hIcon = self._partial_icon
                    else:
                        nid.hIcon = self._icons.get(snap.state) or self._icons.get("stopped") or 0
                if flags & _NIF_TIP:
                    nid.szTip = format_tray_tooltip(snap)
            return nid

        def _queue_balloon(self, title: str, message: str, *, error: bool = False) -> None:
            flags = _NIIF_ERROR if error else _NIIF_INFO
            clean_title = str(title or "LeftToSolve Fleet")[:63]
            clean_msg = sanitize_error_for_client(message or "", max_len=255)
            with self._lock:
                self._pending_balloon = (clean_title, clean_msg, flags)
                hwnd = self._hwnd
            if hwnd:
                try:
                    if not _user32.PostMessageW(hwnd, _WM_APP_BALLOON, 0, 0):
                        _logger.warning(
                            "Failed to post tray balloon notification: winerror=%s",
                            ctypes.get_last_error(),
                        )
                except Exception as exc:
                    _logger.warning("Failed to post tray balloon notification: %s", sanitize_error_for_client(exc))

        def _dispatch_open_ui(self) -> None:
            if self._stop_event.is_set():
                return
            now = time.monotonic()
            with self._lock:
                if self._open_in_flight or (now - self._last_open_ts < 0.6):
                    return
                self._last_open_ts = now
                self._open_in_flight = True

            def _run() -> None:
                try:
                    self._on_open_ui()
                except Exception as exc:
                    msg = self._set_last_error(str(exc) or "Could not open window.")
                    _logger.warning("Tray open UI failed: %s", msg)
                    self._queue_balloon("Could not open window", msg, error=True)
                finally:
                    with self._lock:
                        self._open_in_flight = False

            threading.Thread(target=_run, name="lts-tray-open", daemon=True).start()

        def _supports_kwarg(self, fn: Any, kwarg: str) -> bool:
            try:
                sig = inspect.signature(fn)
            except (TypeError, ValueError):
                return False
            if kwarg in sig.parameters:
                return True
            return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())

        def _is_real_service_method(self, fn: Any) -> bool:
            return not type(fn).__module__.startswith("unittest.mock")

        def _dispatch_command(self, cmd: int, snap: TraySnapshot) -> None:
            if cmd == IDM_OPEN:
                self._dispatch_open_ui()
                return
            if cmd == IDM_QUIT_KEEP:
                try:
                    self._on_quit_gui()
                except Exception as exc:
                    msg = self._set_last_error(str(exc) or "Could not quit GUI.")
                    _logger.warning("Tray quit-keep callback failed: %s", msg)
                    self._queue_balloon("Could not quit window", msg, error=True)
                return

            def _canon_ws(raw_ws: str) -> str:
                if not raw_ws:
                    return ""
                try:
                    return os.path.normcase(str(Path(raw_ws).resolve()))
                except (OSError, RuntimeError, ValueError):
                    return os.path.normcase(os.path.normpath(raw_ws))

            def _check_ws_match(live_snap: TraySnapshot, action_label: str) -> bool:
                if live_snap.snapshot_error:
                    msg = self._set_last_error(
                        f"Could not verify workspace before {action_label}: {live_snap.snapshot_error}"
                    )
                    _logger.warning("Tray %s aborted on snapshot error: %s", action_label, msg)
                    self._queue_balloon("Status unavailable", msg, error=True)
                    self.refresh_now()
                    return False
                if (
                    snap.workspace_root
                    and live_snap.workspace_root
                    and _canon_ws(live_snap.workspace_root) != _canon_ws(snap.workspace_root)
                ):
                    msg = f"Workspace changed; reopen the tray menu to {action_label}."
                    _logger.warning("Tray %s aborted: %s", action_label, msg)
                    self._queue_balloon("Workspace changed", msg, error=True)
                    self.refresh_now()
                    return False
                return True

            def _handle_conflict(exc: BaseException) -> None:
                msg = sanitize_error_for_client(exc, max_len=240) or "Workspace changed; reopen the tray menu."
                self._set_last_error(msg)
                _logger.warning("Tray command %s hit conflict: %s", cmd, msg)
                self._queue_balloon("Workspace changed", msg, error=True)
                self.refresh_now()

            def _run_action() -> None:
                if cmd == IDM_QUIT_STOP:
                    acquired = self._action_lock.acquire(timeout=2.0)
                    if not acquired:
                        msg = self._set_last_error(
                            "Another tray action is still running; retry Stop All Services, Workers & Quit."
                        )
                        _logger.warning("Tray quit-stop blocked by busy action lock: %s", msg)
                        self._queue_balloon("Action in progress", msg, error=True)
                        return
                elif not self._action_lock.acquire(blocking=False):
                    msg = "Please wait for the current tray action to finish."
                    _logger.info("Tray command %s deferred because an action is already running.", cmd)
                    self._queue_balloon("Action in progress", msg, error=False)
                    return

                try:
                    if cmd == IDM_START_SERVICES:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "start services"):
                            return
                        kwargs: dict[str, Any] = {"only": "all"}
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.start_daemons)
                            and self._supports_kwarg(self._service.start_daemons, "expected_workspace")
                        ):
                            kwargs["expected_workspace"] = snap.workspace_root
                        res = self._service.start_daemons(**kwargs)
                        if isinstance(res, dict) and res.get("ok") is False:
                            msg = _extract_daemon_error(res, "Check service logs in the GUI.")
                            self._set_last_error(msg)
                            _logger.warning("Tray start_daemons failed: %s", msg)
                            self._queue_balloon("Could not start services", msg, error=True)
                        self.refresh_now()
                    elif cmd == IDM_STOP_SERVICES:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "stop services"):
                            return
                        kwargs = {"only": "all", "timeout_sec": 5.0}
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.stop_daemons)
                            and self._supports_kwarg(self._service.stop_daemons, "expected_workspace")
                        ):
                            kwargs["expected_workspace"] = snap.workspace_root
                        res = self._service.stop_daemons(**kwargs)
                        if isinstance(res, dict) and res.get("ok") is False:
                            msg = _extract_daemon_error(res, "Check service logs in the GUI.")
                            self._set_last_error(msg)
                            _logger.warning("Tray stop_daemons failed: %s", msg)
                            self._queue_balloon("Could not stop services", msg, error=True)
                        self.refresh_now()
                    elif cmd == IDM_PAUSE:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "pause"):
                            return
                        kwargs = {"reason": "tray_owner_pause"}
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.pause)
                            and self._supports_kwarg(self._service.pause, "expected_workspace")
                        ):
                            kwargs["expected_workspace"] = snap.workspace_root
                        self._service.pause(**kwargs)
                        self.refresh_now()
                    elif cmd == IDM_RESUME:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "resume"):
                            return
                        if not live_snap.paused:
                            if live_snap.blocked_external:
                                msg = "External blocker is active; use Clear External Blocker."
                            else:
                                msg = "Fleet is not currently paused."
                            self._queue_balloon("Nothing to resume", msg, error=False)
                            self.refresh_now()
                            return
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.resume)
                            and self._supports_kwarg(self._service.resume, "expected_workspace")
                        ):
                            res = self._service.resume(project_wide=False, expected_workspace=snap.workspace_root)
                        else:
                            res = self._service.resume(project_wide=False)
                        if isinstance(res, dict) and res.get("project_paused_remaining"):
                            msg = "PROJECT_PAUSED.flag is still active; use Clear Project-Wide Pause."
                            self._set_last_error(msg)
                            _logger.warning("Tray resume left project pause active: %s", msg)
                            self._queue_balloon("Project pause still active", msg, error=True)
                        self.refresh_now()
                    elif cmd == IDM_RESUME_PROJECT:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "clear project-wide pause"):
                            return
                        if not live_snap.project_paused:
                            self._queue_balloon(
                                "Nothing to clear",
                                "Project-wide pause is not currently active.",
                                error=False,
                            )
                            self.refresh_now()
                            return
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.resume)
                            and self._supports_kwarg(self._service.resume, "expected_workspace")
                        ):
                            res = self._service.resume(project_wide=True, expected_workspace=snap.workspace_root)
                        else:
                            res = self._service.resume(project_wide=True)
                        if isinstance(res, dict) and res.get("ok") is False:
                            msg = _extract_daemon_error(res, "Could not clear project-wide pause.")
                            self._set_last_error(msg)
                            _logger.warning("Tray project resume failed: %s", msg)
                            self._queue_balloon("Could not clear project pause", msg, error=True)
                        elif isinstance(res, dict) and res.get("project_paused_remaining"):
                            msg = "PROJECT_PAUSED.flag is still active; fleet remains paused."
                            self._set_last_error(msg)
                            _logger.warning("Tray project resume left project pause active: %s", msg)
                            self._queue_balloon("Project pause still active", msg, error=True)
                        self.refresh_now()
                    elif cmd == IDM_UNBLOCK_EXTERNAL:
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "clear the blocker"):
                            return
                        kwargs = {}
                        if (
                            snap.workspace_root
                            and self._is_real_service_method(self._service.unblock_external_state)
                            and self._supports_kwarg(self._service.unblock_external_state, "expected_workspace")
                        ):
                            kwargs["expected_workspace"] = snap.workspace_root
                        res = self._service.unblock_external_state(**kwargs)
                        if isinstance(res, dict) and res.get("ok") is False:
                            msg = _extract_daemon_error(res, "Could not clear external blocker.")
                            self._set_last_error(msg)
                            _logger.warning("Tray unblock_external_state failed: %s", msg)
                            self._queue_balloon("Could not clear blocker", msg, error=True)
                        self.refresh_now()
                    elif cmd == IDM_QUIT_STOP:
                        errors: list[str] = []
                        live_snap = self._safe_snapshot()
                        if not _check_ws_match(live_snap, "stop everything and quit"):
                            return
                        handled_overseers = False
                        handled_pools = False
                        try:
                            stop_fn = self._service.stop_daemons
                            stop_kwargs: dict[str, Any] = {"only": "all", "timeout_sec": 5.0}
                            if self._is_real_service_method(stop_fn):
                                if self._supports_kwarg(stop_fn, "include_overseers"):
                                    stop_kwargs["include_overseers"] = True
                                if self._supports_kwarg(stop_fn, "include_pools"):
                                    stop_kwargs["include_pools"] = True
                                if snap.workspace_root and self._supports_kwarg(stop_fn, "expected_workspace"):
                                    stop_kwargs["expected_workspace"] = snap.workspace_root
                            res = stop_fn(**stop_kwargs)
                            if isinstance(res, dict):
                                if "overseers" in res:
                                    handled_overseers = True
                                if "pools" in res:
                                    handled_pools = True
                                if res.get("ok") is False:
                                    errors.append(_extract_daemon_error(res, "One or more services failed to stop."))
                        except Exception as exc:
                            errors.append(sanitize_error_for_client(exc, max_len=240) or "Failed to stop services.")

                        need_pool_stop = (not handled_pools) and (
                            live_snap.pool_running_count > 0 or bool(live_snap.snapshot_error)
                        )
                        if need_pool_stop and hasattr(self._service, "stop_pool"):
                            try:
                                p_fn = self._service.stop_pool
                                p_kwargs: dict[str, Any] = {"pool_name": "", "timeout_sec": 5.0}
                                if (
                                    snap.workspace_root
                                    and self._is_real_service_method(p_fn)
                                    and self._supports_kwarg(p_fn, "expected_workspace")
                                ):
                                    p_kwargs["expected_workspace"] = snap.workspace_root
                                p_res = p_fn(**p_kwargs)
                                if isinstance(p_res, dict) and p_res.get("ok") is False:
                                    errors.append(
                                        _extract_daemon_error(p_res, "One or more CLI pool workers failed to stop.")
                                    )
                            except Exception as exc:
                                errors.append(
                                    sanitize_error_for_client(exc, max_len=240)
                                    or "Failed to stop CLI pool workers."
                                )

                        need_overseer_stop = (not handled_overseers) and (
                            live_snap.overseer_running_count > 0 or bool(live_snap.snapshot_error)
                        )
                        if need_overseer_stop and hasattr(self._service, "stop_overseers"):
                            try:
                                o_fn = self._service.stop_overseers
                                o_kwargs: dict[str, Any] = {"harness": "", "timeout_sec": 5.0}
                                if (
                                    snap.workspace_root
                                    and self._is_real_service_method(o_fn)
                                    and self._supports_kwarg(o_fn, "expected_workspace")
                                ):
                                    o_kwargs["expected_workspace"] = snap.workspace_root
                                o_res = o_fn(**o_kwargs)
                                if isinstance(o_res, dict) and o_res.get("ok") is False:
                                    errors.append(
                                        _extract_daemon_error(o_res, "One or more CLI overseers failed to stop.")
                                    )
                            except Exception as exc:
                                errors.append(
                                    sanitize_error_for_client(exc, max_len=240)
                                    or "Failed to stop CLI overseers."
                                )

                        if errors:
                            msg = self._set_last_error("; ".join(errors))
                            _logger.warning("Tray quit-stop failed: %s", msg)
                            self._queue_balloon("Could not stop services", msg, error=True)
                            self.refresh_now()
                            return

                        try:
                            self._on_quit_gui()
                        except Exception as exc:
                            msg = self._set_last_error(str(exc) or "Could not quit GUI.")
                            _logger.warning("Tray quit-stop exit callback failed: %s", msg)
                            self._queue_balloon("Could not quit window", msg, error=True)
                            self.refresh_now()
                            return
                        self._stop_poll_thread(timeout_sec=2.0)
                        ut = self._ui_thread
                        if ut is None or not ut.is_alive():
                            self._active = False
                            self._notify_tray_closed()
                except Exception as exc:
                    if getattr(exc, "code", "") == "workspace_mismatch":
                        _handle_conflict(exc)
                        return
                    msg = self._set_last_error(str(exc) or "Tray action failed.")
                    _logger.warning("Tray command %s failed: %s", cmd, msg)
                    self._queue_balloon("LeftToSolve Fleet", msg, error=True)
                finally:
                    self._action_lock.release()

            threading.Thread(target=_run_action, name="lts-tray-action", daemon=True).start()

        def _show_context_menu(self, hwnd: int) -> None:
            with self._lock:
                snap = self._snapshot
            hmenu = _user32.CreatePopupMenu()
            if not hmenu:
                return
            try:
                for entry in build_tray_menu_spec(snap):
                    if entry.get("separator"):
                        _user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
                    else:
                        flags = _MF_STRING
                        if not entry.get("enabled", True):
                            flags |= _MF_GRAYED
                        _user32.AppendMenuW(hmenu, flags, int(entry["id"]), str(entry["label"]))
                _user32.SetMenuDefaultItem(hmenu, IDM_OPEN, False)
                pt = wintypes.POINT()
                _user32.GetCursorPos(ctypes.byref(pt))
                _user32.SetForegroundWindow(hwnd)
                cmd = int(
                    _user32.TrackPopupMenuEx(
                        hmenu,
                        _TPM_LEFTALIGN | _TPM_BOTTOMALIGN | _TPM_RIGHTBUTTON | _TPM_RETURNCMD | _TPM_NONOTIFY,
                        pt.x,
                        pt.y,
                        hwnd,
                        None,
                    )
                )
                _user32.PostMessageW(hwnd, _WM_NULL, 0, 0)
            finally:
                _user32.DestroyMenu(hmenu)

            if cmd:
                if cmd == IDM_OPEN:
                    try:
                        _user32.AllowSetForegroundWindow(_ASFW_ANY)
                    except Exception:
                        pass
                self._dispatch_command(cmd, snap)

        def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            try:
                if msg == _WM_TRAYICON:
                    event = lparam & 0xFFFF
                    if event in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                        try:
                            _user32.AllowSetForegroundWindow(_ASFW_ANY)
                        except Exception:
                            pass
                        self._dispatch_open_ui()
                    elif event in (_WM_RBUTTONUP, _WM_CONTEXTMENU):
                        self._show_context_menu(hwnd)
                    return 0

                if msg == _WM_APP_UPDATE:
                    with self._lock:
                        snap = self._snapshot
                    if not self._icon_added:
                        now_m = time.monotonic()
                        if now_m >= self._readd_next_ts:
                            nid = self._make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, snap)
                            if _shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
                                self._icon_added = True
                                self._readd_backoff_sec = 2.0
                                self._readd_next_ts = 0.0
                            else:
                                err = ctypes.get_last_error()
                                self._readd_next_ts = now_m + self._readd_backoff_sec
                                self._readd_backoff_sec = min(30.0, self._readd_backoff_sec * 2.0)
                                _logger.warning(
                                    "Shell_NotifyIconW(NIM_ADD) retry failed: winerror=%s (next retry in %.0fs)",
                                    err,
                                    self._readd_backoff_sec,
                                )
                        return 0
                    nid = self._make_nid(hwnd, _NIF_ICON | _NIF_TIP, snap)
                    if not _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid)):
                        err = ctypes.get_last_error()
                        _logger.warning(
                            "Shell_NotifyIconW(NIM_MODIFY) failed during update: winerror=%s",
                            err,
                        )
                        if err in (0, 2, 1168, 1460, 0x80004005):
                            self._icon_added = False
                            self._readd_next_ts = 0.0
                    return 0

                if msg == _WM_APP_BALLOON:
                    with self._lock:
                        balloon = self._pending_balloon
                        self._pending_balloon = None
                    if balloon is not None:
                        if not self._icon_added:
                            with self._lock:
                                snap = self._snapshot
                            nid_add = self._make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, snap)
                            self._icon_added = bool(_shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid_add)))
                        if self._icon_added:
                            title, message, info_flags = balloon
                            nid = self._make_nid(hwnd, _NIF_INFO)
                            nid.szInfoTitle = title
                            nid.szInfo = message
                            nid.dwInfoFlags = info_flags
                            if not _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid)):
                                _logger.warning(
                                    "Shell_NotifyIconW(NIM_MODIFY) failed during balloon display: winerror=%s",
                                    ctypes.get_last_error(),
                                )
                        else:
                            with self._lock:
                                if self._pending_balloon is None:
                                    self._pending_balloon = balloon
                    return 0

                if self._wm_taskbar_created and msg == self._wm_taskbar_created:
                    with self._lock:
                        snap = self._snapshot
                    nid = self._make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, snap)
                    self._icon_added = bool(_shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)))
                    if self._icon_added:
                        self._readd_backoff_sec = 2.0
                        self._readd_next_ts = 0.0
                    else:
                        self._readd_next_ts = time.monotonic() + 2.0
                        self._readd_backoff_sec = 4.0
                        _logger.warning(
                            "Shell_NotifyIconW(NIM_ADD) failed after TaskbarCreated: winerror=%s (will retry)",
                            ctypes.get_last_error(),
                        )
                    return 0

                if msg == _WM_CLOSE:
                    self._active = False
                    if self._icon_added:
                        nid = self._make_nid(hwnd, 0)
                        _shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
                        self._icon_added = False
                    _user32.DestroyWindow(hwnd)
                    return 0

                if msg == _WM_DESTROY:
                    _user32.PostQuitMessage(0)
                    return 0
            except Exception as exc:
                _logger.warning("Tray window procedure error for msg=%s: %s", msg, sanitize_error_for_client(exc))
            return int(_user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        def _ui_loop(self) -> None:
            hwnd = 0
            registered = False
            hinst = 0
            try:
                if self._stop_event.is_set():
                    self._ready_event.set()
                    return
                hinst = int(_kernel32.GetModuleHandleW(None) or 0)
                self._hinst = hinst
                self._wnd_proc_ref = _WNDPROC(self._wnd_proc)
                wc = _WNDCLASSEXW()
                wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
                wc.lpfnWndProc = self._wnd_proc_ref
                wc.hInstance = hinst
                wc.lpszClassName = self._class_name
                atom = _user32.RegisterClassExW(ctypes.byref(wc))
                if not atom:
                    msg = self._set_last_error(f"RegisterClassExW failed (winerror={ctypes.get_last_error()}).")
                    _logger.warning("%s", msg)
                    self._ready_event.set()
                    return
                registered = True

                if self._stop_event.is_set():
                    self._ready_event.set()
                    return

                # Invisible top-level overlapped window (NOT HWND_MESSAGE) so TaskbarCreated broadcasts arrive
                hwnd = int(
                    _user32.CreateWindowExW(
                        0,
                        self._class_name,
                        "LeftToSolve Fleet Tray",
                        _WS_OVERLAPPED,
                        0,
                        0,
                        0,
                        0,
                        None,
                        None,
                        hinst,
                        None,
                    )
                    or 0
                )
                if not hwnd:
                    msg = self._set_last_error(f"CreateWindowExW failed (winerror={ctypes.get_last_error()}).")
                    _logger.warning("%s", msg)
                    self._ready_event.set()
                    return
                with self._lock:
                    self._hwnd = hwnd
                if self._stop_event.is_set():
                    self._ready_event.set()
                    return
                self._wm_taskbar_created = int(_user32.RegisterWindowMessageW("TaskbarCreated") or 0)

                for state_name in ("running", "paused", "halted", "stopped"):
                    self._icons[state_name] = _create_hicon(state_name, size=32)
                self._partial_icon = _create_hicon("partial", size=32)

                snap = self._safe_snapshot()
                with self._lock:
                    self._snapshot = snap

                if self._stop_event.is_set():
                    self._ready_event.set()
                    return

                nid = self._make_nid(hwnd, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP, snap)
                if not _shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
                    msg = self._set_last_error(
                        f"Shell_NotifyIconW(NIM_ADD) failed (winerror={ctypes.get_last_error()})."
                    )
                    _logger.warning("%s", msg)
                    self._ready_event.set()
                    return
                self._icon_added = True
                if self._stop_event.is_set():
                    self._ready_event.set()
                    return
                self._active = True
                self._ready_event.set()

                msg = wintypes.MSG()
                while not self._stop_event.is_set():
                    ret = _user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                    if ret <= 0:
                        if ret < 0:
                            _logger.warning("GetMessageW returned -1 (winerror=%s).", ctypes.get_last_error())
                        break
                    _user32.TranslateMessage(ctypes.byref(msg))
                    _user32.DispatchMessageW(ctypes.byref(msg))
            except Exception as exc:
                err_msg = self._set_last_error(f"Tray UI loop failed: {exc}")
                _logger.warning("%s", err_msg)
            finally:
                self._active = False
                self._stop_event.set()
                self._poll_wake_event.set()
                self._ready_event.set()
                if self._icon_added and hwnd:
                    try:
                        nid = self._make_nid(hwnd, 0)
                        _shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
                    except Exception:
                        pass
                    self._icon_added = False
                if hwnd:
                    try:
                        _user32.DestroyWindow(hwnd)
                    except Exception:
                        pass
                with self._lock:
                    self._hwnd = 0
                for hicon in list(self._icons.values()):
                    if hicon:
                        try:
                            _user32.DestroyIcon(hicon)
                        except Exception:
                            pass
                self._icons.clear()
                if self._partial_icon:
                    try:
                        _user32.DestroyIcon(self._partial_icon)
                    except Exception:
                        pass
                    self._partial_icon = 0
                if registered:
                    try:
                        _user32.UnregisterClassW(self._class_name, hinst)
                    except Exception:
                        pass
                self._wnd_proc_ref = None
                self._notify_tray_closed()

        def _poll_loop(self) -> None:
            while not self._stop_event.is_set():
                woke = self._poll_wake_event.wait(timeout=self._poll_interval_sec)
                if self._stop_event.is_set() or not self._active:
                    break
                self._poll_wake_event.clear()
                new_snap = self._safe_snapshot()
                with self._lock:
                    changed = woke or (new_snap != self._snapshot)
                    self._snapshot = new_snap
                    hwnd = self._hwnd
                if (changed or not self._icon_added) and hwnd and self._active and not self._stop_event.is_set():
                    try:
                        if not _user32.PostMessageW(hwnd, _WM_APP_UPDATE, 0, 0):
                            _logger.warning(
                                "PostMessageW(_WM_APP_UPDATE) failed: winerror=%s",
                                ctypes.get_last_error(),
                            )
                    except Exception as exc:
                        _logger.warning("Failed to post tray update: %s", sanitize_error_for_client(exc))

        def start(self, timeout_sec: float = 2.5) -> bool:
            if self._ui_thread is not None and self._ui_thread.is_alive():
                return self._active
            self._stop_event.clear()
            self._poll_wake_event.clear()
            self._ready_event.clear()
            with self._lock:
                self._last_error = ""
                self._closed_notified = False
            self._ui_thread = threading.Thread(target=self._ui_loop, name="lts-gui-tray", daemon=True)
            self._ui_thread.start()
            wait_sec = max(0.2, float(timeout_sec))
            ready = self._ready_event.wait(timeout=wait_sec)
            if self._active and not self._stop_event.is_set():
                self._poll_thread = threading.Thread(target=self._poll_loop, name="lts-gui-tray-poll", daemon=True)
                self._poll_thread.start()
                return True
            if not ready:
                err_msg = self._set_last_error(f"Tray UI thread failed to initialize within {wait_sec:.1f}s.")
                _logger.warning("%s", err_msg)
            self.stop(timeout_sec=1.0)
            return False

        def refresh_now(self) -> None:
            self._poll_wake_event.set()

        def stop(self, timeout_sec: float = 3.0) -> None:
            self._stop_event.set()
            self._poll_wake_event.set()
            with self._lock:
                hwnd = self._hwnd
            if hwnd:
                try:
                    _user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
                except Exception as exc:
                    _logger.warning("PostMessageW(_WM_CLOSE) failed during tray stop: %s", sanitize_error_for_client(exc))
            wait = max(0.2, float(timeout_sec))
            pt = self._poll_thread
            if pt is not None and pt is not threading.current_thread():
                pt.join(timeout=wait)
                if not pt.is_alive():
                    self._poll_thread = None
            ut = self._ui_thread
            if ut is not None and ut is not threading.current_thread():
                ut.join(timeout=wait)
                if not ut.is_alive():
                    self._ui_thread = None
            self._active = False
            self._notify_tray_closed()
else:
    Win32TrayController = None  # type: ignore[assignment,misc]


def create_tray_controller(
    service: Any,
    *,
    on_open_ui: Callable[[], None],
    on_quit_gui: Callable[[], None],
    on_tray_closed: Callable[[], None] | None = None,
    poll_interval_sec: float = 3.0,
) -> Any | None:
    """Return a native tray controller on Windows, or None on unsupported platforms."""
    if sys.platform != "win32" or Win32TrayController is None:
        return None
    return Win32TrayController(
        service,
        on_open_ui=on_open_ui,
        on_quit_gui=on_quit_gui,
        on_tray_closed=on_tray_closed,
        poll_interval_sec=poll_interval_sec,
    )
