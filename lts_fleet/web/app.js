(() => {
  "use strict";

  const POLL_BACKOFF_MS = [5000, 10000, 20000, 30000];
  const PROV_POLL_MS = 650;
  const PROV_MAX_POLL_RETRIES = 5;
  const SESSION_TOKEN_KEY = "lts_api_token";
  const SYNC_CHANNEL_NAME = "lts-fleet-sync-" + window.location.port;
  const TAB_ID = `${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}`;
  const DEFAULT_PROV_LOG_PLACEHOLDER =
    'Click "Provision Workspace" to write fleet.config.json, clone pinned repositories, warm the shared Mathlib cache, create worktrees, and generate ready prompts.';
  const DEFAULT_FINAL_DOC_SUMMARY =
    "Verify 0 errors locally after uploading your SSH Authentication Key to GitHub (GitHub .keys upload is checked manually).";
  const SESSION_EXPIRED_MSG =
    "Session expired — reopen the Local URL printed by lts-fleet ui (or relaunch the app).";
  const SERVER_STOPPED_MSG =
    "GUI server stopped — background daemons continue running.";

  const VALID_HARNESSES = [
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
    "generic-mcp",
  ];
  const CLI_DISPATCH_HARNESSES = new Set([
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
  ]);
  const HARNESS_DISPLAY_NAMES = {
    antigravity: "Antigravity",
    "claude-code": "Claude Code",
    codex: "Codex CLI",
    "gemini-cli": "Gemini CLI",
    "grok-build": "Grok Build",
    "generic-mcp": "Generic MCP",
  };
  const VALID_POOL_TIERS = [
    "any",
    "roots_and_leaves",
    "deep_and_rescue",
    "rescue_only",
  ];
  const VALID_QUOTA_POLICIES = [
    "cooldown_and_shift",
    "pause_pool",
  ];

  let authToken = "";
  let syncChannel = null;
  const seenSyncEvents = new Set();

  const state = {
    activeTab: "overview",
    wizardStep: 1,
    workspaceRoot: "",
    platform: "",
    portableBinDir: "",
    overview: null,
    doctor: null,
    harnesses: [],
    prompts: null,
    settings: null,
    settingsPools: [],
    settingsDirty: false,
    settingsTouchedAgg: false,
    wizardSpeed: "balanced",
    wizardTouched: new Set(),
    wizardSshReady: false,
    provTimer: null,
    provLogOffset: 0,
    provJobId: "",
    provPollErrors: 0,
    pollTimer: null,
    pollInFlight: false,
    pollFailureCount: 0,
    disconnected: false,
    sessionExpired: false,
    serverStopped: false,
    poolActionInFlight: new Set(),
    currentLogDaemon: "",
    activeModalId: "",
    modalPrevFocus: null,
    workspaceEpoch: 0,
    overviewReqSeq: 0,
    logReqSeq: 0,
    doctorReqSeq: 0,
    harnessesReqSeq: 0,
    backendHealthReqSeq: 0,
    promptsReqSeq: 0,
    settingsReqSeq: 0,
    inboxReqSeq: 0,
  };

  // ---------- Helpers ----------

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function $(id) {
    return document.getElementById(id);
  }

  function hasEl(id) {
    return Boolean($(id));
  }

  function setText(id, val) {
    const el = $(id);
    if (el) el.textContent = String(val == null ? "" : val);
  }

  function setVal(id, val) {
    const el = $(id);
    if (el) el.value = val == null ? "" : String(val);
  }

  function getVal(id, fallback = "") {
    const el = $(id);
    return el ? String(el.value ?? "") : fallback;
  }

  function setChecked(id, val) {
    const el = $(id);
    if (el) el.checked = Boolean(val);
  }

  function getChecked(id, fallback = false) {
    const el = $(id);
    return el ? Boolean(el.checked) : fallback;
  }

  function toggleHidden(id, hide) {
    const el = $(id);
    if (el) el.classList.toggle("hidden", Boolean(hide));
  }

  function getWizModeEl() {
    return $("wiz-mode") || $("wiz-sub-mode");
  }

  function safeStorageGet(storage, key) {
    try {
      return storage.getItem(key) || "";
    } catch (_e) {
      return "";
    }
  }

  function safeStorageSet(storage, key, val) {
    try {
      storage.setItem(key, val);
    } catch (_e) {
      // Storage unavailable
    }
  }

  function safeStorageRemove(storage, key) {
    try {
      storage.removeItem(key);
    } catch (_e) {
      // Storage unavailable
    }
  }

  function toast(msg, kind = "info") {
    const stack = $("toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  function showDisconnectBanner(msg) {
    setText("disconnect-banner-text", msg);
    toggleHidden("disconnect-banner", false);
  }

  function hideDisconnectBanner() {
    toggleHidden("disconnect-banner", true);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function handleSessionExpired() {
    const wasExpired = state.sessionExpired;
    authToken = "";
    safeStorageRemove(window.sessionStorage, SESSION_TOKEN_KEY);
    state.sessionExpired = true;
    state.disconnected = true;
    stopPolling();
    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }
    setText("sync-indicator", "Session Expired");
    showDisconnectBanner(SESSION_EXPIRED_MSG);
    if (!wasExpired) {
      toast(SESSION_EXPIRED_MSG, "err");
    }
  }

  function consumeBootstrapHash() {
    const hash = window.location.hash || "";
    if (!hash) return "";
    const trimmed = hash.startsWith("#") ? hash.slice(1) : hash;
    const parts = trimmed.split("&");
    let rawNonce = "";
    for (const part of parts) {
      if (part.startsWith("bootstrap=")) {
        rawNonce = part.slice("bootstrap=".length);
        break;
      }
    }
    if (!rawNonce) return "";
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch (_e) {
      // Ignore restricted history API
    }
    try {
      return decodeURIComponent(rawNonce).trim();
    } catch (_e) {
      return rawNonce.trim();
    }
  }

  const WORKSPACE_EXEMPT_POST_ROUTES = new Set([
    "/api/auth/exchange",
    "/api/workspace/switch",
    "/api/wizard/provision",
    "/api/shutdown",
  ]);

  const AUTH_EXEMPT_ROUTES = new Set([
    "/api/auth/exchange",
    "/api/health",
  ]);

  async function api(method, path, body = null) {
    const upperMethod = String(method || "GET").toUpperCase();
    const routePath = String(path || "").split("?")[0];
    const needsAuth = routePath.startsWith("/api/") && !AUTH_EXEMPT_ROUTES.has(routePath);

    if (needsAuth && !authToken) {
      handleSessionExpired();
      const err = new Error(SESSION_EXPIRED_MSG);
      err.status = 401;
      err.handled = true;
      throw err;
    }

    const headers = {};
    if (needsAuth) {
      headers["X-LTS-Token"] = authToken;
    }
    if (
      upperMethod === "POST" &&
      state.workspaceRoot &&
      !WORKSPACE_EXEMPT_POST_ROUTES.has(routePath)
    ) {
      headers["X-LTS-Workspace"] = state.workspaceRoot;
    }

    const opts = {
      method: upperMethod,
      headers,
      credentials: "same-origin",
    };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }

    const resp = await fetch(path, opts);

    if (resp.status === 401) {
      let errMsg = SESSION_EXPIRED_MSG;
      try {
        const errBody = await resp.json();
        if (errBody && errBody.error) errMsg = String(errBody.error);
      } catch (_e) {
        // Ignore non-JSON 401 body
      }
      if (needsAuth) {
        handleSessionExpired();
      }
      const err = new Error(errMsg);
      err.status = 401;
      err.handled = needsAuth;
      throw err;
    }

    let data;
    try {
      data = await resp.json();
    } catch (_e) {
      if (resp.ok) {
        throw new Error("Malformed JSON response from server");
      }
      data = { ok: false, error: `HTTP ${resp.status}` };
    }

    if (resp.ok && (data === null || typeof data !== "object")) {
      throw new Error("Malformed JSON response from server");
    }

    if (
      resp.status === 409 &&
      data &&
      (data.code === "workspace_mismatch" || data.code === "config_conflict")
    ) {
      if (data.code === "workspace_mismatch") {
        toast(
          data.error || "Active workspace changed in another tab — refreshing workspace.",
          "warn"
        );
        resetWorkspaceUiState();
        const nextActiveWs = data.workspace_root || data.active_workspace;
        if (nextActiveWs) {
          state.workspaceRoot = String(nextActiveWs);
        }
        refreshAfterConflict("workspace");
      } else {
        toast(
          data.error || "Configuration changed elsewhere — reloading latest settings.",
          "warn"
        );
        refreshAfterConflict("config");
      }
      const err = new Error(data.error || `Conflict (${data.code})`);
      err.status = 409;
      err.code = data.code;
      err.handled = true;
      throw err;
    }

    const hasFieldErrors =
      data &&
      data.errors &&
      typeof data.errors === "object" &&
      Object.keys(data.errors).length > 0;
    if (!resp.ok && !hasFieldErrors) {
      const err = new Error((data && data.error) || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }

    return { status: resp.status, ok: resp.ok, data };
  }

  async function refreshAfterConflict(kind) {
    await refreshOverview({ silent: true });
    if (kind === "workspace") {
      if (state.activeTab === "wizard") await loadWizardData();
      else if (state.activeTab === "prompts") await loadPrompts(false);
      else if (state.activeTab === "settings") await loadSettings(true);
      await checkActiveProvisionJob();
    } else if (kind === "config") {
      await loadSettings(true);
    }
  }

  async function copyText(text, label) {
    if (!text) {
      toast(`No content available to copy for ${label}.`, "warn");
      return;
    }
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        toast(`Copied ${label} to clipboard.`, "ok");
        return;
      }
    } catch (_e) {
      // Fall through to execCommand fallback
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let copied = false;
    try {
      copied = Boolean(document.execCommand("copy"));
    } catch (_err) {
      copied = false;
    } finally {
      ta.remove();
    }
    if (copied) {
      toast(`Copied ${label} to clipboard.`, "ok");
    } else {
      toast("Clipboard copy blocked by browser.", "warn");
    }
  }

  function fmtSec(sec) {
    if (sec === null || sec === undefined) return "n/a";
    const s = Math.round(Number(sec));
    if (!Number.isFinite(s)) return "n/a";
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${(s / 3600).toFixed(1)}h`;
  }

  function fmtRate(val) {
    const n = Number(val);
    if (!Number.isFinite(n)) return "0.0/hr";
    return `${n.toFixed(1)}/hr`;
  }

  function fmtTimeShort(iso) {
    if (!iso) return "";
    const idx = iso.indexOf("T");
    if (idx === -1) return iso;
    return iso.slice(idx + 1, idx + 9);
  }

  function isClearFlag(flag) {
    const s = String(flag || "").trim().toUpperCase();
    return !s || s === "NO_AUTO_FLAGS" || s === "NONE";
  }

  function harnessLabel(harness) {
    const key = String(harness || "").trim().toLowerCase();
    return HARNESS_DISPLAY_NAMES[key] || key || "Generic MCP";
  }

  function countPoolWorkers(pool) {
    if (!pool || typeof pool !== "object") return 0;
    if (typeof pool.configured_workers === "number" && Number.isFinite(pool.configured_workers)) {
      return pool.configured_workers;
    }
    if (typeof pool.workers === "number" && Number.isFinite(pool.workers)) {
      return pool.workers;
    }
    if (Array.isArray(pool.workers)) {
      return pool.workers.length;
    }
    return 0;
  }

  function countWorkersFromPools(pools) {
    if (!Array.isArray(pools) || !pools.length) return 0;
    return pools.reduce((acc, p) => acc + countPoolWorkers(p), 0);
  }

  function resolveBlockedExternal(data) {
    if (!data || typeof data !== "object") return "";
    if (typeof data.blocked_external === "string" && data.blocked_external.trim()) {
      return data.blocked_external.trim();
    }
    const audit = data.audit && typeof data.audit === "object" ? data.audit : null;
    if (audit) {
      if (typeof audit.blocked_external === "string" && audit.blocked_external.trim()) {
        return audit.blocked_external.trim();
      }
      if (audit.halt && audit.halt.blocked_external) {
        return String(
          audit.halt.blocked_reason || "External blocker active (claims/BLOCKED_EXTERNAL.flag)."
        ).trim();
      }
    }
    return "";
  }

  function resolvePauseState(data) {
    const audit = (data && data.audit) || {};
    const halt = audit.halt && typeof audit.halt === "object" ? audit.halt : null;
    const blockedText = resolveBlockedExternal(data);
    const isBlockedExternal = Boolean(blockedText);
    const isPaused = halt
      ? Boolean(halt.paused)
      : Boolean(audit.paused && !isBlockedExternal);
    const pauseReason = halt
      ? String(halt.pause_reason || "")
      : String(audit.paused || "");
    const isProjectPaused = Boolean(
      (halt && halt.project_paused) ||
        audit.paused_flag === "PROJECT_PAUSED.flag" ||
        pauseReason.startsWith("PROJECT_PAUSED.flag")
    );
    return { isBlockedExternal, blockedText, isPaused, pauseReason, isProjectPaused };
  }

  function formatDaemonFailure(prefix, data) {
    if (!data || typeof data !== "object") return `${prefix} — check daemon logs.`;
    const lists = [];
    if (Array.isArray(data.daemons)) lists.push(...data.daemons);
    if (data.down && Array.isArray(data.down.daemons)) lists.push(...data.down.daemons);
    if (data.up && Array.isArray(data.up.daemons)) lists.push(...data.up.daemons);
    const failed = lists
      .filter((x) => {
        const act = String(x.action || x.status || "").toLowerCase();
        return (
          act.includes("fail") ||
          Boolean(x.error) ||
          (x.returncode != null && Number(x.returncode) !== 0)
        );
      })
      .map((x) => {
        const reason =
          x.error ||
          x.action ||
          x.status ||
          (x.returncode != null ? `rc=${x.returncode}` : "failed");
        return `${x.name || "daemon"} (${reason})`;
      });
    if (failed.length) {
      return `${prefix}: ${failed.join(", ")}.`;
    }
    if (data.error) return `${prefix}: ${data.error}`;
    return `${prefix} — check daemon logs.`;
  }

  function formatPoolWorkerFailures(workers) {
    if (!Array.isArray(workers)) return "";
    const failed = workers
      .filter((w) => w && w.ok === false)
      .map((w) => `solver-${w.worker || "?"}: ${w.error || w.status || "failed"}`);
    return failed.join("; ");
  }

  function getAnyDaemonRunning(ov) {
    const daemons = ov && ov.audit && ov.audit.daemons && ov.audit.daemons.daemons;
    if (Array.isArray(daemons) && daemons.some((x) => Boolean(x.running))) {
      return true;
    }
    return Boolean(ov && ov.audit && ov.audit.daemons && (ov.audit.daemons.running_count || 0) > 0);
  }

  function syncDaemonToggleDisabled() {
    const btn = $("btn-daemons-toggle");
    if (!btn) return;
    const ov = state.overview;
    const hasConfig = Boolean(ov && ov.has_config);
    const initialized = Boolean(ov && ov.initialized);
    const anyRunning = getAnyDaemonRunning(ov);
    btn.disabled = (!hasConfig || !initialized) && !anyRunning;
  }

  function syncSpeedButtonsDisabled(data) {
    const hasConfig = Boolean(data && data.has_config);
    const hasLoadErr = Boolean(data && data.load_error);
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.disabled = !hasConfig || hasLoadErr;
    });
  }

  function renderGlobalBanners(data) {
    if (!data || typeof data !== "object") return;

    if ("load_error" in data) {
      const loadErr = String(data.load_error || "").trim();
      toggleHidden("config-error-banner", !loadErr);
      if (loadErr) {
        setText("config-error-text", loadErr);
      }
    }

    if ("env_overrides" in data) {
      const ov =
        data.env_overrides && typeof data.env_overrides === "object" ? data.env_overrides : {};
      const agg = ov.aggressiveness || ov.LTS_AGGRESSIVENESS || "";
      const gh = ov.github_handle || ov.OMA_GITHUB_HANDLE || "";
      const parts = [];
      if (agg) parts.push(`LTS_AGGRESSIVENESS=${agg}`);
      if (gh) parts.push(`OMA_GITHUB_HANDLE=${gh}`);
      const hasOv = parts.length > 0;
      toggleHidden("env-override-banner", !hasOv);
      if (hasOv) {
        setText(
          "env-override-text",
          `${parts.join(" · ")} — active in this GUI process environment (managed background daemons follow fleet.config.json).`
        );
      }
    }

    if (
      "blocked_external" in data ||
      (data.audit && ("blocked_external" in data.audit || "halt" in data.audit))
    ) {
      const blockedText = resolveBlockedExternal(data);
      toggleHidden("blocked-external-banner", !blockedText);
      if (blockedText) {
        setText("blocked-external-text", blockedText);
      }
    }

    if (data.portable_bin_dir !== undefined) {
      state.portableBinDir = String(data.portable_bin_dir || "").trim();
      renderPortablePathGuidance();
    }
    if (data.platform) {
      state.platform = String(data.platform);
    }
  }

  // ---------- Cross-Tab Sync ----------

  function broadcastSync(kind, detail = {}) {
    const eventId = `${TAB_ID}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const msg = {
      eventId,
      sender: TAB_ID,
      kind,
      workspaceRoot: state.workspaceRoot,
      ts: Date.now(),
      ...detail,
    };
    seenSyncEvents.add(eventId);
    if (seenSyncEvents.size > 200) {
      const first = seenSyncEvents.values().next().value;
      if (first) seenSyncEvents.delete(first);
    }
    if (syncChannel) {
      try {
        syncChannel.postMessage(msg);
      } catch (_e) {
        // Ignore closed channel
      }
    }
    try {
      window.localStorage.setItem(SYNC_CHANNEL_NAME, JSON.stringify(msg));
    } catch (_e) {
      // Ignore storage quota/access issues
    }
  }

  async function handleSyncMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.sender === TAB_ID) return;
    if (msg.eventId && seenSyncEvents.has(msg.eventId)) return;
    if (msg.eventId) {
      seenSyncEvents.add(msg.eventId);
      if (seenSyncEvents.size > 200) {
        const first = seenSyncEvents.values().next().value;
        if (first) seenSyncEvents.delete(first);
      }
    }

    if (msg.kind === "server_shutdown") {
      state.serverStopped = true;
      stopPolling();
      if (state.provTimer) {
        clearTimeout(state.provTimer);
        state.provTimer = null;
      }
      setText("sync-indicator", "Server stopped");
      showDisconnectBanner(SERVER_STOPPED_MSG);
      return;
    }

    if (state.sessionExpired || state.serverStopped) return;

    if (msg.kind === "workspace_switch") {
      const nextWs = String(msg.workspace_root || msg.workspaceRoot || "");
      if (nextWs && nextWs !== state.workspaceRoot) {
        resetWorkspaceUiState();
        state.workspaceRoot = nextWs;
        toast(`Workspace switched in another tab to ${nextWs}`, "info");
        await refreshOverview({ silent: true });
        if (state.activeTab === "wizard") await loadWizardData();
        else if (state.activeTab === "prompts") await loadPrompts(false);
        else if (state.activeTab === "settings") await loadSettings(true);
        await checkActiveProvisionJob();
      }
      return;
    }

    if (msg.kind === "speed_changed") {
      state.prompts = null;
      state.doctor = null;
      if (msg.aggressiveness) {
        if (state.settings && state.settings.config) {
          state.settings.config.aggressiveness = msg.aggressiveness;
        }
        if (state.settingsDirty && !state.settingsTouchedAgg) {
          setVal("set-agg", msg.aggressiveness);
        }
      }
      await refreshOverview({ silent: true });
      if (state.activeTab === "settings" && !state.settingsDirty) await loadSettings(true);
      if (state.activeTab === "prompts") await loadPrompts(false);
      return;
    }

    if (msg.kind === "config_saved" || msg.kind === "provision_done") {
      state.prompts = null;
      state.doctor = null;
      if (msg.kind === "provision_done") {
        toggleHidden("settings-reload-banner", true);
      }
      await refreshOverview({ silent: true });
      if (state.activeTab === "settings" && !state.settingsDirty) await loadSettings(true);
      if (state.activeTab === "prompts") await loadPrompts(false);
      if (state.activeTab === "wizard") await loadWizardData();
      return;
    }

    if (msg.kind === "prompts_changed") {
      state.prompts = null;
      if (state.activeTab === "prompts") await loadPrompts(false);
      else if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
    }
  }

  function initCrossTabSync() {
    if (typeof BroadcastChannel === "function") {
      try {
        syncChannel = new BroadcastChannel(SYNC_CHANNEL_NAME);
        syncChannel.addEventListener("message", (ev) => {
          handleSyncMessage(ev.data);
        });
      } catch (_e) {
        syncChannel = null;
      }
    }
    window.addEventListener("storage", (ev) => {
      if (ev.key !== SYNC_CHANNEL_NAME || !ev.newValue) return;
      try {
        const parsed = JSON.parse(ev.newValue);
        handleSyncMessage(parsed);
      } catch (_e) {
        // Ignore malformed storage event
      }
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || !authToken || state.sessionExpired || state.serverStopped) return;
      refreshOverview({ silent: true });
    });
  }

  // ---------- Theme ----------

  function initTheme() {
    const saved = safeStorageGet(window.localStorage, "lts_theme");
    const prefersDark =
      window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme = saved || (prefersDark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
    setText("btn-theme-toggle", theme === "dark" ? "Light" : "Dark");
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    safeStorageSet(window.localStorage, "lts_theme", next);
    setText("btn-theme-toggle", next === "dark" ? "Light" : "Dark");
  }

  // ---------- Workspace Reset ----------

  function resetWorkspaceUiState() {
    state.workspaceEpoch += 1;
    state.overviewReqSeq += 1;
    state.doctorReqSeq += 1;
    state.harnessesReqSeq += 1;
    state.backendHealthReqSeq += 1;
    state.promptsReqSeq += 1;
    state.settingsReqSeq += 1;
    state.logReqSeq += 1;
    state.inboxReqSeq += 1;
    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }
    state.provJobId = "";
    state.provLogOffset = 0;
    state.provPollErrors = 0;
    state.overview = null;
    state.prompts = null;
    state.settings = null;
    state.settingsPools = [];
    state.doctor = null;
    state.harnesses = [];
    state.poolActionInFlight.clear();
    state.wizardTouched.clear();
    state.wizardSshReady = false;
    state.wizardSpeed = "balanced";
    setSettingsDirty(false);

    toggleHidden("settings-reload-banner", true);
    toggleHidden("blocked-external-banner", true);
    setText("blocked-external-text", "");
    setVal("wiz-handle", "");
    const modeEl = getWizModeEl();
    if (modeEl) modeEl.value = "site";
    toggleHidden("wiz-ssh-box", false);
    setVal("wiz-ssh-path", "");
    setVal("wiz-harness", "antigravity");
    setVal("wiz-model", "default");
    setVal("wiz-tier", "any");
    setText("wiz-mcp-status", "");
    setText("set-backend-health-out", "");
    setText("wiz-ssh-pub", "");
    toggleHidden("wiz-ssh-pub-wrap", true);
    const sshBadge = $("wiz-ssh-status-badge");
    if (sshBadge) {
      sshBadge.textContent = "Checking...";
      sshBadge.className = "badge badge-muted";
    }
    const provStatus = $("wiz-prov-status");
    if (provStatus) {
      provStatus.textContent = "Ready";
      provStatus.className = "status-pill status-muted";
    }
    const provBtn = $("btn-wiz-provision");
    if (provBtn) provBtn.disabled = false;
    setText("wiz-prov-log", DEFAULT_PROV_LOG_PLACEHOLDER);
    setText("wiz-final-doctor-summary", DEFAULT_FINAL_DOC_SUMMARY);
    toggleHidden("wiz-final-doctor-details", true);
    const fdd = $("wiz-final-doctor-details");
    if (fdd) fdd.innerHTML = "";
    toggleHidden("wiz-ws-checks-details", true);
    const wcl = $("wiz-ws-check-list");
    if (wcl) wcl.innerHTML = "";
    const whl = $("wiz-harnesses-list");
    if (whl) whl.innerHTML = "";
    clearFieldErrors();
  }

  // ---------- Tabs ----------

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tab}`);
    });
    if (tab === "overview") refreshOverview({ silent: true });
    if (tab === "wizard") {
      loadWizardData();
      if (state.wizardStep === 4) checkActiveProvisionJob();
    }
    if (tab === "prompts") loadPrompts(false);
    if (tab === "settings") loadSettings(false);
  }

  // ---------- Polling & Overview ----------

  function scheduleNextPoll() {
    stopPolling();
    if (state.sessionExpired || state.serverStopped || !authToken) return;
    const idx = Math.min(state.pollFailureCount, POLL_BACKOFF_MS.length - 1);
    const delay = POLL_BACKOFF_MS[idx];
    state.pollTimer = setTimeout(async () => {
      state.pollTimer = null;
      if (
        !document.hidden &&
        !state.sessionExpired &&
        !state.serverStopped &&
        !state.pollInFlight
      ) {
        await refreshOverview({ silent: true });
      }
      scheduleNextPoll();
    }, delay);
  }

  async function refreshOverview(opts = {}) {
    if (state.sessionExpired || state.serverStopped || !authToken) return false;
    if (state.pollInFlight && opts.silent && !opts.manual) return false;

    const reqSeq = ++state.overviewReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.pollInFlight = true;
    try {
      const { data } = await api("GET", "/api/overview?window_minutes=20");
      if (reqSeq !== state.overviewReqSeq || wsEpoch !== state.workspaceEpoch) {
        return false;
      }

      const prevWs = state.workspaceRoot;
      if (data.workspace_root) {
        state.workspaceRoot = String(data.workspace_root);
      }
      if (prevWs && state.workspaceRoot && prevWs !== state.workspaceRoot) {
        resetWorkspaceUiState();
        state.workspaceRoot = String(data.workspace_root);
        toast(`Active workspace changed to ${state.workspaceRoot}`, "info");
        if (state.activeTab === "wizard") loadWizardData();
        else if (state.activeTab === "prompts") loadPrompts(false);
        else if (state.activeTab === "settings") loadSettings(true);
      }

      const wasDisconnected = state.disconnected;
      state.pollFailureCount = 0;
      state.disconnected = false;
      if (wasDisconnected) {
        hideDisconnectBanner();
        toast("Reconnected to local GUI server.", "ok");
      }

      state.overview = data;
      renderGlobalBanners(data);
      renderTopbar(data);
      renderOverview(data);
      setText("sync-indicator", `Updated ${fmtTimeShort(data.ts)}`);
      return true;
    } catch (err) {
      if (reqSeq !== state.overviewReqSeq || wsEpoch !== state.workspaceEpoch) {
        return false;
      }
      if (state.sessionExpired || state.serverStopped) {
        return false;
      }
      state.pollFailureCount += 1;
      setText("sync-indicator", "Disconnected");
      showDisconnectBanner(
        "Could not reach the local GUI server (background daemons continue running). Retrying automatically..."
      );
      if (!state.disconnected || opts.manual) {
        if (!err.handled) {
          toast(`Status refresh failed: ${err.message}`, "err");
        }
      }
      state.disconnected = true;
      return false;
    } finally {
      state.pollInFlight = false;
    }
  }

  function renderTopbar(data) {
    setText("app-version", `v${data.version || ""}`);
    setText("topbar-workspace", data.workspace_root || "");
    setText("footer-config-path", data.config_path || "");

    const audit = data.audit || {};
    const d = audit.daemons || {};
    const statusEl = $("topbar-status");
    const daemonsBtn = $("btn-daemons-toggle");
    const pauseBtn = $("btn-pause-toggle");

    const hasConfig = Boolean(data.has_config);
    const initialized = Boolean(data.initialized);
    const anyRunning = getAnyDaemonRunning(data);
    const { isBlockedExternal, blockedText, isPaused, pauseReason, isProjectPaused } =
      resolvePauseState(data);

    toggleHidden("wizard-needed-dot", initialized);

    if (statusEl) {
      statusEl.title = "";
      if (!initialized) {
        statusEl.textContent = "Setup Needed";
        statusEl.className = "status-pill status-warn";
      } else if (isBlockedExternal) {
        statusEl.textContent = "Externally Blocked";
        statusEl.title = blockedText;
        statusEl.className = "status-pill status-err";
      } else if (isPaused) {
        statusEl.textContent = isProjectPaused ? "Project Paused" : "Paused";
        statusEl.title = pauseReason;
        statusEl.className = "status-pill status-warn";
      } else if (d.running_count > 0 && d.all_running) {
        statusEl.textContent = `Running (${d.running_count}/${d.expected_count} daemons)`;
        statusEl.className = "status-pill status-ok";
      } else if (d.running_count > 0) {
        statusEl.textContent = `Partial (${d.running_count}/${d.expected_count} daemons)`;
        statusEl.className = "status-pill status-warn";
      } else if (anyRunning) {
        statusEl.textContent = "Stray Daemon Running";
        statusEl.className = "status-pill status-warn";
      } else {
        statusEl.textContent = "Daemons Stopped";
        statusEl.className = "status-pill status-muted";
      }
    }

    if (daemonsBtn) {
      daemonsBtn.textContent = anyRunning ? "Stop Daemons" : "Start Daemons";
      daemonsBtn.className = anyRunning ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm";
      daemonsBtn.disabled = (!hasConfig || !initialized) && !anyRunning;
    }

    if (pauseBtn) {
      pauseBtn.textContent = isPaused ? "Resume Fleet" : "Pause Fleet";
      pauseBtn.disabled = !hasConfig && !isPaused;
    }

    const mode = (audit.host && audit.host.aggressiveness) || "balanced";
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.speed === mode);
    });
    syncSpeedButtonsDisabled(data);

    const copyOvQuick = $("btn-copy-overseer-quick");
    if (copyOvQuick) {
      copyOvQuick.disabled = !hasConfig;
    }
  }

  function renderPoolsList(data) {
    const poolsEl = $("ov-pools-list");
    if (!poolsEl) return;
    const rawPools = Array.isArray(data.pools)
      ? data.pools
      : data.pools && Array.isArray(data.pools.pools)
        ? data.pools.pools
        : [];
    const hasConfig = Boolean(data.has_config);
    const initialized = Boolean(data.initialized);

    if (!rawPools.length) {
      poolsEl.innerHTML = `<div class="small muted">No worker pools configured yet. Complete the Setup Wizard or configure pools in Settings.</div>`;
      return;
    }

    poolsEl.innerHTML = rawPools
      .map((p) => {
        const pName = String(p.name || "default");
        const harness = String(p.harness || "generic-mcp").trim().toLowerCase();
        const hLabel = harnessLabel(harness);
        const model = String(p.model || "default");
        const tier = String(p.tier || "any");
        const workerCount = countPoolWorkers(p);
        const runningCount = Number(p.running_count ?? 0);
        const cdObj = p.cooldown && typeof p.cooldown === "object" ? p.cooldown : null;
        const isCooling = Boolean(p.cooling_down || cdObj);
        const activeCdCount = Number(p.active_cooldown_count || 0);
        const cdRemSec = cdObj && Number.isFinite(Number(cdObj.remaining_sec)) ? Number(cdObj.remaining_sec) : 0;
        const budgetVal = Number(p.daily_budget_usd || 0);
        const budgetTxt =
          Number.isFinite(budgetVal) && budgetVal > 0
            ? `$${budgetVal % 1 === 0 ? budgetVal.toFixed(0) : budgetVal.toFixed(2)}/day`
            : "uncapped";
        const isCliPool = CLI_DISPATCH_HARNESSES.has(harness);
        const busy = state.poolActionInFlight.has(pName);

        let statusBadge = "";
        if (isCooling) {
          const cdTip = cdObj && cdObj.reason ? ` title="${esc(cdObj.reason)}"` : "";
          const remTxt = cdRemSec > 0 ? ` (${Math.ceil(cdRemSec / 60)}m)` : "";
          statusBadge = `<span class="badge badge-warn"${cdTip}>Cooling Down${esc(remTxt)}</span>`;
        } else if (activeCdCount > 0) {
          statusBadge = `<span class="badge badge-warn">${esc(activeCdCount)} Cooling</span>`;
        } else if (isCliPool) {
          statusBadge =
            runningCount > 0
              ? `<span class="badge badge-ok">Active (${esc(runningCount)}/${esc(workerCount)})</span>`
              : `<span class="badge badge-muted">Idle (0/${esc(workerCount)})</span>`;
        } else {
          statusBadge = initialized
            ? `<span class="badge badge-ok">Active</span>`
            : `<span class="badge badge-muted">Ready</span>`;
        }

        const controlsHtml = isCliPool
          ? `<button type="button" class="btn btn-primary btn-xs js-pool-start" data-pool="${esc(pName)}"${!initialized || busy || isCooling ? " disabled" : ""}>Start</button>
             <button type="button" class="btn ${runningCount > 0 ? "btn-danger" : "btn-secondary"} btn-xs js-pool-stop" data-pool="${esc(pName)}"${!hasConfig || busy ? " disabled" : ""}>Stop</button>`
          : `<span class="badge badge-accent">MCP Attached</span>`;

        return `<div class="pool-card">
          <div class="pool-card-head">
            <div class="btn-row">
              <strong class="mono">${esc(pName)}</strong>
              <span class="badge badge-accent">${esc(hLabel)}</span>
            </div>
            ${statusBadge}
          </div>
          <div class="pool-card-meta">
            <span class="mono">model: ${esc(model)}</span>
            <span class="badge badge-muted">tier: ${esc(tier)}</span>
            <span class="mono">${esc(workerCount)} worker(s)</span>
            <span class="mono">budget: ${esc(budgetTxt)}</span>
          </div>
          <div class="btn-row">
            ${controlsHtml}
          </div>
        </div>`;
      })
      .join("");
  }

  function renderBackendNodes(data, audit) {
    const nodesEl = $("ov-backend-nodes");
    if (!nodesEl) return;
    const bHealth =
      data.backend_health && typeof data.backend_health === "object" ? data.backend_health : null;
    const nodes = bHealth && Array.isArray(bHealth.nodes) ? bHealth.nodes : [];

    if (nodes.length) {
      nodesEl.innerHTML = nodes
        .map((n) => {
          const nid = n.id || "node";
          const transport = n.transport || "local";
          const isOk = n.ok !== false;
          const freeSlots = Number(n.free_slots ?? 0);
          const maxSlots = Number(n.max_slots ?? 0);
          const lat = Number(n.latency_ms);
          const latTxt = Number.isFinite(lat) ? `${Math.round(lat)}ms` : "--ms";
          const chipCls = isOk ? "node-ok" : "node-err";
          const badgeCls = isOk ? "badge-ok" : "badge-err";
          const badgeTxt = isOk ? "OK" : "ERR";
          const tipParts = [];
          if (n.message) tipParts.push(String(n.message));
          if (Number(n.cooldown_remaining_sec || 0) > 0) {
            tipParts.push(`cooldown ${Math.round(Number(n.cooldown_remaining_sec))}s`);
          }
          const tipAttr = tipParts.length ? ` title="${esc(tipParts.join(" — "))}"` : "";
          return `<span class="node-chip ${chipCls} mono"${tipAttr}>
            <strong>${esc(nid)}</strong>
            <span class="muted">${esc(transport)}</span>
            <span>${esc(freeSlots)}/${esc(maxSlots)}</span>
            <span class="muted">${esc(latTxt)}</span>
            <span class="badge ${badgeCls}">${badgeTxt}</span>
          </span>`;
        })
        .join("");
      return;
    }

    if (bHealth && bHealth.backend_name) {
      const isOk = bHealth.ok !== false;
      const lat = Number(bHealth.latency_ms);
      const latTxt = Number.isFinite(lat) ? `${Math.round(lat)}ms` : "--ms";
      nodesEl.innerHTML = `<span class="node-chip ${isOk ? "node-ok" : "node-err"} mono">
        <strong>${esc(bHealth.backend_name)}</strong>
        <span>${esc(bHealth.free_slots ?? 0)}/${esc(bHealth.total_slots ?? 0)}</span>
        <span class="muted">${esc(latTxt)}</span>
        <span class="badge ${isOk ? "badge-ok" : "badge-err"}">${isOk ? "OK" : "ERR"}</span>
      </span>`;
      return;
    }

    nodesEl.innerHTML = `<span class="small muted">Compute backend: <span class="mono">${esc(audit.backend || "local")}</span></span>`;
  }

  function renderOverview(data) {
    const audit = data.audit || {};
    const host = audit.host || {};
    const budget = data.budget || {};
    const gate = data.compile_gate || {};
    const sub = audit.submitter || {};
    const handoff = sub.handoff || {};
    const batch = sub.batch || {};
    const ref = audit.refresher || {};
    const { isPaused, pauseReason, isProjectPaused } = resolvePauseState(data);

    toggleHidden("overview-setup-banner", Boolean(data.initialized));
    toggleHidden("overview-paused-banner", !isPaused);
    if (isPaused) {
      setText(
        "paused-banner-title",
        isProjectPaused ? "Fleet is Project-Paused" : "Fleet is Paused"
      );
      setText(
        "paused-banner-detail",
        `${pauseReason} — Workers finish in-flight proofs and stop claiming new targets until resumed.`
      );
    }

    // Verified Solves/Hour Hero Strip
    const vel = data.verified_solves_per_hour || audit.verified_solves_per_hour || {};
    const fleetVel = vel.fleet || {};
    const rate1h = Number(fleetVel["1h"] ?? 0);
    setText("ov-solves-1h", fmtRate(rate1h));
    setText("ov-solves-4h", fmtRate(fleetVel["4h"] ?? 0));
    setText("ov-solves-24h", fmtRate(fleetVel["24h"] ?? 0));
    setText("ov-solves-total", String(fleetVel.total_verified ?? 0));

    const rescueCount =
      data.rescue_count !== undefined
        ? Number(data.rescue_count || 0)
        : Number(audit.rescue_count || 0);
    setText("ov-rescue-count", String(Number.isFinite(rescueCount) ? rescueCount : 0));

    const sysSummary = data.systematization || audit.systematization || {};
    const unsystematized = Array.isArray(sysSummary.unsystematized_repeats)
      ? sysSummary.unsystematized_repeats
      : [];
    const sysDebtEl = $("ov-sys-debt");
    if (sysDebtEl) {
      sysDebtEl.textContent = String(unsystematized.length);
      const tile = sysDebtEl.closest(".hero-metric");
      if (tile) {
        tile.classList.toggle("hero-warn", unsystematized.length > 0);
        tile.classList.toggle("hero-ok", unsystematized.length === 0);
      }
      sysDebtEl.title = unsystematized.length
        ? unsystematized
            .map((r) => `${r.category || "?"} (${r.open_nudges ?? r.nudge_count_since_fix ?? "?"})`)
            .join(", ")
        : "No unsystematized Rule-of-Two repeat debt";
    }
    const solves1hEl = $("ov-solves-1h");
    if (solves1hEl) {
      const tile = solves1hEl.closest(".hero-metric");
      if (tile) tile.classList.toggle("hero-ok", Number.isFinite(rate1h) && rate1h > 0);
    }

    // Card 1: Compile-Slot Gate & Compute Nodes
    const ramUsed = Number(host.ram_used_gb || 0);
    const ramTotal = Number(host.ram_total_gb || 0);
    const ramAvail = Number(host.ram_avail_gb || 0);
    const ramReserve = Number(budget.ram_reserve_gb || 0);

    setText("ov-mode-badge", host.aggressiveness || "balanced");
    setText(
      "ov-ram-text",
      `${ramUsed.toFixed(1)} / ${ramTotal.toFixed(1)} GiB (${host.ram_used_pct ?? 0}%)`
    );
    const fill = $("ov-ram-fill");
    if (fill) {
      const pct = Math.max(0, Math.min(100, Number(host.ram_used_pct || 0)));
      fill.style.width = `${pct}%`;
      fill.className = "ram-bar-fill" + (pct >= 88 ? " critical" : pct >= 75 ? " high" : "");
    }

    const reservePct =
      ramTotal > 0 ? Math.max(0, Math.min(98, 100 * (1 - ramReserve / ramTotal))) : 80;
    const reserveMarker = $("ov-ram-reserve-marker");
    if (reserveMarker) reserveMarker.style.left = `${reservePct.toFixed(1)}%`;
    setText("ov-ram-avail", `Available: ${ramAvail.toFixed(1)} GiB`);
    setText(
      "ov-ram-reserve",
      `Reserve floor: ${budget.ram_reserve_gb ?? "--"} GiB (+${budget.admit_floor_gb ?? "--"} GiB admit floor)`
    );

    const activeN = Number(gate.active_count || 0);
    const maxN = Math.max(1, Number(gate.max_slots || 1));
    const isRemoteGate = gate.source === "remote";
    setText(
      "ov-slots-text",
      isRemoteGate ? `${activeN} / ${maxN} active (remote)` : `${activeN} / ${maxN} active`
    );

    const pipsEl = $("ov-slot-pips");
    if (pipsEl) {
      pipsEl.innerHTML = "";
      for (let i = 0; i < maxN; i++) {
        const pip = document.createElement("div");
        pip.className = "slot-pip" + (i < activeN ? " active" : "");
        pipsEl.appendChild(pip);
      }
    }

    const activeSlots = Array.isArray(gate.active_slots) ? gate.active_slots : [];
    const chipsEl = $("ov-slot-chips");
    if (chipsEl) {
      if (activeSlots.length) {
        chipsEl.innerHTML = activeSlots
          .map((s) => `<span class="slot-chip mono">${esc(s.label)} (${esc(s.age_sec)}s)</span>`)
          .join("");
      } else if (isRemoteGate) {
        chipsEl.innerHTML =
          activeN > 0
            ? `<span class="small muted">${esc(activeN)} remote slot(s) active on backend ${esc(audit.backend || "remote")}.</span>`
            : `<span class="small muted">Idle on remote backend (${esc(audit.backend || "remote")}).</span>`;
      } else {
        chipsEl.innerHTML = `<span class="small muted">Idle &mdash; next Lean compile admits immediately.</span>`;
      }
    }

    const waitTickets = Array.isArray(gate.waiting_tickets) ? gate.waiting_tickets : [];
    const waitEl = $("ov-slot-wait-chips");
    if (waitEl) {
      if (waitTickets.length) {
        waitEl.classList.remove("hidden");
        waitEl.innerHTML =
          `<span class="small muted">Waiting:</span>` +
          waitTickets
            .map((t) => `<span class="slot-chip mono">${esc(t.label)} (${esc(t.wait_sec)}s)</span>`)
            .join("");
      } else {
        waitEl.classList.add("hidden");
        waitEl.innerHTML = "";
      }
    }

    const loadTxt =
      host.load_1m === null || host.load_1m === undefined ? "n/a" : String(host.load_1m);
    setText("ov-cpu-text", `${host.cpus ?? "--"} cores (load ${loadTxt})`);
    setText("ov-lean-budget", `-j ${budget.lean_threads ?? "--"} -M ${budget.lean_memory_mb ?? "--"}`);
    setText("ov-slot-queue", `${gate.waiting_count ?? waitTickets.length} waiting`);
    setText("ov-backend", audit.backend || "local");
    renderBackendNodes(data, audit);

    // Card 2: Submitter Pipeline & Daemons
    setText("ov-sub-mode", `mode: ${data.submission_mode || "site"}`);
    setText("ov-ho-done", String(handoff.done || 0));
    setText("ov-ho-pending", String(handoff.pending || 0));
    setText("ov-ho-proc", String(handoff.processing || 0));
    setText("ov-ho-raced", String(handoff.raced || 0));
    setText("ov-ho-failed", String(handoff.failed || 0));

    setText("ov-site-receipts", String(batch.site_receipts || 0));
    setText("ov-site-rejected", String(batch.site_rejected || 0));
    setText("ov-sent-prs", String(batch.sent_prs || 0));
    setText("ov-batch-queue", `${batch.queue || 0} q / ${batch.sending || 0} send`);
    setText(
      "ov-refresher-age",
      `Tree queue: ${fmtSec(ref.tree_age_sec)} | Root: ${fmtSec(ref.root_age_sec)}`
    );

    renderDaemonList(
      $("ov-daemon-list"),
      (audit.daemons && audit.daemons.daemons) || [],
      sub.heartbeats || {},
      {
        refresher: ref,
        hygiene: data.hygiene || null,
        initialized: Boolean(data.initialized),
      }
    );

    // Card 3: Worker Pools
    renderPoolsList(data);

    // Card 4: Workers Table (6 columns, read-only Prompt jump + clickable Inbox badge, NO Nudge)
    const tbody = $("ov-workers-tbody");
    if (tbody) {
      const workers = audit.workers || [];
      if (!workers.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No workers active yet. Complete the Setup Wizard to provision isolated worktrees.</td></tr>`;
      } else {
        tbody.innerHTML = workers
          .map((w) => {
            const poolName = w.pool || "default";
            const hLabel = harnessLabel(w.harness);
            const idleTxt =
              w.idle_min === null || w.idle_min === undefined ? "new" : `${w.idle_min}m`;
            const claims = Array.isArray(w.active_claims) ? w.active_claims : [];
            const claimsHtml = claims.length
              ? claims
                  .map(
                    (c) =>
                      `<span class="mono">${esc(c.problem)}</span> <span class="muted small">(${esc(c.age_min)}m)</span>`
                  )
                  .join("<br>")
              : `<span class="muted">none</span>`;

            const wVel = w.verified_solves_per_hour || {};
            const wRate1h = fmtRate(wVel["1h"] ?? 0);
            const wTotal = Number(wVel.total ?? 0);
            const st = w.window_stats || {};
            const solvesHtml = `<div><strong class="mono">${esc(wRate1h)}</strong> <span class="muted small">(${esc(wTotal)} total)</span></div><div class="mono small muted">comp ${esc(st.compile || 0)} (fail ${esc(st.compile_fail || 0)}) &middot; ho ${esc(st.handoff || 0)}</div>`;

            const statusParts = [];
            if (w.state === "QUOTA_COOLDOWN" || w.cooldown) {
              statusParts.push(`<span class="badge badge-warn">Cooldown</span>`);
            } else if (w.state === "COMPILING" || w.active_compile_slot) {
              statusParts.push(`<span class="badge badge-accent">Compiling</span>`);
            }

            const realFlags = (w.flags || []).filter((f) => !isClearFlag(f));
            const isUnconfigured = realFlags.includes("UNCONFIGURED_WORKER");
            if (realFlags.length) {
              realFlags.forEach((f) => {
                statusParts.push(`<span class="badge badge-warn">${esc(f)}</span>`);
              });
            } else {
              statusParts.push(
                `<span class="badge badge-ok" title="NO_AUTO_FLAGS">No Auto Flags</span>`
              );
            }

            const unreadCount = Number(w.unread_inbox || 0);
            if (unreadCount > 0) {
              statusParts.push(
                `<button type="button" class="badge badge-warn badge-btn js-open-inbox" data-worker="${esc(w.worker)}">${esc(unreadCount)} unread</button>`
              );
            }

            if (!isUnconfigured) {
              statusParts.push(
                `<button type="button" class="btn btn-secondary btn-xs js-jump-worker-prompt" data-worker="${esc(w.worker)}" title="View solver-${esc(w.worker)}.md prompt">Prompt</button>`
              );
            }

            return `<tr>
              <td class="mono"><strong>solver-${esc(w.worker)}</strong></td>
              <td><span class="mono">${esc(poolName)}</span> <span class="badge badge-muted">${esc(hLabel)}</span></td>
              <td class="mono small">${esc(idleTxt)}</td>
              <td>${claimsHtml}</td>
              <td>${solvesHtml}</td>
              <td><div class="btn-row">${statusParts.join("")}</div></td>
            </tr>`;
          })
          .join("");
      }
    }

    // Card 5: Read-Only Active Overseer & Automated Hygiene
    const hygEl = $("ov-hygiene-status");
    if (hygEl) {
      const hyg = data.hygiene && typeof data.hygiene === "object" ? data.hygiene : {};
      const daemonsArr =
        audit.daemons && Array.isArray(audit.daemons.daemons) ? audit.daemons.daemons : [];
      const hygDaemon = daemonsArr.find(
        (d) => d && (d.name === "hygiene" || d.kind === "hygiene")
      );
      const hygStatusRaw = String(hyg.status || "").trim().toLowerCase();
      const isDisabled =
        (hyg.enabled === false && !hyg.running) ||
        hygStatusRaw === "off" ||
        hygStatusRaw === "disabled";
      const isLive =
        !isDisabled &&
        (Boolean(hyg.running) ||
          Boolean(hyg.live) ||
          Boolean(hyg.alive) ||
          hygStatusRaw === "live" ||
          hygStatusRaw === "healthy" ||
          hygStatusRaw === "starting" ||
          hygStatusRaw === "running" ||
          hygStatusRaw === "up" ||
          Boolean(hygDaemon && (hygDaemon.running || hygDaemon.external)));

      if (isDisabled) {
        hygEl.textContent = "Hygiene: Off";
        hygEl.className = "badge badge-muted";
        hygEl.title = "Deterministic hygiene daemon disabled in settings.";
      } else if (isLive) {
        const ageVal = hyg.snapshot_age_sec ?? hyg.age_sec;
        const agePart =
          ageVal !== null && ageVal !== undefined && Number.isFinite(Number(ageVal))
            ? ` (${fmtSec(ageVal)} ago)`
            : "";
        hygEl.textContent = "Hygiene: Live";
        hygEl.className = "badge badge-ok";
        hygEl.title = `Deterministic hygiene daemon active${agePart}`;
      } else {
        hygEl.textContent = "Hygiene: Down";
        hygEl.className = "badge badge-warn";
        hygEl.title = "Deterministic hygiene daemon is enabled but not currently running.";
      }
    }

    const flagsEl = $("ov-overseer-flags") || $("ov-fleet-flags");
    if (flagsEl) {
      const realFleetFlags = (audit.fleet_flags || []).filter((f) => !isClearFlag(f));
      if (!realFleetFlags.length) {
        flagsEl.innerHTML = `<span class="badge badge-ok" title="NO_AUTO_FLAGS">No Auto Flags</span>`;
      } else {
        flagsEl.innerHTML = realFleetFlags
          .map((f) => `<span class="badge badge-err">${esc(f)}</span>`)
          .join("");
      }
    }

    const feedEl = $("ov-overseer-feed") || $("ov-feed-list");
    if (feedEl) {
      const feed = data.feed || [];
      if (!feed.length) {
        feedEl.innerHTML = `<div class="feed-item"><span class="muted">No recent Overseer or fleet events recorded yet.</span></div>`;
      } else {
        feedEl.innerHTML = feed
          .slice(0, 20)
          .map((ev) => {
            const detail = formatFeedEvent(ev);
            return `<div class="feed-item">
              <div><strong class="mono">${esc(ev.worker || "fleet")}</strong> &middot; ${esc(detail)}</div>
              <span class="feed-ts mono">${esc(fmtTimeShort(ev.ts))}</span>
            </div>`;
          })
          .join("");
      }
    }

    const resEl = $("ov-results-list");
    if (resEl) {
      const results = data.recent_results || [];
      if (!results.length) {
        resEl.innerHTML = `<div class="feed-item"><span class="muted">No submitter verification or batch receipts yet.</span></div>`;
      } else {
        resEl.innerHTML = results
          .slice(0, 20)
          .map((r) => {
            const evName = String(r.event || r.kind || r.status || "submit");
            const hasRc = r.rc !== undefined && r.rc !== null;
            const rcNum = hasRc ? Number(r.rc) : 0;
            const isFail = (hasRc && rcNum !== 0) || evName.endsWith("_fail");
            let label = "";
            if (evName === "send") {
              const filesPart =
                r.files !== undefined && r.files !== null ? ` ${r.files} file(s)` : "";
              label = `batch send (${r.submitter || "submitter"})${filesPart} rc=${hasRc ? r.rc : "?"}`;
            } else if (evName === "atomic_bundle_fail") {
              label = `atomic_bundle_fail: ${r.failed_item || r.problem || "bundle"}${hasRc ? ` rc=${r.rc}` : ""}`;
            } else if (evName === "submit_fail") {
              label = `submit_fail: ${r.problem || r.failed_item || ""}${hasRc ? ` rc=${r.rc}` : ""}`;
            } else {
              const itemTxt =
                r.problem ||
                r.failed_item ||
                (Array.isArray(r.items) ? r.items.join(", ") : "");
              label = `${evName}${itemTxt ? ": " + itemTxt : ""}${hasRc && rcNum !== 0 ? ` rc=${r.rc}` : ""}`;
            }
            const badgeHtml = isFail ? `<span class="badge badge-err">FAIL</span> ` : "";
            return `<div class="feed-item">
              <div class="mono">${badgeHtml}${esc(label)}</div>
              <span class="feed-ts mono">${esc(fmtTimeShort(r.ts))}</span>
            </div>`;
          })
          .join("");
      }
    }
  }

  function formatFeedEvent(ev) {
    const k = ev.kind || "";
    if (k === "nudge_sent") {
      return `Nudged solver-${ev.target_worker || "?"} [${ev.severity || "warn"}]`;
    }
    if (k === "nudge_hook_fail") {
      const parts = [];
      if (ev.target_worker) parts.push(`solver-${ev.target_worker}`);
      if (ev.rc !== undefined && ev.rc !== null) parts.push(`rc=${ev.rc}`);
      if (ev.reason) parts.push(String(ev.reason));
      if (ev.error) parts.push(String(ev.error));
      return `Nudge hook failed${parts.length ? ": " + parts.join(" — ") : ""}`;
    }
    if (k === "race_check") {
      const apiTxt = ev.api_ok === false ? "API error" : "API ok";
      return `Race check (${apiTxt}): active=${ev.active || 0}, raced=${ev.raced || 0}, unverified=${ev.unverified || 0}, clean=${ev.clean || 0}`;
    }
    if (k === "race_check_ownerless_lock") {
      return `Ownerless lock: ${ev.problem || "?"}${ev.reason ? " (" + ev.reason + ")" : ""}`;
    }
    if (k === "hygiene_reap") {
      const what = ev.kind_reaped || ev.target || ev.reason || "stale state";
      const cnt = ev.count !== undefined && ev.count !== null ? ` (${ev.count})` : "";
      return `Hygiene reaped ${what}${cnt}`;
    }
    if (k === "hygiene_soundness_alert") {
      const target = ev.target_worker ? `solver-${ev.target_worker}` : "";
      const fileTxt = ev.file || ev.problem || "";
      const iss = Array.isArray(ev.issues) ? ev.issues.join("; ") : ev.issues || "";
      return `Hygiene soundness alert${target ? " " + target : ""}${fileTxt ? " " + fileTxt : ""}${iss ? ": " + iss : ""}`;
    }
    if (k === "block_external") {
      return `External blocker active${ev.reason ? ": " + ev.reason : ""}`;
    }
    if (k === "unblock_external") {
      return "External blocker cleared";
    }
    if (k === "sys_nudge") {
      return `Systematization nudge (${ev.category || "?"}${ev.target_worker ? " -> solver-" + ev.target_worker : ""})`;
    }
    if (k === "sys_fix") {
      return `Systematization Rung ${ev.rung ?? "?"} fix (${ev.category || "?"})`;
    }
    if (k === "sys_harvest") {
      const src = ev.source_worker ? `solver-${ev.source_worker}` : "fleet";
      return `Harvested win (Rung ${ev.rung ?? "?"}) from ${src}${ev.pattern ? ": " + ev.pattern : ""}`;
    }
    if (k === "throughput_asymmetry") {
      return `Throughput asymmetry${ev.detail ? ": " + ev.detail : ""}`;
    }
    if (k === "backlog_pressure") {
      return `Submitter backlog pressure${ev.pending != null ? ` (pending=${ev.pending})` : ""}`;
    }
    if (k === "queue_exhaustion_approaching") {
      return `Queue exhaustion approaching${ev.unclaimed != null ? ` (unclaimed=${ev.unclaimed})` : ""}`;
    }
    if (k === "rescue_created") {
      return `Rescue bundle deposited: ${ev.problem || ev.bundle_id || ""}`;
    }
    if (k === "rescue_claimed") {
      return `Rescue bundle claimed: ${ev.problem || ev.bundle_id || ""}`;
    }
    if (k === "pool_cooldown") {
      const tgt = ev.target || ev.pool || ev.target_worker || "?";
      return `Cooldown started (${ev.scope || "pool"}: ${tgt}${ev.reason ? " — " + ev.reason : ""})`;
    }
    if (k === "pool_cooldown_expired") {
      const tgt = ev.target || ev.pool || ev.target_worker || "?";
      return `Cooldown expired (${ev.scope || "pool"}: ${tgt})`;
    }
    if (k === "bus_advisory") {
      return `Armada bus advisory${ev.topic ? ` [${ev.topic}]` : ""}${ev.summary ? ": " + ev.summary : ""}`;
    }
    if (k === "inline_proof") {
      return `Inlined proof ${ev.problem || ""}`;
    }
    if (k === "handoff") {
      return `Handed off ${ev.problem || ""} (${ev.bytes || 0} B)`;
    }
    if (k === "atomic_submit_ok") {
      const items = Array.isArray(ev.items) ? ev.items.join(", ") : "";
      const cnt = ev.count ?? (Array.isArray(ev.items) ? ev.items.length : 0);
      return `Atomic submit ok (${cnt}): ${items || "bundle"}`;
    }
    if (k === "atomic_handoff") {
      const items = Array.isArray(ev.items) ? ev.items.join(", ") : "";
      const cnt = ev.count ?? (Array.isArray(ev.items) ? ev.items.length : 0);
      return `Atomic handoff (${cnt}): ${items || "bundle"}`;
    }
    if (k === "raced_mid_flight") {
      return `Raced mid-flight: ${ev.problem || ""}${ev.reason ? " (" + ev.reason + ")" : ""}`;
    }
    if (k === "submit_ok") {
      const el =
        ev.elapsed_sec !== undefined && ev.elapsed_sec !== null
          ? ` (${ev.elapsed_sec}s)`
          : "";
      return `Verified & queued ${ev.problem || ""}${el}`;
    }
    if (k === "submit_fail") {
      const rcTxt = ev.rc !== undefined && ev.rc !== null ? ` (rc=${ev.rc})` : "";
      return `Submit failed: ${ev.problem || ""}${rcTxt}`;
    }
    if (k === "submit_infra_requeue") {
      const ret =
        ev.retries !== undefined && ev.retries !== null ? ` (retry #${ev.retries})` : "";
      return `Submit infra requeue: ${ev.problem || ""}${ret}`;
    }
    if (k === "compile_lint_fail") {
      const parts = [];
      if (ev.file) parts.push(String(ev.file));
      if (ev.rc !== undefined && ev.rc !== null) parts.push(`rc=${ev.rc}`);
      if (ev.reason) parts.push(String(ev.reason));
      return `Compile lint failed: ${parts.join(" — ") || ev.problem || ""}`;
    }
    if (k === "daemon_start") {
      return `Started daemon ${ev.daemon || ""} (pid ${ev.pid || ""})`;
    }
    if (k === "daemon_stop") {
      return `Stopped daemon ${ev.daemon || ""}`;
    }
    if (k === "daemon_start_failed") {
      return `Daemon failed to start: ${ev.daemon || ""} (rc=${ev.returncode ?? "?"})`;
    }
    if (k === "pause") {
      return `Paused fleet (${ev.flag || "PAUSED.flag"}${ev.reason ? ": " + ev.reason : ""})`;
    }
    if (k === "resume") return "Resumed fleet";
    if (k === "prune_scratch") {
      return `Pruned ${ev.files || 0} scratch files (${ev.reclaimed_mb || 0} MiB)`;
    }
    if (k === "prune_artifacts") {
      return `Pruned ${ev.files || 0} staged artifacts (${ev.reclaimed_mb || 0} MiB)`;
    }
    return `${k}${ev.problem ? ": " + ev.problem : ""}`;
  }

  function renderDaemonList(container, daemons, heartbeats, opts = {}) {
    if (!container) return;
    if (!daemons.length) {
      container.innerHTML = `<div class="daemon-row"><span class="muted">No daemons configured yet.</span></div>`;
      return;
    }
    const ref = opts.refresher || {};
    const hyg = opts.hygiene && typeof opts.hygiene === "object" ? opts.hygiene : {};
    const initialized = Boolean(opts.initialized);
    container.innerHTML = daemons
      .map((d) => {
        const hb = heartbeats[d.name];
        const isExternal = Boolean(d.external) || (!d.running && Boolean(hb && hb.alive));
        const isUnconfigured = d.configured === false;
        let badge = "";
        if (isExternal) {
          const extPid = d.pid || (hb && hb.pid) || "?";
          badge = `<span class="badge badge-accent">EXTERNAL (pid ${esc(extPid)})</span>`;
        } else if (d.running) {
          badge = `<span class="badge badge-ok">UP (pid ${esc(d.pid || "?")})</span>`;
        } else if (d.stale) {
          badge = `<span class="badge badge-warn">STALE</span>`;
        } else {
          badge = `<span class="badge badge-muted">DOWN</span>`;
        }

        const uncfgBadge =
          isUnconfigured && (d.running || isExternal || d.stale)
            ? `<span class="badge badge-warn">UNCONFIGURED</span>`
            : "";

        let metaHtml = "";
        if (d.name === "refresher" || d.kind === "refresher") {
          const parts = [];
          if (ref.heartbeat_age_sec !== null && ref.heartbeat_age_sec !== undefined) {
            parts.push(
              `<span class="muted small mono">hb ${esc(fmtSec(ref.heartbeat_age_sec))}</span>`
            );
          }
          if (ref.last_error) {
            const errStr = String(ref.last_error);
            const shortErr = errStr.length > 90 ? `${errStr.slice(0, 87)}...` : errStr;
            parts.push(
              `<span class="badge badge-err" title="${esc(errStr)}">err: ${esc(shortErr)}</span>`
            );
          }
          metaHtml = parts.join(" ");
        } else if (d.name === "hygiene" || d.kind === "hygiene") {
          const age = hyg.snapshot_age_sec ?? hyg.age_sec;
          if (age !== null && age !== undefined && Number.isFinite(Number(age))) {
            metaHtml = `<span class="muted small mono">snap ${esc(fmtSec(age))}</span>`;
          }
        } else if (hb) {
          metaHtml = `<span class="muted small mono">${esc(hb.state || "idle")} &middot; hb ${esc(fmtSec(hb.age_sec))}</span>`;
        }

        const startBtnHtml =
          !d.running && !isExternal && !isUnconfigured && initialized
            ? `<button type="button" class="btn btn-primary btn-xs js-start-single-daemon" data-kind="${esc(d.kind || d.name)}" data-daemon="${esc(d.name)}">Start</button>`
            : "";

        return `<div class="daemon-row">
          <div class="daemon-left">
            <strong class="mono">${esc(d.name)}</strong>
            ${badge}
            ${uncfgBadge}
            ${metaHtml}
          </div>
          <div class="btn-row">
            ${startBtnHtml}
            <button type="button" class="btn btn-ghost btn-xs js-open-log" data-daemon="${esc(d.name)}">Log</button>
          </div>
        </div>`;
      })
      .join("");
  }

  // ---------- Pool Controls ----------

  async function startPool(poolName) {
    if (!poolName || state.poolActionInFlight.has(poolName)) return;
    state.poolActionInFlight.add(poolName);
    state.overviewReqSeq += 1;
    if (state.overview) renderPoolsList(state.overview);
    try {
      const { ok, data } = await api("POST", "/api/pools/start", { pool: poolName });
      if (!ok || !data || data.ok === false) {
        const errDetail =
          (data && data.error) ||
          formatPoolWorkerFailures(data && data.workers) ||
          `Failed to start pool '${poolName}'.`;
        toast(errDetail, "err");
      } else if (data.mode === "mcp_attached") {
        toast(
          data.message || `Pool '${poolName}' is MCP-attached (connect via your IDE harness).`,
          "info"
        );
      } else {
        const started = Array.isArray(data.workers)
          ? data.workers.filter((w) => w.status === "started").length
          : 0;
        const already = Array.isArray(data.workers)
          ? data.workers.filter((w) => w.status === "already_running").length
          : 0;
        toast(
          `Pool '${poolName}': started ${started} worker(s)${already ? `, ${already} already running` : ""}.`,
          "ok"
        );
      }
      await refreshOverview({ silent: true });
    } catch (err) {
      if (!err.handled) {
        const errMsg =
          (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
          err.message;
        toast(`Start pool '${poolName}' failed: ${errMsg}`, "err");
      }
      await refreshOverview({ silent: true });
    } finally {
      state.poolActionInFlight.delete(poolName);
      if (state.overview) renderPoolsList(state.overview);
    }
  }

  async function stopPool(poolName) {
    if (!poolName || state.poolActionInFlight.has(poolName)) return;
    state.poolActionInFlight.add(poolName);
    state.overviewReqSeq += 1;
    if (state.overview) renderPoolsList(state.overview);
    try {
      const { ok, data } = await api("POST", "/api/pools/stop", { pool: poolName });
      if (!ok || !data || data.ok === false) {
        const errDetail =
          (data && data.error) ||
          formatPoolWorkerFailures(data && data.workers) ||
          `Failed to stop pool '${poolName}'.`;
        toast(errDetail, "err");
      } else {
        const stopped = Number(data.stopped_count || 0);
        toast(
          stopped > 0
            ? `Stopped ${stopped} worker(s) in pool '${poolName}'.`
            : `Pool '${poolName}' is already stopped.`,
          "ok"
        );
      }
      await refreshOverview({ silent: true });
    } catch (err) {
      if (!err.handled) {
        const errMsg =
          (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
          err.message;
        toast(`Stop pool '${poolName}' failed: ${errMsg}`, "err");
      }
      await refreshOverview({ silent: true });
    } finally {
      state.poolActionInFlight.delete(poolName);
      if (state.overview) renderPoolsList(state.overview);
    }
  }

  // ---------- Modals & Accessibility ----------

  function getFocusableElements(container) {
    if (!container) return [];
    const selector =
      'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    return Array.from(container.querySelectorAll(selector)).filter((el) => {
      if (el.closest(".hidden")) return false;
      return el.offsetParent !== null || el === document.activeElement;
    });
  }

  function openModal(id, initialFocusEl = null) {
    if (state.activeModalId && state.activeModalId !== id) {
      closeModal(state.activeModalId);
    }
    const backdrop = $(id);
    if (!backdrop) return;
    state.modalPrevFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    backdrop.classList.remove("hidden");
    state.activeModalId = id;

    const modal = backdrop.querySelector(".modal");
    if (initialFocusEl && typeof initialFocusEl.focus === "function" && !initialFocusEl.disabled) {
      initialFocusEl.focus();
      return;
    }
    const focusables = getFocusableElements(modal);
    if (focusables.length) {
      focusables[0].focus();
    } else if (modal) {
      modal.setAttribute("tabindex", "-1");
      modal.focus();
    }
  }

  function closeModal(id) {
    const targetId = id || state.activeModalId;
    if (!targetId) return;
    const backdrop = $(targetId);
    if (backdrop) {
      backdrop.classList.add("hidden");
    }
    if (state.activeModalId === targetId) {
      state.activeModalId = "";
    }
    const prev = state.modalPrevFocus;
    state.modalPrevFocus = null;
    if (prev && typeof prev.focus === "function" && document.contains(prev)) {
      prev.focus();
    }
  }

  async function openInboxModal(workerName) {
    if (!workerName) return;
    setText("modal-inbox-title", `Worker Inbox — solver-${workerName}`);
    const listEl = $("modal-inbox-list");
    if (listEl) {
      listEl.innerHTML = `<div class="feed-item"><span class="muted">Loading inbox messages...</span></div>`;
    }
    openModal("modal-inbox");

    const reqSeq = ++state.inboxReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api(
        "GET",
        `/api/overseer/inbox?worker=${encodeURIComponent(workerName)}&unread=0`
      );
      if (reqSeq !== state.inboxReqSeq || wsEpoch !== state.workspaceEpoch) return;
      const msgs = Array.isArray(data.messages) ? data.messages.slice().reverse() : [];
      if (!listEl) return;
      if (!msgs.length) {
        listEl.innerHTML = `<div class="feed-item"><span class="muted">No inbox messages recorded for solver-${esc(workerName)}.</span></div>`;
        return;
      }
      listEl.innerHTML = msgs
        .map((m) => {
          const sev = String(m.severity || "info").toLowerCase();
          const sevCls =
            sev === "urgent" ? "badge-err" : sev === "warn" ? "badge-warn" : "badge-muted";
          const ackBadge = m.acked
            ? `<span class="badge badge-muted">Acked</span>`
            : `<span class="badge badge-accent">Unread</span>`;
          return `<div class="feed-item">
            <div>
              <div class="btn-row mb-8">
                <span class="badge ${sevCls}">${esc(sev.toUpperCase())}</span>
                ${ackBadge}
                <span class="small muted mono">${esc(m.sender || "overseer")}</span>
              </div>
              <div>${esc(m.message || "")}</div>
            </div>
            <span class="feed-ts mono">${esc(fmtTimeShort(m.ts))}</span>
          </div>`;
        })
        .join("");
    } catch (err) {
      if (reqSeq !== state.inboxReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (listEl) {
        listEl.innerHTML = `<div class="feed-item"><span class="badge badge-err">Error reading inbox: ${esc(err.message)}</span></div>`;
      }
    }
  }

  async function openLogModal(daemonName) {
    state.currentLogDaemon = daemonName;
    setText("modal-log-title", `Daemon Log — ${daemonName}`);
    setText("modal-log-path", "");
    setText("modal-log-content", "Loading...");
    openModal("modal-log", $("btn-log-refresh"));
    await refreshLogModal();
  }

  async function refreshLogModal() {
    const daemonName = state.currentLogDaemon;
    if (!daemonName) return;
    const reqSeq = ++state.logReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api(
        "GET",
        `/api/daemons/log?name=${encodeURIComponent(daemonName)}&lines=150`
      );
      if (
        reqSeq !== state.logReqSeq ||
        wsEpoch !== state.workspaceEpoch ||
        daemonName !== state.currentLogDaemon
      ) {
        return;
      }
      setText("modal-log-path", data.log_path || "");
      const contentEl = $("modal-log-content");
      if (contentEl) {
        contentEl.textContent =
          data.lines && data.lines.length
            ? data.lines.join("\n")
            : "(Log file is empty or daemon has not been started yet.)";
        contentEl.scrollTop = contentEl.scrollHeight;
      }
    } catch (err) {
      if (
        reqSeq !== state.logReqSeq ||
        wsEpoch !== state.workspaceEpoch ||
        daemonName !== state.currentLogDaemon
      ) {
        return;
      }
      setText("modal-log-content", `Error reading log: ${err.message}`);
    }
  }

  // ---------- Prompts Tab ----------

  function normalizeHarnessOverseers(raw) {
    if (Array.isArray(raw)) {
      return raw.filter((item) => item && typeof item === "object");
    }
    if (raw && typeof raw === "object") {
      return Object.entries(raw).map(([harness, val]) => {
        if (val && typeof val === "object") {
          return { harness, ...val };
        }
        return {
          harness,
          name: `overseer-${harness}.md`,
          path: String(val || ""),
          exists: false,
          content: "",
        };
      });
    }
    return [];
  }

  function ensureHarnessOverseerContainer() {
    const existing =
      $("prompts-overseer-harnesses") ||
      $("prompts-harness-overseers") ||
      $("overseer-harness-grid") ||
      $("prompts-overseer-by-harness");
    if (existing) return existing;
    const ovCard = $("prompt-overseer-card");
    if (!ovCard || !ovCard.parentNode) return null;
    const wrap = document.createElement("div");
    wrap.id = "prompts-overseer-by-harness";
    wrap.className = "mt-12";
    ovCard.insertAdjacentElement("afterend", wrap);
    return wrap;
  }

  function lookupSolverMeta(workerId) {
    const ovWorkers =
      (state.overview && state.overview.audit && state.overview.audit.workers) || [];
    const matched = ovWorkers.find((w) => w && w.worker === workerId);
    const poolName = matched && matched.pool ? String(matched.pool) : "";
    const pools =
      (state.overview && Array.isArray(state.overview.pools) && state.overview.pools) ||
      (state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
        ? state.settings.config.pools
        : []);
    const poolObj =
      pools.find((p) => p && String(p.name || "") === poolName) || (pools.length === 1 ? pools[0] : null);
    return {
      pool: poolName || (poolObj && poolObj.name) || "default",
      harness: (matched && matched.harness) || (poolObj && poolObj.harness) || "generic-mcp",
      model: (poolObj && poolObj.model) || "default",
      tier: (poolObj && poolObj.tier) || "any",
    };
  }

  async function loadPrompts(regenerate = false) {
    const reqSeq = ++state.promptsReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api(
        regenerate ? "POST" : "GET",
        regenerate ? "/api/prompts/regenerate" : "/api/prompts"
      );
      if (reqSeq !== state.promptsReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (data.workspace_root) state.workspaceRoot = String(data.workspace_root);
      state.prompts = data;
      renderPrompts(data);
      if (regenerate) {
        toast("Regenerated ready prompts in prompts/ready/.", "ok");
        broadcastSync("prompts_changed");
      }
    } catch (err) {
      if (reqSeq !== state.promptsReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (!err.handled) toast(`Could not load prompts: ${err.message}`, "err");
    }
  }

  function renderPrompts(data) {
    const emptyMsg = "(Not generated yet — click Regenerate Prompts.)";
    const solvers = Array.isArray(data.solvers) ? data.solvers : [];
    setText(
      "prompts-dir-path",
      `${data.out_dir || ""}  (mode=${data.aggressiveness || "balanced"}, workers=${solvers.length})`
    );
    setText("overseer-prompt-preview", (data.overseer && data.overseer.content) || emptyMsg);
    const ovPreview = $("overseer-prompt-preview");
    const ovHidden = !ovPreview || ovPreview.classList.contains("hidden");
    setText("btn-toggle-overseer-preview", ovHidden ? "Preview" : "Hide");

    // Per-harness Overseer prompts
    const harnessOverseers = normalizeHarnessOverseers(data.overseer_by_harness);
    const hoWrap = ensureHarnessOverseerContainer();
    if (hoWrap) {
      if (!harnessOverseers.length) {
        hoWrap.innerHTML = "";
        hoWrap.classList.add("hidden");
      } else {
        hoWrap.classList.remove("hidden");
        hoWrap.innerHTML = `<div class="subhead-row">
            <span class="metric-label">Per-Harness Overseer Prompts (${esc(harnessOverseers.length)})</span>
            <span class="small muted">Strict provider-boundary isolation &mdash; one Overseer per configured harness.</span>
          </div>
          <div class="prompt-grid">
            ${harnessOverseers
              .map((h) => {
                const hid = String(h.harness || "generic-mcp");
                const fname = h.name || `overseer-${hid}.md`;
                const hWorkers = Array.isArray(h.workers) && h.workers.length
                  ? `workers: ${h.workers.join(", ")}`
                  : h.exists
                    ? "Ready to paste"
                    : "Pending generation";
                return `<div class="prompt-card">
                  <div class="prompt-card-head">
                    <div>
                      <div class="btn-row">
                        <strong class="mono">${esc(fname)}</strong>
                        <span class="badge badge-accent">${esc(harnessLabel(hid))}</span>
                      </div>
                      <div class="small muted mono mt-8">${esc(hWorkers)}</div>
                    </div>
                    <div class="btn-row">
                      <button type="button" class="btn btn-secondary btn-xs js-preview-overseer-harness" data-harness="${esc(hid)}">Preview</button>
                      <button type="button" class="btn btn-primary btn-xs js-copy-overseer-harness" data-harness="${esc(hid)}">Copy</button>
                    </div>
                  </div>
                  <pre class="code-box mono hidden mt-8" id="overseer-harness-preview-${esc(hid)}">${esc(h.content || emptyMsg)}</pre>
                </div>`;
              })
              .join("")}
          </div>`;
      }
    }

    setText("prompts-solvers-heading", `Solver Prompts (${solvers.length} configured)`);

    const grid = $("prompts-solver-grid");
    if (!grid) return;
    if (!solvers.length) {
      grid.innerHTML = `<div class="muted">No solver prompts generated yet.</div>`;
      return;
    }
    grid.innerHTML = solvers
      .map((s) => {
        const fallbackMeta = lookupSolverMeta(s.worker);
        const poolName = s.pool || fallbackMeta.pool;
        const harness = s.harness || fallbackMeta.harness;
        const model = s.model || fallbackMeta.model;
        const tier = s.tier || fallbackMeta.tier;
        return `<div class="prompt-card" data-worker-card="${esc(s.worker)}">
          <div class="prompt-card-head">
            <div>
              <strong class="mono">solver-${esc(s.worker)}.md</strong>
              <div class="small muted">${s.exists ? "Ready to paste" : "Pending generation"}</div>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-secondary btn-xs js-preview-solver" data-worker="${esc(s.worker)}">Preview</button>
              <button type="button" class="btn btn-primary btn-xs js-copy-solver" data-worker="${esc(s.worker)}">Copy</button>
            </div>
          </div>
          <div class="btn-row mt-8">
            <span class="badge badge-muted mono">pool: ${esc(poolName)}</span>
            <span class="badge badge-accent">${esc(harnessLabel(harness))}</span>
            <span class="badge badge-muted mono">${esc(model)}</span>
            <span class="badge badge-muted mono">tier: ${esc(tier)}</span>
          </div>
          <pre class="code-box mono hidden mt-8" id="solver-preview-${esc(s.worker)}">${esc(s.content || emptyMsg)}</pre>
        </div>`;
      })
      .join("");
  }

  async function jumpToWorkerPrompt(worker) {
    if (!worker) return;
    switchTab("prompts");
    if (!state.prompts) {
      await loadPrompts(false);
    }
    const pre = $(`solver-preview-${worker}`);
    if (pre) {
      pre.classList.remove("hidden");
      const card = pre.closest(".prompt-card");
      if (card) {
        const prevBtn = card.querySelector(".js-preview-solver");
        if (prevBtn) prevBtn.textContent = "Hide";
        try {
          card.scrollIntoView({ behavior: "smooth", block: "center" });
        } catch (_e) {
          card.scrollIntoView();
        }
      }
    }
  }

  async function copyPromptByKey(key) {
    if (!state.prompts) {
      await loadPrompts(false);
    }
    if (!state.prompts) return;
    if (key === "overseer") {
      if (!state.prompts.overseer || !state.prompts.overseer.content) {
        await loadPrompts(true);
      }
      if (state.prompts && state.prompts.overseer && state.prompts.overseer.content) {
        await copyText(state.prompts.overseer.content, "Built-In Active Overseer prompt");
      } else {
        toast("Overseer prompt could not be generated yet.", "warn");
      }
      return;
    }
    if (String(key).startsWith("overseer:")) {
      const hid = String(key).slice("overseer:".length);
      let list = normalizeHarnessOverseers(state.prompts.overseer_by_harness);
      let found = list.find((h) => h.harness === hid);
      if (!found || !found.content) {
        await loadPrompts(true);
        list = normalizeHarnessOverseers(state.prompts && state.prompts.overseer_by_harness);
        found = list.find((h) => h.harness === hid);
      }
      if (found && found.content) {
        await copyText(found.content, `overseer-${hid}.md`);
      } else {
        toast(`Harness overseer prompt for ${hid} not found.`, "warn");
      }
      return;
    }
    let found = (state.prompts.solvers || []).find((s) => s.worker === key);
    if (!found || !found.content) {
      await loadPrompts(true);
      found = state.prompts && (state.prompts.solvers || []).find((s) => s.worker === key);
    }
    if (found && found.content) {
      await copyText(found.content, `solver-${key}.md`);
    } else {
      toast(`Prompt for solver-${key} not found.`, "warn");
    }
  }

  // ---------- Setup Wizard ----------

  function isHostPrereqCheck(c) {
    return c.category === "toolchain" || c.category === "backend" || c.id === "ssh_keygen";
  }

  function guiFriendlyWorkspaceText(txt) {
    return String(txt || "").replace(
      /\brun\s+[`'"]?lts-fleet init[`'"]?/gi,
      "complete Steps 2–4 below"
    );
  }

  function renderCheckRow(c, friendlyGuiCopy = false) {
    const cls =
      c.status === "ok" ? "badge-ok" : c.status === "warn" ? "badge-warn" : "badge-err";
    const tag = String(c.status || "info").toUpperCase();
    const msg = friendlyGuiCopy ? guiFriendlyWorkspaceText(c.message) : c.message;
    const hint = c.hint ? (friendlyGuiCopy ? guiFriendlyWorkspaceText(c.hint) : c.hint) : "";
    const hintHtml = hint ? `<div class="check-hint">${esc(hint)}</div>` : "";
    return `<div class="check-row">
      <span class="badge ${cls}">${esc(tag)}</span>
      <div>
        <div>${esc(msg)}</div>
        ${hintHtml}
      </div>
    </div>`;
  }

  function renderPortablePathGuidance() {
    const box = $("wiz-path-guidance");
    const pre = $("wiz-path-snippet");
    if (!box || !pre) return;
    if (!state.portableBinDir) {
      box.classList.add("hidden");
      pre.textContent = "";
      return;
    }
    const isWin = String(state.platform || "").toLowerCase().startsWith("win");
    const snippet = isWin
      ? `$env:PATH = "${state.portableBinDir};" + $env:PATH`
      : `export PATH="${state.portableBinDir}:$PATH"`;
    pre.textContent = snippet;
    box.classList.remove("hidden");
  }

  function setWizardStep(step) {
    const s = Math.max(1, Math.min(5, Number(step)));
    state.wizardStep = s;
    setText("wiz-step-badge", `Step ${s} of 5`);
    document.querySelectorAll("#wiz-stepper .step").forEach((el) => {
      const n = Number(el.dataset.step);
      el.classList.toggle("active", n === s);
      el.classList.toggle("done", n < s);
    });
    document.querySelectorAll(".wiz-pane").forEach((pane) => {
      pane.classList.toggle("active", Number(pane.dataset.wizPane) === s);
    });
    const prevBtn = $("btn-wiz-prev");
    if (prevBtn) prevBtn.disabled = s === 1;
    setText("btn-wiz-next", s === 5 ? "Go to Overview" : "Next");
    if (s === 3 && !state.harnesses.length) {
      loadWizardHarnesses();
    }
    if (s === 4) {
      renderWizardSummary();
      checkActiveProvisionJob();
    }
    if (s === 5) loadWizardStep5();
  }

  async function loadWizardHarnesses() {
    const wrap = $("wiz-harnesses-list");
    if (!wrap) return;
    const reqSeq = ++state.harnessesReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/harnesses");
      if (reqSeq !== state.harnessesReqSeq || wsEpoch !== state.workspaceEpoch) return;
      const list = Array.isArray(data)
        ? data
        : data && Array.isArray(data.harnesses)
          ? data.harnesses
          : [];
      state.harnesses = list;
      renderWizardHarnesses(list);
    } catch (err) {
      if (reqSeq !== state.harnessesReqSeq || wsEpoch !== state.workspaceEpoch) return;
      wrap.innerHTML = `<div class="small muted">Could not probe harnesses: ${esc(err.message)}</div>`;
    }
  }

  function renderWizardHarnesses(list) {
    const wrap = $("wiz-harnesses-list");
    if (!wrap) return;
    const existingBoxes = wrap.querySelectorAll('input[type="checkbox"][data-harness]');
    const prevChecked = new Set();
    existingBoxes.forEach((cb) => {
      if (cb.checked) prevChecked.add(cb.getAttribute("data-harness"));
    });
    const hasPrev = existingBoxes.length > 0;

    if (!list.length) {
      wrap.innerHTML = `<div class="small muted">No harness detectors returned results.</div>`;
      return;
    }

    const selectedWizHarness = getVal("wiz-harness", "");
    wrap.innerHTML = list
      .map((h) => {
        const hid = String(h.id || h.harness || "");
        const label = String(h.display_name || harnessLabel(hid));
        const installed = Boolean(h.installed);
        const registered = Boolean(h.mcp_registered || h.registered);
        const configured = Boolean(h.configured_in_fleet);
        const checked = hasPrev
          ? prevChecked.has(hid)
          : installed || configured || hid === selectedWizHarness;
        const instBadge = installed
          ? `<span class="badge badge-ok">Installed</span>`
          : `<span class="badge badge-muted">Not detected</span>`;
        const scopeTxt =
          h.registered_scope && h.registered_scope !== "none" ? ` (${h.registered_scope})` : "";
        const regBadge = registered
          ? `<span class="badge badge-accent">MCP Registered${esc(scopeTxt)}</span>`
          : `<span class="badge badge-muted">Not registered</span>`;
        const modeSpan = h.mode ? `<span class="small muted mono">${esc(h.mode)}</span>` : "";
        return `<div class="check-row">
          <label class="checkbox-row">
            <input type="checkbox" data-harness="${esc(hid)}"${checked ? " checked" : ""}>
            <strong>${esc(label)}</strong>
            <span class="mono small muted">${esc(hid)}</span>
            ${modeSpan}
            ${instBadge}
            ${regBadge}
          </label>
        </div>`;
      })
      .join("");
  }

  function getSelectedWizardHarnesses() {
    const wrap = $("wiz-harnesses-list");
    if (!wrap) return [];
    return Array.from(wrap.querySelectorAll('input[type="checkbox"][data-harness]:checked'))
      .map((cb) => cb.getAttribute("data-harness"))
      .filter(Boolean);
  }

  async function registerCheckedHarnessesMcp() {
    const btn = $("btn-wiz-register-mcp");
    const selected = getSelectedWizardHarnesses();
    if (!selected.length) {
      setText("wiz-mcp-status", "Select at least one harness to register.");
      toast("Select at least one harness checkbox first.", "warn");
      return;
    }
    if (btn) btn.disabled = true;
    setText("wiz-mcp-status", `Registering MCP for ${selected.join(", ")}...`);
    const wsEpoch = state.workspaceEpoch;
    const okList = [];
    const errList = [];
    try {
      for (const h of selected) {
        try {
          const { ok, data } = await api("POST", "/api/harnesses/register", {
            harness: h,
            scope: "workspace",
          });
          if (wsEpoch !== state.workspaceEpoch) return;
          if (ok && data && data.ok !== false) {
            const suffix = data.already_registered
              ? "already registered"
              : data.written
                ? "registered"
                : "ready";
            okList.push(`${h} (${suffix})`);
          } else {
            errList.push(`${h}: ${(data && data.error) || "failed"}`);
          }
        } catch (err) {
          if (wsEpoch !== state.workspaceEpoch) return;
          errList.push(`${h}: ${err.message}`);
        }
      }
      const parts = [];
      if (okList.length) parts.push(`OK: ${okList.join(", ")}`);
      if (errList.length) parts.push(`Errors: ${errList.join("; ")}`);
      setText("wiz-mcp-status", parts.join(" | ") || "Done.");
      if (errList.length) {
        toast(`MCP registration finished with errors: ${errList.join("; ")}`, "warn");
      } else {
        toast(`Registered MCP server for ${okList.length} harness(es).`, "ok");
      }
      await loadWizardHarnesses();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadWizardData() {
    const recheckBtn = $("btn-wiz-recheck");
    if (recheckBtn) recheckBtn.disabled = true;
    setText("wiz-doc-summary", "Checking...");

    // Instantly hydrate Step 3 hardware & profiles from cached overview while doctor probes run
    if (state.overview && state.overview.audit && state.overview.audit.host && !state.doctor) {
      const h = state.overview.audit.host;
      if (!state.wizardTouched.has("workspace")) {
        setVal("wiz-workspace", state.overview.workspace_root || "");
      }
      const hwEl = $("wiz-hw-summary");
      if (hwEl) {
        hwEl.innerHTML =
          `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${esc(h.cpus)} logical CPUs &middot; ` +
          `<strong>${esc(Number(h.ram_total_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.ram_avail_gb || 0).toFixed(1))} GiB available)`;
      }
      if (!state.wizardTouched.has("speed")) {
        state.wizardSpeed = h.aggressiveness || "balanced";
      }
      renderWizardProfiles(state.overview.profiles || []);
      updateWizardLeaseNote();
    }

    // Load harnesses in parallel with doctor preflight
    loadWizardHarnesses();

    const reqSeq = ++state.doctorReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/doctor");
      if (reqSeq !== state.doctorReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (data.workspace_root) state.workspaceRoot = String(data.workspace_root);
      state.doctor = data;
      renderGlobalBanners(data);
      renderWizardDoctor(data);
    } catch (err) {
      if (reqSeq !== state.doctorReqSeq || wsEpoch !== state.workspaceEpoch) return;
      setText("wiz-doc-summary", "Check failed");
      if (!err.handled) toast(`Could not load diagnostics: ${err.message}`, "err");
    } finally {
      if (recheckBtn && reqSeq === state.doctorReqSeq) {
        recheckBtn.disabled = false;
      }
    }
  }

  function renderWizardDoctor(doc) {
    if (!state.wizardTouched.has("workspace")) {
      setVal("wiz-workspace", doc.workspace_root || "");
    }

    const checks = Array.isArray(doc.checks) ? doc.checks : [];
    const list = $("wiz-check-list");
    const wsDetails = $("wiz-ws-checks-details");
    const wsList = $("wiz-ws-check-list");
    const wsSummary = $("wiz-ws-checks-summary");

    if (!doc.initialized) {
      const hostChecks = checks.filter(isHostPrereqCheck);
      const wsChecks = checks.filter((c) => !isHostPrereqCheck(c));
      const hostErrs = hostChecks.filter((c) => c.status === "err").length;
      const hostWarns = hostChecks.filter((c) => c.status === "warn").length;
      setText(
        "wiz-doc-summary",
        `${hostErrs} prerequisite error(s), ${hostWarns} warning(s)` +
          (wsChecks.length ? ` · ${wsChecks.length} workspace check(s) pending setup` : "")
      );

      if (list) list.innerHTML = hostChecks.map((c) => renderCheckRow(c, false)).join("");
      if (wsChecks.length) {
        if (wsDetails) wsDetails.classList.remove("hidden");
        if (wsSummary) {
          wsSummary.textContent = `Workspace State (${wsChecks.length} item(s) — configured in Steps 2–4)`;
        }
        if (wsList) wsList.innerHTML = wsChecks.map((c) => renderCheckRow(c, true)).join("");
      } else {
        if (wsDetails) wsDetails.classList.add("hidden");
        if (wsList) wsList.innerHTML = "";
      }
    } else {
      setText("wiz-doc-summary", `${doc.errors} error(s), ${doc.warnings} warning(s)`);
      if (list) list.innerHTML = checks.map((c) => renderCheckRow(c, false)).join("");
      if (wsDetails) wsDetails.classList.add("hidden");
      if (wsList) wsList.innerHTML = "";
    }

    const hasConfig =
      doc.has_config !== undefined
        ? Boolean(doc.has_config)
        : Boolean(state.overview && state.overview.has_config);

    // Step 2 prefill without clobbering user edits
    if (!state.wizardTouched.has("handle")) {
      setVal("wiz-handle", doc.github_handle || doc.detected_gh_handle || "");
    }

    const modeEl = getWizModeEl();
    if (!state.wizardTouched.has("sub_mode") && modeEl) {
      const savedMode =
        doc.submission_mode ||
        (hasConfig && state.overview && state.overview.submission_mode) ||
        "site";
      modeEl.value = savedMode === "pr" ? "pr" : "site";
    }
    toggleHidden("wiz-ssh-box", (modeEl ? modeEl.value : "site") !== "site");

    const sshInfo = doc.ssh_key_info || {};
    const sshPathEl = $("wiz-ssh-path");
    if (sshPathEl && doc.default_ssh_key_path) {
      sshPathEl.placeholder = doc.default_ssh_key_path;
    }
    const savedSshPath = hasConfig && doc.ssh_key_path ? String(doc.ssh_key_path) : "";
    if (!state.wizardTouched.has("ssh_path")) {
      setVal("wiz-ssh-path", sshInfo.ok ? sshInfo.path || savedSshPath : savedSshPath);
    }
    const sshBadge = $("wiz-ssh-status-badge");
    if (sshInfo.ok) {
      state.wizardSshReady = true;
      if (sshBadge) {
        sshBadge.textContent = "Key ready on disk";
        sshBadge.className = "badge badge-ok";
      }
      if (sshInfo.public_key) {
        setText("wiz-ssh-pub", sshInfo.public_key);
        toggleHidden("wiz-ssh-pub-wrap", false);
      }
    } else if (!state.wizardSshReady) {
      if (sshBadge) {
        sshBadge.textContent = "Not generated yet";
        sshBadge.className = "badge badge-warn";
      }
      setText("wiz-ssh-pub", "");
      toggleHidden("wiz-ssh-pub-wrap", true);
    }

    // Step 3 hardware, profiles, and default pool fields
    const h = doc.host || {};
    if (h.platform) state.platform = String(h.platform);
    const hwEl = $("wiz-hw-summary");
    if (hwEl) {
      hwEl.innerHTML =
        `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${esc(h.logical_cpus)} logical CPUs &middot; ` +
        `<strong>${esc(Number(h.total_ram_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.avail_ram_gb || 0).toFixed(1))} GiB available)`;
    }

    if (!state.wizardTouched.has("speed")) {
      state.wizardSpeed =
        (hasConfig && doc.aggressiveness) ||
        (doc.budget && doc.budget.aggressiveness) ||
        "balanced";
    }
    renderWizardProfiles(doc.profiles || []);

    const docPools = Array.isArray(doc.pools)
      ? doc.pools
      : state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
        ? state.settings.config.pools
        : state.overview && Array.isArray(state.overview.pools)
          ? state.overview.pools
          : [];
    const primaryPool = docPools.length ? docPools[0] : null;

    if (!state.wizardTouched.has("harness")) {
      setVal("wiz-harness", doc.harness || (primaryPool && primaryPool.harness) || "antigravity");
    }
    if (!state.wizardTouched.has("model")) {
      setVal("wiz-model", doc.model || (primaryPool && primaryPool.model) || "default");
    }
    if (!state.wizardTouched.has("tier")) {
      setVal("wiz-tier", doc.tier || (primaryPool && primaryPool.tier) || "any");
    }

    if (!state.wizardTouched.has("workers")) {
      const poolTotal = countWorkersFromPools(docPools);
      const docWorkersVal = Array.isArray(doc.workers)
        ? doc.workers.length
        : typeof doc.workers === "number"
          ? doc.workers
          : 0;
      const chosenW =
        (hasConfig && (poolTotal || docWorkersVal)) ||
        (doc.budget && doc.budget.recommended_workers) ||
        4;
      setVal("wiz-workers", String(chosenW));
    }
    if (!state.wizardTouched.has("submitters")) {
      const savedSubs =
        doc.submitters ||
        (doc.submission && doc.submission.submitters) ||
        (state.settings &&
          state.settings.config &&
          state.settings.config.submission &&
          state.settings.config.submission.submitters) ||
        0;
      const chosenS =
        (hasConfig && savedSubs) ||
        (doc.budget && doc.budget.recommended_submitters) ||
        1;
      setVal("wiz-submitters", String(chosenS));
    }

    updateWizardLeaseNote();
    renderPortablePathGuidance();
    if (state.wizardStep === 4) {
      renderWizardSummary();
    }
  }

  function renderWizardProfiles(profiles) {
    const wrap = $("wiz-profile-cards");
    if (!wrap) return;
    wrap.innerHTML = profiles
      .map((p) => {
        const sel = p.mode === state.wizardSpeed ? " selected" : "";
        return `<button type="button" class="profile-card${sel}" data-wmode="${esc(p.mode)}" data-recw="${esc(p.recommended_workers)}" data-recs="${esc(p.recommended_submitters)}">
          <h4>${esc(p.mode)}</h4>
          <div class="mono small">${esc(p.max_concurrent_compiles)} compile slot(s) &middot; -j ${esc(p.lean_threads)} -M ${esc(p.lean_memory_mb)}</div>
          <div class="mono small">Reserve ${esc(p.ram_reserve_gb)} GiB &middot; Rec: ${esc(p.recommended_workers)} solver(s)</div>
          <p>${esc(p.description)}</p>
        </button>`;
      })
      .join("");
  }

  function updateWizardLeaseNote() {
    const wc = Number(getVal("wiz-workers", "4") || 4);
    toggleHidden("wiz-lease-cap-note", wc <= 10);
  }

  function renderWizardSummary(overrideParams = null) {
    const wrap = $("wiz-provision-summary");
    if (!wrap) return;
    const modeEl = getWizModeEl();
    const ws = overrideParams
      ? overrideParams.workspace_dir || state.workspaceRoot || "(current)"
      : getVal("wiz-workspace").trim() || state.workspaceRoot || "(current)";
    const handle = overrideParams
      ? String(overrideParams.github_handle || "").trim()
      : getVal("wiz-handle").trim();
    const subMode = overrideParams
      ? overrideParams.submission_mode || "site"
      : modeEl
        ? modeEl.value
        : "site";
    const speed = overrideParams
      ? overrideParams.aggressiveness || "balanced"
      : state.wizardSpeed;
    const harness = overrideParams
      ? overrideParams.harness ||
        (Array.isArray(overrideParams.pools) && overrideParams.pools[0] && overrideParams.pools[0].harness) ||
        "antigravity"
      : getVal("wiz-harness", "antigravity");
    const model = overrideParams
      ? overrideParams.model ||
        (Array.isArray(overrideParams.pools) && overrideParams.pools[0] && overrideParams.pools[0].model) ||
        "default"
      : getVal("wiz-model", "default").trim() || "default";
    const tier = overrideParams
      ? overrideParams.tier ||
        (Array.isArray(overrideParams.pools) && overrideParams.pools[0] && overrideParams.pools[0].tier) ||
        "any"
      : getVal("wiz-tier", "any");
    const totalWorkers = overrideParams
      ? countWorkersFromPools(overrideParams.pools) || Number(overrideParams.workers || 4)
      : Number(getVal("wiz-workers", "4") || 4);
    const submitters = overrideParams
      ? Number(overrideParams.submitters || 1)
      : Number(getVal("wiz-submitters", "1") || 1);
    const sshPath = overrideParams
      ? String(overrideParams.ssh_key_path || "").trim()
      : getVal("wiz-ssh-path").trim();
    const regList = overrideParams
      ? Array.isArray(overrideParams.register_harnesses)
        ? overrideParams.register_harnesses
        : []
      : getSelectedWizardHarnesses();

    let sshStatus = "";
    if (subMode === "pr") {
      sshStatus = "Not needed (PR mode)";
    } else if (state.wizardSshReady && sshPath) {
      sshStatus = `Ready (${sshPath})`;
    } else if (sshPath) {
      sshStatus = `Configured (${sshPath})`;
    } else {
      sshStatus = "Auto-generate on provision";
    }

    const items = [
      ["Workspace", ws],
      ["GitHub Handle", `@${handle || "(unset)"}`],
      ["Submission Mode", subMode],
      ["SSH Key", sshStatus],
      ["Speed Mode", speed],
      ["Pool / Harness", `${harness} (${model}, tier=${tier})`],
      ["Solvers", `${totalWorkers} worktree(s)`],
      ["Submitters", `${submitters} daemon(s)`],
      ["Register MCP", regList.length ? regList.join(", ") : "none selected"],
    ];
    wrap.innerHTML = items
      .map(
        ([k, v]) =>
          `<div class="summary-item"><span class="kv-k">${esc(k)}</span><span class="kv-v mono">${esc(v)}</span></div>`
      )
      .join("");
  }

  async function checkActiveProvisionJob(notifyAttach = false) {
    if (state.sessionExpired || state.serverStopped || !authToken) return;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/wizard/provision?since=0");
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!data || data.status !== "running" || !data.id) return;
      if (data.workspace_root && state.workspaceRoot && data.workspace_root !== state.workspaceRoot) {
        return;
      }
      if (state.provJobId === data.id && state.provTimer) return;

      state.provJobId = data.id;
      state.provPollErrors = 0;
      state.provLogOffset = Number(data.total_lines || 0);
      const provBtn = $("btn-wiz-provision");
      if (provBtn) provBtn.disabled = true;
      const provStatus = $("wiz-prov-status");
      if (provStatus) {
        provStatus.textContent = "Provisioning...";
        provStatus.className = "status-pill status-warn";
      }

      const initialLines = [];
      if (Number(data.dropped_lines || 0) > 0) {
        initialLines.push(`[... ${data.dropped_lines} earlier line(s) truncated ...]`);
      }
      if (Array.isArray(data.logs)) {
        initialLines.push(...data.logs);
      }
      const logEl = $("wiz-prov-log");
      if (logEl) {
        logEl.textContent = initialLines.join("\n");
        logEl.scrollTop = logEl.scrollHeight;
      }
      if (notifyAttach) {
        toast("Reattached to in-progress workspace provisioning job.", "info");
      }
      pollProvisionJob(PROV_POLL_MS);
    } catch (_e) {
      // Non-fatal probe failure
    }
  }

  async function startWizardProvision(extraParams = null) {
    const modeEl = getWizModeEl();
    const subMode = extraParams
      ? extraParams.submission_mode || "site"
      : modeEl
        ? modeEl.value
        : "site";
    const wizHarness = getVal("wiz-harness", "antigravity") || "antigravity";
    const wizModel = getVal("wiz-model", "default").trim() || "default";
    const wizTier = getVal("wiz-tier", "any") || "any";
    const wizWorkers = Number(getVal("wiz-workers", "4") || 4);
    const wizSubmitters = Number(getVal("wiz-submitters", "1") || 1);

    const payload = extraParams
      ? {
          ...extraParams,
          ssh_key_path: subMode === "pr" ? "" : String(extraParams.ssh_key_path || "").trim(),
        }
      : {
          workspace_dir: getVal("wiz-workspace").trim(),
          github_handle: getVal("wiz-handle").trim(),
          aggressiveness: state.wizardSpeed,
          harness: wizHarness,
          model: wizModel,
          tier: wizTier,
          workers: wizWorkers,
          submitters: wizSubmitters,
          submission_mode: subMode,
          ssh_key_path: subMode === "pr" ? "" : getVal("wiz-ssh-path").trim(),
          skip_clone: getChecked("wiz-skip-clone", false),
          skip_cache: getChecked("wiz-skip-cache", false),
          register_harnesses: getSelectedWizardHarnesses(),
        };

    renderWizardSummary(extraParams ? payload : null);

    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }

    const btn = $("btn-wiz-provision");
    if (btn) btn.disabled = true;
    const provStatus = $("wiz-prov-status");
    if (provStatus) {
      provStatus.textContent = "Provisioning...";
      provStatus.className = "status-pill status-warn";
    }
    setText("wiz-prov-log", "");
    state.provLogOffset = 0;
    state.provJobId = "";
    state.provPollErrors = 0;

    try {
      const { data } = await api("POST", "/api/wizard/provision", payload);
      state.provJobId = data.id || "";
      if (data.workspace_root) {
        state.workspaceRoot = String(data.workspace_root);
      }
      appendProvLogs(data.logs || []);
      state.provLogOffset = Number(data.total_lines || 0);
      pollProvisionJob(PROV_POLL_MS);
    } catch (err) {
      if (btn) btn.disabled = false;
      if (provStatus) {
        provStatus.textContent = "Error";
        provStatus.className = "status-pill status-err";
      }
      setText("wiz-prov-log", `ERROR: ${err.message}`);
      if (!err.handled) toast(`Provision failed: ${err.message}`, "err");
    }
  }

  function appendProvLogs(lines) {
    if (!lines || !lines.length) return;
    const el = $("wiz-prov-log");
    if (!el) return;
    el.textContent += (el.textContent ? "\n" : "") + lines.join("\n");
    el.scrollTop = el.scrollHeight;
  }

  function pollProvisionJob(delayMs = PROV_POLL_MS) {
    if (state.provTimer) clearTimeout(state.provTimer);
    const expectedJobId = state.provJobId;
    const expectedWs = state.workspaceRoot;
    const wsEpoch = state.workspaceEpoch;

    state.provTimer = setTimeout(async () => {
      state.provTimer = null;
      if (wsEpoch !== state.workspaceEpoch || state.sessionExpired || state.serverStopped) {
        return;
      }
      try {
        const { data } = await api("GET", `/api/wizard/provision?since=${state.provLogOffset}`);
        if (wsEpoch !== state.workspaceEpoch) return;
        if (data.workspace_root && expectedWs && data.workspace_root !== expectedWs) {
          return;
        }
        if (expectedJobId && data.id && data.id !== expectedJobId) {
          return;
        }
        state.provPollErrors = 0;
        if (Number(data.dropped_lines || 0) > 0) {
          appendProvLogs([`[... ${data.dropped_lines} line(s) dropped from log buffer ...]`]);
        }
        appendProvLogs(data.logs || []);
        const nextTotal = Number(data.total_lines || 0);
        if (nextTotal > state.provLogOffset) {
          state.provLogOffset = nextTotal;
        }

        if (data.status === "running") {
          pollProvisionJob(PROV_POLL_MS);
          return;
        }

        const provBtn = $("btn-wiz-provision");
        if (provBtn) provBtn.disabled = false;
        state.provJobId = "";
        const provStatus = $("wiz-prov-status");

        if (data.status === "done") {
          const warnings =
            data.result && Array.isArray(data.result.warnings) ? data.result.warnings : [];
          if (warnings.length > 0) {
            if (provStatus) {
              provStatus.textContent = "Complete with Warnings";
              provStatus.className = "status-pill status-warn";
            }
            toast(
              `Workspace provisioning completed with ${warnings.length} warning(s) — check log output.`,
              "warn"
            );
          } else {
            if (provStatus) {
              provStatus.textContent = "Complete";
              provStatus.className = "status-pill status-ok";
            }
            toast("Workspace provisioning complete!", "ok");
          }
          toggleHidden("settings-reload-banner", true);
          state.doctor = null;
          state.settings = null;
          state.prompts = null;
          const autoPubKey =
            (data.result &&
              (data.result.ssh_public_key ||
                (data.result.ssh_key && data.result.ssh_key.public_key))) ||
            "";
          if (autoPubKey) {
            state.wizardSshReady = true;
            if (data.result && data.result.ssh_key && data.result.ssh_key.path) {
              setVal("wiz-ssh-path", data.result.ssh_key.path);
            }
            const sshBadge = $("wiz-ssh-status-badge");
            if (sshBadge) {
              sshBadge.textContent = "Key ready on disk";
              sshBadge.className = "badge badge-ok";
            }
            setText("wiz-ssh-pub", autoPubKey);
            toggleHidden("wiz-ssh-pub-wrap", false);
          }
          broadcastSync("provision_done");
          await refreshOverview({ silent: true });
          await loadPrompts(false);
          await loadWizardHarnesses();
        } else if (data.status === "error") {
          if (provStatus) {
            provStatus.textContent = "Failed";
            provStatus.className = "status-pill status-err";
          }
          toast(`Provisioning error: ${data.error || "Unknown error"}`, "err");
        }
      } catch (err) {
        if (wsEpoch !== state.workspaceEpoch || state.sessionExpired || state.serverStopped) {
          return;
        }
        state.provPollErrors += 1;
        if (state.provPollErrors <= PROV_MAX_POLL_RETRIES) {
          const backoff = Math.min(8000, 1000 * Math.pow(2, state.provPollErrors - 1));
          pollProvisionJob(backoff);
          return;
        }
        const provBtn = $("btn-wiz-provision");
        if (provBtn) provBtn.disabled = false;
        const provStatus = $("wiz-prov-status");
        if (provStatus) {
          provStatus.textContent = "Poll Error";
          provStatus.className = "status-pill status-err";
        }
        if (!err.handled) {
          toast(`Provision poll error: ${err.message}`, "err");
        }
      }
    }, delayMs);
  }

  async function loadWizardStep5() {
    await refreshOverview({ silent: true });
    await loadPrompts(false);
    renderPortablePathGuidance();
    if (state.overview && state.overview.audit) {
      const audit = state.overview.audit;
      renderDaemonList(
        $("wiz-daemon-summary"),
        (audit.daemons && audit.daemons.daemons) || [],
        (audit.submitter && audit.submitter.heartbeats) || {},
        {
          refresher: audit.refresher || {},
          hygiene: state.overview.hygiene || null,
          initialized: Boolean(state.overview.initialized),
        }
      );
      const startBtn = $("btn-wiz-start-daemons");
      if (startBtn) startBtn.disabled = !state.overview.initialized;
    }
    const wrap = $("wiz-solver-buttons");
    if (wrap) {
      const solvers = (state.prompts && state.prompts.solvers) || [];
      wrap.innerHTML =
        solvers
          .map(
            (s) =>
              `<button type="button" class="btn btn-secondary btn-sm js-copy-solver" data-worker="${esc(s.worker)}">Copy solver-${esc(s.worker)}.md</button>`
          )
          .join("") ||
        `<span class="small muted">Provision workspace in Step 4 first to generate ready prompts.</span>`;
    }
  }

  // ---------- Settings Tab (schema_version: 2) ----------

  function makeDefaultPool(name = "default", harness = "antigravity", workers = 4) {
    return {
      name,
      harness,
      model: "default",
      workers,
      tier: "any",
      max_attempt_minutes: 20,
      daily_budget_usd: 0,
      on_quota_hit: "cooldown_and_shift",
      node_affinity: "any",
    };
  }

  function normalizePoolForEditor(p, idx) {
    const base = makeDefaultPool(idx === 0 ? "default" : `pool-${idx + 1}`);
    if (!p || typeof p !== "object") return base;
    const workersNum = countPoolWorkers(p) || base.workers;
    return {
      name: String(p.name || base.name),
      harness: String(p.harness || base.harness),
      model: String(p.model || base.model),
      workers: workersNum,
      tier: String(p.tier || base.tier),
      max_attempt_minutes: p.max_attempt_minutes ?? base.max_attempt_minutes,
      daily_budget_usd: p.daily_budget_usd ?? base.daily_budget_usd,
      on_quota_hit: String(p.on_quota_hit || base.on_quota_hit),
      node_affinity: String(p.node_affinity || base.node_affinity),
    };
  }

  function syncPoolsFromDom() {
    const container = $("set-pools-list");
    if (!container) return state.settingsPools;
    const rows = Array.from(container.querySelectorAll(".pool-row-card"));
    if (!rows.length) return state.settingsPools;
    const collected = rows.map((row, idx) => {
      const base = state.settingsPools[idx] || makeDefaultPool(`pool-${idx + 1}`);
      const item = { ...base };
      row.querySelectorAll("[data-pool-key]").forEach((el) => {
        const key = el.getAttribute("data-pool-key");
        if (!key) return;
        const raw = String(el.value ?? "").trim();
        if (key === "workers" || key === "max_attempt_minutes" || key === "daily_budget_usd") {
          item[key] = raw === "" ? "" : Number(raw);
        } else {
          item[key] = raw;
        }
      });
      return item;
    });
    state.settingsPools = collected;
    return collected;
  }

  function renderSettingsPools() {
    const container = $("set-pools-list");
    if (!container) return;
    if (!Array.isArray(state.settingsPools) || !state.settingsPools.length) {
      state.settingsPools = [makeDefaultPool()];
    }
    const canRemove = state.settingsPools.length > 1;
    container.innerHTML = state.settingsPools
      .map((p, idx) => {
        const harnessOptions = VALID_HARNESSES.map(
          (h) =>
            `<option value="${esc(h)}"${p.harness === h ? " selected" : ""}>${esc(h)} (${esc(harnessLabel(h))})</option>`
        ).join("");
        const tierOptions = VALID_POOL_TIERS.map(
          (t) => `<option value="${esc(t)}"${p.tier === t ? " selected" : ""}>${esc(t)}</option>`
        ).join("");
        const quotaOptions = VALID_QUOTA_POLICIES.map(
          (q) =>
            `<option value="${esc(q)}"${p.on_quota_hit === q ? " selected" : ""}>${esc(q)}</option>`
        ).join("");
        const removeBtn = canRemove
          ? `<button type="button" class="btn btn-danger btn-xs js-remove-pool" data-pool-idx="${idx}">Remove Pool</button>`
          : "";
        return `<div class="pool-row-card" data-pool-row="${idx}">
          <div class="subhead-row">
            <strong class="mono">Pool #${idx + 1}: ${esc(p.name || "unnamed")}</strong>
            ${removeBtn}
          </div>
          <div class="form-grid-3">
            <div class="field">
              <label>Pool Name</label>
              <input type="text" class="mono" data-pool-idx="${idx}" data-pool-key="name" value="${esc(p.name)}" placeholder="default">
              <span class="field-error" data-err="pools.${idx}.name"></span>
            </div>
            <div class="field">
              <label>Harness</label>
              <select data-pool-idx="${idx}" data-pool-key="harness">${harnessOptions}</select>
              <span class="field-error" data-err="pools.${idx}.harness"></span>
            </div>
            <div class="field">
              <label>Model</label>
              <input type="text" class="mono" data-pool-idx="${idx}" data-pool-key="model" value="${esc(p.model)}" placeholder="default">
              <span class="field-error" data-err="pools.${idx}.model"></span>
            </div>
            <div class="field">
              <label>Workers (1–64)</label>
              <input type="number" min="1" max="64" data-pool-idx="${idx}" data-pool-key="workers" value="${esc(p.workers)}">
              <span class="field-error" data-err="pools.${idx}.workers"></span>
            </div>
            <div class="field">
              <label>Target Tier</label>
              <select data-pool-idx="${idx}" data-pool-key="tier">${tierOptions}</select>
              <span class="field-error" data-err="pools.${idx}.tier"></span>
            </div>
            <div class="field">
              <label>Max Attempt (min)</label>
              <input type="number" min="1" max="1440" data-pool-idx="${idx}" data-pool-key="max_attempt_minutes" value="${esc(p.max_attempt_minutes)}">
              <span class="field-error" data-err="pools.${idx}.max_attempt_minutes"></span>
            </div>
            <div class="field">
              <label>Daily Budget USD (0 = uncapped)</label>
              <input type="number" min="0" step="0.5" data-pool-idx="${idx}" data-pool-key="daily_budget_usd" value="${esc(p.daily_budget_usd)}">
              <span class="field-error" data-err="pools.${idx}.daily_budget_usd"></span>
            </div>
            <div class="field">
              <label>On Quota Hit</label>
              <select data-pool-idx="${idx}" data-pool-key="on_quota_hit">${quotaOptions}</select>
              <span class="field-error" data-err="pools.${idx}.on_quota_hit"></span>
            </div>
            <div class="field">
              <label>Node Affinity</label>
              <input type="text" class="mono" data-pool-idx="${idx}" data-pool-key="node_affinity" value="${esc(p.node_affinity)}" placeholder="any">
              <span class="field-error" data-err="pools.${idx}.node_affinity"></span>
            </div>
          </div>
        </div>`;
      })
      .join("");
  }

  function addSettingsPoolRow() {
    syncPoolsFromDom();
    const existingNames = new Set(
      state.settingsPools.map((p) => String(p.name || "").trim().toLowerCase())
    );
    let n = state.settingsPools.length + 1;
    let candidate = `pool-${n}`;
    while (existingNames.has(candidate)) {
      n += 1;
      candidate = `pool-${n}`;
    }
    state.settingsPools.push(makeDefaultPool(candidate, "claude-code", 2));
    renderSettingsPools();
    setSettingsDirty(true);
  }

  function removeSettingsPoolRow(idx) {
    syncPoolsFromDom();
    if (state.settingsPools.length <= 1) return;
    if (idx < 0 || idx >= state.settingsPools.length) return;
    state.settingsPools.splice(idx, 1);
    renderSettingsPools();
    setSettingsDirty(true);
  }

  function setSettingsDirty(dirty) {
    state.settingsDirty = Boolean(dirty);
    if (!state.settingsDirty) {
      state.settingsTouchedAgg = false;
    }
    toggleHidden("settings-unsaved-badge", !state.settingsDirty);
  }

  async function loadSettings(force = false) {
    if (state.settingsDirty && !force) return;
    const reqSeq = ++state.settingsReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/settings");
      if (reqSeq !== state.settingsReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (data.workspace_root) state.workspaceRoot = String(data.workspace_root);
      state.settings = data;
      renderGlobalBanners(data);
      populateSettingsForm(data);
      setSettingsDirty(false);
    } catch (err) {
      if (reqSeq !== state.settingsReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (!err.handled) toast(`Could not load settings: ${err.message}`, "err");
    }
  }

  function setBackendProviderValue(provider) {
    const sel = $("set-backend-provider");
    if (!sel) return;
    const val = String(provider || "local").trim() || "local";
    const exists = Array.from(sel.options).some((o) => o.value === val);
    if (!exists) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = `${val} (custom plugin)`;
      sel.appendChild(opt);
    }
    sel.value = val;
  }

  function populateSettingsForm(data) {
    const c = (data && data.config) || {};
    const res = c.resources || {};
    const sub = c.submission || {};
    const disc = c.discovery || {};
    const hyg = c.hygiene || {};
    const ov = c.overseer || {};
    const be = c.backend || {};
    const tools = c.tools || {};

    setVal("set-handle", c.github_handle || "");
    setVal("set-agg", c.aggressiveness || "balanced");

    const rawPools = Array.isArray(c.pools) && c.pools.length ? c.pools : [makeDefaultPool()];
    state.settingsPools = rawPools.map((p, idx) => normalizePoolForEditor(p, idx));
    renderSettingsPools();

    setVal("set-res-slots", String(res.max_concurrent_compiles ?? "auto"));
    setVal("set-res-threads", String(res.lean_threads ?? "auto"));
    setVal("set-res-mem", String(res.lean_memory_mb ?? "auto"));
    setVal("set-res-reserve", String(res.ram_reserve_gb ?? "auto"));
    setVal("set-res-ct", res.compile_timeout_sec ?? 600);
    setVal("set-res-swt", res.slot_wait_timeout_sec ?? 900);
    setVal("set-res-poll", res.poll_interval_sec ?? 2.0);

    setVal("set-sub-mode", sub.mode || "site");
    setVal("set-sub-sandbox", sub.oma_sandbox || "auto");
    setVal("set-sub-ssh", sub.ssh_key_path || "");
    setVal("set-sub-count", sub.submitters ?? 1);
    setVal("set-sub-fmin", sub.flush_min_files ?? 5);
    setVal("set-sub-fidle", sub.flush_idle_sec ?? 90);
    setVal("set-sub-wd", sub.send_watchdog_sec ?? 300);
    setChecked("set-sub-fork-sync", sub.fork_sync_enabled !== false);

    setVal("set-disc-int", disc.refresh_interval_sec ?? 480);
    setVal("set-disc-maxd", disc.max_depth ?? 2);
    setVal("set-disc-block", disc.block_depth_gte ?? 4);

    setChecked("set-hyg-enabled", hyg.enabled !== false);
    setVal("set-hyg-int", hyg.interval_sec ?? 60);
    setVal("set-hyg-race-int", hyg.race_check_interval_sec ?? 90);
    setVal("set-hyg-spot-int", hyg.spot_check_interval_sec ?? 120);
    setChecked("set-hyg-orphan-enforce", Boolean(hyg.orphan_guard_enforce));

    setVal("set-ov-warn", ov.claim_warn_minutes ?? 20);
    setVal("set-ov-stale", ov.claim_stale_minutes ?? 60);
    setVal("set-ov-idle", ov.idle_warn_minutes ?? 25);
    setVal("set-ov-bytes", ov.max_proof_bytes ?? 524288);
    setVal("set-ov-argv", JSON.stringify(ov.nudge_command_argv || []));

    setVal("set-tool-elan", tools.elan_home || "");
    setVal("set-tool-git", tools.git_bin || "git");
    setVal("set-tool-gh", tools.gh_bin || "gh");
    setVal("set-tool-curl", tools.curl_bin || "curl");
    setVal("set-tool-bash", tools.bash_bin || "");

    setBackendProviderValue(be.provider || "local");
    setChecked("set-backend-fallback", be.fallback_local !== false);
    const defaultNodes = [{ id: "local", transport: "local", tags: ["default"] }];
    const nodesVal = Array.isArray(be.nodes) && be.nodes.length ? be.nodes : defaultNodes;
    setVal("set-backend-nodes-json", JSON.stringify(nodesVal, null, 2));

    clearFieldErrors();
  }

  function clearFieldErrors() {
    document.querySelectorAll(".field-error").forEach((el) => {
      el.textContent = "";
    });
  }

  function showFieldErrors(errors) {
    clearFieldErrors();
    const errorEls = Array.from(document.querySelectorAll(".field-error"));
    let firstInput = null;
    const unmatched = [];

    for (const [k, msg] of Object.entries(errors || {})) {
      const normalizedKey = String(k).replace(/\[(\d+)\]/g, ".$1");
      let el = errorEls.find((node) => node.getAttribute("data-err") === normalizedKey);
      if (!el && normalizedKey.startsWith("pools.")) {
        el = errorEls.find((node) => node.getAttribute("data-err") === "pools");
      }
      if (el) {
        el.textContent = el.textContent ? `${el.textContent}; ${String(msg)}` : String(msg);
        const det = el.closest("details");
        if (det) det.open = true;
        const field = el.closest(".field");
        const inp = field && field.querySelector("input, select, textarea");
        if (!firstInput && inp) firstInput = inp;
      } else {
        unmatched.push(`${k}: ${msg}`);
      }
    }

    if (firstInput) {
      try {
        firstInput.scrollIntoView({ behavior: "smooth", block: "center" });
      } catch (_e) {
        firstInput.scrollIntoView();
      }
      firstInput.focus({ preventScroll: true });
    }
    if (unmatched.length) {
      toast(unmatched.join(" | "), "err");
    }
    return { firstInput, unmatched };
  }

  function numOrRaw(id, fallback = "") {
    const el = $(id);
    if (!el) return fallback;
    const raw = String(el.value ?? "").trim();
    return raw === "" ? "" : Number(raw);
  }

  function readSettingsFormPayload() {
    const errors = {};
    const curCfg = (state.settings && state.settings.config) || {};
    const curRes = curCfg.resources || {};
    const curSub = curCfg.submission || {};
    const curDisc = curCfg.discovery || {};
    const curHyg = curCfg.hygiene || {};
    const curOv = curCfg.overseer || {};
    const curBe = curCfg.backend || {};
    const curTools = curCfg.tools || {};

    let argvParsed = [];
    if (hasEl("set-ov-argv")) {
      const argvRaw = getVal("set-ov-argv").trim();
      if (argvRaw) {
        try {
          argvParsed = JSON.parse(argvRaw);
          if (!Array.isArray(argvParsed)) {
            errors["overseer.nudge_command_argv"] =
              'Must be a JSON array, e.g. [] or ["python3", "notify.py"].';
          }
        } catch (_e) {
          errors["overseer.nudge_command_argv"] = "Invalid JSON array syntax.";
        }
      }
    } else {
      argvParsed = Array.isArray(curOv.nudge_command_argv) ? curOv.nudge_command_argv : [];
    }

    let nodesParsed = [{ id: "local", transport: "local", tags: ["default"] }];
    if (hasEl("set-backend-nodes-json")) {
      const nodesRaw = getVal("set-backend-nodes-json").trim();
      if (nodesRaw) {
        try {
          const parsed = JSON.parse(nodesRaw);
          if (!Array.isArray(parsed)) {
            errors["backend.nodes"] =
              'Must be a JSON array of node objects, e.g. [{"id":"local","transport":"local","tags":["default"]}].';
          } else if (
            parsed.some((item) => !item || typeof item !== "object" || Array.isArray(item))
          ) {
            errors["backend.nodes"] = "Every entry in backend.nodes must be a JSON object.";
          } else {
            nodesParsed = parsed;
          }
        } catch (_e) {
          errors["backend.nodes"] = "Invalid JSON array syntax for backend.nodes.";
        }
      }
    } else if (Array.isArray(curBe.nodes)) {
      nodesParsed = curBe.nodes;
    }

    const rawPools = syncPoolsFromDom();
    const collectedPools = [];
    const seenPoolNames = new Set();
    if (!rawPools.length) {
      errors["pools"] = "At least one worker pool is required.";
    } else {
      rawPools.forEach((p, idx) => {
        const name = String(p.name || "").trim().toLowerCase();
        if (!name) {
          errors[`pools.${idx}.name`] = "Pool name is required.";
        } else if (seenPoolNames.has(name)) {
          errors[`pools.${idx}.name`] = `Duplicate pool name '${name}'.`;
        } else {
          seenPoolNames.add(name);
        }
        const workersNum = p.workers === "" ? NaN : Number(p.workers);
        if (!Number.isInteger(workersNum) || workersNum < 1 || workersNum > 64) {
          errors[`pools.${idx}.workers`] = "Workers must be an integer between 1 and 64.";
        }
        const maxMinNum = p.max_attempt_minutes === "" ? NaN : Number(p.max_attempt_minutes);
        if (!Number.isFinite(maxMinNum) || maxMinNum < 1) {
          errors[`pools.${idx}.max_attempt_minutes`] = "Must be >= 1 minute.";
        }
        const budgetNum =
          p.daily_budget_usd === "" || p.daily_budget_usd === null || p.daily_budget_usd === undefined
            ? 0
            : Number(p.daily_budget_usd);
        if (!Number.isFinite(budgetNum) || budgetNum < 0) {
          errors[`pools.${idx}.daily_budget_usd`] = "Must be >= 0.";
        }
        collectedPools.push({
          name,
          harness: String(p.harness || "antigravity").trim().toLowerCase(),
          model: String(p.model || "default").trim() || "default",
          workers: Number.isInteger(workersNum) ? workersNum : p.workers,
          tier: String(p.tier || "any").trim().toLowerCase(),
          max_attempt_minutes: Number.isFinite(maxMinNum) ? maxMinNum : p.max_attempt_minutes,
          daily_budget_usd: Number.isFinite(budgetNum) ? budgetNum : 0,
          on_quota_hit: String(p.on_quota_hit || "cooldown_and_shift").trim().toLowerCase(),
          node_affinity: String(p.node_affinity || "any").trim() || "any",
        });
      });
    }

    if (Object.keys(errors).length) {
      toggleHidden("settings-reload-banner", true);
      showFieldErrors(errors);
      toast("Please fix the highlighted validation errors.", "err");
      return null;
    }

    return {
      schema_version: 2,
      config_version: (state.settings && state.settings.config_version) || "",
      github_handle: getVal("set-handle", curCfg.github_handle || "").trim(),
      aggressiveness: getVal("set-agg", curCfg.aggressiveness || "balanced"),
      pools: collectedPools,
      resources: {
        max_concurrent_compiles: getVal(
          "set-res-slots",
          String(curRes.max_concurrent_compiles ?? "auto")
        ).trim(),
        lean_threads: getVal("set-res-threads", String(curRes.lean_threads ?? "auto")).trim(),
        lean_memory_mb: getVal("set-res-mem", String(curRes.lean_memory_mb ?? "auto")).trim(),
        ram_reserve_gb: getVal("set-res-reserve", String(curRes.ram_reserve_gb ?? "auto")).trim(),
        compile_timeout_sec: numOrRaw("set-res-ct", curRes.compile_timeout_sec ?? 600),
        slot_wait_timeout_sec: numOrRaw("set-res-swt", curRes.slot_wait_timeout_sec ?? 900),
        poll_interval_sec: numOrRaw("set-res-poll", curRes.poll_interval_sec ?? 2.0),
      },
      submission: {
        mode: getVal("set-sub-mode", curSub.mode || "site"),
        submitters: numOrRaw("set-sub-count", curSub.submitters ?? 1),
        fork_sync_enabled: getChecked("set-sub-fork-sync", curSub.fork_sync_enabled !== false),
        oma_sandbox: getVal("set-sub-sandbox", curSub.oma_sandbox || "auto"),
        ssh_key_path: getVal("set-sub-ssh", curSub.ssh_key_path || "").trim(),
        flush_min_files: numOrRaw("set-sub-fmin", curSub.flush_min_files ?? 5),
        flush_idle_sec: numOrRaw("set-sub-fidle", curSub.flush_idle_sec ?? 90),
        send_watchdog_sec: numOrRaw("set-sub-wd", curSub.send_watchdog_sec ?? 300),
      },
      discovery: {
        refresh_interval_sec: numOrRaw("set-disc-int", curDisc.refresh_interval_sec ?? 480),
        max_depth: numOrRaw("set-disc-maxd", curDisc.max_depth ?? 2),
        block_depth_gte: numOrRaw("set-disc-block", curDisc.block_depth_gte ?? 4),
      },
      hygiene: {
        enabled: getChecked("set-hyg-enabled", curHyg.enabled !== false),
        interval_sec: numOrRaw("set-hyg-int", curHyg.interval_sec ?? 60),
        race_check_interval_sec: numOrRaw("set-hyg-race-int", curHyg.race_check_interval_sec ?? 90),
        spot_check_interval_sec: numOrRaw("set-hyg-spot-int", curHyg.spot_check_interval_sec ?? 120),
        orphan_guard_enforce: getChecked(
          "set-hyg-orphan-enforce",
          Boolean(curHyg.orphan_guard_enforce)
        ),
      },
      overseer: {
        claim_warn_minutes: numOrRaw("set-ov-warn", curOv.claim_warn_minutes ?? 20),
        claim_stale_minutes: numOrRaw("set-ov-stale", curOv.claim_stale_minutes ?? 60),
        idle_warn_minutes: numOrRaw("set-ov-idle", curOv.idle_warn_minutes ?? 25),
        max_proof_bytes: numOrRaw("set-ov-bytes", curOv.max_proof_bytes ?? 524288),
        nudge_command_argv: argvParsed,
      },
      backend: {
        provider: getVal("set-backend-provider", curBe.provider || "local").trim() || "local",
        fallback_local: getChecked("set-backend-fallback", curBe.fallback_local !== false),
        nodes: nodesParsed,
      },
      tools: {
        elan_home: getVal("set-tool-elan", curTools.elan_home || "").trim(),
        git_bin: getVal("set-tool-git", curTools.git_bin || "git").trim(),
        gh_bin: getVal("set-tool-gh", curTools.gh_bin || "gh").trim(),
        curl_bin: getVal("set-tool-curl", curTools.curl_bin || "curl").trim(),
        bash_bin: getVal("set-tool-bash", curTools.bash_bin || "").trim(),
      },
    };
  }

  async function testBackendHealth() {
    const btn = $("btn-test-backend");
    const outEl = $("set-backend-health-out");
    if (btn) btn.disabled = true;
    if (outEl) {
      outEl.textContent = "Probing compute backend nodes...";
      outEl.title = "";
    }
    const reqSeq = ++state.backendHealthReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { ok, data } = await api("GET", "/api/backend/health?force=1");
      if (reqSeq !== state.backendHealthReqSeq || wsEpoch !== state.workspaceEpoch) return;
      const health =
        data && data.health && typeof data.health === "object" ? data.health : data || {};
      const isOk = Boolean(ok && health.ok !== false);
      const bName = health.backend_name || health.provider || "local";
      const totalSlots = health.total_slots ?? 0;
      const freeSlots = health.free_slots ?? 0;
      const lat = Number(health.latency_ms);
      const latTxt = Number.isFinite(lat) ? `${Math.round(lat)}ms` : "--ms";
      const nodes = Array.isArray(health.nodes) ? health.nodes : [];
      const nodeSummaries = nodes.map((n) => {
        const nOk = n.ok !== false ? "OK" : "ERR";
        const nLat = Number.isFinite(Number(n.latency_ms))
          ? `${Math.round(Number(n.latency_ms))}ms`
          : "--ms";
        return `${n.id || "node"}(${n.transport || "local"}:${nOk} ${n.free_slots ?? 0}/${n.max_slots ?? 0} ${nLat})`;
      });
      const summary =
        `${isOk ? "OK" : "ERR"} · ${bName} · ${freeSlots}/${totalSlots} free · ${latTxt}` +
        (nodeSummaries.length ? ` · ${nodeSummaries.join(", ")}` : "") +
        (!nodeSummaries.length && health.message ? ` · ${health.message}` : "");
      if (outEl) {
        outEl.textContent = summary;
        outEl.title = health.message || summary;
      }
      toast(
        isOk
          ? `Backend '${bName}' healthy (${freeSlots}/${totalSlots} slots free).`
          : `Backend '${bName}' check reported errors.`,
        isOk ? "ok" : "warn"
      );
    } catch (err) {
      if (reqSeq !== state.backendHealthReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (outEl) {
        outEl.textContent = `Probe failed: ${err.message}`;
        outEl.title = err.message;
      }
      if (!err.handled) toast(`Backend test failed: ${err.message}`, "err");
    } finally {
      if (btn && reqSeq === state.backendHealthReqSeq) btn.disabled = false;
    }
  }

  function renderReloadImpact(impact, savedConfig) {
    const banner = $("settings-reload-banner");
    const textEl = $("settings-reload-text");
    const actEl = $("settings-reload-actions");
    if (!banner || !textEl || !actEl) return;

    const missingWorkers = Array.isArray(impact.missing_workers) ? impact.missing_workers : [];
    const missingSubmitters = Array.isArray(impact.missing_submitters)
      ? impact.missing_submitters
      : [];
    const provisionFirst = Boolean(
      impact.needs_worktree_provision && missingSubmitters.length > 0
    );

    const notes = [];
    if (impact.hot_reloaded && impact.hot_reloaded.length) {
      notes.push(`Hot-reloaded live (no restart needed): ${impact.hot_reloaded.join(", ")}.`);
    }
    if (impact.prompts_regenerated) {
      notes.push("Regenerated ready prompts in prompts/ready/.");
    }
    if (impact.needs_worktree_provision) {
      const miss = [...missingWorkers, ...missingSubmitters];
      notes.push(`Missing worktrees for: ${miss.join(", ")}.`);
    }
    if (provisionFirst && impact.needs_daemon_restart) {
      notes.push("Provision missing submitter worktrees first, then restart daemons.");
    } else if (impact.needs_daemon_restart) {
      notes.push("Restart managed daemons to apply submission/discovery/hygiene/submitter changes.");
    }
    if (!notes.length) {
      notes.push("Saved fleet.config.json cleanly (backup written to fleet.config.json.bak).");
    }

    banner.className =
      "banner " +
      (impact.needs_daemon_restart || impact.needs_worktree_provision
        ? "banner-warn"
        : "banner-ok");
    textEl.innerHTML = `<strong>Settings Saved.</strong> <span>${esc(notes.join(" "))}</span>`;
    actEl.innerHTML = "";

    const makeProvisionBtn = () => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = provisionFirst ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
      btn.textContent = "Provision Missing Worktrees";
      btn.addEventListener("click", () => {
        const cfg = savedConfig || {};
        const sub = cfg.submission || {};
        const subMode = sub.mode || "site";
        const pools = Array.isArray(cfg.pools) ? cfg.pools : [];
        const firstPool = pools[0] || {};
        const totalW = countWorkersFromPools(pools) || 4;
        switchTab("wizard");
        setWizardStep(4);
        startWizardProvision({
          workspace_dir: state.workspaceRoot || "",
          github_handle: cfg.github_handle || "",
          aggressiveness: cfg.aggressiveness || "balanced",
          pools,
          harness: firstPool.harness || "antigravity",
          model: firstPool.model || "default",
          tier: firstPool.tier || "any",
          workers: totalW,
          submitters: Number(sub.submitters || 1),
          submission_mode: subMode,
          ssh_key_path: subMode === "pr" ? "" : sub.ssh_key_path || "",
          skip_clone: false,
          skip_cache: true,
          register_harnesses: [],
        });
      });
      return btn;
    };

    const makeRestartBtn = () => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = provisionFirst ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm";
      btn.textContent = "Restart Daemons";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/daemons/restart", {});
          if (!ok || !data || !data.ok) {
            toast(formatDaemonFailure("Daemon restart failed", data), "err");
          } else {
            toast("Restarted managed daemons with new config.", "ok");
            if (!impact.needs_worktree_provision) {
              banner.classList.add("hidden");
            } else {
              btn.remove();
            }
          }
          await refreshOverview({ silent: true });
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data
                ? formatDaemonFailure("Daemon restart failed", err.data)
                : `Daemon restart failed: ${err.message}`,
              "err"
            );
          }
          await refreshOverview({ silent: true });
        } finally {
          btn.disabled = false;
        }
      });
      return btn;
    };

    if (provisionFirst) {
      if (impact.needs_worktree_provision) actEl.appendChild(makeProvisionBtn());
      if (impact.needs_daemon_restart) actEl.appendChild(makeRestartBtn());
    } else {
      if (impact.needs_daemon_restart) actEl.appendChild(makeRestartBtn());
      if (impact.needs_worktree_provision) actEl.appendChild(makeProvisionBtn());
    }
  }

  // ---------- Event Wiring ----------

  function bindEvents() {
    const themeBtn = $("btn-theme-toggle");
    if (themeBtn) themeBtn.addEventListener("click", toggleTheme);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Quit GUI Server (keeps background daemons running)
    const quitBtn = $("btn-quit-gui");
    if (quitBtn) {
      quitBtn.addEventListener("click", async () => {
        if (
          !window.confirm(
            "Stop the local GUI server? Managed background daemons will keep running."
          )
        ) {
          return;
        }
        quitBtn.disabled = true;
        try {
          await api("POST", "/api/shutdown", {});
          state.serverStopped = true;
          stopPolling();
          if (state.provTimer) {
            clearTimeout(state.provTimer);
            state.provTimer = null;
          }
          broadcastSync("server_shutdown");
          setText("sync-indicator", "Server stopped");
          showDisconnectBanner(SERVER_STOPPED_MSG);
          toast(SERVER_STOPPED_MSG, "info");
        } catch (err) {
          quitBtn.disabled = false;
          if (!err.handled) toast(`Could not stop GUI server: ${err.message}`, "err");
        }
      });
    }

    // Reconnect retry button
    const retryBtn = $("btn-reconnect-retry");
    if (retryBtn) {
      retryBtn.addEventListener("click", async () => {
        if (state.sessionExpired) {
          const stored = safeStorageGet(window.sessionStorage, SESSION_TOKEN_KEY);
          if (!stored) {
            toast(SESSION_EXPIRED_MSG, "warn");
            return;
          }
          authToken = stored;
          state.sessionExpired = false;
        }
        state.serverStopped = false;
        state.pollFailureCount = 0;
        const ok = await refreshOverview({ manual: true });
        if (ok) {
          if (quitBtn) quitBtn.disabled = false;
          scheduleNextPoll();
        }
      });
    }

    // Global External Blocker clear button
    const unblockBtn = $("btn-unblock-external");
    if (unblockBtn) {
      unblockBtn.addEventListener("click", async () => {
        unblockBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/fleet/unblock", {});
          if (!ok || (data && data.ok === false)) {
            toast((data && data.error) || "Could not clear external blocker.", "err");
          } else {
            toast("Cleared external blocker — fleet may resume claiming targets.", "ok");
            broadcastSync("config_saved");
          }
          await refreshOverview({ silent: true });
        } catch (err) {
          if (!err.handled) toast(`Unblock failed: ${err.message}`, "err");
        } finally {
          unblockBtn.disabled = false;
        }
      });
    }

    // Manual refresh across all tabs (updates sync-indicator & topbar on every tab)
    const refreshBtn = $("btn-refresh-now");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", async () => {
        if (state.sessionExpired) {
          toast(SESSION_EXPIRED_MSG, "warn");
          return;
        }
        state.serverStopped = false;
        state.pollFailureCount = 0;
        const ok = await refreshOverview({ manual: true });
        if (ok && quitBtn) {
          quitBtn.disabled = false;
        }
        if (!state.sessionExpired && !state.serverStopped) {
          scheduleNextPoll();
        }
        if (state.activeTab === "wizard") {
          await loadWizardData();
        } else if (state.activeTab === "prompts") {
          await loadPrompts(false);
        } else if (state.activeTab === "settings") {
          if (
            state.settingsDirty &&
            !window.confirm("Discard unsaved Settings changes and reload from disk?")
          ) {
            return;
          }
          await loadSettings(true);
        }
      });
    }

    const gotoWizBtn = $("btn-goto-wizard");
    if (gotoWizBtn) gotoWizBtn.addEventListener("click", () => switchTab("wizard"));

    const ovPromptsBtn = $("btn-ov-prompts");
    if (ovPromptsBtn) ovPromptsBtn.addEventListener("click", () => switchTab("prompts"));

    const editPoolsBtn = $("btn-ov-edit-pools");
    if (editPoolsBtn) {
      editPoolsBtn.addEventListener("click", () => {
        switchTab("settings");
        const poolsEl = $("set-pools-list");
        if (poolsEl && typeof poolsEl.scrollIntoView === "function") {
          try {
            poolsEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
          } catch (_e) {
            poolsEl.scrollIntoView();
          }
        }
      });
    }

    // Quick speed mode toggle
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const speed = btn.dataset.speed;
        const segBtns = Array.from(document.querySelectorAll("#topbar-speed .seg-btn"));
        segBtns.forEach((b) => {
          b.disabled = true;
        });
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/fleet/speed", {
            aggressiveness: speed,
          });
          if (!ok || !data || !data.ok) {
            const errTxt =
              (data && data.error) ||
              (data && data.errors && Object.values(data.errors).join("; ")) ||
              "Speed switch failed.";
            toast(errTxt, "err");
          } else {
            state.prompts = null;
            if (state.settings && state.settings.config) {
              state.settings.config.aggressiveness = speed;
              if (data.config_version !== undefined) {
                state.settings.config_version = data.config_version;
              }
            }
            if (!state.settingsDirty) {
              if (state.settings) setVal("set-agg", speed);
            } else if (!state.settingsTouchedAgg) {
              setVal("set-agg", speed);
            }
            broadcastSync("speed_changed", { aggressiveness: speed });
            toast(`Switched speed mode to '${speed}' (hot-reloaded live).`, "ok");
            await refreshOverview({ silent: true });
            if (!state.settingsDirty && state.activeTab === "settings") {
              await loadSettings(true);
            }
          }
        } catch (err) {
          if (!err.handled) toast(`Speed switch failed: ${err.message}`, "err");
        } finally {
          syncSpeedButtonsDisabled(state.overview);
        }
      });
    });

    // Daemons Start / Stop
    const daemonsBtn = $("btn-daemons-toggle");
    if (daemonsBtn) {
      daemonsBtn.addEventListener("click", async () => {
        const anyRunning = getAnyDaemonRunning(state.overview);
        daemonsBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          if (anyRunning) {
            const { ok, data } = await api("POST", "/api/daemons/down", { only: "all" });
            if (ok && data && data.ok) {
              toast("Stopped managed background daemons.", "ok");
            } else {
              toast(formatDaemonFailure("Failed to stop one or more daemons", data), "err");
            }
          } else {
            const { ok, data } = await api("POST", "/api/daemons/up", { only: "all" });
            if (ok && data && data.ok) {
              toast("Started managed background daemons.", "ok");
            } else {
              toast(formatDaemonFailure("One or more daemons failed to start", data), "err");
            }
          }
          await refreshOverview({ silent: true });
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data
                ? formatDaemonFailure(
                    anyRunning ? "Failed to stop daemons" : "Daemon start failed",
                    err.data
                  )
                : err.message,
              "err"
            );
          }
          await refreshOverview({ silent: true });
        } finally {
          syncDaemonToggleDisabled();
        }
      });
    }

    // Pause / Resume
    const doPauseToggle = async () => {
      const pauseBtn = $("btn-pause-toggle");
      const bannerBtn = $("btn-banner-resume");
      if ((!pauseBtn || pauseBtn.disabled) && (!bannerBtn || bannerBtn.disabled)) return;
      if (pauseBtn) pauseBtn.disabled = true;
      if (bannerBtn) bannerBtn.disabled = true;
      state.overviewReqSeq += 1;
      const { isPaused, isProjectPaused } = resolvePauseState(state.overview);
      try {
        if (isPaused) {
          const { ok, data } = await api("POST", "/api/fleet/resume", {
            project_wide: isProjectPaused,
          });
          if (!ok || !data || !data.ok) {
            toast((data && data.error) || "Could not resume fleet.", "err");
          } else if (data.project_paused_remaining) {
            toast("PROJECT_PAUSED.flag is still active — fleet remains paused.", "warn");
          } else {
            toast("Fleet resumed — workers may claim new targets.", "ok");
          }
        } else {
          const { ok, data } = await api("POST", "/api/fleet/pause", {
            reason: "gui_owner_pause",
          });
          if (ok && data && data.ok) {
            toast("Fleet paused — workers will finish in-flight work and drain.", "warn");
          } else {
            toast((data && data.error) || "Could not pause fleet.", "err");
          }
        }
        await refreshOverview({ silent: true });
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      } finally {
        const curPause = resolvePauseState(state.overview).isPaused;
        const hasCfg = Boolean(state.overview && state.overview.has_config);
        if (pauseBtn) pauseBtn.disabled = !hasCfg && !curPause;
        if (bannerBtn) bannerBtn.disabled = false;
      }
    };
    const pauseToggleBtn = $("btn-pause-toggle");
    if (pauseToggleBtn) pauseToggleBtn.addEventListener("click", doPauseToggle);
    const bannerResumeBtn = $("btn-banner-resume");
    if (bannerResumeBtn) bannerResumeBtn.addEventListener("click", doPauseToggle);

    const copyOvQuick = $("btn-copy-overseer-quick");
    if (copyOvQuick) {
      copyOvQuick.addEventListener("click", () => copyPromptByKey("overseer"));
    }

    // Global keyboard handler for modal Escape & focus trapping
    document.addEventListener("keydown", (ev) => {
      if (!state.activeModalId) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeModal(state.activeModalId);
        return;
      }
      if (ev.key === "Tab") {
        const backdrop = $(state.activeModalId);
        const modal = backdrop && backdrop.querySelector(".modal");
        const focusables = getFocusableElements(modal);
        if (!focusables.length) {
          ev.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey) {
          if (document.activeElement === first || !modal.contains(document.activeElement)) {
            ev.preventDefault();
            last.focus();
          }
        } else if (document.activeElement === last || !modal.contains(document.activeElement)) {
          ev.preventDefault();
          first.focus();
        }
      }
    });

    // Delegated clicks for dynamic elements & modal backdrops
    document.addEventListener("click", async (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;

      if (target.classList.contains("modal-backdrop") && target.id) {
        closeModal(target.id);
        return;
      }

      const closeBtn = target.closest(".modal-close");
      if (closeBtn) {
        closeModal(closeBtn.getAttribute("data-close"));
        return;
      }

      const startDaemonBtn = target.closest(".js-start-single-daemon");
      if (startDaemonBtn) {
        const kind = startDaemonBtn.getAttribute("data-kind") || "all";
        const dname = startDaemonBtn.getAttribute("data-daemon") || kind;
        startDaemonBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/daemons/up", { only: kind });
          if (ok && data && data.ok) {
            toast(`Started ${dname} daemon.`, "ok");
          } else {
            toast(formatDaemonFailure(`Failed to start ${dname}`, data), "err");
          }
          await refreshOverview({ silent: true });
          if (state.activeTab === "wizard" && state.wizardStep === 5) {
            await loadWizardStep5();
          }
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data ? formatDaemonFailure(`Failed to start ${dname}`, err.data) : err.message,
              "err"
            );
          }
          await refreshOverview({ silent: true });
        } finally {
          startDaemonBtn.disabled = false;
        }
        return;
      }

      const poolStartBtn = target.closest(".js-pool-start");
      if (poolStartBtn) {
        startPool(poolStartBtn.getAttribute("data-pool") || "");
        return;
      }

      const poolStopBtn = target.closest(".js-pool-stop");
      if (poolStopBtn) {
        stopPool(poolStopBtn.getAttribute("data-pool") || "");
        return;
      }

      const removePoolBtn = target.closest(".js-remove-pool");
      if (removePoolBtn) {
        const idx = Number(removePoolBtn.getAttribute("data-pool-idx"));
        if (Number.isInteger(idx)) removeSettingsPoolRow(idx);
        return;
      }

      const inboxBtn = target.closest(".js-open-inbox");
      if (inboxBtn) {
        openInboxModal(inboxBtn.getAttribute("data-worker"));
        return;
      }

      const logBtn = target.closest(".js-open-log");
      if (logBtn) {
        openLogModal(logBtn.getAttribute("data-daemon"));
        return;
      }

      const jumpPromptBtn = target.closest(".js-jump-worker-prompt");
      if (jumpPromptBtn) {
        jumpToWorkerPrompt(jumpPromptBtn.getAttribute("data-worker"));
        return;
      }

      const csBtn = target.closest(".js-copy-solver");
      if (csBtn) {
        copyPromptByKey(csBtn.getAttribute("data-worker"));
        return;
      }

      const psBtn = target.closest(".js-preview-solver");
      if (psBtn) {
        const w = psBtn.getAttribute("data-worker");
        const pre = $(`solver-preview-${w}`);
        if (pre) {
          const isNowHidden = pre.classList.toggle("hidden");
          psBtn.textContent = isNowHidden ? "Preview" : "Hide";
        }
        return;
      }

      const copyHoBtn = target.closest(".js-copy-overseer-harness");
      if (copyHoBtn) {
        const hid = copyHoBtn.getAttribute("data-harness");
        if (hid) copyPromptByKey(`overseer:${hid}`);
        return;
      }

      const prevHoBtn = target.closest(".js-preview-overseer-harness");
      if (prevHoBtn) {
        const hid = prevHoBtn.getAttribute("data-harness");
        const pre = $(`overseer-harness-preview-${hid}`);
        if (pre) {
          const isNowHidden = pre.classList.toggle("hidden");
          prevHoBtn.textContent = isNowHidden ? "Preview" : "Hide";
        }
        return;
      }

      const pCard = target.closest(".profile-card");
      if (pCard) {
        state.wizardSpeed = pCard.getAttribute("data-wmode") || "balanced";
        state.wizardTouched.add("speed");
        state.wizardTouched.add("workers");
        state.wizardTouched.add("submitters");
        document.querySelectorAll(".profile-card").forEach((c) => {
          c.classList.toggle("selected", c === pCard);
        });
        setVal("wiz-workers", pCard.getAttribute("data-recw") || "4");
        setVal("wiz-submitters", pCard.getAttribute("data-recs") || "1");
        updateWizardLeaseNote();
        if (state.wizardStep === 4) renderWizardSummary();
      }
    });

    // Workspace switcher modal
    const switchWsBtn = $("btn-switch-workspace");
    if (switchWsBtn) {
      switchWsBtn.addEventListener("click", () => {
        setVal(
          "ws-switch-path",
          state.workspaceRoot || (state.overview && state.overview.workspace_root) || ""
        );
        setChecked("ws-switch-create", false);
        openModal("modal-workspace", $("ws-switch-path"));
      });
    }
    const wsForm = $("form-workspace");
    if (wsForm) {
      wsForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          const { data } = await api("POST", "/api/workspace/switch", {
            workspace_dir: getVal("ws-switch-path").trim(),
            create_dir: getChecked("ws-switch-create", false),
          });
          closeModal("modal-workspace");
          resetWorkspaceUiState();
          state.workspaceRoot = String(data.workspace_root || "");
          broadcastSync("workspace_switch", { workspace_root: state.workspaceRoot });
          toast(`Switched workspace to ${state.workspaceRoot}`, "ok");
          await refreshOverview({ silent: true });
          if (!data.initialized) {
            switchTab("wizard");
          } else if (state.activeTab === "settings") {
            await loadSettings(true);
          } else if (state.activeTab === "prompts") {
            await loadPrompts(false);
          } else if (state.activeTab === "wizard") {
            await loadWizardData();
          }
          await checkActiveProvisionJob();
        } catch (err) {
          if (!err.handled) toast(err.message, "err");
        }
      });
    }

    const logRefreshBtn = $("btn-log-refresh");
    if (logRefreshBtn) logRefreshBtn.addEventListener("click", refreshLogModal);

    // Prompts tab buttons
    const regenPromptsBtn = $("btn-regen-prompts");
    if (regenPromptsBtn) regenPromptsBtn.addEventListener("click", () => loadPrompts(true));
    const copyOverseerBtn = $("btn-copy-overseer");
    if (copyOverseerBtn) {
      copyOverseerBtn.addEventListener("click", () => copyPromptByKey("overseer"));
    }
    const toggleOvPreviewBtn = $("btn-toggle-overseer-preview");
    if (toggleOvPreviewBtn) {
      toggleOvPreviewBtn.addEventListener("click", () => {
        const pre = $("overseer-prompt-preview");
        if (!pre) return;
        const isNowHidden = pre.classList.toggle("hidden");
        toggleOvPreviewBtn.textContent = isNowHidden ? "Preview" : "Hide";
      });
    }

    // Wizard stepper & navigation
    document.querySelectorAll("#wiz-stepper .step-btn").forEach((btn) => {
      btn.addEventListener("click", () => setWizardStep(Number(btn.dataset.step)));
    });
    const wizPrevBtn = $("btn-wiz-prev");
    if (wizPrevBtn) {
      wizPrevBtn.addEventListener("click", () => setWizardStep(state.wizardStep - 1));
    }
    const wizNextBtn = $("btn-wiz-next");
    if (wizNextBtn) {
      wizNextBtn.addEventListener("click", () => {
        if (state.wizardStep === 1 && state.doctor && state.doctor.prerequisites_ok === false) {
          toast(
            "One or more host prerequisites failed in Step 1 — review errors above before provisioning.",
            "warn"
          );
        }
        if (state.wizardStep === 5) switchTab("overview");
        else setWizardStep(state.wizardStep + 1);
      });
    }

    const applyWsBtn = $("btn-wiz-apply-ws");
    if (applyWsBtn) {
      applyWsBtn.addEventListener("click", async () => {
        try {
          const { data } = await api("POST", "/api/workspace/switch", {
            workspace_dir: getVal("wiz-workspace").trim(),
            create_dir: true,
          });
          resetWorkspaceUiState();
          state.workspaceRoot = String(data.workspace_root || "");
          broadcastSync("workspace_switch", { workspace_root: state.workspaceRoot });
          toast(`Workspace set to ${state.workspaceRoot}`, "ok");
          await refreshOverview({ silent: true });
          await loadWizardData();
          await checkActiveProvisionJob();
        } catch (err) {
          if (!err.handled) toast(err.message, "err");
        }
      });
    }
    const wizRecheckBtn = $("btn-wiz-recheck");
    if (wizRecheckBtn) wizRecheckBtn.addEventListener("click", loadWizardData);

    // Wizard touched-field listeners & live Step 4 summary sync
    const wizWsEl = $("wiz-workspace");
    if (wizWsEl) {
      wizWsEl.addEventListener("input", () => {
        state.wizardTouched.add("workspace");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizHandleEl = $("wiz-handle");
    if (wizHandleEl) {
      wizHandleEl.addEventListener("input", () => {
        state.wizardTouched.add("handle");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const modeEl = getWizModeEl();
    if (modeEl) {
      modeEl.addEventListener("change", () => {
        state.wizardTouched.add("sub_mode");
        toggleHidden("wiz-ssh-box", modeEl.value !== "site");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizSshPathEl = $("wiz-ssh-path");
    if (wizSshPathEl) {
      wizSshPathEl.addEventListener("input", () => {
        state.wizardTouched.add("ssh_path");
        const docSsh = state.doctor && state.doctor.ssh_key_info;
        const curPath = wizSshPathEl.value.trim();
        const matchesDocReady = Boolean(docSsh && docSsh.ok && docSsh.path === curPath);
        state.wizardSshReady = matchesDocReady;
        const sshBadge = $("wiz-ssh-status-badge");
        if (sshBadge) {
          sshBadge.textContent = matchesDocReady ? "Key ready on disk" : "Not verified yet";
          sshBadge.className = matchesDocReady ? "badge badge-ok" : "badge badge-warn";
        }
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizWorkersEl = $("wiz-workers");
    if (wizWorkersEl) {
      wizWorkersEl.addEventListener("input", () => {
        state.wizardTouched.add("workers");
        updateWizardLeaseNote();
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizSubmittersEl = $("wiz-submitters");
    if (wizSubmittersEl) {
      wizSubmittersEl.addEventListener("input", () => {
        state.wizardTouched.add("submitters");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizHarnessEl = $("wiz-harness");
    if (wizHarnessEl) {
      wizHarnessEl.addEventListener("change", () => {
        state.wizardTouched.add("harness");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizModelEl = $("wiz-model");
    if (wizModelEl) {
      wizModelEl.addEventListener("input", () => {
        state.wizardTouched.add("model");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizTierEl = $("wiz-tier");
    if (wizTierEl) {
      wizTierEl.addEventListener("change", () => {
        state.wizardTouched.add("tier");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }

    const regMcpBtn = $("btn-wiz-register-mcp");
    if (regMcpBtn) regMcpBtn.addEventListener("click", registerCheckedHarnessesMcp);

    const genSshBtn = $("btn-wiz-gen-ssh");
    if (genSshBtn) {
      genSshBtn.addEventListener("click", async () => {
        genSshBtn.disabled = true;
        try {
          const { ok, data } = await api("POST", "/api/wizard/ssh-key", {
            handle: getVal("wiz-handle").trim(),
            key_path: getVal("wiz-ssh-path").trim(),
          });
          if (!ok || !data || !data.ok) {
            toast((data && data.error) || "Could not generate SSH key.", "err");
            return;
          }
          setVal("wiz-ssh-path", data.path);
          state.wizardTouched.add("ssh_path");
          state.wizardSshReady = true;
          const sshBadge = $("wiz-ssh-status-badge");
          if (sshBadge) {
            sshBadge.textContent = "Key ready on disk";
            sshBadge.className = "badge badge-ok";
          }
          if (data.public_key) {
            setText("wiz-ssh-pub", data.public_key);
            toggleHidden("wiz-ssh-pub-wrap", false);
          }
          if (state.wizardStep === 4) renderWizardSummary();
          toast(
            data.created ? "Generated new Ed25519 SSH key." : "Loaded existing SSH key.",
            "ok"
          );
        } catch (err) {
          if (!err.handled) toast(err.message, "err");
        } finally {
          genSshBtn.disabled = false;
        }
      });
    }
    const copyPubBtn = $("btn-wiz-copy-pub");
    if (copyPubBtn) {
      copyPubBtn.addEventListener("click", () => {
        const pubEl = $("wiz-ssh-pub");
        copyText(pubEl ? pubEl.textContent.trim() : "", "SSH public key");
      });
    }
    const provBtn = $("btn-wiz-provision");
    if (provBtn) provBtn.addEventListener("click", () => startWizardProvision(null));

    const startDaemonsWizBtn = $("btn-wiz-start-daemons");
    if (startDaemonsWizBtn) {
      startDaemonsWizBtn.addEventListener("click", async () => {
        startDaemonsWizBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/daemons/up", { only: "all" });
          if (ok && data && data.ok) {
            toast("Background daemons started.", "ok");
          } else {
            toast(formatDaemonFailure("Check daemon logs for startup errors", data), "err");
          }
          await loadWizardStep5();
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data ? formatDaemonFailure("Daemon start failed", err.data) : err.message,
              "err"
            );
          }
          await loadWizardStep5();
        } finally {
          startDaemonsWizBtn.disabled = !(state.overview && state.overview.initialized);
        }
      });
    }

    const finalDocBtn = $("btn-wiz-final-doctor");
    if (finalDocBtn) {
      finalDocBtn.addEventListener("click", async () => {
        const wsEpoch = state.workspaceEpoch;
        finalDocBtn.disabled = true;
        try {
          const { data } = await api("GET", "/api/doctor");
          if (wsEpoch !== state.workspaceEpoch) return;
          state.doctor = data;
          renderGlobalBanners(data);
          renderWizardDoctor(data);
          setText(
            "wiz-final-doctor-summary",
            `Doctor result: ${data.errors} error(s), ${data.warnings} warning(s).`
          );
          const badChecks = (data.checks || []).filter((c) => c.status !== "ok");
          const detailsEl = $("wiz-final-doctor-details");
          if (detailsEl) {
            if (badChecks.length) {
              detailsEl.classList.remove("hidden");
              detailsEl.innerHTML = badChecks.map((c) => renderCheckRow(c, false)).join("");
            } else {
              detailsEl.classList.add("hidden");
              detailsEl.innerHTML = "";
            }
          }
          toast(
            `Doctor finished: ${data.errors} error(s), ${data.warnings} warning(s).`,
            data.errors === 0 ? "ok" : "warn"
          );
        } catch (err) {
          if (!err.handled) toast(err.message, "err");
        } finally {
          finalDocBtn.disabled = false;
        }
      });
    }

    const copyPathBtn = $("btn-wiz-copy-path");
    if (copyPathBtn) {
      copyPathBtn.addEventListener("click", () => {
        const snEl = $("wiz-path-snippet");
        copyText(snEl ? snEl.textContent.trim() : "", "PATH command");
      });
    }
    const copyOvWizBtn = $("btn-wiz-copy-overseer");
    if (copyOvWizBtn) {
      copyOvWizBtn.addEventListener("click", () => copyPromptByKey("overseer"));
    }
    const gotoPromptsWizBtn = $("btn-wiz-goto-prompts");
    if (gotoPromptsWizBtn) {
      gotoPromptsWizBtn.addEventListener("click", () => switchTab("prompts"));
    }

    // Settings form, pools editor, and backend health test
    const addPoolBtn = $("btn-add-pool");
    if (addPoolBtn) addPoolBtn.addEventListener("click", addSettingsPoolRow);

    const testBackendBtn = $("btn-test-backend");
    if (testBackendBtn) testBackendBtn.addEventListener("click", testBackendHealth);

    const settingsForm = $("settings-form");
    if (settingsForm) {
      const markSettingsDirty = (ev) => {
        setSettingsDirty(true);
        if (ev.target && ev.target.id === "set-agg") {
          state.settingsTouchedAgg = true;
        }
        if (ev.target instanceof Element && ev.target.hasAttribute("data-pool-key")) {
          const idx = Number(ev.target.getAttribute("data-pool-idx"));
          const key = ev.target.getAttribute("data-pool-key");
          if (Number.isInteger(idx) && state.settingsPools[idx] && key) {
            const raw = String(ev.target.value ?? "").trim();
            if (key === "workers" || key === "max_attempt_minutes" || key === "daily_budget_usd") {
              state.settingsPools[idx][key] = raw === "" ? "" : Number(raw);
            } else {
              state.settingsPools[idx][key] = raw;
            }
            if (key === "name") {
              const row = ev.target.closest(".pool-row-card");
              const heading = row && row.querySelector(".subhead-row strong");
              if (heading) heading.textContent = `Pool #${idx + 1}: ${raw || "unnamed"}`;
            }
          }
        }
      };
      settingsForm.addEventListener("input", markSettingsDirty);
      settingsForm.addEventListener("change", markSettingsDirty);

      settingsForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const payload = readSettingsFormPayload();
        if (!payload) return;
        const btn = $("btn-settings-save");
        if (btn) btn.disabled = true;
        try {
          const { ok, data } = await api("POST", "/api/settings", payload);
          if (!ok || !data || !data.ok) {
            toggleHidden("settings-reload-banner", true);
            const res = showFieldErrors((data && data.errors) || {});
            if (!res.unmatched.length) {
              toast(
                (data && data.error) || "Please fix the highlighted validation errors.",
                "err"
              );
            }
            return;
          }
          clearFieldErrors();
          setSettingsDirty(false);
          if (!state.settings) state.settings = {};
          state.settings.config = data.config;
          if (data.config_version !== undefined) {
            state.settings.config_version = data.config_version;
          }
          populateSettingsForm(state.settings);
          renderReloadImpact(data.reload_impact || {}, data.config);
          toast("Saved fleet.config.json.", "ok");
          state.prompts = null;
          state.doctor = null;
          broadcastSync("config_saved");
          await refreshOverview({ silent: true });
        } catch (err) {
          toggleHidden("settings-reload-banner", true);
          if (!err.handled) toast(`Save failed: ${err.message}`, "err");
        } finally {
          if (btn) btn.disabled = false;
        }
      });
    }

    const dismissBannerBtn = $("btn-settings-banner-dismiss");
    if (dismissBannerBtn) {
      dismissBannerBtn.addEventListener("click", () => {
        toggleHidden("settings-reload-banner", true);
      });
    }

    const resetSettingsBtn = $("btn-settings-reset");
    if (resetSettingsBtn) {
      resetSettingsBtn.addEventListener("click", () => {
        toggleHidden("settings-reload-banner", true);
        if (state.settings) {
          populateSettingsForm(state.settings);
          setSettingsDirty(false);
          toast("Reverted unsaved settings changes.", "info");
        }
      });
    }
  }

  // ---------- Bootstrap ----------

  async function init() {
    initTheme();
    bindEvents();
    initCrossTabSync();

    const bootstrapNonce = consumeBootstrapHash();
    if (bootstrapNonce) {
      try {
        const { ok, data } = await api("POST", "/api/auth/exchange", {
          bootstrap_token: bootstrapNonce,
        });
        if (ok && data && data.token) {
          authToken = String(data.token);
          safeStorageSet(window.sessionStorage, SESSION_TOKEN_KEY, authToken);
        } else {
          handleSessionExpired();
          return;
        }
      } catch (err) {
        if (err.status === 401 || state.sessionExpired) {
          handleSessionExpired();
          return;
        }
        showDisconnectBanner(
          "Could not exchange session bootstrap token with the local GUI server."
        );
        toast(`Session exchange failed: ${err.message}`, "err");
        return;
      }
    } else {
      authToken = safeStorageGet(window.sessionStorage, SESSION_TOKEN_KEY);
      if (!authToken) {
        handleSessionExpired();
        return;
      }
    }

    try {
      const { data: boot } = await api("GET", "/api/bootstrap");
      if (boot.workspace_root) state.workspaceRoot = String(boot.workspace_root);
      renderGlobalBanners(boot);
      await refreshOverview({ silent: true });
      if (!boot.initialized) {
        switchTab("wizard");
      }
      await checkActiveProvisionJob(true);
    } catch (err) {
      if (state.sessionExpired) return;
      state.disconnected = true;
      state.pollFailureCount = 1;
      setText("sync-indicator", "Disconnected");
      showDisconnectBanner(
        "Could not reach the local GUI server (background daemons continue running). Retrying automatically..."
      );
      if (!err.handled) toast(`Bootstrap failed: ${err.message}`, "err");
    }

    scheduleNextPoll();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
