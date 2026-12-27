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
    prompts: null,
    settings: null,
    settingsDirty: false,
    settingsTouchedAgg: false,
    wizardSpeed: "balanced",
    wizardTouched: new Set(),
    wizardSshReady: false,
    provTimer: null,
    provCursor: 0,
    provJobId: "",
    provPollErrors: 0,
    pollTimer: null,
    pollInFlight: false,
    pollFailureCount: 0,
    disconnected: false,
    sessionExpired: false,
    serverStopped: false,
    spotCheckRunning: false,
    raceCheckRunning: false,
    currentLogDaemon: "",
    activeModalId: "",
    modalPrevFocus: null,
    workspaceEpoch: 0,
    overviewReqSeq: 0,
    logReqSeq: 0,
    doctorReqSeq: 0,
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
    const banner = $("disconnect-banner");
    const textEl = $("disconnect-banner-text");
    if (textEl) textEl.textContent = msg;
    if (banner) banner.classList.remove("hidden");
  }

  function hideDisconnectBanner() {
    const banner = $("disconnect-banner");
    if (banner) banner.classList.add("hidden");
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
    $("sync-indicator").textContent = "Session Expired";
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

  function fmtTimeShort(iso) {
    if (!iso) return "";
    const idx = iso.indexOf("T");
    if (idx === -1) return iso;
    return iso.slice(idx + 1, idx + 9);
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
        return act.includes("fail") || Boolean(x.error) || (x.returncode != null && Number(x.returncode) !== 0);
      })
      .map((x) => {
        const reason = x.error || x.action || x.status || (x.returncode != null ? `rc=${x.returncode}` : "failed");
        return `${x.name || "daemon"} (${reason})`;
      });
    if (failed.length) {
      return `${prefix}: ${failed.join(", ")}.`;
    }
    if (data.error) return `${prefix}: ${data.error}`;
    return `${prefix} — check daemon logs.`;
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
      $("config-error-banner").classList.toggle("hidden", !loadErr);
      if (loadErr) {
        $("config-error-text").textContent = loadErr;
      }
    }

    if ("env_overrides" in data) {
      const ov = data.env_overrides && typeof data.env_overrides === "object" ? data.env_overrides : {};
      const agg = ov.aggressiveness || ov.LTS_AGGRESSIVENESS || "";
      const gh = ov.github_handle || ov.OMA_GITHUB_HANDLE || "";
      const parts = [];
      if (agg) parts.push(`LTS_AGGRESSIVENESS=${agg}`);
      if (gh) parts.push(`OMA_GITHUB_HANDLE=${gh}`);
      const hasOv = parts.length > 0;
      $("env-override-banner").classList.toggle("hidden", !hasOv);
      if (hasOv) {
        $("env-override-text").textContent =
          `${parts.join(" · ")} — active in this GUI process environment (managed background daemons follow fleet.config.json).`;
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
      $("sync-indicator").textContent = "Server stopped";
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
          $("set-agg").value = msg.aggressiveness;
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
        $("settings-reload-banner").classList.add("hidden");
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
    $("btn-theme-toggle").textContent = theme === "dark" ? "Light" : "Dark";
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    safeStorageSet(window.localStorage, "lts_theme", next);
    $("btn-theme-toggle").textContent = next === "dark" ? "Light" : "Dark";
  }

  // ---------- Workspace Reset ----------

  function resetWorkspaceUiState() {
    state.workspaceEpoch += 1;
    state.overviewReqSeq += 1;
    state.doctorReqSeq += 1;
    state.promptsReqSeq += 1;
    state.settingsReqSeq += 1;
    state.logReqSeq += 1;
    state.inboxReqSeq += 1;
    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }
    state.provJobId = "";
    state.provCursor = 0;
    state.provPollErrors = 0;
    state.overview = null;
    state.prompts = null;
    state.settings = null;
    state.doctor = null;
    state.wizardTouched.clear();
    state.wizardSshReady = false;
    state.wizardSpeed = "balanced";
    setSettingsDirty(false);

    $("settings-reload-banner").classList.add("hidden");
    $("ov-action-output").classList.add("hidden");
    $("ov-action-output").innerHTML = "";
    $("wiz-handle").value = "";
    $("wiz-sub-mode").value = "site";
    $("wiz-ssh-box").classList.remove("hidden");
    $("wiz-ssh-path").value = "";
    $("wiz-ssh-pub").textContent = "";
    $("wiz-ssh-pub-wrap").classList.add("hidden");
    $("wiz-ssh-status-badge").textContent = "Checking...";
    $("wiz-ssh-status-badge").className = "badge badge-muted";
    $("wiz-prov-status").textContent = "Ready";
    $("wiz-prov-status").className = "status-pill status-muted";
    $("btn-wiz-provision").disabled = false;
    $("wiz-prov-log").textContent = DEFAULT_PROV_LOG_PLACEHOLDER;
    $("wiz-final-doctor-summary").textContent = DEFAULT_FINAL_DOC_SUMMARY;
    $("wiz-final-doctor-details").classList.add("hidden");
    $("wiz-final-doctor-details").innerHTML = "";
    $("wiz-ws-checks-details").classList.add("hidden");
    $("wiz-ws-check-list").innerHTML = "";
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
      if (!document.hidden && !state.sessionExpired && !state.serverStopped && !state.pollInFlight) {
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
      $("sync-indicator").textContent = `Updated ${fmtTimeShort(data.ts)}`;
      return true;
    } catch (err) {
      if (reqSeq !== state.overviewReqSeq || wsEpoch !== state.workspaceEpoch) {
        return false;
      }
      if (state.sessionExpired || state.serverStopped) {
        return false;
      }
      state.pollFailureCount += 1;
      $("sync-indicator").textContent = "Disconnected";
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
    $("app-version").textContent = `v${data.version || ""}`;
    $("topbar-workspace").textContent = data.workspace_root || "";
    $("footer-config-path").textContent = data.config_path || "";

    const audit = data.audit || {};
    const d = audit.daemons || {};
    const statusEl = $("topbar-status");
    const daemonsBtn = $("btn-daemons-toggle");
    const pauseBtn = $("btn-pause-toggle");

    const hasConfig = Boolean(data.has_config);
    const initialized = Boolean(data.initialized);
    const anyRunning = getAnyDaemonRunning(data);
    const isPaused = Boolean(audit.paused);
    const isProjectPaused =
      audit.paused_flag === "PROJECT_PAUSED.flag" ||
      String(audit.paused || "").startsWith("PROJECT_PAUSED.flag");

    $("wizard-needed-dot").classList.toggle("hidden", initialized);

    statusEl.title = "";
    if (!initialized) {
      statusEl.textContent = "Setup Needed";
      statusEl.className = "status-pill status-warn";
    } else if (isPaused) {
      statusEl.textContent = isProjectPaused ? "Project Paused" : "Paused";
      statusEl.title = String(audit.paused);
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

    daemonsBtn.textContent = anyRunning ? "Stop Daemons" : "Start Daemons";
    daemonsBtn.className = anyRunning ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm";
    daemonsBtn.disabled = (!hasConfig || !initialized) && !anyRunning;

    pauseBtn.textContent = isPaused ? "Resume Fleet" : "Pause Fleet";
    pauseBtn.disabled = !hasConfig && !isPaused;

    const mode = (audit.host && audit.host.aggressiveness) || "balanced";
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.speed === mode);
    });
    syncSpeedButtonsDisabled(data);

    // Cold-start guards for Overview action controls
    $("btn-run-spot-check").disabled = !hasConfig || state.spotCheckRunning;
    $("btn-run-race-check").disabled = !hasConfig || state.raceCheckRunning;
    $("btn-open-nudge").disabled = !hasConfig;
    $("btn-prune-scratch").disabled = !hasConfig;
    $("btn-prune-artifacts").disabled = !hasConfig;
    $("btn-copy-overseer-quick").disabled = !hasConfig;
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

    const isPaused = Boolean(audit.paused);
    const isProjectPaused =
      audit.paused_flag === "PROJECT_PAUSED.flag" ||
      String(audit.paused || "").startsWith("PROJECT_PAUSED.flag");

    $("overview-setup-banner").classList.toggle("hidden", Boolean(data.initialized));
    const pausedBanner = $("overview-paused-banner");
    pausedBanner.classList.toggle("hidden", !isPaused);
    if (isPaused) {
      $("paused-banner-title").textContent = isProjectPaused
        ? "Fleet is Project-Paused"
        : "Fleet is Paused";
      $("paused-banner-detail").textContent =
        `${audit.paused} — Workers finish in-flight proofs and stop claiming new targets until resumed.`;
    }

    // Card 1: Compile-Slot Gate
    const ramUsed = Number(host.ram_used_gb || 0);
    const ramTotal = Number(host.ram_total_gb || 0);
    const ramAvail = Number(host.ram_avail_gb || 0);
    const ramReserve = Number(budget.ram_reserve_gb || 0);

    $("ov-mode-badge").textContent = host.aggressiveness || "balanced";
    $("ov-ram-text").textContent = `${ramUsed.toFixed(1)} / ${ramTotal.toFixed(1)} GiB (${host.ram_used_pct ?? 0}%)`;
    const fill = $("ov-ram-fill");
    const pct = Math.max(0, Math.min(100, Number(host.ram_used_pct || 0)));
    fill.style.width = `${pct}%`;
    fill.className = "ram-bar-fill" + (pct >= 88 ? " critical" : pct >= 75 ? " high" : "");

    const reservePct =
      ramTotal > 0 ? Math.max(0, Math.min(98, 100 * (1 - ramReserve / ramTotal))) : 80;
    $("ov-ram-reserve-marker").style.left = `${reservePct.toFixed(1)}%`;
    $("ov-ram-avail").textContent = `Available: ${ramAvail.toFixed(1)} GiB`;
    $("ov-ram-reserve").textContent = `Reserve floor: ${budget.ram_reserve_gb ?? "--"} GiB (+${budget.admit_floor_gb ?? "--"} GiB admit floor)`;

    const activeN = Number(gate.active_count || 0);
    const maxN = Math.max(1, Number(gate.max_slots || 1));
    const isRemoteGate = gate.source === "remote";
    $("ov-slots-text").textContent = isRemoteGate
      ? `${activeN} / ${maxN} active (remote)`
      : `${activeN} / ${maxN} active`;

    const pipsEl = $("ov-slot-pips");
    pipsEl.innerHTML = "";
    for (let i = 0; i < maxN; i++) {
      const pip = document.createElement("div");
      pip.className = "slot-pip" + (i < activeN ? " active" : "");
      pipsEl.appendChild(pip);
    }

    const activeSlots = Array.isArray(gate.active_slots) ? gate.active_slots : [];
    const chipsEl = $("ov-slot-chips");
    if (activeSlots.length) {
      chipsEl.innerHTML = activeSlots
        .map((s) => `<span class="slot-chip mono">${esc(s.label)} (${esc(s.age_sec)}s)</span>`)
        .join("");
    } else if (isRemoteGate) {
      chipsEl.innerHTML = activeN > 0
        ? `<span class="small muted">${esc(activeN)} remote slot(s) active on backend ${esc(audit.backend || "remote")}.</span>`
        : `<span class="small muted">Idle on remote backend (${esc(audit.backend || "remote")}).</span>`;
    } else {
      chipsEl.innerHTML = `<span class="small muted">Idle &mdash; next Lean compile admits immediately.</span>`;
    }

    const waitTickets = Array.isArray(gate.waiting_tickets) ? gate.waiting_tickets : [];
    const waitEl = $("ov-slot-wait-chips");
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

    const loadTxt =
      host.load_1m === null || host.load_1m === undefined ? "n/a" : String(host.load_1m);
    $("ov-cpu-text").textContent = `${host.cpus ?? "--"} cores (load ${loadTxt})`;
    $("ov-lean-budget").textContent = `-j ${budget.lean_threads ?? "--"} -M ${budget.lean_memory_mb ?? "--"}`;
    $("ov-slot-queue").textContent = `${gate.waiting_count ?? waitTickets.length} waiting`;
    $("ov-backend").textContent = audit.backend || "local";

    // Card 2: Submitter Pipeline & Daemons
    $("ov-sub-mode").textContent = `mode: ${data.submission_mode || "site"}`;
    $("ov-ho-done").textContent = String(handoff.done || 0);
    $("ov-ho-pending").textContent = String(handoff.pending || 0);
    $("ov-ho-proc").textContent = String(handoff.processing || 0);
    $("ov-ho-raced").textContent = String(handoff.raced || 0);
    $("ov-ho-failed").textContent = String(handoff.failed || 0);

    $("ov-site-receipts").textContent = String(batch.site_receipts || 0);
    $("ov-site-rejected").textContent = String(batch.site_rejected || 0);
    $("ov-sent-prs").textContent = String(batch.sent_prs || 0);
    $("ov-batch-queue").textContent = `${batch.queue || 0} q / ${batch.sending || 0} send`;
    $("ov-refresher-age").textContent = `Tree queue: ${fmtSec(ref.tree_age_sec)} | Root: ${fmtSec(ref.root_age_sec)}`;

    renderDaemonList(
      $("ov-daemon-list"),
      (audit.daemons && audit.daemons.daemons) || [],
      sub.heartbeats || {},
      {
        refresher: ref,
        initialized: Boolean(data.initialized),
      }
    );

    // Card 3: Workers Table
    const tbody = $("ov-workers-tbody");
    const workers = audit.workers || [];
    if (!workers.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No workers active yet. Complete the Setup Wizard to provision isolated worktrees.</td></tr>`;
    } else {
      tbody.innerHTML = workers
        .map((w) => {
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
          const st = w.window_stats || {};
          const actHtml = `<span class="mono small">comp ${esc(st.compile || 0)} (fail ${esc(st.compile_fail || 0)}) &middot; handoff ${esc(st.handoff || 0)}</span>`;
          const unreadCount = Number(w.unread_inbox || 0);
          const inboxHtml =
            unreadCount > 0
              ? `<button type="button" class="badge badge-warn badge-btn js-open-inbox" data-worker="${esc(w.worker)}">${esc(unreadCount)} unread</button>`
              : `<span class="muted small">0</span>`;
          const realFlags = (w.flags || []).filter((f) => f !== "NONE");
          const isUnconfigured = realFlags.includes("UNCONFIGURED_WORKER");
          const flagsHtml = realFlags.length
            ? realFlags.map((f) => `<span class="badge badge-warn">${esc(f)}</span>`).join(" ")
            : `<span class="badge badge-ok">OK</span>`;
          const actionsHtml = isUnconfigured
            ? `<span class="small muted">Unconfigured</span>`
            : `<button type="button" class="btn btn-secondary btn-xs js-copy-worker-prompt" data-worker="${esc(w.worker)}">Prompt</button>
              <button type="button" class="btn btn-ghost btn-xs js-nudge-worker" data-worker="${esc(w.worker)}">Nudge</button>`;
          return `<tr>
            <td class="mono"><strong>solver-${esc(w.worker)}</strong></td>
            <td class="mono small">${esc(idleTxt)}</td>
            <td>${claimsHtml}</td>
            <td>${actHtml}</td>
            <td>${inboxHtml}</td>
            <td>${flagsHtml}</td>
            <td class="col-right">${actionsHtml}</td>
          </tr>`;
        })
        .join("");
    }

    // Card 4: Active Overseer Flags & Feed
    const flagsEl = $("ov-fleet-flags");
    const realFleetFlags = (audit.fleet_flags || []).filter((f) => f !== "NONE");
    if (!realFleetFlags.length) {
      flagsEl.innerHTML = `<span class="badge badge-ok">Fleet Health: All Clear</span>`;
    } else {
      flagsEl.innerHTML = realFleetFlags
        .map((f) => `<span class="badge badge-err">${esc(f)}</span>`)
        .join("");
    }

    const feedEl = $("ov-feed-list");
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

    const resEl = $("ov-results-list");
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
    if (k === "resume") return `Resumed fleet`;
    if (k === "prune_scratch") {
      return `Pruned ${ev.files || 0} scratch files (${ev.reclaimed_mb || 0} MiB)`;
    }
    if (k === "prune_artifacts") {
      return `Pruned ${ev.files || 0} staged artifacts (${ev.reclaimed_mb || 0} MiB)`;
    }
    return `${k}${ev.problem ? ": " + ev.problem : ""}`;
  }

  function renderDaemonList(container, daemons, heartbeats, opts = {}) {
    if (!daemons.length) {
      container.innerHTML = `<div class="daemon-row"><span class="muted">No daemons configured yet.</span></div>`;
      return;
    }
    const ref = opts.refresher || {};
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
            parts.push(`<span class="muted small mono">hb ${esc(fmtSec(ref.heartbeat_age_sec))}</span>`);
          }
          if (ref.last_error) {
            const errStr = String(ref.last_error);
            const shortErr = errStr.length > 90 ? `${errStr.slice(0, 87)}...` : errStr;
            parts.push(
              `<span class="badge badge-err" title="${esc(errStr)}">err: ${esc(shortErr)}</span>`
            );
          }
          metaHtml = parts.join(" ");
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

  // ---------- Overseer Inline Actions ----------

  async function runSpotCheck() {
    if (state.spotCheckRunning) return;
    const btn = $("btn-run-spot-check");
    const box = $("ov-action-output");
    const wsEpoch = state.workspaceEpoch;
    state.spotCheckRunning = true;
    btn.disabled = true;
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted">Running primary-artifact .lean spot-check across workers...</span>`;
    try {
      const { data } = await api("POST", "/api/overseer/spot-check", { recent_minutes: 45 });
      if (wsEpoch !== state.workspaceEpoch) return;
      const rows = [];
      for (const [w, files] of Object.entries(data.workers || {})) {
        for (const f of files) {
          const iss =
            f.issues && f.issues.length
              ? `<span class="badge badge-err">${esc(f.issues.join("; "))}</span>`
              : `<span class="badge badge-ok">Clean</span>`;
          rows.push(`<div class="feed-item">
            <div class="mono"><strong>solver-${esc(w)}</strong> ${esc(f.area)}/${esc(f.name)} &middot; ${esc(f.kib)} KiB &middot; sorry=${esc(f.sorry)} ax=${esc(f.axiom)} nd=${esc(f.native_decide)}</div>
            <div>${iss}</div>
          </div>`);
        }
      }
      box.innerHTML = `<div class="subhead-row">
        <strong>Primary-Artifact Spot-Check (last ${esc(data.recent_minutes)}m): checked ${esc(data.checked_files)} file(s), flagged ${esc(data.flagged_files)}</strong>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>
      ${rows.length ? `<div class="feed-list">${rows.join("")}</div>` : `<div class="muted">No recently modified .lean files in the last ${esc(data.recent_minutes)} minutes.</div>`}`;
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      box.innerHTML = `<div class="subhead-row">
        <div class="small"><span class="badge badge-err">Error</span> <span>Spot-check error: ${esc(err.message)}</span></div>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>`;
    } finally {
      state.spotCheckRunning = false;
      btn.disabled = !(state.overview && state.overview.has_config);
    }
  }

  async function runRaceCheck() {
    if (state.raceCheckRunning) return;
    const btn = $("btn-run-race-check");
    const box = $("ov-action-output");
    const wsEpoch = state.workspaceEpoch;
    const autoNudge = Boolean($("chk-race-auto-nudge") && $("chk-race-auto-nudge").checked);
    state.raceCheckRunning = true;
    btn.disabled = true;
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted">Checking active claims against live LeftToSolve pending/taken APIs...</span>`;
    try {
      const { data } = await api("POST", "/api/overseer/race-check", {
        auto_nudge: autoNudge,
      });
      if (wsEpoch !== state.workspaceEpoch) return;
      const items = [];
      for (const r of data.raced || []) {
        items.push(
          `<div class="feed-item"><div class="mono"><span class="badge badge-err">RACED</span> solver-${esc(r.solver || "?")} ${esc(r.problem)} &mdash; ${esc(r.reason)}</div></div>`
        );
      }
      for (const u of data.unverified || []) {
        items.push(
          `<div class="feed-item"><div class="mono"><span class="badge badge-warn">UNVERIFIED</span> solver-${esc(u.solver || "?")} ${esc(u.problem)} &mdash; ${esc(u.reason)}</div></div>`
        );
      }
      for (const c of data.clean || []) {
        items.push(
          `<div class="feed-item"><div class="mono"><span class="badge badge-ok">CLEAN</span> solver-${esc(c.solver || "?")} ${esc(c.problem)} (${esc(c.age_min)}m)</div></div>`
        );
      }
      const apiBadge = data.api_ok
        ? `<span class="badge badge-ok">API OK</span>`
        : `<span class="badge badge-warn">API Error: ${esc(data.api_error)}</span>`;
      const modeNote = autoNudge ? "auto-nudge on" : "read-only";
      box.innerHTML = `<div class="subhead-row">
        <div><strong>Live Race Check (${esc(modeNote)}):</strong> ${apiBadge} active=${esc(data.active_locks)}, raced=${esc((data.raced || []).length)}, unverified=${esc((data.unverified || []).length)}, clean=${esc((data.clean || []).length)}</div>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>
      ${items.length ? `<div class="feed-list">${items.join("")}</div>` : `<div class="muted">No active worker claims right now.</div>`}`;
      refreshOverview({ silent: true });
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      box.innerHTML = `<div class="subhead-row">
        <div class="small"><span class="badge badge-err">Error</span> <span>Race-check error: ${esc(err.message)}</span></div>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>`;
    } finally {
      state.raceCheckRunning = false;
      btn.disabled = !(state.overview && state.overview.has_config);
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

  function openNudgeModal(preselectWorker = "") {
    const sel = $("nudge-worker");
    const rawWorkers =
      (state.overview && state.overview.audit && state.overview.audit.workers) || [];
    const configuredWorkers = rawWorkers
      .filter((w) => !(w.flags || []).includes("UNCONFIGURED_WORKER"))
      .map((w) => w.worker);
    const fallbackWorkers =
      (state.settings &&
        state.settings.config &&
        Array.isArray(state.settings.config.worker_names) &&
        state.settings.config.worker_names.length &&
        state.settings.config.worker_names) ||
      ["a"];
    const list = configuredWorkers.length ? configuredWorkers : fallbackWorkers;
    sel.innerHTML = list
      .map((w) => `<option value="${esc(w)}">solver-${esc(w)}</option>`)
      .join("");
    if (preselectWorker && list.includes(preselectWorker)) {
      sel.value = preselectWorker;
    }
    $("nudge-message").value = "";
    openModal("modal-nudge", $("nudge-message"));
  }

  async function openInboxModal(workerName) {
    if (!workerName) return;
    $("modal-inbox-title").textContent = `Worker Inbox — solver-${workerName}`;
    $("modal-inbox-list").innerHTML = `<div class="feed-item"><span class="muted">Loading inbox messages...</span></div>`;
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
      if (!msgs.length) {
        $("modal-inbox-list").innerHTML = `<div class="feed-item"><span class="muted">No inbox messages recorded for solver-${esc(workerName)}.</span></div>`;
        return;
      }
      $("modal-inbox-list").innerHTML = msgs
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
      $("modal-inbox-list").innerHTML = `<div class="feed-item"><span class="badge badge-err">Error reading inbox: ${esc(err.message)}</span></div>`;
    }
  }

  async function openLogModal(daemonName) {
    state.currentLogDaemon = daemonName;
    $("modal-log-title").textContent = `Daemon Log — ${daemonName}`;
    $("modal-log-path").textContent = "";
    $("modal-log-content").textContent = "Loading...";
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
      $("modal-log-path").textContent = data.log_path || "";
      const contentEl = $("modal-log-content");
      contentEl.textContent =
        data.lines && data.lines.length
          ? data.lines.join("\n")
          : "(Log file is empty or daemon has not been started yet.)";
      contentEl.scrollTop = contentEl.scrollHeight;
    } catch (err) {
      if (
        reqSeq !== state.logReqSeq ||
        wsEpoch !== state.workspaceEpoch ||
        daemonName !== state.currentLogDaemon
      ) {
        return;
      }
      $("modal-log-content").textContent = `Error reading log: ${err.message}`;
    }
  }

  // ---------- Prompts Tab ----------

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
    $("prompts-dir-path").textContent = `${data.out_dir || ""}  (mode=${data.aggressiveness || "balanced"}, workers=${data.worker_count || 0})`;
    $("overseer-prompt-preview").textContent =
      (data.overseer && data.overseer.content) || emptyMsg;
    const ovHidden = $("overseer-prompt-preview").classList.contains("hidden");
    $("btn-toggle-overseer-preview").textContent = ovHidden ? "Preview" : "Hide";
    $("prompts-solvers-heading").textContent = `Solver Prompts (${(data.solvers || []).length} configured)`;

    const grid = $("prompts-solver-grid");
    const solvers = data.solvers || [];
    if (!solvers.length) {
      grid.innerHTML = `<div class="muted">No solver prompts generated yet.</div>`;
      return;
    }
    grid.innerHTML = solvers
      .map(
        (s) => `<div class="prompt-card">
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
          <pre class="code-box mono hidden mt-8" id="solver-preview-${esc(s.worker)}">${esc(s.content || emptyMsg)}</pre>
        </div>`
      )
      .join("");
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
    $("wiz-step-badge").textContent = `Step ${s} of 5`;
    document.querySelectorAll("#wiz-stepper .step").forEach((el) => {
      const n = Number(el.dataset.step);
      el.classList.toggle("active", n === s);
      el.classList.toggle("done", n < s);
    });
    document.querySelectorAll(".wiz-pane").forEach((pane) => {
      pane.classList.toggle("active", Number(pane.dataset.wizPane) === s);
    });
    $("btn-wiz-prev").disabled = s === 1;
    $("btn-wiz-next").textContent = s === 5 ? "Go to Overview" : "Next";
    if (s === 4) {
      renderWizardSummary();
      checkActiveProvisionJob();
    }
    if (s === 5) loadWizardStep5();
  }

  async function loadWizardData() {
    const recheckBtn = $("btn-wiz-recheck");
    if (recheckBtn) recheckBtn.disabled = true;
    $("wiz-doc-summary").textContent = "Checking...";

    // Instantly hydrate Step 3 hardware & profiles from cached overview while doctor probes run
    if (state.overview && state.overview.audit && state.overview.audit.host && !state.doctor) {
      const h = state.overview.audit.host;
      if (!state.wizardTouched.has("workspace")) {
        $("wiz-workspace").value = state.overview.workspace_root || "";
      }
      $("wiz-hw-summary").innerHTML =
        `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${esc(h.cpus)} logical CPUs &middot; ` +
        `<strong>${esc(Number(h.ram_total_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.ram_avail_gb || 0).toFixed(1))} GiB available)`;
      if (!state.wizardTouched.has("speed")) {
        state.wizardSpeed = h.aggressiveness || "balanced";
      }
      renderWizardProfiles(state.overview.profiles || []);
      updateWizardLeaseNote();
    }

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
      $("wiz-doc-summary").textContent = "Check failed";
      if (!err.handled) toast(`Could not load diagnostics: ${err.message}`, "err");
    } finally {
      if (recheckBtn && reqSeq === state.doctorReqSeq) {
        recheckBtn.disabled = false;
      }
    }
  }

  function renderWizardDoctor(doc) {
    if (!state.wizardTouched.has("workspace")) {
      $("wiz-workspace").value = doc.workspace_root || "";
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
      $("wiz-doc-summary").textContent =
        `${hostErrs} prerequisite error(s), ${hostWarns} warning(s)` +
        (wsChecks.length ? ` · ${wsChecks.length} workspace check(s) pending setup` : "");

      list.innerHTML = hostChecks.map((c) => renderCheckRow(c, false)).join("");
      if (wsChecks.length) {
        wsDetails.classList.remove("hidden");
        wsSummary.textContent = `Workspace State (${wsChecks.length} item(s) — configured in Steps 2–4)`;
        wsList.innerHTML = wsChecks.map((c) => renderCheckRow(c, true)).join("");
      } else {
        wsDetails.classList.add("hidden");
        wsList.innerHTML = "";
      }
    } else {
      $("wiz-doc-summary").textContent = `${doc.errors} error(s), ${doc.warnings} warning(s)`;
      list.innerHTML = checks.map((c) => renderCheckRow(c, false)).join("");
      wsDetails.classList.add("hidden");
      wsList.innerHTML = "";
    }

    const hasConfig =
      doc.has_config !== undefined
        ? Boolean(doc.has_config)
        : Boolean(state.overview && state.overview.has_config);

    // Step 2 prefill without clobbering user edits
    if (!state.wizardTouched.has("handle")) {
      $("wiz-handle").value = doc.github_handle || doc.detected_gh_handle || "";
    }

    if (!state.wizardTouched.has("sub_mode")) {
      const savedMode =
        doc.submission_mode ||
        (hasConfig && state.overview && state.overview.submission_mode) ||
        "site";
      $("wiz-sub-mode").value = savedMode === "pr" ? "pr" : "site";
    }
    $("wiz-ssh-box").classList.toggle("hidden", $("wiz-sub-mode").value !== "site");

    const sshInfo = doc.ssh_key_info || {};
    if (doc.default_ssh_key_path) {
      $("wiz-ssh-path").placeholder = doc.default_ssh_key_path;
    }
    const savedSshPath = hasConfig && doc.ssh_key_path ? String(doc.ssh_key_path) : "";
    if (!state.wizardTouched.has("ssh_path")) {
      $("wiz-ssh-path").value = sshInfo.ok ? sshInfo.path || savedSshPath : savedSshPath;
    }
    if (sshInfo.ok) {
      state.wizardSshReady = true;
      $("wiz-ssh-status-badge").textContent = "Key ready on disk";
      $("wiz-ssh-status-badge").className = "badge badge-ok";
      if (sshInfo.public_key) {
        $("wiz-ssh-pub").textContent = sshInfo.public_key;
        $("wiz-ssh-pub-wrap").classList.remove("hidden");
      }
    } else if (!state.wizardSshReady) {
      $("wiz-ssh-status-badge").textContent = "Not generated yet";
      $("wiz-ssh-status-badge").className = "badge badge-warn";
      $("wiz-ssh-pub").textContent = "";
      $("wiz-ssh-pub-wrap").classList.add("hidden");
    }

    // Step 3 hardware & profiles
    const h = doc.host || {};
    if (h.platform) state.platform = String(h.platform);
    $("wiz-hw-summary").innerHTML =
      `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${esc(h.logical_cpus)} logical CPUs &middot; ` +
      `<strong>${esc(Number(h.total_ram_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.avail_ram_gb || 0).toFixed(1))} GiB available)`;

    if (!state.wizardTouched.has("speed")) {
      state.wizardSpeed =
        (hasConfig && doc.aggressiveness) ||
        (doc.budget && doc.budget.aggressiveness) ||
        "balanced";
    }
    renderWizardProfiles(doc.profiles || []);

    if (!state.wizardTouched.has("workers")) {
      if (hasConfig && doc.worker_count) {
        $("wiz-workers").value = String(doc.worker_count);
      } else if (hasConfig && state.settings && state.settings.config) {
        $("wiz-workers").value = String(state.settings.config.worker_count || 4);
      } else {
        $("wiz-workers").value = String((doc.budget && doc.budget.recommended_workers) || 4);
      }
    }
    if (!state.wizardTouched.has("submitters")) {
      if (hasConfig && doc.submitter_count) {
        $("wiz-submitters").value = String(doc.submitter_count);
      } else if (hasConfig && state.settings && state.settings.config) {
        $("wiz-submitters").value = String(state.settings.config.submitter_count || 1);
      } else {
        $("wiz-submitters").value = String(
          (doc.budget && doc.budget.recommended_submitters) || 1
        );
      }
    }

    updateWizardLeaseNote();
    renderPortablePathGuidance();
    if (state.wizardStep === 4) {
      renderWizardSummary();
    }
  }

  function renderWizardProfiles(profiles) {
    const wrap = $("wiz-profile-cards");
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
    const wc = Number($("wiz-workers").value || 4);
    $("wiz-lease-cap-note").classList.toggle("hidden", wc <= 10);
  }

  function renderWizardSummary(overrideParams = null) {
    const ws = overrideParams
      ? overrideParams.workspace_dir || state.workspaceRoot || "(current)"
      : $("wiz-workspace").value.trim() || state.workspaceRoot || "(current)";
    const handle = overrideParams
      ? String(overrideParams.github_handle || "").trim()
      : $("wiz-handle").value.trim();
    const subMode = overrideParams
      ? overrideParams.submission_mode || "site"
      : $("wiz-sub-mode").value;
    const speed = overrideParams
      ? overrideParams.aggressiveness || "balanced"
      : state.wizardSpeed;
    const workersLabel =
      overrideParams && Array.isArray(overrideParams.worker_names) && overrideParams.worker_names.length
        ? `${overrideParams.worker_names.length} (${overrideParams.worker_names.join(", ")})`
        : `${overrideParams ? overrideParams.worker_count : $("wiz-workers").value} worktree(s)`;
    const submitters = overrideParams
      ? overrideParams.submitter_count
      : $("wiz-submitters").value;
    const sshPath = overrideParams
      ? String(overrideParams.ssh_key_path || "").trim()
      : $("wiz-ssh-path").value.trim();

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
      ["Solvers", workersLabel],
      ["Submitters", `${submitters} daemon(s)`],
    ];
    $("wiz-provision-summary").innerHTML = items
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
      state.provCursor = Number(data.total_lines || 0);
      $("btn-wiz-provision").disabled = true;
      $("wiz-prov-status").textContent = "Provisioning...";
      $("wiz-prov-status").className = "status-pill status-warn";

      const initialLines = [];
      if (Number(data.dropped_lines || 0) > 0) {
        initialLines.push(`[... ${data.dropped_lines} earlier line(s) truncated ...]`);
      }
      if (Array.isArray(data.logs)) {
        initialLines.push(...data.logs);
      }
      $("wiz-prov-log").textContent = initialLines.join("\n");
      $("wiz-prov-log").scrollTop = $("wiz-prov-log").scrollHeight;
      if (notifyAttach) {
        toast("Reattached to in-progress workspace provisioning job.", "info");
      }
      pollProvisionJob(PROV_POLL_MS);
    } catch (_e) {
      // Non-fatal probe failure
    }
  }

  async function startWizardProvision(extraParams = null) {
    const subMode = extraParams
      ? extraParams.submission_mode || "site"
      : $("wiz-sub-mode").value;
    const payload = extraParams
      ? {
          ...extraParams,
          ssh_key_path: subMode === "pr" ? "" : String(extraParams.ssh_key_path || "").trim(),
        }
      : {
          workspace_dir: $("wiz-workspace").value.trim(),
          github_handle: $("wiz-handle").value.trim(),
          aggressiveness: state.wizardSpeed,
          worker_count: Number($("wiz-workers").value || 4),
          submitter_count: Number($("wiz-submitters").value || 1),
          submission_mode: subMode,
          ssh_key_path: subMode === "pr" ? "" : $("wiz-ssh-path").value.trim(),
          skip_clone: $("wiz-skip-clone").checked,
          skip_cache: $("wiz-skip-cache").checked,
        };

    renderWizardSummary(extraParams ? payload : null);

    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }

    const btn = $("btn-wiz-provision");
    btn.disabled = true;
    $("wiz-prov-status").textContent = "Provisioning...";
    $("wiz-prov-status").className = "status-pill status-warn";
    $("wiz-prov-log").textContent = "";
    state.provCursor = 0;
    state.provJobId = "";
    state.provPollErrors = 0;

    try {
      const { data } = await api("POST", "/api/wizard/provision", payload);
      state.provJobId = data.id || "";
      if (data.workspace_root) {
        state.workspaceRoot = String(data.workspace_root);
      }
      appendProvLogs(data.logs || []);
      state.provCursor = Number(data.total_lines || 0);
      pollProvisionJob(PROV_POLL_MS);
    } catch (err) {
      btn.disabled = false;
      $("wiz-prov-status").textContent = "Error";
      $("wiz-prov-status").className = "status-pill status-err";
      $("wiz-prov-log").textContent = `ERROR: ${err.message}`;
      if (!err.handled) toast(`Provision failed: ${err.message}`, "err");
    }
  }

  function appendProvLogs(lines) {
    if (!lines || !lines.length) return;
    const el = $("wiz-prov-log");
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
        const { data } = await api("GET", `/api/wizard/provision?since=${state.provCursor}`);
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
        if (nextTotal > state.provCursor) {
          state.provCursor = nextTotal;
        }

        if (data.status === "running") {
          pollProvisionJob(PROV_POLL_MS);
          return;
        }

        $("btn-wiz-provision").disabled = false;
        state.provJobId = "";

        if (data.status === "done") {
          const warnings =
            data.result && Array.isArray(data.result.warnings) ? data.result.warnings : [];
          if (warnings.length > 0) {
            $("wiz-prov-status").textContent = "Complete with Warnings";
            $("wiz-prov-status").className = "status-pill status-warn";
            toast(
              `Workspace provisioning completed with ${warnings.length} warning(s) — check log output.`,
              "warn"
            );
          } else {
            $("wiz-prov-status").textContent = "Complete";
            $("wiz-prov-status").className = "status-pill status-ok";
            toast("Workspace provisioning complete!", "ok");
          }
          $("settings-reload-banner").classList.add("hidden");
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
              $("wiz-ssh-path").value = data.result.ssh_key.path;
            }
            $("wiz-ssh-status-badge").textContent = "Key ready on disk";
            $("wiz-ssh-status-badge").className = "badge badge-ok";
            $("wiz-ssh-pub").textContent = autoPubKey;
            $("wiz-ssh-pub-wrap").classList.remove("hidden");
          }
          broadcastSync("provision_done");
          await refreshOverview({ silent: true });
          await loadPrompts(false);
        } else if (data.status === "error") {
          $("wiz-prov-status").textContent = "Failed";
          $("wiz-prov-status").className = "status-pill status-err";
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
        $("btn-wiz-provision").disabled = false;
        $("wiz-prov-status").textContent = "Poll Error";
        $("wiz-prov-status").className = "status-pill status-err";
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
          initialized: Boolean(state.overview.initialized),
        }
      );
      $("btn-wiz-start-daemons").disabled = !state.overview.initialized;
    }
    const wrap = $("wiz-solver-buttons");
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

  // ---------- Settings Tab ----------

  function setSettingsDirty(dirty) {
    state.settingsDirty = Boolean(dirty);
    if (!state.settingsDirty) {
      state.settingsTouchedAgg = false;
    }
    const badge = $("settings-unsaved-badge");
    if (badge) {
      badge.classList.toggle("hidden", !state.settingsDirty);
    }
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

  function populateSettingsForm(data) {
    const c = data.config || {};
    const res = c.resources || {};
    const sub = c.submission || {};
    const disc = c.discovery || {};
    const ov = c.overseer || {};
    const tools = c.tools || {};

    $("set-handle").value = c.github_handle || "";
    $("set-agg").value = c.aggressiveness || "balanced";
    $("set-workers").value = c.worker_count ?? 4;
    $("set-submitters").value = c.submitter_count ?? 1;
    $("set-worker-names").value = (c.worker_names || []).join(", ");

    $("set-res-slots").value = String(res.max_concurrent_compiles ?? "auto");
    $("set-res-threads").value = String(res.lean_threads ?? "auto");
    $("set-res-mem").value = String(res.lean_memory_mb ?? "auto");
    $("set-res-reserve").value = String(res.ram_reserve_gb ?? "auto");
    $("set-res-ct").value = res.compile_timeout_sec ?? 600;
    $("set-res-swt").value = res.slot_wait_timeout_sec ?? 900;
    $("set-res-poll").value = res.poll_interval_sec ?? 2.0;

    $("set-sub-mode").value = sub.mode || "site";
    $("set-sub-sandbox").value = sub.oma_sandbox || "auto";
    $("set-sub-ssh").value = sub.ssh_key_path || "";
    $("set-sub-fmin").value = sub.flush_min_files ?? 5;
    $("set-sub-fidle").value = sub.flush_idle_sec ?? 90;
    $("set-sub-wd").value = sub.send_watchdog_sec ?? 300;

    $("set-disc-int").value = disc.refresh_interval_sec ?? 480;
    $("set-disc-maxd").value = disc.max_depth ?? 2;
    $("set-disc-block").value = disc.block_depth_gte ?? 4;

    $("set-ov-warn").value = ov.claim_warn_minutes ?? 20;
    $("set-ov-stale").value = ov.claim_stale_minutes ?? 60;
    $("set-ov-idle").value = ov.idle_warn_minutes ?? 25;
    $("set-ov-bytes").value = ov.max_proof_bytes ?? 524288;
    $("set-ov-argv").value = JSON.stringify(ov.nudge_command_argv || []);

    $("set-tool-elan").value = tools.elan_home || "";
    $("set-tool-git").value = tools.git_bin || "git";
    $("set-tool-gh").value = tools.gh_bin || "gh";
    $("set-tool-curl").value = tools.curl_bin || "curl";
    $("set-tool-bash").value = tools.bash_bin || "";
    $("set-backend-ro").value = (data.backend_readonly && data.backend_readonly.provider) || "local";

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
      const el = errorEls.find((node) => node.getAttribute("data-err") === k);
      if (el) {
        el.textContent = String(msg);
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

  function numOrRaw(id) {
    const raw = $(id).value.trim();
    return raw === "" ? "" : Number(raw);
  }

  function readSettingsFormPayload() {
    const errors = {};
    let argvParsed = [];
    const argvRaw = $("set-ov-argv").value.trim();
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
    if (Object.keys(errors).length) {
      $("settings-reload-banner").classList.add("hidden");
      showFieldErrors(errors);
      toast("Please fix the highlighted validation errors.", "err");
      return null;
    }
    return {
      config_version: (state.settings && state.settings.config_version) || "",
      github_handle: $("set-handle").value.trim(),
      aggressiveness: $("set-agg").value,
      worker_count: numOrRaw("set-workers"),
      worker_names: $("set-worker-names").value
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
      submitter_count: numOrRaw("set-submitters"),
      resources: {
        max_concurrent_compiles: $("set-res-slots").value.trim(),
        lean_threads: $("set-res-threads").value.trim(),
        lean_memory_mb: $("set-res-mem").value.trim(),
        ram_reserve_gb: $("set-res-reserve").value.trim(),
        compile_timeout_sec: numOrRaw("set-res-ct"),
        slot_wait_timeout_sec: numOrRaw("set-res-swt"),
        poll_interval_sec: numOrRaw("set-res-poll"),
      },
      submission: {
        mode: $("set-sub-mode").value,
        oma_sandbox: $("set-sub-sandbox").value,
        ssh_key_path: $("set-sub-ssh").value.trim(),
        flush_min_files: numOrRaw("set-sub-fmin"),
        flush_idle_sec: numOrRaw("set-sub-fidle"),
        send_watchdog_sec: numOrRaw("set-sub-wd"),
      },
      discovery: {
        refresh_interval_sec: numOrRaw("set-disc-int"),
        max_depth: numOrRaw("set-disc-maxd"),
        block_depth_gte: numOrRaw("set-disc-block"),
      },
      overseer: {
        claim_warn_minutes: numOrRaw("set-ov-warn"),
        claim_stale_minutes: numOrRaw("set-ov-stale"),
        idle_warn_minutes: numOrRaw("set-ov-idle"),
        max_proof_bytes: numOrRaw("set-ov-bytes"),
        nudge_command_argv: argvParsed,
      },
      tools: {
        elan_home: $("set-tool-elan").value.trim(),
        git_bin: $("set-tool-git").value.trim(),
        gh_bin: $("set-tool-gh").value.trim(),
        curl_bin: $("set-tool-curl").value.trim(),
        bash_bin: $("set-tool-bash").value.trim(),
      },
    };
  }

  function renderReloadImpact(impact, savedConfig) {
    const banner = $("settings-reload-banner");
    const textEl = $("settings-reload-text");
    const actEl = $("settings-reload-actions");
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
      notes.push("Restart managed daemons to apply submission/discovery/submitter changes.");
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
        switchTab("wizard");
        setWizardStep(4);
        startWizardProvision({
          workspace_dir: state.workspaceRoot || "",
          github_handle: cfg.github_handle || "",
          aggressiveness: cfg.aggressiveness || "balanced",
          worker_count:
            cfg.worker_count || (Array.isArray(cfg.worker_names) ? cfg.worker_names.length : 4),
          worker_names: Array.isArray(cfg.worker_names) ? cfg.worker_names.slice() : undefined,
          submitter_count: cfg.submitter_count || 1,
          submission_mode: subMode,
          ssh_key_path: subMode === "pr" ? "" : sub.ssh_key_path || "",
          skip_clone: false,
          skip_cache: true,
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
              err.data ? formatDaemonFailure("Daemon restart failed", err.data) : `Daemon restart failed: ${err.message}`,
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
    $("btn-theme-toggle").addEventListener("click", toggleTheme);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Quit GUI Server (keeps background daemons running)
    $("btn-quit-gui").addEventListener("click", async () => {
      if (
        !window.confirm(
          "Stop the local GUI server? Managed background daemons will keep running."
        )
      ) {
        return;
      }
      const btn = $("btn-quit-gui");
      btn.disabled = true;
      try {
        await api("POST", "/api/shutdown", {});
        state.serverStopped = true;
        stopPolling();
        if (state.provTimer) {
          clearTimeout(state.provTimer);
          state.provTimer = null;
        }
        broadcastSync("server_shutdown");
        $("sync-indicator").textContent = "Server stopped";
        showDisconnectBanner(SERVER_STOPPED_MSG);
        toast(SERVER_STOPPED_MSG, "info");
      } catch (err) {
        btn.disabled = false;
        if (!err.handled) toast(`Could not stop GUI server: ${err.message}`, "err");
      }
    });

    // Reconnect retry button
    $("btn-reconnect-retry").addEventListener("click", async () => {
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
        $("btn-quit-gui").disabled = false;
        scheduleNextPoll();
      }
    });

    // Manual refresh across all tabs (updates sync-indicator & topbar on every tab)
    $("btn-refresh-now").addEventListener("click", async () => {
      if (state.sessionExpired) {
        toast(SESSION_EXPIRED_MSG, "warn");
        return;
      }
      state.serverStopped = false;
      state.pollFailureCount = 0;
      const ok = await refreshOverview({ manual: true });
      if (ok) {
        $("btn-quit-gui").disabled = false;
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

    $("btn-goto-wizard").addEventListener("click", () => switchTab("wizard"));
    $("btn-ov-prompts").addEventListener("click", () => switchTab("prompts"));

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
              if (state.settings) $("set-agg").value = speed;
            } else if (!state.settingsTouchedAgg) {
              $("set-agg").value = speed;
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
    $("btn-daemons-toggle").addEventListener("click", async () => {
      const anyRunning = getAnyDaemonRunning(state.overview);
      const btn = $("btn-daemons-toggle");
      btn.disabled = true;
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
            err.data ? formatDaemonFailure(anyRunning ? "Failed to stop daemons" : "Daemon start failed", err.data) : err.message,
            "err"
          );
        }
        await refreshOverview({ silent: true });
      } finally {
        syncDaemonToggleDisabled();
      }
    });

    // Pause / Resume
    const doPauseToggle = async () => {
      const pauseBtn = $("btn-pause-toggle");
      const bannerBtn = $("btn-banner-resume");
      if (pauseBtn.disabled && bannerBtn.disabled) return;
      pauseBtn.disabled = true;
      bannerBtn.disabled = true;
      state.overviewReqSeq += 1;
      const audit = state.overview && state.overview.audit;
      const paused = Boolean(audit && audit.paused);
      const projectWide = Boolean(
        audit &&
          (audit.paused_flag === "PROJECT_PAUSED.flag" ||
            String(audit.paused || "").startsWith("PROJECT_PAUSED.flag"))
      );
      try {
        if (paused) {
          const { ok, data } = await api("POST", "/api/fleet/resume", {
            project_wide: projectWide,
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
        const curAudit = state.overview && state.overview.audit;
        const hasCfg = Boolean(state.overview && state.overview.has_config);
        pauseBtn.disabled = !hasCfg && !(curAudit && curAudit.paused);
        bannerBtn.disabled = false;
      }
    };
    $("btn-pause-toggle").addEventListener("click", doPauseToggle);
    $("btn-banner-resume").addEventListener("click", doPauseToggle);

    // Overview Overseer actions
    $("btn-run-spot-check").addEventListener("click", runSpotCheck);
    $("btn-run-race-check").addEventListener("click", runRaceCheck);
    $("btn-open-nudge").addEventListener("click", () => openNudgeModal(""));
    $("btn-copy-overseer-quick").addEventListener("click", () => copyPromptByKey("overseer"));

    $("btn-prune-scratch").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/overseer/prune-scratch", {
          older_than_hours: 24,
        });
        toast(
          `Pruned ${data.files} scratch file(s), reclaimed ${data.reclaimed_mb} MiB.`,
          "ok"
        );
        refreshOverview({ silent: true });
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      }
    });
    $("btn-prune-artifacts").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/overseer/prune-artifacts", {
          older_than_hours: 48,
        });
        toast(
          `Pruned ${data.files} staged artifact(s), reclaimed ${data.reclaimed_mb} MiB.`,
          "ok"
        );
        refreshOverview({ silent: true });
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      }
    });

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
      if (target.closest(".js-close-audit-box")) {
        $("ov-action-output").classList.add("hidden");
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
      const wpBtn = target.closest(".js-copy-worker-prompt");
      if (wpBtn) {
        copyPromptByKey(wpBtn.getAttribute("data-worker"));
        return;
      }
      const nwBtn = target.closest(".js-nudge-worker");
      if (nwBtn) {
        openNudgeModal(nwBtn.getAttribute("data-worker"));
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
      const pCard = target.closest(".profile-card");
      if (pCard) {
        state.wizardSpeed = pCard.getAttribute("data-wmode") || "balanced";
        state.wizardTouched.add("speed");
        state.wizardTouched.add("workers");
        state.wizardTouched.add("submitters");
        document.querySelectorAll(".profile-card").forEach((c) => {
          c.classList.toggle("selected", c === pCard);
        });
        $("wiz-workers").value = pCard.getAttribute("data-recw") || "4";
        $("wiz-submitters").value = pCard.getAttribute("data-recs") || "1";
        updateWizardLeaseNote();
        if (state.wizardStep === 4) renderWizardSummary();
      }
    });

    // Workspace switcher modal
    $("btn-switch-workspace").addEventListener("click", () => {
      $("ws-switch-path").value =
        state.workspaceRoot || (state.overview && state.overview.workspace_root) || "";
      $("ws-switch-create").checked = false;
      openModal("modal-workspace", $("ws-switch-path"));
    });
    $("form-workspace").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const { data } = await api("POST", "/api/workspace/switch", {
          workspace_dir: $("ws-switch-path").value.trim(),
          create_dir: $("ws-switch-create").checked,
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

    // Nudge form
    $("form-nudge").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("POST", "/api/overseer/nudge", {
          worker: $("nudge-worker").value,
          severity: $("nudge-severity").value,
          message: $("nudge-message").value.trim(),
        });
        closeModal("modal-nudge");
        toast(`Nudge queued for solver-${$("nudge-worker").value}.`, "ok");
        refreshOverview({ silent: true });
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      }
    });

    $("btn-log-refresh").addEventListener("click", refreshLogModal);

    // Prompts tab buttons
    $("btn-regen-prompts").addEventListener("click", () => loadPrompts(true));
    $("btn-copy-overseer").addEventListener("click", () => copyPromptByKey("overseer"));
    $("btn-toggle-overseer-preview").addEventListener("click", () => {
      const pre = $("overseer-prompt-preview");
      const isNowHidden = pre.classList.toggle("hidden");
      $("btn-toggle-overseer-preview").textContent = isNowHidden ? "Preview" : "Hide";
    });

    // Wizard stepper & navigation
    document.querySelectorAll("#wiz-stepper .step-btn").forEach((btn) => {
      btn.addEventListener("click", () => setWizardStep(Number(btn.dataset.step)));
    });
    $("btn-wiz-prev").addEventListener("click", () => setWizardStep(state.wizardStep - 1));
    $("btn-wiz-next").addEventListener("click", () => {
      if (state.wizardStep === 1 && state.doctor && state.doctor.prerequisites_ok === false) {
        toast(
          "One or more host prerequisites failed in Step 1 — review errors above before provisioning.",
          "warn"
        );
      }
      if (state.wizardStep === 5) switchTab("overview");
      else setWizardStep(state.wizardStep + 1);
    });

    $("btn-wiz-apply-ws").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/workspace/switch", {
          workspace_dir: $("wiz-workspace").value.trim(),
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
    $("btn-wiz-recheck").addEventListener("click", loadWizardData);

    // Wizard touched-field listeners & live Step 4 summary sync
    $("wiz-workspace").addEventListener("input", () => {
      state.wizardTouched.add("workspace");
      if (state.wizardStep === 4) renderWizardSummary();
    });
    $("wiz-handle").addEventListener("input", () => {
      state.wizardTouched.add("handle");
      if (state.wizardStep === 4) renderWizardSummary();
    });
    $("wiz-sub-mode").addEventListener("change", () => {
      state.wizardTouched.add("sub_mode");
      $("wiz-ssh-box").classList.toggle("hidden", $("wiz-sub-mode").value !== "site");
      if (state.wizardStep === 4) renderWizardSummary();
    });
    $("wiz-ssh-path").addEventListener("input", () => {
      state.wizardTouched.add("ssh_path");
      const docSsh = state.doctor && state.doctor.ssh_key_info;
      const curPath = $("wiz-ssh-path").value.trim();
      const matchesDocReady = Boolean(docSsh && docSsh.ok && docSsh.path === curPath);
      state.wizardSshReady = matchesDocReady;
      $("wiz-ssh-status-badge").textContent = matchesDocReady
        ? "Key ready on disk"
        : "Not verified yet";
      $("wiz-ssh-status-badge").className = matchesDocReady
        ? "badge badge-ok"
        : "badge badge-warn";
      if (state.wizardStep === 4) renderWizardSummary();
    });
    $("wiz-workers").addEventListener("input", () => {
      state.wizardTouched.add("workers");
      updateWizardLeaseNote();
      if (state.wizardStep === 4) renderWizardSummary();
    });
    $("wiz-submitters").addEventListener("input", () => {
      state.wizardTouched.add("submitters");
      if (state.wizardStep === 4) renderWizardSummary();
    });

    $("btn-wiz-gen-ssh").addEventListener("click", async () => {
      const btn = $("btn-wiz-gen-ssh");
      btn.disabled = true;
      try {
        const { ok, data } = await api("POST", "/api/wizard/ssh-key", {
          handle: $("wiz-handle").value.trim(),
          key_path: $("wiz-ssh-path").value.trim(),
        });
        if (!ok || !data || !data.ok) {
          toast((data && data.error) || "Could not generate SSH key.", "err");
          return;
        }
        $("wiz-ssh-path").value = data.path;
        state.wizardTouched.add("ssh_path");
        state.wizardSshReady = true;
        $("wiz-ssh-status-badge").textContent = "Key ready on disk";
        $("wiz-ssh-status-badge").className = "badge badge-ok";
        if (data.public_key) {
          $("wiz-ssh-pub").textContent = data.public_key;
          $("wiz-ssh-pub-wrap").classList.remove("hidden");
        }
        if (state.wizardStep === 4) renderWizardSummary();
        toast(
          data.created ? "Generated new Ed25519 SSH key." : "Loaded existing SSH key.",
          "ok"
        );
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });
    $("btn-wiz-copy-pub").addEventListener("click", () => {
      copyText($("wiz-ssh-pub").textContent.trim(), "SSH public key");
    });
    $("btn-wiz-provision").addEventListener("click", () => startWizardProvision(null));
    $("btn-wiz-start-daemons").addEventListener("click", async () => {
      const btn = $("btn-wiz-start-daemons");
      btn.disabled = true;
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
        btn.disabled = !(state.overview && state.overview.initialized);
      }
    });
    $("btn-wiz-final-doctor").addEventListener("click", async () => {
      const btn = $("btn-wiz-final-doctor");
      const wsEpoch = state.workspaceEpoch;
      btn.disabled = true;
      try {
        const { data } = await api("GET", "/api/doctor");
        if (wsEpoch !== state.workspaceEpoch) return;
        state.doctor = data;
        renderGlobalBanners(data);
        renderWizardDoctor(data);
        $("wiz-final-doctor-summary").textContent =
          `Doctor result: ${data.errors} error(s), ${data.warnings} warning(s).`;
        const badChecks = (data.checks || []).filter((c) => c.status !== "ok");
        const detailsEl = $("wiz-final-doctor-details");
        if (badChecks.length) {
          detailsEl.classList.remove("hidden");
          detailsEl.innerHTML = badChecks.map((c) => renderCheckRow(c, false)).join("");
        } else {
          detailsEl.classList.add("hidden");
          detailsEl.innerHTML = "";
        }
        toast(
          `Doctor finished: ${data.errors} error(s), ${data.warnings} warning(s).`,
          data.errors === 0 ? "ok" : "warn"
        );
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });
    $("btn-wiz-copy-path").addEventListener("click", () => {
      copyText($("wiz-path-snippet").textContent.trim(), "PATH command");
    });
    $("btn-wiz-copy-overseer").addEventListener("click", () => copyPromptByKey("overseer"));
    $("btn-wiz-goto-prompts").addEventListener("click", () => switchTab("prompts"));

    // Settings form
    const markSettingsDirty = (ev) => {
      setSettingsDirty(true);
      if (ev.target && ev.target.id === "set-agg") {
        state.settingsTouchedAgg = true;
      }
    };
    $("settings-form").addEventListener("input", markSettingsDirty);
    $("settings-form").addEventListener("change", markSettingsDirty);

    $("btn-settings-banner-dismiss").addEventListener("click", () => {
      $("settings-reload-banner").classList.add("hidden");
    });

    $("btn-settings-reset").addEventListener("click", () => {
      $("settings-reload-banner").classList.add("hidden");
      if (state.settings) {
        populateSettingsForm(state.settings);
        setSettingsDirty(false);
        toast("Reverted unsaved settings changes.", "info");
      }
    });

    $("settings-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const payload = readSettingsFormPayload();
      if (!payload) return;
      const btn = $("btn-settings-save");
      btn.disabled = true;
      try {
        const { ok, data } = await api("POST", "/api/settings", payload);
        if (!ok || !data || !data.ok) {
          $("settings-reload-banner").classList.add("hidden");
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
        $("settings-reload-banner").classList.add("hidden");
        if (!err.handled) toast(`Save failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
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
      $("sync-indicator").textContent = "Disconnected";
      showDisconnectBanner(
        "Could not reach the local GUI server (background daemons continue running). Retrying automatically..."
      );
      if (!err.handled) toast(`Bootstrap failed: ${err.message}`, "err");
    }

    scheduleNextPoll();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
