(() => {
  "use strict";

  const POLL_BACKOFF_MS = [5000, 10000, 20000, 30000];
  const PROV_POLL_MS = 650;
  const PROV_MAX_POLL_RETRIES = 5;
  const SESSION_TOKEN_KEY = "lts_api_token";
  const OVERVIEW_CACHE_KEY = "lts_overview_cache_v1";
  const VIEWED_INBOX_KEY = "lts_viewed_inbox_ids";
  const REDACTED_SENTINEL = "[REDACTED]";
  const SYNC_CHANNEL_NAME = "lts-fleet-sync-" + window.location.port;
  const TAB_ID = `${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}`;
  const DEFAULT_PROV_LOG_PLACEHOLDER =
    'Click "Set Up Workspace" to write fleet.config.json, clone pinned repositories, create isolated solver folders, and generate ready prompts.';
  const DEFAULT_FINAL_DOC_SUMMARY =
    "Run a full diagnostic check anytime to confirm zero local errors.";
  const SESSION_EXPIRED_MSG =
    "Session expired — reopen the Local URL printed by lts-fleet ui (or relaunch the app).";
  const SERVER_STOPPED_MSG =
    "LeftToSolve Fleet stopped — all solvers and background services have exited.";

  const VALID_HARNESSES = [
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
    "generic-mcp",
  ];
  const CLI_DISPATCH_HARNESSES = new Set([
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
  ]);
  const EFFORT_UNSUPPORTED_HARNESSES = new Set([
    "gemini-cli",
    "grok-build",
  ]);
  const HARNESS_DISPLAY_NAMES = {
    antigravity: "Antigravity (agy)",
    "claude-code": "Claude Code",
    codex: "Codex",
    "gemini-cli": "Gemini CLI",
    "grok-build": "Grok Build",
    "generic-mcp": "Any AI App (MCP)",
  };
  const SPEED_FLAVORS = {
    quiet: {
      title: "Quiet",
      flavor: "Passive Background",
      desc: "Keeps ≥35% RAM & ≥65% CPU free so your desktop stays completely snappy.",
    },
    balanced: {
      title: "Balanced",
      flavor: "Daily Driver",
      desc: "High solve throughput while keeping everyday desktop apps responsive.",
    },
    max: {
      title: "Max",
      flavor: "Dedicated Machine",
      desc: "Saturates CPU cores and RAM while still preventing OOM freezes.",
    },
  };

  const TIER_LABELS = {
    any: "Balanced mix",
    roots_and_leaves: "Fast roots & leaves",
    deep_and_rescue: "Deep trees & rescues",
    rescue_only: "Rescues only",
  };
  const QUOTA_LABELS = {
    cooldown_and_shift: "Cooldown & shift targets",
    pause_pool: "Pause this pool",
  };

  function tierLabel(t) {
    return TIER_LABELS[String(t || "any")] || String(t || "any");
  }

  function formatPlatformLabel(raw) {
    const s = String(raw || "").toLowerCase();
    if (s.startsWith("win")) return "Windows";
    if (s === "darwin") return "macOS";
    if (s.startsWith("linux")) return "Linux";
    return String(raw || "Host");
  }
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
  const VALID_POOL_EFFORTS = [
    "default",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
    "ultra",
    "persistent",
  ];
  const POOL_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
  function getValidPoolEfforts() {
    const serverEfforts = state.settings && Array.isArray(state.settings.valid_pool_efforts)
      ? state.settings.valid_pool_efforts.filter((e) => typeof e === "string" && e.trim())
      : [];
    return serverEfforts.length ? serverEfforts : VALID_POOL_EFFORTS;
  }
  function getPoolBounds(field, fallbackMin, fallbackMax) {
    const spec =
      state.settings &&
      state.settings.validation_bounds &&
      state.settings.validation_bounds.pools &&
      state.settings.validation_bounds.pools[field];
    const min = spec && Number.isFinite(Number(spec.min)) ? Number(spec.min) : fallbackMin;
    const max = spec && Number.isFinite(Number(spec.max)) ? Number(spec.max) : fallbackMax;
    return { min, max };
  }
  function effectiveFallbackLocal(be) {
    if (!be || typeof be !== "object") return true;
    const opts = be.options && typeof be.options === "object" && !Array.isArray(be.options) ? be.options : null;
    if (opts && typeof opts.fallback_local === "boolean") {
      return opts.fallback_local;
    }
    if (typeof be.fallback_local === "boolean") {
      return be.fallback_local;
    }
    return true;
  }
  function isBackendRemoteOnly(be) {
    if (!be || typeof be !== "object") return false;
    const prov = String(be.provider || "local").trim().toLowerCase();
    if (!prov || prov === "local") return false;
    if (effectiveFallbackLocal(be)) return false;
    if (prov === "hybrid") {
      const nodes = be.nodes;
      if (!Array.isArray(nodes)) return false;
      if (nodes.length === 0) return true;
      for (const n of nodes) {
        if (!n || typeof n !== "object") continue;
        const tr = n.transport;
        if (tr === null || tr === undefined || (typeof tr === "string" && !tr.trim())) {
          return false;
        }
        if (typeof tr === "string" && tr.trim().toLowerCase() === "local") {
          return false;
        }
      }
      return true;
    }
    return true;
  }
  const EFFORT_LABELS = {
    default: "App default",
    low: "Low",
    medium: "Medium",
    high: "High",
    xhigh: "Extra High (xhigh)",
    max: "Max",
    ultra: "Ultra",
    persistent: "Persistent",
  };
  function effortLabel(val) {
    const k = String(val || "default").trim().toLowerCase();
    return EFFORT_LABELS[k] || k;
  }
  function fmtNumber(val) {
    const n = Number(val);
    if (!Number.isFinite(n)) return "--";
    return n.toLocaleString("en-US");
  }
  function formatModelEffortSummary(model, effort) {
    const m = model && String(model).trim().toLowerCase() !== "default" ? String(model).trim() : "";
    const e = effort && String(effort).trim().toLowerCase() !== "default" ? String(effort).trim().toLowerCase() : "";
    if (m && e) return `${m} (${e})`;
    if (m) return m;
    if (e) return `effort: ${e}`;
    return "";
  }
  function resolveDisplayModel(harness, rawModel) {
    const m = String(rawModel || "").trim();
    if (m && m.toLowerCase() !== "default") return m;
    const cat = getHarnessModelCatalog(harness);
    return String(cat.default_model || "").trim() || "default";
  }

  let authToken = "";
  let pendingBootstrapNonce = "";
  let bootstrapInFlight = false;
  let pollActiveCount = 0;
  let lastTabPromptsPromise = null;
  let hideHelpPopoverFn = () => {};
  let isHelpPopoverOpenFn = () => false;
  const railRenderSigs = { overseer: "", solver: "" };
  const prevCounters = new Map();

  function bumpOnIncrease(elOrId, key, rawVal) {
    const el = typeof elOrId === "string" ? $(elOrId) : elOrId;
    const val = Number(rawVal);
    if (!Number.isFinite(val)) return;
    const prev = prevCounters.has(key) ? prevCounters.get(key) : null;
    prevCounters.set(key, val);
    if (!el || prev === null || val <= prev) return;
    if (el.classList && typeof el.classList.remove === "function") {
      el.classList.remove("metric-bump");
      void el.offsetWidth;
      el.classList.add("metric-bump");
    }
  }
  let syncChannel = null;
  const seenSyncEvents = new Set();

  function hideHelpPopover() {
    hideHelpPopoverFn();
  }

  const state = {
    activeTab: "overview",
    bootstrapped: false,
    bootInitialized: null,
    trayActive: false,
    wizardStep: 1,
    workspaceRoot: "",
    platform: "",
    portableBinDir: "",
    overview: null,
    doctor: null,
    harnesses: [],
    harnessModels: {},
    prompts: null,
    settings: null,
    settingsPools: [],
    settingsDirty: false,
    fleetModalPools: [],
    fleetModalErrors: {},
    fleetModalSaving: false,
    fleetModalBaseSettings: null,
    cargo: {
      step: 1,
      loading: false,
      scan: null,
      items: [],
      title: "",
      notes: "",
      prepared: null,
      reviewMode: "issue",
      uploading: false,
      uploadResult: null,
      error: "",
      targetRepo: "ordinarybob/lefttosolve-fleet-pack",
    },
    cargoPack: {
      status: null,
      check: null,
      settings: null,
      pendingSettings: {},
      loading: false,
      syncing: false,
      error: "",
    },
    armada: {
      active: false,
      topology: null,
      findings: [],
      waves: [],
      loading: false,
      error: "",
      lastEnroll: "",
    },
    settingsEditSeq: 0,
    settingsTouchedAgg: false,
    settingsTouchedBackendNodes: false,
    settingsRedactedNodeIds: new Set(),
    wizardSpeed: "balanced",
    wizardTouched: new Set(),
    wizardVisitedSteps: new Set([1]),
    wizardSshReady: false,
    wizardCompileMode: "local",
    wizardElanHome: "",
    wizardSavedElanHome: "",
    wizardProvisionDone: false,
    wizardOverseerCopied: false,
    wizardCopiedSolvers: new Set(),
    wizardRemoteNodes: [],
    wizardRemoteTestedOk: false,
    wizardRemoteTestMsg: "",
    wizardStartingOverseer: false,
    overseerFeedSort: (() => {
      try {
        return window.localStorage.getItem("lts_overseer_feed_sort") || "harness";
      } catch (_e) {
        return "harness";
      }
    })(),
    solverFeedSort: (() => {
      try {
        return window.localStorage.getItem("lts_solver_feed_sort") || "harness";
      } catch (_e) {
        return "harness";
      }
    })(),
    openFeedItems: new Set(),
    closedFeedGroups: new Set(),
    solversAutoCollapseCooldown: true,
    solverCollapsedHarnesses: new Set(),
    solverAutoCollapsedHarnesses: new Set(),
    solverHarnessPrevCooling: new Map(),
    solverManualOverrides: new Set(),
    criticDetailsOpen: false,
    criticStripSig: "",
    overviewHarnessView: (() => {
      try {
        const raw = window.localStorage.getItem("lts_overview_harness_view");
        const v = String(raw || "all").trim().toLowerCase();
        return /^(?:all|[a-z0-9][a-z0-9_-]{0,40})$/.test(v) ? v : "all";
      } catch (_e) {
        return "all";
      }
    })(),
    feedViewMode: new Map(),
    feedTranscripts: new Map(),
    feedPinnedBottom: new Map(),
    openTxToolKeys: new Set(),
    railLeftW: (() => {
      try {
        const raw = window.localStorage.getItem("lts_rail_left_w");
        if (!raw) return null;
        const v = Number(raw);
        return Number.isFinite(v) && v >= 240 ? Math.round(v) : null;
      } catch (_e) {
        return null;
      }
    })(),
    railRightW: (() => {
      try {
        const raw = window.localStorage.getItem("lts_rail_right_w");
        if (!raw) return null;
        const v = Number(raw);
        return Number.isFinite(v) && v >= 240 ? Math.round(v) : null;
      } catch (_e) {
        return null;
      }
    })(),
    railLeftGap: (() => {
      try {
        const v = Number(window.localStorage.getItem("lts_rail_left_gap"));
        return Number.isFinite(v) && v >= 0 ? Math.round(v) : 0;
      } catch (_e) {
        return 0;
      }
    })(),
    railRightGap: (() => {
      try {
        const v = Number(window.localStorage.getItem("lts_rail_right_gap"));
        return Number.isFinite(v) && v >= 0 ? Math.round(v) : 0;
      } catch (_e) {
        return 0;
      }
    })(),
    railLeftH: (() => {
      try {
        const raw = window.localStorage.getItem("lts_rail_left_h");
        if (!raw) return null;
        const v = Number(raw);
        return Number.isFinite(v) && v >= 220 ? Math.round(v) : null;
      } catch (_e) {
        return null;
      }
    })(),
    railRightH: (() => {
      try {
        const raw = window.localStorage.getItem("lts_rail_right_h");
        if (!raw) return null;
        const v = Number(raw);
        return Number.isFinite(v) && v >= 220 ? Math.round(v) : null;
      } catch (_e) {
        return null;
      }
    })(),
    overviewLayout: (() => {
      try {
        const raw = window.localStorage.getItem("lts_overview_layout");
        if (!raw) return {};
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
      } catch (_e) {
        return {};
      }
    })(),
    savedOverviewLayout: (() => {
      try {
        const raw = window.localStorage.getItem("lts_saved_overview_layout");
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
      } catch (_e) {
        return null;
      }
    })(),
    _draggingHarnessGroup: null,
    _draggingOverviewWindow: null,
    _pendingFeedRenderAfterDrag: false,
    _renderingFeeds: false,
    wizardRemoteTestDetail: null,
    wizardPreservedBackend: null,
    wizardSavingStep1: false,
    wizardGhVerify: null,
    wizardGhVerifyLoading: false,
    wizardGhVerifyTimer: null,
    wizardGhVerifyReqSeq: 0,
    wizardBackendTestReqSeq: 0,
    cliOnPath: false,
    provTimer: null,
    provLogOffset: 0,
    provJobId: "",
    provTargetWorkspace: "",
    provPollErrors: 0,
    provPollSeq: 0,
    provCheckReqSeq: 0,
    provAttemptSeq: 0,
    provCancelPending: false,
    pollTimer: null,
    pollInFlight: false,
    pollFailureCount: 0,
    disconnected: false,
    sessionExpired: false,
    serverStopped: false,
    poolActionInFlight: new Set(),
    overseerActionInFlight: new Set(),
    currentLogDaemon: "",
    currentLogMode: "session",
    currentLogFeedId: "",
    currentInboxWorker: "",
    viewedInboxIds: new Set(),
    viewedInboxWorkerCounts: {},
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
    settingsSaveSeq: 0,
    inboxReqSeq: 0,
    cargoReqSeq: 0,
    cargoPackReqSeq: 0,
    armadaReqSeq: 0,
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

  function cloneJson(val) {
    if (val === null || val === undefined || typeof val !== "object") return val;
    try {
      return JSON.parse(JSON.stringify(val));
    } catch (_e) {
      return Array.isArray(val) ? val.slice() : { ...val };
    }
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
    while (stack.children.length >= 2) {
      stack.firstElementChild.remove();
    }
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    el.addEventListener("click", () => el.remove());
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3400);
  }

  function showDisconnectBanner(msg, opts = {}) {
    const banner = $("disconnect-banner");
    const titleText = opts.title || "GUI Server Disconnected";
    const titleEl = $("disconnect-banner-title") || (banner ? banner.querySelector("strong") : null);
    if (titleEl) titleEl.textContent = titleText;
    setText("disconnect-banner-text", msg);
    const showRetry = opts.showRetry !== undefined ? Boolean(opts.showRetry) : true;
    toggleHidden("btn-reconnect-retry", !showRetry);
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

  function clearPendingTimers() {
    stopPolling();
    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }
    if (state.wizardGhVerifyTimer) {
      clearTimeout(state.wizardGhVerifyTimer);
      state.wizardGhVerifyTimer = null;
    }
    if (uiPrefsRetryTimer) {
      clearTimeout(uiPrefsRetryTimer);
      uiPrefsRetryTimer = null;
    }
  }

  function clearBootPending() {
    if (document.body && document.body.classList) {
      document.body.classList.remove("ov-boot-pending");
    }
    toggleHidden("ov-boot-loader", true);
  }

  function saveOverviewCache(data) {
    if (!data || typeof data !== "object") return;
    try {
      const raw = JSON.stringify({ ts: Date.now(), data });
      if (raw.length <= 300000) {
        safeStorageSet(window.sessionStorage, OVERVIEW_CACHE_KEY, raw);
      }
    } catch (_e) {
      // ignore storage quota or serialization errors
    }
  }

  function tryHydrateCachedOverview(expectedWorkspace = "") {
    try {
      const raw = safeStorageGet(window.sessionStorage, OVERVIEW_CACHE_KEY);
      if (!raw) return false;
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.data || typeof parsed.data !== "object") return false;
      if (Date.now() - Number(parsed.ts || 0) > 10 * 60 * 1000) return false;
      const cachedWs = String(parsed.data.workspace_root || "").trim();
      const wantWs = String(expectedWorkspace || "").trim();
      if (wantWs && (!cachedWs || cachedWs.toLowerCase() !== wantWs.toLowerCase())) {
        return false;
      }
      if (cachedWs && !state.workspaceRoot) {
        state.workspaceRoot = cachedWs;
      }
      state.overview = parsed.data;
      renderOverview(parsed.data, { fromCache: true });
      setText("sync-indicator", "Syncing...");
      return true;
    } catch (_e) {
      return false;
    }
  }

  function handleSessionExpired() {
    const wasExpired = state.sessionExpired;
    authToken = "";
    safeStorageRemove(window.sessionStorage, SESSION_TOKEN_KEY);
    safeStorageRemove(window.sessionStorage, OVERVIEW_CACHE_KEY);
    state.sessionExpired = true;
    state.disconnected = true;
    clearBootPending();
    clearPendingTimers();
    hideHelpPopover();
    setText("sync-indicator", "Session Expired");
    showDisconnectBanner(SESSION_EXPIRED_MSG, {
      title: "Session Expired",
      showRetry: false,
    });
    if (!wasExpired) {
      toast(SESSION_EXPIRED_MSG, "err");
    }
  }

  function stripBootstrapHash() {
    const hash = window.location.hash || "";
    if (!hash) return;
    const trimmed = hash.startsWith("#") ? hash.slice(1) : hash;
    const remaining = trimmed
      .split("&")
      .filter((part) => part && !part.startsWith("bootstrap="));
    const nextUrl =
      window.location.pathname +
      (window.location.search || "") +
      (remaining.length ? `#${remaining.join("&")}` : "");
    try {
      window.history.replaceState(null, "", nextUrl);
    } catch (_e) {
      // Ignore restricted history API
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
      return decodeURIComponent(rawNonce).trim();
    } catch (_e) {
      return rawNonce.trim();
    }
  }

  async function exchangeBootstrapToken(nonce) {
    if (!nonce) {
      handleSessionExpired();
      return false;
    }
    try {
      const { ok, data } = await api("POST", "/api/auth/exchange", {
        bootstrap_token: nonce,
      });
      if (ok && data && data.token) {
        stripBootstrapHash();
        pendingBootstrapNonce = "";
        authToken = String(data.token);
        state.sessionExpired = false;
        state.disconnected = false;
        safeStorageSet(window.sessionStorage, SESSION_TOKEN_KEY, authToken);
        return true;
      }
      stripBootstrapHash();
      pendingBootstrapNonce = "";
      handleSessionExpired();
      return false;
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        stripBootstrapHash();
        pendingBootstrapNonce = "";
        handleSessionExpired();
        return false;
      }
      state.disconnected = true;
      setText("sync-indicator", "Disconnected");
      showDisconnectBanner(
        "Could not exchange session bootstrap token with the local GUI server. Click Retry to try again.",
        { title: "GUI Server Disconnected", showRetry: true }
      );
      toast(`Session exchange failed: ${err.message}`, "err");
      return false;
    }
  }

  const WORKSPACE_EXEMPT_POST_ROUTES = new Set([
    "/api/auth/exchange",
    "/api/workspace/switch",
    "/api/wizard/provision",
    "/api/wizard/provision/cancel",
    "/api/dev/client-error",
    "/api/shutdown",
  ]);

  const WORKSPACE_SCOPED_GET_ROUTES = new Set([
    "/api/cargo/scan",
    "/api/cargo-pack/status",
    "/api/cargo-pack/check",
    "/api/armada/topology",
    "/api/armada/findings",
    "/api/armada/waves",
  ]);

  const AUTH_EXEMPT_ROUTES = new Set([
    "/api/auth/exchange",
    "/api/health",
  ]);

  async function api(method, path, body = null, fetchOpts = {}) {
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
    const sendWorkspaceHeader =
      state.workspaceRoot &&
      ((upperMethod === "POST" && !WORKSPACE_EXEMPT_POST_ROUTES.has(routePath)) ||
        (upperMethod === "GET" && WORKSPACE_SCOPED_GET_ROUTES.has(routePath)));
    if (sendWorkspaceHeader) {
      headers["X-LTS-Workspace"] = encodeURIComponent(state.workspaceRoot);
    }

    const opts = {
      method: upperMethod,
      headers,
      credentials: "same-origin",
    };
    if (fetchOpts && fetchOpts.keepalive) {
      opts.keepalive = true;
    }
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
        if (state.settingsDirty) {
          const conflictMsg =
            data.error ||
            "Configuration changed elsewhere — your unsaved edits were kept. Reload from disk before saving.";
          toast(conflictMsg, "warn");
          showSettingsConflictBanner(conflictMsg);
        } else {
          toast(
            data.error || "Configuration changed elsewhere — reloading latest settings.",
            "warn"
          );
        }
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
    await refreshOverview({ silent: true, force: true });
    if (kind === "workspace") {
      if (state.activeTab === "wizard") await loadWizardData();
      else if (state.activeTab === "prompts") await loadPrompts(false);
      else if (state.activeTab === "settings") await loadSettings(true);
      else if (state.activeTab === "armada") await refreshArmadaTab();
      await checkActiveProvisionJob();
    } else if (kind === "config") {
      state.doctor = null;
      if (!state.settingsDirty) {
        await loadSettings(true, { respectEditSeq: true });
      } else {
        showSettingsConflictBanner(
          "Configuration changed elsewhere — your unsaved edits were kept. Reload from disk before saving."
        );
      }
      if (state.activeTab === "wizard") {
        await loadWizardData();
      }
    }
  }

  async function copyText(text, label) {
    if (!text) {
      toast(`No content available to copy for ${label}.`, "warn");
      return false;
    }
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        toast(`Copied ${label} to clipboard.`, "ok");
        return true;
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
      return true;
    }
    toast("Clipboard copy blocked by browser.", "warn");
    return false;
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
    const raw = String(iso).trim();
    if (!raw) return "";
    if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(raw)) {
      let normalized = raw.replace(" ", "T").replace(/(\.\d{3})\d+/, "$1");
      if (!/(?:[Zz]|[+-]\d{2}:?\d{2})$/.test(normalized)) {
        normalized += "Z";
      }
      const dt = new Date(normalized);
      if (!Number.isNaN(dt.getTime())) {
        try {
          return dt.toLocaleTimeString([], {
            hour: "numeric",
            minute: "2-digit",
            second: "2-digit",
          });
        } catch (_err) {
          const hh = String(dt.getHours()).padStart(2, "0");
          const mm = String(dt.getMinutes()).padStart(2, "0");
          const ss = String(dt.getSeconds()).padStart(2, "0");
          return `${hh}:${mm}:${ss}`;
        }
      }
    }
    const idx = raw.indexOf("T");
    if (idx === -1) return raw;
    return raw.slice(idx + 1, idx + 9);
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

  function collectDaemonEntries(data) {
    if (!data || typeof data !== "object") return [];
    const lists = [];
    if (Array.isArray(data.daemons)) lists.push(...data.daemons);
    if (data.down && Array.isArray(data.down.daemons)) lists.push(...data.down.daemons);
    if (data.up && Array.isArray(data.up.daemons)) lists.push(...data.up.daemons);
    return lists.filter((x) => x && typeof x === "object");
  }

  function extractExternalRunningDaemons(data) {
    return collectDaemonEntries(data).filter((x) => {
      const act = String(x.status || x.action || "").toLowerCase();
      return act === "external_running" || (Boolean(x.external) && x.ok === false);
    });
  }

  function hasHardDaemonFailure(data) {
    return collectDaemonEntries(data).some((x) => {
      const act = String(x.action || x.status || "").toLowerCase();
      if (act === "external_running" || (Boolean(x.external) && x.ok === false)) return false;
      return (
        act.includes("fail") ||
        Boolean(x.error) ||
        (x.returncode != null && Number(x.returncode) !== 0)
      );
    });
  }

  function formatDaemonFailure(prefix, data) {
    if (!data || typeof data !== "object") return `${prefix} — check service logs.`;
    const lists = collectDaemonEntries(data);
    const externalRunning = extractExternalRunningDaemons(data).map((x) => {
      const pidLabel = x.pid != null ? ` (PID ${x.pid})` : "";
      return `${x.name || "service"}${pidLabel}`;
    });
    const failed = lists
      .filter((x) => {
        const act = String(x.action || x.status || "").toLowerCase();
        if (act === "external_running" || (Boolean(x.external) && x.ok === false)) return false;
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
        let detail = "";
        if (Array.isArray(x.log_tail)) {
          const useful = x.log_tail
            .map((ln) => String(ln || "").trim())
            .filter((ln) => ln && !ln.startsWith("=== lts-fleet"));
          if (useful.length) {
            const last = useful[useful.length - 1].slice(0, 120);
            if (!String(reason).includes(last)) detail = last;
          }
        }
        return `${x.name || "service"} (${detail ? `${reason}: ${detail}` : reason})`;
      });
    const messages = [];
    if (externalRunning.length) {
      messages.push(
        `Foreground daemon(s) still running externally — stop them in their terminal: ${externalRunning.join(", ")}`
      );
    }
    if (failed.length) {
      messages.push(`${prefix}: ${failed.join(", ")}.`);
    }
    if (messages.length) return messages.join(" ");
    if (data.error) return `${prefix}: ${data.error}`;
    return `${prefix} — check service logs.`;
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

  function getAutoLaunchPoolsFromOverview(ov) {
    const pools = ov && Array.isArray(ov.pools) ? ov.pools : [];
    return pools.filter((p) => {
      if (!p || typeof p !== "object") return false;
      const h = String(p.harness || "").trim().toLowerCase();
      return CLI_DISPATCH_HARNESSES.has(h) && p.binary_available !== false;
    });
  }

  function getRunningCliWorkerCount(ov) {
    const pools = ov && Array.isArray(ov.pools) ? ov.pools : [];
    return pools.reduce((sum, p) => sum + Number((p && p.running_count) || 0), 0);
  }

  function getTotalAutoLaunchWorkers(ov) {
    return getAutoLaunchPoolsFromOverview(ov).reduce((sum, p) => sum + countPoolWorkers(p), 0);
  }

  function getCliOverseerCounts(ov) {
    const rtList =
      ov && ov.overseers_runtime && Array.isArray(ov.overseers_runtime.overseers)
        ? ov.overseers_runtime.overseers
        : ov && ov.feeds && Array.isArray(ov.feeds.overseers)
          ? ov.feeds.overseers
          : [];
    const cli = rtList.filter(
      (o) =>
        o &&
        (o.mode === "cli_dispatch" || Boolean(o.stray)) &&
        (o.binary_available !== false || Boolean(o.running))
    );
    const running = cli.filter((o) => Boolean(o.running)).length;
    return { expected: cli.length, running };
  }

  function formatOverseerFailures(ovData, fallbackPrefix = "Overseer action failed") {
    if (!ovData || typeof ovData !== "object") return fallbackPrefix;
    const failed = Array.isArray(ovData.overseers)
      ? ovData.overseers
          .filter(
            (o) =>
              o &&
              (o.ok === false ||
                Boolean(o.error) ||
                String(o.status || "").toLowerCase().includes("fail"))
          )
          .map((o) => `${o.harness || "overseer"}: ${o.error || o.status || "failed"}`)
      : [];
    if (failed.length) return `${fallbackPrefix}: ${failed.join("; ")}`;
    if (ovData.error) return `${fallbackPrefix}: ${ovData.error}`;
    if (ovData.ok === false) return fallbackPrefix;
    return "";
  }

  function hasManualHarnessPools(ov) {
    const pools = ov && Array.isArray(ov.pools) ? ov.pools : [];
    if (!pools.length) return true;
    return pools.some((p) => {
      if (!p || typeof p !== "object") return false;
      const h = String(p.harness || "").trim().toLowerCase();
      return !CLI_DISPATCH_HARNESSES.has(h) || p.binary_available === false;
    });
  }

  function syncDaemonToggleDisabled() {
    const btn = $("btn-daemons-toggle");
    const stopBtn = $("btn-fleet-stop-all");
    const ov = state.overview;
    const hasConfig = Boolean(ov && ov.has_config);
    const initialized = Boolean(ov && ov.initialized);
    const ovCounts = getCliOverseerCounts(ov);
    const anyRunning =
      getAnyDaemonRunning(ov) || getRunningCliWorkerCount(ov) > 0 || ovCounts.running > 0;
    const disabled = (!hasConfig || !initialized) && !anyRunning;
    if (btn) btn.disabled = disabled;
    if (stopBtn) stopBtn.disabled = !anyRunning;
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
          `${parts.join(" · ")} — active in this GUI process environment (background services follow fleet.config.json).`
        );
      }
    }

    if ("server_code_stale" in data) {
      toggleHidden("server-stale-banner", !data.server_code_stale);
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

    if (
      "project_paused" in data ||
      (data.audit && data.audit.halt && "project_paused" in data.audit.halt)
    ) {
      const isProjPaused = resolvePauseState(data).isProjectPaused;
      const cppBtn = $("btn-banner-clear-project-pause");
      if (cppBtn) cppBtn.hidden = !isProjPaused;
      toggleHidden("btn-banner-clear-project-pause", !isProjPaused);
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
      ts: Date.now(),
      ...detail,
    };
    if (kind !== "server_shutdown") {
      msg.workspaceRoot = state.workspaceRoot;
    }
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
      return;
    }
    try {
      window.localStorage.setItem(SYNC_CHANNEL_NAME, JSON.stringify(msg));
      window.localStorage.removeItem(SYNC_CHANNEL_NAME);
    } catch (_e) {
      // Ignore storage quota/access issues
    }
  }

  function attemptCloseUiWindow() {
    try {
      if (typeof window.close === "function") {
        window.close();
      }
    } catch (_e) {
      // Browsers may ignore window.close() on tabs not opened by script.
    }
  }

  function applyServerStoppedState({ broadcast = false, showToast = false } = {}) {
    state.serverStopped = true;
    clearBootPending();
    clearPendingTimers();
    hideHelpPopover();
    if (broadcast) {
      broadcastSync("server_shutdown");
    }
    authToken = "";
    safeStorageRemove(window.sessionStorage, SESSION_TOKEN_KEY);
    safeStorageRemove(window.sessionStorage, OVERVIEW_CACHE_KEY);
    safeStorageRemove(window.localStorage, SYNC_CHANNEL_NAME);
    const qBtn = $("btn-quit-gui");
    if (qBtn) qBtn.disabled = true;
    const rBtn = $("btn-refresh-now");
    if (rBtn) rBtn.disabled = true;
    setText("sync-indicator", "Server stopped");
    showDisconnectBanner(SERVER_STOPPED_MSG, {
      title: "LeftToSolve Fleet Stopped",
      showRetry: false,
    });
    if (showToast) {
      toast(SERVER_STOPPED_MSG, "info");
    }
    attemptCloseUiWindow();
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
      applyServerStoppedState({ broadcast: false, showToast: false });
      return;
    }

    if (state.sessionExpired || state.serverStopped) return;

    if (msg.kind === "workspace_switch") {
      const nextWs = String(msg.workspace_root || msg.workspaceRoot || "");
      if (nextWs && nextWs !== state.workspaceRoot) {
        resetWorkspaceUiState();
        state.workspaceRoot = nextWs;
        toast(`Workspace switched in another tab to ${nextWs}`, "info");
        await refreshOverview({ silent: true, force: true });
        if (state.activeTab === "wizard") await loadWizardData();
        else if (state.activeTab === "prompts") await loadPrompts(false);
        else if (state.activeTab === "settings") await loadSettings(true);
        else if (state.activeTab === "armada") await refreshArmadaTab();
        await checkActiveProvisionJob();
      }
      return;
    }

    if (msg.kind === "speed_changed") {
      state.prompts = null;
      state.doctor = null;
      if (msg.aggressiveness) {
        if (!state.settingsDirty && state.settings && state.settings.config) {
          state.settings.config.aggressiveness = msg.aggressiveness;
        }
      }
      if (state.settingsDirty) {
        showSettingsConflictBanner(
          "Speed mode changed in another tab — your unsaved edits were kept. Reload from disk before saving."
        );
      }
      await refreshOverview({ silent: true, force: true });
      if (state.activeTab === "settings" && !state.settingsDirty) {
        await loadSettings(true, { respectEditSeq: true });
      }
      if (state.activeTab === "prompts") await loadPrompts(false);
      return;
    }

    if (msg.kind === "config_saved" || msg.kind === "provision_done") {
      state.prompts = null;
      state.doctor = null;
      if (!state.settingsDirty && msg.kind === "provision_done") {
        toggleHidden("settings-reload-banner", true);
      } else if (state.settingsDirty) {
        showSettingsConflictBanner(
          msg.kind === "provision_done"
            ? "Workspace setup completed in another tab — your unsaved Settings edits were kept. Reload from disk before saving."
            : "Settings were saved in another tab — your unsaved edits were kept. Reload from disk before saving."
        );
      }
      await refreshOverview({ silent: true, force: true });
      if (state.activeTab === "settings" && !state.settingsDirty) {
        await loadSettings(true, { respectEditSeq: true });
      }
      if (state.activeTab === "prompts") await loadPrompts(false);
      if (state.activeTab === "wizard") await loadWizardData();
      return;
    }

    if (msg.kind === "prompts_changed") {
      state.prompts = null;
      if (state.activeTab === "prompts") await loadPrompts(false);
      else if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
      return;
    }

    if (msg.kind === "ui_prefs_changed") {
      const hasPatch = msg.patch && typeof msg.patch === "object" && Object.keys(msg.patch).length > 0;
      const incoming = hasPatch ? msg.patch : msg.ui_prefs;
      if (incoming && typeof incoming === "object") {
        applyServerUiPrefs(incoming, {
          respectPending: true,
          msgTs: Number(msg.ts || 0),
          keyTs: msg.key_ts && typeof msg.key_ts === "object" ? msg.key_ts : null,
        });
      }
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
      refreshOverview({ silent: true, force: true });
    });
  }

  const UI_PREFS_RETRY_MS = 5000;
  const UI_PREFS_MAX_RETRIES = 3;
  let pendingUiPrefs = {};
  let pendingUiPrefsTs = {};
  let uiPrefsSaveTimer = null;
  let uiPrefsRetryTimer = null;
  let uiPrefsRetryCount = 0;
  let uiPrefsInFlight = false;
  let uiPrefsSeq = 0;
  let uiPrefsLastTs = 0;
  const localUiPrefsDirty = new Set();
  const uiPrefsKeyTs = new Map();

  function nextUiPrefsTs() {
    uiPrefsLastTs = Math.max(Date.now(), uiPrefsLastTs + 1);
    return uiPrefsLastTs;
  }

  function mergeFailedUiPrefs(payload, payloadTs) {
    Object.keys(payload).forEach((k) => {
      if (!Object.prototype.hasOwnProperty.call(pendingUiPrefs, k)) {
        pendingUiPrefs[k] = payload[k];
        pendingUiPrefsTs[k] = payloadTs[k] || nextUiPrefsTs();
      }
    });
  }

  async function flushPendingUiPrefs({ keepalive = false } = {}) {
    if (uiPrefsSaveTimer) {
      clearTimeout(uiPrefsSaveTimer);
      uiPrefsSaveTimer = null;
    }
    if (uiPrefsRetryTimer) {
      clearTimeout(uiPrefsRetryTimer);
      uiPrefsRetryTimer = null;
    }
    const keys = Object.keys(pendingUiPrefs);
    if (!keys.length || !authToken || state.sessionExpired || state.serverStopped) return;
    if (uiPrefsInFlight && !keepalive) return;

    const payload = { ...pendingUiPrefs };
    const payloadTs = { ...pendingUiPrefsTs };
    pendingUiPrefs = {};
    pendingUiPrefsTs = {};
    const maxKeyTs = keys.reduce((m, k) => Math.max(m, Number(payloadTs[k] || 0)), 0) || nextUiPrefsTs();
    const trackInFlight = !uiPrefsInFlight;
    if (trackInFlight) uiPrefsInFlight = true;
    let succeeded = false;
    try {
      const { ok, data } = await api(
        "POST",
        "/api/ui-prefs",
        payload,
        keepalive ? { keepalive: true } : {}
      );
      if (!ok || !data || data.ok === false) {
        mergeFailedUiPrefs(payload, payloadTs);
      } else {
        succeeded = true;
        uiPrefsRetryCount = 0;
        const patch = {};
        const src = data.ui_prefs && typeof data.ui_prefs === "object" ? data.ui_prefs : payload;
        Object.keys(payload).forEach((k) => {
          if (Object.prototype.hasOwnProperty.call(src, k)) patch[k] = src[k];
          else patch[k] = payload[k];
        });
        broadcastSync("ui_prefs_changed", {
          patch,
          seq: ++uiPrefsSeq,
          ts: maxKeyTs,
          key_ts: payloadTs,
          ui_prefs: data.ui_prefs,
        });
      }
    } catch (_e) {
      mergeFailedUiPrefs(payload, payloadTs);
    } finally {
      if (trackInFlight) uiPrefsInFlight = false;
      if (
        !keepalive &&
        !uiPrefsInFlight &&
        Object.keys(pendingUiPrefs).length > 0 &&
        authToken &&
        !state.sessionExpired &&
        !state.serverStopped
      ) {
        if (succeeded) {
          flushPendingUiPrefs();
        } else if (uiPrefsRetryCount < UI_PREFS_MAX_RETRIES && !uiPrefsRetryTimer) {
          uiPrefsRetryCount += 1;
          uiPrefsRetryTimer = setTimeout(() => {
            uiPrefsRetryTimer = null;
            flushPendingUiPrefs();
          }, UI_PREFS_RETRY_MS);
        }
      }
    }
  }

  function saveUiPrefsToServer(patch, { immediate = false } = {}) {
    if (!patch || typeof patch !== "object") return;
    const ts = nextUiPrefsTs();
    Object.keys(patch).forEach((k) => {
      localUiPrefsDirty.add(k);
      uiPrefsKeyTs.set(k, ts);
      pendingUiPrefsTs[k] = ts;
    });
    Object.assign(pendingUiPrefs, patch);
    uiPrefsRetryCount = 0;
    if (uiPrefsRetryTimer) {
      clearTimeout(uiPrefsRetryTimer);
      uiPrefsRetryTimer = null;
    }
    if (!authToken || state.sessionExpired || state.serverStopped) return;
    if (immediate) {
      flushPendingUiPrefs();
      return;
    }
    if (uiPrefsSaveTimer) clearTimeout(uiPrefsSaveTimer);
    uiPrefsSaveTimer = setTimeout(() => {
      uiPrefsSaveTimer = null;
      flushPendingUiPrefs();
    }, 180);
  }

  function applyServerUiPrefs(prefs, opts = {}) {
    if (!prefs || typeof prefs !== "object") return;
    const respectLocalDirty = Boolean(opts.respectLocalDirty);
    const respectPending = Boolean(opts.respectPending);
    const msgTs = Number(opts.msgTs || 0);
    const keyTsMap = opts.keyTs && typeof opts.keyTs === "object" ? opts.keyTs : null;
    const tsForKey = (key) => {
      const kt = keyTsMap ? Number(keyTsMap[key] || 0) : 0;
      return kt > 0 ? kt : msgTs;
    };
    const canApply = (key, commitTs = true) => {
      if (!Object.prototype.hasOwnProperty.call(prefs, key)) return false;
      if (
        respectLocalDirty &&
        (localUiPrefsDirty.has(key) || Object.prototype.hasOwnProperty.call(pendingUiPrefs, key))
      ) {
        return false;
      }
      if (respectPending && Object.prototype.hasOwnProperty.call(pendingUiPrefs, key)) {
        return false;
      }
      const kTs = tsForKey(key);
      if (kTs > 0) {
        const prevTs = uiPrefsKeyTs.get(key) || 0;
        if (kTs < prevTs) return false;
        if (commitTs) uiPrefsKeyTs.set(key, kTs);
      }
      return true;
    };

    if (canApply("theme") && (prefs.theme === "light" || prefs.theme === "dark")) {
      document.documentElement.setAttribute("data-theme", prefs.theme);
      safeStorageSet(window.localStorage, "lts_theme", prefs.theme);
      setText("btn-theme-toggle", prefs.theme === "dark" ? "Light" : "Dark");
    }
    if (canApply("ui_opacity") && prefs.ui_opacity !== undefined && prefs.ui_opacity !== null) {
      applyUiOpacity(Number(prefs.ui_opacity), { persist: true, skipServer: true });
    }
    if (canApply("bg_animations") && typeof prefs.bg_animations === "boolean") {
      applyBgAnimations(prefs.bg_animations, { persist: true, skipServer: true });
    }
    if (canApply("palette") && typeof prefs.palette === "string") {
      applyPalette(prefs.palette, { persist: true, skipServer: true });
    }
    if (canApply("high_contrast") && typeof prefs.high_contrast === "boolean") {
      applyHighContrast(prefs.high_contrast, { persist: true, skipServer: true });
    }
    if (canApply("solvers_auto_collapse_cooldown") && typeof prefs.solvers_auto_collapse_cooldown === "boolean") {
      applySolversAutoCollapse(prefs.solvers_auto_collapse_cooldown, {
        persist: true,
        skipServer: true,
        applyNow: prefs.solvers_auto_collapse_cooldown === true,
      });
    }
    if (canApply("solver_collapsed_harnesses") && Array.isArray(prefs.solver_collapsed_harnesses)) {
      state.solverCollapsedHarnesses.clear();
      prefs.solver_collapsed_harnesses.forEach((hk) => {
        const clean = String(hk || "").trim().toLowerCase();
        if (clean) state.solverCollapsedHarnesses.add(clean);
      });
      saveCollapsedSolverHarnesses({ skipServer: true });
      if (state.overview) renderOverview(state.overview);
    }
    let feedsChanged = false;
    if (canApply("overseer_feed_sort") && typeof prefs.overseer_feed_sort === "string") {
      state.overseerFeedSort = normalizeFeedSort(prefs.overseer_feed_sort);
      safeStorageSet(window.localStorage, "lts_overseer_feed_sort", state.overseerFeedSort);
      feedsChanged = true;
    }
    if (canApply("solver_feed_sort") && typeof prefs.solver_feed_sort === "string") {
      state.solverFeedSort = normalizeFeedSort(prefs.solver_feed_sort);
      safeStorageSet(window.localStorage, "lts_solver_feed_sort", state.solverFeedSort);
      feedsChanged = true;
    }
    let leftChanged = false;
    if (canApply("rail_left_w")) {
      leftChanged = true;
      if (prefs.rail_left_w === null || prefs.rail_left_w === "") {
        state.railLeftW = null;
        safeStorageSet(window.localStorage, "lts_rail_left_w", "");
      } else {
        const w = Math.max(RAIL_MIN_W, Math.min(1600, Math.round(Number(prefs.rail_left_w))));
        if (Number.isFinite(w)) {
          state.railLeftW = w;
          safeStorageSet(window.localStorage, "lts_rail_left_w", String(w));
        }
      }
    }
    if (canApply("rail_left_gap")) {
      leftChanged = true;
      const g = Math.max(0, Math.min(1600, Math.round(Number(prefs.rail_left_gap))));
      if (Number.isFinite(g)) {
        state.railLeftGap = g;
        safeStorageSet(window.localStorage, "lts_rail_left_gap", String(g));
      }
    }
    if (canApply("rail_left_h")) {
      leftChanged = true;
      if (prefs.rail_left_h === null || prefs.rail_left_h === "") {
        state.railLeftH = null;
        safeStorageSet(window.localStorage, "lts_rail_left_h", "");
      } else {
        const h = Math.max(RAIL_MIN_H, Math.min(3000, Math.round(Number(prefs.rail_left_h))));
        if (Number.isFinite(h)) {
          state.railLeftH = h;
          safeStorageSet(window.localStorage, "lts_rail_left_h", String(h));
        }
      }
    }
    if (leftChanged) applyRailGeometry("left", { persist: false, skipServer: true });

    let rightChanged = false;
    if (canApply("rail_right_w")) {
      rightChanged = true;
      if (prefs.rail_right_w === null || prefs.rail_right_w === "") {
        state.railRightW = null;
        safeStorageSet(window.localStorage, "lts_rail_right_w", "");
      } else {
        const w = Math.max(RAIL_MIN_W, Math.min(1600, Math.round(Number(prefs.rail_right_w))));
        if (Number.isFinite(w)) {
          state.railRightW = w;
          safeStorageSet(window.localStorage, "lts_rail_right_w", String(w));
        }
      }
    }
    if (canApply("rail_right_gap")) {
      rightChanged = true;
      const g = Math.max(0, Math.min(1600, Math.round(Number(prefs.rail_right_gap))));
      if (Number.isFinite(g)) {
        state.railRightGap = g;
        safeStorageSet(window.localStorage, "lts_rail_right_gap", String(g));
      }
    }
    if (canApply("rail_right_h")) {
      rightChanged = true;
      if (prefs.rail_right_h === null || prefs.rail_right_h === "") {
        state.railRightH = null;
        safeStorageSet(window.localStorage, "lts_rail_right_h", "");
      } else {
        const h = Math.max(RAIL_MIN_H, Math.min(3000, Math.round(Number(prefs.rail_right_h))));
        if (Number.isFinite(h)) {
          state.railRightH = h;
          safeStorageSet(window.localStorage, "lts_rail_right_h", String(h));
        }
      }
    }
    if (rightChanged) applyRailGeometry("right", { persist: false, skipServer: true });
    let layoutChanged = false;
    if (canApply("overview_layout", false) && !state._draggingOverviewWindow) {
      const kTs = tsForKey("overview_layout");
      if (kTs > 0) uiPrefsKeyTs.set("overview_layout", kTs);
      state.overviewLayout = normalizeOverviewLayout(prefs.overview_layout);
      safeStorageSet(window.localStorage, "lts_overview_layout", JSON.stringify(state.overviewLayout));
      applyOverviewLayout({ persist: false, skipServer: true });
      applyRailGeometry("left", { persist: false, skipServer: true });
      applyRailGeometry("right", { persist: false, skipServer: true });
      layoutChanged = true;
    }
    if (canApply("saved_overview_layout", false)) {
      const kTs = tsForKey("saved_overview_layout");
      if (kTs > 0) uiPrefsKeyTs.set("saved_overview_layout", kTs);
      state.savedOverviewLayout = normalizeSavedLayoutPref(prefs.saved_overview_layout);
      safeStorageSet(
        window.localStorage,
        "lts_saved_overview_layout",
        state.savedOverviewLayout ? JSON.stringify(state.savedOverviewLayout) : ""
      );
      const resetBtn = $("btn-reset-layout");
      if (resetBtn) {
        const hasDiffSaved = Boolean(
          state.savedOverviewLayout && !isSameLayoutPref(captureCurrentLayoutPref(), state.savedOverviewLayout)
        );
        resetBtn.title = hasDiffSaved
          ? "Restore your saved preferred layout (click again for app default)"
          : "Reset Overview window positions, sizes, collapse states, and gutter harness groups to default";
      }
    }
    if (canApply("overview_harness_view") && typeof prefs.overview_harness_view === "string") {
      const hv = prefs.overview_harness_view.trim().toLowerCase();
      if (/^(?:all|[a-z0-9][a-z0-9_-]{0,40})$/.test(hv)) {
        state.overviewHarnessView = hv;
        safeStorageSet(window.localStorage, "lts_overview_harness_view", hv);
        state.criticStripSig = "";
        railRenderSigs.overseer = "";
        railRenderSigs.solver = "";
        if (state.overview) {
          renderOverview(state.overview, { fromFilter: true });
        }
      }
    }
    if ((feedsChanged || layoutChanged) && state.overview) renderSideFeeds(state.overview);
  }

  // ---------- Theme ----------

  function initTheme() {
    const saved = safeStorageGet(window.localStorage, "lts_theme");
    const theme = saved || "dark";
    document.documentElement.setAttribute("data-theme", theme);
    setText("btn-theme-toggle", theme === "dark" ? "Light" : "Dark");
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    safeStorageSet(window.localStorage, "lts_theme", next);
    setText("btn-theme-toggle", next === "dark" ? "Light" : "Dark");
    saveUiPrefsToServer({ theme: next }, { immediate: true });
  }

  const DEFAULT_UI_OPACITY = 15;

  function applyUiOpacity(rawPct, opts = {}) {
    const parsed = Math.round(Number(rawPct));
    const pct = Number.isFinite(parsed) ? Math.max(15, Math.min(100, parsed)) : DEFAULT_UI_OPACITY;
    const t = pct / 100;
    const panelAlpha = t.toFixed(3);
    const dataAlpha = Math.min(0.96, 0.56 + 0.40 * t).toFixed(3);
    const blurPx = `${(2 + 10 * ((pct - 15) / 85)).toFixed(1)}px`;
    const haloAlpha = Math.min(0.92, Math.max(0, (1 - t) * 0.95)).toFixed(2);
    const rootStyle = document.documentElement.style;
    rootStyle.setProperty("--panel-alpha", panelAlpha);
    rootStyle.setProperty("--data-alpha", dataAlpha);
    rootStyle.setProperty("--panel-blur", blurPx);
    rootStyle.setProperty("--halo-alpha", haloAlpha);
    const slider = $("ui-opacity-slider");
    if (slider && slider.value !== String(pct)) slider.value = String(pct);
    setText("ui-opacity-val", `${pct}%`);
    if (opts.persist) {
      safeStorageSet(window.localStorage, "lts_ui_opacity", String(pct));
      if (!opts.skipServer) {
        saveUiPrefsToServer({ ui_opacity: pct }, { immediate: Boolean(opts.immediate) });
      }
    }
  }

  function initUiOpacity() {
    const saved = safeStorageGet(window.localStorage, "lts_ui_opacity");
    applyUiOpacity(saved ? Number(saved) : DEFAULT_UI_OPACITY, { persist: false });
  }

  function applyBgAnimations(enabled, opts = {}) {
    const on = Boolean(enabled);
    document.documentElement.setAttribute("data-animations", on ? "on" : "off");
    const btn = $("btn-animations-toggle");
    if (btn) {
      btn.textContent = on ? "Animations: On" : "Animations: Off";
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.classList.toggle("is-off", !on);
    }
    if (opts.persist) {
      safeStorageSet(window.localStorage, "lts_bg_animations", on ? "on" : "off");
      if (!opts.skipServer) {
        saveUiPrefsToServer({ bg_animations: on }, { immediate: true });
      }
    }
  }

  function initBgAnimations() {
    const saved = safeStorageGet(window.localStorage, "lts_bg_animations");
    const enabled = saved !== "off";
    applyBgAnimations(enabled, { persist: false });
  }

  function toggleBgAnimations() {
    const cur = document.documentElement.getAttribute("data-animations") !== "off";
    applyBgAnimations(!cur, { persist: true });
  }

  const DEFAULT_PALETTE = "blue";
  const VALID_PALETTES = ["blue", "purple", "red", "green", "orange", "black"];
  const PALETTE_LABELS = {
    blue: "Blue",
    purple: "Purple",
    red: "Red",
    green: "Green",
    orange: "Orange",
    black: "Black",
  };

  function normalizePalette(raw) {
    const p = String(raw || "").trim().toLowerCase();
    return VALID_PALETTES.includes(p) ? p : DEFAULT_PALETTE;
  }

  function applyPalette(rawPalette, opts = {}) {
    const pal = normalizePalette(rawPalette);
    document.documentElement.setAttribute("data-palette", pal);
    setText("palette-btn-label", `Palette: ${PALETTE_LABELS[pal]}`);
    const sw = $("palette-btn-swatch");
    if (sw) {
      sw.className = `palette-swatch swatch-${pal}`;
    }
    const menu = $("palette-menu");
    if (menu && typeof menu.querySelectorAll === "function") {
      menu.querySelectorAll(".palette-opt").forEach((el) => {
        const match = String(el.dataset && el.dataset.palette || "").toLowerCase() === pal;
        el.classList.toggle("is-selected", match);
        el.setAttribute("aria-checked", match ? "true" : "false");
      });
    }
    if (opts.persist) {
      safeStorageSet(window.localStorage, "lts_palette", pal);
      if (!opts.skipServer) {
        saveUiPrefsToServer({ palette: pal }, { immediate: true });
      }
    }
  }

  function initPalette() {
    const saved = safeStorageGet(window.localStorage, "lts_palette");
    applyPalette(saved || DEFAULT_PALETTE, { persist: false });
  }

  function setPaletteMenuOpen(open) {
    const menu = $("palette-menu");
    const btn = $("btn-palette-picker");
    const isOpen = Boolean(open);
    if (menu) menu.classList.toggle("hidden", !isOpen);
    if (btn) btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
  }

  function closePaletteMenu() {
    setPaletteMenuOpen(false);
  }

  function togglePaletteMenu() {
    const menu = $("palette-menu");
    if (!menu) return;
    setPaletteMenuOpen(menu.classList.contains("hidden"));
  }

  function applyHighContrast(enabled, opts = {}) {
    const on = Boolean(enabled);
    document.documentElement.setAttribute("data-contrast", on ? "high" : "normal");
    const btn = $("btn-contrast-toggle");
    if (btn) {
      btn.textContent = on ? "High Contrast: On" : "High Contrast: Off";
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.classList.toggle("is-active", on);
    }
    if (opts.persist) {
      safeStorageSet(window.localStorage, "lts_high_contrast", on ? "on" : "off");
      if (!opts.skipServer) {
        saveUiPrefsToServer({ high_contrast: on }, { immediate: true });
      }
    }
  }

  function initHighContrast() {
    const saved = safeStorageGet(window.localStorage, "lts_high_contrast");
    applyHighContrast(saved === "on", { persist: false });
  }

  function toggleHighContrast() {
    const cur = document.documentElement.getAttribute("data-contrast") === "high";
    applyHighContrast(!cur, { persist: true });
  }

  function collapsedHarnessesStorageKey() {
    const ws = String(state.workspaceRoot || "").trim().toLowerCase();
    return ws ? `lts_solvers_collapsed_harnesses:${shortHash(ws)}` : "lts_solvers_collapsed_harnesses";
  }

  function loadCollapsedSolverHarnesses() {
    state.solverCollapsedHarnesses.clear();
    state.solverAutoCollapsedHarnesses.clear();
    try {
      const scopedKey = collapsedHarnessesStorageKey();
      const raw =
        safeStorageGet(window.localStorage, scopedKey) ||
        safeStorageGet(window.localStorage, "lts_solvers_collapsed_harnesses");
      if (raw) {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) {
          arr.forEach((hk) => {
            const clean = String(hk || "").trim().toLowerCase();
            if (clean) state.solverCollapsedHarnesses.add(clean);
          });
        }
      }
      const autoRaw = safeStorageGet(window.localStorage, `${scopedKey}:auto`);
      if (autoRaw) {
        const autoArr = JSON.parse(autoRaw);
        if (Array.isArray(autoArr)) {
          autoArr.forEach((hk) => {
            const clean = String(hk || "").trim().toLowerCase();
            if (clean) state.solverAutoCollapsedHarnesses.add(clean);
          });
        }
      }
    } catch (_e) {
      // Ignore malformed storage entries
    }
  }

  function saveCollapsedSolverHarnesses(opts = {}) {
    try {
      const scopedKey = collapsedHarnessesStorageKey();
      const manualList = Array.from(state.solverCollapsedHarnesses).filter(
        (hk) => !state.solverAutoCollapsedHarnesses.has(hk)
      );
      safeStorageSet(
        window.localStorage,
        scopedKey,
        JSON.stringify(Array.from(state.solverCollapsedHarnesses))
      );
      safeStorageSet(
        window.localStorage,
        `${scopedKey}:auto`,
        JSON.stringify(Array.from(state.solverAutoCollapsedHarnesses))
      );
      // Keep manual collapse list workspace-scoped locally until ui_prefs backend schema supports syncing it.
      void manualList;
      void opts;
    } catch (_e) {
      // Ignore storage quota errors
    }
  }

  function applySolversAutoCollapse(enabled, opts = {}) {
    const on = Boolean(enabled);
    state.solversAutoCollapseCooldown = on;
    const btn = $("btn-solvers-auto-collapse");
    if (btn) {
      btn.textContent = on ? "Cooldown Auto-Hide: On" : "Cooldown Auto-Hide: Off";
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.classList.toggle("is-active", on);
    }
    if (opts.persist) {
      safeStorageSet(window.localStorage, "lts_solvers_auto_collapse_cooldown", on ? "on" : "off");
      if (!opts.skipServer) {
        saveUiPrefsToServer({ solvers_auto_collapse_cooldown: on }, { immediate: true });
      }
    }
    if (opts.applyNow && on) {
      let changed = false;
      state.solverHarnessPrevCooling.forEach((isCooling, hk) => {
        if (isCooling) {
          if (!state.solverCollapsedHarnesses.has(hk)) {
            state.solverCollapsedHarnesses.add(hk);
            state.solverAutoCollapsedHarnesses.add(hk);
            changed = true;
          }
          state.solverManualOverrides.delete(hk);
          state.closedFeedGroups.add(`solver:${hk}`);
        }
      });
      if (changed) saveCollapsedSolverHarnesses({ skipServer: true });
      if (state.overview) renderOverview(state.overview);
    }
  }

  function initSolversAutoCollapse() {
    const saved = safeStorageGet(window.localStorage, "lts_solvers_auto_collapse_cooldown");
    applySolversAutoCollapse(saved !== "off", { persist: false });
    loadCollapsedSolverHarnesses();
  }

  function toggleSolversAutoCollapse() {
    applySolversAutoCollapse(!state.solversAutoCollapseCooldown, { persist: true, applyNow: true });
  }

  function toggleSolverHarnessGroup(harnessKey) {
    const hk = String(harnessKey || "").trim().toLowerCase();
    if (!hk) return;
    const nowCollapsed = !state.solverCollapsedHarnesses.has(hk);
    if (nowCollapsed) {
      state.solverCollapsedHarnesses.add(hk);
      state.solverAutoCollapsedHarnesses.delete(hk);
    } else {
      state.solverCollapsedHarnesses.delete(hk);
      state.solverAutoCollapsedHarnesses.delete(hk);
    }
    state.solverManualOverrides.add(hk);
    saveCollapsedSolverHarnesses();

    const tbody = $("ov-workers-tbody");
    if (!tbody || typeof tbody.querySelectorAll !== "function") return;
    tbody.querySelectorAll("tr.solver-group-row").forEach((row) => {
      if (String(row.getAttribute("data-solver-group") || "").toLowerCase() !== hk) return;
      row.classList.toggle("is-collapsed", nowCollapsed);
      const toggleBtn = row.querySelector && row.querySelector(".js-toggle-solver-group");
      if (toggleBtn) toggleBtn.setAttribute("aria-expanded", nowCollapsed ? "false" : "true");
    });
    tbody.querySelectorAll("tr.solver-member-row").forEach((row) => {
      if (String(row.getAttribute("data-solver-group") || "").toLowerCase() !== hk) return;
      row.classList.toggle("hidden", nowCollapsed);
    });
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
    state.settingsSaveSeq += 1;
    state.logReqSeq += 1;
    state.inboxReqSeq += 1;
    state.cargoReqSeq += 1;
    state.cargoPackReqSeq += 1;
    state.armadaReqSeq += 1;
    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }
    state.provJobId = "";
    state.provTargetWorkspace = "";
    state.provLogOffset = 0;
    state.provPollErrors = 0;
    state.provPollSeq += 1;
    state.provCheckReqSeq += 1;
    state.provAttemptSeq += 1;
    state.provCancelPending = false;
    state.overview = null;
    state.overviewHarnessView = "all";
    safeStorageRemove(window.localStorage, "lts_overview_harness_view");
    state.bootInitialized = null;
    safeStorageRemove(window.sessionStorage, OVERVIEW_CACHE_KEY);
    state.prompts = null;
    state.settings = null;
    state.settingsPools = [];
    state.fleetModalPools = [];
    state.fleetModalErrors = {};
    state.fleetModalSaving = false;
    state.fleetModalBaseSettings = null;
    state.settingsEditSeq = 0;
    state.settingsRedactedNodeIds = new Set();
    state.settingsTouchedBackendNodes = false;
    state.cargo = {
      step: 1,
      loading: false,
      scan: null,
      items: [],
      title: "",
      notes: "",
      prepared: null,
      reviewMode: "issue",
      uploading: false,
      uploadResult: null,
      error: "",
      targetRepo: "ordinarybob/lefttosolve-fleet-pack",
    };
    state.cargoPack = {
      status: null,
      check: null,
      settings: null,
      pendingSettings: {},
      loading: false,
      syncing: false,
      error: "",
    };
    state.armada = {
      active: false,
      topology: null,
      findings: [],
      waves: [],
      loading: false,
      error: "",
      lastEnroll: "",
    };
    setText("armada-join-code-text", "");
    setText("armada-join-note", "");
    toggleHidden("armada-join-note", true);
    toggleHidden("armada-join-code-box", true);
    const armJoinBox = $("armada-join-code-box");
    if (armJoinBox) armJoinBox.hidden = true;
    renderArmadaTab({}, [], []);
    const settingsSaveReset = $("btn-settings-save");
    if (settingsSaveReset) {
      settingsSaveReset.disabled = false;
      settingsSaveReset.textContent = "Save Settings";
    }
    const testBeReset = $("btn-test-backend");
    if (testBeReset) testBeReset.disabled = false;
    state.doctor = null;
    state.harnesses = [];
    state.harnessModels = {};
    state.poolActionInFlight.clear();
    state.overseerActionInFlight.clear();
    state.openFeedItems.clear();
    state.closedFeedGroups.clear();
    state.solverCollapsedHarnesses.clear();
    state.solverAutoCollapsedHarnesses.clear();
    state.solverHarnessPrevCooling.clear();
    state.solverManualOverrides.clear();
    state.feedViewMode.clear();
    state.feedTranscripts.clear();
    state.feedPinnedBottom.clear();
    state.openTxToolKeys.clear();
    railRenderSigs.overseer = "";
    railRenderSigs.solver = "";
    hideHelpPopover();
    if (
      state.activeModalId === "modal-log" ||
      state.activeModalId === "modal-inbox" ||
      state.activeModalId === "modal-fleet" ||
      state.activeModalId === "modal-cargo" ||
      state.activeModalId === "modal-load-cargo"
    ) {
      closeModal(state.activeModalId);
    }
    state.wizardTouched.clear();
    state.wizardVisitedSteps = new Set([1]);
    state.wizardSshReady = false;
    state.wizardSpeed = "balanced";
    state.wizardCompileMode = "local";
    state.wizardSubmittersAuto = false;
    state.wizardElanHome = "";
    state.wizardSavedElanHome = "";
    state.wizardSavingStep1 = false;
    state.wizardStartingOverseer = false;
    state.wizardProvisionDone = false;
    state.wizardOverseerCopied = false;
    state.wizardCopiedSolvers = new Set();
    state.wizardRemoteNodes = [makeEmptyRemoteNode("http")];
    state.wizardRemoteTestedOk = false;
    state.wizardRemoteTestMsg = "";
    state.wizardRemoteTestDetail = null;
    state.wizardPreservedBackend = null;
    state.wizardGhVerify = null;
    state.wizardGhVerifyLoading = false;
    if (state.wizardGhVerifyTimer) {
      clearTimeout(state.wizardGhVerifyTimer);
      state.wizardGhVerifyTimer = null;
    }
    state.wizardGhVerifyReqSeq += 1;
    state.wizardBackendTestReqSeq += 1;
    state.cliOnPath = false;
    setSettingsDirty(false);

    toggleHidden("settings-reload-banner", true);
    toggleHidden("blocked-external-banner", true);
    setText("blocked-external-text", "");
    setVal("wiz-workspace", "");
    setVal("wiz-handle", "");
    const modeEl = getWizModeEl();
    if (modeEl) modeEl.value = "site";
    toggleHidden("wiz-ssh-box", false);
    setVal("wiz-ssh-path", "");
    setChecked("wiz-skip-clone", false);
    setChecked("wiz-skip-cache", false);
    setVal("wiz-workers", "4");
    setVal("wiz-submitters", "1");
    const provCancelReset = $("btn-wiz-provision-cancel");
    if (provCancelReset) provCancelReset.disabled = false;
    toggleHidden("btn-wiz-provision-cancel", true);
    const mcpSumReset = $("wiz-step4-mcp-summary");
    if (mcpSumReset) {
      mcpSumReset.classList.add("hidden");
      mcpSumReset.innerHTML = "";
    }
    const provSelReset = $("set-backend-provider");
    if (provSelReset) {
      provSelReset.querySelectorAll("option[data-custom-provider]").forEach((opt) => opt.remove());
    }
    renderWizardRemoteNodes();
    toggleHidden("wiz-remote-test-result", true);
    toggleHidden("wiz-prov-done-banner", true);
    toggleHidden("wiz-prov-blocker", true);
    toggleHidden("wiz-remote-cache-note", true);
    setVal("wiz-harness", "generic-mcp");
    setVal("wiz-model", "default");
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
    toggleHidden("wiz-prov-progress", true);
    toggleHidden("wiz-prov-log-details", true);
    const provStages = $("wiz-prov-stages");
    if (provStages) provStages.innerHTML = "";
    const provBar = $("wiz-prov-bar-fill");
    if (provBar) provBar.style.width = "0%";
    setText("wiz-prov-pct", "0%");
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
    const wohl = $("wiz-other-harnesses-list");
    if (wohl) wohl.innerHTML = "";
    toggleHidden("wiz-other-harnesses-details", true);
    const ghCard = $("wiz-gh-guided-card");
    if (ghCard) ghCard.innerHTML = "";
    setWizardStep(1, { force: true });
    clearFieldErrors();
  }

  // ---------- Tabs ----------

  function syncOverviewWideLayout() {
    const mainEl = document.querySelector("main.main-content");
    if (!mainEl) return;
    const ovData = state.overview;
    const isInit = ovData
      ? Boolean(ovData.initialized || (state.wizardProvisionDone && ovData.has_config))
      : state.bootInitialized !== false;
    const wide = state.activeTab === "overview" && isInit;
    mainEl.classList.toggle("main-wide-overview", wide);
    if (wide && typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => syncAllRailGeometry());
    }
  }

  function switchTab(tab) {
    hideHelpPopover();
    state.activeTab = tab;
    document.body.classList.toggle("tab-wizard-active", tab === "wizard");
    toggleHidden("btn-save-layout", tab !== "overview");
    toggleHidden("btn-reset-layout", tab !== "overview");
    syncOverviewWideLayout();
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      const isActivePanel = panel.id === `panel-${tab}`;
      panel.classList.toggle("active", isActivePanel);
      if (isActivePanel && panel.id === "panel-armada") {
        panel.classList.remove("hidden");
        panel.hidden = false;
      }
    });
    if (tab === "overview") refreshOverview({ silent: true, force: true });
    if (tab === "wizard") {
      loadWizardData();
      if (state.wizardStep === 4) checkActiveProvisionJob();
    }
    if (tab === "prompts") {
      lastTabPromptsPromise = loadPrompts(false);
      if (!state.harnesses.length) {
        loadWizardHarnesses().then(() => {
          if (state.activeTab === "prompts" && state.prompts) renderPromptsRuntimeState();
        });
      }
    }
    if (tab === "settings") loadSettings(false);
    if (tab === "armada") refreshArmadaTab();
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
    if (state.pollInFlight && opts.silent && !opts.manual && !opts.force) return false;

    const reqSeq = ++state.overviewReqSeq;
    const wsEpoch = state.workspaceEpoch;
    pollActiveCount += 1;
    state.pollInFlight = true;
    try {
      const qs = opts.refreshProfile ? "window_minutes=20&refresh_profile=1" : "window_minutes=20";
      const { data } = await api("GET", `/api/overview?${qs}`);
      if (reqSeq !== state.overviewReqSeq || wsEpoch !== state.workspaceEpoch) {
        return false;
      }
      if (data && data.shutting_down === true) {
        applyServerStoppedState({ broadcast: true, showToast: false });
        return false;
      }

      const prevWs = state.workspaceRoot;
      if (data.workspace_root) {
        state.workspaceRoot = String(data.workspace_root);
      }
      if (prevWs && state.workspaceRoot && prevWs !== state.workspaceRoot) {
        resetWorkspaceUiState();
        state.workspaceRoot = String(data.workspace_root);
        loadCollapsedSolverHarnesses();
        toast(`Active workspace changed to ${state.workspaceRoot}`, "info");
        if (state.activeTab === "wizard") loadWizardData();
        else if (state.activeTab === "prompts") loadPrompts(false);
        else if (state.activeTab === "settings") loadSettings(true);
        else if (state.activeTab === "armada") refreshArmadaTab();
      }

      const wasDisconnected = state.disconnected;
      const wasStopped = state.serverStopped;
      state.serverStopped = false;
      state.pollFailureCount = 0;
      state.disconnected = false;
      if (wasDisconnected || wasStopped) {
        hideDisconnectBanner();
        const qBtn = $("btn-quit-gui");
        if (qBtn) qBtn.disabled = false;
        toast("Reconnected to local GUI server.", "ok");
        if (state.activeTab === "wizard" && state.wizardStep === 4) {
          checkActiveProvisionJob(false);
        }
      }

      state.overview = data;
      if (data && data.harness_models && typeof data.harness_models === "object") {
        state.harnessModels = data.harness_models;
      }
      renderGlobalBanners(data);
      renderTopbar(data);
      renderOverview(data);
      if (state.activeTab === "overview" && state.openFeedItems.size > 0) {
        refreshOpenFeedTranscripts();
      }
      if (state.activeTab === "prompts" && state.prompts) {
        renderPromptsRuntimeState();
      }
      setText("sync-indicator", `Updated ${fmtTimeShort(data.ts)}`);
      if (!state.bootstrapped && !bootstrapInFlight) {
        completeBootstrap({ skipInitialOverview: true });
      }
      return true;
    } catch (err) {
      if (reqSeq !== state.overviewReqSeq || wsEpoch !== state.workspaceEpoch) {
        return false;
      }
      if (state.sessionExpired) {
        return false;
      }
      if (state.serverStopped) {
        return false;
      }
      state.pollFailureCount += 1;
      setText("sync-indicator", "Disconnected");
      showDisconnectBanner(
        "Could not reach the local GUI server (background services continue running). Retrying automatically...",
        { title: "GUI Server Disconnected", showRetry: true }
      );
      if (!state.disconnected || opts.manual) {
        if (!err.handled) {
          toast(`Status refresh failed: ${err.message}`, "err");
        }
      }
      state.disconnected = true;
      return false;
    } finally {
      pollActiveCount = Math.max(0, pollActiveCount - 1);
      state.pollInFlight = pollActiveCount > 0;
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
    const stopAllBtn = $("btn-fleet-stop-all");
    const pauseBtn = $("btn-pause-toggle");

    const hasConfig = Boolean(data.has_config);
    const initialized = Boolean(data.initialized);
    const readyForDashboard = initialized || Boolean(state.wizardProvisionDone && hasConfig);
    const anyRunning = getAnyDaemonRunning(data);
    const autoPools = getAutoLaunchPoolsFromOverview(data);
    const hasAutoPools = autoPools.length > 0;
    const cliRunning = getRunningCliWorkerCount(data);
    const cliTotal = getTotalAutoLaunchWorkers(data);
    const ovCounts = getCliOverseerCounts(data);
    const anyFleetRunning = anyRunning || cliRunning > 0 || ovCounts.running > 0;
    const { isBlockedExternal, blockedText, isPaused, pauseReason, isProjectPaused } =
      resolvePauseState(data);

    // During initial uninitialized setup, hide the 4-tab bar and runtime topbar controls
    // so there are ZERO competing Setup buttons, orange dots, or dead dashboard tabs.
    const showRuntimeControls = readyForDashboard || anyFleetRunning || isPaused;
    const isRemoteOnly = hasConfig && data.uses_local_compute === false;
    toggleHidden("main-tabbar", !showRuntimeControls);
    toggleHidden("wizard-needed-dot", true);
    toggleHidden("topbar-speed", !showRuntimeControls || isRemoteOnly);
    toggleHidden("btn-daemons-toggle", !showRuntimeControls);
    toggleHidden("btn-pause-toggle", !showRuntimeControls);
    toggleHidden("topbar-status", !showRuntimeControls);
    document.querySelectorAll(".toolbar-sep-rt").forEach((el) => {
      el.classList.toggle("hidden", !showRuntimeControls);
    });

    const daemonsList = Array.isArray(d.daemons) ? d.daemons : [];
    const hygieneRunning =
      Boolean(d.all_running) ||
      daemonsList.some((x) => x && x.name === "hygiene" && Boolean(x.running));
    const authWaitingPools =
      audit.hygiene && audit.hygiene.auth_waiting_pools && typeof audit.hygiene.auth_waiting_pools === "object"
        ? audit.hygiene.auth_waiting_pools
        : {};
    const suppressedSet = new Set(
      (audit.hygiene && Array.isArray(audit.hygiene.suppressed_workers) ? audit.hygiene.suppressed_workers : []).map(
        (s) => String(s || "").trim().toLowerCase()
      )
    );
    const coolingWorkerIds = new Set(
      (
        (audit.cooldowns && Array.isArray(audit.cooldowns.cooling_worker_ids)
          ? audit.cooldowns.cooling_worker_ids
          : data.cooldowns && Array.isArray(data.cooldowns.cooling_worker_ids)
            ? data.cooldowns.cooling_worker_ids
            : [])
      ).map((s) => String(s || "").trim().toLowerCase())
    );
    (Array.isArray(audit.workers) ? audit.workers : []).forEach((w) => {
      if (w && w.state === "QUOTA_COOLDOWN" && w.worker) {
        coolingWorkerIds.add(String(w.worker).trim().toLowerCase());
      }
    });

    let cliCooling = 0;
    let cliAuthWaiting = 0;
    let cliRecovering = 0;
    let cliActionableMissing = 0;
    autoPools.forEach((p) => {
      const pname = String(p.name || "").trim().toLowerCase();
      const poolAuthWait = Boolean(authWaitingPools[pname]);
      if (Array.isArray(p.workers)) {
        p.workers.forEach((w) => {
          if (!w || w.running) return;
          const wid = String(w.worker || "").trim().toLowerCase();
          if (w.cooling_down || w.cooldown || coolingWorkerIds.has(wid)) {
            cliCooling += 1;
          } else if (poolAuthWait) {
            cliAuthWaiting += 1;
          } else if (Boolean(w.stale) && hygieneRunning && !suppressedSet.has(`${pname}:${wid}`)) {
            cliRecovering += 1;
          } else {
            cliActionableMissing += 1;
          }
        });
      } else {
        const down = Math.max(0, countPoolWorkers(p) - Number(p.running_count || 0));
        if (down > 0) {
          if (poolAuthWait) cliAuthWaiting += down;
          else cliActionableMissing += down;
        }
      }
    });

    const ovRtList =
      data.overseers_runtime && Array.isArray(data.overseers_runtime.overseers)
        ? data.overseers_runtime.overseers
        : data.feeds && Array.isArray(data.feeds.overseers)
          ? data.feeds.overseers
          : [];
    const ovCliList = ovRtList.filter(
      (o) =>
        o &&
        (o.mode === "cli_dispatch" || Boolean(o.stray)) &&
        (o.binary_available !== false || Boolean(o.running))
    );
    const ovRecovering = hygieneRunning
      ? ovCliList.filter((o) => !o.running && Boolean(o.stale)).length
      : 0;
    const ovActionableMissing = Math.max(0, ovCounts.expected - ovCounts.running - ovRecovering);
    const allServicesUp = d.running_count > 0 && d.all_running;
    const allCliUp = !hasAutoPools || cliActionableMissing === 0;
    const allOvUp = ovActionableMissing === 0;
    const allFleetUp = allServicesUp && allCliUp && allOvUp;

    if (statusEl) {
      const setStatusPillText = (txt) => {
        statusEl.innerHTML = `<span class="status-pill-text">${esc(txt)}</span>`;
      };
      statusEl.title = "";
      if (!readyForDashboard) {
        setStatusPillText("Setup");
        statusEl.title = "Open Setup";
        statusEl.className = "status-pill status-warn hidden";
      } else if (isBlockedExternal) {
        setStatusPillText("Externally Blocked");
        statusEl.title = blockedText;
        statusEl.className = "status-pill status-err";
      } else if (isPaused) {
        setStatusPillText(isProjectPaused ? "Project Paused" : "Paused");
        statusEl.title = pauseReason;
        statusEl.className = "status-pill status-warn";
      } else if (allFleetUp) {
        if (hasAutoPools) {
          const parts = [
            `${d.running_count}/${d.expected_count} services`,
            `${cliRunning}/${cliTotal} solver${cliTotal === 1 ? "" : "s"}`,
          ];
          if (cliCooling > 0) parts.push(`${cliCooling} cooling`);
          if (cliRecovering > 0) parts.push(`restarting ${cliRecovering}`);
          if (cliAuthWaiting > 0) parts.push("sign-in needed");
          if (ovCounts.expected > 0) {
            parts.push(
              `${ovCounts.running}/${ovCounts.expected} overseer${ovRecovering > 0 ? ` (restarting ${ovRecovering})` : ""}`
            );
          }
          setStatusPillText(`Running (${parts.join(" · ")})`);
          statusEl.className = cliAuthWaiting > 0 ? "status-pill status-warn" : "status-pill status-ok";
          if (cliRecovering > 0 || ovRecovering > 0) {
            statusEl.title = "Hygiene is automatically restarting exited worker(s) — no action needed.";
          }
        } else {
          setStatusPillText(`Running (${d.running_count}/${d.expected_count} services)`);
          statusEl.className = "status-pill status-ok";
        }
      } else if (allServicesUp && hasAutoPools && cliRunning === 0) {
        setStatusPillText(`Services Running (${d.running_count}/${d.expected_count}) · Solvers Stopped (0/${cliTotal})`);
        statusEl.className = "status-pill status-warn";
      } else if (allServicesUp && hasAutoPools) {
        const parts = [`${d.running_count}/${d.expected_count} services`, `${cliRunning}/${cliTotal} solver${cliTotal === 1 ? "" : "s"}`];
        if (ovCounts.expected > 0 && !allOvUp) {
          parts.push(`${ovCounts.running}/${ovCounts.expected} overseer`);
        }
        setStatusPillText(`Partial (${parts.join(" · ")})`);
        statusEl.className = "status-pill status-warn";
      } else if (!anyRunning && cliRunning > 0) {
        setStatusPillText(`Solvers Running (${cliRunning}/${cliTotal}) · Services Stopped`);
        if (ovCounts.expected > 0 && !allOvUp) {
          statusEl.title = "Background services and CLI overseer are stopped";
        }
        statusEl.className = "status-pill status-warn";
      } else if (!anyRunning && ovCounts.running > 0) {
        setStatusPillText(`Overseer Running (${ovCounts.running}/${ovCounts.expected}) · Services Stopped`);
        statusEl.className = "status-pill status-warn";
      } else if (d.running_count > 0) {
        setStatusPillText(`Partial (${d.running_count}/${d.expected_count} services)`);
        statusEl.className = "status-pill status-warn";
      } else if (anyRunning) {
        setStatusPillText("Extra Service Running");
        statusEl.className = "status-pill status-warn";
      } else {
        setStatusPillText(hasAutoPools ? "Fleet Stopped" : "Services Stopped");
        statusEl.className = "status-pill status-muted";
      }
    }

    let showStopAll = false;
    if (daemonsBtn) {
      let btnAction = "start_services";
      if (hasAutoPools) {
        if (allFleetUp) {
          btnAction = "stop_fleet";
          daemonsBtn.textContent = "Stop Fleet";
          daemonsBtn.title = "Stop background services, CLI solvers, and CLI overseers";
        } else if (!anyFleetRunning) {
          btnAction = "start_fleet";
          daemonsBtn.textContent = "Start Fleet";
          daemonsBtn.title = "Start background services, CLI solvers, and CLI overseers";
        } else {
          btnAction = "start_fleet";
          daemonsBtn.textContent = "Start Missing";
          const missingParts = [];
          const missSvc = Math.max(0, Number(d.expected_count || 0) - Number(d.running_count || 0));
          if (missSvc > 0) missingParts.push(`${missSvc} service${missSvc === 1 ? "" : "s"}`);
          const missSol = cliActionableMissing;
          if (missSol > 0) missingParts.push(`${missSol} solver${missSol === 1 ? "" : "s"}`);
          const missOv = ovActionableMissing;
          if (missOv > 0) missingParts.push(`${missOv} overseer${missOv === 1 ? "" : "s"}`);
          daemonsBtn.title = missingParts.length
            ? `Start missing (${missingParts.join(", ")}) without interrupting running workers`
            : "Start missing background services, CLI solvers, and CLI overseers without interrupting running workers";
          showStopAll = true;
        }
      } else if (anyRunning) {
        btnAction = "stop_services";
        daemonsBtn.textContent = "Stop Services";
        daemonsBtn.title = "Stop background services";
        if (ovCounts.running > 0) showStopAll = true;
      } else {
        btnAction = "start_services";
        daemonsBtn.textContent = "Start Services";
        daemonsBtn.title = "Start background services";
        if (ovCounts.running > 0) showStopAll = true;
      }
      daemonsBtn.dataset.action = btnAction;
      const isStopAction = btnAction === "stop_fleet" || btnAction === "stop_services";
      daemonsBtn.className = isStopAction ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm";
      daemonsBtn.disabled = (!hasConfig || !initialized) && !anyFleetRunning;
      daemonsBtn.classList.toggle("hidden", !showRuntimeControls);
    }
    if (stopAllBtn) {
      stopAllBtn.textContent = "Stop All";
      stopAllBtn.className = "btn btn-secondary btn-sm";
      stopAllBtn.classList.toggle("hidden", !(showRuntimeControls && showStopAll));
      stopAllBtn.disabled = !anyFleetRunning;
    }

    if (pauseBtn) {
      pauseBtn.textContent = isPaused ? "Resume" : "Pause";
      pauseBtn.title = isPaused
        ? "Resume fleet — allow solvers to claim new problems"
        : "Pause fleet — finish current proofs and stop starting new ones";
      pauseBtn.disabled = !hasConfig && !isPaused;
    }

    const mode = (audit.host && audit.host.aggressiveness) || "balanced";
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.speed === mode);
    });
    syncSpeedButtonsDisabled(data);

    const copyOvQuick = $("btn-copy-overseer-quick");
    if (copyOvQuick) {
      copyOvQuick.classList.toggle("hidden", hasAutoPools && !hasManualHarnessPools(data));
      copyOvQuick.disabled = !hasConfig;
    }
  }

  function renderPoolsList(data, opts = {}) {
    const poolsEl = $("ov-pools-list");
    if (!poolsEl) return;
    const rawPoolsAll = Array.isArray(data.pools)
      ? data.pools
      : data.pools && Array.isArray(data.pools.pools)
        ? data.pools.pools
        : [];
    const activeHarness = opts && opts.activeHarness ? String(opts.activeHarness) : "all";
    const isFiltered = activeHarness !== "all";
    const rawPools = Array.isArray(opts && opts.poolsOverride)
      ? opts.poolsOverride
      : isFiltered
        ? rawPoolsAll.filter((p) => p && normHarnessKey(p.harness) === activeHarness)
        : rawPoolsAll;
    const ovRuntimeList =
      data.overseers_runtime && Array.isArray(data.overseers_runtime.overseers)
        ? data.overseers_runtime.overseers
        : [];
    const hasConfig = Boolean(data.has_config);
    const initialized = Boolean(data.initialized);
    const auditWorkersAll =
      data.audit && Array.isArray(data.audit.workers) ? data.audit.workers : [];
    const auditWorkers = isFiltered
      ? auditWorkersAll.filter((w) => w && normHarnessKey(w.harness) === activeHarness)
      : auditWorkersAll;

    // Always hide redundant single-pool card in All view and fold its metadata into Problem Solvers;
    // keep it visible when filtered to a single harness so Start/Stop + quick model/effort controls stay accessible.
    const { isPaused } = resolvePauseState(data);
    const singlePool = !isFiltered && rawPools.length === 1 ? rawPools[0] : null;
    const hidePoolsCard = isFiltered ? rawPools.length === 0 : rawPools.length <= 1;
    toggleHidden("ov-card-pools", hidePoolsCard);
    toggleHidden("btn-ov-configure-pools", false);

    const ovSolversSub = $("ov-solvers-subtitle");
    if (singlePool) {
      const harness = String(singlePool.harness || "generic-mcp").trim().toLowerCase();
      const hLabel = harnessLabel(harness);
      const isSingleRunning = Number(singlePool.running_count || 0) > 0;
      const model = String((isSingleRunning && singlePool.detected_model) || singlePool.model || "default");
      const effort = String((isSingleRunning && singlePool.detected_effort) || singlePool.effort || "default");
      const tier = String(singlePool.tier || "any");
      const workerCount = countPoolWorkers(singlePool);
      const cdObj = singlePool.cooldown && typeof singlePool.cooldown === "object" ? singlePool.cooldown : null;
      const isCooling = Boolean(singlePool.cooling_down || cdObj);

      const metaParts = [hLabel];
      const meText = formatModelEffortSummary(model, effort);
      if (meText) metaParts.push(meText);
      metaParts.push("Overseer-managed", `${workerCount} solver${workerCount === 1 ? "" : "s"}`);
      if (isCooling) metaParts.push("cooling down");
      if (ovSolversSub) ovSolversSub.textContent = metaParts.join(" · ");
    } else if (ovSolversSub) {
      ovSolversSub.textContent = "Isolated AI solver folders";
    }

    if (hidePoolsCard) {
      poolsEl.innerHTML = "";
      return;
    }
    if (isQuickSelectFocusedIn(poolsEl, opts)) {
      return;
    }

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
        const poolWorkerNames = Array.isArray(p.worker_names) ? p.worker_names : [];
        const activeWorkers = auditWorkers.filter((w) => {
          if (!w) return false;
          const matchesPool =
            String(w.pool || "default") === pName || poolWorkerNames.includes(w.worker);
          if (!matchesPool) return false;
          return (
            Boolean(w.active_compile_slot) ||
            (Array.isArray(w.active_claims) && w.active_claims.length > 0) ||
            (w.hb_age_min !== null && w.hb_age_min !== undefined && Number(w.hb_age_min) <= 15) ||
            (w.idle_min !== null && w.idle_min !== undefined && Number(w.idle_min) <= 15)
          );
        }).length;
        const cdObj = p.cooldown && typeof p.cooldown === "object" ? p.cooldown : null;
        const isCooling = Boolean(p.cooling_down || cdObj);
        const activeCdCount = Number(p.active_cooldown_count || 0);
        const cdRemSec = cdObj && Number.isFinite(Number(cdObj.remaining_sec)) ? Number(cdObj.remaining_sec) : 0;
        const isCliPool = CLI_DISPATCH_HARNESSES.has(harness);
        const canCliDispatch = isCliPool && p.binary_available !== false;
        const allRunning = workerCount > 0 && runningCount >= workerCount;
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
              : `<span class="badge badge-muted">Stopped (0/${esc(workerCount)})</span>`;
        } else if (!initialized) {
          statusBadge = `<span class="badge badge-muted">Not Set Up</span>`;
        } else if (activeWorkers > 0) {
          statusBadge = `<span class="badge badge-ok">Working (${esc(activeWorkers)}/${esc(workerCount)})</span>`;
        } else {
          statusBadge = `<span class="badge badge-muted">Idle (0/${esc(workerCount)} started)</span>`;
        }

        const startDisabled = allRunning || !initialized || busy || isCooling;
        const stopBtnHtml =
          runningCount > 0
            ? `<button type="button" class="btn btn-danger btn-xs js-pool-stop" data-pool="${esc(pName)}"${!hasConfig || busy ? " disabled" : ""}>Stop</button>`
            : "";
        const controlsHtml = canCliDispatch
          ? `<button type="button" class="btn ${allRunning ? "btn-secondary" : "btn-primary"} btn-xs js-pool-start" data-pool="${esc(pName)}"${startDisabled ? " disabled" : ""}>${allRunning ? "Running ✓" : "Start"}</button>${stopBtnHtml}`
          : isCliPool
            ? `<span class="badge badge-muted">CLI not installed</span>`
            : `<span class="badge badge-muted">Start in AI app</span>`;

        const showModel = runningCount > 0
          ? formatModelEffortSummary(
              String(p.detected_model || model || "default"),
              String(p.detected_effort || p.effort || "default")
            )
          : "";
        const ovMatch =
          ovRuntimeList.find((o) => o && String(o.harness || "").toLowerCase() === harness) ||
          ovRuntimeList.find((o) => o && String(o.harness || "").toLowerCase() === "all") ||
          null;
        const ovHarnessKey = ovMatch ? String(ovMatch.harness || harness).trim().toLowerCase() : "";
        const ovCfgModel = ovMatch ? String(ovMatch.model || "default").trim() || "default" : "default";
        const ovDetModel = ovMatch && ovMatch.running ? String(ovMatch.detected_model || "").trim() : "";
        const ovRawModel = ovMatch
          ? String(
              ovMatch.running
                ? (ovMatch.effective_model || ovMatch.detected_model || ovMatch.model || "default")
                : (ovMatch.model || "default")
            )
          : "";
        const ovModelShown = ovMatch ? resolveDisplayModel(harness, ovRawModel) : "";
        const ovCfgEffort = ovMatch
          ? String(ovMatch.effort || "default").trim().toLowerCase() || "default"
          : "default";
        const ovLiveEffort = ovMatch && ovMatch.running
          ? String(ovMatch.effective_effort || ovMatch.detected_effort || ovCfgEffort).trim().toLowerCase() || ovCfgEffort
          : ovCfgEffort;
        const ovStateTxt = ovMatch
          ? (ovMatch.running ? (ovLiveEffort !== ovCfgEffort ? ` · live: ${ovLiveEffort}` : "") : " · stopped")
          : "";
        const ovStatusWord = ovMatch
          ? (ovMatch.running ? (ovLiveEffort !== ovCfgEffort ? `running · live: ${ovLiveEffort}` : "running") : "stopped")
          : "";
        const ovBusy = Boolean(
          ovMatch && (state.overseerActionInFlight.has(ovHarnessKey) || state.overseerActionInFlight.has("all"))
        );
        const canOvModel = Boolean(ovMatch && CLI_DISPATCH_HARNESSES.has(harness));
        const ovModelOpts = canOvModel
          ? buildModelOptionsHtml(harness, ovCfgModel, { includeCustom: false, detectedModel: ovDetModel })
          : "";
        const ovModelHtml = canOvModel
          ? `<select class="solver-group-select js-overseer-quick-model" data-overseer-harness="${esc(ovHarnessKey)}" data-harness="${esc(harness)}" data-prev="${esc(ovCfgModel)}" aria-label="${esc(hLabel)} overseer model" title="Model for ${esc(hLabel)} overseer (independent of solver pools)"${!hasConfig || ovBusy ? " disabled" : ""}>${ovModelOpts}</select>`
          : `<span class="mono small muted pool-overseer-meta">${esc(ovModelShown)}${esc(ovStateTxt)}</span>`;
        const canOvEffort = Boolean(
          ovMatch && CLI_DISPATCH_HARNESSES.has(harness) && !EFFORT_UNSUPPORTED_HARNESSES.has(harness)
        );
        const ovEffInfo = canOvEffort ? buildEffortOptionsHtml(harness, ovCfgModel, ovCfgEffort) : null;
        const ovEffortHtml = canOvEffort
          ? `<select class="solver-group-select js-overseer-quick-effort" data-overseer-harness="${esc(ovHarnessKey)}" data-harness="${esc(harness)}" data-prev="${esc(ovCfgEffort)}" aria-label="${esc(hLabel)} overseer effort" title="Reasoning effort for ${esc(hLabel)} overseer (independent of solver pools)"${!hasConfig || ovBusy || ovEffInfo.disabled ? " disabled" : ""}>${ovEffInfo.html}</select>`
          : ovMatch
            ? `<span class="mono small muted">${esc(effortLabel(ovCfgEffort))}</span>`
            : "";
        const ovRowHtml = ovMatch
          ? `<div class="pool-control-row pool-overseer-row pool-overseer-line" title="Overseer (${esc(ovStatusWord)}) — model and effort are configured independently of solver pools">
              <span class="pool-control-lbl">Overseer</span>
              <div class="pool-overseer-controls">
                ${ovModelHtml}
                ${ovEffortHtml}
              </div>
            </div>`
          : "";
        const quickControlsHtml = renderPoolQuickControlsHtml(p, { busy });
        const solversRowHtml = quickControlsHtml
          ? `<div class="pool-control-row">
              <span class="pool-control-lbl">Solvers</span>
              <div class="pool-card-controls">${quickControlsHtml}</div>
            </div>`
          : "";
        return `<div class="pool-card">
          <div class="pool-card-head">
            <div class="btn-row">
              <strong>${esc(pName)}</strong>
              <span class="badge badge-accent">${esc(hLabel)}</span>
            </div>
            ${statusBadge}
          </div>
          <div class="pool-card-meta">
            <span>${esc(workerCount)} solver slot${workerCount === 1 ? "" : "s"}</span>
            <span class="badge badge-muted">Overseer-managed</span>
            ${showModel ? `<span class="mono small muted">Live: ${esc(showModel)}</span>` : ""}
          </div>
          ${solversRowHtml}
          ${ovRowHtml}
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
    const backendName = String(audit.backend || "local");

    if (nodes.length <= 1 && backendName === "local") {
      toggleHidden("ov-backend-nodes", true);
      nodesEl.innerHTML = "";
      return;
    }
    toggleHidden("ov-backend-nodes", false);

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
          const tipParts = [];
          if (n.message) tipParts.push(String(n.message));
          if (Number(n.cooldown_remaining_sec || 0) > 0) {
            tipParts.push(`cooldown ${Math.round(Number(n.cooldown_remaining_sec))}s`);
          }
          const tipAttr = tipParts.length ? ` title="${esc(tipParts.join(" — "))}"` : "";
          const showTr = transport && transport.toLowerCase() !== String(nid).toLowerCase();
          const latPart = Number.isFinite(lat) && lat > 0 ? ` · ${esc(latTxt)}` : "";
          const stateTxt = isOk ? "Ready" : "Offline";
          return `<span class="node-chip ${chipCls} mono"${tipAttr}>
            <strong>${esc(nid)}</strong>
            <span class="muted">${showTr ? `${esc(transport)} · ` : ""}${esc(freeSlots)}/${esc(maxSlots)} slots free${latPart} · ${stateTxt}</span>
          </span>`;
        })
        .join("");
      return;
    }

    if (bHealth && bHealth.backend_name) {
      const isOk = bHealth.ok !== false;
      const lat = Number(bHealth.latency_ms);
      const latPart = Number.isFinite(lat) && lat > 0 ? ` · ${Math.round(lat)}ms` : "";
      const stateTxt = isOk ? "Ready" : "Offline";
      nodesEl.innerHTML = `<span class="node-chip ${isOk ? "node-ok" : "node-err"} mono">
        <strong>${esc(bHealth.backend_name)}</strong>
        <span class="muted">${esc(bHealth.free_slots ?? 0)}/${esc(bHealth.total_slots ?? 0)} slots free${esc(latPart)} · ${stateTxt}</span>
      </span>`;
      return;
    }

    nodesEl.innerHTML = `<span class="small muted">Compute backend: <span class="mono">${esc(audit.backend || "local")}</span></span>`;
  }

  function cleanPauseReason(rawReason) {
    let txt = String(rawReason || "").trim();
    txt = txt.replace(/^(?:PROJECT_PAUSED|PAUSED)\.flag\s*:\s*/i, "").trim();
    txt = txt.replace(/^\d{4}-\d{2}-\d{2}T[\d:.]+Z?\s*\|\s*/i, "").trim();
    return txt;
  }

  function formatPauseBannerDetail(rawReason) {
    const clean = cleanPauseReason(rawReason);
    const low = clean.toLowerCase();
    if (!clean || low === "gui_owner_pause" || low === "tray_owner_pause" || low === "owner_pause") {
      return "Paused by you — solvers will finish current proofs and stop starting new ones until resumed.";
    }
    return `${clean} — solvers will finish current proofs and stop starting new ones until resumed.`;
  }

  const _INTERNAL_FLEET_FLAGS = new Set([
    "LOW_CONVERSION_COLLAPSE",
    "THROUGHPUT_ASYMMETRY",
    "WIN_HARVEST_DUE",
    "SYSTEMIC_STEP_BACK_DUE",
    "STEP_BACK_DUE",
    "PARTIAL_SPLIT_FARMING",
    "UNSYSTEMATIZED_REPEAT",
    "SYSTEMATIZATION_INCOMPLETE",
    "DOWNSTREAM_LIMIT_PARITY",
    "OWNERLESS_CLAIM_LOCKS",
    "STALE_GIT_OR_BATCH_LOCKS",
    "QUEUE_EXHAUSTION_APPROACHING",
  ]);

  function humanizeFleetFlag(rawFlag, { allServicesStopped, refresherStopped, refresherLastError }) {
    const raw = String(rawFlag || "").trim();
    if (!raw) return null;
    const code = raw.split(/[\s(]/, 1)[0].toUpperCase();
    if (_INTERNAL_FLEET_FLAGS.has(code)) return null;
    if (code === "QUEUE_STALE") {
      if (allServicesStopped) return null;
      if (!refresherStopped && !refresherLastError) return null;
      if (!refresherStopped && refresherLastError) {
        return { text: "Problem list refresh failed", cls: "badge-warn", raw };
      }
      return { text: "Problem Refresher stopped", cls: "badge-warn", raw };
    }
    if (code === "SUBMITTER_OFFLINE") {
      return allServicesStopped ? null : { text: "Proof Submitter stopped", cls: "badge-warn", raw };
    }
    const map = {
      SUBMITTER_OFFLINE_WITH_PENDING: ["Proof Submitter stopped with proofs waiting", "badge-warn"],
      OFFLINE_SUBMITTER_UNSENT: ["Unsent proofs waiting for Proof Submitter", "badge-warn"],
      QUEUE_CORRUPT: ["Problem list needs rebuild", "badge-err"],
      HANDOFF_FAILURES: ["Proof verification failed", "badge-err"],
      BACKLOG_PRESSURE: ["Upload queue backing up", "badge-warn"],
      STALE_PROCESSING: ["Proof check stuck in queue", "badge-warn"],
      REPEATED_SEND_FAILURES: ["Repeated upload failures", "badge-err"],
      SITE_UPLOAD_CAP_BACKOFF: ["Site upload cap (100 MB)", "badge-warn"],
      LOCK_COLLISION: ["Duplicate solver claim", "badge-err"],
      BACKEND_LOAD_ERROR: ["Compute backend error", "badge-err"],
      CRITIC_VERDICT_RED: ["Blind critic flagged quality issue", "badge-err"],
      CRITIC_VERDICT_YELLOW: ["Blind critic flagged caution", "badge-warn"],
      RESCUE_BLOAT: ["Rescue checkpoints accumulating without closing", "badge-warn"],
    };
    if (map[code]) {
      return { text: map[code][0], cls: map[code][1], raw };
    }
    if (code.includes("_INTERNAL_")) return null;
    const pretty = code.toLowerCase().replace(/_/g, " ");
    return {
      text: pretty ? pretty.charAt(0).toUpperCase() + pretty.slice(1) : raw,
      cls: "badge-warn",
      raw,
    };
  }

  const _INTERNAL_OVERSEER_FLAGS = new Set([
    "MILESTONE_STALL",
    "IDLE_OR_STALLED",
    "META_WORK_RATIO",
    "RERUN_SERIES_BLOAT",
    "ZERO_COMPILE_SHOPPING",
    "HIGH_COMPILE_RETRY_BURN",
    "CROSS_WINDOW_RETRY_BURN",
    "OVERSIZED_SCRATCH",
    "DOWNSTREAM_LIMIT_PARITY",
    "LONG_CLAIM",
  ]);

  function humanizeWorkerFlag(rawFlag) {
    const raw = String(rawFlag || "").trim();
    if (!raw) return null;
    const parenIdx = raw.indexOf("(");
    const head = (parenIdx >= 0 ? raw.slice(0, parenIdx) : raw.split(/\s+/, 1)[0]).trim();
    const code = head.toUpperCase();
    if (_INTERNAL_OVERSEER_FLAGS.has(code) || code.startsWith("CLAIM_OVER_")) {
      return null;
    }
    if (code === "UNCONFIGURED_WORKER") {
      return { text: "Not configured", raw };
    }
    if (code.includes("_INTERNAL_")) return null;
    const pretty = code.toLowerCase().replace(/_/g, " ");
    return pretty
      ? { text: pretty.charAt(0).toUpperCase() + pretty.slice(1), raw }
      : null;
  }

  function formatFeedAuthor(ev) {
    const k = String((ev && ev.kind) || "");
    const r = String((ev && ev.reason) || "").toLowerCase();
    if (k === "pause" || k === "resume") {
      if (r.includes("owner_pause") || r.includes("gui_") || r.includes("tray_")) return "You";
      return "Fleet";
    }
    if (k === "prune_scratch" || k === "prune_artifacts" || k.startsWith("hygiene_")) {
      return "Health Monitor";
    }
    const w = String((ev && ev.worker) || "");
    if (w === "daemon_ctl") return "Services";
    if (w === "overseer") return "Overseer";
    return w || "Fleet";
  }

  let _harnessViewMenuSig = "";

  function normHarnessKey(raw) {
    const s = String(raw || "").trim().toLowerCase();
    return s || "";
  }

  function normWorkerKey(raw) {
    let s = String(raw || "").trim().toLowerCase();
    if (s.startsWith("solver-")) s = s.slice(7);
    return s;
  }

  function getConfiguredHarnesses(data) {
    const rawPools = data && Array.isArray(data.pools)
      ? data.pools
      : data && data.pools && Array.isArray(data.pools.pools)
        ? data.pools.pools
        : [];
    const map = new Map();
    rawPools.forEach((p) => {
      if (!p || typeof p !== "object") return;
      const hk = normHarnessKey(p.harness);
      if (!hk) return;
      if (!map.has(hk)) {
        map.set(hk, { harness: hk, label: harnessLabel(hk), running: 0, total: 0, cooling: false });
      }
      const ent = map.get(hk);
      ent.running += Number(p.running_count || 0);
      ent.total += countPoolWorkers(p);
      if (p.cooling_down || (p.cooldown && typeof p.cooldown === "object")) ent.cooling = true;
    });
    return Array.from(map.values());
  }

  function resolveActiveHarnessView(data) {
    const cur = String(state.overviewHarnessView || "all").trim().toLowerCase() || "all";
    if (cur === "all") return "all";
    const configured = getConfiguredHarnesses(data);
    if (configured.length > 0 && !configured.some((h) => h.harness === cur)) {
      return "all";
    }
    if (!configured.length) return "all";
    return cur;
  }

  function setHarnessViewMenuOpen(open) {
    const menu = $("harness-view-menu");
    const btn = $("btn-harness-view");
    const isOpen = Boolean(open);
    if (menu) menu.classList.toggle("hidden", !isOpen);
    if (btn) btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
  }

  function closeHarnessViewMenu() {
    setHarnessViewMenuOpen(false);
  }

  function toggleHarnessViewMenu() {
    const menu = $("harness-view-menu");
    if (!menu) return;
    setHarnessViewMenuOpen(menu.classList.contains("hidden"));
  }

  function renderHarnessViewDropdown(data) {
    const wrap = $("harness-view-wrap");
    const btn = $("btn-harness-view");
    const lbl = $("harness-view-label");
    const dot = $("harness-view-dot");
    const menu = $("harness-view-menu");
    const isInit = Boolean(data && (data.initialized || (state.wizardProvisionDone && data.has_config)));
    const configured = getConfiguredHarnesses(data);
    if (wrap) wrap.classList.toggle("hidden", !(isInit && configured.length > 0));
    const active = resolveActiveHarnessView(data);
    const activeEntry = configured.find((h) => h.harness === active) || null;
    if (lbl) {
      lbl.textContent = active === "all" ? "Harness View: All" : `Harness View: ${harnessLabel(active)}`;
    }
    if (btn) btn.classList.toggle("is-filtered", active !== "all");
    if (dot) {
      let dotCls = "dot-all";
      if (activeEntry) {
        if (activeEntry.cooling) dotCls = "dot-warn";
        else if (activeEntry.running > 0) dotCls = "dot-ok";
        else dotCls = "dot-muted";
      }
      dot.className = `harness-view-dot ${dotCls}`;
    }
    if (menu) {
      const sig = JSON.stringify([active, configured.map((h) => [h.harness, h.running, h.total, h.cooling])]);
      if (sig !== _harnessViewMenuSig) {
        const items = [
          `<button type="button" class="palette-opt js-harness-view-opt${active === "all" ? " is-selected" : ""}" role="menuitemradio" data-harness="all" aria-checked="${active === "all" ? "true" : "false"}"><span class="harness-view-dot dot-all" aria-hidden="true"></span><span class="palette-opt-name">All Harnesses</span><span class="palette-opt-tag mono">${esc(configured.length)}</span></button>`,
        ];
        configured.forEach((h) => {
          const sel = active === h.harness;
          const dc = h.cooling ? "dot-warn" : h.running > 0 ? "dot-ok" : "dot-muted";
          items.push(
            `<button type="button" class="palette-opt js-harness-view-opt${sel ? " is-selected" : ""}" role="menuitemradio" data-harness="${esc(h.harness)}" aria-checked="${sel ? "true" : "false"}"><span class="harness-view-dot ${dc}" aria-hidden="true"></span><span class="palette-opt-name">${esc(h.label)}</span><span class="palette-opt-tag mono">${esc(h.running)}/${esc(h.total)}</span></button>`
          );
        });
        menu.innerHTML = items.join("");
        _harnessViewMenuSig = sig;
      }
    }
  }

  function setOverviewHarnessView(harnessKey, { persist = true, switchToOverview = false } = {}) {
    const raw = String(harnessKey || "all").trim().toLowerCase();
    const next = /^(?:all|[a-z0-9][a-z0-9_-]{0,40})$/.test(raw) ? raw : "all";
    state.overviewHarnessView = next;
    safeStorageSet(window.localStorage, "lts_overview_harness_view", next);
    if (persist) {
      saveUiPrefsToServer({ overview_harness_view: next }, { immediate: true });
    }
    state.criticStripSig = "";
    railRenderSigs.overseer = "";
    railRenderSigs.solver = "";
    if (switchToOverview && state.activeTab !== "overview") {
      switchTab("overview");
    }
    if (state.overview) {
      renderOverview(state.overview, { fromFilter: true });
      if (state.overviewLayout && state.overviewLayout.mode === "free") {
        applyOverviewLayout({ persist: false, skipServer: true });
      }
    }
    return next;
  }

  function renderOverview(data, opts = {}) {
    clearBootPending();
    if (data && data.harness_models && typeof data.harness_models === "object") {
      state.harnessModels = data.harness_models;
    }
    if (!(opts && opts.fromCache)) {
      saveOverviewCache(data);
    }
    const audit = data.audit || {};
    const host = audit.host || {};
    const budget = data.budget || {};
    const gate = data.compile_gate || {};
    const sub = audit.submitter || {};
    const handoff = sub.handoff || {};
    const batch = sub.batch || {};
    const ref = audit.refresher || {};
    const { isBlockedExternal: fleetBlockedExt, isPaused, pauseReason, isProjectPaused } =
      resolvePauseState(data);
    const armInfo = getArmadaState(data);
    renderArmadaOverview(data);

    const isInit = Boolean(data.initialized || (state.wizardProvisionDone && data.has_config));
    const overviewRemoteOnly =
      Boolean(data.has_config) &&
      (data.uses_local_compute === false ||
        (data.uses_local_compute === undefined &&
          state.overview &&
          state.overview.uses_local_compute === false));
    if (isInit) {
      toggleHidden("topbar-speed", overviewRemoteOnly);
    } else if (overviewRemoteOnly) {
      toggleHidden("topbar-speed", true);
    }
    toggleHidden("ov-uninit-hero", isInit);
    toggleHidden("ov-live-content", !isInit);
    syncOverviewWideLayout();
    toggleHidden("settings-uninit-banner", Boolean(data.has_config));
    toggleHidden("overview-paused-banner", !isPaused);
    const clearProjPauseBtn = $("btn-banner-clear-project-pause");
    if (clearProjPauseBtn) clearProjPauseBtn.hidden = !isProjectPaused;
    toggleHidden("btn-banner-clear-project-pause", !isProjectPaused);
    if (isPaused) {
      setText(
        "paused-banner-title",
        isProjectPaused ? "Fleet is Project-Paused" : "Fleet is Paused"
      );
      setText("paused-banner-detail", formatPauseBannerDetail(pauseReason));
    }

    const activeHarness = resolveActiveHarnessView(data);
    const isFiltered = activeHarness !== "all";
    const hLabel = isFiltered ? harnessLabel(activeHarness) : "";
    const allPoolsForFilter = Array.isArray(data.pools)
      ? data.pools
      : data.pools && Array.isArray(data.pools.pools)
        ? data.pools.pools
        : [];
    const harnessPoolList = isFiltered
      ? allPoolsForFilter.filter((p) => p && normHarnessKey(p.harness) === activeHarness)
      : allPoolsForFilter;
    const harnessPoolNames = new Set(
      harnessPoolList.map((p) => String(p.name || "default").trim().toLowerCase())
    );
    const allWorkersRaw = Array.isArray(audit.workers) ? audit.workers : [];
    const isUncfgWorkerObj = (w) =>
      Array.isArray(w && w.flags) && w.flags.includes("UNCONFIGURED_WORKER");
    const harnessWorkers = isFiltered
      ? allWorkersRaw.filter(
          (w) => w && !isUncfgWorkerObj(w) && normHarnessKey(w.harness) === activeHarness
        )
      : allWorkersRaw;
    const harnessWorkerIds = new Set();
    harnessPoolList.forEach((p) => {
      (Array.isArray(p.worker_names) ? p.worker_names : []).forEach((wn) => {
        const nk = normWorkerKey(wn);
        if (nk) harnessWorkerIds.add(nk);
      });
    });
    harnessWorkers.forEach((w) => {
      const nk = normWorkerKey(w.worker);
      if (nk) harnessWorkerIds.add(nk);
    });
    renderHarnessViewDropdown(data);
    const liveWrapEl = $("ov-live-content");
    if (liveWrapEl && liveWrapEl.classList) {
      liveWrapEl.classList.toggle("is-harness-filtered", isFiltered);
    }
    toggleHidden("ov-hero-external", isFiltered);
    toggleHidden("ov-card-services", isFiltered);

    const workersForBanner = harnessWorkers;
    const coolingWorkers = workersForBanner.filter((w) => w && (w.state === "QUOTA_COOLDOWN" || w.cooldown));
    const liveStatusBanner = $("ov-live-status-banner");
    const clearCooldownBannerBtn = $("btn-banner-clear-cooldown");
    if (liveStatusBanner) {
      const rtBanner = data.realtime_metrics && typeof data.realtime_metrics === "object" ? data.realtime_metrics : {};
      const servicesUpNow = Number((audit.daemons && audit.daemons.running_count) || 0) > 0;
      const poolsForBanner = isFiltered ? harnessPoolList : allPoolsForFilter;
      const anyCliActiveNow = isFiltered
        ? poolsForBanner.some(
            (p) =>
              p &&
              Array.isArray(p.workers) &&
              p.workers.some((w) => w && w.running && w.mode === "cli_dispatch")
          ) || poolsForBanner.some((p) => p && p.mode === "cli_dispatch" && Number(p.running_count || 0) > 0)
        : Number(rtBanner.active_cli_solvers_count ?? 0) > 0 ||
          poolsForBanner.some(
            (p) =>
              p &&
              Array.isArray(p.workers) &&
              p.workers.some((w) => w && w.running && w.mode === "cli_dispatch")
          );
      const anyMcpActiveNow = isFiltered
        ? workersForBanner.some(
            (w) =>
              w &&
              (Array.isArray(w.active_claims) && w.active_claims.length > 0 ||
                Boolean(w.active_compile_slot) ||
                (w.idle_min !== null && w.idle_min !== undefined && Number(w.idle_min) < 15))
          )
        : Number(rtBanner.active_mcp_solvers_count ?? 0) > 0;
      const idleNoSolvers =
        !isPaused &&
        !fleetBlockedExt &&
        servicesUpNow &&
        !anyCliActiveNow &&
        !anyMcpActiveNow;
      const authWaitingMap =
        audit.hygiene && audit.hygiene.auth_waiting_pools && typeof audit.hygiene.auth_waiting_pools === "object"
          ? audit.hygiene.auth_waiting_pools
          : {};
      const authWaitingEntries = Object.values(authWaitingMap).filter(
        (v) =>
          v &&
          typeof v === "object" &&
          (!isFiltered || normHarnessKey(v.harness) === activeHarness)
      );
      if (clearCooldownBannerBtn) {
        clearCooldownBannerBtn.hidden = true;
        toggleHidden("btn-banner-clear-cooldown", true);
      }
      if (idleNoSolvers && authWaitingEntries.length > 0) {
        const harnessNames = Array.from(
          new Set(
            authWaitingEntries
              .map((e) => harnessLabel(String(e.harness || "")))
              .filter(Boolean)
          )
        );
        const waitingHarnessLabel = harnessNames.length > 0 ? harnessNames.join(" / ") : (isFiltered ? hLabel : "AI");
        liveStatusBanner.className = "banner banner-warn";
        setText("ov-live-status-title", `Waiting for ${waitingHarnessLabel} sign-in`);
        setText(
          "ov-live-status-detail",
          "Account sign-in expired or switched. Solvers and Overseer will resume automatically within seconds after you sign in."
        );
        toggleHidden("ov-live-status-banner", false);
      } else if (idleNoSolvers && (coolingWorkers.length === 0 || coolingWorkers.length < workersForBanner.length)) {
        const daemonsBtnLive = $("btn-daemons-toggle");
        const startLbl =
          !isFiltered && daemonsBtnLive && daemonsBtnLive.dataset && daemonsBtnLive.dataset.action === "start_fleet" && daemonsBtnLive.textContent
            ? daemonsBtnLive.textContent.trim()
            : "";
        const partialCoolNote = coolingWorkers.length > 0
          ? ` (${coolingWorkers.length} solver${coolingWorkers.length === 1 ? "" : "s"} currently cooling down)`
          : "";
        const actionHint = isFiltered
          ? `Start the ${hLabel} pool below to begin solving.`
          : startLbl
            ? `Click ${startLbl} to begin solving.`
            : "Start a solver pool or open Prompts to begin solving.";
        liveStatusBanner.className = "banner banner-info";
        setText("ov-live-status-title", isFiltered ? `No ${hLabel} solvers running` : "No solvers running");
        setText("ov-live-status-detail", `Background services are live, but no ${isFiltered ? `${hLabel} ` : ""}solver is currently running${partialCoolNote}. ${actionHint}`);
        toggleHidden("ov-live-status-banner", false);
      } else {
        toggleHidden("ov-live-status-banner", true);
      }
      if (typeof syncAllRailGeometry === "function") syncAllRailGeometry();
    }

    // Dual Summary Cards: This Fleet (Realtime, closed-only) vs. LeftToSolve.com (Attributed)
    const vel = data.verified_solves_per_hour || audit.verified_solves_per_hour || {};
    const fleetVel = vel.fleet || {};
    const rt = data.realtime_metrics && typeof data.realtime_metrics === "object" ? data.realtime_metrics : {};
    const rtClosing = rt.closing_solves_per_hour && typeof rt.closing_solves_per_hour === "object" ? rt.closing_solves_per_hour : {};
    const rtSolves = rt.solves_per_hour || {};

    // Resolve per-harness velocity slice (using backend by_harness when present, or aggregating worker slices)
    let hVel = null;
    if (isFiltered) {
      if (vel.by_harness && typeof vel.by_harness[activeHarness] === "object") {
        hVel = vel.by_harness[activeHarness];
      } else {
        const agg = {
          total: 0, closing_total: 0, direct_roots_total: 0, unclosed_partial_total: 0,
          queued_verified_total: 0,
          closing_counts: { "1h": 0, "4h": 0, "24h": 0 },
          queued_verified_counts: { "1h": 0, "4h": 0, "24h": 0 },
          act_sums: { "1h": 0, "4h": 0, "24h": 0 },
          n: 0,
        };
        harnessWorkers.forEach((w) => {
          const wv = (w && w.verified_solves_per_hour) || {};
          agg.total += Number(wv.total || 0);
          agg.closing_total += Number(wv.closing_total ?? wv.total ?? 0);
          agg.direct_roots_total += Number(wv.direct_roots_total || 0);
          agg.unclosed_partial_total += Number(wv.unclosed_partial_total || 0);
          agg.queued_verified_total += Number(wv.queued_verified_total || 0);
          const cc = wv.closing_counts || {};
          const qc = wv.queued_verified_counts || {};
          const ah = wv.active_hours || {};
          ["1h", "4h", "24h"].forEach((k) => {
            agg.closing_counts[k] += Number(cc[k] || 0);
            agg.queued_verified_counts[k] += Number(qc[k] || 0);
            agg.act_sums[k] += ah[k] !== undefined && ah[k] !== null ? Number(ah[k]) : (k === "1h" ? 1 : k === "4h" ? 4 : 24);
          });
          agg.n += 1;
        });
        const calcRate = (cnt, win) => {
          const maxH = win === "1h" ? 1 : win === "4h" ? 4 : 24;
          const avgH = agg.n > 0 ? agg.act_sums[win] / agg.n : maxH;
          return avgH >= 1 / 60 ? Math.round((cnt / avgH) * 100) / 100 : 0;
        };
        hVel = {
          total: agg.total,
          closing_total: agg.closing_total,
          direct_roots_total: agg.direct_roots_total,
          closed_steps_total: Math.max(0, agg.closing_total - agg.direct_roots_total),
          unclosed_partial_total: agg.unclosed_partial_total,
          queued_verified_total: agg.queued_verified_total,
          closing_1h: calcRate(agg.closing_counts["1h"], "1h"),
          closing_4h: calcRate(agg.closing_counts["4h"], "4h"),
          closing_24h: calcRate(agg.closing_counts["24h"], "24h"),
          effective_closing_1h: calcRate(agg.closing_counts["1h"] + agg.queued_verified_counts["1h"], "1h"),
          effective_closing_4h: calcRate(agg.closing_counts["4h"] + agg.queued_verified_counts["4h"], "4h"),
          effective_closing_24h: calcRate(agg.closing_counts["24h"] + agg.queued_verified_counts["24h"], "24h"),
        };
      }
    }

    const pickRate = (win) => {
      if (isFiltered && hVel) {
        return Number(hVel[`closing_${win}`] ?? hVel[win] ?? 0);
      }
      if (rtClosing[win] !== undefined && rtClosing[win] !== null) return Number(rtClosing[win]);
      const ck = `closing_${win}`;
      if (fleetVel[ck] !== undefined && fleetVel[ck] !== null) return Number(fleetVel[ck]);
      if (rtSolves[win] !== undefined && rtSolves[win] !== null) return Number(rtSolves[win]);
      return Number(fleetVel[win] ?? 0);
    };
    const rate1h = pickRate("1h");
    const rate4h = pickRate("4h");
    const rate24h = pickRate("24h");
    const closingTotal = isFiltered && hVel
      ? Number(hVel.closing_total ?? hVel.total ?? 0)
      : rt.closing_total !== undefined && rt.closing_total !== null
        ? Number(rt.closing_total)
        : fleetVel.closing_total !== undefined && fleetVel.closing_total !== null
          ? Number(fleetVel.closing_total)
          : Number(rt.local_verified_total ?? fleetVel.total_verified ?? 0);
    const directRoots = isFiltered && hVel
      ? Number(hVel.direct_roots_total ?? 0)
      : rt.direct_roots_total !== undefined && rt.direct_roots_total !== null
        ? Number(rt.direct_roots_total)
        : Number(fleetVel.direct_roots_total ?? 0);
    const closedSteps = isFiltered && hVel
      ? Number(hVel.closed_steps_total ?? Math.max(0, closingTotal - directRoots))
      : rt.closed_steps_total !== undefined && rt.closed_steps_total !== null
        ? Number(rt.closed_steps_total)
        : fleetVel.closed_steps_total !== undefined && fleetVel.closed_steps_total !== null
          ? Number(fleetVel.closed_steps_total)
          : Math.max(0, closingTotal - directRoots);
    const unclosedLegacy = isFiltered && hVel
      ? Number(hVel.unclosed_partial_total ?? 0)
      : rt.unclosed_partial_total !== undefined && rt.unclosed_partial_total !== null
        ? Number(rt.unclosed_partial_total)
        : Number(fleetVel.unclosed_partial_total ?? 0);
    const queuedVerifiedTotal = isFiltered && hVel
      ? Number(hVel.queued_verified_total ?? 0)
      : Number(
          rt.queued_verified_total !== undefined && rt.queued_verified_total !== null
            ? rt.queued_verified_total
            : (fleetVel.queued_verified_total ?? 0)
        );
    const effRate1h = isFiltered && hVel
      ? Number(hVel.effective_closing_1h ?? rate1h)
      : Number(
          rt.effective_closing_1h !== undefined && rt.effective_closing_1h !== null
            ? rt.effective_closing_1h
            : (fleetVel.effective_closing_1h ?? rate1h)
        );
    const effRate4h = isFiltered && hVel
      ? Number(hVel.effective_closing_4h ?? rate4h)
      : Number(
          rt.effective_closing_4h !== undefined && rt.effective_closing_4h !== null
            ? rt.effective_closing_4h
            : (fleetVel.effective_closing_4h ?? rate4h)
        );
    const effRate24h = isFiltered && hVel
      ? Number(hVel.effective_closing_24h ?? rate24h)
      : Number(
          rt.effective_closing_24h !== undefined && rt.effective_closing_24h !== null
            ? rt.effective_closing_24h
            : (fleetVel.effective_closing_24h ?? rate24h)
        );
    const siteBackoff =
      (rt.site_upload_backoff && typeof rt.site_upload_backoff === "object" ? rt.site_upload_backoff : null) ||
      (audit.site_upload_backoff && typeof audit.site_upload_backoff === "object" ? audit.site_upload_backoff : null) ||
      null;
    let activeSolvers = Number(rt.active_solvers_count ?? 0);
    let activeCliSolvers = Number(rt.active_cli_solvers_count ?? 0);
    let activeMcpSolvers = Number(rt.active_mcp_solvers_count ?? 0);
    let cfgWorkers = Number(rt.configured_workers_count ?? 0);
    let activeClaims = Number(rt.active_claims_count ?? 0);
    let localQTotal = Number(rt.local_queue_count ?? 0);
    let checks1hFleet = Number(
      rt.checks_1h !== undefined && rt.checks_1h !== null ? rt.checks_1h : (audit.checks_1h || 0)
    );
    let checksPass1hFleet = Number(
      rt.checks_pass_1h !== undefined && rt.checks_pass_1h !== null ? rt.checks_pass_1h : (audit.checks_pass_1h || 0)
    );
    if (isFiltered) {
      cfgWorkers = Math.max(
        harnessWorkers.length,
        harnessPoolList.reduce((acc, p) => acc + countPoolWorkers(p), 0)
      );
      activeCliSolvers = 0;
      activeMcpSolvers = 0;
      harnessPoolList.forEach((p) => {
        if (p.mode === "cli_dispatch" || CLI_DISPATCH_HARNESSES.has(normHarnessKey(p.harness))) {
          activeCliSolvers += Number(p.running_count || 0);
        }
      });
      activeClaims = harnessWorkers.reduce(
        (acc, w) => acc + (Array.isArray(w.active_claims) ? w.active_claims.length : 0),
        0
      );
      activeSolvers = activeCliSolvers;
      if (!activeCliSolvers) {
        activeMcpSolvers = harnessWorkers.filter(
          (w) =>
            (Array.isArray(w.active_claims) && w.active_claims.length > 0) ||
            Boolean(w.active_compile_slot) ||
            (w.idle_min !== null && w.idle_min !== undefined && Number(w.idle_min) < 15)
        ).length;
        activeSolvers = activeMcpSolvers;
      }
      localQTotal = queuedVerifiedTotal;
      checks1hFleet = harnessWorkers.reduce(
        (acc, w) => acc + Number((w.window_stats && w.window_stats.checks_1h) || 0),
        0
      );
      checksPass1hFleet = harnessWorkers.reduce(
        (acc, w) => acc + Number((w.window_stats && w.window_stats.checks_pass_1h) || 0),
        0
      );
    }
    const checksPassPct = checks1hFleet > 0 ? Math.round((checksPass1hFleet / checks1hFleet) * 100) : 0;

    setText("ov-hero-internal-title", isFiltered ? `${hLabel} Fleet` : "This Fleet");

    // Tile 1: Closed Proofs
    setText("ov-solves-total", fmtNumber(closingTotal));
    bumpOnIncrease("ov-solves-total", "solves_total", closingTotal);
    const closedTile = $("ov-tile-closed-proofs");
    if (closedTile) closedTile.classList.toggle("hero-ok", closingTotal > 0 || queuedVerifiedTotal > 0);
    const closedSubParts = [
      `${fmtNumber(directRoots)} direct root${directRoots === 1 ? "" : "s"}`,
      `${fmtNumber(closedSteps)} closed step${closedSteps === 1 ? "" : "s"}`,
    ];
    if (queuedVerifiedTotal > 0) {
      closedSubParts.push(`${fmtNumber(queuedVerifiedTotal)} verified locally (waiting to upload)`);
    }
    if (unclosedLegacy > 0) closedSubParts.push(`${fmtNumber(unclosedLegacy)} legacy unclosed`);
    setText("ov-local-proofs-sub", closedSubParts.join(" · "));

    // Tile 2: Closing Rate (1h)
    const showEffRate = queuedVerifiedTotal > 0 && (effRate1h > rate1h || effRate4h > rate4h);
    const dispRate1h = showEffRate ? effRate1h : rate1h;
    const dispRate4h = showEffRate ? effRate4h : rate4h;
    const dispRate24h = showEffRate ? effRate24h : rate24h;
    setText("ov-solves-1h", fmtRate(dispRate1h));
    const checks1hEl = $("ov-checks-1h");
    if (checks1hEl) {
      checks1hEl.textContent = `${fmtNumber(checks1hFleet)} checks/hr`;
      checks1hEl.title = checks1hFleet > 0
        ? `${fmtNumber(checksPass1hFleet)} of ${fmtNumber(checks1hFleet)} Lean checks passed (${checksPassPct}%) in the last hour`
        : "No Lean proof checks in the last hour";
    }
    const closingRateTile = $("ov-tile-closing-rate");
    if (closingRateTile) closingRateTile.classList.toggle("hero-ok", Number.isFinite(dispRate1h) && dispRate1h > 0);
    const rateSubEl = $("ov-closing-rate-sub");
    if (rateSubEl) {
      const passBit = checks1hFleet > 0 ? ` &middot; <span class="mono">${esc(checksPassPct)}% pass</span>` : "";
      const capBit = showEffRate
        ? ` &middot; incl. ${esc(fmtNumber(queuedVerifiedTotal))} ${siteBackoff && siteBackoff.active && siteBackoff.reason === "site_pending_cap" ? "waiting on site cap" : "waiting to upload"}`
        : "";
      rateSubEl.innerHTML = `4h: <span class="mono" id="ov-solves-4h">${esc(fmtRate(dispRate4h))}</span> &middot; 24h: <span class="mono" id="ov-solves-24h">${esc(fmtRate(dispRate24h))}</span>${passBit}${capBit}`;
    } else {
      setText("ov-solves-4h", fmtRate(dispRate4h));
      setText("ov-solves-24h", fmtRate(dispRate24h));
    }

    // Tile 3: Active & Rescues
    const rescueCountFallback =
      data.rescue_count !== undefined
        ? Number(data.rescue_count || 0)
        : Number(audit.rescue_count || 0);
    const rescRawAll =
      (data.rescue_summary && typeof data.rescue_summary === "object" ? data.rescue_summary : null) ||
      (rt.rescue_summary && typeof rt.rescue_summary === "object" ? rt.rescue_summary : null) ||
      (audit.rescue_summary && typeof audit.rescue_summary === "object" ? audit.rescue_summary : null) ||
      null;
    const conv6All =
      (rt.conversion_6h && typeof rt.conversion_6h === "object" && Object.keys(rt.conversion_6h).length
        ? rt.conversion_6h
        : null) ||
      ((audit.conversion && typeof audit.conversion === "object" ? audit.conversion["6h"] : null) || {});
    const conv6 = isFiltered
      ? ((conv6All.by_harness && typeof conv6All.by_harness[activeHarness] === "object")
          ? conv6All.by_harness[activeHarness]
          : {})
      : conv6All;
    const resc6 = conv6 && conv6.rescues && typeof conv6.rescues === "object" ? conv6.rescues : {};
    const rescRaw = isFiltered
      ? ((rescRawAll && rescRawAll.by_harness && typeof rescRawAll.by_harness[activeHarness] === "object")
          ? { ...rescRawAll.by_harness[activeHarness], cap: rescRawAll.cap ?? 150 }
          : null)
      : rescRawAll;
    const rescOpen = rescRaw ? Number(rescRaw.open ?? 0) : (isFiltered ? null : rescueCountFallback);
    const rescCap = rescRaw ? Number(rescRaw.cap ?? 150) : Number((rescRawAll && rescRawAll.cap) ?? 150);
    const rescHydr6 = rescRaw && rescRaw.hydrated_6h !== undefined ? Number(rescRaw.hydrated_6h) : Number(resc6.hydrated || 0);
    const rescClosed6 = rescRaw && rescRaw.closed_6h !== undefined ? Number(rescRaw.closed_6h) : Number(resc6.solves || 0);
    setText("ov-local-active", `${activeSolvers} / ${cfgWorkers} active`);
    const modeBreakdown =
      !isFiltered &&
      rt.active_cli_solvers_count !== undefined &&
      rt.active_mcp_solvers_count !== undefined &&
      activeCliSolvers > 0 &&
      activeMcpSolvers > 0
        ? ` (${activeCliSolvers} CLI · ${activeMcpSolvers} MCP)`
        : "";
    const rescTail = rescHydr6 > 0 ? ` (${rescClosed6}/${rescHydr6} closed)` : "";
    const rescPart = rescOpen === null
      ? "— rescues"
      : `${fmtNumber(rescOpen)}/${fmtNumber(rescCap)} rescues${rescTail}`;
    setText(
      "ov-local-queue-sub",
      `${activeClaims} claim${activeClaims === 1 ? "" : "s"}${modeBreakdown} · ${localQTotal} local queue · ${rescPart}`
    );

    // Tile 4: Quality & Conversion (6h)
    const critic = audit.step_back_critic && typeof audit.step_back_critic === "object" ? audit.step_back_critic : null;
    const criticMatchesHarness = !isFiltered || String((critic && critic.majority_harness) || "").trim().toLowerCase() === activeHarness;
    const qualityTile = $("ov-tile-quality");
    const qualitySubEl = $("ov-quality-sub");
    const c6Claims = Number(conv6.claims || 0);
    const c6Solves = Number(conv6.solves || 0);
    const c6Rate = conv6.conversion_rate !== undefined && conv6.conversion_rate !== null
      ? Number(conv6.conversion_rate)
      : (c6Claims > 0 ? c6Solves / c6Claims : null);
    if (qualityTile) {
      qualityTile.classList.remove("hero-ok", "hero-warn", "hero-err");
    }
    if (critic && critic.health && criticMatchesHarness) {
      const ch = String(critic.health).toUpperCase();
      const badPct = Math.round(Number(((critic.metrics || {}).weighted_bad_submit_rate) || 0) * 100);
      setText("ov-quality-val", `Critic: ${ch}`);
      setText("ov-quality-sec", `${badPct}% bad`);
      if (qualityTile) {
        if (ch === "GREEN") qualityTile.classList.add("hero-ok");
        else if (ch === "YELLOW") qualityTile.classList.add("hero-warn");
        else if (ch === "RED") qualityTile.classList.add("hero-err");
      }
    } else if (c6Claims > 0 && c6Rate !== null) {
      setText("ov-quality-val", `${(c6Rate * 100).toFixed(1)}%`);
      setText("ov-quality-sec", "claim→close");
      if (qualityTile && c6Rate >= 0.25) qualityTile.classList.add("hero-ok");
    } else {
      setText("ov-quality-val", "Pending");
      setText("ov-quality-sec", "");
    }
    if (qualitySubEl) {
      const qParts = [];
      if (c6Claims > 0 && c6Rate !== null) {
        qParts.push(`${(c6Rate * 100).toFixed(1)}% claim→close (${fmtNumber(c6Solves)}/${fmtNumber(c6Claims)})`);
      }
      if (rescHydr6 > 0) {
        qParts.push(`${fmtNumber(rescClosed6)}/${fmtNumber(rescHydr6)} rescues`);
      }
      qualitySubEl.textContent = qParts.length ? qParts.join(" · ") : (isFiltered ? `No ${hLabel} claims in 6h` : "Waiting for claims & audit");
      const qTipParts = [];
      if (critic && criticMatchesHarness && critic.pathology && critic.pathology !== "none") qTipParts.push(`Pathology: ${critic.pathology}`);
      const cRunner = critic && criticMatchesHarness && critic.runner && typeof critic.runner === "object" ? critic.runner : null;
      if (cRunner && (cRunner.model || cRunner.effort)) {
        const rModel = String(cRunner.model || "default");
        const rEffort = String(cRunner.effort || "high");
        const rHarness = cRunner.harness ? `${harnessLabel(cRunner.harness)} · ` : "";
        qTipParts.push(`Critic runner: ${rHarness}${rModel} (${rEffort})`);
      }
      if (conv6.events_coverage_hours !== undefined && conv6.events_coverage_hours !== null) {
        qTipParts.push(`Event history coverage: ${conv6.events_coverage_hours}h`);
      }
      qualitySubEl.title = qTipParts.join(" · ");
    }
    if (qualityTile && !qualityTile._criticScrollBound && typeof qualityTile.addEventListener === "function") {
      qualityTile._criticScrollBound = true;
      qualityTile.style.cursor = "pointer";
      qualityTile.title = "Jump to Blind Step-Back Critic details";
      qualityTile.addEventListener("click", () => {
        const targetStrip = $("ov-critic-strip");
        if (targetStrip && typeof targetStrip.scrollIntoView === "function") {
          targetStrip.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      });
    }
    if ("server_code_stale" in data) {
      toggleHidden("server-stale-banner", !data.server_code_stale);
    }

    const rtSub = $("ov-rt-sub");
    if (rtSub) {
      rtSub.textContent = isFiltered ? `Closed-only pipeline · ${hLabel}` : "Closed-only pipeline";
    }

    // External (Attributed on lefttosolve.com/a/<handle>)
    const ext = data.external_profile && typeof data.external_profile === "object" ? data.external_profile : {};
    const extStatus = String(ext.status || "unconfigured");
    const extHandle = String(ext.handle || data.github_handle || "").trim();
    const extLink = $("ov-ext-handle-link");
    if (extLink) {
      if (extHandle && ext.profile_url) {
        extLink.textContent = `@${extHandle}`;
        extLink.href = String(ext.profile_url);
        extLink.classList.remove("hidden");
      } else {
        extLink.classList.add("hidden");
      }
    }
    function formatSiteRecordAsOf(raw) {
      const s = String(raw || "").trim();
      const m = s.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s*UTC$/i);
      if (!m) return s;
      const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || "00"}Z`;
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return s;
      const now = new Date();
      const sameDay =
        d.getFullYear() === now.getFullYear() &&
        d.getMonth() === now.getMonth() &&
        d.getDate() === now.getDate();
      const timeStr = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      if (sameDay) return timeStr;
      const dateStr = d.toLocaleDateString([], { month: "short", day: "numeric" });
      return `${dateStr}, ${timeStr}`;
    }

    const extMeta = $("ov-ext-sync-meta");
    if (extMeta) {
      extMeta.classList.remove("hero-meta-stale");
      const recLocal = ext.record_as_of ? formatSiteRecordAsOf(ext.record_as_of) : "";
      const fetchTip = ext.age_sec != null
        ? `Fetched ${fmtSec(ext.age_sec)} ago from lefttosolve.com`
        : "From lefttosolve.com profile";
      extMeta.title = ext.record_as_of
        ? `Site snapshot timestamp: ${ext.record_as_of}. ${fetchTip}.`
        : fetchTip;
      if (extStatus === "unconfigured") {
        extMeta.textContent = "Connect GitHub in Settings";
      } else if (ext.refreshing && ext.earned_points == null) {
        extMeta.textContent = "Syncing profile...";
      } else if (extStatus === "stale" || ext.error) {
        extMeta.classList.add("hero-meta-stale");
        if (ext.age_sec != null) {
          const ageTxt = `cached ${fmtSec(ext.age_sec)} ago`;
          extMeta.textContent = recLocal
            ? `Site record ${recLocal} (${ageTxt})`
            : `Sync unavailable (${ageTxt})`;
        } else if (ext.earned_points != null) {
          extMeta.textContent = recLocal
            ? `Site record ${recLocal} (stale)`
            : "Sync unavailable (stale)";
        } else {
          extMeta.textContent = "Sync unavailable";
        }
      } else if (recLocal) {
        extMeta.textContent = `Site record ${recLocal}`;
      } else if (ext.age_sec != null) {
        extMeta.textContent = `Synced ${fmtSec(ext.age_sec)} ago`;
      } else {
        extMeta.textContent = "Waiting for sync";
      }
    }

    const earnedPts = ext.earned_points;
    setText("ov-earned-points", earnedPts != null ? fmtNumber(earnedPts) : "--");
    if (ext.rank != null) {
      setText(
        "ov-earned-points-sub",
        ext.rank_of != null && Number(ext.rank_of) > 0
          ? `Rank #${fmtNumber(ext.rank)} of ${fmtNumber(ext.rank_of)}`
          : `Rank #${fmtNumber(ext.rank)}`
      );
    } else if (extStatus === "unconfigured") {
      setText("ov-earned-points-sub", "No GitHub handle configured");
    } else if (extStatus === "error") {
      setText("ov-earned-points-sub", "Click Refresh to retry sync");
    } else {
      setText("ov-earned-points-sub", "Syncing from profile...");
    }

    setText(
      "ov-credited-proofs",
      ext.credited_proofs != null ? fmtNumber(ext.credited_proofs) : "--"
    );
    const credSubParts = [];
    if (ext.open_solved != null) credSubParts.push(`${fmtNumber(ext.open_solved)} open solved`);
    if (ext.points_awarded_proofs != null) credSubParts.push(`${fmtNumber(ext.points_awarded_proofs)} awarded`);
    if (ext.points_on_hold_proofs != null && (Number(ext.points_on_hold_proofs) > 0 || ext.points_awarded_proofs == null)) {
      credSubParts.push(`${fmtNumber(ext.points_on_hold_proofs)} on hold`);
    }
    setText(
      "ov-credited-proofs-sub",
      credSubParts.length ? credSubParts.join(" · ") : "Official profile total"
    );

    setText("ov-ext-waiting", ext.waiting_count != null ? fmtNumber(ext.waiting_count) : "--");
    setText("ov-ext-waiting-sub", ext.waiting_detail || "sent, no verdict yet");

    setText("ov-ext-leases", ext.desk_leases != null ? fmtNumber(ext.desk_leases) : "--");
    setText("ov-ext-leases-sub", "active on server desk");

    const sysSummary = data.systematization || audit.systematization || {};
    const unsystematized = Array.isArray(sysSummary.unsystematized_repeats)
      ? sysSummary.unsystematized_repeats
      : [];

    // Card 1: Resources & Proof Checker
    const ramUsed = Number(host.ram_used_gb || 0);
    const ramTotal = Number(host.ram_total_gb || 0);
    const ramAvail = Number(host.ram_avail_gb || 0);
    const ramReserve = Number(budget.ram_reserve_gb || 0);

    const modeKey = host.aggressiveness || "balanced";
    const modeMeta = SPEED_FLAVORS[modeKey];
    setText("ov-mode-badge", modeMeta ? `${modeMeta.title} — ${modeMeta.flavor}` : modeKey);
    const resSubEl = $("ov-resources-subtitle");
    if (resSubEl) {
      if (overviewRemoteOnly) {
        resSubEl.textContent = `Remote proof checking via ${audit.backend || "remote backend"}`;
      } else {
        resSubEl.innerHTML = `Live RAM headroom &amp; Lean 4 compile capacity &middot; <span id="ov-mode-badge">${esc(modeMeta ? `${modeMeta.title} — ${modeMeta.flavor}` : modeKey)}</span>`;
      }
    }
    toggleHidden("ov-local-ram-block", overviewRemoteOnly);
    toggleHidden("ov-local-cpu-strip", overviewRemoteOnly);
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
      `Reserved for system: ${ramReserve.toFixed(1)} GiB`
    );

    const activeSlotsAll = Array.isArray(gate.active_slots) ? gate.active_slots : [];
    const activeSlots = isFiltered
      ? activeSlotsAll.filter((s) => s && harnessWorkerIds.has(normWorkerKey(s.worker)))
      : activeSlotsAll;
    const waitTicketsAll = Array.isArray(gate.waiting_tickets) ? gate.waiting_tickets : [];
    const waitTickets = isFiltered
      ? waitTicketsAll.filter((t) => t && harnessWorkerIds.has(normWorkerKey(t.worker)))
      : waitTicketsAll;
    const activeN = isFiltered ? activeSlots.length : Number(gate.active_count || 0);
    const maxN = Math.max(1, Number(gate.max_slots || 1));
    const isRemoteGate = gate.source === "remote";
    setText(
      "ov-slots-text",
      isFiltered
        ? (isRemoteGate ? `${activeN} / ${maxN} active (remote · ${hLabel})` : `${activeN} / ${maxN} active (${hLabel})`)
        : (isRemoteGate ? `${activeN} / ${maxN} active (remote)` : `${activeN} / ${maxN} active`)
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

    const chipsEl = $("ov-slot-chips");
    if (chipsEl) {
      if (activeSlots.length) {
        chipsEl.innerHTML = activeSlots
          .map((s) => `<span class="slot-chip is-live mono"><span class="slot-dot" aria-hidden="true"></span>${esc(s.label)} (${esc(s.age_sec)}s)</span>`)
          .join("");
      } else if (isFiltered) {
        chipsEl.innerHTML = `<span class="small muted">Idle for ${esc(hLabel)}.</span>`;
      } else if (isRemoteGate) {
        chipsEl.innerHTML =
          activeN > 0
            ? `<span class="small muted">${esc(activeN)} remote slot(s) active on backend ${esc(audit.backend || "remote")}.</span>`
            : `<span class="small muted">Idle on remote backend (${esc(audit.backend || "remote")}).</span>`;
      } else {
        chipsEl.innerHTML = `<span class="small muted">Idle &mdash; ready to check proofs immediately.</span>`;
      }
    }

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

    const hasLoad = host.load_1m !== null && host.load_1m !== undefined;
    setText("ov-cpu-text", hasLoad ? `${host.cpus ?? "--"} cores (load ${host.load_1m})` : `${host.cpus ?? "--"} cores`);
    const leanThreads = Number(budget.lean_threads);
    const leanMemMb = Number(budget.lean_memory_mb);
    if (Number.isFinite(leanThreads) && leanThreads > 0 && Number.isFinite(leanMemMb) && leanMemMb > 0) {
      setText(
        "ov-lean-budget",
        `${leanThreads} thread${leanThreads === 1 ? "" : "s"} · ${(leanMemMb / 1024).toFixed(1)} GiB`
      );
    } else {
      setText("ov-lean-budget", "--");
    }
    setText("ov-slot-queue", String(isFiltered ? waitTickets.length : (gate.waiting_count ?? waitTickets.length)));
    renderBackendNodes(data, audit);

    // Card 2: Proofs
    const isPrMode = data.submission_mode === "pr";
    setText("ov-sub-mode", isPrMode ? "Pull Requests" : "Fast signed upload");
    toggleHidden("ov-tile-site-receipts", isPrMode);
    toggleHidden("ov-tile-sent-prs", !isPrMode);
    const hHo = isFiltered && handoff.by_harness && typeof handoff.by_harness[activeHarness] === "object"
      ? handoff.by_harness[activeHarness]
      : null;
    const hoDoneEl = $("ov-ho-done");
    if (isFiltered) {
      if (hoDoneEl) {
        hoDoneEl.textContent = hHo ? fmtNumber(Number(hHo.done || 0)) : "--";
        hoDoneEl.title = hHo
          ? `${fmtNumber(Number(hHo.done_proofs || 0))} proof record(s) across ${fmtNumber(Number(hHo.done || 0))} completed ${hLabel} bundle(s)`
          : `Waiting for ${hLabel} per-harness handoff counts`;
      }
      setText("ov-ho-pending", hHo ? String(hHo.pending || 0) : "--");
      setText("ov-ho-proc", hHo ? String(hHo.processing || 0) : "--");
      setText("ov-ho-raced", hHo ? String(hHo.raced || 0) : "--");
      setText("ov-ho-failed", hHo ? String(hHo.failed || 0) : "--");
      const hAcceptedN = hVel ? Number(hVel.total ?? hVel.closing_total ?? 0) : 0;
      const siteRecEl = $("ov-site-receipts");
      if (siteRecEl) {
        siteRecEl.textContent = fmtNumber(hAcceptedN);
        siteRecEl.title = `${fmtNumber(hAcceptedN)} verified proof(s) attributed to ${hLabel}`;
      }
      setText("ov-site-rejected", Number(batch.site_rejected || 0) > 0 ? "--" : "0");
      setText("ov-sent-prs", "--");
      setText("ov-batch-queue", `${fmtNumber(queuedVerifiedTotal)} queued`);
    } else {
      const hoDoneBundles = Number(handoff.done || 0);
      if (hoDoneEl) {
        hoDoneEl.textContent = fmtNumber(hoDoneBundles);
        hoDoneEl.title =
          handoff.done_proofs !== undefined && handoff.done_proofs !== null
            ? `${fmtNumber(handoff.done_proofs)} proof record(s) across ${fmtNumber(hoDoneBundles)} completed bundle(s)`
            : `${fmtNumber(hoDoneBundles)} completed bundle(s)`;
      }
      setText("ov-ho-pending", String(handoff.pending || 0));
      setText("ov-ho-proc", String(handoff.processing || 0));
      setText("ov-ho-raced", String(handoff.raced || 0));
      setText("ov-ho-failed", String(handoff.failed || 0));

      const proofReceiptsN =
        batch.site_proof_receipts !== undefined && batch.site_proof_receipts !== null
          ? Number(batch.site_proof_receipts)
          : Number(batch.site_receipts || 0);
      const redReceiptsN = Number(batch.site_reduction_receipts || 0);
      const siteRecEl = $("ov-site-receipts");
      if (siteRecEl) {
        siteRecEl.textContent = fmtNumber(proofReceiptsN);
        siteRecEl.title = redReceiptsN > 0
          ? `${fmtNumber(proofReceiptsN)} proof files accepted (+${fmtNumber(redReceiptsN)} reduction files)`
          : `${fmtNumber(proofReceiptsN)} proof files accepted`;
      }
      bumpOnIncrease("ov-site-receipts", "site_receipts", proofReceiptsN);
      setText("ov-site-rejected", String(batch.site_rejected || 0));
      setText("ov-sent-prs", String(batch.sent_prs || 0));
      const batchSending = Number(batch.sending || 0);
      setText(
        "ov-batch-queue",
        batchSending > 0
          ? `${batch.queue || 0} queued · ${batchSending} sending`
          : `${batch.queue || 0} queued`
      );
    }
    const refAgeEl = $("ov-refresher-age");
    if (refAgeEl) {
      const ages = [];
      if (ref.tree_age_sec != null && Number.isFinite(Number(ref.tree_age_sec))) {
        ages.push(Number(ref.tree_age_sec));
      }
      if (ref.root_age_sec != null && Number.isFinite(Number(ref.root_age_sec))) {
        ages.push(Number(ref.root_age_sec));
      }
      if (ages.length) {
        const freshAge = Math.min(...ages);
        refAgeEl.textContent = `Problem list updated ${fmtSec(freshAge)} ago`;
        refAgeEl.title = `tree ${fmtSec(ref.tree_age_sec)} · root ${fmtSec(ref.root_age_sec)}`;
      } else {
        refAgeEl.textContent = "Problem list not fetched yet";
        refAgeEl.title = "";
      }
    }

    const daemonsArr =
      audit.daemons && Array.isArray(audit.daemons.daemons) ? audit.daemons.daemons : [];
    const someRunning = daemonsArr.some((d) => d && (d.running || d.external));
    const allServicesStopped =
      daemonsArr.length > 0 && daemonsArr.every((d) => d && !d.running && !d.external);
    const refDaemon = daemonsArr.find(
      (d) => d && (d.name === "refresher" || d.kind === "refresher")
    );
    const refresherStopped = Boolean(refDaemon && !refDaemon.running && !refDaemon.external);

    renderDaemonList(
      $("ov-daemon-list"),
      daemonsArr,
      sub.heartbeats || {},
      {
        refresher: ref,
        hygiene: data.hygiene || null,
        initialized: Boolean(data.initialized),
        showStartButtons: someRunning,
      }
    );

    // Card 3: Worker Pools (auto-hidden when single non-CLI pool in All view)
    renderPoolsList(data, { ...opts, activeHarness, poolsOverride: harnessPoolList });
    const rawPools = harnessPoolList;
    const multiPool = rawPools.length > 1;
    const runtimeByWorker = new Map();
    rawPools.forEach((p) => {
      if (!p || typeof p !== "object") return;
      const pName = String(p.name || "default").trim().toLowerCase();
      const rtWorkers = Array.isArray(p.runtime_workers)
        ? p.runtime_workers
        : Array.isArray(p.workers)
          ? p.workers
          : [];
      rtWorkers.forEach((rw) => {
        if (!rw || !rw.worker) return;
        runtimeByWorker.set(String(rw.worker), {
          running: Boolean(rw.running),
          stale: Boolean(rw.stale),
          pid: rw.pid || null,
          mode: String(rw.mode || p.mode || "mcp_attached"),
          pool: String(rw.pool || pName),
          started_at: String(rw.started_at || ""),
          configured_model: String(rw.configured_model || rw.model || p.model || "default"),
          configured_effort: String(rw.configured_effort || rw.effort || p.effort || "default"),
          detected_model: String(rw.detected_model || ""),
          detected_effort: String(rw.detected_effort || ""),
          effective_model: String(rw.effective_model || ""),
          effective_effort: String(rw.effective_effort || ""),
          model_source: String(rw.model_source || "app_default"),
          effort_source: String(rw.effort_source || "app_default"),
        });
      });
    });

    // Card 4: Problem Solvers (grouped per harness with collapsible accordions)
    const tbody = $("ov-workers-tbody");
    if (tbody) {
      const workers = harnessWorkers;
      if (!workers.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${isFiltered ? `No ${esc(hLabel)} solvers configured.` : "No solvers set up yet."}</td></tr>`;
      } else {
        const rtByWorker = (data.realtime_metrics && data.realtime_metrics.by_worker) || {};
        const isUnconfiguredWorker = (w) =>
          Array.isArray(w && w.flags) && w.flags.includes("UNCONFIGURED_WORKER");
        const groups = new Map();
        workers.forEach((w) => {
          const hk = isUnconfiguredWorker(w)
            ? "__unconfigured__"
            : String((w && w.harness) || "generic-mcp").trim().toLowerCase() || "generic-mcp";
          if (!groups.has(hk)) groups.set(hk, []);
          groups.get(hk).push(w);
        });
        let collapsedChanged = false;
        const rowsHtml = [];

        groups.forEach((groupWorkers, hk) => {
          const isUnconfiguredGroup = hk === "__unconfigured__";
          const hLabel = isUnconfiguredGroup ? "Unconfigured / Retired" : harnessLabel(hk);
          const groupPoolNamesSet = new Set();
          const coolingPoolsSet = new Set();
          let coolingCount = 0;
          let activeCount = 0;
          let idleCount = 0;
          let stoppedCount = 0;
          let totalClosing = 0;
          let totalUnclosed = 0;
          let totalRate1h = 0;
          let totalRate4h = 0;
          let repCooldown = null;

          groupWorkers.forEach((w) => {
            const wUncfg = isUnconfiguredWorker(w);
            const pName = wUncfg ? "" : String(w.pool || "default");
            if (!wUncfg && pName) {
              groupPoolNamesSet.add(pName.trim().toLowerCase());
            }
            const rt = runtimeByWorker.get(String(w.worker || "")) || null;
            const cliRunning = Boolean(rt && rt.running);
            const isCliWorker = Boolean(rt && rt.mode === "cli_dispatch");
            const isCooling = w.state === "QUOTA_COOLDOWN" || Boolean(w.cooldown);
            const wClaims = Array.isArray(w.active_claims) ? w.active_claims : [];
            const isNonCliActive =
              !isPaused &&
              !fleetBlockedExt &&
              w.state !== "PAUSED" &&
              w.state !== "BLOCKED_EXTERNAL" &&
              (
                w.state === "ACTIVE" ||
                w.state === "COMPILING" ||
                wClaims.length > 0 ||
                Boolean(w.active_compile_slot) ||
                (w.idle_min !== null && w.idle_min !== undefined && Number(w.idle_min) < 15)
              );
            if (isCooling) {
              coolingCount += 1;
              if (pName) coolingPoolsSet.add(pName);
              if (!repCooldown && w.cooldown) repCooldown = w.cooldown;
            } else if (isCliWorker && !cliRunning) {
              stoppedCount += 1;
            } else if (isCliWorker ? cliRunning : isNonCliActive) {
              activeCount += 1;
            } else {
              idleCount += 1;
            }
            const wVel = w.verified_solves_per_hour || {};
            totalClosing += wVel.closing_total !== undefined && wVel.closing_total !== null
              ? Number(wVel.closing_total)
              : Number(wVel.total ?? 0);
            totalUnclosed += Number(wVel.unclosed_partial_total ?? 0);
            totalRate1h += wVel.closing_1h !== undefined && wVel.closing_1h !== null
              ? Number(wVel.closing_1h)
              : Number(wVel["1h"] ?? 0);
            totalRate4h += wVel.closing_4h !== undefined && wVel.closing_4h !== null
              ? Number(wVel.closing_4h)
              : Number(wVel["4h"] ?? 0);
          });

          const isGroupCooling = coolingCount > 0 && coolingCount === groupWorkers.length;
          const hadPrev = state.solverHarnessPrevCooling.has(hk);
          const prevCooling = hadPrev ? state.solverHarnessPrevCooling.get(hk) : null;
          state.solverHarnessPrevCooling.set(hk, isGroupCooling);

          if (state.solversAutoCollapseCooldown) {
            if (!hadPrev && isGroupCooling && !state.solverManualOverrides.has(hk)) {
              if (!state.solverCollapsedHarnesses.has(hk)) {
                state.solverCollapsedHarnesses.add(hk);
                state.solverAutoCollapsedHarnesses.add(hk);
                collapsedChanged = true;
              }
              state.closedFeedGroups.add(`solver:${hk}`);
            } else if (hadPrev && !prevCooling && isGroupCooling) {
              if (!state.solverCollapsedHarnesses.has(hk)) {
                state.solverCollapsedHarnesses.add(hk);
                state.solverAutoCollapsedHarnesses.add(hk);
                collapsedChanged = true;
              }
              state.solverManualOverrides.delete(hk);
              state.closedFeedGroups.add(`solver:${hk}`);
            } else if (!isGroupCooling && (state.solverAutoCollapsedHarnesses.has(hk) || (hadPrev && prevCooling))) {
              if (state.solverCollapsedHarnesses.has(hk) || state.solverAutoCollapsedHarnesses.has(hk)) {
                state.solverCollapsedHarnesses.delete(hk);
                state.solverAutoCollapsedHarnesses.delete(hk);
                collapsedChanged = true;
              }
              state.solverManualOverrides.delete(hk);
              state.closedFeedGroups.delete(`solver:${hk}`);
            }
          } else if (!state.solversAutoCollapseCooldown) {
            // Respect user turning Auto-Hide off: do not auto-collapse or auto-expand.
          }

          const isCollapsed = isFiltered ? false : state.solverCollapsedHarnesses.has(hk);
          let groupBadgeHtml = "";
          if (isUnconfiguredGroup) {
            groupBadgeHtml = activeCount > 0
              ? `<span class="badge badge-warn"><span class="badge-text">${esc(activeCount)} active</span></span>`
              : `<span class="badge badge-warn"><span class="badge-text">Not configured</span></span>`;
          } else if (isGroupCooling) {
            const cdInfo = formatCooldownSummary(repCooldown);
            const cdTip = cdInfo.reason ? `Reason: ${cdInfo.reason}` : "All solvers in this harness are on cooldown";
            groupBadgeHtml = `<span class="badge badge-warn" title="${esc(cdTip)}"><span class="badge-text">Cooldown &middot; ${esc(cdInfo.detail)}</span></span>`;
          } else if (coolingCount > 0) {
            groupBadgeHtml = `<span class="badge badge-warn"><span class="badge-text">${esc(coolingCount)} cooling</span></span>`;
          } else if (stoppedCount === groupWorkers.length) {
            groupBadgeHtml = `<span class="badge badge-muted"><span class="badge-text">Stopped</span></span>`;
          } else if (activeCount === 0) {
            groupBadgeHtml = `<span class="badge badge-muted"><span class="badge-text">Idle</span></span>`;
          } else {
            groupBadgeHtml = `<span class="badge badge-ok"><span class="badge-text">${esc(activeCount)} active</span></span>`;
          }

          const metricBits = [`${esc(fmtNumber(totalClosing))} closed`];
          if (totalRate1h > 0) metricBits.push(esc(fmtRate(totalRate1h)));
          else if (totalRate4h > 0) metricBits.push(`${esc(fmtRate(totalRate4h))} (4h)`);
          const metricTip = totalUnclosed > 0
            ? ` title="${esc(fmtNumber(totalUnclosed))} legacy unclosed split proof${totalUnclosed === 1 ? "" : "s"} excluded"`
            : "";

          const coolingPools = Array.from(coolingPoolsSet);
          const groupPoolNames = Array.from(groupPoolNamesSet);
          let groupQuickHtml = "";
          if (!isUnconfiguredGroup && groupPoolNames.length === 1) {
            const targetPoolName = groupPoolNames[0];
            const grpPoolObj = rawPools.find(
              (p) => p && String(p.name || "default").trim().toLowerCase() === targetPoolName
            );
            if (
              grpPoolObj &&
              String(grpPoolObj.harness || "generic-mcp").trim().toLowerCase() === hk
            ) {
              groupQuickHtml = renderPoolQuickControlsHtml(grpPoolObj, {
                busy: state.poolActionInFlight.has(String(grpPoolObj.name || "default").trim().toLowerCase()),
              });
            }
          }
          let groupActionHtml = groupQuickHtml;
          if (coolingPools.length === 1) {
            groupActionHtml += `<button type="button" class="btn btn-primary btn-xs js-clear-cooldown" data-pool="${esc(coolingPools[0])}" title="Clear cooldown and restart ${esc(hLabel)} solvers">Resume All</button>`;
          } else if (coolingPools.length > 1) {
            groupActionHtml += `<button type="button" class="btn btn-primary btn-xs js-clear-harness-cooldown" data-pools="${esc(coolingPools.join(","))}" title="Clear cooldown and restart all ${esc(hLabel)} pools">Resume All</button>`;
          }

          rowsHtml.push(
            `<tr class="solver-group-row${isCollapsed ? " is-collapsed" : ""}${isGroupCooling ? " is-cooling" : ""}" data-solver-group="${esc(hk)}">
              <td colspan="8" class="solver-group-cell">
                <div class="solver-group-bar">
                  <button type="button" class="solver-group-toggle js-toggle-solver-group" data-solver-group="${esc(hk)}" aria-expanded="${isCollapsed ? "false" : "true"}">
                    <span class="solver-group-chevron" aria-hidden="true">&#9662;</span>
                    <strong class="solver-group-title">${esc(hLabel)}</strong>
                    <span class="solver-group-count mono">${esc(groupWorkers.length)} solver${groupWorkers.length === 1 ? "" : "s"}</span>
                    ${groupBadgeHtml}
                    <span class="solver-group-metrics mono"${metricTip}>${metricBits.join(" &middot; ")}</span>
                  </button>
                  <div class="solver-group-actions">${groupActionHtml}</div>
                </div>
              </td>
            </tr>`
          );

          groupWorkers.forEach((w) => {
            const wUncfg = isUnconfiguredWorker(w);
            const poolName = wUncfg ? "" : (w.pool || "default");
            const rt = runtimeByWorker.get(String(w.worker || "")) || null;
            const cliRunning = Boolean(rt && rt.running);
            const hLabelRow = harnessLabel(w.harness);
            const appCellHtml = wUncfg
              ? `<span class="muted">Unconfigured</span>`
              : multiPool
                ? `<span class="mono">${esc(poolName)}</span> <span class="muted">&middot; ${esc(hLabelRow)}</span>`
                : `<span>${esc(hLabelRow)}</span>`;
            const isCliWorker = Boolean(rt && rt.mode === "cli_dispatch");
            const isStoppedCli = isCliWorker && !cliRunning;
            const isWorkerCooling = w.state === "QUOTA_COOLDOWN" || Boolean(w.cooldown);
            const hasEverRun =
              cliRunning ||
              (w.hb_age_min !== null && w.hb_age_min !== undefined) ||
              (w.idle_min !== null && w.idle_min !== undefined) ||
              Boolean(w.last_action) ||
              (Array.isArray(w.active_claims) && w.active_claims.length > 0) ||
              Boolean(w.active_compile_slot) ||
              Number((w.verified_solves_per_hour || {}).total ?? 0) > 0 ||
              Number((w.window_stats || {}).compile || 0) > 0 ||
              Number((w.window_stats || {}).handoff || 0) > 0;
            const claims = Array.isArray(w.active_claims) ? w.active_claims : [];
            const claimsHtml = claims.length
              ? claims
                  .map(
                    (c) =>
                      `<span class="mono solver-problem-id" title="${esc(c.problem)}">${esc(c.problem)}</span> <span class="muted small solver-problem-age">(${esc(c.age_min)}m${isStoppedCli ? " · stopped" : ""})</span>`
                  )
                  .join("<br>")
              : isStoppedCli || isWorkerCooling || isPaused || fleetBlockedExt || !hasEverRun
                ? `<span class="muted">&mdash;</span>`
                : cliRunning
                  ? w.active_compile_slot
                    ? `<span class="mono solver-problem-id" title="${esc(w.active_compile_file || "Compiling")}">${esc(w.active_compile_file || "Compiling…")}</span> <span class="muted small">(unclaimed)</span>`
                    : `<span class="muted">Screening queue&hellip;</span>`
                  : `<span class="muted">none</span>`;

            const wVel = w.verified_solves_per_hour || {};
            const wRate1hNum = wVel.closing_1h !== undefined && wVel.closing_1h !== null
              ? Number(wVel.closing_1h)
              : Number(wVel["1h"] ?? 0);
            const wRate4hNum = wVel.closing_4h !== undefined && wVel.closing_4h !== null
              ? Number(wVel.closing_4h)
              : Number(wVel["4h"] ?? 0);
            const wClosing = wVel.closing_total !== undefined && wVel.closing_total !== null
              ? Number(wVel.closing_total)
              : Number(wVel.total ?? 0);
            const wUnclosed = Number(wVel.unclosed_partial_total ?? 0);
            const st = w.window_stats || {};
            const compN = Number(st.compile || 0);
            const failN = Number(st.compile_fail || 0);
            const passN = st.compile_pass !== undefined ? Number(st.compile_pass) : Math.max(0, compN - failN);
            const checks1h = Number(st.checks_1h ?? 0);
            const checksPass1h = Number(st.checks_pass_1h ?? 0);
            const hoN = Number(st.handoff || 0);
            const winMin = Number(audit.window_minutes || 20);
            const line1Parts = [];
            if (wClosing > 0) {
              line1Parts.push(`<strong class="mono">${esc(fmtNumber(wClosing))} closed</strong>`);
              if (wRate1hNum > 0) line1Parts.push(`<span class="muted small mono">${esc(fmtRate(wRate1hNum))}</span>`);
              else if (wRate4hNum > 0) line1Parts.push(`<span class="muted small mono">${esc(fmtRate(wRate4hNum))} (4h)</span>`);
            } else if (checks1h > 0 || compN > 0) {
              const chkDisp = checks1h > 0 ? checks1h : compN;
              const passDisp = checks1h > 0 ? checksPass1h : passN;
              line1Parts.push(`<strong class="mono">${esc(chkDisp)} check${chkDisp === 1 ? "" : "s"}${checks1h > 0 ? "/hr" : ""}</strong>`);
              if (passDisp > 0) line1Parts.push(`<span class="check-pass small mono">${esc(passDisp)} pass</span>`);
              line1Parts.push(`<span class="muted small">0 closed</span>`);
            } else {
              line1Parts.push(`<strong class="mono">0 closed</strong>`);
            }
            const outRowTip = wUnclosed > 0
              ? ` title="${esc(fmtNumber(wUnclosed))} legacy unclosed split proof${wUnclosed === 1 ? "" : "s"} excluded"`
              : "";
            const liveCompileHtml =
              w.active_compile_slot && w.active_compile_file
                ? `<div class="solver-live-compile mono" title="Checking ${esc(w.active_compile_file)} (${esc(w.active_compile_age_sec || 0)}s)"><span class="solver-live-compile-text">Checking ${esc(w.active_compile_file)} (${esc(w.active_compile_age_sec || 0)}s)</span></div>`
                : "";
            const subBits = [`${esc(compN)} check${compN === 1 ? "" : "s"}`];
            if (passN > 0) subBits.push(`<span class="check-pass">${esc(passN)} pass</span>`);
            if (failN > 0) subBits.push(`(${esc(failN)} err)`);
            if (hoN > 0) subBits.push(`${esc(hoN)} handed off`);
            const activitySubHtml =
              compN > 0 || hoN > 0 || failN > 0
                ? `<div class="small muted solver-activity-sub">Last ${esc(winMin)}m: ${subBits.join(" · ")}</div>`
                : "";
            const solvesHtml = `<div class="solver-out-row"${outRowTip}>${line1Parts.join(" ")}</div>${liveCompileHtml}${activitySubHtml}`;

            const realFlags = (w.flags || []).filter((f) => !isClearFlag(f));
            const isStalledFlag = realFlags.some((f) => String(f).startsWith("IDLE_OR_STALLED"));
            const hasFreshActivity =
              Boolean(w.active_compile_slot) ||
              (w.idle_min !== null && w.idle_min !== undefined && Number(w.idle_min) < 2);
            const lastActTxt = !hasEverRun
              ? "Not started"
              : isCliWorker && !cliRunning
                ? w.idle_min !== null && w.idle_min !== undefined
                  ? `Last active ${w.idle_min}m ago`
                  : "Stopped"
                : hasFreshActivity
                  ? "Active now"
                  : w.idle_min !== null && w.idle_min !== undefined
                    ? `${w.idle_min}m ago`
                    : cliRunning
                      ? "Running (CLI)"
                      : "Just started";

            const statusParts = [];
            if (isWorkerCooling) {
              const cdInfo = formatCooldownSummary(w.cooldown);
              const cdTip = cdInfo.reason ? `Reason: ${cdInfo.reason}` : "Worker is temporarily paused on cooldown";
              statusParts.push(`<span class="badge badge-warn" title="${esc(cdTip)}"><span class="badge-text">Cooldown &middot; ${esc(cdInfo.detail)}</span></span>`);
            } else if (isStoppedCli) {
              statusParts.push(
                !hasEverRun
                  ? `<span class="badge badge-muted"><span class="badge-text">Not Started</span></span>`
                  : `<span class="badge badge-muted"><span class="badge-text">Stopped</span></span>`
              );
            } else if (w.state === "BLOCKED_EXTERNAL" || fleetBlockedExt) {
              statusParts.push(`<span class="badge badge-err"><span class="badge-text">Blocked</span></span>`);
            } else if (w.state === "PAUSED" || isPaused) {
              statusParts.push(`<span class="badge badge-warn"><span class="badge-text">Paused</span></span>`);
            } else if (w.state === "COMPILING" || w.active_compile_slot) {
              statusParts.push(`<span class="badge badge-accent"><span class="badge-text">Compiling</span></span>`);
            } else if (claims.length > 0 && isStalledFlag) {
              statusParts.push(`<span class="badge badge-warn"><span class="badge-text">Stalled</span></span>`);
            } else if (claims.length > 0) {
              statusParts.push(`<span class="badge badge-ok"><span class="badge-text">Working</span></span>`);
            } else if (cliRunning) {
              statusParts.push(`<span class="badge badge-ok" title="Running — scanning problem queues before claiming a target"><span class="badge-text">Screening</span></span>`);
            } else if (!hasEverRun) {
              statusParts.push(`<span class="badge badge-muted"><span class="badge-text">Not Started</span></span>`);
            } else {
              statusParts.push(`<span class="badge badge-muted"><span class="badge-text">Idle</span></span>`);
            }

            const isUnconfigured = realFlags.includes("UNCONFIGURED_WORKER");
            const isActivelyRunning =
              !isWorkerCooling &&
              !isPaused &&
              !fleetBlockedExt &&
              !isStoppedCli &&
              (cliRunning || claims.length > 0 || Boolean(w.active_compile_slot) || w.state === "ACTIVE" || w.state === "COMPILING");
            const humanized = realFlags.map((f) => humanizeWorkerFlag(f)).filter((h) => h && h.text);
            if (humanized.length) {
              humanized.slice(0, 2).forEach((h) => {
                statusParts.push(`<span class="badge badge-warn" title="${esc(h.raw)}">${esc(h.text)}</span>`);
              });
              if (humanized.length > 2) {
                const restRaws = humanized.slice(2).map((h) => h.raw).join(" · ");
                statusParts.push(`<span class="badge badge-warn" title="${esc(restRaws)}">+${humanized.length - 2} more</span>`);
              }
            } else if (isActivelyRunning && !isUnconfigured) {
              statusParts.push(
                `<span class="badge badge-ok" title="No automatic flags">Healthy</span>`
              );
            }
            const stratWov =
              (((data.strategy || audit.strategy || {}).worker_overrides) || {})[
                String(w.worker || "").toLowerCase()
              ] || {};
            const prefTiers = Array.isArray(stratWov.prefer_tiers)
              ? stratWov.prefer_tiers.filter(Boolean)
              : [];
            if (prefTiers.length) {
              const tSrc = stratWov.source === "auto" ? "Auto-routed" : "Overseer-routed";
              const tBits = [`${tSrc}: ${prefTiers.join("/")}`];
              if (stratWov.mode) tBits.push(`mode=${stratWov.mode}`);
              if (stratWov.auto_reason) tBits.push(String(stratWov.auto_reason));
              const tCls = prefTiers.length === 1 && prefTiers[0] === "T1" ? "badge-muted" : "badge-accent";
              statusParts.push(
                `<span class="badge ${tCls}" title="${esc(tBits.join(" · "))}"><span class="badge-text">${esc(prefTiers.join("/"))}</span></span>`
              );
            }

            const actionParts = [];
            if (isWorkerCooling) {
              actionParts.push(
                `<button type="button" class="btn btn-primary btn-xs js-clear-cooldown" data-worker="${esc(w.worker)}" title="Clear cooldown and restart solver-${esc(w.worker)}">Resume Now</button>`
              );
            }
            const unreadCount = getUnviewedInboxCount(w);
            if (unreadCount > 0) {
              const noteWord = unreadCount === 1 ? "note" : "notes";
              actionParts.push(
                `<button type="button" class="badge badge-warn badge-btn js-open-inbox" data-worker="${esc(w.worker)}" title="Note from the Overseer for solver-${esc(w.worker)} (click to view)">${esc(unreadCount)} ${noteWord}</button>`
              );
            }

            if (!isUnconfigured && rt && rt.mode === "cli_dispatch") {
              actionParts.push(
                `<button type="button" class="btn btn-secondary btn-xs js-open-log" data-daemon="pool_${esc(rt.pool || poolName)}_${esc(w.worker)}" title="View solver session transcript, events &amp; raw log">Log</button>`
              );
            }

            if (!isUnconfigured) {
              actionParts.push(
                `<button type="button" class="btn btn-secondary btn-xs js-jump-worker-prompt" data-worker="${esc(w.worker)}" title="View solver-${esc(w.worker)}.md prompt">Prompt</button>`
              );
            }

            let effModel = rt && rt.effective_model ? rt.effective_model : "";
            const effEffort = rt && rt.effective_effort ? rt.effective_effort : "";
            const hostBadgeHtml = renderHostBadgeHtml(w, armInfo.multiNode);
            let mSrc = (rt && rt.model_source) || "app_default";
            if (!effModel) {
              const catDef = String((getHarnessModelCatalog(w.harness) || {}).default_model || "").trim();
              if (catDef) {
                effModel = catDef;
                mSrc = "catalog_default";
              }
            }
            const eSrc = (rt && rt.effort_source) || "app_default";
            const mTip =
              mSrc === "live"
                ? `Live from ${hLabelRow} session`
                : mSrc === "config"
                  ? "Configured in pool settings"
                  : mSrc === "catalog_default"
                    ? "App default (configured in pool settings)"
                    : `Using ${hLabelRow} default model`;
            const eTip =
              eSrc === "live"
                ? `Live from ${hLabelRow} session`
                : eSrc === "config"
                  ? "Configured in pool settings"
                  : `Using ${hLabelRow} default reasoning effort`;
            const modelHtml = effModel
              ? `<span class="solver-model-name mono" title="${esc(mTip)}">${esc(effModel)}</span>`
              : `<span class="solver-model-name muted" title="${esc(mTip)}">App default</span>`;
            const effortDisplay = effEffort ? effEffort : "App default";
            const effortHtml = effEffort
              ? `<span class="solver-model-effort" title="${esc(eTip)}">Effort: <strong class="mono">${esc(effortDisplay)}</strong></span>`
              : `<span class="solver-model-effort muted" title="${esc(eTip)}">Effort: App default</span>`;

            rowsHtml.push(
              `<tr class="solver-member-row${isCollapsed ? " hidden" : ""}" data-solver-group="${esc(hk)}">
                <td class="mono solver-id-cell"><strong>solver-${esc(w.worker)}</strong>${hostBadgeHtml}</td>
                <td class="solver-app-cell">${appCellHtml}</td>
                <td class="solver-model-cell">${modelHtml}${effortHtml}</td>
                <td class="solver-problem-cell">${claimsHtml}</td>
                <td class="small muted solver-activity-cell">${esc(lastActTxt)}</td>
                <td class="solver-solved-cell">${solvesHtml}</td>
                <td class="solver-status-cell"><div class="btn-row solver-status-stack">${statusParts.join("")}</div></td>
                <td class="col-right solver-action-cell"><div class="btn-row solver-action-row">${actionParts.join("")}</div></td>
              </tr>`
            );
          });
        });

        if (collapsedChanged) saveCollapsedSolverHarnesses({ skipServer: true });
        if (!isQuickSelectFocusedIn(tbody, opts)) {
          tbody.innerHTML = rowsHtml.join("");
        }
      }
    }

    // Card 5: Health & Recent Activity
    const hygEl = $("ov-hygiene-status");
    if (hygEl) {
      const hyg = data.hygiene && typeof data.hygiene === "object" ? data.hygiene : {};
      const hygDaemon = daemonsArr.find(
        (d) => d && (d.name === "hygiene" || d.kind === "hygiene")
      );
      const hygStatusRaw = String(hyg.status || "").trim().toLowerCase();
      const isDisabled =
        (hyg.enabled === false && !hyg.running) ||
        hygStatusRaw === "off" ||
        hygStatusRaw === "disabled";
      const isStale = !isDisabled && (hygStatusRaw === "stale" || Boolean(hyg.stale));
      const isLive =
        !isDisabled &&
        !isStale &&
        (Boolean(hyg.running) ||
          Boolean(hyg.live) ||
          Boolean(hyg.alive) ||
          hygStatusRaw === "live" ||
          hygStatusRaw === "healthy" ||
          hygStatusRaw === "starting" ||
          hygStatusRaw === "running" ||
          hygStatusRaw === "up" ||
          Boolean(hygDaemon && (hygDaemon.running || hygDaemon.external)));
      const ageVal = hyg.snapshot_age_sec ?? hyg.age_sec;
      const agePart =
        ageVal !== null && ageVal !== undefined && Number.isFinite(Number(ageVal))
          ? ` (${fmtSec(ageVal)} ago)`
          : "";
      const errCount = Number(
        hyg.error_count ??
          (hyg.last_tick_errors && typeof hyg.last_tick_errors === "object"
            ? Object.keys(hyg.last_tick_errors).length
            : 0)
      );
      const alertCount = Number(hyg.alert_count || 0);

      if (isDisabled) {
        hygEl.textContent = "Health Monitor: Off";
        hygEl.className = "badge badge-muted";
        hygEl.title = "Automated Health Monitor disabled in settings.";
      } else if (isStale) {
        hygEl.textContent = "Health Monitor: Stale";
        hygEl.className = "badge badge-warn";
        const extras = [];
        if (errCount > 0) extras.push(`${errCount} tick error(s)`);
        if (alertCount > 0) extras.push(`${alertCount} alert(s)`);
        hygEl.title = `Automated Health Monitor snapshot is stale${agePart}${extras.length ? " · " + extras.join(", ") : ""}`;
      } else if (isLive) {
        hygEl.textContent = errCount > 0 ? `Health Monitor: Degraded (${errCount})` : "Health Monitor: Live";
        hygEl.className = errCount > 0 ? "badge badge-warn" : "badge badge-ok";
        const extras = [];
        if (errCount > 0) extras.push(`${errCount} tick error(s)`);
        if (alertCount > 0) extras.push(`${alertCount} alert(s)`);
        hygEl.title = `Automated Health Monitor active${agePart}${extras.length ? " · " + extras.join(", ") : ""}`;
      } else {
        hygEl.textContent = "Health Monitor: Stopped";
        hygEl.className = "badge badge-warn";
        hygEl.title = "Automated Health Monitor is enabled but not currently running.";
      }
    }

    const flagsEl = $("ov-overseer-flags") || $("ov-fleet-flags");
    if (flagsEl) {
      const refresherLastError = Boolean((audit.refresher || {}).last_error);
      const pills = [];
      if (isFiltered) {
        (audit.fleet_flags || [])
          .filter((f) => String(f || "").startsWith("SITE_UPLOAD_CAP_BACKOFF"))
          .forEach((f) => {
            const nice = humanizeFleetFlag(f, { allServicesStopped, refresherStopped, refresherLastError });
            if (nice) {
              pills.push(`<span class="badge ${esc(nice.cls)}" title="${esc(nice.raw)}">${esc(nice.text)}</span>`);
            }
          });
        const flagCounts = new Map();
        harnessWorkers.forEach((w) => {
          (w.flags || [])
            .filter((f) => !isClearFlag(f))
            .forEach((f) => {
              const nice = humanizeWorkerFlag(f);
              if (nice && nice.text) {
                flagCounts.set(nice.text, (flagCounts.get(nice.text) || 0) + 1);
              }
            });
        });
        flagCounts.forEach((cnt, txt) => {
          pills.push(`<span class="badge badge-warn">${esc(txt)}${cnt > 1 ? ` (${esc(cnt)})` : ""}</span>`);
        });
        if (!pills.length) {
          pills.push(
            allServicesStopped
              ? `<span class="badge badge-muted">Services stopped — start services when ready</span>`
              : `<span class="badge badge-ok" title="NO_AUTO_FLAGS">All ${esc(hLabel)} checks healthy</span>`
          );
        }
      } else {
        (audit.fleet_flags || [])
          .filter((f) => !isClearFlag(f))
          .forEach((f) => {
            const nice = humanizeFleetFlag(f, { allServicesStopped, refresherStopped, refresherLastError });
            if (nice) {
              pills.push(
                `<span class="badge ${esc(nice.cls)}" title="${esc(nice.raw)}">${esc(nice.text)}</span>`
              );
            }
          });
        if (!pills.length) {
          flagsEl.innerHTML = allServicesStopped
            ? `<span class="badge badge-muted">Services stopped — start services when ready</span>`
            : `<span class="badge badge-ok" title="NO_AUTO_FLAGS">All checks healthy</span>`;
        }
      }
      if (pills.length) {
        flagsEl.innerHTML = pills.join("");
      }
    }

    const criticStripEl = $("ov-critic-strip");
    if (criticStripEl) {
      const criticCfg =
        data.step_back_critic_config && typeof data.step_back_critic_config === "object"
          ? data.step_back_critic_config
          : null;
      const trig =
        (criticCfg && criticCfg.trigger && typeof criticCfg.trigger === "object"
          ? criticCfg.trigger
          : null) ||
        (audit && audit.step_back_trigger && typeof audit.step_back_trigger === "object"
          ? audit.step_back_trigger
          : {});
      const th =
        criticCfg && criticCfg.thresholds && typeof criticCfg.thresholds === "object"
          ? criticCfg.thresholds
          : { bundles: 50, rescues: 100, active_hours: 2 };
      const cfgModels =
        criticCfg && criticCfg.models && typeof criticCfg.models === "object"
          ? criticCfg.models
          : { "claude-code": "claude-fable-5-2", codex: "default", antigravity: "default" };
      const cfgEfforts =
        criticCfg && criticCfg.efforts && typeof criticCfg.efforts === "object"
          ? criticCfg.efforts
          : { "claude-code": "high", codex: "high", antigravity: "high" };
      const hasVerdict = Boolean(critic && critic.health);
      if (!isInit && !hasVerdict && !criticCfg) {
        criticStripEl.classList.add("hidden");
        criticStripEl.innerHTML = "";
        state.criticStripSig = "";
      } else {
        const ch = hasVerdict ? String(critic.health).toUpperCase() : "PENDING";
        const cm = hasVerdict && critic.metrics && typeof critic.metrics === "object" ? critic.metrics : {};
        const mix = hasVerdict && critic.window_mix && typeof critic.window_mix === "object" ? critic.window_mix : {};
        const runner = hasVerdict && critic.runner && typeof critic.runner === "object" ? critic.runner : {};
        const recs = hasVerdict && Array.isArray(critic.recommended_adjustments) ? critic.recommended_adjustments : [];
        const bundles = hasVerdict && Array.isArray(critic.bundles) ? critic.bundles : [];
        const cRescues = hasVerdict && Array.isArray(critic.rescues) ? critic.rescues : [];
        const runnerHarness = String(runner.harness || "");
        const runnerModel = String(runner.model || "");
        const runnerEffort = String(runner.effort || "");
        const majHarness = String((critic && critic.majority_harness) || "");
        const hCriticCounts = critic && critic.harness_counts && typeof critic.harness_counts === "object"
          ? critic.harness_counts
          : {};
        const hCriticSampledN = isFiltered ? Number(hCriticCounts[activeHarness] || 0) : 0;
        const hCriticApplies = !isFiltered || !hasVerdict || normHarnessKey(majHarness) === activeHarness || hCriticSampledN > 0;
        const deltaBundles = Number(trig.delta_bundles ?? 0);
        const deltaRescues = Number(trig.delta_rescues ?? 0);
        const activeHr = Number(trig.active_since_last_sec || 0) / 3600;
        const trigDue = Boolean(trig.due);
        const cfgStr = `${cfgModels["claude-code"] || "claude-fable-5-2"}:${cfgEfforts["claude-code"] || "high"}|${cfgModels.codex || "default"}:${cfgEfforts.codex || "high"}|${cfgModels.antigravity || "default"}:${cfgEfforts.antigravity || "high"}`;
        const trigSig = `${deltaBundles}/${th.bundles ?? 50}|${deltaRescues}/${th.rescues ?? 100}|${activeHr.toFixed(1)}/${th.active_hours ?? 2}|${trigDue ? 1 : 0}`;
        const cSig = `${activeHarness}|${hCriticApplies ? 1 : 0}|${hCriticSampledN}|${(critic && critic.ts) || ""}|${ch}|${(critic && critic.pathology) || ""}|${(critic && critic.summary) || ""}|${critic && critic.rescue_bloat ? 1 : 0}|${recs.length}|${bundles.length}|${cRescues.length}|${runnerHarness}:${runnerModel}:${runnerEffort}|${majHarness}|${cfgStr}|${trigSig}`;
        const existingDetails = criticStripEl.querySelector("details.critic-details");
        if (existingDetails) {
          state.criticDetailsOpen = Boolean(existingDetails.open);
        }
        criticStripEl.classList.remove("hidden", "is-red", "is-yellow", "is-green", "is-pending");
        criticStripEl.classList.add(
          !hCriticApplies
            ? "is-pending"
            : ch === "GREEN" ? "is-green" : ch === "YELLOW" ? "is-yellow" : ch === "RED" ? "is-red" : "is-pending"
        );
        const ageSec = hasVerdict && critic.ts_epoch ? Math.max(0, Date.now() / 1000 - Number(critic.ts_epoch)) : null;
        const ageTxt = ageSec !== null && Number.isFinite(ageSec) ? `${fmtSec(ageSec)} ago` : "";
        if (cSig !== state.criticStripSig) {
          const cfgTxt = `Claude → ${cfgModels["claude-code"] || "claude-fable-5-2"} (${cfgEfforts["claude-code"] || "high"}) · Codex → ${cfgModels.codex || "default"} (${cfgEfforts.codex || "high"}) · Antigravity → ${cfgModels.antigravity || "default"} (${cfgEfforts.antigravity || "high"})`;
          if (isFiltered && hasVerdict && !hCriticApplies) {
            criticStripEl.innerHTML = `<div class="critic-strip-head">
                <div class="critic-strip-title">
                  <span class="badge badge-muted">Blind Critic: No ${esc(hLabel)} sample</span>
                  <span class="small muted">Latest Blind Critic audit sampled ${esc(harnessLabel(majHarness) || "another harness")}${ageTxt ? ` (<span class="js-critic-age">${esc(ageTxt)}</span>)` : ""} — 0 ${esc(hLabel)} bundles in sample</span>
                </div>
                <button type="button" class="btn btn-ghost btn-xs js-open-overseer-settings">Configure</button>
              </div>
              <div class="critic-runner-row"><span><strong>Configured (opposite-harness):</strong> <span class="mono">${esc(cfgTxt)}</span></span></div>`;
            state.criticStripSig = cSig;
          } else {
            const badgeCls =
              ch === "GREEN" ? "badge-ok" : ch === "YELLOW" ? "badge-warn" : ch === "RED" ? "badge-err" : "badge-muted";
            const badgeLabel = hasVerdict ? `Blind Critic: ${ch}` : "Blind Critic: Awaiting Audit";
            const badPct = Math.round(Number(cm.weighted_bad_submit_rate || 0) * 100);
            const closedBadPct = Math.round(Number(cm.closed_stratum_bad_rate || 0) * 100);
            const unclosedBadPct = Math.round(Number(cm.unclosed_stratum_bad_rate || 0) * 100);
            const deadPct = Math.round(Number(cm.weighted_dead_end_rate || 0) * 100);
            const noisePct = Math.round(Number(cm.rescue_noise_rate || 0) * 100);
            const bloatBadge =
              hasVerdict && critic.rescue_bloat
                ? ` <span class="badge badge-warn">Rescue bloat</span>`
                : "";
            const dueBadge = trigDue ? ` <span class="badge badge-warn">Due now</span>` : "";
            const runnerBits = [];
            if (hasVerdict) {
              const rParts = [];
              if (runnerHarness) rParts.push(harnessLabel(runnerHarness));
              if (runnerModel || runnerEffort) rParts.push(`${runnerModel || "default"} (${runnerEffort || "high"})`);
              if (ageTxt) rParts.push(`<span class="js-critic-age">${esc(ageTxt)}</span>`);
              if (rParts.length) {
                const majTxt = majHarness ? ` · audited majority: ${esc(harnessLabel(majHarness))}` : "";
                const sampleShareTxt = isFiltered && hCriticSampledN > 0
                  ? ` · Sampled ${esc(hCriticSampledN)}/${esc(bundles.length)} ${esc(hLabel)} bundles`
                  : "";
                runnerBits.push(`<span><strong>Last run:</strong> ${rParts.map((p) => (p.startsWith("<span") ? p : esc(p))).join(" · ")}${majTxt}${sampleShareTxt}</span>`);
              }
            }
            runnerBits.push(`<span><strong>Configured (opposite-harness):</strong> <span class="mono">${esc(cfgTxt)}</span></span>`);
            const windowSub = hasVerdict
              ? `${Number(mix.closed_roots || 0)} roots · ${Number(mix.closed_leaves_and_subtrees || 0)} closed · ${Number(mix.unclosed_reductions || 0)} unclosed`
              : "Awaiting first sample";
            const metricsGridHtml = `<div class="critic-metrics-grid">
                <div class="critic-metric-cell">
                  <span class="critic-metric-lbl">Weighted Bad</span>
                  <span class="critic-metric-val mono">${hasVerdict ? `${esc(badPct)}%` : "--"}</span>
                  <span class="critic-metric-sub">${hasVerdict ? `closed ${esc(closedBadPct)}% · unclosed ${esc(unclosedBadPct)}%` : "No verdict yet"}</span>
                </div>
                <div class="critic-metric-cell">
                  <span class="critic-metric-lbl">Dead-End Rate</span>
                  <span class="critic-metric-val mono">${hasVerdict ? `${esc(deadPct)}%` : "--"}</span>
                  <span class="critic-metric-sub">${hasVerdict ? `rescue noise ${esc(noisePct)}%` : "No verdict yet"}</span>
                </div>
                <div class="critic-metric-cell">
                  <span class="critic-metric-lbl">Sampled Window</span>
                  <span class="critic-metric-val mono">${hasVerdict ? `${esc(bundles.length)}b / ${esc(cRescues.length)}r` : "--"}</span>
                  <span class="critic-metric-sub">${esc(windowSub)}</span>
                </div>
                <div class="critic-metric-cell">
                  <span class="critic-metric-lbl">Next Audit Trigger</span>
                  <span class="critic-metric-val mono">${esc(deltaBundles)}/${esc(th.bundles ?? 50)}b · ${esc(deltaRescues)}/${esc(th.rescues ?? 100)}r</span>
                  <span class="critic-metric-sub">${esc(activeHr.toFixed(1))}/${esc(th.active_hours ?? 2)}h active${dueBadge}</span>
                </div>
              </div>`;
            const recsHtml = recs.length
              ? `<div class="critic-section-lbl">Recommendations</div><ul class="critic-list">${recs
                  .map((r) => `<li>${esc(String(r))}</li>`)
                  .join("")}</ul>`
              : "";
            const bundlesHtml = bundles.length
              ? `<div class="critic-section-lbl">Sampled Bundles (${esc(bundles.length)})</div><div class="critic-list">${bundles
                  .map(
                    (b) =>
                      `<div class="critic-item"><span class="mono">${esc(b.problem || b.id || "")}</span> <span class="badge badge-muted">${esc(b.label || "")}</span><div class="small muted">${esc(b.reason || "")}</div></div>`
                  )
                  .join("")}</div>`
              : "";
            const rescHtml = cRescues.length
              ? `<div class="critic-section-lbl">Sampled Rescues (${esc(cRescues.length)})</div><div class="critic-list">${cRescues
                  .map(
                    (r) =>
                      `<div class="critic-item"><span class="mono">${esc(r.problem || r.id || "")}</span> <span class="badge badge-muted">${esc(r.label || "")}</span><div class="small muted">${esc(r.reason || "")}</div></div>`
                  )
                  .join("")}</div>`
              : "";
            const detailsHtml = recsHtml || bundlesHtml || rescHtml
              ? `<details class="critic-details"${state.criticDetailsOpen ? " open" : ""}>
                  <summary>Recommendations (${esc(recs.length)}) &amp; Sampled Items (${esc(bundles.length)} bundles, ${esc(cRescues.length)} rescues)</summary>
                  <div class="critic-details-body">${recsHtml}${bundlesHtml}${rescHtml}</div>
                </details>`
              : "";
            const summaryTxt = hasVerdict && critic.summary
              ? critic.summary
              : `Independent blind audit runs automatically every ${th.bundles ?? 50} bundles, ${th.rescues ?? 100} rescues, or ${th.active_hours ?? 2} active hours using the opposite harness.`;
            criticStripEl.innerHTML = `<div class="critic-strip-head">
                <div class="critic-strip-title">
                  <span class="badge ${badgeCls}">${esc(badgeLabel)}</span>
                  ${hasVerdict && critic.pathology && critic.pathology !== "none" ? `<strong>${esc(critic.pathology)}</strong>` : ""}${bloatBadge}
                </div>
                <button type="button" class="btn btn-ghost btn-xs js-open-overseer-settings">Configure</button>
              </div>
              <div class="critic-runner-row">${runnerBits.join("")}</div>
              ${metricsGridHtml}
              <p class="critic-strip-summary">${esc(summaryTxt)}</p>
              ${detailsHtml}`;
            const newDetails = criticStripEl.querySelector("details.critic-details");
            if (newDetails) {
              newDetails.addEventListener("toggle", () => {
                state.criticDetailsOpen = Boolean(newDetails.open);
              });
            }
            state.criticStripSig = cSig;
          }
        } else if (ageTxt) {
          const ageEl = criticStripEl.querySelector(".js-critic-age");
          if (ageEl) ageEl.textContent = ageTxt;
        }
      }
    }

    const feedEl = $("ov-overseer-feed") || $("ov-feed-list");
    if (feedEl) {
      const feedSource = isFiltered
        ? (data.feed_by_harness && Array.isArray(data.feed_by_harness[activeHarness])
            ? data.feed_by_harness[activeHarness]
            : (data.feed || []).filter((ev) => {
                if (!ev) return false;
                const wMatch = ["worker", "target_worker", "source_worker"].some((fk) => {
                  const wk = normWorkerKey(ev[fk]);
                  return wk && harnessWorkerIds.has(wk);
                });
                if (wMatch) return true;
                const ep = String(ev.pool || "").trim().toLowerCase();
                if (ep && harnessPoolNames.has(ep)) return true;
                return normHarnessKey(ev.harness) === activeHarness;
              }))
        : (data.feed || []);
      const feed = feedSource.filter((ev) => {
        if (!ev) return false;
        if (
          (ev.kind === "prune_scratch" || ev.kind === "prune_artifacts") &&
          Number(ev.files || 0) === 0 &&
          Number(ev.reclaimed_mb || 0) === 0
        ) {
          return false;
        }
        return true;
      });
      if (!feed.length) {
        feedEl.innerHTML = `<div class="feed-item"><span class="muted">${isFiltered ? `No recent ${esc(hLabel)} activity yet.` : "No recent activity yet."}</span></div>`;
      } else {
        feedEl.innerHTML = feed
          .slice(0, 20)
          .map((ev) => {
            const detail = formatFeedEvent(ev);
            const author = formatFeedAuthor(ev);
            return `<div class="feed-item">
              <div><strong>${esc(author)}</strong> &middot; ${esc(detail)}</div>
              <span class="feed-ts mono">${esc(fmtTimeShort(ev.ts))}</span>
            </div>`;
          })
          .join("");
      }
    }

    const resEl = $("ov-results-list");
    if (resEl) {
      const results = isFiltered
        ? (data.recent_results_by_harness && Array.isArray(data.recent_results_by_harness[activeHarness])
            ? data.recent_results_by_harness[activeHarness]
            : (data.recent_results || []).filter((r) => {
                if (!r) return false;
                const wk = normWorkerKey(r.worker);
                return Boolean(wk && harnessWorkerIds.has(wk));
              }))
        : (data.recent_results || []);
      if (!results.length) {
        resEl.innerHTML = `<div class="feed-item"><span class="muted">${isFiltered ? `No recent ${esc(hLabel)} uploads yet.` : "No proofs submitted yet."}</span></div>`;
      } else {
        resEl.innerHTML = results
          .slice(0, 20)
          .map((r) => {
            const evName = String(r.event || r.kind || r.status || "submit");
            const hasRc = r.rc !== undefined && r.rc !== null;
            const rcNum = hasRc ? Number(r.rc) : 0;
            const isFail = (hasRc && rcNum !== 0) || evName.includes("_fail");
            const isSiteCapWait =
              evName === "send" &&
              isFail &&
              (String(r.defer_reason || "") === "site_pending_cap" ||
                /at\s+most\s+\d+\s*MB|"error"\s*:\s*"rate_limited"/i.test(String(r.output || "")));
            let label = "";
            if (evName === "send") {
              const filesPart =
                r.files !== undefined && r.files !== null ? ` ${r.files} file(s)` : "";
              if (isSiteCapWait) {
                label = `Batch upload (${r.submitter || "submitter"})${filesPart} · Site 100 MB pending cap (paused)`;
              } else {
                const statusTxt = isFail
                  ? `Failed${hasRc ? ` (code ${r.rc})` : ""}`
                  : "OK";
                label = `Batch upload (${r.submitter || "submitter"})${filesPart} · ${statusTxt}`;
              }
            } else if (evName === "atomic_bundle_fail") {
              label = `Bundle failed: ${r.failed_item || r.problem || "bundle"}${hasRc && rcNum !== 0 ? ` (code ${r.rc})` : ""}`;
            } else if (evName === "submit_fail_no_transfer") {
              label = `Upload failed (no transfer): ${r.problem || r.failed_item || "batch"}`;
            } else if (evName === "submit_fail") {
              label = `Upload failed: ${r.problem || r.failed_item || ""}${hasRc && rcNum !== 0 ? ` (code ${r.rc})` : ""}`;
            } else {
              const itemTxt =
                r.problem ||
                r.failed_item ||
                (Array.isArray(r.items) ? r.items.join(", ") : "");
              const niceEv = evName.replace(/_/g, " ");
              const rcTxt = hasRc && rcNum !== 0 ? ` (code ${r.rc})` : !isFail && hasRc ? " · OK" : "";
              label = `${niceEv}${itemTxt ? ": " + itemTxt : ""}${rcTxt}`;
            }
            const badgeHtml = isSiteCapWait
              ? `<span class="badge badge-warn">WAIT</span> `
              : isFail
              ? `<span class="badge badge-err">FAIL</span> `
              : "";
            return `<div class="feed-item">
              <div class="mono">${badgeHtml}${esc(label)}</div>
              <span class="feed-ts mono">${esc(fmtTimeShort(r.ts))}</span>
            </div>`;
          })
          .join("");
      }
    }

    renderSideFeeds(data);
    if (state.overviewLayout && state.overviewLayout.mode === "free") {
      scheduleFreeCanvasReflow();
    }
  }

  const FEED_SORT_OPTIONS = ["harness", "recent", "earners", "productive", "active", "alerts"];

  function normalizeFeedSort(val) {
    const k = String(val || "harness").trim().toLowerCase();
    return FEED_SORT_OPTIONS.includes(k) ? k : "harness";
  }

  function sortFeedEntries(items, sortMode) {
    const arr = Array.isArray(items) ? items.slice() : [];
    const mode = normalizeFeedSort(sortMode);
    arr.sort((a, b) => {
      if (mode === "recent") {
        return Number(b.last_event_epoch || 0) - Number(a.last_event_epoch || 0)
          || Number(b.activity_score || 0) - Number(a.activity_score || 0)
          || String(a.label || "").localeCompare(String(b.label || ""));
      }
      if (mode === "earners") {
        const ac = a.closing_total !== undefined ? Number(a.closing_total) : Number(a.total_solves || 0);
        const bc = b.closing_total !== undefined ? Number(b.closing_total) : Number(b.total_solves || 0);
        const a1 = a.closing_1h !== undefined ? Number(a.closing_1h) : Number(a.solves_1h || 0);
        const b1 = b.closing_1h !== undefined ? Number(b.closing_1h) : Number(b.solves_1h || 0);
        const a4 = a.closing_4h !== undefined ? Number(a.closing_4h) : Number(a.solves_4h || 0);
        const b4 = b.closing_4h !== undefined ? Number(b.closing_4h) : Number(b.solves_4h || 0);
        return bc - ac || b1 - a1 || b4 - a4 || String(a.label || "").localeCompare(String(b.label || ""));
      }
      if (mode === "productive") {
        const a1 = a.closing_1h !== undefined ? Number(a.closing_1h) : Number(a.solves_1h || 0);
        const b1 = b.closing_1h !== undefined ? Number(b.closing_1h) : Number(b.solves_1h || 0);
        const a4 = a.closing_4h !== undefined ? Number(a.closing_4h) : Number(a.solves_4h || 0);
        const b4 = b.closing_4h !== undefined ? Number(b.closing_4h) : Number(b.solves_4h || 0);
        const ac = a.closing_total !== undefined ? Number(a.closing_total) : Number(a.total_solves || 0);
        const bc = b.closing_total !== undefined ? Number(b.closing_total) : Number(b.total_solves || 0);
        return b1 - a1 || b4 - a4 || bc - ac || String(a.label || "").localeCompare(String(b.label || ""));
      }
      if (mode === "active") {
        return Number(b.activity_score || 0) - Number(a.activity_score || 0)
          || Number(b.last_event_epoch || 0) - Number(a.last_event_epoch || 0)
          || String(a.label || "").localeCompare(String(b.label || ""));
      }
      if (mode === "alerts") {
        return Number(b.alert_count || 0) - Number(a.alert_count || 0)
          || Number(b.compile_fails || 0) - Number(a.compile_fails || 0)
          || Number(b.last_event_epoch || 0) - Number(a.last_event_epoch || 0)
          || String(a.label || "").localeCompare(String(b.label || ""));
      }
      // Default: by harness (alphabetical harness & label)
      const ah = String(a.harness || "");
      const bh = String(b.harness || "");
      if (ah !== bh) {
        return ah.localeCompare(bh);
      }
      return String(a.label || "").localeCompare(String(b.label || ""));
    });
    return arr;
  }

  const FEED_STATE_LABELS = {
    live: "Live",
    active: "Active",
    working: "Working",
    running: "Running",
    compiling: "Compiling",
    ready: "Ready",
    idle: "Idle",
    degraded: "Degraded",
    error: "Error",
    failed: "Failed",
    paused: "Paused",
    blocked_external: "Blocked",
    stalled: "Stalled",
    stale: "Stale",
    cooldown: "Cooldown",
    stopped: "Stopped",
    not_started: "Not Started",
  };

  function humanizeFeedState(raw) {
    const k = String(raw || "idle").trim().toLowerCase();
    if (FEED_STATE_LABELS[k]) return FEED_STATE_LABELS[k];
    const clean = k.replace(/_/g, " ");
    return clean ? clean.charAt(0).toUpperCase() + clean.slice(1) : "Idle";
  }

  function feedDotClass(item, kind) {
    if (kind === "overseer") {
      const st = String(item.status || "idle").toLowerCase();
      if (st === "error" || st === "failed") return "dot-err";
      if (st === "live" || st === "active") return "dot-ok";
      if (st === "degraded" || st === "stale" || st === "stopped") return "dot-warn";
      if (st === "ready") return "dot-accent";
      return "";
    }
    const st = String(item.state || "idle").toLowerCase();
    if (st === "blocked_external" || st === "error" || st === "failed") return "dot-err";
    if (st === "working" || st === "running") return "dot-ok";
    if (st === "compiling") return "dot-accent";
    if (st === "degraded" || st === "stalled" || st === "cooldown" || st === "paused" || st === "stopped") return "dot-warn";
    return "";
  }

  function feedMetricBadge(item, sortMode) {
    const mode = normalizeFeedSort(sortMode);
    const closed = item.closing_total !== undefined && item.closing_total !== null
      ? Number(item.closing_total)
      : Number(item.total_solves || 0);
    const unclosed = Number(item.unclosed_partial_total || 0);
    const r1 = item.closing_1h !== undefined && item.closing_1h !== null
      ? Number(item.closing_1h)
      : Number(item.solves_1h || 0);
    const r4 = item.closing_4h !== undefined && item.closing_4h !== null
      ? Number(item.closing_4h)
      : Number(item.solves_4h || 0);
    const legacyNote = unclosed > 0 ? ` (${fmtNumber(unclosed)} legacy unclosed excluded)` : "";
    if (mode === "earners") {
      return {
        text: `${fmtNumber(closed)} closed`,
        cls: closed > 0 ? "is-ok" : "",
        title: `${fmtNumber(closed)} closed proof${closed === 1 ? "" : "s"}${legacyNote}`,
      };
    }
    if (mode === "productive") {
      if (r1 > 0) {
        return {
          text: `${r1.toFixed(1)}/hr`,
          cls: "is-ok",
          title: `${r1.toFixed(1)} closed proofs per hour (1h)${legacyNote}`,
        };
      }
      if (r4 > 0) {
        return {
          text: `${r4.toFixed(1)}/hr (4h)`,
          cls: "is-ok",
          title: `${r4.toFixed(1)} closed proofs per hour (4h)${legacyNote}`,
        };
      }
      return {
        text: "0.0/hr",
        cls: "",
        title: `0.0 closed proofs per hour${legacyNote}`,
      };
    }
    if (mode === "active") {
      const sc = Number(item.activity_score || 0);
      return {
        text: `${sc} act`,
        cls: "",
        title: `${sc} recent activity actions`,
      };
    }
    if (mode === "alerts") {
      const a = Number(item.alert_count || 0);
      return {
        text: `${a} alert${a === 1 ? "" : "s"}`,
        cls: "",
        title: `${a} internal alert${a === 1 ? "" : "s"}`,
      };
    }
    if (mode === "recent") {
      const ep = Number(item.last_event_epoch || 0);
      if (ep <= 0) return { text: "idle", cls: "", title: "No recent events recorded" };
      const ageSec = Math.max(0, Date.now() / 1000 - ep);
      const txt = ageSec < 60 ? `${Math.round(ageSec)}s` : `${Math.round(ageSec / 60)}m`;
      return {
        text: txt,
        cls: ageSec < 300 ? "is-ok" : "",
        title: `Last event ${txt} ago`,
      };
    }
    const stKey = String(item.state || "").toLowerCase();
    const checks1h = Number(item.checks_1h || 0);
    const checksPass1h = Number(item.checks_pass_1h || 0);
    const compiles = Number(item.compiles || 0);
    const compilePass = item.compile_pass !== undefined ? Number(item.compile_pass) : Math.max(0, compiles - Number(item.compile_fails || 0));
    if (stKey === "compiling") {
      return {
        text: "checking",
        cls: "is-ok",
        title: item.active_compile_file ? `Checking ${item.active_compile_file}` : "Running Lean proof check",
      };
    }
    if (r1 > 0) {
      return {
        text: `${r1.toFixed(1)}/hr · ${fmtNumber(closed)} cl`,
        cls: "is-ok",
        title: `${r1.toFixed(1)} closed/hr (1h) · ${fmtNumber(closed)} closed total${legacyNote}`,
      };
    }
    if (closed > 0) {
      const r4Tip = r4 > 0 ? ` · ${r4.toFixed(1)}/hr (4h)` : "";
      return {
        text: `${fmtNumber(closed)} closed`,
        cls: "is-ok",
        title: `${fmtNumber(closed)} closed proof${closed === 1 ? "" : "s"}${r4Tip}${legacyNote}`,
      };
    }
    if (checks1h > 0 || compiles > 0) {
      const tot = checks1h > 0 ? checks1h : compiles;
      const ok = checks1h > 0 ? checksPass1h : compilePass;
      return {
        text: ok > 0 ? `${ok}/${tot} ok` : `${tot} chk`,
        cls: ok > 0 ? "is-ok" : "",
        title: `${ok} passed out of ${tot} Lean check${tot === 1 ? "" : "s"}${checks1h > 0 ? " in the last hour" : " recently"}`,
      };
    }
    const evN = Number((item.events || []).length);
    return {
      text: `${evN} ev`,
      cls: "",
      title: `${evN} recent event${evN === 1 ? "" : "s"}`,
    };
  }

  function harnessGroupTitle(harness, kind) {
    return harnessLabel(harness) || (kind === "overseer" ? "Overseer" : "Solvers");
  }

  function getFeedViewMode(id) {
    return state.feedViewMode.get(String(id || "")) === "events" ? "events" : "session";
  }

  const RAIL_MIN_W = 240;
  const RAIL_MIN_H = 220;
  const RAIL_DEFAULT_W = 360;

  function getRailElements(side) {
    const rail = $(side === "left" ? "ov-rail-overseers" : "ov-rail-solvers");
    const shell = rail ? rail.querySelector(".rail-shell") : null;
    return { rail, shell };
  }

  function getRailBounds(side) {
    const { rail, shell } = getRailElements(side);
    if (!rail) return { gutterW: 0, maxH: Math.max(RAIL_MIN_H, Math.floor(window.innerHeight - 130)) };
    const rect = rail.getBoundingClientRect();
    const gutterW = Math.floor(rect.width);
    const maxByViewport = Math.max(RAIL_MIN_H, Math.floor(window.innerHeight - Math.max(0, rect.top) - 12));
    const cssMaxH = shell ? parseFloat(window.getComputedStyle(shell).maxHeight) : NaN;
    const maxH =
      Number.isFinite(cssMaxH) && cssMaxH >= RAIL_MIN_H
        ? Math.min(maxByViewport, Math.floor(cssMaxH))
        : maxByViewport;
    return { gutterW, maxH };
  }

  function applyRailGeometry(side, { width, gap, height, persist = false, skipServer = false } = {}) {
    const isLeft = side === "left";
    const wKey = isLeft ? "railLeftW" : "railRightW";
    const gKey = isLeft ? "railLeftGap" : "railRightGap";
    const hKey = isLeft ? "railLeftH" : "railRightH";

    if (width !== undefined) {
      if (width === null || width === "") {
        state[wKey] = null;
      } else {
        const parsedW = Math.round(Number(width));
        state[wKey] = Number.isFinite(parsedW) && parsedW >= RAIL_MIN_W ? parsedW : null;
      }
    }
    if (gap !== undefined) {
      const parsedG = Math.round(Number(gap));
      state[gKey] = Number.isFinite(parsedG) && parsedG >= 0 ? parsedG : 0;
    }
    if (height !== undefined) {
      if (height === null || height === "") {
        state[hKey] = null;
      } else {
        const parsedH = Math.round(Number(height));
        state[hKey] = Number.isFinite(parsedH) && parsedH >= RAIL_MIN_H ? parsedH : null;
      }
    }

    const { shell } = getRailElements(side);
    const { gutterW, maxH } = getRailBounds(side);
    const hasGutter = gutterW >= RAIL_MIN_W;
    const isAutoW = state[wKey] === null;
    const wCap = hasGutter ? gutterW : 1600;
    const w = isAutoW
      ? (hasGutter ? gutterW : null)
      : Math.max(RAIL_MIN_W, Math.min(wCap, Number(state[wKey]) || RAIL_DEFAULT_W));
    const maxGap = !isAutoW && hasGutter ? Math.max(0, gutterW - w) : 1600;
    const g = isAutoW ? 0 : Math.max(0, Math.min(maxGap, Number(state[gKey]) || 0));
    const h = state[hKey] === null ? null : Math.max(RAIL_MIN_H, Math.min(maxH, Number(state[hKey])));

    const rootStyle = document.documentElement.style;
    if (isAutoW) {
      rootStyle.removeProperty(isLeft ? "--rail-left-w" : "--rail-right-w");
      rootStyle.setProperty(isLeft ? "--rail-left-ml" : "--rail-right-ml", "0px");
      rootStyle.setProperty(isLeft ? "--rail-left-mr" : "--rail-right-mr", "0px");
    } else {
      rootStyle.setProperty(isLeft ? "--rail-left-w" : "--rail-right-w", `${w}px`);
      if (hasGutter) {
        if (isLeft) {
          rootStyle.setProperty("--rail-left-mr", `${g}px`);
          rootStyle.setProperty("--rail-left-ml", `${Math.max(0, gutterW - w - g)}px`);
        } else {
          rootStyle.setProperty("--rail-right-ml", `${g}px`);
          rootStyle.setProperty("--rail-right-mr", `${Math.max(0, gutterW - w - g)}px`);
        }
      } else {
        rootStyle.removeProperty(isLeft ? "--rail-left-ml" : "--rail-right-ml");
        rootStyle.removeProperty(isLeft ? "--rail-left-mr" : "--rail-right-mr");
      }
    }

    if (h !== null) {
      rootStyle.setProperty(isLeft ? "--rail-left-h" : "--rail-right-h", `${h}px`);
      if (shell) shell.classList.add("has-custom-height");
    } else {
      rootStyle.removeProperty(isLeft ? "--rail-left-h" : "--rail-right-h");
      if (shell) shell.classList.remove("has-custom-height");
    }

    if (persist) {
      const prefsPatch = {};
      if (width !== undefined) {
        const nextW = isAutoW ? null : w;
        state[wKey] = nextW;
        safeStorageSet(window.localStorage, isLeft ? "lts_rail_left_w" : "lts_rail_right_w", isAutoW ? "" : String(nextW));
        prefsPatch[isLeft ? "rail_left_w" : "rail_right_w"] = nextW;
        if (isAutoW && gap === undefined) {
          state[gKey] = 0;
          safeStorageSet(window.localStorage, isLeft ? "lts_rail_left_gap" : "lts_rail_right_gap", "0");
          prefsPatch[isLeft ? "rail_left_gap" : "rail_right_gap"] = 0;
        }
      }
      if (gap !== undefined) {
        const nextG = isAutoW ? 0 : g;
        state[gKey] = nextG;
        safeStorageSet(window.localStorage, isLeft ? "lts_rail_left_gap" : "lts_rail_right_gap", String(nextG));
        prefsPatch[isLeft ? "rail_left_gap" : "rail_right_gap"] = nextG;
      }
      if (height !== undefined) {
        state[hKey] = h;
        safeStorageSet(window.localStorage, isLeft ? "lts_rail_left_h" : "lts_rail_right_h", h === null ? "" : String(h));
        prefsPatch[isLeft ? "rail_left_h" : "rail_right_h"] = h;
      }
      if (!skipServer && Object.keys(prefsPatch).length > 0) {
        saveUiPrefsToServer(prefsPatch, { immediate: true });
      }
    }
    return { width: isAutoW ? null : w, gap: isAutoW ? 0 : g, height: h };
  }

  function syncAllRailGeometry() {
    const leftEl = getRailElements("left").rail;
    const rightEl = getRailElements("right").rail;
    const sample = leftEl || rightEl;
    if (sample && typeof sample.getBoundingClientRect === "function" && document.documentElement && document.documentElement.style) {
      const rect = sample.getBoundingClientRect();
      if (rect && Number.isFinite(rect.top) && rect.top >= 40) {
        const chromeH = Math.max(136, Math.min(360, Math.round(rect.top + 16)));
        document.documentElement.style.setProperty("--ov-chrome-h", `${chromeH}px`);
      }
    }
    applyRailGeometry("left", { persist: false });
    applyRailGeometry("right", { persist: false });
  }

  function initRailResizers() {
    syncAllRailGeometry();
    const pointerMap = {
      w: "ew-resize",
      e: "ew-resize",
      s: "ns-resize",
      sw: "nesw-resize",
      se: "nwse-resize",
    };

    document.querySelectorAll(".rail-resize-handle[data-rail-side][data-resize-dir]").forEach((handle) => {
      const side = handle.getAttribute("data-rail-side") === "left" ? "left" : "right";
      const dir = String(handle.getAttribute("data-resize-dir") || "").toLowerCase();
      const { rail, shell } = getRailElements(side);
      if (!rail || !shell) return;
      if (!pointerMap[dir]) return;

      handle.addEventListener("pointerdown", (ev) => {
        if (state.overviewLayout && state.overviewLayout.mode === "free") {
          return;
        }
        if (ev.button !== 0) return;
        ev.preventDefault();
        const railRect = rail.getBoundingClientRect();
        const shellRect = shell.getBoundingClientRect();
        const bounds = getRailBounds(side);
        const G = Math.max(RAIL_MIN_W, bounds.gutterW);
        const maxH = bounds.maxH;
        const startLeft = Math.max(0, Math.round(shellRect.left - railRect.left));
        const startRight = Math.min(G, Math.round(shellRect.right - railRect.left));
        const startH = Math.round(shellRect.height);
        const startX = ev.clientX;
        const startY = ev.clientY;
        const hKey = side === "left" ? "railLeftH" : "railRightH";

        document.documentElement.style.setProperty("--rail-drag-pointer", pointerMap[dir]);
        handle.classList.add("is-dragging");
        document.body.classList.add("is-resizing-rail");
        if (typeof handle.setPointerCapture === "function") {
          try {
            handle.setPointerCapture(ev.pointerId);
          } catch (_e) {
            // Ignore synthetic events without active pointer id
          }
        }

        let didMove = false;
        let dirtyW = false;
        let dirtyG = false;
        let dirtyH = false;
        let ended = false;
        let lastGeom = {
          width: startRight - startLeft,
          gap: side === "left" ? Math.max(0, G - startRight) : Math.max(0, startLeft),
          height: state[hKey],
        };

        const onMove = (moveEv) => {
          const dx = moveEv.clientX - startX;
          const dy = moveEv.clientY - startY;
          if (!didMove && dx === 0 && dy === 0) return;
          didMove = true;
          const update = { persist: false };
          if (dir.includes("w") || dir.includes("e")) {
            let newLeft = startLeft;
            let newRight = startRight;
            if (dir.includes("w")) {
              newRight = startRight;
              newLeft = Math.max(0, Math.min(startRight - RAIL_MIN_W, Math.round(startLeft + dx)));
            } else {
              newLeft = startLeft;
              newRight = Math.max(startLeft + RAIL_MIN_W, Math.min(G, Math.round(startRight + dx)));
            }
            update.width = newRight - newLeft;
            update.gap = side === "left" ? Math.max(0, G - newRight) : Math.max(0, newLeft);
            dirtyW = true;
            dirtyG = true;
          }
          if (dir.includes("s")) {
            update.height = Math.max(RAIL_MIN_H, Math.min(maxH, Math.round(startH + dy)));
            dirtyH = true;
          }
          lastGeom = applyRailGeometry(side, update);
        };

        const onEnd = () => {
          if (ended) return;
          ended = true;
          handle.classList.remove("is-dragging");
          document.body.classList.remove("is-resizing-rail");
          document.documentElement.style.removeProperty("--rail-drag-pointer");
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onEnd);
          window.removeEventListener("pointercancel", onEnd);
          if (didMove) {
            const persistPatch = { persist: true };
            if (dirtyW) persistPatch.width = lastGeom.width;
            if (dirtyG) persistPatch.gap = lastGeom.gap;
            if (dirtyH) persistPatch.height = lastGeom.height;
            applyRailGeometry(side, persistPatch);
          }
        };

        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onEnd);
        window.addEventListener("pointercancel", onEnd);
      });

      handle.addEventListener("dblclick", () => {
        if (state.overviewLayout && state.overviewLayout.mode === "free") {
          const winId = side === "left" ? "rail-overseers" : "rail-solvers";
          if (dir.includes("n") || dir.includes("s")) {
            setOverviewWindowGeometry(winId, { h: null, persist: true });
          }
          return;
        }
        const { gutterW, maxH } = getRailBounds(side);
        if (gutterW < RAIL_MIN_W) return;
        const curW = Math.round(shell.getBoundingClientRect().width);
        const curH = Math.round(shell.getBoundingClientRect().height);
        const wKey = side === "left" ? "railLeftW" : "railRightW";
        const gKey = side === "left" ? "railLeftGap" : "railRightGap";
        const hKey = side === "left" ? "railLeftH" : "railRightH";
        const isFullW = curW >= gutterW - 12;
        const isFullH = state[hKey] !== null && curH >= maxH - 12;
        if (dir === "w" || dir === "e") {
          applyRailGeometry(side, {
            width: isFullW ? Math.min(RAIL_DEFAULT_W, gutterW) : null,
            gap: 0,
            persist: true,
          });
        } else if (dir === "s") {
          applyRailGeometry(side, {
            height: isFullH ? null : maxH,
            persist: true,
          });
        } else {
          if (state[wKey] !== null || state[hKey] !== null || state[gKey] > 0) {
            applyRailGeometry(side, {
              width: null,
              gap: 0,
              height: null,
              persist: true,
            });
          } else {
            applyRailGeometry(side, {
              width: null,
              gap: 0,
              height: maxH,
              persist: true,
            });
          }
        }
      });

      handle.addEventListener("keydown", (ev) => {
        const step = ev.shiftKey ? 64 : 24;
        if (state.overviewLayout && state.overviewLayout.mode === "free") {
          const winId = side === "left" ? "rail-overseers" : "rail-solvers";
          const curG = state.overviewLayout.windows && state.overviewLayout.windows[winId];
          if (!curG) return;
          if (ev.key === "Home") {
            ev.preventDefault();
            if (dir.includes("n") || dir.includes("s")) {
              setOverviewWindowGeometry(winId, { h: null, persist: true });
            }
            return;
          }
          const minW = minWidthForWin(winId);
          const el = getOverviewWindowEl(winId);
          const r = el && typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
          const curH = curG.h !== null && curG.h !== undefined ? curG.h : Math.round((r && r.height) || 420);
          let patch = null;
          if (dir.includes("e") && (ev.key === "ArrowLeft" || ev.key === "ArrowRight")) {
            patch = { w: Math.max(minW, curG.w + (ev.key === "ArrowRight" ? step : -step)) };
          } else if (dir.includes("w") && (ev.key === "ArrowLeft" || ev.key === "ArrowRight")) {
            const dx = ev.key === "ArrowRight" ? step : -step;
            const rightEdge = curG.x + curG.w;
            const clamped = Math.max(minW, curG.w - dx);
            const nx = Math.max(0, rightEdge - clamped);
            patch = { x: nx, w: rightEdge - nx };
          } else if (dir.includes("s") && (ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
            patch = { h: Math.max(CANVAS_MIN_H, curH + (ev.key === "ArrowDown" ? step : -step)) };
          } else if (dir.includes("n") && (ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
            const dy = ev.key === "ArrowDown" ? step : -step;
            const bottomEdge = curG.y + curH;
            const clampedH = Math.max(CANVAS_MIN_H, curH - dy);
            const ny = Math.max(0, bottomEdge - clampedH);
            patch = { y: ny, h: bottomEdge - ny };
          }
          if (patch) {
            ev.preventDefault();
            setOverviewWindowGeometry(winId, { ...patch, persist: true });
          }
          return;
        }
        const { gutterW, maxH } = getRailBounds(side);
        if (gutterW < RAIL_MIN_W) return;
        if (ev.key === "Home") {
          ev.preventDefault();
          if (dir === "w" || dir === "e") {
            applyRailGeometry(side, { width: null, gap: 0, persist: true });
          } else if (dir === "s") {
            applyRailGeometry(side, { height: null, persist: true });
          } else {
            applyRailGeometry(side, { width: null, gap: 0, height: null, persist: true });
          }
          return;
        }
        const railRect = rail.getBoundingClientRect();
        const shellRect = shell.getBoundingClientRect();
        const startLeft = Math.max(0, Math.round(shellRect.left - railRect.left));
        const startRight = Math.min(gutterW, Math.round(shellRect.right - railRect.left));
        if ((dir === "w" || dir === "e") && (ev.key === "ArrowLeft" || ev.key === "ArrowRight")) {
          ev.preventDefault();
          const dx = ev.key === "ArrowLeft" ? -step : step;
          let newLeft = startLeft;
          let newRight = startRight;
          if (dir === "w") {
            newLeft = Math.max(0, Math.min(startRight - RAIL_MIN_W, startLeft + dx));
          } else {
            newRight = Math.max(startLeft + RAIL_MIN_W, Math.min(gutterW, startRight + dx));
          }
          applyRailGeometry(side, {
            width: newRight - newLeft,
            gap: side === "left" ? Math.max(0, gutterW - newRight) : Math.max(0, newLeft),
            persist: true,
          });
        } else if (dir === "s" && (ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
          ev.preventDefault();
          const curH = Math.round(shellRect.height);
          const dy = ev.key === "ArrowUp" ? -step : step;
          applyRailGeometry(side, {
            height: Math.max(RAIL_MIN_H, Math.min(maxH, curH + dy)),
            persist: true,
          });
        }
      });
    });

    let resizeRaf = 0;
    const scheduleSync = () => {
      if (resizeRaf) return;
      resizeRaf = requestAnimationFrame(() => {
        resizeRaf = 0;
        syncAllRailGeometry();
      });
    };
    window.addEventListener("resize", scheduleSync);
    if (typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(scheduleSync);
      ["left", "right"].forEach((side) => {
        const { rail } = getRailElements(side);
        if (rail) ro.observe(rail);
      });
    }
  }

  // ---------- Composable Overview 2D Free Canvas & Gutter Harness Pointer DnD ----------

  const DEFAULT_OVERVIEW_ORDER = [
    "hero-internal",
    "hero-external",
    "resources",
    "pools",
    "pipeline",
    "services",
    "armada",
    "health",
    "activity",
    "uploads",
    "solvers",
  ];
  const ALL_OVERVIEW_WINS = [...DEFAULT_OVERVIEW_ORDER, "rail-overseers", "rail-solvers"];
  const VALID_OVERVIEW_WIN_SET = new Set(ALL_OVERVIEW_WINS);
  const RAIL_WIN_SET = new Set(["rail-overseers", "rail-solvers"]);
  const GUTTER_GROUP_KEY_RE = /^(?:solver|overseer):[a-z0-9][a-z0-9_-]{0,40}$/;
  const CANVAS_SNAP_GAP = 12;
  const CANVAS_SNAP_THRESH = 14;
  const CANVAS_MIN_W = 240;
  const CANVAS_CENTER_MIN_W = 280;
  const CANVAS_MIN_H = 110;
  const CANVAS_MAX_X = 6000;
  const CANVAS_MAX_Y = 6000;
  const CANVAS_MAX_W = 3600;
  const CANVAS_MAX_H = 3000;

  function getOverviewWindowEl(winId) {
    if (winId === "rail-overseers") return $("ov-rail-overseers");
    if (winId === "rail-solvers") return $("ov-rail-solvers");
    const deck = $("ov-center-deck");
    if (deck && typeof deck.querySelector === "function") {
      return deck.querySelector(`.ov-win[data-win-id="${winId}"]`);
    }
    if (typeof document.querySelector === "function") {
      return document.querySelector(`.ov-win[data-win-id="${winId}"]`);
    }
    return null;
  }

  function isOverviewWindowVisible(el) {
    if (!el) return false;
    if (el.classList && el.classList.contains("hidden")) return false;
    return true;
  }

  function minWidthForWin(winId) {
    return RAIL_WIN_SET.has(winId) ? CANVAS_MIN_W : CANVAS_CENTER_MIN_W;
  }

  function clampWinGeom(winId, rawGeom) {
    const minW = minWidthForWin(winId);
    const gx = Math.round(Number(rawGeom.x));
    const gy = Math.round(Number(rawGeom.y));
    const gw = Math.round(Number(rawGeom.w));
    const out = {
      x: Number.isFinite(gx) ? Math.max(0, Math.min(CANVAS_MAX_X, gx)) : 0,
      y: Number.isFinite(gy) ? Math.max(0, Math.min(CANVAS_MAX_Y, gy)) : 0,
      w: Number.isFinite(gw) ? Math.max(Math.min(minW, 220), Math.min(CANVAS_MAX_W, gw)) : 480,
    };
    if (rawGeom.w !== undefined && Number.isFinite(gw)) {
      out.w = Math.max(220, Math.min(CANVAS_MAX_W, gw));
    }
    if (Object.prototype.hasOwnProperty.call(rawGeom, "h")) {
      if (rawGeom.h === null || rawGeom.h === "") {
        out.h = null;
      } else {
        const gh = Math.round(Number(rawGeom.h));
        if (Number.isFinite(gh)) {
          out.h = Math.max(100, Math.min(CANVAS_MAX_H, gh));
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(rawGeom, "z")) {
      const gz = Math.round(Number(rawGeom.z));
      if (Number.isFinite(gz)) {
        out.z = Math.max(1, Math.min(1000, gz));
      }
    }
    return out;
  }

  function normalizeOverviewLayout(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {};
    }
    const out = {};
    if (raw.mode === "default" || raw.mode === "free") {
      out.mode = raw.mode;
    }
    if (raw.windows && typeof raw.windows === "object" && !Array.isArray(raw.windows)) {
      const windows = {};
      Object.keys(raw.windows).forEach((k) => {
        if (!VALID_OVERVIEW_WIN_SET.has(k)) return;
        const g = raw.windows[k];
        if (!g || typeof g !== "object" || Array.isArray(g)) return;
        if (g.x === undefined || g.y === undefined || g.w === undefined) return;
        const gx = Number(g.x);
        const gy = Number(g.y);
        const gw = Number(g.w);
        if (!Number.isFinite(gx) || !Number.isFinite(gy) || !Number.isFinite(gw)) return;
        windows[k] = clampWinGeom(k, g);
      });
      if (Object.keys(windows).length) out.windows = windows;
    }
    if (raw.collapsed && typeof raw.collapsed === "object" && !Array.isArray(raw.collapsed)) {
      const collapsed = {};
      Object.keys(raw.collapsed).forEach((k) => {
        if (VALID_OVERVIEW_WIN_SET.has(k) && typeof raw.collapsed[k] === "boolean") {
          collapsed[k] = raw.collapsed[k];
        }
      });
      if (Object.keys(collapsed).length) out.collapsed = collapsed;
    }
    if (raw.gutter_groups && typeof raw.gutter_groups === "object" && !Array.isArray(raw.gutter_groups)) {
      const gg = { left: [], right: [] };
      const seen = new Set();
      ["left", "right"].forEach((side) => {
        const arr = raw.gutter_groups[side];
        if (!Array.isArray(arr)) return;
        arr.forEach((item) => {
          if (seen.size >= 32) return;
          if (typeof item === "string" && GUTTER_GROUP_KEY_RE.test(item) && !seen.has(item)) {
            seen.add(item);
            gg[side].push(item);
          }
        });
      });
      if (gg.left.length || gg.right.length) out.gutter_groups = gg;
    }
    return out;
  }

  function isOverviewLayoutCustomized(layout) {
    const l = layout && typeof layout === "object" ? layout : {};
    if (l.mode === "free") return true;
    if (l.windows && Object.keys(l.windows).length > 0) return true;
    if (l.collapsed && Object.keys(l.collapsed).some((k) => Boolean(l.collapsed[k]))) return true;
    if (l.gutter_groups && ((l.gutter_groups.left && l.gutter_groups.left.length) || (l.gutter_groups.right && l.gutter_groups.right.length))) return true;
    if (state.railLeftW !== null || state.railRightW !== null || state.railLeftH !== null || state.railRightH !== null || state.railLeftGap > 0 || state.railRightGap > 0) return true;
    return false;
  }

  function persistOverviewLayout({ skipServer = false, serverPatch = null } = {}) {
    state.overviewLayout = normalizeOverviewLayout(state.overviewLayout);
    safeStorageSet(window.localStorage, "lts_overview_layout", JSON.stringify(state.overviewLayout));
    if (!skipServer) {
      saveUiPrefsToServer({ overview_layout: serverPatch || state.overviewLayout }, { immediate: true });
    }
  }

  function promoteToFreeCanvas() {
    const layout = normalizeOverviewLayout(state.overviewLayout);
    if (layout.mode === "free" && layout.windows && Object.keys(layout.windows).length > 0) {
      state.overviewLayout = layout;
      return layout;
    }
    const canvas = $("ov-live-content");
    const canvasRect = canvas && typeof canvas.getBoundingClientRect === "function"
      ? canvas.getBoundingClientRect()
      : { left: 0, top: 0, width: 1400, height: 760 };
    const snap = Object.assign({}, layout.windows || {});
    ALL_OVERVIEW_WINS.forEach((id, idx) => {
      const el = getOverviewWindowEl(id);
      if (!isOverviewWindowVisible(el) || typeof el.getBoundingClientRect !== "function") return;
      const r = el.getBoundingClientRect();
      if (r.width <= 0) return;
      let seededH = null;
      if (RAIL_WIN_SET.has(id)) {
        const isCollapsedRail = Boolean(layout.collapsed && layout.collapsed[id]);
        if (isCollapsedRail) {
          const savedH = id === "rail-overseers" ? state.railLeftH : state.railRightH;
          seededH = savedH && Number.isFinite(Number(savedH)) ? Math.max(220, Math.round(Number(savedH))) : 520;
        } else {
          seededH = Math.max(220, Math.round(r.height));
        }
      }
      snap[id] = clampWinGeom(id, {
        x: Math.round(r.left - canvasRect.left),
        y: Math.round(r.top - canvasRect.top),
        w: Math.round(r.width),
        h: seededH,
        z: idx + 1,
      });
    });
    layout.mode = "free";
    layout.windows = snap;
    state.overviewLayout = layout;
    applyOverviewLayout({ persist: false });
    return layout;
  }

  function nextFreeCanvasZ(layout) {
    let maxZ = 1;
    const wins = (layout && layout.windows) || {};
    Object.keys(wins).forEach((k) => {
      const z = Number(wins[k] && wins[k].z) || 1;
      if (z > maxZ) maxZ = z;
    });
    if (maxZ >= 200) {
      // Renumber cleanly to stay well below chrome and overlay z-indexes
      const entries = Object.keys(wins).sort((a, b) => (Number(wins[a].z) || 1) - (Number(wins[b].z) || 1));
      entries.forEach((k, idx) => {
        wins[k].z = idx + 1;
      });
      return entries.length + 1;
    }
    return maxZ + 1;
  }

  function bringOverviewWindowToFront(winId, { persist = false } = {}) {
    if (!VALID_OVERVIEW_WIN_SET.has(winId)) return;
    const layout = normalizeOverviewLayout(state.overviewLayout);
    if (layout.mode !== "free" || !layout.windows || !layout.windows[winId]) return;
    layout.windows[winId].z = nextFreeCanvasZ(layout);
    state.overviewLayout = layout;
    const el = getOverviewWindowEl(winId);
    if (el && el.style && typeof el.style.setProperty === "function") {
      el.style.setProperty("--wz", String(layout.windows[winId].z));
    }
    if (persist) persistOverviewLayout();
  }

  let _freeReflowRaf = 0;

  function measureOverviewWindowRect(winId, layout = null, canvasW = 0, overrideYMap = null) {
    const l = layout || state.overviewLayout || {};
    const g = l.windows && l.windows[winId];
    const el = getOverviewWindowEl(winId);
    if (!g || !isOverviewWindowVisible(el)) return null;
    const isCol = Boolean(l.collapsed && l.collapsed[winId]);
    const hasBounds = canvasW >= 480 && canvasW <= 1679;
    const rawW = Number(g.w) || 0;
    const rawX = Number(g.x) || 0;
    const w = hasBounds ? Math.min(rawW, Math.max(220, canvasW)) : rawW;
    const x = hasBounds ? Math.max(0, Math.min(rawX, Math.max(0, canvasW - w))) : rawX;
    const y =
      overrideYMap && Object.prototype.hasOwnProperty.call(overrideYMap, winId)
        ? Number(overrideYMap[winId]) || 0
        : Number(g.y) || 0;
    const rectH =
      el && typeof el.getBoundingClientRect === "function"
        ? Math.round(Number(el.getBoundingClientRect().height) || 0)
        : 0;
    let h = 0;
    if (isCol) {
      h = rectH || 48;
    } else if (g.h !== null && g.h !== undefined) {
      h = Number(g.h) || 0;
    } else {
      h = rectH || Number(el.offsetHeight || 0) || 0;
    }
    return {
      id: winId,
      x,
      y,
      w,
      h,
      hAuto: g.h === null || g.h === undefined,
      right: x + w,
      bottom: y + h,
    };
  }

  function collectVisibleFreeRects(excludeWinId = "", layout = null, canvasW = 0, overrideYMap = null) {
    const out = [];
    const l = layout || state.overviewLayout || {};
    ALL_OVERVIEW_WINS.forEach((id) => {
      if (id === excludeWinId) return;
      const r = measureOverviewWindowRect(id, l, canvasW, overrideYMap);
      if (r && r.w > 0 && r.h > 0) out.push(r);
    });
    return out;
  }

  function _pickSnapDelta(pairs, thresh) {
    let bestDelta = 0;
    let bestAbs = thresh + 1;
    let snapped = false;
    for (let i = 0; i < pairs.length; i++) {
      const edge = pairs[i][0];
      const targets = pairs[i][1];
      for (let j = 0; j < targets.length; j++) {
        const d = targets[j] - edge;
        const absD = Math.abs(d);
        if (absD <= thresh && absD < bestAbs) {
          bestAbs = absD;
          bestDelta = d;
          snapped = true;
        }
      }
    }
    return { delta: bestDelta, snapped };
  }

  function snapDragPosition(
    winId,
    rawX,
    rawY,
    w,
    h,
    { altKey = false, gridOn = false, layout = null, siblings = null, canvasW = 0 } = {}
  ) {
    const baseX = Math.max(0, Math.min(CANVAS_MAX_X, maybeGridSnap(rawX, gridOn)));
    const baseY = Math.max(0, Math.min(CANVAS_MAX_Y, maybeGridSnap(rawY, gridOn)));
    if (altKey) {
      return { x: baseX, y: baseY, snappedX: false, snappedY: false };
    }
    const sibs = Array.isArray(siblings)
      ? siblings
      : collectVisibleFreeRects(winId, layout, canvasW, state._freeCanvasYMap || null);
    const width = Math.max(0, Number(w) || 0);
    const height = Math.max(0, Number(h) || 0);
    const leftTargets = [0];
    const rightTargets = canvasW > 0 ? [canvasW] : [];
    const topTargets = [0];
    const bottomTargets = [];
    sibs.forEach((s) => {
      if (!s) return;
      const sx = Number(s.x) || 0;
      const sy = Number(s.y) || 0;
      const sr = s.right !== undefined ? Number(s.right) : sx + (Number(s.w) || 0);
      const sb = s.bottom !== undefined ? Number(s.bottom) : sy + (Number(s.h) || 0);
      leftTargets.push(sx, sr + CANVAS_SNAP_GAP);
      rightTargets.push(sr, sx - CANVAS_SNAP_GAP);
      topTargets.push(sy, sb + CANVAS_SNAP_GAP);
      bottomTargets.push(sb, sy - CANVAS_SNAP_GAP);
    });
    const xPairs = [[baseX, leftTargets]];
    if (width > 0) xPairs.push([baseX + width, rightTargets]);
    const yPairs = [[baseY, topTargets]];
    if (height > 0) yPairs.push([baseY + height, bottomTargets]);
    const sx = _pickSnapDelta(xPairs, CANVAS_SNAP_THRESH);
    const sy = _pickSnapDelta(yPairs, CANVAS_SNAP_THRESH);
    return {
      x: Math.max(0, Math.min(CANVAS_MAX_X, Math.round(baseX + sx.delta))),
      y: Math.max(0, Math.min(CANVAS_MAX_Y, Math.round(baseY + sy.delta))),
      snappedX: sx.snapped,
      snappedY: sy.snapped,
    };
  }

  function snapResizeEdges(
    winId,
    dir,
    rect,
    {
      altKey = false,
      gridOn = false,
      minW = CANVAS_CENTER_MIN_W,
      minH = CANVAS_MIN_H,
      layout = null,
      siblings = null,
      canvasW = 0,
    } = {}
  ) {
    const hasCustomH = Boolean(rect && rect.hasCustomH);
    let nx = Math.max(0, Number(rect && rect.x) || 0);
    let ny = Math.max(0, Number(rect && rect.y) || 0);
    let nw = Math.max(minW, Number(rect && rect.w) || minW);
    const rawH = rect && rect.h !== null && rect.h !== undefined ? Number(rect.h) : null;
    let nh = hasCustomH ? Math.max(minH, rawH !== null && Number.isFinite(rawH) ? rawH : minH) : null;
    if (altKey) {
      return {
        x: Math.round(nx),
        y: Math.round(ny),
        w: Math.round(nw),
        h: nh === null ? null : Math.round(nh),
      };
    }
    const sibs = Array.isArray(siblings)
      ? siblings
      : collectVisibleFreeRects(winId, layout, canvasW, state._freeCanvasYMap || null);
    const eTargets = canvasW > 0 ? [canvasW] : [];
    const wTargets = [0];
    const sTargets = [];
    const nTargets = [0];
    sibs.forEach((s) => {
      if (!s) return;
      const sx = Number(s.x) || 0;
      const sy = Number(s.y) || 0;
      const sr = s.right !== undefined ? Number(s.right) : sx + (Number(s.w) || 0);
      const sb = s.bottom !== undefined ? Number(s.bottom) : sy + (Number(s.h) || 0);
      eTargets.push(sx - CANVAS_SNAP_GAP, sr, sx);
      wTargets.push(sr + CANVAS_SNAP_GAP, sx, sr);
      sTargets.push(sy - CANVAS_SNAP_GAP, sb, sy);
      nTargets.push(sb + CANVAS_SNAP_GAP, sy, sb);
    });
    if (dir.includes("e")) {
      const rightEdge = nx + nw;
      const d = _pickSnapDelta([[rightEdge, eTargets]], CANVAS_SNAP_THRESH);
      nw = Math.max(minW, Math.round(rightEdge + d.delta - nx));
    }
    if (dir.includes("w")) {
      const fixedRight = nx + nw;
      const d = _pickSnapDelta([[nx, wTargets]], CANVAS_SNAP_THRESH);
      const snappedLeft = Math.round(nx + d.delta);
      nx = Math.max(0, Math.min(fixedRight - minW, snappedLeft));
      nw = Math.round(fixedRight - nx);
    }
    if (hasCustomH && dir.includes("s")) {
      const botEdge = ny + nh;
      const d = _pickSnapDelta([[botEdge, sTargets]], CANVAS_SNAP_THRESH);
      nh = Math.max(minH, Math.round(botEdge + d.delta - ny));
    }
    if (hasCustomH && dir.includes("n")) {
      const fixedBottom = ny + nh;
      const d = _pickSnapDelta([[ny, nTargets]], CANVAS_SNAP_THRESH);
      const snappedTop = Math.round(ny + d.delta);
      ny = Math.max(0, Math.min(fixedBottom - minH, snappedTop));
      nh = Math.round(fixedBottom - ny);
    }
    return {
      x: Math.max(0, Math.min(CANVAS_MAX_X, Math.round(nx))),
      y: Math.max(0, Math.min(CANVAS_MAX_Y, Math.round(ny))),
      w: Math.max(minW, Math.min(CANVAS_MAX_W, Math.round(nw))),
      h: nh === null ? null : Math.max(minH, Math.min(CANVAS_MAX_H, Math.round(nh))),
    };
  }

  function computeCollisionFreeYMap(rects, { gap = CANVAS_SNAP_GAP } = {}) {
    const items = (Array.isArray(rects) ? rects : []).filter(
      (r) => r && !RAIL_WIN_SET.has(r.id) && r.w > 0 && r.h > 0
    );
    const yMap = {};
    items.forEach((r) => {
      yMap[r.id] = Number(r.y) || 0;
    });
    const horizOverlap = (a, b) =>
      Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);

    for (let pass = 0; pass < 10; pass++) {
      let changed = false;
      const ordered = items.slice().sort((a, b) => {
        const dy = yMap[a.id] - yMap[b.id];
        if (dy !== 0) return dy;
        if (a.x !== b.x) return a.x - b.x;
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      });
      for (let i = 0; i < ordered.length; i++) {
        const upper = ordered[i];
        if (!upper.hAuto) continue;
        const uTop = yMap[upper.id];
        const uBottom = uTop + upper.h;
        for (let j = i + 1; j < ordered.length; j++) {
          const lower = ordered[j];
          const lTop = yMap[lower.id];
          if (uTop >= lTop) continue;
          const overlapW = horizOverlap(upper, lower);
          if (overlapW < 0.5 * Math.min(upper.w, lower.w)) continue;
          if (lTop >= uTop + upper.h * 0.5 && lTop < uBottom) {
            const nextY = Math.min(CANVAS_MAX_Y, Math.round(uBottom + gap));
            if (nextY > lTop) {
              yMap[lower.id] = nextY;
              changed = true;
            }
          }
        }
      }
      if (!changed) break;
    }
    return yMap;
  }

  function reflowFreeCanvasPositions() {
    const layout = state.overviewLayout || {};
    if (layout.mode !== "free" || !layout.windows) {
      state._freeCanvasYMap = null;
      return {};
    }
    const canvas = $("ov-live-content");
    const canvasW =
      canvas && typeof canvas.getBoundingClientRect === "function"
        ? Math.round(canvas.getBoundingClientRect().width || 0)
        : 0;
    const rects = [];
    ALL_OVERVIEW_WINS.forEach((id) => {
      if (RAIL_WIN_SET.has(id)) return;
      const r = measureOverviewWindowRect(id, layout, canvasW, null);
      if (r && r.w > 0 && r.h > 0) rects.push(r);
    });
    const yMap = computeCollisionFreeYMap(rects, { gap: CANVAS_SNAP_GAP });
    state._freeCanvasYMap = yMap;
    ALL_OVERVIEW_WINS.forEach((id) => {
      if (RAIL_WIN_SET.has(id)) return;
      const g = layout.windows[id];
      const el = getOverviewWindowEl(id);
      if (!g || !el) return;
      const resolvedY = Object.prototype.hasOwnProperty.call(yMap, id) ? yMap[id] : g.y;
      if (el.style && typeof el.style.setProperty === "function") {
        el.style.setProperty("--wy", `${resolvedY}px`);
      }
    });
    updateFreeCanvasHeight(yMap);
    return yMap;
  }

  function scheduleFreeCanvasReflow() {
    if (state._draggingOverviewWindow) return;
    if (!state.overviewLayout || state.overviewLayout.mode !== "free") return;
    if (typeof requestAnimationFrame !== "function") {
      reflowFreeCanvasPositions();
      return;
    }
    if (_freeReflowRaf) return;
    _freeReflowRaf = requestAnimationFrame(() => {
      _freeReflowRaf = 0;
      if (!state._draggingOverviewWindow && state.overviewLayout && state.overviewLayout.mode === "free") {
        reflowFreeCanvasPositions();
      }
    });
  }

  function updateFreeCanvasHeight(resolvedYMap = null) {
    const canvas = $("ov-live-content");
    if (!canvas || !canvas.classList || !canvas.classList.contains("is-free-canvas")) return;
    const layout = state.overviewLayout || {};
    const wins = layout.windows || {};
    let maxBottom = 720;
    ALL_OVERVIEW_WINS.forEach((id) => {
      const el = getOverviewWindowEl(id);
      if (!isOverviewWindowVisible(el)) return;
      const g = wins[id];
      const topY =
        resolvedYMap && Object.prototype.hasOwnProperty.call(resolvedYMap, id)
          ? Number(resolvedYMap[id]) || 0
          : g
            ? Number(g.y) || 0
            : 0;
      let h = 0;
      if (layout.collapsed && layout.collapsed[id]) {
        h = typeof el.getBoundingClientRect === "function" ? Math.round(el.getBoundingClientRect().height) || 48 : 48;
      } else if (g && g.h !== null && g.h !== undefined) {
        h = Number(g.h) || 0;
      } else if (typeof el.getBoundingClientRect === "function") {
        h = Math.round(el.getBoundingClientRect().height) || 0;
      }
      if (topY + h > maxBottom) maxBottom = topY + h;
    });
    if (canvas.style && typeof canvas.style.setProperty === "function") {
      canvas.style.setProperty("--ov-canvas-h", `${Math.max(760, Math.round(maxBottom + 48))}px`);
    }
  }

  function applyOverviewLayout({ persist = false, skipServer = false } = {}) {
    const layout = normalizeOverviewLayout(state.overviewLayout);
    state.overviewLayout = layout;
    const canvas = $("ov-live-content");
    const isFree = layout.mode === "free";

    if (canvas && canvas.classList) {
      canvas.classList.toggle("is-free-canvas", isFree);
    }

    // Ensure every visible window has fallback geometry in free mode
    let maxBottom = 0;
    if (isFree) {
      const wins = Object.assign({}, layout.windows || {});
      // Split-window inheritance: seamlessly split legacy bundled cards inside their exact footprint
      if (wins.pipeline && !wins.services && isOverviewWindowVisible(getOverviewWindowEl("services"))) {
        const p = wins.pipeline;
        const pz = Number(p.z) || 2;
        if (p.h !== null && p.h !== undefined && Number.isFinite(Number(p.h)) && Number(p.h) >= 300) {
          const proofH = Math.min(200, Math.max(168, Math.round(Number(p.h) * 0.37)));
          const servicesH = Math.max(CANVAS_MIN_H, Number(p.h) - proofH - CANVAS_SNAP_GAP);
          wins.pipeline = clampWinGeom("pipeline", { x: p.x, y: p.y, w: p.w, h: proofH, z: pz });
          wins.services = clampWinGeom("services", {
            x: p.x,
            y: p.y + proofH + CANVAS_SNAP_GAP,
            w: p.w,
            h: servicesH,
            z: Math.min(1000, pz + 1),
          });
        } else {
          wins.services = clampWinGeom("services", {
            x: p.x,
            y: p.y + (Number(p.h) || 190) + CANVAS_SNAP_GAP,
            w: p.w,
            h: null,
            z: Math.min(1000, pz + 1),
          });
        }
      }
      const needAct = !wins.activity && isOverviewWindowVisible(getOverviewWindowEl("activity"));
      const needUpl = !wins.uploads && isOverviewWindowVisible(getOverviewWindowEl("uploads"));
      if (wins.health && (needAct || needUpl) && !wins.activity && !wins.uploads) {
        const h = wins.health;
        const hz = Number(h.z) || 2;
        const canSide = Number(h.w) >= CANVAS_CENTER_MIN_W * 2 + CANVAS_SNAP_GAP;
        const halfW = Math.floor((Number(h.w) - CANVAS_SNAP_GAP) / 2);
        const rightW = Number(h.w) - halfW - CANVAS_SNAP_GAP;
        if (h.h !== null && h.h !== undefined && Number.isFinite(Number(h.h)) && Number(h.h) >= 340) {
          const topH = Math.max(210, Math.round((Number(h.h) - CANVAS_SNAP_GAP) * 0.57));
          const botH = Math.max(CANVAS_MIN_H, Number(h.h) - topH - CANVAS_SNAP_GAP);
          const botY = h.y + topH + CANVAS_SNAP_GAP;
          wins.health = clampWinGeom("health", { x: h.x, y: h.y, w: h.w, h: topH, z: hz });
          if (canSide) {
            if (needAct) {
              wins.activity = clampWinGeom("activity", {
                x: h.x,
                y: botY,
                w: halfW,
                h: botH,
                z: Math.min(1000, hz + 1),
              });
            }
            if (needUpl) {
              wins.uploads = clampWinGeom("uploads", {
                x: h.x + halfW + CANVAS_SNAP_GAP,
                y: botY,
                w: rightW,
                h: botH,
                z: Math.min(1000, hz + 2),
              });
            }
          } else {
            const stackH = Math.max(CANVAS_MIN_H, Math.round((botH - CANVAS_SNAP_GAP) / 2));
            if (needAct) {
              wins.activity = clampWinGeom("activity", {
                x: h.x,
                y: botY,
                w: h.w,
                h: stackH,
                z: Math.min(1000, hz + 1),
              });
            }
            if (needUpl) {
              wins.uploads = clampWinGeom("uploads", {
                x: h.x,
                y: botY + (needAct ? stackH + CANVAS_SNAP_GAP : 0),
                w: h.w,
                h: stackH,
                z: Math.min(1000, hz + 2),
              });
            }
          }
        } else {
          const botY = h.y + (Number(h.h) || 260) + CANVAS_SNAP_GAP;
          if (canSide) {
            if (needAct) {
              wins.activity = clampWinGeom("activity", {
                x: h.x,
                y: botY,
                w: halfW,
                h: null,
                z: Math.min(1000, hz + 1),
              });
            }
            if (needUpl) {
              wins.uploads = clampWinGeom("uploads", {
                x: h.x + halfW + CANVAS_SNAP_GAP,
                y: botY,
                w: rightW,
                h: null,
                z: Math.min(1000, hz + 2),
              });
            }
          } else {
            if (needAct) {
              wins.activity = clampWinGeom("activity", {
                x: h.x,
                y: botY,
                w: h.w,
                h: null,
                z: Math.min(1000, hz + 1),
              });
            }
            if (needUpl) {
              wins.uploads = clampWinGeom("uploads", {
                x: h.x,
                y: botY + (needAct ? 180 + CANVAS_SNAP_GAP : 0),
                w: h.w,
                h: null,
                z: Math.min(1000, hz + 2),
              });
            }
          }
        }
      }
      Object.keys(wins).forEach((k) => {
        const bottom = (Number(wins[k].y) || 0) + (Number(wins[k].h) || 260);
        if (bottom > maxBottom) maxBottom = bottom;
      });
      ALL_OVERVIEW_WINS.forEach((id, idx) => {
        const el = getOverviewWindowEl(id);
        if (!isOverviewWindowVisible(el) || wins[id]) return;
        const yPos = maxBottom > 0 ? maxBottom + CANVAS_SNAP_GAP : 0;
        wins[id] = clampWinGeom(id, {
          x: 0,
          y: yPos,
          w: RAIL_WIN_SET.has(id) ? 300 : 620,
          h: RAIL_WIN_SET.has(id) ? 460 : null,
          z: idx + 1,
        });
        maxBottom = yPos + (wins[id].h || 260);
      });
      layout.windows = wins;
      state.overviewLayout = layout;
    }

    ALL_OVERVIEW_WINS.forEach((id) => {
      const el = getOverviewWindowEl(id);
      if (!el) return;
      const isCol = Boolean(layout.collapsed && layout.collapsed[id]);
      el.classList.toggle("is-collapsed", isCol);
      if (RAIL_WIN_SET.has(id) && typeof el.querySelector === "function") {
        const sh = el.querySelector(".rail-shell");
        if (sh) sh.classList.toggle("is-collapsed", isCol);
      }

      if (isFree && layout.windows && layout.windows[id]) {
        const g = layout.windows[id];
        if (el.style && typeof el.style.setProperty === "function") {
          const canvasW =
            canvas && typeof canvas.getBoundingClientRect === "function"
              ? Math.round(canvas.getBoundingClientRect().width || 0)
              : 0;
          const hasBounds = canvasW >= 480 && canvasW <= 1679;
          const renderW = hasBounds ? Math.min(g.w, Math.max(220, canvasW)) : g.w;
          const renderX = hasBounds ? Math.max(0, Math.min(g.x, Math.max(0, canvasW - renderW))) : g.x;
          el.style.setProperty("--wx", `${renderX}px`);
          el.style.setProperty("--wy", `${g.y}px`);
          el.style.setProperty("--ww", `${renderW}px`);
          el.style.setProperty("--wz", String(g.z || 2));
          if (!isCol && g.h !== null && g.h !== undefined) {
            el.style.setProperty("--wh", `${g.h}px`);
            el.classList.add("has-custom-height");
          } else {
            el.style.setProperty("--wh", "auto");
            el.classList.remove("has-custom-height");
          }
        }
      } else {
        if (el.style && typeof el.style.removeProperty === "function") {
          el.style.removeProperty("--wx");
          el.style.removeProperty("--wy");
          el.style.removeProperty("--ww");
          el.style.removeProperty("--wh");
          el.style.removeProperty("--wz");
        }
        el.classList.remove("has-custom-height");
      }
    });

    if (!isFree) {
      state._freeCanvasYMap = null;
      if (canvas && canvas.style && typeof canvas.style.removeProperty === "function") {
        canvas.style.removeProperty("--ov-canvas-h");
      }
    } else {
      reflowFreeCanvasPositions();
    }

    if (typeof document.querySelectorAll === "function") {
      document.querySelectorAll(".js-win-collapse[data-collapse-win]").forEach((btn) => {
        const wid = btn.getAttribute("data-collapse-win");
        const isCol = Boolean(wid && layout.collapsed && layout.collapsed[wid]);
        btn.setAttribute("aria-expanded", isCol ? "false" : "true");
        btn.title = isCol ? "Expand window" : "Collapse window";
      });
    }

    const resetBtn = $("btn-reset-layout");
    if (resetBtn) {
      resetBtn.classList.toggle("has-custom-layout", isOverviewLayoutCustomized(layout));
      const hasDiffSaved = Boolean(
        state.savedOverviewLayout && !isSameLayoutPref(captureCurrentLayoutPref(), state.savedOverviewLayout)
      );
      resetBtn.title = hasDiffSaved
        ? "Restore your saved preferred layout (click again for app default)"
        : "Reset Overview window positions, sizes, collapse states, and gutter harness groups to default";
    }

    if (persist) {
      persistOverviewLayout({ skipServer });
    }
    return layout;
  }

  function setOverviewWindowGeometry(winId, patch = {}) {
    if (!VALID_OVERVIEW_WIN_SET.has(winId)) return null;
    const persist = patch.persist !== false;
    const layout = promoteToFreeCanvas();
    const cur = (layout.windows && layout.windows[winId]) || { x: 0, y: 0, w: 480, h: null, z: nextFreeCanvasZ(layout) };
    const merged = Object.assign({}, cur);
    if (patch.x !== undefined) merged.x = patch.x;
    if (patch.y !== undefined) merged.y = patch.y;
    if (patch.w !== undefined) merged.w = patch.w;
    if (Object.prototype.hasOwnProperty.call(patch, "h")) merged.h = patch.h;
    if (patch.z !== undefined) merged.z = patch.z;
    layout.windows[winId] = clampWinGeom(winId, merged);
    state.overviewLayout = layout;
    applyOverviewLayout({ persist });
    return layout.windows[winId];
  }

  function toggleOverviewWindowCollapse(winId, { forceState, persist = true } = {}) {
    if (!VALID_OVERVIEW_WIN_SET.has(winId)) return false;
    const layout = normalizeOverviewLayout(state.overviewLayout);
    const collapsed = Object.assign({}, layout.collapsed || {});
    const next = typeof forceState === "boolean" ? forceState : !Boolean(collapsed[winId]);
    if (next) collapsed[winId] = true;
    else delete collapsed[winId];
    if (Object.keys(collapsed).length) layout.collapsed = collapsed;
    else delete layout.collapsed;
    state.overviewLayout = layout;
    applyOverviewLayout({ persist });
    return next;
  }

  function resolveGutterGroups(data) {
    const activeHarness = resolveActiveHarnessView(data);
    const isFiltered = activeHarness !== "all";
    const feeds = data && data.feeds && typeof data.feeds === "object" ? data.feeds : {};
    const ovRaw = Array.isArray(feeds.overseers) ? feeds.overseers : [];
    const svRaw = Array.isArray(feeds.solvers) ? feeds.solvers : [];
    const ovItems = sortFeedEntries(
      isFiltered ? ovRaw.filter((it) => it && normHarnessKey(it.harness) === activeHarness) : ovRaw,
      "harness"
    );
    const svItems = sortFeedEntries(
      isFiltered ? svRaw.filter((it) => it && normHarnessKey(it.harness) === activeHarness) : svRaw,
      "harness"
    );

    const allGroups = new Map();
    const addItems = (items, kind) => {
      items.forEach((it) => {
        const hk = String(it.harness || "generic-mcp");
        const gKey = `${kind}:${hk}`;
        if (!allGroups.has(gKey)) {
          allGroups.set(gKey, { key: gKey, kind, harness: hk, members: [] });
        }
        allGroups.get(gKey).members.push(it);
      });
    };
    addItems(ovItems, "overseer");
    addItems(svItems, "solver");

    const saved = (state.overviewLayout && state.overviewLayout.gutter_groups) || {};
    const assigned = new Set();
    const left = [];
    const right = [];
    const placeList = (arr, target) => {
      if (!Array.isArray(arr)) return;
      arr.forEach((k) => {
        if (assigned.has(k) || !allGroups.has(k)) return;
        assigned.add(k);
        target.push(allGroups.get(k));
      });
    };
    placeList(saved.left, left);
    placeList(saved.right, right);
    allGroups.forEach((grp, key) => {
      if (assigned.has(key)) return;
      assigned.add(key);
      if (grp.kind === "overseer") left.push(grp);
      else right.push(grp);
    });
    return { left, right };
  }

  function moveHarnessGroupToGutter(groupKey, targetSide, { beforeKey = null, afterKey = null, persist = true } = {}) {
    if (!GUTTER_GROUP_KEY_RE.test(String(groupKey || ""))) return null;
    const side = targetSide === "left" ? "left" : "right";
    const resolved = resolveGutterGroups(state.overview || {});
    const layout = normalizeOverviewLayout(state.overviewLayout);
    const prevGG = layout.gutter_groups || {};

    const seed = (s, entries) => {
      const seen = new Set();
      const out = [];
      entries.forEach((g) => {
        if (!seen.has(g.key)) {
          seen.add(g.key);
          out.push(g.key);
        }
      });
      if (Array.isArray(prevGG[s])) {
        prevGG[s].forEach((k) => {
          if (GUTTER_GROUP_KEY_RE.test(k) && !seen.has(k)) {
            seen.add(k);
            out.push(k);
          }
        });
      }
      return out;
    };

    const lists = {
      left: seed("left", resolved.left).filter((k) => k !== groupKey),
      right: seed("right", resolved.right).filter((k) => k !== groupKey),
    };
    const tgt = lists[side];
    let insertIdx = tgt.length;
    if (beforeKey && tgt.includes(beforeKey)) {
      insertIdx = tgt.indexOf(beforeKey);
    } else if (afterKey && tgt.includes(afterKey)) {
      insertIdx = tgt.indexOf(afterKey) + 1;
    }
    tgt.splice(insertIdx, 0, groupKey);

    layout.gutter_groups = {
      left: lists.left.slice(0, 32),
      right: lists.right.slice(0, Math.max(0, 32 - lists.left.length)),
    };
    state.overviewLayout = layout;
    if (persist) {
      persistOverviewLayout();
    }
    if (state.overview) renderSideFeeds(state.overview);
    return layout.gutter_groups;
  }

  let _saveLayoutBadgeTimer = null;

  function _clampSavedRailDim(val, minV, maxV, allowNull = true) {
    if (val === null || val === undefined || val === "") return allowNull ? null : minV;
    const n = Number(val);
    if (!Number.isFinite(n)) return allowNull ? null : minV;
    return Math.max(minV, Math.min(maxV, Math.round(n)));
  }

  function normalizeSavedLayoutPref(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    return {
      overview_layout: normalizeOverviewLayout(raw.overview_layout),
      rail_left_w: _clampSavedRailDim(raw.rail_left_w, 240, 1600, true),
      rail_left_gap: _clampSavedRailDim(raw.rail_left_gap, 0, 1600, false),
      rail_left_h: _clampSavedRailDim(raw.rail_left_h, 220, 3000, true),
      rail_right_w: _clampSavedRailDim(raw.rail_right_w, 240, 1600, true),
      rail_right_gap: _clampSavedRailDim(raw.rail_right_gap, 0, 1600, false),
      rail_right_h: _clampSavedRailDim(raw.rail_right_h, 220, 3000, true),
    };
  }

  function captureCurrentLayoutPref() {
    return normalizeSavedLayoutPref({
      overview_layout: state.overviewLayout || {},
      rail_left_w: state.railLeftW,
      rail_left_gap: state.railLeftGap,
      rail_left_h: state.railLeftH,
      rail_right_w: state.railRightW,
      rail_right_gap: state.railRightGap,
      rail_right_h: state.railRightH,
    });
  }

  function isSameLayoutPref(cur, saved) {
    const na = normalizeSavedLayoutPref(cur);
    const nb = normalizeSavedLayoutPref(saved);
    if (!na && !nb) return true;
    if (!na || !nb) return false;
    for (const k of ["rail_left_w", "rail_left_gap", "rail_left_h", "rail_right_w", "rail_right_gap", "rail_right_h"]) {
      if (na[k] !== nb[k]) return false;
    }
    const ao = na.overview_layout || {};
    const bo = nb.overview_layout || {};
    if ((ao.mode || "") !== (bo.mode || "")) return false;
    if (JSON.stringify(ao.collapsed || {}) !== JSON.stringify(bo.collapsed || {})) return false;
    if (JSON.stringify(ao.gutter_groups || {}) !== JSON.stringify(bo.gutter_groups || {})) return false;
    const aW = ao.windows && typeof ao.windows === "object" ? ao.windows : {};
    const bW = bo.windows && typeof bo.windows === "object" ? bo.windows : {};
    for (const wk of Object.keys(bW)) {
      const bw = bW[wk];
      const aw = aW[wk];
      if (!aw || !bw) return false;
      if (aw.x !== bw.x || aw.y !== bw.y || aw.w !== bw.w || (aw.h ?? null) !== (bw.h ?? null)) {
        return false;
      }
    }
    return true;
  }

  function saveOverviewLayout({ persist = true } = {}) {
    if (state.overviewLayout && state.overviewLayout.mode === "free") {
      applyOverviewLayout({ persist: false, skipServer: true });
    }
    const snap = captureCurrentLayoutPref();
    state.savedOverviewLayout = snap;
    state.overviewLayout = normalizeOverviewLayout(snap.overview_layout);
    safeStorageSet(window.localStorage, "lts_saved_overview_layout", JSON.stringify(snap));
    safeStorageSet(window.localStorage, "lts_overview_layout", JSON.stringify(state.overviewLayout));
    if (persist) {
      saveUiPrefsToServer(
        {
          overview_layout: snap.overview_layout,
          _replace_overview_layout: true,
          rail_left_w: snap.rail_left_w,
          rail_left_gap: snap.rail_left_gap,
          rail_left_h: snap.rail_left_h,
          rail_right_w: snap.rail_right_w,
          rail_right_gap: snap.rail_right_gap,
          rail_right_h: snap.rail_right_h,
          saved_overview_layout: snap,
        },
        { immediate: true }
      );
    }
    const saveBtn = $("btn-save-layout");
    if (saveBtn) {
      saveBtn.textContent = "Saved ✓";
      saveBtn.classList.add("is-saved");
      if (_saveLayoutBadgeTimer) clearTimeout(_saveLayoutBadgeTimer);
      _saveLayoutBadgeTimer = setTimeout(() => {
        _saveLayoutBadgeTimer = null;
        const b = $("btn-save-layout");
        if (b) {
          b.textContent = "Save Layout";
          b.classList.remove("is-saved");
        }
      }, 1600);
    }
    const resetBtn = $("btn-reset-layout");
    if (resetBtn) {
      resetBtn.title = "Reset Overview window positions, sizes, collapse states, and gutter harness groups to default";
    }
    if (persist && typeof toast === "function") {
      toast("Saved current layout as your preference", "ok");
    }
    return snap;
  }

  function resetOverviewLayout({ persist = true, forceDefault = false } = {}) {
    const saved = normalizeSavedLayoutPref(state.savedOverviewLayout);
    if (!forceDefault && saved && !isSameLayoutPref(captureCurrentLayoutPref(), saved)) {
      state.overviewLayout = normalizeOverviewLayout(saved.overview_layout);
      state.railLeftW = saved.rail_left_w;
      state.railLeftGap = saved.rail_left_gap;
      state.railLeftH = saved.rail_left_h;
      state.railRightW = saved.rail_right_w;
      state.railRightGap = saved.rail_right_gap;
      state.railRightH = saved.rail_right_h;
      safeStorageSet(window.localStorage, "lts_overview_layout", JSON.stringify(state.overviewLayout));
      safeStorageSet(window.localStorage, "lts_rail_left_w", saved.rail_left_w === null ? "" : String(saved.rail_left_w));
      safeStorageSet(window.localStorage, "lts_rail_left_gap", String(saved.rail_left_gap));
      safeStorageSet(window.localStorage, "lts_rail_left_h", saved.rail_left_h === null ? "" : String(saved.rail_left_h));
      safeStorageSet(window.localStorage, "lts_rail_right_w", saved.rail_right_w === null ? "" : String(saved.rail_right_w));
      safeStorageSet(window.localStorage, "lts_rail_right_gap", String(saved.rail_right_gap));
      safeStorageSet(window.localStorage, "lts_rail_right_h", saved.rail_right_h === null ? "" : String(saved.rail_right_h));
      applyOverviewLayout({ persist: false, skipServer: true });
      applyRailGeometry("left", { persist: false, skipServer: true });
      applyRailGeometry("right", { persist: false, skipServer: true });
      if (persist) {
        saveUiPrefsToServer(
          {
            overview_layout: state.overviewLayout,
            _replace_overview_layout: true,
            rail_left_w: saved.rail_left_w,
            rail_left_gap: saved.rail_left_gap,
            rail_left_h: saved.rail_left_h,
            rail_right_w: saved.rail_right_w,
            rail_right_gap: saved.rail_right_gap,
            rail_right_h: saved.rail_right_h,
          },
          { immediate: true }
        );
      }
      if (state.overview) renderSideFeeds(state.overview);
      if (persist && typeof toast === "function") {
        toast("Restored your saved layout (click Reset Layout again for app default)", "info");
      }
      return "saved";
    }
    state.overviewLayout = {};
    applyOverviewLayout({ persist: false, skipServer: true });
    applyRailGeometry("left", { width: null, gap: 0, height: null, persist: true, skipServer: true });
    applyRailGeometry("right", { width: null, gap: 0, height: null, persist: true, skipServer: true });
    if (persist) {
      saveUiPrefsToServer(
        {
          overview_layout: {},
          _replace_overview_layout: true,
          rail_left_w: null,
          rail_left_gap: 0,
          rail_left_h: null,
          rail_right_w: null,
          rail_right_gap: 0,
          rail_right_h: null,
        },
        { immediate: true }
      );
    }
    if (state.overview) renderSideFeeds(state.overview);
    if (persist && typeof toast === "function") {
      toast("Overview layout reset to default", "info");
    }
    return "default";
  }

  // Optional 12px grid snap when holding Shift (1:1 free pixels by default)
  function maybeGridSnap(val, gridOn) {
    const n = Number(val);
    if (!Number.isFinite(n)) return 0;
    return gridOn ? Math.round(n / CANVAS_SNAP_GAP) * CANVAS_SNAP_GAP : Math.round(n);
  }

  let _winSizeBadgeEl = null;
  function showWinSizeBadge(text, clientX, clientY) {
    if (!_winSizeBadgeEl) {
      _winSizeBadgeEl = document.createElement("div");
      _winSizeBadgeEl.className = "win-size-badge mono";
      document.body.appendChild(_winSizeBadgeEl);
    }
    _winSizeBadgeEl.textContent = text;
    _winSizeBadgeEl.style.left = `${Math.round(clientX + 14)}px`;
    _winSizeBadgeEl.style.top = `${Math.round(clientY + 14)}px`;
  }
  function hideWinSizeBadge() {
    if (_winSizeBadgeEl) {
      _winSizeBadgeEl.remove();
      _winSizeBadgeEl = null;
    }
  }

  function startFreeWindowResize(ev, winId, dir, handleEl) {
    const pointerMap = {
      n: "ns-resize",
      s: "ns-resize",
      w: "ew-resize",
      e: "ew-resize",
      nw: "nwse-resize",
      se: "nwse-resize",
      ne: "nesw-resize",
      sw: "nesw-resize",
    };
    if (!pointerMap[dir]) return;
    ev.preventDefault();
    ev.stopPropagation();

    const el = getOverviewWindowEl(winId);
    if (!el) return;
    const prevLayout = cloneJson(state.overviewLayout);
    promoteToFreeCanvas();
    bringOverviewWindowToFront(winId, { persist: false });
    const g = state.overviewLayout.windows[winId];
    const r = el.getBoundingClientRect();
    const pointerId = ev.pointerId;
    const startX = ev.clientX;
    const startY = ev.clientY;
    const origX = g.x;
    const origY = g.y;
    const origW = Math.round(r.width);
    const origH = Math.round(r.height);
    const origCustomH = g.h;
    const minW = minWidthForWin(winId);
    let moved = false;
    let ended = false;

    state._draggingOverviewWindow = winId;
    try {
      if (handleEl && typeof handleEl.setPointerCapture === "function") {
        handleEl.setPointerCapture(pointerId);
      }
    } catch (_e) {}

    document.documentElement.style.setProperty("--win-drag-pointer", pointerMap[dir]);
    document.body.classList.add("is-resizing-win");
    el.classList.add("is-win-resizing");
    if (handleEl) handleEl.classList.add("is-dragging");

    const onMove = (mEv) => {
      if (ended) return;
      if (typeof mEv.buttons === "number" && (mEv.buttons & 1) === 0) {
        onUp(false);
        return;
      }
      const dx = mEv.clientX - startX;
      const dy = mEv.clientY - startY;
      if (!moved && Math.hypot(dx, dy) < 2) return;
      moved = true;
      const gridOn = Boolean(mEv.shiftKey);
      const isVertDir = dir.includes("n") || dir.includes("s");
      const hasCustomH = isVertDir || origCustomH !== null;
      let nx = origX;
      let ny = origY;
      let nw = origW;
      let nh = isVertDir ? origH : origCustomH;
      if (dir.includes("e")) {
        nw = Math.max(minW, maybeGridSnap(origW + dx, gridOn));
      }
      if (dir.includes("w")) {
        const clamped = Math.max(minW, maybeGridSnap(origW - dx, gridOn));
        nx = Math.max(0, origX + origW - clamped);
        nw = origX + origW - nx;
      }
      if (dir.includes("s")) {
        nh = Math.max(CANVAS_MIN_H, maybeGridSnap(origH + dy, gridOn));
      }
      if (dir.includes("n")) {
        const clampedH = Math.max(CANVAS_MIN_H, maybeGridSnap(origH - dy, gridOn));
        ny = Math.max(0, origY + origH - clampedH);
        nh = origY + origH - ny;
      }
      const canvas = $("ov-live-content");
      const canvasW =
        canvas && typeof canvas.getBoundingClientRect === "function"
          ? Math.round(canvas.getBoundingClientRect().width || 0)
          : 0;
      const snapped = snapResizeEdges(
        winId,
        dir,
        { x: nx, y: ny, w: nw, h: nh, hasCustomH },
        {
          altKey: Boolean(mEv.altKey),
          gridOn,
          minW,
          minH: CANVAS_MIN_H,
          canvasW,
        }
      );
      state.overviewLayout.windows[winId] = clampWinGeom(
        winId,
        Object.assign({}, g, { x: snapped.x, y: snapped.y, w: snapped.w, h: hasCustomH ? snapped.h : null })
      );
      const applied = state.overviewLayout.windows[winId];
      el.style.setProperty("--wx", `${applied.x}px`);
      el.style.setProperty("--wy", `${applied.y}px`);
      el.style.setProperty("--ww", `${applied.w}px`);
      if (applied.h !== null && applied.h !== undefined) {
        el.style.setProperty("--wh", `${applied.h}px`);
        el.classList.add("has-custom-height");
      }
      updateFreeCanvasHeight();
      const dispH = applied.h !== null && applied.h !== undefined ? `${applied.h}px` : "auto";
      showWinSizeBadge(`${applied.w} × ${dispH}`, mEv.clientX, mEv.clientY);
    };

    const onKeyDown = (kEv) => {
      if (kEv.key === "Escape") {
        kEv.preventDefault();
        onUp(true);
      }
    };

    const onEndEvent = () => onUp(false);

    const onUp = (cancelled = false) => {
      if (ended) return;
      ended = true;
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEndEvent);
      window.removeEventListener("pointercancel", onEndEvent);
      window.removeEventListener("blur", onEndEvent);
      window.removeEventListener("keydown", onKeyDown);
      try {
        if (handleEl && typeof handleEl.releasePointerCapture === "function") {
          handleEl.releasePointerCapture(pointerId);
        }
      } catch (_e) {}
      document.body.classList.remove("is-resizing-win");
      document.documentElement.style.removeProperty("--win-drag-pointer");
      el.classList.remove("is-win-resizing");
      if (handleEl) handleEl.classList.remove("is-dragging");
      hideWinSizeBadge();
      state._draggingOverviewWindow = null;
      if (cancelled === true) {
        state.overviewLayout = prevLayout && typeof prevLayout === "object" ? prevLayout : {};
        applyOverviewLayout({ persist: false });
      } else if (moved) {
        applyOverviewLayout({ persist: true });
      }
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEndEvent);
    window.addEventListener("pointercancel", onEndEvent);
    window.addEventListener("blur", onEndEvent);
    window.addEventListener("keydown", onKeyDown);
  }

  function startFreeWindowDrag(ev, winId) {
    if (ev.button !== 0) return;
    const t = ev.target instanceof Element ? ev.target : null;
    if (t && t.closest("button, a, input, select, textarea, .help-tip, .win-collapse-btn, .win-resize-handle, .rail-resize-handle")) {
      return;
    }
    const el = getOverviewWindowEl(winId);
    if (!el) return;
    ev.preventDefault();
    const captureTarget = ev.currentTarget instanceof Element ? ev.currentTarget : el;
    const pointerId = ev.pointerId;
    const startX = ev.clientX;
    const startY = ev.clientY;
    let active = false;
    let ended = false;
    let prevLayout = null;
    let origX = 0;
    let origY = 0;
    let grabOffsetX = 0;
    let grabOffsetY = 0;

    const onMove = (mEv) => {
      if (ended) return;
      if (typeof mEv.buttons === "number" && (mEv.buttons & 1) === 0) {
        onUp(false);
        return;
      }
      const dx = mEv.clientX - startX;
      const dy = mEv.clientY - startY;
      if (!active) {
        if (Math.hypot(dx, dy) < 3) return;
        active = true;
        prevLayout = cloneJson(state.overviewLayout);
        promoteToFreeCanvas();
        bringOverviewWindowToFront(winId, { persist: false });
        state._draggingOverviewWindow = winId;
        try {
          if (captureTarget && typeof captureTarget.setPointerCapture === "function") {
            captureTarget.setPointerCapture(pointerId);
          }
        } catch (_e) {}
        try {
          const sel = window.getSelection && window.getSelection();
          if (sel) sel.removeAllRanges();
        } catch (_e) {}
        const g = state.overviewLayout.windows[winId];
        const canvas = $("ov-live-content");
        const canvasRect = canvas && typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : { left: 0, top: 0 };
        origX = g.x;
        origY = g.y;
        grabOffsetX = startX - canvasRect.left - origX;
        grabOffsetY = startY - canvasRect.top - origY;
        el.classList.add("is-win-dragging");
        document.body.classList.add("is-resizing-win");
        document.documentElement.style.setProperty("--win-drag-pointer", "grabbing");
      }
      mEv.preventDefault();
      const canvas = $("ov-live-content");
      const curCanvasRect = canvas && typeof canvas.getBoundingClientRect === "function"
        ? canvas.getBoundingClientRect()
        : { left: 0, top: 0 };
      const gridOn = Boolean(mEv.shiftKey);
      const rawX = Math.max(0, mEv.clientX - curCanvasRect.left - grabOffsetX);
      const rawY = Math.max(0, mEv.clientY - curCanvasRect.top - grabOffsetY);
      const g = state.overviewLayout.windows[winId];
      const elRect = typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
      const dragW = g.w || Math.round((elRect && elRect.width) || 0);
      const dragH =
        state.overviewLayout.collapsed && state.overviewLayout.collapsed[winId]
          ? Math.round((elRect && elRect.height) || 48)
          : g.h !== null && g.h !== undefined
            ? Number(g.h) || 0
            : Math.round((elRect && elRect.height) || 0);
      const canvasW = Math.round((curCanvasRect && curCanvasRect.width) || 0);
      const snapped = snapDragPosition(winId, rawX, rawY, dragW, dragH, {
        altKey: Boolean(mEv.altKey),
        gridOn,
        canvasW,
      });
      g.x = snapped.x;
      g.y = snapped.y;
      el.style.setProperty("--wx", `${g.x}px`);
      el.style.setProperty("--wy", `${g.y}px`);
      updateFreeCanvasHeight();
    };

    const onKeyDown = (kEv) => {
      if (kEv.key === "Escape") {
        kEv.preventDefault();
        onUp(true);
      }
    };

    const onEndEvent = () => onUp(false);

    const onUp = (cancelled = false) => {
      if (ended) return;
      ended = true;
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEndEvent);
      window.removeEventListener("pointercancel", onEndEvent);
      window.removeEventListener("blur", onEndEvent);
      window.removeEventListener("keydown", onKeyDown);
      try {
        if (captureTarget && typeof captureTarget.releasePointerCapture === "function") {
          captureTarget.releasePointerCapture(pointerId);
        }
      } catch (_e) {}
      if (!active) return;
      el.classList.remove("is-win-dragging");
      document.body.classList.remove("is-resizing-win");
      document.documentElement.style.removeProperty("--win-drag-pointer");
      state._draggingOverviewWindow = null;
      if (cancelled === true && prevLayout && typeof prevLayout === "object") {
        state.overviewLayout = prevLayout;
        applyOverviewLayout({ persist: false });
      } else {
        applyOverviewLayout({ persist: true });
      }
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEndEvent);
    window.addEventListener("pointercancel", onEndEvent);
    window.addEventListener("blur", onEndEvent);
    window.addEventListener("keydown", onKeyDown);
  }

  function initOverviewComposability() {
    applyOverviewLayout({ persist: false });
    syncOverviewWideLayout();
    toggleHidden("btn-save-layout", state.activeTab !== "overview");
    toggleHidden("btn-reset-layout", state.activeTab !== "overview");

    const saveBtn = $("btn-save-layout");
    if (saveBtn) {
      saveBtn.addEventListener("click", () => saveOverviewLayout({ persist: true }));
    }
    const resetBtn = $("btn-reset-layout");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => resetOverviewLayout({ persist: true }));
    }

    const overviewPanel = $("panel-overview");
    if (overviewPanel) {
      overviewPanel.addEventListener("click", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const colBtn = t.closest(".js-win-collapse[data-collapse-win]");
        if (!colBtn) return;
        ev.preventDefault();
        ev.stopPropagation();
        const wid = colBtn.getAttribute("data-collapse-win");
        if (wid) toggleOverviewWindowCollapse(wid, { persist: true });
      });
    }

    // Bring clicked window to front in free canvas mode + bind header drag on all 9 windows
    ALL_OVERVIEW_WINS.forEach((winId) => {
      const el = getOverviewWindowEl(winId);
      if (!el) return;
      el.addEventListener("pointerdown", () => {
        if (state.overviewLayout && state.overviewLayout.mode === "free") {
          bringOverviewWindowToFront(winId, { persist: false });
        }
      });
      const dragHandle = RAIL_WIN_SET.has(winId)
        ? (typeof el.querySelector === "function" ? el.querySelector(".rail-head") : null)
        : (typeof el.querySelector === "function" ? el.querySelector(`[data-win-drag-handle="${winId}"]`) : null);
      if (dragHandle) {
        dragHandle.addEventListener("dragstart", (ev) => ev.preventDefault());
        dragHandle.addEventListener("pointerdown", (ev) => startFreeWindowDrag(ev, winId));
      }
    });

    // 8-direction free resize handles for all 7 center windows
    const deck = $("ov-center-deck");
    if (deck && typeof deck.querySelectorAll === "function") {
      deck.querySelectorAll(".win-resize-handle[data-win-resize][data-resize-dir]").forEach((handle) => {
        const winId = handle.getAttribute("data-win-resize");
        const dir = String(handle.getAttribute("data-resize-dir") || "").toLowerCase();
        if (!winId || !dir) return;
        handle.addEventListener("pointerdown", (ev) => {
          if (ev.button !== 0) return;
          startFreeWindowResize(ev, winId, dir, handle);
        });
        handle.addEventListener("dblclick", (ev) => {
          ev.stopPropagation();
          if (state.overviewLayout && state.overviewLayout.mode === "free" && state.overviewLayout.windows && state.overviewLayout.windows[winId]) {
            if (dir.includes("n") || dir.includes("s")) {
              setOverviewWindowGeometry(winId, { h: null, persist: true });
            }
          }
        });
        handle.addEventListener("keydown", (ev) => {
          const step = ev.shiftKey ? 64 : 24;
          if (ev.key === "Home") {
            ev.preventDefault();
            if (state.overviewLayout && state.overviewLayout.mode === "free" && (dir.includes("n") || dir.includes("s"))) {
              setOverviewWindowGeometry(winId, { h: null, persist: true });
            }
            return;
          }
          const isHoriz = (dir.includes("e") || dir.includes("w")) && (ev.key === "ArrowLeft" || ev.key === "ArrowRight");
          const isVert = (dir.includes("n") || dir.includes("s")) && (ev.key === "ArrowUp" || ev.key === "ArrowDown");
          if (!isHoriz && !isVert) return;
          ev.preventDefault();
          promoteToFreeCanvas();
          const curG = state.overviewLayout.windows && state.overviewLayout.windows[winId];
          if (!curG) return;
          const minW = minWidthForWin(winId);
          const el = getOverviewWindowEl(winId);
          const r = el && typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
          const curH = curG.h !== null && curG.h !== undefined ? curG.h : Math.round((r && r.height) || 260);
          const patch = {};
          if (isHoriz) {
            const dx = ev.key === "ArrowRight" ? step : -step;
            if (dir.includes("e")) patch.w = Math.max(minW, curG.w + dx);
            if (dir.includes("w")) {
              const rightEdge = curG.x + curG.w;
              const clamped = Math.max(minW, curG.w - dx);
              const nx = Math.max(0, rightEdge - clamped);
              patch.x = nx;
              patch.w = rightEdge - nx;
            }
          }
          if (isVert) {
            const dy = ev.key === "ArrowDown" ? step : -step;
            if (dir.includes("s")) patch.h = Math.max(CANVAS_MIN_H, curH + dy);
            if (dir.includes("n")) {
              const bottomEdge = curG.y + curH;
              const clampedH = Math.max(CANVAS_MIN_H, curH - dy);
              const ny = Math.max(0, bottomEdge - clampedH);
              patch.y = ny;
              patch.h = bottomEdge - ny;
            }
          }
          setOverviewWindowGeometry(winId, { ...patch, persist: true });
        });
      });
    }

    // Auto-reflow free-canvas windows whenever an auto-height window changes size
    if (typeof ResizeObserver === "function") {
      const ovWinRo = new ResizeObserver(() => scheduleFreeCanvasReflow());
      ALL_OVERVIEW_WINS.forEach((winId) => {
        const el = getOverviewWindowEl(winId);
        if (el) ovWinRo.observe(el);
      });
    }

    // Clamp rendered free-canvas coordinates on viewport resize without mutating saved wide-screen coords
    window.addEventListener("resize", () => {
      if (state.overviewLayout && state.overviewLayout.mode === "free") {
        applyOverviewLayout({ persist: false, skipServer: true });
      }
      syncAllRailGeometry();
    });

    // In free canvas mode, route ALL 8 rail resize handles through the exact same smooth 8-direction resizer
    if (typeof document.querySelectorAll === "function") {
      document.querySelectorAll(".rail-resize-handle[data-rail-side][data-resize-dir]").forEach((handle) => {
        const side = handle.getAttribute("data-rail-side") === "left" ? "left" : "right";
        const winId = side === "left" ? "rail-overseers" : "rail-solvers";
        const dir = String(handle.getAttribute("data-resize-dir") || "").toLowerCase();
        const isTopHandle = dir === "n" || dir === "nw" || dir === "ne";
        handle.addEventListener("pointerdown", (ev) => {
          if (ev.button !== 0) return;
          const isFree = Boolean(state.overviewLayout && state.overviewLayout.mode === "free");
          if (!isFree && !isTopHandle) return;
          startFreeWindowResize(ev, winId, dir, handle);
        });
        if (isTopHandle) {
          handle.addEventListener("dblclick", (ev) => {
            ev.stopPropagation();
            if (state.overviewLayout && state.overviewLayout.mode === "free") {
              setOverviewWindowGeometry(winId, { h: null, persist: true });
            }
          });
          handle.addEventListener("keydown", (ev) => {
            const isFree = Boolean(state.overviewLayout && state.overviewLayout.mode === "free");
            const step = ev.shiftKey ? 64 : 24;
            if (ev.key === "Home") {
              if (!isFree) return;
              ev.preventDefault();
              setOverviewWindowGeometry(winId, { h: null, persist: true });
              return;
            }
            const isHoriz = (dir.includes("w") || dir.includes("e")) && (ev.key === "ArrowLeft" || ev.key === "ArrowRight");
            const isVert = ev.key === "ArrowUp" || ev.key === "ArrowDown";
            if (!isHoriz && !isVert) return;
            ev.preventDefault();
            promoteToFreeCanvas();
            const curG = state.overviewLayout.windows && state.overviewLayout.windows[winId];
            if (!curG) return;
            const minW = minWidthForWin(winId);
            const el = getOverviewWindowEl(winId);
            const r = el && typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
            const curH = curG.h !== null && curG.h !== undefined ? curG.h : Math.round((r && r.height) || 420);
            const patch = {};
            if (isHoriz) {
              const dx = ev.key === "ArrowRight" ? step : -step;
              if (dir.includes("e")) patch.w = Math.max(minW, curG.w + dx);
              if (dir.includes("w")) {
                const rightEdge = curG.x + curG.w;
                const clamped = Math.max(minW, curG.w - dx);
                const nx = Math.max(0, rightEdge - clamped);
                patch.x = nx;
                patch.w = rightEdge - nx;
              }
            }
            if (isVert) {
              const dy = ev.key === "ArrowDown" ? step : -step;
              const bottomEdge = curG.y + curH;
              const clampedH = Math.max(CANVAS_MIN_H, curH - dy);
              const ny = Math.max(0, bottomEdge - clampedH);
              patch.y = ny;
              patch.h = bottomEdge - ny;
            }
            setOverviewWindowGeometry(winId, { ...patch, persist: true });
          });
        }
      });
    }

    // Smooth pointer-based drag-and-drop for harness groups across BOTH gutters
    let suppressSummaryClick = false;
    document.addEventListener(
      "click",
      (ev) => {
        if (!suppressSummaryClick) return;
        const t = ev.target instanceof Element ? ev.target : null;
        if (t && t.closest(".feed-harness-summary")) {
          ev.preventDefault();
          ev.stopPropagation();
          suppressSummaryClick = false;
        }
      },
      true
    );

    const clearHarnessDropClasses = () => {
      document.querySelectorAll(".feed-harness-group.is-drop-before, .feed-harness-group.is-drop-after, .feed-harness-group.is-dragging-group").forEach((el) => {
        el.classList.remove("is-drop-before", "is-drop-after", "is-dragging-group");
      });
      document.querySelectorAll(".rail-shell.is-gutter-drop-target").forEach((el) => {
        el.classList.remove("is-gutter-drop-target");
      });
    };

    const bindGutterPointerDnd = (listId) => {
      const listEl = $(listId);
      if (!listEl) return;
      listEl.addEventListener("dragstart", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (t && t.closest(".feed-harness-summary")) {
          ev.preventDefault();
        }
      });
      listEl.addEventListener("pointerdown", (ev) => {
        if (ev.button !== 0) return;
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const summary = t.closest(".feed-harness-summary");
        if (!summary || t.closest("button, a, input, select")) return;
        const grp = summary.closest(".feed-harness-group[data-feed-group-key]");
        if (!grp) return;
        const gKey = grp.getAttribute("data-feed-group-key") || "";
        if (!GUTTER_GROUP_KEY_RE.test(gKey)) return;

        const pointerId = ev.pointerId;
        const startX = ev.clientX;
        const startY = ev.clientY;
        const leftSummary = summary.querySelector(".feed-harness-summary-left");
        let ghostLabel = gKey;
        if (leftSummary && typeof leftSummary.cloneNode === "function") {
          const clone = leftSummary.cloneNode(true);
          clone.querySelectorAll(".harness-drag-grip, .harness-role-tag").forEach((n) => n.remove());
          const cleaned = String(clone.textContent || "").trim();
          if (cleaned) ghostLabel = cleaned;
        }
        let active = false;
        let ended = false;
        let ghostEl = null;
        let dropSide = null;
        let beforeKey = null;
        let afterKey = null;

        const leftRail = $("ov-rail-overseers");
        const rightRail = $("ov-rail-solvers");
        const leftShell = leftRail && leftRail.querySelector(".rail-shell");
        const rightShell = rightRail && rightRail.querySelector(".rail-shell");

        const hitTest = (px, py) => {
          dropSide = null;
          beforeKey = null;
          afterKey = null;
          clearHarnessDropClasses();
          grp.classList.add("is-dragging-group");
          const cands = [
            { side: "left", shell: leftShell, list: $("ov-overseer-feeds-list") },
            { side: "right", shell: rightShell, list: $("ov-solver-feeds-list") },
          ];
          let matched = null;
          for (const c of cands) {
            if (!c.shell) continue;
            const r = c.shell.getBoundingClientRect();
            if (px >= r.left && px <= r.right && py >= r.top && py <= r.bottom) {
              matched = c;
              break;
            }
          }
          if (!matched) {
            const pad = 28;
            let bestDist = Infinity;
            for (const c of cands) {
              if (!c.shell) continue;
              const r = c.shell.getBoundingClientRect();
              if (px >= r.left - pad && px <= r.right + pad && py >= r.top - pad && py <= r.bottom + pad) {
                const dx = px < r.left ? r.left - px : px > r.right ? px - r.right : 0;
                const dy = py < r.top ? r.top - py : py > r.bottom ? py - r.bottom : 0;
                const dist = Math.hypot(dx, dy);
                if (dist < bestDist) {
                  bestDist = dist;
                  matched = c;
                }
              }
            }
          }
          if (!matched) return;
          dropSide = matched.side;
          matched.shell.classList.add("is-gutter-drop-target");
          if (matched.list) {
            const groups = Array.from(matched.list.querySelectorAll(".feed-harness-group[data-feed-group-key]"));
            for (const gEl of groups) {
              const k = gEl.getAttribute("data-feed-group-key");
              if (k === gKey) continue;
              const gr = gEl.getBoundingClientRect();
              if (py >= gr.top && py <= gr.bottom) {
                if (py < gr.top + gr.height / 2) {
                  beforeKey = k;
                  gEl.classList.add("is-drop-before");
                } else {
                  afterKey = k;
                  gEl.classList.add("is-drop-after");
                }
                break;
              }
            }
          }
        };

        const onMove = (mEv) => {
          if (ended) return;
          if (typeof mEv.buttons === "number" && (mEv.buttons & 1) === 0) {
            onUp(false);
            return;
          }
          if (!active) {
            if (Math.hypot(mEv.clientX - startX, mEv.clientY - startY) < 5) return;
            active = true;
            state._draggingHarnessGroup = gKey;
            state._pendingFeedRenderAfterDrag = false;
            try {
              if (summary && typeof summary.setPointerCapture === "function") {
                summary.setPointerCapture(pointerId);
              }
            } catch (_e) {}
            try {
              const sel = window.getSelection && window.getSelection();
              if (sel) sel.removeAllRanges();
            } catch (_e) {}
            document.body.classList.add("is-resizing-win");
            document.documentElement.style.setProperty("--win-drag-pointer", "grabbing");
            ghostEl = document.createElement("div");
            ghostEl.className = "harness-drag-ghost";
            ghostEl.textContent = ghostLabel;
            document.body.appendChild(ghostEl);
          }
          mEv.preventDefault();
          if (ghostEl) {
            ghostEl.style.left = `${Math.round(mEv.clientX)}px`;
            ghostEl.style.top = `${Math.round(mEv.clientY)}px`;
          }
          hitTest(mEv.clientX, mEv.clientY);
        };

        const onKeyDown = (kEv) => {
          if (kEv.key === "Escape") {
            kEv.preventDefault();
            onUp(true);
          }
        };

        const onEndEvent = () => onUp(false);

        const onUp = (cancelled = false) => {
          if (ended) return;
          ended = true;
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onEndEvent);
          window.removeEventListener("pointercancel", onEndEvent);
          window.removeEventListener("blur", onEndEvent);
          window.removeEventListener("keydown", onKeyDown);
          try {
            if (summary && typeof summary.releasePointerCapture === "function") {
              summary.releasePointerCapture(pointerId);
            }
          } catch (_e) {}
          if (ghostEl) {
            ghostEl.remove();
            ghostEl = null;
          }
          document.body.classList.remove("is-resizing-win");
          document.documentElement.style.removeProperty("--win-drag-pointer");
          clearHarnessDropClasses();
          if (!active) return;
          suppressSummaryClick = true;
          window.setTimeout(() => {
            suppressSummaryClick = false;
          }, 0);
          state._draggingHarnessGroup = null;
          if (cancelled !== true && dropSide) {
            state._pendingFeedRenderAfterDrag = false;
            moveHarnessGroupToGutter(gKey, dropSide, { beforeKey, afterKey, persist: true });
          } else if (state._pendingFeedRenderAfterDrag && state.overview) {
            state._pendingFeedRenderAfterDrag = false;
            renderSideFeeds(state.overview);
          }
        };

        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onEndEvent);
        window.addEventListener("pointercancel", onEndEvent);
        window.addEventListener("blur", onEndEvent);
        window.addEventListener("keydown", onKeyDown);
      });
    };

    bindGutterPointerDnd("ov-overseer-feeds-list");
    bindGutterPointerDnd("ov-solver-feeds-list");
  }

  function formatTxTimestamp(rawTs) {
    if (!rawTs) return "";
    const s = String(rawTs).trim();
    if (/^\d{4}-\d{2}-\d{2}[T ]/.test(s)) return fmtTimeShort(s);
    return s.slice(0, 12);
  }

  function shortHash(str) {
    const s = String(str || "");
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16);
  }

  function txEntryKey(feedId, kindChar, en, seenFp) {
    const rawSig = `${en.ts || ""}|${en.title || ""}|${en.command || ""}|${String(en.body || "").slice(0, 120)}`;
    const base = `${feedId}:${kindChar}:${shortHash(rawSig)}`;
    const occ = (seenFp.get(base) || 0) + 1;
    seenFp.set(base, occ);
    return occ === 1 ? base : `${base}#${occ}`;
  }

  function captureTxPreScrolls(rootEl) {
    const saved = new Map();
    if (!rootEl) return saved;
    rootEl.querySelectorAll("details[data-tx-tool-key]").forEach((det) => {
      const k = det.getAttribute("data-tx-tool-key");
      if (!k) return;
      det.querySelectorAll(".tx-tool-pre").forEach((pre, pi) => {
        if (pre.scrollTop > 0) saved.set(`${k}:${pi}`, pre.scrollTop);
      });
    });
    return saved;
  }

  function restoreTxPreScrolls(rootEl, saved) {
    if (!rootEl || !saved || saved.size === 0) return;
    rootEl.querySelectorAll("details[data-tx-tool-key]").forEach((det) => {
      const k = det.getAttribute("data-tx-tool-key");
      if (!k) return;
      det.querySelectorAll(".tx-tool-pre").forEach((pre, pi) => {
        const key = `${k}:${pi}`;
        if (saved.has(key)) pre.scrollTop = saved.get(key);
      });
    });
  }

  function buildTxInnerHtml(feedId, cacheRec) {
    if (!cacheRec || (cacheRec.loading && !cacheRec.data)) {
      return `<div class="tx-empty">Loading live session transcript…</div>`;
    }
    if (cacheRec.error && !cacheRec.data) {
      return `<div class="tx-empty">Could not load transcript: ${esc(cacheRec.error)}</div>`;
    }
    const tx = cacheRec.data || {};
    const entries = Array.isArray(tx.entries) ? tx.entries : [];
    if (!entries.length) {
      return `<div class="tx-empty">${esc(tx.empty_hint || "No session transcript output yet.")}</div>`;
    }
    const seenFp = new Map();
    return entries
      .map((en) => {
        const k = String(en.kind || "assistant");
        const tsTxt = en.ts ? `<span class="tx-ts mono">${esc(formatTxTimestamp(en.ts))}</span>` : "";
        if (k === "session") {
          const metaTxt = en.meta ? ` · ${esc(en.meta)}` : "";
          return `<div class="tx-entry tx-session"><span>${esc(en.title || "Session")}${tsTxt ? ` ${esc(formatTxTimestamp(en.ts))}` : ""}${metaTxt}</span></div>`;
        }
        if (k === "thinking") {
          return `<div class="tx-entry tx-thinking">&#10022; ${esc(en.title || en.body || "")}</div>`;
        }
        if (k === "alert") {
          const isErr = String(en.status || "") === "err";
          return `<div class="tx-entry tx-alert${isErr ? " is-err" : ""}">
            <div class="tx-alert-title">${esc(en.title || "Alert")} ${tsTxt}</div>
            ${en.body ? `<div class="tx-body-text">${esc(en.body)}</div>` : ""}
          </div>`;
        }
        if (k === "user") {
          const tKey = txEntryKey(feedId, "u", en, seenFp);
          const isOpen = state.openTxToolKeys.has(tKey);
          const preview = String(en.body || "").replace(/\s+/g, " ").trim().slice(0, 64);
          return `<div class="tx-entry tx-user">
            <details class="tx-user-details" data-tx-tool-key="${esc(tKey)}"${isOpen ? " open" : ""}>
              <summary class="tx-user-summary">
                <span class="feed-chevron" aria-hidden="true">&#9656;</span>
                <strong>${esc(en.title || "Prompt")}</strong>
                <span class="tx-tool-cmd muted">${esc(preview)}</span>
                ${tsTxt}
              </summary>
              <div class="tx-tool-body"><pre class="tx-tool-pre mono">${esc(en.body || "")}</pre></div>
            </details>
          </div>`;
        }
        if (k === "tool") {
          const st = String(en.status || "ok").toLowerCase();
          const stCls = st === "err" ? "is-err" : st === "warn" ? "is-warn" : st === "running" ? "is-running" : "is-ok";
          const glyph = st === "err" ? "&#10007;" : st === "warn" ? "&#9675;" : st === "running" ? "&#9679;" : "&#10003;";
          const titleStr = String(en.title || "exec");
          const tKey = txEntryKey(feedId, "t", en, seenFp);
          const isOpen = state.openTxToolKeys.has(tKey);
          const metaBadge = en.meta ? `<span class="tx-tool-meta mono">${esc(en.meta)}</span>` : "";
          const cmdHtml = en.command ? `<pre class="tx-tool-pre tx-tool-cmd-pre mono">${esc(en.command)}</pre>` : "";
          const outHtml = en.output
            ? `<pre class="tx-tool-pre mono">${esc(en.output)}</pre>`
            : `<div class="small muted">${st === "running" ? "Running…" : st === "warn" ? "(interrupted)" : "(no output)"}</div>`;
          return `<div class="tx-entry tx-tool">
            <details class="tx-tool-details" data-tx-tool-key="${esc(tKey)}"${isOpen ? " open" : ""}>
              <summary class="tx-tool-summary">
                <span class="feed-chevron" aria-hidden="true">&#9656;</span>
                <span class="tx-tool-status ${stCls}" aria-hidden="true">${glyph}</span>
                <span class="tx-tool-cmd mono" title="${esc(titleStr)}">${esc(titleStr)}</span>
                ${metaBadge}
              </summary>
              <div class="tx-tool-body">${cmdHtml}${outHtml}</div>
            </details>
          </div>`;
        }
        return `<div class="tx-entry tx-assistant">
          <div class="tx-role-row"><span>${esc(en.title || "Assistant")}</span>${tsTxt}</div>
          <div class="tx-body-text">${esc(en.body || "")}</div>
        </div>`;
      })
      .join("");
  }

  function updateTranscriptDom(feedId) {
    const safeId = CSS.escape ? CSS.escape(feedId) : feedId;
    const container = document.querySelector(`[data-feed-tx-container="${safeId}"]`);
    const pill = document.querySelector(`[data-feed-src-pill="${safeId}"]`);
    const cacheRec = state.feedTranscripts.get(feedId);
    if (pill && cacheRec && cacheRec.data) {
      const tx = cacheRec.data;
      const lbl = String(tx.source_label || "Session");
      if (tx.status_error) {
        pill.textContent = `Status error: ${tx.status_error}`;
        pill.classList.remove("is-live");
        pill.title = String(tx.status_error);
      } else {
        pill.textContent = tx.live ? `Live · ${lbl}` : lbl;
        pill.classList.toggle("is-live", Boolean(tx.live));
        if (tx.file_name) pill.title = tx.file_name;
      }
    }
    if (!container) return;

    const prevTop = container.scrollTop;
    const savedPreScrolls = captureTxPreScrolls(container);
    const pinned = state.feedPinnedBottom.get(feedId) !== false;
    state._renderingFeeds = true;
    try {
      container.innerHTML = buildTxInnerHtml(feedId, cacheRec);
      restoreTxPreScrolls(container, savedPreScrolls);
      if (pinned) {
        container.scrollTop = container.scrollHeight;
      } else {
        container.scrollTop = prevTop;
      }
    } finally {
      state._renderingFeeds = false;
    }
    const jumpBtn = document.querySelector(`[data-tx-jump-btn="${safeId}"]`);
    if (jumpBtn) {
      const dist = container.scrollHeight - container.scrollTop - container.clientHeight;
      jumpBtn.classList.toggle("hidden", pinned || dist <= 40);
    }
  }

  async function fetchFeedTranscript(feedId, { force = false } = {}) {
    if (!feedId || state.sessionExpired || state.serverStopped || !authToken) return;
    const prev = state.feedTranscripts.get(feedId);
    if (prev && prev.inFlight) return;
    if (!force && prev && Date.now() - Number(prev.lastFetchedMs || 0) < 1200) return;

    const wsEpoch = state.workspaceEpoch;
    const rec = prev || { data: null, sig: "", loading: true, error: "", lastFetchedMs: 0, inFlight: false };
    rec.inFlight = true;
    if (!rec.data) rec.loading = true;
    state.feedTranscripts.set(feedId, rec);
    if (!rec.data) updateTranscriptDom(feedId);

    try {
      const { ok, data } = await api(
        "GET",
        `/api/feeds/transcript?id=${encodeURIComponent(feedId)}&tail_kb=128&max_entries=80`
      );
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!ok || !data || data.ok === false) {
        rec.error = (data && data.error) || "Transcript unavailable";
        rec.loading = false;
        rec.inFlight = false;
        rec.lastFetchedMs = Date.now();
        updateTranscriptDom(feedId);
        return;
      }
      const ents = Array.isArray(data.entries) ? data.entries : [];
      const last = ents.length ? ents[ents.length - 1] : null;
      const sig = `${data.source}|${data.live ? 1 : 0}|${data.source_label || ""}|${data.file_name || ""}|${data.empty_hint || ""}|${data.status_error || ""}|${data.file_size}|${data.mtime_epoch}|${ents.length}|${last ? `${last.kind}:${(last.title || "").slice(0, 24)}:${(last.body || "").length}:${(last.output || "").length}:${last.status || ""}` : ""}`;
      const changed = sig !== rec.sig || !rec.data;
      rec.data = data;
      rec.sig = sig;
      rec.error = "";
      rec.loading = false;
      rec.inFlight = false;
      rec.lastFetchedMs = Date.now();
      state.feedTranscripts.set(feedId, rec);
      if (changed || force) {
        updateTranscriptDom(feedId);
      }
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      rec.error = err.message || "Transcript fetch failed";
      rec.loading = false;
      rec.inFlight = false;
      rec.lastFetchedMs = Date.now();
      updateTranscriptDom(feedId);
    }
  }

  function refreshOpenFeedTranscripts() {
    if (!state.openFeedItems || state.openFeedItems.size === 0) return;
    state.openFeedItems.forEach((id) => {
      if (getFeedViewMode(id) === "session") {
        fetchFeedTranscript(id);
      }
    });
  }

  function buildFeedDropdownHtml(item, kind, sortMode, showHostBadge = false) {
    const id = String(item.id || `${kind}:${item.label || ""}`);
    const isOpen = state.openFeedItems.has(id);
    const viewMode = getFeedViewMode(id);
    const dotCls = feedDotClass(item, kind);
    const badge = feedMetricBadge(item, sortMode);
    const hTag = harnessLabel(item.harness);
    const showInlineHarness = sortMode !== "harness";
    const hostBadgeHtml = renderHostBadgeHtml(item, showHostBadge);

    const stUpper = String(item.state || "").toUpperCase();
    const isCoolingItem = stUpper === "COOLDOWN" || stUpper === "QUOTA_COOLDOWN" || Boolean(item.cooldown);
    const hasPtsEstItem = Boolean(
      item.pending_points_has_estimates ||
        item.pending_points_has_fallback_estimates ||
        item.pending_points_has_catalog_estimates
    );
    const winMinLabel = Number((state.overview && state.overview.audit && state.overview.audit.window_minutes) || 20);
    let subText = "";
    if (kind === "overseer") {
      const wCount = Number(item.worker_count || 0);
      const runW = Number(item.running_workers || 0);
      const rcNum = item.last_cycle_rc;
      const rcSuffix = rcNum !== undefined && rcNum !== null && Number(rcNum) !== 0 ? ` (code ${rcNum})` : "";
      const stTxt = `${humanizeFeedState(item.status || "idle")}${rcSuffix}`;
      const me = formatModelEffortSummary(
        resolveDisplayModel(item.harness, item.effective_model),
        item.effective_effort
      );
      const parts = [stTxt];
      if (me) parts.push(me);
      parts.push(`${runW}/${wCount} solver${wCount === 1 ? "" : "s"}`);
      subText = parts.join(" · ");
    } else {
      const me = formatModelEffortSummary(
        resolveDisplayModel(item.harness, item.effective_model),
        item.effective_effort
      );
      if (isCoolingItem) {
        if (item.cooldown) {
          const cdInfo = formatCooldownSummary(item.cooldown);
          subText = `Cooldown · ${cdInfo.short}`;
        } else {
          subText = "Cooldown";
        }
      } else if (item.current_problem) {
        subText = item.current_problem;
      } else if (me) {
        subText = me;
      } else {
        subText = humanizeFeedState(item.state || "not_started");
      }
    }
    if (showInlineHarness && hTag) {
      subText = `${hTag} · ${subText}`;
    }

    const closedVal = item.closing_total !== undefined && item.closing_total !== null
      ? Number(item.closing_total)
      : Number(item.total_solves || 0);
    const rate1Val = item.closing_1h !== undefined && item.closing_1h !== null
      ? Number(item.closing_1h)
      : Number(item.solves_1h || 0);
    const rate4Val = item.closing_4h !== undefined && item.closing_4h !== null
      ? Number(item.closing_4h)
      : Number(item.solves_4h || 0);
    const statsParts = [`<span><strong class="mono">${esc(fmtNumber(closedVal))}</strong> closed</span>`];
    if (rate1Val > 0 || rate4Val <= 0) {
      statsParts.push(`<span><strong class="mono">${esc(rate1Val.toFixed(1))}</strong>/hr</span>`);
    } else {
      statsParts.push(`<span><strong class="mono">${esc(rate4Val.toFixed(1))}</strong>/hr (4h)</span>`);
    }
    if (kind === "solver") {
      statsParts.push(`<span><strong class="mono">${esc(Number(item.compiles || 0))}</strong> checks (${esc(winMinLabel)}m)</span>`);
      if (Number(item.compile_fails || 0) > 0) {
        statsParts.push(`<span class="muted">${esc(Number(item.compile_fails))} failed (${esc(winMinLabel)}m)</span>`);
      }
    }

    const actions = [];
    if (item.log_daemon) {
      actions.push(`<button type="button" class="btn btn-secondary btn-xs js-open-log" data-daemon="${esc(item.log_daemon)}" data-log-mode="raw">Raw Log</button>`);
    }
    if (kind === "solver" && item.worker) {
      if (isCoolingItem) {
        actions.push(`<button type="button" class="btn btn-primary btn-xs js-clear-cooldown" data-worker="${esc(item.worker)}">Resume Now</button>`);
      }
      actions.push(`<button type="button" class="btn btn-secondary btn-xs js-jump-worker-prompt" data-worker="${esc(item.worker)}">Prompt</button>`);
      const feedUnviewedCount = getUnviewedInboxCount(item);
      if (feedUnviewedCount > 0) {
        const nWord = feedUnviewedCount === 1 ? "note" : "notes";
        actions.push(`<button type="button" class="badge badge-warn badge-btn js-open-inbox" data-worker="${esc(item.worker)}" title="Note from the Overseer for solver-${esc(item.worker)} (click to view)">${esc(feedUnviewedCount)} ${nWord}</button>`);
      }
    } else if (kind === "overseer") {
      actions.push(`<button type="button" class="btn btn-secondary btn-xs js-open-overseer-prompt" data-harness="${esc(item.harness || "")}">Prompt</button>`);
    }

    const events = Array.isArray(item.events) ? item.events : [];
    const evHtml = events.length
      ? events
          .map((ev) => {
            const sev = String(ev.severity || "info");
            const ts = ev.ts ? `<span class="feed-mini-ts mono">${esc(fmtTimeShort(ev.ts))}</span>` : "";
            return `<div class="feed-mini-item sev-${esc(sev)}">${ts}${esc(ev.summary || ev.kind || "")}</div>`;
          })
          .join("")
      : `<div class="small muted">No events recorded yet.</div>`;

    const cachedTx = state.feedTranscripts.get(id);
    const txData = cachedTx && cachedTx.data;
    const srcPillTxt = txData
      ? txData.status_error
        ? `Status error: ${txData.status_error}`
        : txData.live
          ? `Live · ${txData.source_label || "Session"}`
          : txData.source_label || "Session"
      : "Session";
    const srcLiveCls = txData && txData.live && !txData.status_error ? " is-live" : "";
    const srcPillHtml =
      viewMode === "session"
        ? `<span class="feed-source-pill${srcLiveCls}" data-feed-src-pill="${esc(id)}"${txData && txData.status_error ? ` title="${esc(txData.status_error)}"` : txData && txData.file_name ? ` title="${esc(txData.file_name)}"` : ""}>${esc(srcPillTxt)}</span>`
        : `<span class="feed-source-pill" data-feed-src-pill="${esc(id)}">Events</span>`;
    const txHtml =
      viewMode === "session"
        ? `<div class="feed-transcript-wrap">
            <div class="feed-transcript-stream" data-feed-tx-container="${esc(id)}" data-feed-scroll-key="tx:${esc(id)}">${buildTxInnerHtml(id, cachedTx)}</div>
            <button type="button" class="tx-jump-latest hidden js-tx-jump-latest" data-tx-jump-btn="${esc(id)}" data-feed-id="${esc(id)}">&#8595; Latest</button>
          </div>`
        : `<div class="feed-mini-list" data-feed-scroll-key="${esc(id)}">${evHtml}</div>`;

    return `<details class="feed-item-dropdown" data-feed-item-id="${esc(id)}"${isOpen ? " open" : ""}>
      <summary class="feed-item-summary">
        <div class="feed-item-row-top">
          <span class="feed-item-name-wrap">
            <span class="feed-chevron" aria-hidden="true">&#9656;</span>
            <span class="feed-status-dot ${dotCls}" aria-hidden="true"></span>
            <span class="feed-item-name">${esc(item.label || id)}</span>${hostBadgeHtml}
          </span>
          <span class="feed-item-metric mono ${badge.cls}"${badge.title ? ` title="${esc(badge.title)}"` : ""}>${esc(badge.text)}</span>
        </div>
        <div class="feed-item-row-sub">${esc(subText)}</div>
      </summary>
      <div class="feed-dropdown-body">
        <div class="feed-stats-strip">${statsParts.join("")}</div>
        <div class="feed-mode-bar">
          <div class="feed-mode-tabs" role="tablist" aria-label="Feed view mode">
            <button type="button" class="feed-mode-btn${viewMode === "session" ? " active" : ""} js-feed-mode-btn" data-feed-id="${esc(id)}" data-feed-mode="session" role="tab" aria-selected="${viewMode === "session" ? "true" : "false"}">Session</button>
            <button type="button" class="feed-mode-btn${viewMode === "events" ? " active" : ""} js-feed-mode-btn" data-feed-id="${esc(id)}" data-feed-mode="events" role="tab" aria-selected="${viewMode === "events" ? "true" : "false"}">Events (${esc(events.length)})</button>
          </div>
          ${srcPillHtml}
        </div>
        ${actions.length ? `<div class="feed-actions-row">${actions.join("")}</div>` : ""}
        ${txHtml}
      </div>
    </details>`;
  }

  function computeRailRenderSig(kind, list, mode, groupEntries = null, showHostBadge = false) {
    const orderedItems = groupEntries
      ? groupEntries.reduce((acc, grp) => acc.concat(grp.members), [])
      : sortFeedEntries(list, mode);
    const itemSigs = orderedItems.map((it) => {
      const id = String(it.id || `${kind}:${it.label || ""}`);
      const isOpen = state.openFeedItems.has(id);
      const viewMode = getFeedViewMode(id);
      const evs = Array.isArray(it.events) ? it.events : [];
      const evSig = evs
        .map((ev) => `${ev.ts || ""}:${ev.severity || ""}:${ev.kind || ""}:${ev.summary || ""}`)
        .join("|");
      const cachedTx = isOpen && viewMode === "session" ? state.feedTranscripts.get(id) : null;
      const txSig = cachedTx ? `${cachedTx.sig || ""}:${cachedTx.loading ? 1 : 0}:${cachedTx.error || ""}` : "";
      const recentBucket = mode === "recent" && Number(it.last_event_epoch || 0) > 0
        ? Math.floor(Math.max(0, Date.now() / 1000 - Number(it.last_event_epoch || 0)) / 10)
        : 0;
      const cdMinBucket = it.cooldown
        ? Math.floor(Math.max(0, formatCooldownSummary(it.cooldown).remainingSec) / 60)
        : 0;
      const cdReason = it.cooldown ? String(it.cooldown.reason || "") : "";
      return [
        id,
        it.label || "",
        it.harness || "",
        it.state || "",
        it.status || "",
        it.last_cycle_rc ?? "",
        it.current_problem || "",
        it.effective_model || "",
        it.effective_effort || "",
        it.worker_count || 0,
        it.running_workers || 0,
        it.closing_total ?? it.total_solves ?? 0,
        it.closing_1h ?? it.solves_1h ?? 0,
        it.closing_4h ?? it.solves_4h ?? 0,
        it.unclosed_partial_total || 0,
        it.checks_1h || 0,
        it.checks_pass_1h || 0,
        it.compiles || 0,
        it.compile_pass ?? "",
        it.compile_fails || 0,
        it.active_compile_file || "",
        cdMinBucket,
        cdReason,
        it.alert_count || 0,
        it.activity_score || 0,
        getUnviewedInboxCount(it),
        it.log_daemon || "",
        showHostBadge ? (it.node_id || it.host || "") : "",
        recentBucket,
        isOpen ? 1 : 0,
        viewMode,
        shortHash(evSig),
        shortHash(txSig),
      ].join("~");
    });
    const grpOrderSig = groupEntries ? groupEntries.map((g) => g.key).join(",") : "";
    const closedGrpSig = Array.from(state.closedFeedGroups)
      .sort()
      .join(",");
    return `${mode}::${showHostBadge ? 1 : 0}::${grpOrderSig}::${closedGrpSig}::${itemSigs.join(";;")}`;
  }

  function renderSideFeedRail({ kind, items, sortMode, listEl, countEl, toggleBtn, harnessGroups = null, showHostBadge = false }) {
    if (!listEl) return;
    const mode = normalizeFeedSort(sortMode);
    const useCustomGroups = mode === "harness" && Array.isArray(harnessGroups);
    const list = useCustomGroups
      ? harnessGroups.reduce((acc, grp) => acc.concat(grp.members), [])
      : (Array.isArray(items) ? items : []);
    if (countEl) countEl.textContent = String(list.length);

    if (!list.length) {
      railRenderSigs[kind] = "empty";
      listEl.innerHTML = `<div class="rail-empty">No ${kind === "overseer" ? "overseers" : "solvers"} configured yet.</div>`;
      if (toggleBtn) toggleBtn.textContent = "Expand All";
      return;
    }

    if (toggleBtn) {
      const allOpen = list.every((it) => state.openFeedItems.has(String(it.id || "")));
      toggleBtn.textContent = allOpen ? "Collapse All" : "Expand All";
    }

    const nextSig = computeRailRenderSig(kind, list, mode, useCustomGroups ? harnessGroups : null, showHostBadge);
    if (nextSig === railRenderSigs[kind] && listEl.children.length > 0) {
      return;
    }

    // Preserve scroll positions across polls (including inside expanded tool outputs)
    const savedScrolls = new Map();
    listEl.querySelectorAll("[data-feed-scroll-key]").forEach((el) => {
      const k = el.getAttribute("data-feed-scroll-key");
      savedScrolls.set(k, el.scrollTop);
    });
    const savedPreScrolls = captureTxPreScrolls(listEl);
    const savedGroupsTop = listEl.scrollTop;

    const sorted = sortFeedEntries(list, mode);
    let html = "";
    if (mode === "harness") {
      const groupList = useCustomGroups
        ? harnessGroups
        : (() => {
            const groups = new Map();
            sorted.forEach((it) => {
              const hk = String(it.harness || "generic-mcp");
              if (!groups.has(hk)) groups.set(hk, []);
              groups.get(hk).push(it);
            });
            return Array.from(groups.entries()).map(([hk, members]) => ({
              key: `${kind}:${hk}`,
              kind,
              harness: hk,
              members,
            }));
          })();
      groupList.forEach(({ key: gKey, kind: grpKind, harness: hk, members }) => {
        const gOpen = !state.closedFeedGroups.has(gKey);
        const itemsHtml = members.map((m) => buildFeedDropdownHtml(m, grpKind, mode, showHostBadge)).join("");
        const roleTag =
          grpKind !== kind
            ? `<span class="harness-role-tag">${grpKind === "solver" ? "Solvers" : "Overseers"}</span>`
            : "";
        html += `<details class="feed-harness-group" data-feed-group-key="${esc(gKey)}" data-feed-kind="${esc(grpKind)}" data-harness-key="${esc(hk)}"${gOpen ? " open" : ""}>
          <summary class="feed-harness-summary">
            <span class="feed-harness-summary-left"><span class="harness-drag-grip" title="Drag to reorder or move between gutters" aria-hidden="true">&#8942;&#8942;</span><span class="feed-chevron" aria-hidden="true">&#9656;</span><span>${esc(harnessGroupTitle(hk, grpKind))}</span>${roleTag}</span>
            <span class="rail-count mono">${esc(members.length)}</span>
          </summary>
          <div class="feed-harness-body">${itemsHtml}</div>
        </details>`;
      });
    } else {
      html = sorted.map((m) => buildFeedDropdownHtml(m, kind, mode, showHostBadge)).join("");
    }

    state._renderingFeeds = true;
    try {
      listEl.innerHTML = html;
      restoreTxPreScrolls(listEl, savedPreScrolls);
      listEl.querySelectorAll("[data-feed-scroll-key]").forEach((el) => {
        const k = el.getAttribute("data-feed-scroll-key");
        if (k && k.startsWith("tx:")) {
          const fid = k.slice(3);
          const pinned = state.feedPinnedBottom.get(fid) !== false;
          if (pinned) {
            el.scrollTop = el.scrollHeight;
          } else if (savedScrolls.has(k)) {
            el.scrollTop = savedScrolls.get(k);
          }
          const safeId = CSS.escape ? CSS.escape(fid) : fid;
          const jumpBtn = listEl.querySelector(`[data-tx-jump-btn="${safeId}"]`);
          if (jumpBtn) {
            const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
            jumpBtn.classList.toggle("hidden", pinned || dist <= 40);
          }
          return;
        }
        if (savedScrolls.has(k)) el.scrollTop = savedScrolls.get(k);
      });
      listEl.scrollTop = savedGroupsTop;
      railRenderSigs[kind] = nextSig;
    } finally {
      state._renderingFeeds = false;
    }
  }

  function getRenderedRailGroupData(side, data = state.overview) {
    const isLeft = side === "left";
    const feeds = data && data.feeds && typeof data.feeds === "object" ? data.feeds : {};
    const ovSort = normalizeFeedSort(state.overseerFeedSort);
    const svSort = normalizeFeedSort(state.solverFeedSort);
    const bothHarness = ovSort === "harness" && svSort === "harness";
    const sortMode = isLeft ? ovSort : svSort;
    if (bothHarness) {
      const grouped = resolveGutterGroups(data);
      const groups = isLeft ? grouped.left : grouped.right;
      const items = groups.reduce((acc, grp) => acc.concat(grp.members), []);
      const groupKeys = groups.map((grp) => grp.key);
      return { items, groups, groupKeys, sortMode };
    }
    const activeHarness = resolveActiveHarnessView(data);
    const isFiltered = activeHarness !== "all";
    const itemsRaw = isLeft
      ? (Array.isArray(feeds.overseers) ? feeds.overseers : [])
      : (Array.isArray(feeds.solvers) ? feeds.solvers : []);
    const items = isFiltered
      ? itemsRaw.filter((it) => it && normHarnessKey(it.harness) === activeHarness)
      : itemsRaw;
    const groupKeys = sortMode === "harness"
      ? Array.from(new Set(items.map((it) => `${isLeft ? "overseer" : "solver"}:${String(it.harness || "generic-mcp")}`)))
      : [];
    return { items, groups: null, groupKeys, sortMode };
  }

  function renderSideFeeds(data) {
    if (state._draggingHarnessGroup) {
      state._pendingFeedRenderAfterDrag = true;
      return;
    }
    // Overlay closing_* from audit.workers when talking to an older in-memory GUI backend
    const auditWorkers = data && data.audit && Array.isArray(data.audit.workers) ? data.audit.workers : [];
    if (data && data.feeds && typeof data.feeds === "object" && auditWorkers.length) {
      const velByWorker = new Map();
      auditWorkers.forEach((w) => {
        if (w && w.worker && w.verified_solves_per_hour) {
          velByWorker.set(String(w.worker), w.verified_solves_per_hour);
        }
      });
      const solverItems = Array.isArray(data.feeds.solvers) ? data.feeds.solvers : [];
      const harnessTotals = new Map();
      solverItems.forEach((it) => {
        if (!it || !it.worker) return;
        const wv = velByWorker.get(String(it.worker));
        if (wv) {
          if (it.closing_total === undefined && wv.closing_total !== undefined) it.closing_total = Number(wv.closing_total);
          if (it.closing_1h === undefined && wv.closing_1h !== undefined) it.closing_1h = Number(wv.closing_1h);
          if (it.closing_4h === undefined && wv.closing_4h !== undefined) it.closing_4h = Number(wv.closing_4h);
          if (it.unclosed_partial_total === undefined && wv.unclosed_partial_total !== undefined) {
            it.unclosed_partial_total = Number(wv.unclosed_partial_total);
          }
        }
        const hk = String(it.harness || "").toLowerCase();
        if (hk) {
          const cur = harnessTotals.get(hk) || { cl: 0, r1: 0, r4: 0, un: 0 };
          cur.cl += Number(it.closing_total ?? it.total_solves ?? 0);
          cur.r1 += Number(it.closing_1h ?? it.solves_1h ?? 0);
          cur.r4 += Number(it.closing_4h ?? it.solves_4h ?? 0);
          cur.un += Number(it.unclosed_partial_total ?? 0);
          harnessTotals.set(hk, cur);
        }
      });
      const overseerItems = Array.isArray(data.feeds.overseers) ? data.feeds.overseers : [];
      overseerItems.forEach((ov) => {
        if (!ov) return;
        const ht = harnessTotals.get(String(ov.harness || "").toLowerCase());
        if (!ht) return;
        if (ov.closing_total === undefined) ov.closing_total = ht.cl;
        if (ov.closing_1h === undefined) ov.closing_1h = Math.round(ht.r1 * 10) / 10;
        if (ov.closing_4h === undefined) ov.closing_4h = Math.round(ht.r4 * 10) / 10;
        if (ov.unclosed_partial_total === undefined) ov.unclosed_partial_total = ht.un;
      });
    }
    const ovSort = normalizeFeedSort(state.overseerFeedSort);
    const svSort = normalizeFeedSort(state.solverFeedSort);
    const ovSortEl = $("ov-overseer-sort");
    const svSortEl = $("ov-solver-sort");
    if (ovSortEl && ovSortEl.value !== ovSort) {
      ovSortEl.value = ovSort;
    }
    if (svSortEl && svSortEl.value !== svSort) {
      svSortEl.value = svSort;
    }
    const leftData = getRenderedRailGroupData("left", data);
    const rightData = getRenderedRailGroupData("right", data);
    const showHostBadge = getArmadaState(data).multiNode;
    renderSideFeedRail({
      kind: "overseer",
      items: leftData.items,
      sortMode: ovSort,
      listEl: $("ov-overseer-feeds-list"),
      countEl: $("ov-overseer-feed-count"),
      toggleBtn: $("btn-overseer-feeds-toggle"),
      harnessGroups: leftData.groups,
      showHostBadge,
    });
    renderSideFeedRail({
      kind: "solver",
      items: rightData.items,
      sortMode: svSort,
      listEl: $("ov-solver-feeds-list"),
      countEl: $("ov-solver-feed-count"),
      toggleBtn: $("btn-solver-feeds-toggle"),
      harnessGroups: rightData.groups,
      showHostBadge,
    });
  }

  const FIX_LEVEL_LABELS = {
    1: "manual note",
    2: "doc update",
    3: "automated guard",
    4: "built-in check",
  };

  function formatFeedEvent(ev) {
    const k = ev.kind || "";
    if (k === "nudge_sent") {
      return `Nudged solver-${ev.target_worker || "?"} [${ev.severity || "warn"}]`;
    }
    if (k === "nudge_hook_fail") {
      const parts = [];
      if (ev.target_worker) parts.push(`solver-${ev.target_worker}`);
      if (ev.rc !== undefined && ev.rc !== null) parts.push(`code ${ev.rc}`);
      if (ev.reason) parts.push(String(ev.reason));
      if (ev.error) parts.push(String(ev.error));
      return `Nudge hook failed${parts.length ? ": " + parts.join(" — ") : ""}`;
    }
    if (k === "race_check") {
      const apiTxt = ev.api_ok === false ? "API error" : "API ok";
      return `Online check (${apiTxt}): ${ev.active || 0} active, ${ev.raced || 0} solved elsewhere, ${ev.unverified || 0} unverified, ${ev.clean || 0} clean`;
    }
    if (k === "race_check_ownerless_lock") {
      return `Orphaned claim lock: ${ev.problem || "?"}${ev.reason ? " (" + ev.reason + ")" : ""}`;
    }
    if (k === "hygiene_reap") {
      const what = ev.kind_reaped || ev.target || ev.reason || "stale state";
      const cnt = ev.count !== undefined && ev.count !== null ? ` (${ev.count})` : "";
      return `Health Monitor cleared ${what}${cnt}`;
    }
    if (k === "hygiene_soundness_alert") {
      const target = ev.target_worker ? `solver-${ev.target_worker}` : "";
      const fileTxt = ev.file || ev.problem || "";
      const iss = Array.isArray(ev.issues) ? ev.issues.join("; ") : ev.issues || "";
      return `Soundness alert${target ? " " + target : ""}${fileTxt ? " " + fileTxt : ""}${iss ? ": " + iss : ""}`;
    }
    if (k === "block_external") {
      return `External blocker active${ev.reason ? ": " + ev.reason : ""}`;
    }
    if (k === "unblock_external") {
      return "External blocker cleared";
    }
    if (k === "sys_nudge") {
      return `Repeat-issue reminder (${ev.category || "?"}${ev.target_worker ? " -> solver-" + ev.target_worker : ""})`;
    }
    if (k === "sys_fix") {
      const lvl = FIX_LEVEL_LABELS[Number(ev.rung)] || `level ${ev.rung ?? "?"}`;
      return `Reliability fix (${lvl}) for ${ev.category || "?"}`;
    }
    if (k === "sys_harvest") {
      const src = ev.source_worker ? `solver-${ev.source_worker}` : "fleet";
      const lvl = FIX_LEVEL_LABELS[Number(ev.rung)] || `level ${ev.rung ?? "?"}`;
      return `Shared solver improvement (${lvl}) from ${src}${ev.pattern ? ": " + ev.pattern : ""}`;
    }
    if (k === "throughput_asymmetry") {
      return `Speed imbalance${ev.detail ? ": " + ev.detail : ""}`;
    }
    if (k === "backlog_pressure") {
      return `Upload backlog building up${ev.pending != null ? ` (${ev.pending} waiting)` : ""}`;
    }
    if (k === "queue_exhaustion_approaching") {
      return `Problem queue running low${ev.unclaimed != null ? ` (${ev.unclaimed} unclaimed)` : ""}`;
    }
    if (k === "rescue_created") {
      return `Saved partial proof to resume: ${ev.problem || ev.problem_id || ev.bundle_id || ""}`;
    }
    if (k === "rescue_claimed") {
      return `Resumed partial proof: ${ev.problem || ev.problem_id || ev.bundle_id || ""}`;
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
      return `Cross-harness advisory${ev.topic ? ` [${ev.topic}]` : ""}${ev.summary ? ": " + ev.summary : ""}`;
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
      return `Bundle uploaded (${cnt}): ${items || "bundle"}`;
    }
    if (k === "atomic_handoff") {
      const items = Array.isArray(ev.items) ? ev.items.join(", ") : "";
      const cnt = ev.count ?? (Array.isArray(ev.items) ? ev.items.length : 0);
      return `Bundle handed off (${cnt}): ${items || "bundle"}`;
    }
    if (k === "raced_mid_flight") {
      return `Solved elsewhere mid-flight: ${ev.problem || ""}${ev.reason ? " (" + ev.reason + ")" : ""}`;
    }
    if (k === "submit_ok") {
      const el =
        ev.elapsed_sec !== undefined && ev.elapsed_sec !== null
          ? ` (${ev.elapsed_sec}s)`
          : "";
      return `Verified & queued ${ev.problem || ""}${el}`;
    }
    if (k === "submit_fail_no_transfer") {
      return `Upload failed (no transfer): ${ev.problem || ev.failed_item || "batch"}`;
    }
    if (k === "submit_fail") {
      const rcTxt = ev.rc !== undefined && ev.rc !== null && Number(ev.rc) !== 0 ? ` (code ${ev.rc})` : "";
      return `Upload failed: ${ev.problem || ""}${rcTxt}`;
    }
    if (k === "submit_infra_requeue") {
      const ret =
        ev.retries !== undefined && ev.retries !== null ? ` (retry #${ev.retries})` : "";
      return `Upload requeued after infra error: ${ev.problem || ""}${ret}`;
    }
    if (k === "compile_lint_fail") {
      const parts = [];
      if (ev.file) parts.push(String(ev.file));
      if (ev.rc !== undefined && ev.rc !== null) parts.push(`code ${ev.rc}`);
      if (ev.reason) parts.push(String(ev.reason));
      return `Compile lint failed: ${parts.join(" — ") || ev.problem || ""}`;
    }
    if (k === "daemon_start") {
      const svcLabel = serviceDisplayMeta(ev.daemon, ev.daemon).label;
      return `Started ${svcLabel}`;
    }
    if (k === "daemon_stop") {
      const svcLabel = serviceDisplayMeta(ev.daemon, ev.daemon).label;
      return `Stopped ${svcLabel}`;
    }
    if (k === "daemon_start_failed") {
      const svcLabel = serviceDisplayMeta(ev.daemon, ev.daemon).label;
      return `${svcLabel} failed to start (code ${ev.returncode ?? "?"})`;
    }
    if (k === "pause") {
      const clean = cleanPauseReason(ev.reason);
      const low = clean.toLowerCase();
      if (!clean || low === "gui_owner_pause" || low === "tray_owner_pause" || low === "owner_pause") {
        return "Paused fleet";
      }
      return `Paused fleet (${clean})`;
    }
    if (k === "resume") return "Resumed fleet";
    if (k === "prune_scratch") {
      const mb = Number(ev.reclaimed_mb || 0);
      const n = Number(ev.files || 0);
      return `Cleaned up ${n} old scratch file${n === 1 ? "" : "s"}${mb > 0 ? ` (${mb} MiB)` : ""}`;
    }
    if (k === "prune_artifacts") {
      const mb = Number(ev.reclaimed_mb || 0);
      const n = Number(ev.files || 0);
      return `Cleaned up ${n} old staged file${n === 1 ? "" : "s"}${mb > 0 ? ` (${mb} MiB)` : ""}`;
    }
    if (k === "safety_trigger_incident") {
      const who = ev.target_worker ? `solver-${ev.target_worker}` : "solver";
      const trig = ev.trigger_type ? String(ev.trigger_type) : "safety refusal";
      const tgtList = Array.isArray(ev.targets) && ev.targets.length ? ev.targets.join(", ") : "";
      return `Safety trigger (${who}): ${trig}${tgtList ? ` [${tgtList}]` : ""}`;
    }
    return `${k}${ev.problem ? ": " + ev.problem : ""}`;
  }

  function serviceDisplayMeta(name, kind) {
    const k = String(kind || name || "").toLowerCase();
    const n = String(name || "").toLowerCase();
    if (k === "refresher" || n === "refresher") {
      return {
        label: "Problem Refresher",
        tip: "Fetches open problems & refreshes queues",
      };
    }
    if (k === "submitter" || n.startsWith("submitter")) {
      const m = n.match(/^submitter-(\d+)$/);
      return {
        label: m ? `Proof Submitter #${m[1]}` : "Proof Submitter #1",
        tip: "Verifies & uploads finished proofs",
      };
    }
    if (k === "hygiene" || n === "hygiene") {
      return {
        label: "Health Monitor",
        tip: "Runs race checks, soundness audits & cleanup",
      };
    }
    if (k === "mcp" || n === "mcp") {
      return {
        label: "Shared MCP Server",
        tip: "Shared local tool server for Codex & Claude Code solvers",
      };
    }
    if (n.startsWith("overseer_")) {
      const h = n.slice("overseer_".length);
      return { label: `${harnessLabel(h)} Overseer`, tip: "Recurring AI fleet audit supervisor" };
    }
    return { label: String(name || "Service"), tip: "" };
  }

  function renderDaemonList(container, daemons, heartbeats, opts = {}) {
    if (!container) return;
    if (!daemons.length) {
      container.innerHTML = `<div class="daemon-row"><span class="muted">No background services configured yet.</span></div>`;
      return;
    }
    const ref = opts.refresher || {};
    const hyg = opts.hygiene && typeof opts.hygiene === "object" ? opts.hygiene : {};
    const initialized = Boolean(opts.initialized);
    const showStartButtons = opts.showStartButtons !== false;
    const anyDaemonLive = daemons.some((x) => Boolean(x && (x.running || x.external)));
    container.innerHTML = daemons
      .map((d) => {
        const hb = heartbeats[d.name];
        const isExternal = Boolean(d.external);
        const isSharedMcp = String(d.kind || d.name || "").toLowerCase() === "mcp";
        const isUnconfigured = d.configured === false && !isSharedMcp;
        const isDraining = Boolean(d.draining);
        const meta = serviceDisplayMeta(d.name, d.kind);
        let badge = "";
        if (isExternal) {
          const extPid = d.pid || (hb && hb.pid) || "?";
          badge = `<span class="badge badge-accent">External (pid ${esc(extPid)})</span>`;
        } else if (d.running) {
          badge = `<span class="badge badge-ok">Running</span>`;
        } else if (d.stale) {
          badge = `<span class="badge badge-muted" title="Stale PID record will clear on next health check">Stopped</span>`;
        } else {
          badge = `<span class="badge badge-muted">Stopped</span>`;
        }

        const uncfgBadge =
          isDraining && (d.running || isExternal)
            ? `<span class="badge badge-muted" title="Draining queued proofs before auto-scaling down">Draining</span>`
            : isUnconfigured && (d.running || isExternal || d.stale)
              ? `<span class="badge badge-warn">Unconfigured</span>`
              : "";

        let metaHtml = "";
        const isLiveSvc = Boolean(d.running || isExternal);
        if (d.name === "refresher" || d.kind === "refresher") {
          const parts = [];
          if (isLiveSvc && ref.heartbeat_age_sec !== null && ref.heartbeat_age_sec !== undefined) {
            parts.push(
              `<span class="muted small">checked ${esc(fmtSec(ref.heartbeat_age_sec))} ago</span>`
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
          if (isLiveSvc && age !== null && age !== undefined && Number.isFinite(Number(age))) {
            metaHtml = `<span class="muted small">checked ${esc(fmtSec(age))} ago</span>`;
          }
        } else if (isSharedMcp && isLiveSvc) {
          metaHtml = `<span class="muted small">shared by AI solvers</span>`;
        } else if (isLiveSvc && hb) {
          metaHtml = `<span class="muted small">${esc(hb.state || "idle")} &middot; checked ${esc(fmtSec(hb.age_sec))} ago</span>`;
        }

        const startBtnHtml =
          showStartButtons && anyDaemonLive && !d.running && !isExternal && !isUnconfigured && initialized
            ? `<button type="button" class="btn btn-secondary btn-xs js-start-single-daemon" data-kind="${esc(d.kind || d.name)}" data-daemon="${esc(d.name)}">Start</button>`
            : "";

        const tipAttr = meta.tip ? ` title="${esc(meta.tip)}"` : "";
        return `<div class="daemon-row"${tipAttr}>
          <div class="daemon-left">
            <strong>${esc(meta.label)}</strong>
            ${badge}
            ${uncfgBadge}
            ${metaHtml}
          </div>
          <div class="btn-row">
            ${startBtnHtml}
            <button type="button" class="btn btn-secondary btn-xs js-open-log" data-daemon="${esc(d.name)}">Log</button>
          </div>
        </div>`;
      })
      .join("");
  }

  // ---------- Pool Controls ----------

  async function ensureFleetUnpausedForStart() {
    const { isPaused } = resolvePauseState(state.overview);
    if (!isPaused) return { ok: true, unpaused: false, error: "" };
    try {
      const { ok, data } = await api("POST", "/api/fleet/resume", {
        project_wide: false,
      });
      if (!ok || !data || !data.ok) {
        return { ok: false, unpaused: false, error: (data && data.error) || "Could not resume fleet." };
      }
      if (data.project_paused_remaining) {
        return {
          ok: false,
          unpaused: false,
          error:
            "PROJECT_PAUSED.flag is still active — use 'Clear Project-Wide Pause' in the pause banner to clear it.",
        };
      }
      if (state.overview) {
        state.overview.paused = null;
        state.overview.paused_flag = "";
        state.overview.project_paused = false;
        if (state.overview.audit && typeof state.overview.audit === "object") {
          state.overview.audit.paused = null;
          state.overview.audit.paused_flag = "";
          if (state.overview.audit.halt && typeof state.overview.audit.halt === "object") {
            state.overview.audit.halt.paused = false;
            state.overview.audit.halt.pause_reason = "";
            state.overview.audit.halt.project_paused = false;
          }
        }
      }
      return { ok: true, unpaused: true, error: "" };
    } catch (err) {
      return { ok: false, unpaused: false, error: err.message || "Could not resume fleet." };
    }
  }

  async function startAllAutoLaunchPools() {
    const autoPools = getAutoLaunchPoolsFromOverview(state.overview);
    let eligibleCount = 0;
    let started = 0;
    let already = 0;
    let skippedCooling = 0;
    const failedErrors = [];
    for (const p of autoPools) {
      const pName = String(p.name || "default");
      const total = countPoolWorkers(p);
      const running = Number(p.running_count || 0);
      if (p.cooling_down || (p.cooldown && typeof p.cooldown === "object")) {
        skippedCooling += 1;
        continue;
      }
      if (total > 0 && running >= total) {
        already += running;
        continue;
      }
      eligibleCount += 1;
      try {
        const { ok, data } = await api("POST", "/api/pools/start", { pool: pName });
        if (!ok || !data || data.ok === false) {
          failedErrors.push(
            (data && data.error) ||
              formatPoolWorkerFailures(data && data.workers) ||
              `pool '${pName}' failed to start`
          );
        } else if (Array.isArray(data.workers)) {
          started += data.workers.filter((w) => w && w.status === "started").length;
          already += data.workers.filter((w) => w && w.status === "already_running").length;
        }
      } catch (err) {
        const msg =
          (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
          err.message;
        failedErrors.push(`pool '${pName}': ${msg}`);
      }
    }
    return { eligibleCount, started, already, skippedCooling, failedErrors };
  }

  async function stopAllRunningCliPools() {
    try {
      const { ok, data } = await api("POST", "/api/pools/stop", { pool: "" });
      if (!ok || !data || data.ok === false) {
        return {
          ok: false,
          stopped: Number((data && data.stopped_count) || 0),
          error:
            (data && data.error) ||
            formatPoolWorkerFailures(data && data.workers) ||
            "Failed to stop running CLI solvers.",
        };
      }
      return { ok: true, stopped: Number(data.stopped_count || 0), error: "" };
    } catch (err) {
      const msg =
        (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
        err.message;
      return { ok: false, stopped: 0, error: msg };
    }
  }

  async function stopEntireFleet() {
    const ovDaemons =
      state.overview &&
      state.overview.audit &&
      state.overview.audit.daemons &&
      Array.isArray(state.overview.audit.daemons.daemons)
        ? state.overview.audit.daemons.daemons
        : [];
    const anyExternal = ovDaemons.some((x) => Boolean(x && x.external));
    const anyRunning = getAnyDaemonRunning(state.overview) || anyExternal;
    const errs = [];
    const extWarnings = [];
    let stoppedSolvers = 0;
    let stoppedOverseers = 0;
    let stoppedDaemons = 0;

    // Unconditionally call all three idempotent stop endpoints so processes started
    // from CLI, tray, or another tab since the last poll are never missed.
    const sRes = await stopAllRunningCliPools();
    stoppedSolvers = sRes.stopped;
    if (!sRes.ok) errs.push(sRes.error || "failed to stop CLI solvers");

    try {
      const { ok: ovOk, data: ovData } = await api("POST", "/api/overseers/stop", { harness: "" });
      if (ovOk && ovData && ovData.ok !== false) {
        stoppedOverseers = Number(ovData.stopped_count || 0);
      } else {
        errs.push(formatOverseerFailures(ovData, "Failed to stop CLI overseers"));
      }
    } catch (ovStopErr) {
      if (state.sessionExpired) {
        return {
          ok: false,
          stoppedSolvers,
          stoppedOverseers,
          stoppedDaemons,
          errors: errs,
          warnings: extWarnings,
        };
      }
      if (!ovStopErr.handled) {
        const msg =
          (ovStopErr.data && formatOverseerFailures(ovStopErr.data, "Failed to stop CLI overseers")) ||
          `Failed to stop CLI overseers: ${ovStopErr.message}`;
        errs.push(msg);
      }
    }

    try {
      const { ok, data } = await api("POST", "/api/daemons/down", { only: "all" });
      const ext = extractExternalRunningDaemons(data);
      const dList = collectDaemonEntries(data);
      stoppedDaemons = dList.filter((x) => {
        const act = String(x.action || x.status || "").toLowerCase();
        return act === "stopped" || act === "terminated" || act === "killed";
      }).length;
      if (!ok || !data || data.ok === false || ext.length > 0) {
        const msg = formatDaemonFailure("Failed to stop one or more services", data);
        if (ext.length > 0 && !hasHardDaemonFailure(data) && ok && data && data.ok !== false) {
          extWarnings.push(msg);
        } else {
          errs.push(msg);
        }
      }
    } catch (dStopErr) {
      if (!dStopErr.handled) {
        const msg = dStopErr.data
          ? formatDaemonFailure("Failed to stop one or more services", dStopErr.data)
          : `Failed to stop one or more services: ${dStopErr.message}`;
        errs.push(msg);
      }
    }

    if (errs.length) {
      toast([...errs, ...extWarnings].join("; "), "err");
    } else if (extWarnings.length) {
      toast(extWarnings.join("; "), "warn");
    } else {
      const parts = [];
      if (anyRunning || stoppedDaemons > 0) parts.push("background services");
      if (stoppedSolvers > 0) parts.push(`${stoppedSolvers} solver${stoppedSolvers === 1 ? "" : "s"}`);
      if (stoppedOverseers > 0) parts.push(`${stoppedOverseers} overseer${stoppedOverseers === 1 ? "" : "s"}`);
      toast(
        parts.length ? `Stopped fleet (${parts.join(" + ")}).` : "Fleet is already stopped.",
        "ok"
      );
    }
    return {
      ok: errs.length === 0,
      stoppedSolvers,
      stoppedOverseers,
      stoppedDaemons,
      errors: errs,
      warnings: extWarnings,
    };
  }

  async function startPool(poolName) {
    if (!poolName || state.poolActionInFlight.has(poolName)) return;
    state.poolActionInFlight.add(poolName);
    state.overviewReqSeq += 1;
    if (state.overview) renderPoolsList(state.overview);
    try {
      const unp = await ensureFleetUnpausedForStart();
      if (!unp.ok) {
        toast(unp.error, "err");
        return;
      }
      const poolsArr = (state.overview && Array.isArray(state.overview.pools)) ? state.overview.pools : [];
      const targetPool = poolsArr.find((p) => p && String(p.name || "").toLowerCase() === String(poolName).toLowerCase());
      const targetHarness = String((targetPool && targetPool.harness) || "").trim().toLowerCase();
      const dInfo = (state.overview && state.overview.audit && state.overview.audit.daemons) || {};
      if (CLI_DISPATCH_HARNESSES.has(targetHarness) && (!getAnyDaemonRunning(state.overview) || !dInfo.all_running)) {
        try {
          const { ok: dOk, data: dData } = await api("POST", "/api/daemons/up", { only: "all" });
          if (!dOk || !dData || !dData.ok) {
            toast(formatDaemonFailure("Could not start background services", dData), "warn");
          }
        } catch (dErr) {
          if (!dErr.handled) toast(`Could not start background services: ${dErr.message}`, "warn");
        }
      }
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
        if (CLI_DISPATCH_HARNESSES.has(targetHarness)) {
          try {
            const { ok: ovOk, data: ovData } = await api("POST", "/api/overseers/start", {
              harness: targetHarness,
            });
            if (!ovOk || !ovData || ovData.ok === false) {
              toast(
                formatOverseerFailures(ovData, `CLI Overseer (${targetHarness}) failed to start`),
                "warn"
              );
            } else {
              const partialFail = formatOverseerFailures(
                ovData,
                `CLI Overseer (${targetHarness}) failed to start`
              );
              if (partialFail) toast(partialFail, "warn");
            }
          } catch (ovStartErr) {
            const msg =
              (ovStartErr.data &&
                formatOverseerFailures(
                  ovStartErr.data,
                  `CLI Overseer (${targetHarness}) failed to start`
                )) ||
              `CLI Overseer (${targetHarness}) failed to start: ${ovStartErr.message}`;
            toast(msg, "warn");
          }
        }
        const started = Array.isArray(data.workers)
          ? data.workers.filter((w) => w.status === "started").length
          : 0;
        const already = Array.isArray(data.workers)
          ? data.workers.filter((w) => w.status === "already_running").length
          : 0;
        const cooling = Array.isArray(data.workers)
          ? data.workers.filter((w) => w.status === "cooling_down").length
          : 0;
        const extra = [];
        if (already) extra.push(`${already} already running`);
        if (cooling) extra.push(`${cooling} cooling down`);
        toast(
          `Pool '${poolName}': started ${started} worker(s)${extra.length ? `, ${extra.join(", ")}` : ""}.`,
          started === 0 && already === 0 && cooling > 0 ? "warn" : "ok"
        );
      }
      await refreshOverview({ silent: true, force: true });
    } catch (err) {
      if (!err.handled) {
        const errMsg =
          (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
          err.message;
        toast(`Start pool '${poolName}' failed: ${errMsg}`, "err");
      }
      await refreshOverview({ silent: true, force: true });
    } finally {
      state.poolActionInFlight.delete(poolName);
      if (state.overview) renderPoolsList(state.overview);
      if (state.activeTab === "prompts" && state.prompts) {
        renderPromptsRuntimeState();
      }
      if (state.activeTab === "wizard" && state.wizardStep === 5) {
        renderWizardStep5State();
        syncWizardProgressUi();
      }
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
      await refreshOverview({ silent: true, force: true });
    } catch (err) {
      if (!err.handled) {
        const errMsg =
          (err.data && (err.data.error || formatPoolWorkerFailures(err.data.workers))) ||
          err.message;
        toast(`Stop pool '${poolName}' failed: ${errMsg}`, "err");
      }
      await refreshOverview({ silent: true, force: true });
    } finally {
      state.poolActionInFlight.delete(poolName);
      if (state.overview) renderPoolsList(state.overview);
      if (state.activeTab === "prompts" && state.prompts) {
        renderPromptsRuntimeState();
      }
      if (state.activeTab === "wizard" && state.wizardStep === 5) {
        renderWizardStep5State();
        syncWizardProgressUi();
      }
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
    hideHelpPopover();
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

  function formatCooldownSummary(cd) {
    const rec = cd && typeof cd === "object" ? cd : {};
    let remSec = Number(rec.remaining_sec);
    if (!Number.isFinite(remSec) || remSec <= 0) {
      const untilEp = Number(rec.until_epoch);
      if (Number.isFinite(untilEp) && untilEp > 0) {
        remSec = Math.max(0, Math.round(untilEp - Date.now() / 1000));
      } else if (rec.until_utc) {
        const ms = Date.parse(String(rec.until_utc));
        if (Number.isFinite(ms)) remSec = Math.max(0, Math.round((ms - Date.now()) / 1000));
      }
    }
    const mins = Number.isFinite(remSec) && remSec > 0 ? Math.max(1, Math.ceil(remSec / 60)) : 0;
    const hrs = Math.floor(mins / 60);
    const remMins = mins % 60;
    const shortTxt = mins <= 0 ? "expiring" : hrs > 0 ? (remMins > 0 ? `${hrs}h ${remMins}m left` : `${hrs}h left`) : `${mins}m left`;
    let untilTxt = "";
    if (rec.until_utc) {
      const dt = new Date(String(rec.until_utc));
      if (Number.isFinite(dt.getTime())) {
        untilTxt = dt.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
      }
    }
    const detail = untilTxt ? `${shortTxt} (until ${untilTxt})` : shortTxt;
    const rawReason = String(rec.reason || "").trim().toLowerCase();
    const reason =
      !rawReason || rawReason === "quota" || rawReason === "rate_limit" || rawReason === "429"
        ? "rate limit / quota"
        : String(rec.reason).trim();
    return { short: shortTxt, detail, reason, untilTxt, remainingSec: Number.isFinite(remSec) ? remSec : 0 };
  }

  async function clearCooldownAndResume({ worker = "", pool = "", btn = null, manageBtn = true, skipRefresh = false, silentToast = false } = {}) {
    if (btn && manageBtn) btn.disabled = true;
    state.overviewReqSeq += 1;
    try {
      const { ok, data } = await api("POST", "/api/pools/cooldown/clear", {
        worker: String(worker || ""),
        pool: String(pool || ""),
        auto_start: true,
      });
      const who = worker ? `solver-${worker}` : pool ? `pool ${pool}` : "fleet";
      if (!ok || !data || !data.ok) {
        const errMsg = (data && data.error) || "Could not clear cooldown.";
        if (!silentToast) toast(errMsg, "err");
        return { ok: false, cleared: 0, restarted: 0, error: errMsg, skippedReason: "" };
      }
      const clearedN = Number(data.cleared || 0);
      const startedArr = Array.isArray(data.started) ? data.started : [];
      const failedStarts = startedArr.filter((s) => s && s.ok === false);
      const okStarts = startedArr.filter((s) => s && s.ok !== false);
      if (failedStarts.length > 0) {
        const failTxt = failedStarts.map((f) => `${f.pool || who}: ${f.error || "failed"}`).join("; ");
        if (!silentToast) toast(`Cleared cooldown for ${who}, but restart failed: ${failTxt}`, "warn");
        return { ok: false, cleared: clearedN, restarted: okStarts.length, error: failTxt, skippedReason: "" };
      }
      if (clearedN === 0 && startedArr.length === 0) {
        if (!silentToast) toast(`No active cooldown found for ${who}.`, "info");
        return { ok: true, cleared: 0, restarted: 0, error: "", skippedReason: "no_cooldown" };
      }
      if (startedArr.length === 0) {
        if (!silentToast) toast(`Cleared cooldown for ${who} (no auto-restart; fleet may be paused/blocked or MCP-attached).`, "info");
        return { ok: true, cleared: clearedN, restarted: 0, error: "", skippedReason: "no_restart" };
      }
      if (!silentToast) {
        toast(`Cleared cooldown for ${who} and resumed.`, "ok");
        broadcastSync("config_saved");
      }
      return { ok: true, cleared: clearedN, restarted: okStarts.length, error: "", skippedReason: "" };
    } catch (err) {
      if (!err.handled && !silentToast) toast(`Could not clear cooldown: ${err.message}`, "err");
      return { ok: false, cleared: 0, restarted: 0, error: err.message, skippedReason: "" };
    } finally {
      if (!skipRefresh) await refreshOverview({ silent: true, force: true });
      if (btn && manageBtn) btn.disabled = false;
    }
  }

  function loadViewedInboxIds() {
    try {
      const raw = window.localStorage && window.localStorage.getItem(VIEWED_INBOX_KEY);
      const arr = raw ? JSON.parse(raw) : [];
      if (Array.isArray(arr)) {
        return new Set(arr.map((x) => String(x || "")).filter(Boolean).slice(-500));
      }
    } catch (_err) {
      /* ignore sandboxed storage errors */
    }
    return new Set();
  }

  function saveViewedInboxIds(idSet) {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(VIEWED_INBOX_KEY, JSON.stringify(Array.from(idSet).slice(-500)));
      }
    } catch (_err) {
      /* ignore sandboxed storage errors */
    }
  }

  state.viewedInboxIds = loadViewedInboxIds();

  function markInboxViewed(workerName, msgsRaw) {
    const msgs = Array.isArray(msgsRaw) ? msgsRaw : [];
    let unackedCount = 0;
    let changed = false;
    msgs.forEach((m) => {
      if (!m) return;
      if (!m.acked) unackedCount += 1;
      const mid = String(m.id || "");
      if (mid && !state.viewedInboxIds.has(mid)) {
        state.viewedInboxIds.add(mid);
        changed = true;
      }
    });
    if (changed) saveViewedInboxIds(state.viewedInboxIds);
    const wKey = String(workerName || "");
    if (wKey) state.viewedInboxWorkerCounts[wKey] = unackedCount;
  }

  function getUnviewedInboxCount(wObj) {
    if (!wObj) return 0;
    if (Array.isArray(wObj.unread_inbox_ids)) {
      return wObj.unread_inbox_ids.reduce(
        (acc, id) => (id && !state.viewedInboxIds.has(String(id)) ? acc + 1 : acc),
        0
      );
    }
    const wKey = String(wObj.worker || "");
    const rawCount = Number(wObj.unread_inbox || 0);
    const viewedFallback = Number(state.viewedInboxWorkerCounts[wKey] || 0);
    return Math.max(0, rawCount - viewedFallback);
  }

  function renderInboxMessages(workerName, msgsRaw) {
    const listEl = $("modal-inbox-list");
    const msgs = Array.isArray(msgsRaw) ? msgsRaw.slice().reverse() : [];
    if (!listEl) return;
    if (!msgs.length) {
      listEl.innerHTML = `<div class="feed-item"><span class="muted">No Overseer notes for solver-${esc(workerName)}.</span></div>`;
      return;
    }
    listEl.innerHTML = msgs
      .map((m) => {
        const sev = String(m.severity || "info").toLowerCase();
        const sevCls =
          sev === "urgent" ? "badge-err" : sev === "warn" ? "badge-warn" : "badge-muted";
        const ackBadge = m.acked
          ? `<span class="badge badge-muted">Read by solver-${esc(workerName)}</span>`
          : `<span class="badge badge-accent">Waiting for solver-${esc(workerName)}</span>`;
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
  }

  async function openInboxModal(workerName) {
    if (!workerName) return;
    state.currentInboxWorker = String(workerName);
    setText("modal-inbox-title", `Overseer Notes for solver-${workerName}`);
    setText(
      "modal-inbox-sub",
      `Notes from the Overseer for solver-${workerName}. Queued notes are delivered to the solver automatically on its next turn.`
    );
    const listEl = $("modal-inbox-list");
    if (listEl) {
      listEl.innerHTML = `<div class="feed-item"><span class="muted">Loading notes...</span></div>`;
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
      const msgs = data.messages || [];
      markInboxViewed(workerName, msgs);
      renderInboxMessages(workerName, msgs);
      if (state.overview) renderOverview(state.overview);
    } catch (err) {
      if (reqSeq !== state.inboxReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (listEl) {
        listEl.innerHTML = `<div class="feed-item"><span class="badge badge-err">Error reading notes: ${esc(err.message)}</span></div>`;
      }
    }
  }

  function resolveLogModalTarget(daemonName) {
    const raw = String(daemonName || "").trim();
    const low = raw.toLowerCase();
    const pools = (state.overview && Array.isArray(state.overview.pools)) ? state.overview.pools : [];
    for (const p of pools) {
      const rws = Array.isArray(p && p.runtime_workers) ? p.runtime_workers : [];
      for (const rw of rws) {
        if (!rw || !rw.worker) continue;
        const pName = String(rw.pool || p.name || "default").toLowerCase();
        const wid = String(rw.worker).toLowerCase();
        if (low === `pool_${pName}_${wid}`) {
          return {
            kind: "solver",
            feedId: `solver:${wid}`,
            title: `Solver Activity — solver-${wid}`,
          };
        }
      }
    }
    // Match known pool names (longest prefix first) so worker IDs containing underscores stay intact
    const knownPoolNames = Array.from(
      new Set([
        "default",
        ...pools.map((p) => String((p && p.name) || "").trim().toLowerCase()),
        ...((state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
          ? state.settings.config.pools
          : []
        ).map((p) => String((p && p.name) || "").trim().toLowerCase())),
      ].filter(Boolean))
    ).sort((a, b) => b.length - a.length);
    for (const pName of knownPoolNames) {
      const pfx = `pool_${pName}_`;
      if (low.startsWith(pfx) && low.length > pfx.length) {
        const wid = low.slice(pfx.length);
        return {
          kind: "solver",
          feedId: `solver:${wid}`,
          title: `Solver Activity — solver-${wid}`,
        };
      }
    }
    const feedSolvers =
      state.overview && state.overview.feeds && Array.isArray(state.overview.feeds.solvers)
        ? state.overview.feeds.solvers
        : [];
    for (const sf of feedSolvers) {
      const wid = String((sf && sf.worker) || "").trim().toLowerCase();
      if (wid && low.startsWith("pool_") && low.endsWith(`_${wid}`)) {
        return {
          kind: "solver",
          feedId: `solver:${wid}`,
          title: `Solver Activity — solver-${wid}`,
        };
      }
    }
    const mOv = low.match(/^overseer_([a-z0-9_-]+)$/);
    if (mOv) {
      const h = mOv[1];
      return {
        kind: "overseer",
        feedId: `overseer:${h}`,
        title: `Overseer Activity — ${harnessLabel(h)} Overseer`,
      };
    }
    const svcMeta = serviceDisplayMeta(raw);
    return {
      kind: "daemon",
      feedId: "",
      title: `Service Activity — ${svcMeta.label}`,
    };
  }

  function parseDaemonLogLineToEvent(daemonName, rawLine) {
    const line = String(rawLine || "").trim();
    if (!line) return null;
    let sev = "info";
    let ts = "";
    let body = line;

    const mLeadTs = line.match(/^\[(\d{4}-\d{2}-\d{2}T[^\]]+)\]\s*(?:\[[^\]]+\]\s*)?(.*)$/);
    if (mLeadTs) {
      ts = fmtTimeShort(mLeadTs[1]);
      body = mLeadTs[2].trim();
    }
    const mHyg = body.match(/^\[hygiene\]\s*(\d{4}-\d{2}-\d{2}T[^|\s]+)\s*\|\s*(.+)$/i);
    if (mHyg) {
      ts = fmtTimeShort(mHyg[1]);
      const kv = {};
      mHyg[2].split(/\s+/).forEach((tok) => {
        const eq = tok.indexOf("=");
        if (eq > 0) kv[tok.slice(0, eq)] = tok.slice(eq + 1);
      });
      const parts = [];
      if (kv.reaped_locks !== undefined) parts.push(`reaped ${kv.reaped_locks} locks`);
      if (kv.expired_cd !== undefined) parts.push(`${kv.expired_cd} expired cooldowns`);
      if (kv.soundness_alerts !== undefined) parts.push(`${kv.soundness_alerts} soundness alerts`);
      if (kv.orphans_flagged !== undefined) parts.push(`${kv.orphans_flagged} orphans`);
      body = parts.length ? parts.join(" · ") : mHyg[2].trim();
      const alertN = Number(kv.soundness_alerts || 0) + Number(kv.orphans_flagged || 0);
      sev = alertN > 0 ? "warn" : "ok";
    } else {
      const mRef = body.match(/^\[refresh\]\s*([\d.]+s)\s*\|\s*tree=\{[^}]*'total':\s*(\d+)[^}]*\}\s*\|\s*root=\{[^}]*'total':\s*(\d+)[^}]*\}/i);
      if (mRef) {
        body = `Queue refresh (${mRef[1]}) · ${fmtNumber(Number(mRef[2]))} tree · ${fmtNumber(Number(mRef[3]))} roots`;
        sev = "ok";
      } else {
        const mUp = body.match(/^(ACCEPTED|FLUSHING|SUBMITTING|SEND\s+rc=(\d+))\b\s*(.*)$/i);
        if (mUp) {
          const verb = mUp[1].toUpperCase();
          if (verb.startsWith("ACCEPTED")) sev = "ok";
          else if (verb.startsWith("SEND")) sev = mUp[2] === "0" ? "ok" : "err";
          else sev = "info";
          body = `${verb} ${mUp[3]}`.trim();
        } else if (/^\[warn\]|\bwarn(?:ing)?\b|\b429\b/i.test(body)) {
          sev = "warn";
        } else if (/^\[err(?:or)?\]|\bERROR\b|\bFAILED\b|\bException\b|\brc=[1-9]/i.test(body)) {
          sev = "err";
        } else if (/^\[(?:submitter|refresher|hygiene)\]\s*/i.test(body)) {
          body = body.replace(/^\[(?:submitter|refresher|hygiene)\]\s*/i, "");
        }
      }
    }
    return { ts, sev, summary: body };
  }

  function renderDaemonEventsHtml(daemonName, lines) {
    const events = (Array.isArray(lines) ? lines : [])
      .map((ln) => parseDaemonLogLineToEvent(daemonName, ln))
      .filter(Boolean);
    if (!events.length) {
      return `<div class="tx-empty">No events recorded yet.</div>`;
    }
    return events
      .map((ev) => {
        const tsHtml = ev.ts ? `<span class="feed-mini-ts mono">${esc(ev.ts)}</span>` : "";
        return `<div class="feed-mini-item sev-${esc(ev.sev)}">${tsHtml}${esc(ev.summary)}</div>`;
      })
      .join("");
  }

  function renderFeedEventsListHtml(feedId) {
    const feeds = (state.overview && state.overview.feeds) || {};
    const allItems = [
      ...(Array.isArray(feeds.solvers) ? feeds.solvers : []),
      ...(Array.isArray(feeds.overseers) ? feeds.overseers : []),
    ];
    const item = allItems.find((it) => it && String(it.id || "") === feedId);
    const events = item && Array.isArray(item.events) ? item.events : [];
    if (!events.length) {
      return `<div class="tx-empty">No events recorded yet.</div>`;
    }
    return events
      .map((ev) => {
        const sev = String(ev.severity || "info");
        const ts = ev.ts ? `<span class="feed-mini-ts mono">${esc(fmtTimeShort(ev.ts))}</span>` : "";
        return `<div class="feed-mini-item sev-${esc(sev)}">${ts}${esc(ev.summary || ev.kind || "")}</div>`;
      })
      .join("");
  }

  function syncLogModalModeUi() {
    const modeWrap = $("modal-log-modes");
    if (!modeWrap) return;
    const hasSession = Boolean(state.currentLogFeedId);
    modeWrap.querySelectorAll("[data-log-mode]").forEach((btn) => {
      const m = btn.getAttribute("data-log-mode");
      if (m === "session") {
        btn.classList.toggle("hidden", !hasSession);
      }
      btn.classList.toggle("active", m === state.currentLogMode);
    });
  }

  async function openLogModal(daemonName, opts = {}) {
    state.currentLogDaemon = daemonName;
    const target = resolveLogModalTarget(daemonName);
    state.currentLogFeedId = target.feedId;
    const reqMode = String((opts && opts.mode) || "").toLowerCase();
    if (reqMode === "raw" || reqMode === "events" || (reqMode === "session" && target.feedId)) {
      state.currentLogMode = reqMode;
    } else {
      state.currentLogMode = target.feedId ? "session" : "events";
    }
    setText("modal-log-title", target.title);
    setText("modal-log-path", "");
    syncLogModalModeUi();
    const structEl = $("modal-log-structured");
    const rawEl = $("modal-log-content");
    if (state.currentLogMode === "raw") {
      if (structEl) structEl.classList.add("hidden");
      if (rawEl) {
        rawEl.classList.remove("hidden");
        rawEl.textContent = "Loading...";
      }
    } else {
      if (rawEl) rawEl.classList.add("hidden");
      if (structEl) {
        structEl.classList.remove("hidden");
        structEl.innerHTML = `<div class="tx-empty">Loading…</div>`;
      }
    }
    openModal("modal-log", $("btn-log-refresh"));
    await refreshLogModal();
  }

  async function refreshLogModal() {
    const daemonName = state.currentLogDaemon;
    if (!daemonName) return;
    const feedId = state.currentLogFeedId;
    const mode = state.currentLogMode === "session" && !feedId ? "events" : state.currentLogMode;
    state.currentLogMode = mode;
    syncLogModalModeUi();
    const structEl = $("modal-log-structured");
    const rawEl = $("modal-log-content");
    if (mode === "raw") {
      if (structEl) structEl.classList.add("hidden");
      if (rawEl) {
        rawEl.classList.remove("hidden");
        rawEl.textContent = "Loading...";
      }
    } else {
      if (rawEl) rawEl.classList.add("hidden");
      if (structEl) {
        structEl.classList.remove("hidden");
        structEl.innerHTML = `<div class="tx-empty">Loading…</div>`;
      }
    }
    const reqSeq = ++state.logReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      if (mode === "session" && feedId) {
        const { data } = await api(
          "GET",
          `/api/feeds/transcript?id=${encodeURIComponent(feedId)}&tail_kb=128&max_entries=100`
        );
        if (
          reqSeq !== state.logReqSeq ||
          wsEpoch !== state.workspaceEpoch ||
          daemonName !== state.currentLogDaemon ||
          state.currentLogMode !== "session"
        ) {
          return;
        }
        setText("modal-log-path", data.file_name || data.source_label || "");
        if (structEl) {
          const prevScrolls = captureTxPreScrolls(structEl);
          structEl.innerHTML = buildTxInnerHtml(feedId, { data, loading: false, error: "" });
          restoreTxPreScrolls(structEl, prevScrolls);
          structEl.scrollTop = structEl.scrollHeight;
        }
        return;
      }

      if (mode === "events" && feedId) {
        if (authToken && !state.sessionExpired && !state.serverStopped) {
          await refreshOverview({ silent: true, force: true });
          if (
            reqSeq !== state.logReqSeq ||
            wsEpoch !== state.workspaceEpoch ||
            daemonName !== state.currentLogDaemon ||
            state.currentLogMode !== "events"
          ) {
            return;
          }
        }
        if (structEl) {
          structEl.innerHTML = renderFeedEventsListHtml(feedId);
          structEl.scrollTop = 0;
        }
        setText("modal-log-path", `${feedId} · last 20 structured events`);
        return;
      }

      const { data } = await api(
        "GET",
        `/api/daemons/log?name=${encodeURIComponent(daemonName)}&lines=150`
      );
      if (
        reqSeq !== state.logReqSeq ||
        wsEpoch !== state.workspaceEpoch ||
        daemonName !== state.currentLogDaemon ||
        state.currentLogMode !== mode
      ) {
        return;
      }
      setText("modal-log-path", data.log_path || "");
      if (mode === "events") {
        if (structEl) {
          structEl.innerHTML = renderDaemonEventsHtml(daemonName, data.lines || []);
          structEl.scrollTop = structEl.scrollHeight;
        }
      } else {
        if (rawEl) {
          rawEl.textContent =
            data.lines && data.lines.length
              ? data.lines.join("\n")
              : "(Log file is empty or service has not been started yet.)";
          rawEl.scrollTop = rawEl.scrollHeight;
        }
      }
    } catch (err) {
      if (
        reqSeq !== state.logReqSeq ||
        wsEpoch !== state.workspaceEpoch ||
        daemonName !== state.currentLogDaemon ||
        state.currentLogMode !== mode
      ) {
        return;
      }
      if (mode === "raw") {
        if (rawEl) rawEl.textContent = `Error reading log: ${err.message}`;
      } else if (structEl) {
        structEl.innerHTML = `<div class="tx-empty">Error loading activity: ${esc(err.message)}</div>`;
      }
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
    const regenBtn = $("btn-prompts-regenerate");
    if (regenerate && regenBtn) {
      if (regenBtn.disabled) return;
      regenBtn.disabled = true;
      regenBtn.textContent = "Regenerating...";
    }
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
    } finally {
      if (regenerate && regenBtn) {
        regenBtn.disabled = false;
        regenBtn.textContent = "Regenerate";
      }
    }
  }

  function resolveWorkspaceRootPath() {
    return String(
      (state.prompts && state.prompts.workspace_root) ||
        state.workspaceRoot ||
        (state.overview && state.overview.workspace_root) ||
        ""
    ).trim();
  }

  function formatListJoin(items, conj = "and") {
    const clean = (Array.isArray(items) ? items : []).filter(Boolean);
    if (clean.length === 0) return "";
    if (clean.length === 1) return clean[0];
    if (clean.length === 2) return `${clean[0]} ${conj} ${clean[1]}`;
    return `${clean.slice(0, -1).join(", ")}, ${conj} ${clean[clean.length - 1]}`;
  }

  function computePoolLaunchSummary() {
    const pools =
      (state.overview && Array.isArray(state.overview.pools) && state.overview.pools) ||
      (state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
        ? state.settings.config.pools
        : []);
    const harnessesById = new Map();
    (Array.isArray(state.harnesses) ? state.harnesses : []).forEach((h) => {
      if (h && h.id) harnessesById.set(String(h.id).toLowerCase(), h);
    });

    const autoLaunchPools = [];
    const manualPools = [];
    const autoLaunchPoolNames = new Set();
    const cliLabels = [];
    const seenCli = new Set();
    const manualLabels = [];
    const seenManual = new Set();
    const runningWorkers = new Set();

    pools.forEach((p) => {
      if (!p || typeof p !== "object") return;
      const pName = String(p.name || "default").trim().toLowerCase();
      const h = String(p.harness || "generic-mcp").trim().toLowerCase();
      const hRec = harnessesById.get(h);
      const isAuto =
        CLI_DISPATCH_HARNESSES.has(h) &&
        (typeof p.binary_available === "boolean"
          ? p.binary_available
          : hRec
            ? Boolean(hRec.cli_binary)
            : true);

      const rtWorkers = Array.isArray(p.runtime_workers)
        ? p.runtime_workers
        : Array.isArray(p.workers)
          ? p.workers
          : [];
      rtWorkers.forEach((w) => {
        if (w && w.running && w.worker) runningWorkers.add(String(w.worker));
      });

      if (isAuto) {
        autoLaunchPools.push(p);
        autoLaunchPoolNames.add(pName);
        if (!seenCli.has(h)) {
          seenCli.add(h);
          cliLabels.push(harnessLabel(h));
        }
      } else {
        manualPools.push(p);
        if (!seenManual.has(h)) {
          seenManual.add(h);
          manualLabels.push(harnessLabel(h));
        }
      }
    });

    const autoLaunchTotal = autoLaunchPools.reduce((sum, p) => sum + countPoolWorkers(p), 0);
    const autoLaunchRunning = autoLaunchPools.reduce(
      (sum, p) => sum + Number(p.running_count || 0),
      0
    );
    const allAutoRunning = autoLaunchTotal > 0 && autoLaunchRunning >= autoLaunchTotal;
    const installedCliNames = (Array.isArray(state.harnesses) ? state.harnesses : [])
      .filter((h) => h && CLI_DISPATCH_HARNESSES.has(String(h.id || "").toLowerCase()) && h.cli_binary)
      .map((h) => harnessLabel(h.id));
    const isPaused = resolvePauseState(state.overview).isPaused;
    const anyDaemonRunning = getAnyDaemonRunning(state.overview);
    const isInit = Boolean((state.overview && state.overview.initialized) || state.wizardProvisionDone);
    const busy = autoLaunchPools.some((p) => state.poolActionInFlight.has(String(p.name || "default")));

    return {
      pools,
      autoLaunchPools,
      manualPools,
      autoLaunchPoolNames,
      autoLaunchTotal,
      autoLaunchRunning,
      allAutoRunning,
      cliLabels,
      manualLabels,
      installedCliNames,
      runningWorkers,
      isPaused,
      anyDaemonRunning,
      isInit,
      busy,
    };
  }

  function formatWorkerRangeLabel(workers) {
    const ids = (Array.isArray(workers) ? workers : [])
      .map((w) => String(w || "").trim().toUpperCase())
      .filter(Boolean);
    if (!ids.length) return "";
    if (ids.length <= 4) return ids.join(", ");
    return `${ids[0]}–${ids[ids.length - 1]} (${ids.length})`;
  }

  function renderPromptsRuntimeState() {
    if (!state.prompts) return;
    const liveEl = $("prompts-live-content");
    if (!liveEl || liveEl.classList.contains("hidden")) return;

    const summary = computePoolLaunchSummary();
    const solvers = Array.isArray(state.prompts.solvers) ? state.prompts.solvers : [];
    const harnessOverseers = normalizeHarnessOverseers(state.prompts.overseer_by_harness);
    const wsPath = resolveWorkspaceRootPath();
    const aiLabel = resolveStep5HarnessLabel();

    setText("prompts-workspace-path", wsPath || "(workspace folder)");
    const copyWsBtn = $("btn-prompts-copy-ws");
    if (copyWsBtn) copyWsBtn.disabled = !wsPath;

    const hasAuto = summary.autoLaunchPools.length > 0;
    const isManualSolver = (s) => {
      const pName = String(s.pool || lookupSolverMeta(s.worker).pool || "default").toLowerCase();
      if (summary.pools.length > 0) return !summary.autoLaunchPoolNames.has(pName);
      const hName = String(s.harness || lookupSolverMeta(s.worker).harness || "generic-mcp").toLowerCase();
      return !CLI_DISPATCH_HARNESSES.has(hName);
    };
    const manualSolvers = solvers.filter(isManualSolver);
    const cliSolvers = solvers.filter((s) => !isManualSolver(s));
    const hasManual = summary.pools.length === 0 ? (!hasAuto && solvers.length > 0) : manualSolvers.length > 0;
    const allAuto = hasAuto && !hasManual && solvers.length > 0;
    const ovCounts = getCliOverseerCounts(state.overview);
    const cliOvRunning = ovCounts.expected > 0 && ovCounts.running >= ovCounts.expected;
    const perHarnessEnabled = !(
      state.settings &&
      state.settings.config &&
      state.settings.config.overseer &&
      state.settings.config.overseer.per_harness === false
    );
    const usePerHarnessOverseers = harnessOverseers.length > 1 && perHarnessEnabled;
    const fleetActionPhrase = summary.allAutoRunning
      ? "already running (use Stop Fleet in the top bar to stop)"
      : summary.autoLaunchRunning > 0
        ? "when you click Start Missing in the top bar"
        : "when you click Start Fleet in the top bar";
    const fleetActionBtnLabel = summary.allAutoRunning
      ? "Stop Fleet"
      : summary.autoLaunchRunning > 0
        ? "Start Missing"
        : "Start Fleet";

    toggleHidden("prompts-all-auto-banner", !allAuto);
    if (allAuto) {
      const poolSummary = summary.autoLaunchPools
        .map((p) => {
          const pn = p.name || "default";
          const hl = harnessLabel(p.harness);
          const tot = Array.isArray(p.worker_names) ? p.worker_names.length : Number(p.configured_workers || p.workers || 0);
          const run = Number(p.running_count || 0);
          return `${pn} (${hl}: ${run}/${tot})`;
        })
        .join(" · ");
      setText("prompts-all-auto-title", "All configured pools launch automatically — no manual prompts needed.");
      setText(
        "prompts-all-auto-desc",
        poolSummary
          ? `Active CLI pools: ${poolSummary}. Start or monitor them from Overview — prompts below are optional read-only templates.`
          : "Start or monitor your solvers and Active Overseers from Overview — prompts below are optional read-only templates."
      );
      const aaStartBtn = $("btn-prompts-all-auto-start");
      if (aaStartBtn) {
        const showStart = summary.isInit && !summary.allAutoRunning && !summary.isPaused;
        toggleHidden("btn-prompts-all-auto-start", !showStart);
        aaStartBtn.disabled = summary.busy || !showStart;
        aaStartBtn.textContent = summary.autoLaunchRunning > 0 ? "Start Missing Solvers" : "Start Fleet Solvers";
      }
    }

    const manualApps = Array.from(
      new Set(manualSolvers.map((s) => harnessLabel(s.harness || lookupSolverMeta(s.worker).harness)))
    );
    const manualRangeTxt = formatWorkerRangeLabel(manualSolvers.map((s) => s.worker));
    const manualAppTxt = manualApps.join(", ") || aiLabel;

    if (allAuto) {
      setText("prompts-guide-folder-title", "Workspace Folder");
      setText(
        "prompts-guide-folder-desc",
        `Your ${aiLabel} solvers and Active Overseer run automatically from this folder ${fleetActionPhrase}. No manual chat tabs are required.`
      );
      toggleHidden("prompts-launch-steps", true);
    } else if (hasAuto && hasManual) {
      setText("prompts-guide-folder-title", `1. Open this single workspace folder in ${manualAppTxt}`);
      setText(
        "prompts-guide-folder-desc",
        "Only your manual MCP pool(s) below need chat tabs inside this folder. CLI pools launch automatically in the background."
      );
      toggleHidden("prompts-launch-steps", false);
      setText(
        "prompts-guide-overseer-title",
        usePerHarnessOverseers ? "2. Manual Overseer (1 chat per manual AI app)" : "2. Active Overseer"
      );
    } else {
      setText("prompts-guide-folder-title", `1. Open this single workspace folder in ${manualAppTxt}`);
      setText(
        "prompts-guide-folder-desc",
        "Both your Active Overseer and all Solvers use this same folder — do not open separate projects. MCP (Model Context Protocol, connecting your AI app directly to the fleet) is wired here and each solver is isolated inside workers/solver-<id>/ automatically."
      );
      toggleHidden("prompts-launch-steps", false);
      setText(
        "prompts-guide-overseer-title",
        usePerHarnessOverseers ? "2. Active Overseer (1 chat per AI app)" : "2. Active Overseer"
      );
    }

    // Hide the combined reference overseer card whenever per-app overseers are active or all pools are auto CLI
    const hideCombinedOv = allAuto || usePerHarnessOverseers;
    toggleHidden("prompt-overseer-card", hideCombinedOv);
    const ovBadge = $("prompts-overseer-badge");
    const copyOvBtn = $("btn-copy-overseer");
    if (!hideCombinedOv) {
      if (ovBadge) {
        if (allAuto) {
          ovBadge.textContent = cliOvRunning ? "Auto-Launched · Running" : "Auto-Launched";
          ovBadge.className = cliOvRunning ? "badge badge-ok" : "badge badge-muted";
        } else {
          ovBadge.textContent = "Start First";
          ovBadge.className = "badge badge-accent";
        }
      }
      if (copyOvBtn) copyOvBtn.className = allAuto ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm";
    }

    if (allAuto) {
      setText(
        "prompts-card-subtitle",
        `All configured ${aiLabel} pools and Active Overseers launch automatically with ${fleetActionBtnLabel} in the top bar.`
      );
    } else if (hasAuto && hasManual) {
      setText(
        "prompts-card-subtitle",
        `Action needed only for ${manualAppTxt} (${manualRangeTxt}). CLI pools (${cliSolvers.length} solver${cliSolvers.length === 1 ? "" : "s"}) launch automatically and are collapsed below.`
      );
    } else {
      setText(
        "prompts-card-subtitle",
        `Open the same workspace folder in ${manualAppTxt} for your Active Overseer and each Solver session.`
      );
    }

    if (allAuto) {
      setText(
        "prompts-guide-overseer-text",
        `Your Active Overseer launches automatically alongside your solvers ${fleetActionPhrase}.`
      );
      setText(
        "prompts-overseer-desc",
        "Auto-loaded by your Active Overseer on a recurring audit cycle. Copy below only if you prefer running it manually in an interactive AI chat."
      );
    } else if (usePerHarnessOverseers && hasManual) {
      setText(
        "prompts-guide-overseer-text",
        `Open 1 Overseer chat inside this folder for ${manualAppTxt} and paste its overseer-<app>.md card below (run on a 15–20 min check-in if supported).`
      );
    } else {
      setText(
        "prompts-guide-overseer-text",
        `Open 1 chat in ${manualAppTxt} inside that folder, paste overseer.md below, and run it on a 15–20 min check-in using your AI app's scheduler if it supports one so it audits finished proofs and stops stuck loops.`
      );
      setText(
        "prompts-overseer-desc",
        `Open 1 chat in ${manualAppTxt} inside the workspace folder above and paste this prompt first — it audits .lean files on disk, stops stuck loops & online races, and compounds fleet speed.`
      );
    }

    if (hasManual) {
      const rangeClause = manualRangeTxt ? ` (${manualRangeTxt})` : "";
      setText(
        "prompts-guide-solvers-text",
        `Open 1 separate chat tab per solver for ${manualAppTxt}${rangeClause} inside this same folder and paste its matching card below.`
      );
    }

    toggleHidden("prompts-auto-launch-bar", !hasAuto || allAuto);
    if (hasAuto && !allAuto) {
      const stBadge = $("prompts-auto-status");
      if (stBadge) {
        if (summary.allAutoRunning) {
          stBadge.textContent = `${summary.autoLaunchRunning}/${summary.autoLaunchTotal} running`;
          stBadge.className = "badge badge-ok";
        } else if (summary.autoLaunchRunning > 0) {
          stBadge.textContent = `${summary.autoLaunchRunning}/${summary.autoLaunchTotal} running`;
          stBadge.className = "badge badge-warn";
        } else if (summary.isPaused) {
          stBadge.textContent = "Fleet paused";
          stBadge.className = "badge badge-warn";
        } else {
          stBadge.textContent = `Ready (${summary.autoLaunchTotal} solver${summary.autoLaunchTotal === 1 ? "" : "s"})`;
          stBadge.className = "badge badge-accent";
        }
      }

      const poolNamesStr = summary.autoLaunchPools.map((p) => p.name || "default").join(", ");
      let desc = `Configured CLI pool(s) (${poolNamesStr}) — launch automatically in the background inside isolated workers/solver-<id>/ folders (no manual chat tabs needed).`;
      if (!summary.anyDaemonRunning && !summary.allAutoRunning) {
        desc += " Clicking Start also starts Background Services automatically.";
      }
      setText("prompts-auto-desc", desc);

      const startBtn = $("btn-prompts-start-solvers");
      if (startBtn) {
        startBtn.className = summary.allAutoRunning ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm";
        startBtn.textContent = summary.allAutoRunning
          ? "Running ✓"
          : summary.autoLaunchRunning > 0
            ? "Start Remaining Solvers"
            : summary.autoLaunchTotal === 1
              ? "Start Solver"
              : `Start ${summary.autoLaunchTotal} Solvers`;
        startBtn.disabled = !summary.isInit || summary.allAutoRunning || summary.busy;
        startBtn.title = "";
      }

      const stopBtn = $("btn-prompts-stop-solvers");
      if (stopBtn) {
        stopBtn.className = "btn btn-danger btn-sm";
        toggleHidden("btn-prompts-stop-solvers", summary.autoLaunchRunning <= 0);
        stopBtn.disabled = summary.busy;
      }
    }

    toggleHidden("prompts-solvers-header", allAuto);
    toggleHidden("prompts-solver-grid", allAuto);
    if (hasManual) {
      setText(
        "prompts-solvers-heading",
        hasAuto
          ? `Manual Solver Prompts — Action Required (${manualSolvers.length})`
          : `Solver Prompts (${manualSolvers.length} configured)`
      );
      setText(
        "prompts-solvers-subtext",
        hasAuto
          ? `Open 1 separate chat tab per ${manualAppTxt} solver inside the workspace folder above. CLI solvers are collapsed below.`
          : "Open 1 separate chat tab per solver inside the same workspace folder above — worker ID is already filled in."
      );
    }

    solvers.forEach((s) => {
      const wid = String(s.worker || "");
      const badgeEl = document.querySelector(`[data-worker-mode="${typeof CSS !== "undefined" && CSS.escape ? CSS.escape(wid) : wid}"]`);
      if (!badgeEl) return;
      const pName = String(s.pool || lookupSolverMeta(wid).pool || "default").toLowerCase();
      if (summary.runningWorkers.has(wid)) {
        badgeEl.textContent = "Running via CLI";
        badgeEl.className = "badge badge-ok";
      } else if (summary.autoLaunchPoolNames.has(pName)) {
        badgeEl.textContent = "Auto-launch available";
        badgeEl.className = "badge badge-muted";
      } else {
        badgeEl.textContent = "Manual chat tab";
        badgeEl.className = "badge badge-accent";
      }
    });
  }

  function renderHarnessOverseerCardHtml(h, opts = {}) {
    const emptyMsg = opts.emptyMsg || "(Complete Setup Step 4 to generate workspace prompts.)";
    const openHarnessPreviews = opts.openHarnessPreviews || new Set();
    const copyHoCls = opts.copyHoCls || "btn btn-secondary btn-xs";
    const hid = String(h.harness || "generic-mcp");
    const fname = h.name || `overseer-${hid}.md`;
    const hWorkers = Array.isArray(h.workers) && h.workers.length
      ? `workers: ${h.workers.join(", ")}`
      : h.exists
        ? "Ready to paste"
        : "Pending generation";
    const isOpen = openHarnessPreviews.has(hid);
    return `<div class="prompt-card" data-overseer-harness="${esc(hid)}">
      <div class="prompt-card-head">
        <div>
          <div class="btn-row">
            <strong class="mono">${esc(fname)}</strong>
            <span class="badge badge-accent">${esc(harnessLabel(hid))}</span>
          </div>
          <div class="small muted mono mt-8">${esc(hWorkers)}</div>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-xs js-preview-overseer-harness" data-harness="${esc(hid)}">${isOpen ? "Hide" : "Preview"}</button>
          <button type="button" class="${copyHoCls} js-copy-overseer-harness" data-harness="${esc(hid)}">Copy Prompt</button>
        </div>
      </div>
      <pre class="code-box mono${isOpen ? "" : " hidden"} mt-8" id="overseer-harness-preview-${esc(hid)}">${esc(h.content || emptyMsg)}</pre>
    </div>`;
  }

  function renderSolverCardHtml(s, opts = {}) {
    const emptyMsg = opts.emptyMsg || "(Complete Setup Step 4 to generate workspace prompts.)";
    const openSolverPreviews = opts.openSolverPreviews || new Set();
    const isSinglePool = Boolean(opts.isSinglePool);
    const copyCls = opts.primaryCopy ? "btn btn-primary btn-xs" : "btn btn-secondary btn-xs";
    const wid = String(s.worker || "");
    const fallbackMeta = lookupSolverMeta(wid);
    const poolName = s.pool || fallbackMeta.pool;
    const harness = s.harness || fallbackMeta.harness;
    const model = s.model || fallbackMeta.model;
    const isOpen = openSolverPreviews.has(wid);
    const showPoolMeta = !(isSinglePool && String(poolName || "").toLowerCase() === "default");
    const metaParts = [harnessLabel(harness), "Overseer-managed"];
    if (showPoolMeta) metaParts.push(`pool: ${poolName}`);
    if (model && model !== "default") metaParts.push(model);
    return `<div class="prompt-card" data-worker-card="${esc(wid)}">
      <div class="prompt-card-head">
        <div>
          <div class="prompt-title-row">
            <strong>Solver ${esc(wid.toUpperCase())}</strong>
            <span class="badge badge-muted" data-worker-mode="${esc(wid)}"></span>
          </div>
          <div class="small muted mono">solver-${esc(wid)}.md &middot; workers/solver-${esc(wid)}/</div>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-xs js-preview-solver" data-worker="${esc(wid)}">${isOpen ? "Hide" : "Preview"}</button>
          <button type="button" class="${copyCls} js-copy-solver" data-worker="${esc(wid)}">Copy Prompt</button>
        </div>
      </div>
      <div class="small muted mt-8">${metaParts.map((m) => esc(m)).join(" &middot; ")}</div>
      <pre class="code-box mono${isOpen ? "" : " hidden"} mt-8" id="solver-preview-${esc(wid)}">${esc(s.content || emptyMsg)}</pre>
    </div>`;
  }

  function renderPrompts(data) {
    const hasPrompts = Boolean(
      (data && data.overseer && data.overseer.exists) ||
        (data && Array.isArray(data.solvers) && data.solvers.some((s) => s && s.exists))
    );
    const isInit = Boolean(
      hasPrompts || state.wizardProvisionDone || (state.overview && state.overview.initialized)
    );
    toggleHidden("prompts-uninit-card", isInit);
    toggleHidden("prompts-live-content", !isInit);
    if (!isInit) return;

    const emptyMsg = "(Complete Setup Step 4 to generate workspace prompts.)";
    const solvers = Array.isArray(data.solvers) ? data.solvers : [];
    const paceName = (SPEED_FLAVORS[data.aggressiveness] && SPEED_FLAVORS[data.aggressiveness].title) || data.aggressiveness || "Balanced";
    setText(
      "prompts-dir-path",
      `Prompt files: ${data.out_dir || ""} · ${paceName} · ${solvers.length} solver${solvers.length === 1 ? "" : "s"}`
    );
    setText("overseer-prompt-preview", (data.overseer && data.overseer.content) || emptyMsg);
    const ovPreview = $("overseer-prompt-preview");
    const ovHidden = !ovPreview || ovPreview.classList.contains("hidden");
    setText("btn-toggle-overseer-preview", ovHidden ? "Preview" : "Hide");

    // Preserve any currently expanded previews across re-renders
    const openHarnessPreviews = new Set();
    document.querySelectorAll('[id^="overseer-harness-preview-"]').forEach((el) => {
      if (!el.classList.contains("hidden")) {
        openHarnessPreviews.add(el.id.slice("overseer-harness-preview-".length));
      }
    });
    const openSolverPreviews = new Set();
    document.querySelectorAll('[id^="solver-preview-"]').forEach((el) => {
      if (!el.classList.contains("hidden")) {
        openSolverPreviews.add(el.id.slice("solver-preview-".length));
      }
    });

    const harnessOverseers = normalizeHarnessOverseers(data.overseer_by_harness);
    const summary = computePoolLaunchSummary();
    const isManualSolver = (s) => {
      const pName = String(s.pool || lookupSolverMeta(s.worker).pool || "default").toLowerCase();
      if (summary.pools.length > 0) return !summary.autoLaunchPoolNames.has(pName);
      const hName = String(s.harness || lookupSolverMeta(s.worker).harness || "generic-mcp").toLowerCase();
      return !CLI_DISPATCH_HARNESSES.has(hName);
    };
    const manualSolvers = solvers.filter(isManualSolver);
    const cliSolvers = solvers.filter((s) => !isManualSolver(s));
    const hasManual = summary.pools.length === 0 ? (summary.autoLaunchPools.length === 0 && solvers.length > 0) : manualSolvers.length > 0;
    const isAllAuto = summary.autoLaunchPools.length > 0 && !hasManual && solvers.length > 0;
    const isSinglePool =
      (summary.pools.length || (state.overview && Array.isArray(state.overview.pools) ? state.overview.pools.length : 1)) <= 1;
    const perHarnessEnabled = !(
      state.settings &&
      state.settings.config &&
      state.settings.config.overseer &&
      state.settings.config.overseer.per_harness === false
    );
    const usePerHarnessOverseers = harnessOverseers.length > 1 && perHarnessEnabled;
    const manualHarnessSet = new Set(
      manualSolvers.map((s) => String(s.harness || lookupSolverMeta(s.worker).harness || "generic-mcp").toLowerCase())
    );
    const manualOverseers = harnessOverseers.filter((h) =>
      manualHarnessSet.has(String(h.harness || "").toLowerCase())
    );
    const cliOverseers = harnessOverseers.filter(
      (h) => !manualHarnessSet.has(String(h.harness || "").toLowerCase())
    );

    const hoWrap = ensureHarnessOverseerContainer();
    if (hoWrap) {
      if (!usePerHarnessOverseers || isAllAuto || !manualOverseers.length) {
        hoWrap.innerHTML = "";
        hoWrap.classList.add("hidden");
      } else {
        hoWrap.classList.remove("hidden");
        hoWrap.innerHTML = `<div class="subhead-row">
            <span class="metric-label">Manual Overseer Prompt${manualOverseers.length === 1 ? "" : "s"} (${esc(manualOverseers.length)})</span>
            <span class="small muted">Action required — open 1 Overseer chat per manual AI app listed here.</span>
          </div>
          <div class="prompt-grid">
            ${manualOverseers
              .map((h) =>
                renderHarnessOverseerCardHtml(h, {
                  emptyMsg,
                  openHarnessPreviews,
                  copyHoCls: "btn btn-primary btn-xs",
                })
              )
              .join("")}
          </div>`;
      }
    }

    const grid = $("prompts-solver-grid");
    if (grid) {
      if (isAllAuto) {
        grid.innerHTML = "";
      } else if (!solvers.length) {
        grid.innerHTML = `<div class="muted">No solver prompts generated yet.</div>`;
      } else {
        grid.innerHTML = manualSolvers
          .map((s) =>
            renderSolverCardHtml(s, {
              emptyMsg,
              openSolverPreviews,
              isSinglePool,
              primaryCopy: true,
            })
          )
          .join("");
      }
    }

    const cliDet = $("prompts-cli-reference-details");
    const cliOvGrid = $("prompts-cli-overseer-grid");
    const cliSolverGrid = $("prompts-cli-solver-grid");
    const cliOvList = isAllAuto ? harnessOverseers : cliOverseers;
    const hasCliRef = cliSolvers.length > 0 || (isAllAuto && cliOvList.length > 0);
    if (cliDet) {
      toggleHidden("prompts-cli-reference-details", !hasCliRef);
      if (hasCliRef) {
        const ovCountLabel = cliOvList.length
          ? `, ${cliOvList.length} overseer${cliOvList.length === 1 ? "" : "s"}`
          : "";
        const sumTxt = isAllAuto
          ? `Inspect prompt templates (optional — ${cliSolvers.length} CLI solver${cliSolvers.length === 1 ? "" : "s"}${ovCountLabel})`
          : `Automatic CLI Pools — no manual copy-paste needed (${cliSolvers.length} solver${cliSolvers.length === 1 ? "" : "s"}${ovCountLabel})`;
        setText("prompts-cli-reference-summary", sumTxt);
      }
    }
    if (cliOvGrid) {
      if (hasCliRef && cliOvList.length > 0) {
        cliOvGrid.innerHTML = `<div class="subhead-row">
            <span class="metric-label">Auto-Launched Overseer Templates (${esc(cliOvList.length)})</span>
            <span class="small muted">Reference only — these run automatically in the background.</span>
          </div>
          <div class="prompt-grid">
            ${cliOvList
              .map((h) =>
                renderHarnessOverseerCardHtml(h, {
                  emptyMsg,
                  openHarnessPreviews,
                  copyHoCls: "btn btn-secondary btn-xs",
                })
              )
              .join("")}
          </div>`;
      } else {
        cliOvGrid.innerHTML = "";
      }
    }
    if (cliSolverGrid) {
      cliSolverGrid.innerHTML = hasCliRef
        ? cliSolvers
            .map((s) =>
              renderSolverCardHtml(s, {
                emptyMsg,
                openSolverPreviews,
                isSinglePool,
                primaryCopy: false,
              })
            )
            .join("")
        : "";
    }

    renderPromptsRuntimeState();
  }

  function expandParentDetails(el) {
    if (!el || typeof el.closest !== "function") return;
    const det = el.closest("details");
    if (det) det.open = true;
  }

  async function jumpToOverseerPrompt(harness) {
    switchTab("prompts");
    if (!state.prompts) {
      if (lastTabPromptsPromise) {
        await lastTabPromptsPromise;
      } else {
        await loadPrompts(false);
      }
    }
    const hid = String(harness || "").trim();
    if (hid) {
      const pre = $(`overseer-harness-preview-${hid}`);
      if (pre) {
        expandParentDetails(pre);
        pre.classList.remove("hidden");
        const card = typeof pre.closest === "function" ? pre.closest(".prompt-card") : null;
        if (card) {
          const prevBtn = card.querySelector(".js-preview-overseer-harness");
          if (prevBtn) prevBtn.textContent = "Hide";
          try {
            card.scrollIntoView({ behavior: "smooth", block: "center" });
          } catch (_e) {
            card.scrollIntoView();
          }
        }
        return;
      }
    }
    const ovCard = $("prompt-overseer-card");
    if (ovCard && ovCard.classList.contains("hidden")) {
      const firstHarnessPre = document.querySelector('[id^="overseer-harness-preview-"]');
      if (firstHarnessPre) {
        expandParentDetails(firstHarnessPre);
        firstHarnessPre.classList.remove("hidden");
        const card = typeof firstHarnessPre.closest === "function" ? firstHarnessPre.closest(".prompt-card") : null;
        if (card) {
          const prevBtn = card.querySelector(".js-preview-overseer-harness");
          if (prevBtn) prevBtn.textContent = "Hide";
          try {
            card.scrollIntoView({ behavior: "smooth", block: "center" });
          } catch (_e) {
            card.scrollIntoView();
          }
          return;
        }
      }
    }
    const el = ovCard || $("btn-copy-overseer");
    if (el) {
      try {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
      } catch (_e) {
        el.scrollIntoView();
      }
    }
  }

  async function jumpToWorkerPrompt(worker) {
    if (!worker) return;
    switchTab("prompts");
    if (!state.prompts) {
      if (lastTabPromptsPromise) {
        await lastTabPromptsPromise;
      } else {
        await loadPrompts(false);
      }
    }
    const pre = $(`solver-preview-${worker}`);
    if (pre) {
      expandParentDetails(pre);
      pre.classList.remove("hidden");
      const card = typeof pre.closest === "function" ? pre.closest(".prompt-card") : null;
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
    if (!state.prompts) return false;
    if (key === "overseer") {
      if (!state.prompts.overseer || !state.prompts.overseer.content) {
        await loadPrompts(true);
      }
      if (state.prompts && state.prompts.overseer && state.prompts.overseer.content) {
        return await copyText(state.prompts.overseer.content, "Active Overseer prompt");
      }
      toast("Overseer prompt could not be generated yet.", "warn");
      return false;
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
        return await copyText(found.content, `overseer-${hid}.md`);
      }
      toast(`Harness overseer prompt for ${hid} not found.`, "warn");
      return false;
    }
    let found = (state.prompts.solvers || []).find((s) => s.worker === key);
    if (!found || !found.content) {
      await loadPrompts(true);
      found = state.prompts && (state.prompts.solvers || []).find((s) => s.worker === key);
    }
    if (found && found.content) {
      return await copyText(found.content, `solver-${key}.md`);
    }
    toast(`Prompt for solver-${key} not found.`, "warn");
    return false;
  }

  // ---------- Setup Wizard ----------

  const WIZ_NEXT_LABELS = {
    1: "Continue to GitHub →",
    2: "Continue to Pace & AI Apps →",
    3: "Continue to Set Up →",
    4: "Continue to Start Solving →",
    5: "Open Fleet Dashboard →",
  };

  function isHostPrereqCheck(c) {
    return c.category === "toolchain" || c.category === "backend";
  }

  function guiFriendlyWorkspaceText(txt) {
    return String(txt || "").replace(
      /\brun\s+[`'"]?lts-fleet init[`'"]?/gi,
      "complete Step 4 (Set Up Workspace)"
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

  function isWindowsHost() {
    return String(state.platform || "").toLowerCase().startsWith("win");
  }

  function isMacHost() {
    return String(state.platform || "").toLowerCase() === "darwin";
  }

  function generatePairingToken() {
    try {
      const bytes = new Uint8Array(18);
      window.crypto.getRandomValues(bytes);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    } catch {
      return `lts_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`;
    }
  }

  function shellQuotePosix(val) {
    return `'${String(val ?? "").replace(/'/g, "'\\''")}'`;
  }

  function shellQuotePowerShell(val) {
    return `'${String(val ?? "").replace(/'/g, "''")}'`;
  }

  function isRedactedTokenValue(token, hasToken = false) {
    const raw = String(token || "").trim();
    return raw === REDACTED_SENTINEL || (!raw && Boolean(hasToken));
  }

  function buildCompileWorkerPairCommands(token, hasToken = false) {
    const raw = String(token || "").trim();
    const isMasked = isRedactedTokenValue(raw, hasToken);
    const effTok = isMasked ? "<your-saved-token>" : raw || "<shared-token>";
    const qPosix = shellQuotePosix(effTok);
    const qPs = shellQuotePowerShell(effTok);
    const pairCmd = `LTS_WORKER_TOKEN=${qPosix} lts-fleet compile-worker --host 127.0.0.1 --port 8790`;
    const pairPsCmd = `$env:LTS_WORKER_TOKEN=${qPs}; lts-fleet compile-worker --host 127.0.0.1 --port 8790`;
    const sshTunnelCmd = `ssh -L 8790:127.0.0.1:8790 <user>@<remote-host>`;
    const lanCmd = `LTS_WORKER_TOKEN=${qPosix} lts-fleet compile-worker --host 0.0.0.0 --port 8790`;
    const lanPsCmd = `$env:LTS_WORKER_TOKEN=${qPs}; lts-fleet compile-worker --host 0.0.0.0 --port 8790`;
    return {
      isMasked,
      pairCmd,
      pairPsCmd,
      sshTunnelCmd,
      lanCmd,
      lanPsCmd,
    };
  }

  function makeEmptyRemoteNode(transport = "http") {
    const tr = transport === "ssh" ? "ssh" : "http";
    return {
      id: "",
      transport: tr,
      host: "",
      remote_fc_dir: "",
      remote_oma_dir: "",
      identity_file: "",
      remote_python: "",
      ram_gb: "32",
      url: "",
      token: tr === "http" ? generatePairingToken() : "",
      has_token: false,
      token_redacted: false,
      token_revealed: false,
      token_empty_saved: false,
      raw_node: null,
    };
  }

  function ensureWizardRemoteNodes() {
    if (!Array.isArray(state.wizardRemoteNodes) || state.wizardRemoteNodes.length === 0) {
      state.wizardRemoteNodes = [makeEmptyRemoteNode("http")];
    }
    return state.wizardRemoteNodes;
  }

  function deriveRemoteNodeId(rawNode, idx, seenIds) {
    let base = String(rawNode.id || "").trim();
    if (!base) {
      if (rawNode.transport === "http") {
        try {
          const u = new URL(String(rawNode.url || "").trim());
          base = u.hostname || `worker-${idx + 1}`;
        } catch {
          base = `worker-${idx + 1}`;
        }
      } else {
        const hostRaw = String(rawNode.host || "").trim();
        base = hostRaw.includes("@") ? hostRaw.split("@").pop() : hostRaw;
        if (base && base.includes(":")) base = base.split(":")[0];
      }
    }
    base = String(base || "")
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    if (!base || base === "local") base = `machine-${idx + 1}`;
    let cand = base;
    let n = 2;
    while (seenIds.has(cand)) {
      cand = `${base}-${n++}`;
    }
    seenIds.add(cand);
    return cand;
  }

  function renderWizardRemoteNodes(opts = {}) {
    const list = $("wiz-remote-nodes-list");
    if (!list) return;
    const removedIdx = Number.isInteger(opts.removedIdx) ? opts.removedIdx : -1;
    const openDetails = new Set();
    list.querySelectorAll("details[data-rn-detail]").forEach((det) => {
      if (!det.open) return;
      const card = det.closest("[data-rn-card]");
      if (!card) return;
      let idx = Number(card.getAttribute("data-rn-card"));
      if (!Number.isInteger(idx) || idx < 0) return;
      if (removedIdx >= 0) {
        if (idx === removedIdx) return;
        if (idx > removedIdx) idx -= 1;
      }
      openDetails.add(`${idx}:${det.getAttribute("data-rn-detail")}`);
    });
    const nodes = ensureWizardRemoteNodes();
    const canRemove = nodes.length > 1;
    list.innerHTML = nodes
      .map((n, idx) => {
        const isHttp = n.transport !== "ssh";
        const isRedacted = Boolean(n.token_redacted) || isRedactedTokenValue(n.token, n.has_token);
        const label = n.id ? n.id : `Computer ${idx + 1}`;
        const cmds = buildCompileWorkerPairCommands(isRedacted ? REDACTED_SENTINEL : n.token, isRedacted || n.has_token);
        const tokenInputType = n.token_revealed ? "text" : "password";
        const tokenInputValue = isRedacted ? "" : String(n.token || "");
        const tokenLabelSuffix = isRedacted
          ? ' <span class="badge badge-ok">Saved</span>'
          : n.token_empty_saved && !String(n.token || "").trim()
            ? " (empty — using env var)"
            : " (auto-generated)";
        const tokenPlaceholder = isRedacted
          ? "Saved secret ([REDACTED]) — leave blank to keep, or enter $LTS_WORKER_TOKEN / new token"
          : "Use $LTS_WORKER_TOKEN or enter a shared token";
        const hasSshAdv = Boolean(
          n.remote_oma_dir || n.identity_file || n.remote_python || (n.ram_gb && String(n.ram_gb) !== "32")
        );
        const lanOpen = openDetails.has(`${idx}:lan`) ? " open" : "";
        const pairOpen = openDetails.has(`${idx}:pair`) ? " open" : "";
        const sshAdvOpen = openDetails.has(`${idx}:ssh-adv`) || hasSshAdv ? " open" : "";
        const bodyHtml = isHttp
          ? `<div class="pair-guide-box">
              <p class="small muted m-0"><strong>Remote prerequisites:</strong> The other computer needs <strong>LeftToSolve Fleet</strong>, <strong>Lean 4</strong>, and an initialized <code>formal-conjectures</code> checkout (with its Lake manifest, e.g. from <code>lts-fleet init</code>).</p>
              <ol class="guided-steps">
                <li>
                  <strong>On that other computer</strong>, start the compile worker bound to loopback (pass the token via <code>LTS_WORKER_TOKEN</code> or <code>--token-file</code> — never raw <code>--token</code> on argv):
                  ${cmds.isMasked ? `<p class="small muted mt-4"><strong>Saved token hidden:</strong> Replace <code>&lt;your-saved-token&gt;</code> with the token already stored on that computer (or generate a new one) before running.</p>` : ""}
                  <div class="fix-cmd-row mt-8"><code class="mono" data-rn-pair-cmd="${idx}">${esc(cmds.pairCmd)}</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(cmds.pairCmd)}">Copy Command</button></div>
                  <div class="small muted mt-4">Windows PowerShell: <code class="mono" data-rn-pair-ps-cmd="${idx}">${esc(cmds.pairPsCmd)}</code> <button type="button" class="btn btn-ghost btn-xs" data-copy-cmd="${esc(cmds.pairPsCmd)}">Copy</button></div>
                </li>
                <li>
                  <strong>On this computer</strong>, open an encrypted SSH port-forward tunnel (recommended):
                  <div class="fix-cmd-row mt-8"><code class="mono">${esc(cmds.sshTunnelCmd)}</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(cmds.sshTunnelCmd)}">Copy Tunnel</button></div>
                </li>
                <li>
                  <strong>Enter the worker address below</strong> (<code>http://127.0.0.1:8790</code> when using the SSH tunnel):
                </li>
              </ol>
              <details class="subtle-disclosure mt-8" data-rn-detail="lan"${lanOpen}>
                <summary>Alternative: Direct LAN / Tailscale bind (<code>--host 0.0.0.0</code> — plaintext HTTP)</summary>
                <div class="action-card warn-card mt-8">
                  <p class="small"><strong>Warning — Plaintext HTTP:</strong> <code>compile-worker</code> serves unencrypted <strong>plaintext HTTP</strong> carrying your auth token and proof source code. Bind <code>--host 0.0.0.0</code> <strong>only on a private LAN or encrypted VPN (Tailscale / WireGuard)</strong> — never on untrusted or public networks. Allow TCP port <code>8790</code> through the remote computer's firewall only for that private LAN/VPN interface.</p>
                </div>
                <div class="fix-cmd-row mt-8"><code class="mono" data-rn-lan-cmd="${idx}">${esc(cmds.lanCmd)}</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(cmds.lanCmd)}">Copy LAN Command</button></div>
                <div class="small muted mt-4">Windows PowerShell: <code class="mono" data-rn-lan-ps-cmd="${idx}">${esc(cmds.lanPsCmd)}</code> <button type="button" class="btn btn-ghost btn-xs" data-copy-cmd="${esc(cmds.lanPsCmd)}">Copy</button></div>
              </details>
            </div>
            <div class="form-grid-2">
              <div class="field">
                <label for="wiz-rn-url-${idx}">Computer Address (required)</label>
                <input type="text" id="wiz-rn-url-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="url" value="${esc(n.url)}" placeholder="e.g. http://127.0.0.1:8790">
                <p class="field-help">Use <code>http://127.0.0.1:8790</code> with the SSH tunnel above (recommended), or your remote machine's private LAN / Tailscale IP + <code>:8790</code>.</p>
              </div>
              <div class="field">
                <label for="wiz-rn-id-${idx}">Friendly Name (optional)</label>
                <input type="text" id="wiz-rn-id-${idx}" data-rn-idx="${idx}" data-rn-field="id" value="${esc(n.id)}" placeholder="e.g. office-pc or mac-studio">
                <p class="field-help">Shown on your dashboard so you recognize this computer at a glance.</p>
              </div>
            </div>
            <details class="subtle-disclosure" data-rn-detail="pair"${pairOpen}>
              <summary>Pairing code &amp; optional memory settings${isRedacted ? " (saved secret preserved)" : ""}</summary>
              <div class="form-grid-2 mt-8">
                <div class="field">
                  <label for="wiz-rn-token-${idx}">Pairing Code / Token${tokenLabelSuffix}</label>
                  <div class="form-row-inline">
                    <input type="${tokenInputType}" id="wiz-rn-token-${idx}" class="mono grow" data-rn-idx="${idx}" data-rn-field="token" value="${esc(tokenInputValue)}" placeholder="${esc(tokenPlaceholder)}" autocomplete="off" spellcheck="false">
                    <button type="button" class="btn btn-secondary btn-xs" data-rn-toggle-token="${idx}" aria-label="${n.token_revealed ? "Hide pairing code" : "Reveal pairing code"}">${n.token_revealed ? "Hide" : "Reveal"}</button>
                    <button type="button" class="btn btn-secondary btn-xs" data-rn-regen-token="${idx}">New Code</button>
                  </div>
                  <p class="field-help">Use <code>$LTS_WORKER_TOKEN</code> (reads from environment without storing a literal secret on disk) or enter a shared token. Must match <code>LTS_WORKER_TOKEN</code> on the other computer.${isRedacted ? " Leave blank to keep the existing saved token." : ""}</p>
                </div>
                <div class="field">
                  <label for="wiz-rn-ram-${idx}">Computer Memory (GiB RAM)</label>
                  <input type="number" id="wiz-rn-ram-${idx}" min="4" max="4096" data-rn-idx="${idx}" data-rn-field="ram_gb" value="${esc(n.ram_gb || "32")}">
                </div>
              </div>
            </details>`
          : `<div class="pair-guide-box">
              <p class="small muted m-0"><strong>Linux/macOS only:</strong> Best if you already log into a Linux or macOS computer with <code>ssh</code> and it already has Python, Lean 4, and a copy of <code>formal-conjectures</code> installed. For Windows remote machines, use <strong>Paired Helper (HTTP)</strong>.</p>
            </div>
            <div class="form-grid-2">
              <div class="field">
                <label for="wiz-rn-host-${idx}">SSH Address or Alias (required)</label>
                <input type="text" id="wiz-rn-host-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="host" value="${esc(n.host)}" placeholder="e.g. alex@workstation or my-box">
                <p class="field-help">Same address you pass to <code>ssh</code> (uses your existing <code>~/.ssh/config</code> &amp; keys).</p>
              </div>
              <div class="field">
                <label for="wiz-rn-fc-${idx}"><code>formal-conjectures</code> Folder on That Computer (required)</label>
                <input type="text" id="wiz-rn-fc-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="remote_fc_dir" value="${esc(n.remote_fc_dir)}" placeholder="e.g. ~/lefttosolve-fleet/formal-conjectures">
                <p class="field-help">Where the problem repository lives on that machine.</p>
              </div>
            </div>
            <details class="subtle-disclosure" data-rn-detail="ssh-adv"${sshAdvOpen}>
              <summary>Optional SSH settings (nickname, open-math-agents folder, key file, Python, RAM)</summary>
              <div class="form-grid-2 mt-8">
                <div class="field">
                  <label for="wiz-rn-id-${idx}">Friendly Name (optional)</label>
                  <input type="text" id="wiz-rn-id-${idx}" data-rn-idx="${idx}" data-rn-field="id" value="${esc(n.id)}" placeholder="e.g. workstation-1">
                </div>
                <div class="field">
                  <label for="wiz-rn-oma-${idx}"><code>open-math-agents</code> Folder (optional)</label>
                  <input type="text" id="wiz-rn-oma-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="remote_oma_dir" value="${esc(n.remote_oma_dir)}" placeholder="e.g. ~/lefttosolve-fleet/open-math-agents">
                </div>
              </div>
              <div class="form-grid-3 mt-8">
                <div class="field">
                  <label for="wiz-rn-key-${idx}">SSH Key File (optional)</label>
                  <input type="text" id="wiz-rn-key-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="identity_file" value="${esc(n.identity_file)}" placeholder="Default ~/.ssh key">
                </div>
                <div class="field">
                  <label for="wiz-rn-py-${idx}">Python Command (optional)</label>
                  <input type="text" id="wiz-rn-py-${idx}" class="mono" data-rn-idx="${idx}" data-rn-field="remote_python" value="${esc(n.remote_python)}" placeholder="python3 (or python)">
                </div>
                <div class="field">
                  <label for="wiz-rn-ram-${idx}">Computer Memory (GiB RAM)</label>
                  <input type="number" id="wiz-rn-ram-${idx}" min="4" max="4096" data-rn-idx="${idx}" data-rn-field="ram_gb" value="${esc(n.ram_gb || "32")}">
                </div>
              </div>
            </details>`;

        return `<div class="remote-node-card" data-rn-card="${idx}">
          <div class="remote-node-head">
            <span class="remote-node-title" data-rn-title="${idx}">${esc(label)}</span>
            <div class="btn-row">
              <div class="segmented" role="group" aria-label="Computer ${idx + 1} Connection Method">
                <button type="button" class="seg-btn${isHttp ? " active" : ""}" data-rn-idx="${idx}" data-rn-transport="http">Paired Helper (HTTP · Easiest)</button>
                <button type="button" class="seg-btn${!isHttp ? " active" : ""}" data-rn-idx="${idx}" data-rn-transport="ssh">SSH (Linux/macOS only)</button>
              </div>
              ${canRemove ? `<button type="button" class="btn btn-secondary btn-xs" data-rn-remove="${idx}">Remove</button>` : ""}
            </div>
          </div>
          ${bodyHtml}
        </div>`;
      })
      .join("");
  }

  function isCustomPluginProvider(provider) {
    const s = String(provider || "").trim();
    return Boolean(s && s.includes(":"));
  }

  function isWizardAlreadyConfigured() {
    return Boolean(
      (state.overview && state.overview.initialized) ||
        (state.doctor && state.doctor.initialized) ||
        state.wizardProvisionDone
    );
  }

  function getSavedBackendModeInfo() {
    const hasConfig = Boolean(
      (state.doctor && state.doctor.has_config) ||
        (state.overview && state.overview.has_config)
    );
    const be = state.wizardPreservedBackend;
    if (!hasConfig || !be || typeof be !== "object") return null;
    const provider = String(be.provider || "local").trim() || "local";
    const low = provider.toLowerCase();
    if (isCustomPluginProvider(provider)) {
      return {
        mode: "custom",
        provider,
        shortLabel: "Custom Plugin",
        label: `Custom compute plugin (${provider})`,
      };
    }
    if (low === "local") {
      return {
        mode: "local",
        provider: "local",
        shortLabel: "Starfighter",
        label: "Starfighter (On this computer)",
      };
    }
    const nodes = Array.isArray(be.nodes) ? be.nodes : [];
    const hasLocalInPool =
      low === "hybrid" &&
      nodes.some((n) => n && String(n.transport || "").toLowerCase() === "local");
    if (hasLocalInPool) {
      return {
        mode: "hybrid",
        provider: "hybrid",
        shortLabel: "Armada",
        label: "Armada (This computer + others)",
      };
    }
    return {
      mode: "remote",
      provider,
      shortLabel: "Admiral",
      label: "Admiral (On other computer(s))",
    };
  }

  function compileModeLabel(mode) {
    if (mode === "custom") {
      const saved = getSavedBackendModeInfo();
      return saved && saved.mode === "custom" ? saved.label : "Custom compute plugin";
    }
    if (mode === "hybrid") return "Armada (This computer + others)";
    if (mode === "remote") return "Admiral (On other computer(s))";
    return "Starfighter (On this computer)";
  }

  function isUsingPreservedCustomPlugin() {
    return Boolean(
      state.wizardCompileMode === "custom" &&
        state.wizardPreservedBackend &&
        isCustomPluginProvider(state.wizardPreservedBackend.provider)
    );
  }

  function isStep1Switching() {
    const saved = getSavedBackendModeInfo();
    if (!saved) return false;
    if (saved.mode === "custom") {
      return state.wizardCompileMode !== "custom";
    }
    const remoteDirty =
      !(saved.mode === "local" && state.wizardCompileMode === "local") &&
      state.wizardTouched.has("remote_fields");
    return (
      state.wizardCompileMode !== saved.mode ||
      remoteDirty ||
      state.wizardTouched.has("elan_home")
    );
  }

  function hydrateWizardRemoteNodesFromBackend(docBe) {
    if (!docBe || typeof docBe !== "object") return false;
    const savedProv = String(docBe.provider || "local").trim().toLowerCase();
    const nodes = Array.isArray(docBe.nodes) ? docBe.nodes : [];
    const remoteOnly = nodes.filter(
      (n) => n && String(n.transport || "").toLowerCase() !== "local"
    );
    if (remoteOnly.length > 0) {
      state.wizardRemoteNodes = remoteOnly.map((rn) => {
        const tr =
          String(rn.transport || (savedProv === "http" ? "http" : "ssh")).toLowerCase() === "http"
            ? "http"
            : "ssh";
        const rawTok = String(rn.token || "");
        const hasTok = Boolean(rn.has_token) || rawTok === REDACTED_SENTINEL;
        const isRedacted = rawTok === REDACTED_SENTINEL || (hasTok && !rawTok.trim());
        const rawNodeCopy = cloneJson(rn);
        if (rawNodeCopy && typeof rawNodeCopy === "object") {
          delete rawNodeCopy.has_token;
        }
        return {
          id: String(rn.id || ""),
          transport: tr,
          host: String(rn.host || ""),
          remote_fc_dir: String(rn.remote_fc_dir || ""),
          remote_oma_dir: String(rn.remote_oma_dir || ""),
          identity_file: String(rn.identity_file || rn.ssh_key_path || ""),
          remote_python: String(rn.remote_python || ""),
          ram_gb: rn.ram_gb ? String(rn.ram_gb) : "32",
          url: String(rn.url || ""),
          token: isRedacted ? "" : rawTok,
          has_token: hasTok,
          token_redacted: isRedacted,
          token_revealed: false,
          token_empty_saved: tr === "http" && !isRedacted && !rawTok.trim(),
          raw_node: rawNodeCopy && typeof rawNodeCopy === "object" ? rawNodeCopy : null,
        };
      });
      return true;
    }
    const opts = docBe.options && typeof docBe.options === "object" ? docBe.options : {};
    if (opts.host || opts.url) {
      const tr = savedProv === "http" || opts.url ? "http" : "ssh";
      const rawOptTok = String(opts.token || "");
      const hasOptTok = Boolean(opts.has_token) || rawOptTok === REDACTED_SENTINEL;
      const isOptRedacted = rawOptTok === REDACTED_SENTINEL || (hasOptTok && !rawOptTok.trim());
      const rawOptCopy = cloneJson(opts);
      if (rawOptCopy && typeof rawOptCopy === "object") {
        delete rawOptCopy.has_token;
      }
      state.wizardRemoteNodes = [
        {
          ...makeEmptyRemoteNode(tr),
          id: String(opts.id || ""),
          host: String(opts.host || ""),
          remote_fc_dir: String(opts.remote_fc_dir || ""),
          remote_oma_dir: String(opts.remote_oma_dir || ""),
          identity_file: String(opts.identity_file || opts.ssh_key_path || ""),
          remote_python: String(opts.remote_python || ""),
          ram_gb: opts.ram_gb ? String(opts.ram_gb) : "32",
          url: String(opts.url || ""),
          token: isOptRedacted ? "" : rawOptTok,
          has_token: hasOptTok,
          token_redacted: isOptRedacted,
          token_revealed: false,
          token_empty_saved: tr === "http" && !isOptRedacted && !rawOptTok.trim(),
          raw_node: rawOptCopy && typeof rawOptCopy === "object" ? rawOptCopy : null,
        },
      ];
      return true;
    }
    return false;
  }

  function revertWizardStep1ToSaved() {
    state.wizardTouched.delete("compile_mode");
    state.wizardTouched.delete("remote_fields");
    state.wizardTouched.delete("elan_home");
    const saved = getSavedBackendModeInfo();
    state.wizardCompileMode = saved ? saved.mode : "local";
    state.wizardElanHome = String(state.wizardSavedElanHome || "");
    state.wizardRemoteTestMsg = "";
    state.wizardRemoteTestDetail = null;
    if (saved && (saved.mode === "remote" || saved.mode === "hybrid")) {
      hydrateWizardRemoteNodesFromBackend(state.wizardPreservedBackend);
      renderWizardRemoteNodes();
      const beCheck =
        state.doctor && Array.isArray(state.doctor.checks)
          ? state.doctor.checks.find((c) => c.id === "backend")
          : null;
      if (beCheck && beCheck.status === "ok") {
        state.wizardRemoteTestedOk = true;
        state.wizardRemoteTestMsg = `✓ ${beCheck.message}`;
      } else {
        state.wizardRemoteTestedOk = false;
      }
    } else {
      state.wizardRemoteTestedOk = Boolean(saved && saved.mode === "custom");
    }
    renderStep1Triage();
    if (state.wizardStep === 4) renderWizardSummary();
  }

  function renderStep1StateBanner() {
    const banner = $("wiz-step1-state-banner");
    if (!banner) return;
    const saved = getSavedBackendModeInfo();
    if (!saved) {
      banner.classList.add("hidden");
      banner.innerHTML = "";
      return;
    }
    const mode = state.wizardCompileMode;
    const switching = isStep1Switching();
    const servicesRunning = getAnyDaemonRunning(state.overview);
    const runningPools = ((state.overview && state.overview.pools) || []).filter(
      (p) => Number(p && p.running_count || 0) > 0
    );
    const hasActiveWork = servicesRunning || runningPools.length > 0;

    if (!switching) {
      const svcTag = servicesRunning
        ? `<span class="badge badge-ok">Services running</span>`
        : `<span class="badge badge-muted">Services stopped</span>`;
      const activeDesc =
        saved.mode === "custom"
          ? `Your workspace uses this custom compute plugin (<strong>${esc(saved.provider)}</strong>). Leave the 3 built-in modes below unselected unless you want to disconnect the plugin and switch. Your GitHub account, downloaded repos, and solver folders stay untouched.`
          : `Only one proof checker runs at a time. Select another option below only if you want to switch &mdash; your GitHub account, downloaded repos, and solver folders stay untouched.`;
      banner.classList.remove("hidden");
      banner.innerHTML = `<div class="ready-card">
        <div class="action-card-title">
          <strong>✓ Active now: ${esc(saved.label)}</strong>
          ${svcTag}
        </div>
        <p class="small">${activeDesc}</p>
      </div>`;
      return;
    }

    const activeParts = [];
    if (servicesRunning) activeParts.push("background services");
    if (runningPools.length > 0) {
      activeParts.push(
        `${runningPools.length} solver pool${runningPools.length === 1 ? "" : "s"}`
      );
    }
    const activeNote = hasActiveWork
      ? ` Active ${activeParts.join(" and ")} will restart automatically on the new proof checker when you save.`
      : "";
    const switchTitle =
      saved.mode === "custom"
        ? `Switch away from Custom Plugin (${esc(saved.provider)}) &rarr; ${esc(compileModeLabel(mode))}?`
        : `Replacing ${esc(saved.shortLabel)} &rarr; ${esc(compileModeLabel(mode))}`;
    const switchBody =
      saved.mode === "custom"
        ? `Only one proof checker runs at a time &mdash; saving disconnects ${esc(saved.label)} and switches to the built-in ${esc(compileModeLabel(mode))} mode (they will never run simultaneously or conflict). Your GitHub account, workspace repos, and solver folders stay intact.${esc(activeNote)}`
        : `Only one proof checker runs at a time &mdash; saving replaces ${esc(saved.label)} cleanly (they will never run simultaneously or conflict). Your GitHub account, workspace repos, and solver folders stay intact.${esc(activeNote)}`;
    banner.classList.remove("hidden");
    banner.innerHTML = `<div class="action-card guide-card">
      <div class="action-card-title">
        <strong>${switchTitle}</strong>
        <span class="badge badge-accent">Not saved yet</span>
      </div>
      <p class="small">${switchBody}</p>
      <div class="btn-row">
        <button type="button" class="btn btn-secondary btn-sm" data-wiz-keep-current="1">Keep Current (${esc(saved.shortLabel)})</button>
      </div>
    </div>`;
  }

  function syncStep1ControlsDisabled() {
    const saving = Boolean(state.wizardSavingStep1);
    document.querySelectorAll("#wiz-compile-choices .choice-card").forEach((card) => {
      card.disabled = saving;
    });
    const remoteBox = $("wiz-remote-box");
    if (remoteBox) {
      remoteBox.querySelectorAll("input, select, textarea, button").forEach((el) => {
        if (el.id === "btn-wiz-test-remote" && !saving) return;
        el.disabled = saving;
      });
    }
    document.querySelectorAll("[data-wiz-keep-current]").forEach((btn) => {
      btn.disabled = saving;
    });
  }

  async function saveWizardStep1Backend() {
    if (state.wizardSavingStep1) return;
    const statuses = getWizardStepStatuses();
    if (statuses[1].blocker) {
      toast(statuses[1].blocker, "warn");
      return;
    }
    const wsEpoch = state.workspaceEpoch;
    const prevSaved = getSavedBackendModeInfo();
    const prevLabel = prevSaved ? prevSaved.shortLabel : "previous proof checker";
    const draftMode = state.wizardCompileMode;
    const draftBackend = buildWizardBackendPayload();
    const draftElanHome = state.wizardTouched.has("elan_home")
      ? String(state.wizardElanHome || "").trim()
      : "";
    const nextLabel = compileModeLabel(draftMode);
    const usesRemote = draftMode === "remote" || draftMode === "hybrid";
    state.wizardSavingStep1 = true;
    syncStep1ControlsDisabled();
    syncWizardProgressUi();
    try {
      const cfgExists = Boolean(
        (state.overview && state.overview.has_config) ||
          (state.doctor && state.doctor.has_config) ||
          (state.settings && state.settings.has_config)
      );
      const cfgVersion = String(
        (state.overview && state.overview.config_version) ||
          (state.doctor && state.doctor.config_version) ||
          (state.settings && state.settings.config_version) ||
          ""
      ).trim();
      if (cfgExists && !cfgVersion) {
        toast(
          "Settings version is missing or stale — please refresh before switching proof checkers.",
          "err"
        );
        return;
      }

      if (usesRemote && !state.wizardRemoteTestedOk) {
        await testWizardRemoteBackend(draftBackend);
        if (wsEpoch !== state.workspaceEpoch) return;
        if (!state.wizardRemoteTestedOk) {
          toast(
            "Could not reach configured computer(s) — active proof checker was left untouched.",
            "err"
          );
          return;
        }
      }

      const wasServicesRunning = getAnyDaemonRunning(state.overview);
      const wasRunningPools = ((state.overview && state.overview.pools) || [])
        .filter((p) => Number((p && p.running_count) || 0) > 0)
        .map((p) => String(p.name || "default"));
      const ovRtList =
        state.overview &&
        state.overview.overseers_runtime &&
        Array.isArray(state.overview.overseers_runtime.overseers)
          ? state.overview.overseers_runtime.overseers
          : state.overview && state.overview.feeds && Array.isArray(state.overview.feeds.overseers)
            ? state.overview.feeds.overseers
            : [];
      const wasRunningCliOverseers = ovRtList
        .filter((o) => o && o.running && o.mode === "cli_dispatch" && !o.stray)
        .map((o) => String(o.harness || "").trim().toLowerCase())
        .filter(Boolean);
      const strayRunningOverseers = ovRtList
        .filter((o) => o && o.running && Boolean(o.stray))
        .map((o) => String(o.harness || "").trim().toLowerCase())
        .filter(Boolean);

      // Save & validate BEFORE stopping any running solvers or overseers so a failed save leaves active work untouched.
      const payload = {
        backend: draftBackend,
        config_version: cfgVersion,
      };
      if (draftElanHome) {
        payload.tools = { elan_home: draftElanHome };
      }

      const { ok, data } = await api("POST", "/api/settings", payload);
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!ok || !data || !data.ok) {
        const errs = (data && data.errors) || {};
        const firstErr = Object.values(errs)[0] || (data && data.error) || "Could not save proof checker settings.";
        toast(String(firstErr), "err");
        return;
      }
      if (data.config && data.config.backend) {
        state.wizardPreservedBackend = data.config.backend;
      }
      if (draftElanHome) {
        state.wizardSavedElanHome = draftElanHome;
      }
      if (state.overview) {
        state.overview.has_config = true;
        if (data.config_version !== undefined) {
          state.overview.config_version = data.config_version;
        }
      }
      state.wizardTouched.delete("compile_mode");
      state.wizardTouched.delete("remote_fields");
      state.wizardTouched.delete("elan_home");
      const updatedSaved = getSavedBackendModeInfo();
      state.wizardCompileMode = updatedSaved ? updatedSaved.mode : "local";

      const isPausedNow = Boolean(
        data.paused ||
          data.project_paused ||
          data.blocked_external ||
          (data.paused === undefined && resolvePauseState(state.overview).isPaused)
      );
      const impact = (data && data.reload_impact) || {};
      const autoNotes = [];
      const autoWarnings = [];
      let needsStep4 = false;

      if (impact.needs_worktree_provision) {
        try {
          const { ok: wtOk, data: wtData } = await api("POST", "/api/workspace/sync-worktrees", {});
          if (wsEpoch !== state.workspaceEpoch) return;
          if (wtOk && wtData && wtData.ok) {
            const createdCount =
              ((wtData.created_workers || []).length) + ((wtData.created_submitters || []).length);
            if (createdCount > 0) autoNotes.push(`prepared ${createdCount} solver folder${createdCount === 1 ? "" : "s"}`);
          } else if (wtData && wtData.needs_full_provision) {
            needsStep4 = true;
          } else {
            needsStep4 = true;
            autoWarnings.push((wtData && wtData.error) || "could not prepare missing solver folders");
          }
        } catch (wtErr) {
          if (wsEpoch !== state.workspaceEpoch) return;
          needsStep4 = true;
          autoWarnings.push(wtErr.message || "could not prepare missing solver folders");
        }
      }

      if ((wasServicesRunning || impact.needs_daemon_restart) && !needsStep4) {
        try {
          const { ok: rOk, data: rData } = await api("POST", "/api/daemons/restart", { only: "all" });
          if (wsEpoch !== state.workspaceEpoch) return;
          if (!rOk || !rData || !rData.ok) {
            autoWarnings.push(formatDaemonFailure("service restart failed", rData));
          } else {
            autoNotes.push("restarted background services");
          }
        } catch (restartErr) {
          if (wsEpoch !== state.workspaceEpoch) return;
          autoWarnings.push(
            restartErr.handled
              ? `service restart skipped due to conflict (${restartErr.message})`
              : `service restart failed (${restartErr.message})`
          );
          if (restartErr.handled && restartErr.code === "config_conflict") {
            toast(`Switched to ${nextLabel}, but service restart hit a conflict: ${restartErr.message}`, "warn");
            return;
          }
        }
      }

      // Restart ONLY previously running pools (never start pools that were intentionally stopped).
      const affectedPools = Array.isArray(impact.affected_running_pools)
        ? impact.affected_running_pools.map((p) => String(p || ""))
        : [];
      const removedPools = Array.isArray(impact.removed_running_pools)
        ? impact.removed_running_pools.map((p) => String(p || ""))
        : [];
      const removedPoolSet = new Set(removedPools);
      const poolsToStop = Array.from(new Set([...removedPools, ...affectedPools, ...wasRunningPools]));
      const poolsToRestart = Array.from(
        new Set(wasRunningPools.filter((p) => p && !removedPoolSet.has(p)))
      );

      if (removedPools.length > 0) {
        for (const pName of removedPools) {
          try {
            const { ok: sOk, data: sData } = await api("POST", "/api/pools/stop", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return;
            if (!sOk || !sData || sData.ok === false) {
              autoWarnings.push(`failed to stop removed pool '${pName}'`);
            }
          } catch (sErr) {
            if (wsEpoch !== state.workspaceEpoch) return;
            autoWarnings.push(`failed to stop removed pool '${pName}': ${sErr.message}`);
          }
        }
      }

      if (poolsToRestart.length > 0 && !isPausedNow && !needsStep4) {
        let restartedPools = 0;
        for (const pName of poolsToRestart) {
          try {
            const { ok: sOk, data: sData } = await api("POST", "/api/pools/stop", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return;
            if (!sOk || !sData || sData.ok === false) {
              autoWarnings.push((sData && sData.error) || `failed to stop pool '${pName}'`);
              continue;
            }
            const { ok: stOk, data: stData } = await api("POST", "/api/pools/start", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return;
            if (!stOk || !stData || stData.ok === false) {
              autoWarnings.push((stData && stData.error) || `failed to restart pool '${pName}'`);
            } else if (stData.mode !== "mcp_attached") {
              restartedPools += 1;
            }
          } catch (pErr) {
            if (wsEpoch !== state.workspaceEpoch) return;
            autoWarnings.push(`pool '${pName}' restart failed: ${pErr.message}`);
          }
        }
        if (restartedPools > 0) {
          autoNotes.push(`restarted ${restartedPools} previously running pool${restartedPools === 1 ? "" : "s"}`);
        }
      } else if (poolsToStop.length > 0 && (isPausedNow || needsStep4)) {
        autoWarnings.push(
          `running solver pool(s) were not restarted (${needsStep4 ? "workspace setup needed" : "fleet is paused"})`
        );
      }

      // Stop & restart previously running CLI Overseers cleanly when backend switches.
      const removedOvList = Array.isArray(data.removed_running_overseers)
        ? data.removed_running_overseers.map((h) => String(h || "").trim().toLowerCase())
        : Array.isArray(impact.removed_running_overseers)
          ? impact.removed_running_overseers.map((h) => String(h || "").trim().toLowerCase())
          : [];
      const removedOvSet = new Set(removedOvList.filter(Boolean));
      const strayOvSet = new Set(strayRunningOverseers);
      const restartOvSet = new Set(
        wasRunningCliOverseers.filter((h) => !removedOvSet.has(h) && !strayOvSet.has(h))
      );
      const ovToHandle = Array.from(
        new Set([...removedOvSet, ...wasRunningCliOverseers, ...strayRunningOverseers])
      );
      if (ovToHandle.length > 0) {
        let restartedOv = 0;
        const skippedOverseers = [];
        for (const ovH of ovToHandle) {
          const isRemoved = removedOvSet.has(ovH);
          const shouldRestart = !isRemoved && restartOvSet.has(ovH);
          if (shouldRestart && (isPausedNow || needsStep4)) {
            skippedOverseers.push(ovH);
            continue;
          }
          try {
            const { ok: oStopOk, data: oStopData } = await api("POST", "/api/overseers/stop", {
              harness: ovH,
            });
            if (wsEpoch !== state.workspaceEpoch) return;
            if (!oStopOk || !oStopData || oStopData.ok === false) {
              autoWarnings.push(formatOverseerFailures(oStopData, `failed to stop overseer '${ovH}'`));
              continue;
            }
            if (shouldRestart) {
              const { ok: oStartOk, data: oStartData } = await api("POST", "/api/overseers/start", {
                harness: ovH,
              });
              if (wsEpoch !== state.workspaceEpoch) return;
              if (!oStartOk || !oStartData || oStartData.ok === false) {
                autoWarnings.push(formatOverseerFailures(oStartData, `failed to restart overseer '${ovH}'`));
              } else {
                const partialFail = formatOverseerFailures(oStartData, `failed to restart overseer '${ovH}'`);
                if (partialFail) autoWarnings.push(partialFail);
                else restartedOv += 1;
              }
            }
          } catch (oErr) {
            if (wsEpoch !== state.workspaceEpoch) return;
            autoWarnings.push(`overseer '${ovH}' restart failed: ${oErr.message}`);
          }
        }
        if (restartedOv > 0) {
          autoNotes.push(`restarted ${restartedOv} active overseer${restartedOv === 1 ? "" : "s"}`);
        }
        if (skippedOverseers.length > 0) {
          autoWarnings.push(
            `running CLI overseer(s) (${skippedOverseers.join(", ")}) were not restarted (${needsStep4 ? "workspace setup needed" : "fleet is paused"})`
          );
        }
      }

      const settingsWasDirty = Boolean(state.settingsDirty);
      if (settingsWasDirty) {
        showSettingsConflictBanner(
          "Proof checker was switched in Setup Step 1. Your unsaved Settings edits were kept — reload from disk before saving so you do not revert the switch."
        );
      } else {
        state.settings = null;
      }
      state.doctor = null;
      state.prompts = null;
      broadcastSync("config_saved");
      await refreshOverview({ silent: true, force: true });
      if (wsEpoch !== state.workspaceEpoch) return;
      await loadWizardData();
      if (wsEpoch !== state.workspaceEpoch) return;
      const dirtyNote = settingsWasDirty
        ? " Unsaved edits in Settings were kept — reload Settings before saving."
        : "";
      if (needsStep4) {
        toast(`Saved ${nextLabel}. Complete Step 4 to set up local workspace files.${dirtyNote}`, settingsWasDirty ? "warn" : "info");
        setWizardStep(4, { force: true });
      } else if (autoWarnings.length) {
        toast(
          `Switched to ${nextLabel}, with warning: ${autoWarnings.join("; ")}.${dirtyNote}`,
          "warn"
        );
      } else {
        const tail = autoNotes.length ? ` — ${autoNotes.join(" and ")} automatically.` : ". GitHub & workspace settings preserved.";
        toast(`Switched proof checker to ${nextLabel} (replaced ${prevLabel})${tail}${dirtyNote}`, settingsWasDirty ? "warn" : "ok");
      }
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!err.handled) toast(`Could not switch proof checker: ${err.message}`, "err");
    } finally {
      state.wizardSavingStep1 = false;
      syncStep1ControlsDisabled();
      renderStep1Triage();
    }
  }

  function buildWizardBackendPayload() {
    if (isUsingPreservedCustomPlugin()) {
      return cloneJson(state.wizardPreservedBackend);
    }
    const preserved =
      state.wizardPreservedBackend && typeof state.wizardPreservedBackend === "object"
        ? state.wizardPreservedBackend
        : null;
    if (state.wizardCompileMode === "local") {
      if (
        !state.wizardTouched.has("compile_mode") &&
        preserved &&
        String(preserved.provider || "local").toLowerCase() === "local"
      ) {
        return cloneJson(preserved);
      }
      return {
        provider: "local",
        fallback_local: true,
        nodes: [],
        options: {},
      };
    }

    const isHybrid = state.wizardCompileMode === "hybrid";
    const savedInfo = getSavedBackendModeInfo();
    const rawNodes = ensureWizardRemoteNodes();
    const expectedProvider = isHybrid
      ? "hybrid"
      : rawNodes.length === 1
        ? (rawNodes[0].transport === "http" ? "http" : "ssh")
        : "hybrid";
    const preservedProv = preserved ? String(preserved.provider || "").trim().toLowerCase() : "";
    const exactSameMode = Boolean(savedInfo && savedInfo.mode === state.wizardCompileMode);
    const sameProvider = exactSameMode && preservedProv === expectedProvider;
    const baseTop = sameProvider && preserved ? cloneJson(preserved) : {};
    const preservedOptions =
      sameProvider &&
      preserved &&
      preserved.options &&
      typeof preserved.options === "object" &&
      !Array.isArray(preserved.options)
        ? cloneJson(preserved.options)
        : {};
    [
      "host",
      "user",
      "port",
      "identity_file",
      "ssh_key_path",
      "remote_fc_dir",
      "remote_oma_dir",
      "remote_python",
      "url",
      "token",
    ].forEach((legacyKey) => {
      delete preservedOptions[legacyKey];
    });
    const preservedFallback =
      exactSameMode && preserved && typeof preserved.fallback_local === "boolean"
        ? preserved.fallback_local
        : isHybrid;
    const preservedLocalNode =
      isHybrid && preserved && Array.isArray(preserved.nodes)
        ? preserved.nodes.find((ln) => ln && String(ln.transport || "").toLowerCase() === "local")
        : null;
    const localNodeOut = preservedLocalNode
      ? cloneJson(preservedLocalNode)
      : { id: "local", transport: "local", tags: ["compile", "verify"] };
    if (!localNodeOut.id) localNodeOut.id = "local";
    localNodeOut.transport = "local";
    if (!Array.isArray(localNodeOut.tags)) localNodeOut.tags = ["compile", "verify"];

    const seenIds = new Set(isHybrid ? [String(localNodeOut.id)] : []);
    const builtRemote = rawNodes.map((n, idx) => {
      const nid = deriveRemoteNodeId(n, idx, seenIds);
      const ramNum = Number(n.ram_gb || 32);
      const ramVal = Number.isFinite(ramNum) && ramNum >= 4 ? ramNum : 32;
      const baseNode =
        n.raw_node && typeof n.raw_node === "object" ? cloneJson(n.raw_node) : {};
      delete baseNode.has_token;
      const tags = Array.isArray(baseNode.tags) ? baseNode.tags : ["compile", "verify"];
      if (n.transport === "http") {
        const node = {
          ...baseNode,
          id: nid,
          transport: "http",
          url: String(n.url || "").trim(),
          ram_gb: ramVal,
          tags,
        };
        delete node.host;
        delete node.remote_fc_dir;
        delete node.remote_oma_dir;
        delete node.identity_file;
        delete node.ssh_key_path;
        delete node.remote_python;
        const tokVal = String(n.token || "").trim();
        if (tokVal) {
          node.token = tokVal;
        } else if (n.token_redacted || n.has_token) {
          node.token = REDACTED_SENTINEL;
        } else if (
          n.token_empty_saved ||
          Object.prototype.hasOwnProperty.call(baseNode, "token")
        ) {
          node.token = "";
        } else {
          delete node.token;
        }
        return node;
      }
      const node = {
        ...baseNode,
        id: nid,
        transport: "ssh",
        host: String(n.host || "").trim(),
        ram_gb: ramVal,
        tags,
      };
      delete node.url;
      delete node.token;
      const optStrFields = ["remote_fc_dir", "remote_oma_dir", "remote_python"];
      for (const fk of optStrFields) {
        const fVal = String(n[fk] || "").trim();
        if (fVal) node[fk] = fVal;
        else delete node[fk];
      }
      const idFileVal = String(n.identity_file || "").trim();
      const origSshKey = String(baseNode.ssh_key_path || "").trim();
      const hadIdentityFile = Object.prototype.hasOwnProperty.call(baseNode, "identity_file");
      if (idFileVal) {
        if (!hadIdentityFile && origSshKey && idFileVal === origSshKey) {
          node.ssh_key_path = origSshKey;
          delete node.identity_file;
        } else {
          node.identity_file = idFileVal;
        }
      } else {
        delete node.identity_file;
        if (origSshKey) delete node.ssh_key_path;
      }
      return node;
    });

    if (isHybrid) {
      return {
        ...baseTop,
        provider: "hybrid",
        fallback_local: preservedFallback,
        nodes: [localNodeOut, ...builtRemote],
        options: preservedOptions,
      };
    }

    if (builtRemote.length === 1) {
      return {
        ...baseTop,
        provider: builtRemote[0].transport === "http" ? "http" : "ssh",
        fallback_local: preservedFallback,
        nodes: builtRemote,
        options: preservedOptions,
      };
    }

    return {
      ...baseTop,
      provider: "hybrid",
      fallback_local: preservedFallback,
      nodes: builtRemote,
      options: preservedOptions,
    };
  }

  function getStep1HostChecks() {
    const doc = state.doctor;
    const allChecks = doc && Array.isArray(doc.checks) ? doc.checks : [];
    const hostRaw = allChecks.filter(isHostPrereqCheck);
    const hasLakeErr = hostRaw.some((c) => c.id === "lake" && c.status === "err");
    const isRemoteOnly = state.wizardCompileMode === "remote" || state.wizardCompileMode === "custom";
    const isInit = Boolean(doc && doc.initialized);

    const blocking = [];
    const passing = [];

    for (const c of hostRaw) {
      const cid = String(c.id || "");
      // Exclude saved backend health checks from hard Step 1 blockers so users can always
      // recover from an unreachable remote node or broken custom plugin by switching or editing.
      if (cid === "backend" || cid.startsWith("backend_node_")) {
        if (!isInit) continue;
        if (hasLakeErr && /lake/i.test(String(c.message || ""))) continue;
        if (c.status === "err") {
          if (!isStep1Switching()) passing.push(c);
          continue;
        }
      }

      if (cid === "lake" && isRemoteOnly) {
        passing.push({
          id: "lake_remote_skip",
          status: "ok",
          message:
            c.status === "ok"
              ? `${c.message} (local fallback also available)`
              : "Local Lean 4 (lake): Not required — compiling on remote machine(s)",
        });
        continue;
      }

      if (c.status === "err") {
        blocking.push(c);
      } else if (c.status === "warn" && cid === "lake" && isRemoteOnly) {
        passing.push({
          id: "lake_remote_skip",
          status: "ok",
          message: "Local Lean 4 (lake): Not required — compiling on remote machine(s)",
        });
      } else if (c.status === "warn") {
        // Non-blocking host warn (e.g. git user.name) stays out of hard blockers unless user inspects details
        passing.push(c);
      } else {
        passing.push(c);
      }
    }

    return { blocking, passing };
  }

  function buildPrereqFixCard(c) {
    const cid = String(c.id || "");
    const win = isWindowsHost();
    const mac = isMacHost();
    const termName = win ? "PowerShell" : "Terminal";

    let title = String(c.message || "Quick setup step needed");
    let why = String(c.hint || "Install this tool, then click Check Again.");
    let cmd = "";
    let linkUrl = "";
    let linkText = "";
    let extraBtn = "";
    let stepsHtml = "";
    let cardCls = "action-card guide-card";
    let badgeText = "Quick Setup Step";
    let badgeCls = "badge-accent";

    if (cid === "lake") {
      title = "Install the free Lean 4 proof checker (takes ~1 minute)";
      why =
        "Lean 4 is the free open-source formal proof checker that verifies your AI problem solvers' proofs before submission. It installs cleanly in your user folder without admin rights.";
      cmd = win
        ? "irm https://elan.lean-lang.org/elan-init.ps1 | iex"
        : "curl https://elan.lean-lang.org/elan-init.sh -sSf | sh";
      linkUrl = "https://lean-lang.org/install/";
      linkText = "Learn more about Lean 4 ↗";
      stepsHtml = `<ol class="guided-steps">
        <li><strong>Already have Lean 4 installed in a custom folder?</strong> Select it without reinstalling:
          <div class="btn-row"><button type="button" class="btn btn-primary btn-sm" data-wiz-locate-elan="1">Locate Existing Folder…</button></div>
        </li>
        <li><strong>Otherwise, install it in ~1 minute:</strong> Copy this command, paste into <strong>${esc(termName)}</strong>, press <strong>Enter</strong>, and accept the defaults:
          <div class="fix-cmd-row mt-8"><code class="mono">${esc(cmd)}</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(cmd)}">Copy Install Command</button></div>
        </li>
        <li>Click <strong>Check Again</strong> below — detected automatically without restarting this app.</li>
      </ol>`;
      extraBtn = "";
    } else if (cid === "gh") {
      const needAuth = /not logged in|auth/i.test(String(c.message || ""));
      title = needAuth ? "Sign in to GitHub CLI (takes ~30 seconds)" : "Install GitHub CLI (takes ~1 minute)";
      why = needAuth
        ? "Lets LeftToSolve connect to your GitHub account safely to sync problem updates and submit verified proofs."
        : "Required to connect your GitHub account and submit verified proofs.";
      cmd = needAuth
        ? "gh auth login"
        : win
          ? "winget install --id GitHub.cli"
          : mac
            ? "brew install gh && gh auth login"
            : "sudo apt install gh && gh auth login";
      linkUrl = "https://cli.github.com";
      linkText = "Open cli.github.com ↗";
      stepsHtml = needAuth
        ? `<ol class="guided-steps">
        <li>Copy this command and run it in <strong>${esc(termName)}</strong>:
          <div class="fix-cmd-row mt-8"><code class="mono">${esc(cmd)}</code><button type="button" class="btn btn-primary btn-xs" data-copy-cmd="${esc(cmd)}">Copy Command</button></div>
        </li>
        <li>Follow the quick browser sign-in prompt, then click <strong>Check Again</strong> below.</li>
      </ol>`
        : win
          ? `<ol class="guided-steps">
        <li>Copy and run the install command in <strong>PowerShell</strong>:
          <div class="fix-cmd-row mt-8"><code class="mono">${esc(cmd)}</code><button type="button" class="btn btn-primary btn-xs" data-copy-cmd="${esc(cmd)}">Copy Install Command</button></div>
        </li>
        <li><strong>Open a new PowerShell window</strong> (so PATH refreshes) and sign in:
          <div class="fix-cmd-row mt-8"><code class="mono">gh auth login</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="gh auth login">Copy Sign-In Command</button></div>
        </li>
        <li>Follow the browser sign-in prompt, then click <strong>Check Again</strong> below.</li>
      </ol>`
          : `<ol class="guided-steps">
        <li>Copy this command and run it in <strong>${esc(termName)}</strong>${mac ? "" : " (Ubuntu/Debian — use dnf/pacman/zypper on other Linux distros)"}:
          <div class="fix-cmd-row mt-8"><code class="mono">${esc(cmd)}</code><button type="button" class="btn btn-primary btn-xs" data-copy-cmd="${esc(cmd)}">Copy Command</button></div>
        </li>
        <li>Follow the quick browser sign-in prompt, then click <strong>Check Again</strong> below.</li>
      </ol>`;
    } else if (cid === "git" || cid === "bash") {
      title = win
        ? "Install Git for Windows (takes ~1 minute)"
        : `Install required tool: ${cid}`;
      why = win
        ? "Provides Git and Git Bash so each AI solver can work in its own isolated folder without overwriting others."
        : mac
          ? "Required so each AI solver can work cleanly in its own isolated folder."
          : "Required so each AI solver can work cleanly in its own isolated folder (Ubuntu/Debian command shown; use dnf/pacman/zypper on other Linux distros).";
      cmd = win
        ? "winget install --id Git.Git"
        : mac
          ? "xcode-select --install"
          : "sudo apt install git bash";
      linkUrl = "https://git-scm.com/downloads";
      linkText = "Download Git ↗";
    } else if (
      cid === "bash_runtime_timeout" ||
      (cid === "bash_runtime" && /timeout|coreutils/i.test(String(c.message || "")))
    ) {
      title = mac
        ? "Install macOS timeout helper (Homebrew coreutils)"
        : "Install GNU coreutils timeout helper";
      why = "Lets LeftToSolve cleanly stop stuck proof checks without hanging.";
      cmd = mac
        ? "brew install coreutils"
        : win
          ? "winget install --id Git.Git"
          : "sudo apt install coreutils";
      if (!mac && !win) {
        why += " (Ubuntu/Debian command shown; install GNU coreutils via your distro package manager on other Linux distros.)";
      }
    } else if (cid === "bash_runtime_python3") {
      title = "Install Python 3 for helper scripts";
      why = win
        ? "Required by the bash proof helper scripts. Install Python 3, then reopen your terminal/app and click Check Again."
        : mac
          ? "Required by the bash proof helper scripts."
          : "Required by the bash proof helper scripts (Ubuntu/Debian command shown; use your distro package manager on other Linux distros).";
      cmd = win
        ? "winget install --id Python.Python.3.12"
        : mac
          ? "brew install python"
          : "sudo apt install python3";
      linkUrl = "https://www.python.org/downloads/";
      linkText = "Download Python ↗";
    } else if (cid === "ssh_keygen") {
      title = "Install OpenSSH Client (for digital signing keys)";
      why =
        "Used to create your GitHub signing key for fast signed uploads (or you can choose Pull Request mode in Step 2 without it)." +
        (!win && !mac
          ? " (Ubuntu/Debian command shown; install openssh via dnf/pacman/zypper on other Linux distros.)"
          : "");
      cmd = win
        ? "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"
        : mac
          ? "xcode-select --install"
          : "sudo apt install openssh-client";
    }

    const cmdHtml =
      !stepsHtml && cmd
        ? `<div class="fix-cmd-row"><code class="mono">${esc(cmd)}</code><button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(cmd)}">Copy Command</button></div>`
        : "";
    const linkHtml = linkUrl
      ? `<a class="btn btn-secondary btn-sm" href="${esc(linkUrl)}" target="_blank" rel="noopener noreferrer">${esc(linkText)}</a>`
      : "";

    return `<div class="${cardCls}">
      <div class="action-card-title">
        <strong>${esc(title)}</strong>
        <span class="badge ${badgeCls}">${esc(badgeText)}</span>
      </div>
      <p>${esc(why)}</p>
      ${stepsHtml}
      ${cmdHtml}
      <div class="btn-row">
        <button type="button" class="btn btn-secondary btn-sm" data-wiz-recheck="1">Check Again</button>
        ${linkHtml}
        ${extraBtn}
      </div>
    </div>`;
  }

  function renderStep1Triage() {
    const mode = state.wizardCompileMode;
    const saved = getSavedBackendModeInfo();
    const usesRemote = mode === "remote" || mode === "hybrid";
    const doc = state.doctor;
    const hasLocalLake = Boolean(doc && doc.has_local_lake);

    const localCard = $("wiz-choice-local");
    const remoteCard = $("wiz-choice-remote");
    const hybridCard = $("wiz-choice-hybrid");
    if (localCard) {
      localCard.classList.toggle("selected", mode === "local");
      localCard.classList.toggle("is-active-saved", Boolean(saved && saved.mode === "local"));
      localCard.setAttribute("aria-checked", mode === "local" ? "true" : "false");
    }
    if (remoteCard) {
      remoteCard.classList.toggle("selected", mode === "remote");
      remoteCard.classList.toggle("is-active-saved", Boolean(saved && saved.mode === "remote"));
      remoteCard.setAttribute("aria-checked", mode === "remote" ? "true" : "false");
    }
    if (hybridCard) {
      hybridCard.classList.toggle("selected", mode === "hybrid");
      hybridCard.classList.toggle("is-active-saved", Boolean(saved && saved.mode === "hybrid"));
      hybridCard.setAttribute("aria-checked", mode === "hybrid" ? "true" : "false");
    }

    const localBadge = $("wiz-choice-local-badge");
    const remoteBadge = $("wiz-choice-remote-badge");
    const hybridBadge = $("wiz-choice-hybrid-badge");
    if (localBadge) {
      if (saved && saved.mode === "local") {
        localBadge.textContent = "Active now";
        localBadge.className = "badge badge-ok";
      } else if (saved) {
        localBadge.textContent = doc
          ? hasLocalLake
            ? "Lean 4 installed"
            : "Needs Lean 4"
          : "Checking...";
        localBadge.className = "badge badge-muted";
      } else if (doc && hasLocalLake) {
        localBadge.textContent = "Lean 4 found · Recommended";
        localBadge.className = "badge badge-accent";
      } else if (doc) {
        localBadge.textContent = "Best for most people";
        localBadge.className = "badge badge-accent";
      } else {
        localBadge.className = "badge badge-muted hidden";
      }
    }
    if (remoteBadge) {
      if (saved && saved.mode === "remote") {
        remoteBadge.textContent = "Active now";
        remoteBadge.className = "badge badge-ok";
      } else {
        remoteBadge.textContent = "Multi-machine";
        remoteBadge.className = doc || saved ? "badge badge-muted" : "badge badge-muted hidden";
      }
    }
    if (hybridBadge) {
      if (saved && saved.mode === "hybrid") {
        hybridBadge.textContent = "Active now";
        hybridBadge.className = "badge badge-ok";
      } else {
        hybridBadge.textContent = "Max speed";
        hybridBadge.className = doc || saved ? "badge badge-muted" : "badge badge-muted hidden";
      }
    }

    renderStep1StateBanner();

    const customPluginActive = isUsingPreservedCustomPlugin();
    toggleHidden("wiz-remote-box", !usesRemote || customPluginActive);
    if (usesRemote && !customPluginActive) {
      const list = $("wiz-remote-nodes-list");
      if (list && list.children.length !== ensureWizardRemoteNodes().length) {
        renderWizardRemoteNodes();
      }
    }

    const statusHint = $("wiz-remote-test-status");
    if (statusHint && !state.wizardSavingStep1) {
      if (state.wizardRemoteTestedOk) {
        statusHint.textContent = "Compute machine(s) verified.";
      } else if (isWizardAlreadyConfigured()) {
        statusHint.textContent =
          "Optional quick check — connections are also verified automatically when you save.";
      } else {
        statusHint.textContent =
          "Optional quick check — fresh setup does not test connections automatically.";
      }
    }

    const resBox = $("wiz-remote-test-result");
    if (resBox) {
      if (state.wizardRemoteTestMsg) {
        resBox.classList.remove("hidden", "ok", "err");
        resBox.classList.add(state.wizardRemoteTestedOk ? "ok" : "err");
        const detailNodes =
          state.wizardRemoteTestDetail && Array.isArray(state.wizardRemoteTestDetail.nodes)
            ? state.wizardRemoteTestDetail.nodes
            : [];
        const chipsHtml = detailNodes.length
          ? `<div class="wiz-node-results">${detailNodes
              .map((nd) => {
                const ok = Boolean(nd.ok);
                const nid = nd.node_id || nd.id || "node";
                const maxSlots = Number(nd.max_slots ?? nd.total_slots ?? 0);
                const slots = maxSlots > 0 ? ` · ${nd.free_slots ?? 0}/${maxSlots} slots` : "";
                const lat = nd.latency_ms != null ? ` · ${Number(nd.latency_ms).toFixed(0)}ms` : "";
                return `<span class="node-chip ${ok ? "node-ok" : "node-err"}">${ok ? "✓" : "✗"} <strong>${esc(nid)}</strong>${esc(slots)}${esc(lat)}</span>`;
              })
              .join("")}</div>`
          : "";
        resBox.innerHTML = `<div>${esc(state.wizardRemoteTestMsg)}</div>${chipsHtml}`;
      } else {
        resBox.classList.add("hidden");
        resBox.textContent = "";
      }
    }

    const actionList = $("wiz-action-list");
    const passDetails = $("wiz-pass-details");
    const checkList = $("wiz-check-list");
    const wsDetails = $("wiz-ws-checks-details");
    const wsList = $("wiz-ws-check-list");
    const wsSummary = $("wiz-ws-checks-summary");

    if (!doc) {
      setText("wiz-doc-summary", "Checking tools...");
      if (actionList) actionList.innerHTML = "";
      if (passDetails) passDetails.classList.add("hidden");
      syncWizardProgressUi();
      return;
    }

    const { blocking, passing } = getStep1HostChecks();
    const backendWarnings = !isStep1Switching()
      ? passing.filter((c) => {
          const cid = String((c && c.id) || "");
          return (cid === "backend" || cid.startsWith("backend_node_")) && c && c.status === "err";
        })
      : [];

    if (blocking.length === 0) {
      setText("wiz-doc-summary", "All required tools ready");
      if (actionList) {
        if ((state.wizardCompileMode === "local" || state.wizardCompileMode === "hybrid") && state.wizardElanHome && hasLocalLake) {
          actionList.innerHTML = `<div class="ready-card">
            <div class="action-card-title">
              <strong>✓ Lean 4 proof checker ready on this computer</strong>
              <button type="button" class="btn btn-secondary btn-xs" data-wiz-locate-elan="1">Change Folder…</button>
            </div>
            <p class="small">Using existing installation at <code class="mono">${esc(state.wizardElanHome)}</code>.</p>
          </div>`;
        } else {
          actionList.innerHTML = "";
        }
      }
    } else {
      setText(
        "wiz-doc-summary",
        `${blocking.length} item${blocking.length === 1 ? "" : "s"} need${blocking.length === 1 ? "s" : ""} action`
      );
      if (actionList) actionList.innerHTML = blocking.map(buildPrereqFixCard).join("");
    }

    // Passing checks stay quiet — Step 1 only surfaces items that actually need action
    if (passDetails) passDetails.classList.add("hidden");
    if (checkList) checkList.innerHTML = "";

    // Only surface workspace checks if this workspace is ALREADY initialized and has real issues,
    // plus any non-blocking saved backend health errors when not switching modes.
    const wsChecks = (doc.checks || []).filter((c) => !isHostPrereqCheck(c));
    const wsBad = [
      ...backendWarnings,
      ...wsChecks.filter((c) => c.status !== "ok"),
    ];
    if ((doc.initialized || backendWarnings.length > 0) && wsBad.length > 0) {
      if (wsDetails) wsDetails.classList.remove("hidden");
      if (wsSummary) {
        wsSummary.textContent = backendWarnings.length > 0
          ? `Saved proof checker & workspace notices (${wsBad.length} item${wsBad.length === 1 ? "" : "s"})`
          : `Existing workspace notices (${wsBad.length} item${wsBad.length === 1 ? "" : "s"})`;
      }
      if (wsList) wsList.innerHTML = wsBad.map((c) => renderCheckRow(c, true)).join("");
    } else {
      if (wsDetails) wsDetails.classList.add("hidden");
      if (wsList) wsList.innerHTML = "";
    }

    const wsText = getVal("wiz-workspace").trim() || doc.workspace_root || state.workspaceRoot || "...";
    setText("wiz-ws-preview", wsText);
    syncStep1ControlsDisabled();
    syncWizardProgressUi();
  }

  function setWizardCompileMode(mode, { userInitiated = true } = {}) {
    if (userInitiated && state.wizardSavingStep1) return;
    const next =
      mode === "custom"
        ? "custom"
        : mode === "remote"
          ? "remote"
          : mode === "hybrid"
            ? "hybrid"
            : "local";
    state.wizardCompileMode = next;
    if (next === "remote" || next === "hybrid") ensureWizardRemoteNodes();
    if (userInitiated) {
      const saved = getSavedBackendModeInfo();
      const remoteDirty = next !== "local" && state.wizardTouched.has("remote_fields");
      if (saved && saved.mode === next && !remoteDirty && !state.wizardTouched.has("elan_home")) {
        state.wizardTouched.delete("compile_mode");
      } else {
        state.wizardTouched.add("compile_mode");
      }
      state.wizardRemoteTestedOk = false;
      state.wizardRemoteTestMsg = "";
      state.wizardRemoteTestDetail = null;
      if (next === "remote" && !state.wizardTouched.has("skip_cache")) {
        const sc = $("wiz-skip-cache");
        if (sc) sc.checked = true;
      } else if (next !== "remote" && !state.wizardTouched.has("skip_cache")) {
        const sc = $("wiz-skip-cache");
        if (sc) sc.checked = false;
      }
    }
    if (next === "remote" || next === "hybrid") renderWizardRemoteNodes();
    renderStep1Triage();
    if (state.wizardStep === 4) renderWizardSummary();
  }

  function validateWizardRemoteNodes() {
    const nodes = ensureWizardRemoteNodes();
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const label = n.id ? `'${n.id}'` : `Computer ${i + 1}`;
      if (n.transport !== "ssh") {
        if (!String(n.url || "").trim()) {
          return `Step 1: Enter the worker address for ${label} (e.g. http://127.0.0.1:8790 via SSH tunnel, or a private LAN/Tailscale URL).`;
        }
      } else {
        if (!String(n.host || "").trim()) {
          return `Step 1: Enter the SSH address or alias for ${label}.`;
        }
        if (!String(n.remote_fc_dir || "").trim()) {
          return `Step 1: Enter the formal-conjectures folder path on ${label}.`;
        }
      }
    }
    return "";
  }

  async function testWizardRemoteBackend(backendOverride = null) {
    const btn = $("btn-wiz-test-remote");
    const statusEl = $("wiz-remote-test-status");
    if (!backendOverride) {
      const errMsg = validateWizardRemoteNodes();
      if (errMsg) {
        state.wizardRemoteTestedOk = false;
        state.wizardRemoteTestMsg = errMsg.replace(/^Step 1:\s*/, "");
        state.wizardRemoteTestDetail = null;
        renderStep1Triage();
        return;
      }
    }

    const backend = backendOverride || buildWizardBackendPayload();
    const reqSeq = ++state.wizardBackendTestReqSeq;
    const wsEpoch = state.workspaceEpoch;
    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = "Testing connections and checking Lean 4 across configured machines...";
    try {
      const { ok, data } = await api("POST", "/api/wizard/test-backend", { backend });
      if (reqSeq !== state.wizardBackendTestReqSeq || wsEpoch !== state.workspaceEpoch) return;
      const hc = (data && data.health) || {};
      const passed = Boolean(ok && data && data.ok);
      state.wizardRemoteTestedOk = passed;
      state.wizardRemoteTestDetail = hc;
      const hcMsg = String(hc.message || "").trim();
      const hcErr = String(hc.error || "").trim();
      const lat =
        hc.latency_ms != null && !/\b\d+\s*ms\b/i.test(hcMsg)
          ? ` (${Number(hc.latency_ms).toFixed(0)}ms)`
          : "";
      const hcMaxSlots = Number(hc.max_slots ?? hc.total_slots ?? 0);
      const slots =
        hcMaxSlots > 0 && !/\bslots?\b/i.test(hcMsg)
          ? ` · ${hc.free_slots ?? 0}/${hcMaxSlots} compile slot(s) free`
          : "";
      const nCount = ensureWizardRemoteNodes().length;
      const scopeLabel =
        state.wizardCompileMode === "hybrid"
          ? `hybrid pool (this computer + ${nCount} remote computer${nCount === 1 ? "" : "s"})`
          : `${nCount} remote computer${nCount === 1 ? "" : "s"}`;
      state.wizardRemoteTestMsg = passed
        ? `✓ Connected to ${scopeLabel} — ${hcMsg || "Lean 4 ready"}${slots}${lat}`
        : `Connection failed: ${hcMsg || hcErr || (data && data.error) || "could not reach configured computer(s)"}${lat}`;
      if (statusEl) {
        statusEl.textContent = passed
          ? "Compute machine(s) verified."
          : "Check machine details, SSH keys, or compile-worker status and retry.";
      }
      renderStep1Triage();
    } catch (err) {
      if (reqSeq !== state.wizardBackendTestReqSeq || wsEpoch !== state.workspaceEpoch) return;
      state.wizardRemoteTestedOk = false;
      state.wizardRemoteTestDetail = null;
      state.wizardRemoteTestMsg = `Test failed: ${err.message}`;
      if (statusEl) statusEl.textContent = "Connection test failed.";
      renderStep1Triage();
    } finally {
      if (btn && reqSeq === state.wizardBackendTestReqSeq) {
        btn.disabled = Boolean(state.wizardSavingStep1);
      }
    }
  }

  async function verifyWizardGithubSsh({ silent = false } = {}) {
    const modeEl = getWizModeEl();
    const subMode = modeEl ? modeEl.value : "site";
    const handle = getVal("wiz-handle").trim();
    const keyPath = getVal("wiz-ssh-path").trim();

    if (subMode === "pr" || !handle) {
      state.wizardGhVerify = null;
      state.wizardGhVerifyLoading = false;
      renderStep2GuidedCard();
      return;
    }

    const reqSeq = ++state.wizardGhVerifyReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.wizardGhVerifyLoading = true;
    renderStep2GuidedCard();
    try {
      const { ok, data } = await api("POST", "/api/wizard/verify-github-ssh", {
        handle,
        key_path: keyPath,
      });
      if (reqSeq !== state.wizardGhVerifyReqSeq || wsEpoch !== state.workspaceEpoch) return;
      state.wizardGhVerifyLoading = false;
      if (ok && data && data.ok) {
        state.wizardGhVerify = data;
        if (data.key_present_on_disk) {
          state.wizardSshReady = true;
          if (data.key_path && !state.wizardTouched.has("ssh_path")) {
            setVal("wiz-ssh-path", data.key_path);
          }
          if (data.public_key) {
            setText("wiz-ssh-pub", data.public_key);
            toggleHidden("wiz-ssh-pub-wrap", false);
          }
        } else {
          state.wizardSshReady = false;
          setText("wiz-ssh-pub", "");
          toggleHidden("wiz-ssh-pub-wrap", true);
        }
        const sshBadge = $("wiz-ssh-status-badge");
        if (sshBadge) {
          if (data.on_github) {
            sshBadge.textContent = "Verified on GitHub";
            sshBadge.className = "badge badge-ok";
          } else if (data.key_present_on_disk) {
            sshBadge.textContent = data.offline ? "Ready on disk (offline)" : "On disk — add to GitHub";
            sshBadge.className = "badge badge-warn";
          } else {
            sshBadge.textContent = "Not created yet";
            sshBadge.className = "badge badge-warn";
          }
        }
        if (!silent) {
          toast(
            data.on_github
              ? `Verified SSH key on github.com/${data.handle}.keys.`
              : data.message || "Key not found on GitHub yet.",
            data.on_github ? "ok" : "warn"
          );
        }
      }
    } catch (err) {
      if (reqSeq !== state.wizardGhVerifyReqSeq || wsEpoch !== state.workspaceEpoch) return;
      state.wizardGhVerifyLoading = false;
      state.wizardGhVerify = {
        ok: false,
        handle,
        key_present_on_disk: state.wizardSshReady,
        on_github: false,
        offline: true,
        message: err.message,
      };
      if (!silent && !err.handled) toast(`GitHub verification error: ${err.message}`, "warn");
    } finally {
      if (reqSeq === state.wizardGhVerifyReqSeq) {
        state.wizardGhVerifyLoading = false;
        renderStep2GuidedCard();
      }
    }
  }

  function renderStep2GuidedCard() {
    const card = $("wiz-gh-guided-card");
    const editDetails = $("wiz-gh-edit-details");
    if (!card) return;

    const handle = getVal("wiz-handle").trim();
    const modeEl = getWizModeEl();
    const subMode = modeEl ? modeEl.value : "site";
    const keyPath = getVal("wiz-ssh-path").trim();
    const keyName = keyPath ? keyPath.split(/[\\/]/).pop() : "oma_lefttosolve_ed25519";
    const v = state.wizardGhVerify;

    toggleHidden("wiz-ssh-box", subMode !== "site");

    if (!handle) {
      if (editDetails) editDetails.open = true;
      card.innerHTML = `<div class="action-card warn-card">
        <div class="action-card-title">
          <strong>Enter your GitHub username below</strong>
          <span class="badge badge-warn">Action Needed</span>
        </div>
        <p>We could not auto-detect your GitHub handle. Enter it below — we'll check it automatically.</p>
      </div>`;
      syncWizardProgressUi();
      return;
    }

    if (subMode === "pr") {
      card.innerHTML = `<div class="ready-card">
        <strong>✓ Ready to submit via Pull Requests as @${esc(handle)}</strong>
        <p>Pull Request mode (<code>pr</code>) does not require an SSH key. Nothing else to do here — click <strong>Continue</strong> below (or expand the section below to switch to faster signed direct uploads).</p>
      </div>`;
      syncWizardProgressUi();
      return;
    }

    const sshKeygenCheck =
      state.doctor && Array.isArray(state.doctor.checks)
        ? state.doctor.checks.find((c) => c && c.id === "ssh_keygen" && c.status === "err")
        : null;
    const sshKeygenWarnHtml = sshKeygenCheck
      ? `<div class="action-card warn-card mt-8">
          <div class="action-card-title">
            <strong>OpenSSH (<code>ssh-keygen</code>) not found</strong>
            <span class="badge badge-warn">Needed for signed uploads</span>
          </div>
          <p class="small">${esc(sshKeygenCheck.message || "Install OpenSSH to create a signing key, or switch to Pull Request mode below (no key needed).")}</p>
          <div class="btn-row">
            <button type="button" class="btn btn-secondary btn-sm" data-wiz-use-pr="1">Switch to Pull Request Mode instead</button>
          </div>
        </div>`
      : "";

    if (state.wizardGhVerifyLoading) {
      card.innerHTML = `<div class="info-callout">
        <strong>Checking GitHub for @${esc(handle)}...</strong>
        <p class="small muted">Verifying whether your local SSH signing key is already published at <code>github.com/${esc(handle)}.keys</code>.</p>
      </div>${sshKeygenWarnHtml}`;
      syncWizardProgressUi();
      return;
    }

    if (v && v.handle === handle && v.on_github) {
      card.innerHTML = `<div class="ready-card">
        <strong>✓ Ready to submit as @${esc(handle)}</strong>
        <p>Your SSH Authentication Key (<code class="mono">${esc(keyName)}</code>) is verified live on <a href="https://github.com/${esc(handle)}.keys" target="_blank" rel="noopener noreferrer">github.com/${esc(handle)}.keys</a>. Fast signed direct uploads (<code>site</code> mode) are ready — <strong>nothing else needed on this step.</strong></p>
      </div>`;
      syncWizardProgressUi();
      return;
    }

    if (v && v.handle_not_found) {
      if (editDetails) editDetails.open = true;
      card.innerHTML = `<div class="action-card">
        <div class="action-card-title">
          <strong>GitHub account "@${esc(handle)}" was not found</strong>
          <span class="badge badge-err">Check Handle</span>
        </div>
        <p>Double-check your GitHub username below — we'll re-check automatically.</p>
      </div>`;
      syncWizardProgressUi();
      return;
    }

    const hasLocalKey = Boolean((v && v.key_present_on_disk) || state.wizardSshReady);
    const pubKey =
      (v && v.public_key) ||
      ($("wiz-ssh-pub") ? $("wiz-ssh-pub").textContent.trim() : "");

    if (!hasLocalKey) {
      card.innerHTML = `<div class="action-card guide-card">
        <div class="action-card-title">
          <strong>Create your digital signing key for @${esc(handle)}</strong>
          <span class="badge badge-accent">1 Click</span>
        </div>
        <p>LeftToSolve signs your verified proofs with a personal SSH key on your GitHub account so credit goes straight to you — no passwords needed.</p>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-sm" data-wiz-create-ssh="1">Create Signing Key</button>
          <button type="button" class="btn btn-secondary btn-sm" data-wiz-use-pr="1">Use Pull Requests instead (no key needed)</button>
        </div>
      </div>${sshKeygenWarnHtml}`;
      syncWizardProgressUi();
      return;
    }

    if (v && v.offline) {
      card.innerHTML = `<div class="action-card warn-card">
        <div class="action-card-title">
          <strong>Local SSH key found for @${esc(handle)} (could not reach GitHub)</strong>
          <span class="badge badge-warn">Offline Check</span>
        </div>
        <p>${esc(v.message || "Could not reach github.com right now.")} Make sure your public key is added at <a href="https://github.com/settings/ssh/new" target="_blank" rel="noopener noreferrer">github.com/settings/ssh/new</a> as an <strong>Authentication Key</strong>, or retry when online.</p>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-sm" data-wiz-verify-ssh="1">Retry GitHub Verification</button>
          ${pubKey ? `<button type="button" class="btn btn-secondary btn-sm" data-copy-cmd="${esc(pubKey)}">Copy Public Key</button>` : ""}
        </div>
      </div>`;
      syncWizardProgressUi();
      return;
    }

    // Local key exists on disk, NOT yet published on github.com/<handle>.keys
    card.innerHTML = `<div class="action-card warn-card">
      <div class="action-card-title">
        <strong>Add your SSH key to GitHub (@${esc(handle)})</strong>
        <span class="badge badge-warn">3 Quick Steps</span>
      </div>
      <p>Your signing key (<code class="mono">${esc(keyName)}</code>) is ready on disk, but it is not listed at <a href="https://github.com/${esc(handle)}.keys" target="_blank" rel="noopener noreferrer">github.com/${esc(handle)}.keys</a> yet.</p>
      <ol class="guided-steps">
        <li>
          Copy your public key:
          <div class="btn-row">
            <button type="button" class="btn btn-primary btn-sm" data-copy-cmd="${esc(pubKey)}">Copy Public Key</button>
          </div>
        </li>
        <li>
          Open GitHub SSH settings, choose <strong>Key type: Authentication Key</strong>, paste the key, and save:
          <div class="btn-row">
            <a class="btn btn-secondary btn-sm" href="https://github.com/settings/ssh/new" target="_blank" rel="noopener noreferrer">Open github.com/settings/ssh/new ↗</a>
          </div>
        </li>
        <li>
          Click below so we verify it is live on GitHub:
          <div class="btn-row">
            <button type="button" class="btn btn-primary btn-sm" data-wiz-verify-ssh="1">Verify Key on GitHub</button>
            <button type="button" class="btn btn-ghost btn-sm" data-wiz-use-pr="1">Switch to PR Mode instead</button>
          </div>
        </li>
      </ol>
    </div>`;
    syncWizardProgressUi();
  }

  function getWizardStepStatuses() {
    const doc = state.doctor;
    const isSetupReady = isWizardAlreadyConfigured();
    const usesRemote = state.wizardCompileMode === "remote" || state.wizardCompileMode === "hybrid";
    const { blocking, passing } = getStep1HostChecks();
    const backendWarnings = !isStep1Switching()
      ? passing.filter((c) => {
          const cid = String((c && c.id) || "");
          return (cid === "backend" || cid.startsWith("backend_node_")) && c && c.status === "err";
        })
      : [];

    // Step 1 status
    let s1 = isSetupReady ? "done" : "pending";
    let s1Msg = "Checking host tools...";
    let s1Blocker = "";
    if (doc) {
      if (blocking.length > 0) {
        s1 = "err";
        const hasOnlyLake = blocking.length === 1 && blocking[0].id === "lake";
        s1Blocker = hasOnlyLake
          ? "Step 1: Install or locate Lean 4 above (or switch to Admiral mode)."
          : `Step 1: Complete ${blocking.length} quick setup step${blocking.length === 1 ? "" : "s"} above.`;
        s1Msg = hasOnlyLake
          ? "Locate or install Lean 4 above and click Check Again (or switch to Admiral)."
          : `Complete ${blocking.length} quick setup step${blocking.length === 1 ? "" : "s"} above to continue.`;
      } else if (isUsingPreservedCustomPlugin()) {
        s1 = "done";
        s1Msg = `✓ Custom compute plugin (${state.wizardPreservedBackend.provider}) active.`;
      } else if (usesRemote) {
        const nodeErr = validateWizardRemoteNodes();
        if (nodeErr) {
          s1 = "err";
          s1Blocker = nodeErr;
          s1Msg = nodeErr;
        } else if (state.wizardRemoteTestedOk) {
          const nCount = ensureWizardRemoteNodes().length;
          s1 = "done";
          s1Msg =
            state.wizardCompileMode === "hybrid"
              ? `✓ Connected (this computer + ${nCount} other computer${nCount === 1 ? "" : "s"}) — ready to continue.`
              : `✓ Connected (${nCount} other computer${nCount === 1 ? "" : "s"}) — ready to continue.`;
        } else {
          s1 = "warn";
          s1Msg = isWizardAlreadyConfigured()
            ? "Ready — connections will be verified automatically when you save."
            : "Ready — optional connection check above, or continue to GitHub.";
        }
      } else {
        s1 = "done";
        s1Msg = isWizardAlreadyConfigured()
          ? "✓ Ready to switch to Starfighter (On this computer)."
          : "✓ Proof checker ready on this computer — click Continue.";
      }
    }

    // Step 2 status
    const handle = getVal("wiz-handle").trim();
    const modeEl = getWizModeEl();
    const subMode = modeEl ? modeEl.value : "site";
    const v = state.wizardGhVerify;
    let s2 = "pending";
    let s2Msg = "";
    let s2Blocker = "";
    if (!doc) {
      s2 = isSetupReady ? "done" : "pending";
      s2Blocker = "";
      s2Msg = "Checking GitHub setup...";
    } else if (!handle) {
      s2 = "err";
      s2Blocker = "Step 2: Enter your GitHub handle.";
      s2Msg = "Enter your GitHub handle to continue.";
    } else if (subMode === "pr") {
      s2 = "done";
      s2Msg = `✓ Pull Request mode ready for @${handle}.`;
    } else if (state.wizardGhVerifyLoading) {
      s2 = isSetupReady && state.wizardSshReady ? "done" : "pending";
      s2Msg = `Checking github.com/${handle}.keys...`;
    } else if (v && v.handle_not_found) {
      s2 = "err";
      s2Blocker = `Step 2: GitHub user '@${handle}' was not found.`;
      s2Msg = s2Blocker;
    } else if (v && v.handle === handle && v.on_github) {
      s2 = "done";
      s2Msg = `✓ Verified live on GitHub (@${handle}) — click Continue.`;
    } else if (state.wizardSshReady || (v && v.key_present_on_disk)) {
      s2 = isSetupReady && !v && state.wizardSshReady ? "done" : "warn";
      s2Msg = "Add your key to GitHub & click Verify (or continue and add it before submitting).";
    } else {
      s2 = "warn";
      s2Msg = "Create your SSH key above (or continue to auto-generate during setup).";
    }

    // Step 3 status — only mark green after user visits Step 3 (or workspace already initialized)
    const isInit = Boolean((state.overview && state.overview.initialized) || state.wizardProvisionDone);
    const rawW = String(getVal("wiz-workers", "4") || "").trim();
    const wNum = Number(rawW);
    const wValid = rawW !== "" && Number.isInteger(wNum) && wNum >= 1 && wNum <= 64;
    const rawSub = String(getVal("wiz-submitters", "1") || "").trim().toLowerCase();
    const subIsAuto = rawSub === "auto" || Boolean(state.wizardSubmittersAuto && !state.wizardTouched.has("submitters"));
    const subNum = Number(rawSub);
    const subValid = subIsAuto || (rawSub !== "" && Number.isInteger(subNum) && subNum >= 1 && subNum <= 64);
    const s3Valid = wValid && subValid;
    let s3 = !s3Valid ? "err" : (state.wizardVisitedSteps.has(3) || isInit ? "done" : "pending");
    let s3Msg = !wValid
      ? "Enter an integer between 1 and 64 parallel solvers."
      : !subValid
        ? "Enter an integer between 1 and 64 background submitters (or auto)."
        : `✓ ${wNum} solver(s) on ${state.wizardSpeed} mode — ready to review.`;

    // Step 4 status
    let s4 = isInit ? "done" : "pending";
    let s4Msg = state.provJobId
      ? "Setting up your workspace — live progress shown above."
      : isInit
        ? "✓ Workspace ready — click Continue to start solving."
        : 'Click "Set Up Workspace" above to build your workspace and prompts.';

    // Step 5 status
    const launch = computeWizardStep5State();
    let s5 = isInit && launch.servicesUp ? "done" : "pending";
    let s5Msg = "";
    if (!isInit) {
      s5Msg = "Set up your workspace in Step 4 first.";
    } else if (launch.active === "a") {
      s5Msg = "Step A: Click Start Background Services above.";
    } else if (launch.active === "b") {
      s5Msg = launch.cliOnlyOverseer
        ? "Step B: Click Start Overseer above (or Launch Solvers to start it automatically)."
        : "Step B: Copy & paste your Active Overseer prompt first.";
    } else if (launch.active === "c") {
      if (launch.autoLaunchPools.length > 0) {
        s5Msg = "Step C: Click Launch Solvers Automatically above.";
      } else {
        s5Msg = "Step C: Copy your Solver prompts above, or open the dashboard.";
      }
    } else {
      s5Msg = "✓ All set — open your Fleet Dashboard to monitor live progress.";
    }

    return {
      1: { status: s1, msg: s1Msg, blocker: s1Blocker },
      2: { status: s2, msg: s2Msg, blocker: s2Blocker },
      3: { status: s3, msg: s3Msg, blocker: s3 === "err" ? s3Msg : "" },
      4: { status: s4, msg: s4Msg, blocker: "" },
      5: { status: s5, msg: s5Msg, blocker: "" },
    };
  }

  function getWizardMaxReachableStep(statuses) {
    if (isWizardAlreadyConfigured()) return 5;
    if (statuses[1].blocker) return 1;
    if (statuses[2].blocker) return 2;
    if (statuses[3].blocker) return 3;
    return 4;
  }

  function syncWizardProgressUi() {
    const statuses = getWizardStepStatuses();
    const cur = state.wizardStep;
    const isSetupReady = isWizardAlreadyConfigured();
    const maxStep = getWizardMaxReachableStep(statuses);

    document.querySelectorAll("#wiz-stepper .step").forEach((el) => {
      const n = Number(el.dataset.step);
      const rawSt = statuses[n] ? statuses[n].status : "pending";
      const futureUnvisited = n > cur && !state.wizardVisitedSteps.has(n) && !isSetupReady;
      const st = futureUnvisited ? "pending" : rawSt;
      const locked = n > maxStep;
      const jumpable = isSetupReady && n !== cur;
      el.classList.toggle("active", n === cur);
      el.classList.toggle("done", n !== cur && !locked && st === "done");
      el.classList.toggle("step-warn", n !== cur && !locked && st === "warn");
      el.classList.toggle("step-err", n !== cur && !locked && st === "err");
      el.classList.toggle("step-locked", locked);
      el.classList.toggle("step-jumpable", jumpable);
      el.title = jumpable ? `Jump to Step ${n}` : "";
      const stepItem = el.querySelector(".step-item");
      if (stepItem) {
        if (n === cur) stepItem.setAttribute("aria-current", "step");
        else stepItem.removeAttribute("aria-current");
        stepItem.setAttribute("tabindex", !locked && jumpable ? "0" : "-1");
        stepItem.setAttribute("aria-disabled", !locked && jumpable ? "false" : "true");
      }
      const numEl = el.querySelector(".step-num");
      if (numEl) {
        if (n === cur) numEl.textContent = String(n);
        else if (locked) numEl.textContent = String(n);
        else if (st === "done") numEl.textContent = "✓";
        else if (st === "err" || st === "warn") numEl.textContent = "!";
        else numEl.textContent = String(n);
      }
    });

    const curInfo = statuses[cur] || { status: "pending", msg: "" };
    const hintEl = $("wiz-footer-hint");
    const prevBtn = $("btn-wiz-prev");
    if (prevBtn) prevBtn.disabled = cur === 1;
    const nextBtn = $("btn-wiz-next");

    if (cur === 1 && isSetupReady) {
      const switching = isStep1Switching();
      if (hintEl) {
        let hText = "";
        let hCls = "ok";
        if (switching) {
          if (statuses[1].blocker) {
            hText = statuses[1].blocker;
            hCls = "err";
          } else {
            hText = "Ready to switch proof checker — GitHub and workspace settings will stay intact.";
            hCls = "ok";
          }
        } else {
          hText = "✓ Already configured — pick another option above to switch, or click any step above to edit.";
          hCls = "ok";
        }
        hintEl.textContent = hText;
        hintEl.title = hText;
        hintEl.className = `wizard-footer-status ${hCls}`;
      }
      if (nextBtn) {
        nextBtn.classList.remove("hidden");
        if (switching) {
          nextBtn.textContent = state.wizardSavingStep1 ? "Saving..." : "Save & Switch Proof Checker";
          nextBtn.disabled = Boolean(statuses[1].blocker) || state.wizardSavingStep1;
          nextBtn.classList.toggle("btn-primary", !nextBtn.disabled);
          nextBtn.classList.toggle("btn-secondary", nextBtn.disabled);
        } else {
          nextBtn.textContent = "Done — Open Dashboard";
          nextBtn.disabled = false;
          nextBtn.classList.add("btn-primary");
          nextBtn.classList.remove("btn-secondary");
        }
      }
    } else {
      if (hintEl) {
        hintEl.textContent = curInfo.msg || "";
        hintEl.title = curInfo.msg || "";
        hintEl.className = "wizard-footer-status";
        if (curInfo.status === "done") hintEl.classList.add("ok");
        else if (curInfo.status === "warn") hintEl.classList.add("warn");
        else if (curInfo.status === "err") hintEl.classList.add("err");
      }
      if (nextBtn) {
        const curBlockedNext = cur < 5 && cur + 1 > maxStep;
        const deferToProvision = cur === 4 && !isSetupReady;
        const launch = cur === 5 ? computeWizardStep5State() : null;
        const deferStep5 =
          cur === 5 &&
          !(launch.servicesUp && launch.overseerDone && (launch.allSolversDone || launch.solvers.length === 0));
        // Keep #btn-wiz-next occupying its slot on uninitialized Step 4 so #wiz-footer-hint does not jump.
        nextBtn.classList.remove("hidden");
        nextBtn.textContent = deferToProvision
          ? "Set Up Workspace Above"
          : WIZ_NEXT_LABELS[cur] || "Continue →";
        nextBtn.disabled = deferToProvision || curBlockedNext;
        const makePrimary = !deferToProvision && !curBlockedNext && !deferStep5;
        nextBtn.classList.toggle("btn-primary", makePrimary);
        nextBtn.classList.toggle("btn-secondary", !makePrimary);
      }
    }

    // Step 4 blocker gate
    if (cur === 4) {
      const blockers = [];
      if (statuses[1].blocker) blockers.push({ step: 1, text: statuses[1].blocker });
      if (statuses[2].blocker) blockers.push({ step: 2, text: statuses[2].blocker });
      if (statuses[3].blocker) blockers.push({ step: 3, text: statuses[3].blocker });
      const blockerBox = $("wiz-prov-blocker");
      const provBtn = $("btn-wiz-provision");
      if (blockerBox) {
        if (blockers.length > 0) {
          blockerBox.classList.remove("hidden");
          blockerBox.innerHTML = `<div class="action-card-title"><strong>Resolve before setting up workspace</strong><span class="badge badge-err">${blockers.length} blocker(s)</span></div>` +
            blockers
              .map(
                (b) =>
                  `<div class="btn-row"><span>${esc(b.text)}</span><button type="button" class="btn btn-secondary btn-xs" data-wiz-goto-step="${b.step}">← Go to Step ${b.step}</button></div>`
              )
              .join("");
        } else {
          blockerBox.classList.add("hidden");
          blockerBox.innerHTML = "";
        }
      }
      if (provBtn && !state.provJobId) {
        provBtn.disabled = blockers.length > 0;
      }
      const isRemoteCustom =
        isUsingPreservedCustomPlugin() && isBackendRemoteOnly(state.wizardPreservedBackend);
      const effectiveAutoSkip =
        (state.wizardCompileMode === "remote" || isRemoteCustom) &&
        (!state.wizardTouched.has("skip_cache") || getChecked("wiz-skip-cache", false));
      toggleHidden("wiz-remote-cache-note", !effectiveAutoSkip);
    }
  }

  function renderPortablePathGuidance() {
    const box = $("wiz-path-guidance");
    const pre = $("wiz-path-snippet");
    if (!box || !pre) return;
    if (!state.portableBinDir || state.cliOnPath) {
      box.classList.add("hidden");
      pre.textContent = "";
      return;
    }
    const isWin = isWindowsHost();
    const snippet = isWin
      ? `$env:PATH = "${state.portableBinDir};" + $env:PATH`
      : `export PATH="${state.portableBinDir}:$PATH"`;
    pre.textContent = snippet;
    box.classList.remove("hidden");
  }

  function setWizardStep(step, { force = false } = {}) {
    hideHelpPopover();
    const s = Math.max(1, Math.min(5, Number(step)));
    if (!force && s > state.wizardStep) {
      const statuses = getWizardStepStatuses();
      const maxStep = getWizardMaxReachableStep(statuses);
      if (s > maxStep) {
        const reason =
          (statuses[maxStep] && (statuses[maxStep].blocker || statuses[maxStep].msg)) ||
          `Complete Step ${maxStep} first.`;
        toast(reason, "warn");
        return;
      }
    }
    state.wizardStep = s;
    state.wizardVisitedSteps.add(s);
    setText("wiz-step-badge", `Step ${s} of 5`);
    document.querySelectorAll(".wiz-pane").forEach((pane) => {
      pane.classList.toggle("active", Number(pane.dataset.wizPane) === s);
    });
    const wizBody = $("wiz-body");
    if (wizBody) wizBody.scrollTop = 0;
    const prevBtn = $("btn-wiz-prev");
    if (prevBtn) prevBtn.disabled = s === 1;
    if (s === 1) {
      renderStep1Triage();
    }
    if (s === 2) {
      renderStep2GuidedCard();
      const handle = getVal("wiz-handle").trim();
      const modeEl = getWizModeEl();
      const subMode = modeEl ? modeEl.value : "site";
      const keyPath = getVal("wiz-ssh-path").trim();
      const alreadyChecked =
        state.wizardGhVerify &&
        state.wizardGhVerify.handle === handle &&
        !state.wizardGhVerify.offline &&
        (!keyPath || !state.wizardGhVerify.key_path || state.wizardGhVerify.key_path === keyPath);
      if (subMode === "site" && handle && !alreadyChecked && !state.wizardGhVerifyLoading) {
        verifyWizardGithubSsh({ silent: true });
      }
    }
    if (s === 3 && !state.harnesses.length) {
      loadWizardHarnesses();
    }
    if (s === 4) {
      renderWizardSummary();
      checkActiveProvisionJob();
    }
    if (s === 5) loadWizardStep5();
    syncWizardProgressUi();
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
      if (data && data.harness_models && typeof data.harness_models === "object") {
        state.harnessModels = data.harness_models;
      }
      renderWizardHarnesses(list);
      populateWizardModelDatalist();
    } catch (err) {
      if (reqSeq !== state.harnessesReqSeq || wsEpoch !== state.workspaceEpoch) return;
      wrap.innerHTML = `<div class="small muted">Could not probe harnesses: ${esc(err.message)}</div>`;
    }
  }

  function renderWizardHarnesses(list) {
    const wrap = $("wiz-harnesses-list");
    const otherWrap = $("wiz-other-harnesses-list");
    const otherDetails = $("wiz-other-harnesses-details");
    const otherSummary = $("wiz-other-harnesses-summary");
    if (!wrap) return;
    const prevBoxes = document.querySelectorAll(
      '#wiz-harnesses-list input[type="checkbox"][data-harness], #wiz-other-harnesses-list input[type="checkbox"][data-harness]'
    );
    const prevChecked = new Set();
    prevBoxes.forEach((cb) => {
      if (cb.checked) prevChecked.add(cb.getAttribute("data-harness"));
    });
    const hasPrev = prevBoxes.length > 0;

    if (!list.length) {
      wrap.innerHTML = `<div class="small muted">No harness detectors returned results.</div>`;
      if (otherDetails) otherDetails.classList.add("hidden");
      return;
    }

    const selectedWizHarness = getVal("wiz-harness", "");
    const hasConfig = Boolean(
      (state.doctor && state.doctor.has_config) ||
      (state.overview && state.overview.has_config)
    );
    const renderItem = (h) => {
      const hid = String(h.id || h.harness || "");
      const label = String(h.display_name || harnessLabel(hid));
      const installed = Boolean(h.installed);
      const registered = Boolean(h.mcp_registered || h.registered);
      const configured = Boolean(h.configured_in_fleet);
      const checked = hasPrev
        ? prevChecked.has(hid)
        : installed || configured || (hasConfig && hid === selectedWizHarness);
      const instBadge = installed
        ? `<span class="badge badge-ok">Detected</span>`
        : `<span class="badge badge-muted">Not installed</span>`;
      const scopeTxt =
        h.registered_scope && h.registered_scope !== "none" ? ` (${h.registered_scope})` : "";
      const regBadge = registered
        ? `<span class="badge badge-accent">Connected${esc(scopeTxt)}</span>`
        : "";
      const tipAttr = h.detection_source ? ` title="${esc(h.detection_source)}"` : "";
      return `<div class="check-row"${tipAttr}>
        <label class="checkbox-row">
          <input type="checkbox" data-harness="${esc(hid)}"${checked ? " checked" : ""}>
          <strong>${esc(label)}</strong>
          ${instBadge}
          ${regBadge}
        </label>
      </div>`;
    };

    const primary = list.filter((h) => Boolean(h.installed || h.configured_in_fleet || h.mcp_registered));
    const secondary = list.filter((h) => !primary.includes(h));

    if (primary.length > 0) {
      wrap.innerHTML = primary.map(renderItem).join("");
      if (otherDetails && otherWrap && otherSummary) {
        if (secondary.length > 0) {
          otherDetails.classList.remove("hidden");
          otherSummary.textContent = `Show ${secondary.length} other supported AI app${secondary.length === 1 ? "" : "s"} (not detected on this computer)`;
          otherWrap.innerHTML = secondary.map(renderItem).join("");
        } else {
          otherDetails.classList.add("hidden");
          otherWrap.innerHTML = "";
        }
      }
    } else {
      wrap.innerHTML = list.map(renderItem).join("");
      if (otherDetails) otherDetails.classList.add("hidden");
      if (otherWrap) otherWrap.innerHTML = "";
    }
    syncWizardDefaultHarnessFromChecked();
    if (state.wizardStep === 5) renderWizardStep5State();
  }

  function syncWizardDefaultHarnessFromChecked() {
    if (state.wizardTouched.has("harness")) return;
    const hasConfig = Boolean(
      (state.doctor && state.doctor.has_config) ||
      (state.overview && state.overview.has_config)
    );
    if (hasConfig) return;
    const checked = getSelectedWizardHarnesses();
    setVal("wiz-harness", checked.length === 1 ? checked[0] : "generic-mcp");
  }

  function getSelectedWizardHarnesses() {
    return Array.from(
      document.querySelectorAll(
        '#wiz-harnesses-list input[type="checkbox"][data-harness]:checked, #wiz-other-harnesses-list input[type="checkbox"][data-harness]:checked'
      )
    )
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
    const manualList = [];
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
            const isManual = Boolean(
              data.manual_paste ||
                data.manual_required ||
                (!data.written && !data.already_registered)
            );
            if (isManual) {
              manualList.push(data.message ? `${h}: ${data.message}` : `${h} (manual snippet required)`);
            } else {
              const suffix = data.already_registered ? "already registered" : "registered";
              okList.push(`${h} (${suffix})`);
            }
          } else {
            errList.push(`${h}: ${(data && data.error) || "failed"}`);
          }
        } catch (err) {
          if (wsEpoch !== state.workspaceEpoch) return;
          errList.push(`${h}: ${err.message}`);
        }
      }
      const parts = [];
      if (okList.length) parts.push(`Connected: ${okList.join(", ")}`);
      if (manualList.length) parts.push(`Manual step: ${manualList.join("; ")}`);
      if (errList.length) parts.push(`Errors: ${errList.join("; ")}`);
      toggleHidden("wiz-mcp-status", false);
      setText("wiz-mcp-status", parts.join(" | ") || "Done.");
      if (errList.length) {
        toast(`MCP registration finished with errors: ${errList.join("; ")}`, "warn");
      } else if (manualList.length) {
        toast(`Manual MCP setup needed for: ${manualList.join("; ")}`, "warn");
      } else {
        toast(`Registered MCP server for ${okList.length} harness(es).`, "ok");
      }
      await loadWizardHarnesses();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function locateExistingElanFolder() {
    try {
      const { ok, data } = await api("POST", "/api/workspace/browse", {
        initial_dir: state.wizardElanHome || state.workspaceRoot || "",
        title: "Select your existing Lean 4 (elan) folder",
      });
      if (!ok || !data || data.cancelled || !data.path) return;
      await loadWizardData({ elanHomeOverride: String(data.path) });
    } catch (err) {
      if (!err.handled) toast(`Could not open folder picker: ${err.message}`, "err");
    }
  }

  async function loadWizardData({ elanHomeOverride = null } = {}) {
    setText("wiz-doc-summary", "Checking...");

    // Instantly hydrate Step 3 hardware & profiles from cached overview while doctor probes run
    if (state.overview && state.overview.audit && state.overview.audit.host && !state.doctor) {
      const h = state.overview.audit.host;
      if (!state.wizardTouched.has("workspace")) {
        setVal("wiz-workspace", state.overview.workspace_root || "");
      }
      if (!state.wizardTouched.has("handle") && state.overview.github_handle) {
        setVal("wiz-handle", state.overview.github_handle);
      }
      const modeElInit = getWizModeEl();
      if (!state.wizardTouched.has("sub_mode") && modeElInit && state.overview.submission_mode) {
        modeElInit.value = state.overview.submission_mode === "pr" ? "pr" : "site";
      }
      const hwEl = $("wiz-hw-summary");
      if (hwEl) {
        hwEl.innerHTML =
          `${esc(formatPlatformLabel(h.platform))} &middot; ${esc(h.cpus)} CPUs &middot; ` +
          `<strong>${esc(Number(h.ram_total_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.ram_avail_gb || 0).toFixed(1))} GiB free)`;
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
    const effectiveElan =
      elanHomeOverride !== null ? String(elanHomeOverride || "").trim() : String(state.wizardElanHome || "").trim();
    const docUrl = effectiveElan
      ? `/api/doctor?elan_home=${encodeURIComponent(effectiveElan)}`
      : "/api/doctor";
    try {
      const { data } = await api("GET", docUrl);
      if (reqSeq !== state.doctorReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (data.workspace_root) state.workspaceRoot = String(data.workspace_root);
      if (data.elan_override_error) {
        toast(data.elan_override_error, "warn");
      } else if (effectiveElan && data.has_local_lake && data.elan_home) {
        const prevElan = String(state.wizardElanHome || "").trim();
        state.wizardElanHome = String(data.elan_home);
        if (elanHomeOverride !== null) {
          if (state.wizardElanHome !== prevElan) {
            state.wizardTouched.add("elan_home");
          }
          toast(`Found Lean 4 at ${data.elan_home}`, "ok");
        } else {
          state.wizardSavedElanHome = String(data.elan_home);
        }
      } else if (elanHomeOverride === null) {
        state.wizardSavedElanHome = String(data.elan_home || "");
        if (!state.wizardTouched.has("elan_home")) {
          state.wizardElanHome = state.wizardSavedElanHome;
        }
      }
      state.doctor = data;
      renderGlobalBanners(data);
      renderWizardDoctor(data);
    } catch (err) {
      if (reqSeq !== state.doctorReqSeq || wsEpoch !== state.workspaceEpoch) return;
      setText("wiz-doc-summary", "Check failed");
      if (!err.handled) toast(`Could not load diagnostics: ${err.message}`, "err");
    }
  }

  function renderWizardDoctor(doc) {
    if (!state.wizardTouched.has("workspace")) {
      setVal("wiz-workspace", doc.workspace_root || "");
    }
    state.cliOnPath = Boolean(doc.cli_on_path);

    const hasConfig =
      doc.has_config !== undefined
        ? Boolean(doc.has_config)
        : Boolean(state.overview && state.overview.has_config);

    // Hydrate Step 1 compile mode & saved remote host without clobbering user edits
    const docBe = doc.backend && typeof doc.backend === "object" ? doc.backend : null;
    if (docBe) {
      state.wizardPreservedBackend = docBe;
    }
    if (!state.wizardTouched.has("compile_mode")) {
      const savedProvRaw = String((docBe && docBe.provider) || "local").trim();
      const savedProv = savedProvRaw.toLowerCase();
      if (hasConfig && isCustomPluginProvider(savedProvRaw)) {
        state.wizardCompileMode = "custom";
        const beCheck = (doc.checks || []).find((c) => c.id === "backend");
        if (beCheck && beCheck.status === "ok") {
          state.wizardRemoteTestedOk = true;
          state.wizardRemoteTestMsg = `✓ ${beCheck.message}`;
        }
      } else if (hasConfig && savedProv !== "local") {
        const nodes = Array.isArray(docBe.nodes) ? docBe.nodes : [];
        const hasLocalInPool =
          savedProv === "hybrid" &&
          nodes.some((n) => n && String(n.transport || "").toLowerCase() === "local");
        state.wizardCompileMode = hasLocalInPool ? "hybrid" : "remote";
        if (!state.wizardTouched.has("remote_fields")) {
          if (hydrateWizardRemoteNodesFromBackend(docBe)) {
            renderWizardRemoteNodes();
          }
        }
        const beCheck = (doc.checks || []).find((c) => c.id === "backend");
        if (beCheck && beCheck.status === "ok") {
          state.wizardRemoteTestedOk = true;
          state.wizardRemoteTestMsg = `✓ ${beCheck.message}`;
        }
      } else {
        // Default to 'On this computer' for fresh users so single-PC users get guided local setup first
        state.wizardCompileMode = "local";
      }
      if (!state.wizardTouched.has("skip_cache")) {
        const shouldAutoSkip =
          state.wizardCompileMode === "remote" ||
          (state.wizardCompileMode === "custom" && isBackendRemoteOnly(docBe));
        setChecked("wiz-skip-cache", shouldAutoSkip);
      }
    }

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
      if (sshBadge && !(state.wizardGhVerify && state.wizardGhVerify.on_github)) {
        sshBadge.textContent = "Key ready on disk";
        sshBadge.className = "badge badge-ok";
      }
      if (sshInfo.public_key) {
        setText("wiz-ssh-pub", sshInfo.public_key);
        toggleHidden("wiz-ssh-pub-wrap", false);
      }
    } else if (!state.wizardSshReady) {
      if (sshBadge) {
        sshBadge.textContent = "Not created yet";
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
        `${esc(formatPlatformLabel(h.platform))} &middot; ${esc(h.logical_cpus)} CPUs &middot; ` +
        `<strong>${esc(Number(h.total_ram_gb || 0).toFixed(1))} GiB RAM</strong> (${esc(Number(h.avail_ram_gb || 0).toFixed(1))} GiB free)`;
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
      setVal("wiz-harness", (hasConfig && (doc.harness || (primaryPool && primaryPool.harness))) || "generic-mcp");
    }
    if (!state.wizardTouched.has("model")) {
      setVal("wiz-model", doc.model || (primaryPool && primaryPool.model) || "default");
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
    const multiPoolCfg = hasConfig && docPools.length > 1;
    ["wiz-workers", "wiz-harness", "wiz-model", "btn-wiz-workers-dec", "btn-wiz-workers-inc"].forEach((id) => {
      const el = $(id);
      if (el) {
        el.disabled = multiPoolCfg;
        if (multiPoolCfg) el.title = "Multiple pools are configured — edit them in Settings.";
      }
    });
    if (!state.wizardTouched.has("submitters")) {
      const rawDocSubs =
        (doc.submission && doc.submission.submitters) ??
        (state.settings &&
          state.settings.config &&
          state.settings.config.submission &&
          state.settings.config.submission.submitters);
      const isAutoSubs =
        typeof rawDocSubs === "string" && rawDocSubs.trim().toLowerCase() === "auto";
      state.wizardSubmittersAuto = isAutoSubs;
      const savedSubs =
        doc.submitter_count ||
        doc.submitters ||
        (isAutoSubs ? 0 : Number(rawDocSubs || 0)) ||
        0;
      const chosenS =
        (hasConfig && savedSubs) ||
        (doc.budget && doc.budget.recommended_submitters) ||
        1;
      setVal("wiz-submitters", String(chosenS));
    }

    updateWizardLeaseNote();
    renderPortablePathGuidance();
    renderStep1Triage();
    renderStep2GuidedCard();
    if (state.wizardStep === 4) {
      renderWizardSummary();
    }
    // Kick off non-blocking background GitHub SSH check if handle & local key already exist
    const curHandle = getVal("wiz-handle").trim();
    const curMode = modeEl ? modeEl.value : "site";
    if (
      curMode === "site" &&
      curHandle &&
      state.wizardSshReady &&
      !(state.wizardGhVerify && state.wizardGhVerify.handle === curHandle) &&
      !state.wizardGhVerifyLoading
    ) {
      verifyWizardGithubSsh({ silent: true });
    }
  }

  function renderWizardProfiles(profiles) {
    const wrap = $("wiz-profile-cards");
    if (!wrap) return;
    wrap.innerHTML = profiles
      .map((p) => {
        const isSel = p.mode === state.wizardSpeed;
        const sel = isSel ? " selected" : "";
        const meta = SPEED_FLAVORS[p.mode] || {
          title: p.mode,
          flavor: "",
          desc: p.description || "",
        };
        const recTag =
          p.mode === "balanced" ? ` <span class="badge badge-accent">Recommended</span>` : "";
        return `<button type="button" class="profile-card${sel}" role="radio" aria-checked="${isSel ? "true" : "false"}" data-wmode="${esc(p.mode)}" data-recw="${esc(p.recommended_workers)}" data-recs="${esc(p.recommended_submitters)}">
          <div class="choice-card-head"><h4>${esc(meta.title)}</h4>${recTag}</div>
          <div class="profile-flavor">${esc(meta.flavor)}</div>
          <p class="profile-desc">${esc(meta.desc)}</p>
          <div class="profile-specs">Suggests ${esc(p.recommended_workers)} AI solver${Number(p.recommended_workers) === 1 ? "" : "s"} &middot; Up to ${esc(p.max_concurrent_compiles)} parallel proof check${Number(p.max_concurrent_compiles) === 1 ? "" : "s"} &middot; Keeps ${esc(p.ram_reserve_gb)} GiB RAM free</div>
        </button>`;
      })
      .join("");
  }

  function updateWizardLeaseNote() {
    const wc = Number(getVal("wiz-workers", "4") || 4);
    toggleHidden("wiz-lease-cap-note", wc <= 10);
  }

  function getExistingConfigPools() {
    if (state.doctor && Array.isArray(state.doctor.pools) && state.doctor.pools.length) {
      return cloneJson(state.doctor.pools);
    }
    if (
      state.settings &&
      state.settings.config &&
      Array.isArray(state.settings.config.pools) &&
      state.settings.config.pools.length
    ) {
      return cloneJson(state.settings.config.pools);
    }
    if (state.overview && Array.isArray(state.overview.pools) && state.overview.pools.length) {
      return state.overview.pools.map((p) => {
        if (!p || typeof p !== "object") return p;
        const wCount = countPoolWorkers(p) || 1;
        const clean = {
          name: String(p.name || "default"),
          harness: String(p.harness || "generic-mcp"),
          model: String(p.model || "default"),
          effort: String(p.effort || "default").toLowerCase(),
          workers: wCount,
          tier: String(p.tier || "any"),
          on_quota_hit: String(p.on_quota_hit || "cooldown_and_shift"),
          node_affinity: String(p.node_affinity || "any"),
        };
        if (Array.isArray(p.worker_names) && p.worker_names.length === wCount) {
          clean.worker_names = p.worker_names.map((w) => String(w));
        }
        return clean;
      });
    }
    return [];
  }

  function renderWizardSummary(overrideParams = null) {
    const wrap = $("wiz-provision-summary");
    if (!wrap) return;
    const modeEl = getWizModeEl();
    const hasExistingCfg = Boolean(
      (state.doctor && state.doctor.has_config) ||
        (state.overview && state.overview.has_config) ||
        (state.settings && state.settings.has_config)
    );
    const existingPools = !overrideParams && hasExistingCfg ? getExistingConfigPools() : [];
    const multiPoolPreserved = existingPools.length > 1;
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
        "generic-mcp"
      : getVal("wiz-harness", "generic-mcp");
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
      : multiPoolPreserved
        ? countWorkersFromPools(existingPools)
        : Number(getVal("wiz-workers", "4") || 4);
    const rawSummarySubs = overrideParams
      ? overrideParams.submitters
      : (!state.wizardTouched.has("submitters") && state.wizardSubmittersAuto ? "auto" : getVal("wiz-submitters", "1"));
    const submittersAuto =
      rawSummarySubs === undefined ||
      rawSummarySubs === null ||
      (typeof rawSummarySubs === "string" && rawSummarySubs.trim().toLowerCase() === "auto");
    const submitters = submittersAuto
      ? "auto"
      : Number(rawSummarySubs || 1);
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
    } else if (state.wizardGhVerify && state.wizardGhVerify.on_github) {
      sshStatus = "Verified live on GitHub";
    } else if (state.wizardSshReady && sshPath) {
      sshStatus = `On disk (add to GitHub)`;
    } else if (sshPath) {
      sshStatus = `Configured (${sshPath})`;
    } else {
      sshStatus = "Auto-generate on setup";
    }

    let beSummary = "Starfighter (this computer)";
    if (isUsingPreservedCustomPlugin()) {
      beSummary = `Custom plugin (${state.wizardPreservedBackend.provider})`;
    } else if (state.wizardCompileMode === "remote" || state.wizardCompileMode === "hybrid") {
      const rNodes = ensureWizardRemoteNodes();
      const labels = rNodes.map((n, i) => {
        const target = n.transport === "http" ? n.url : n.host;
        return n.id || target || `computer-${i + 1}`;
      });
      if (state.wizardCompileMode === "hybrid") {
        beSummary = `Armada (hybrid compile pool): This computer + ${rNodes.length} other${rNodes.length === 1 ? "" : "s"} (${labels.join(", ")}) — multi-host enrollment is Experimental`;
      } else if (rNodes.length === 1) {
        const n0 = rNodes[0];
        beSummary = `Admiral (${n0.transport === "http" ? "Paired Helper" : "SSH"}: ${labels[0]})`;
      } else {
        beSummary = `Admiral (${rNodes.length} remote computers: ${labels.join(", ")})`;
      }
    }

    const speedMeta = SPEED_FLAVORS[speed] || { title: speed, flavor: "" };
    const paceLabel = speedMeta.flavor ? `${speedMeta.title} — ${speedMeta.flavor}` : speed;
    const mcpLabel = regList.length
      ? regList.map((h) => harnessLabel(h)).join(", ")
      : "None selected";
    const isRemoteOnlySummary =
      state.wizardCompileMode === "remote" ||
      (isUsingPreservedCustomPlugin() && isBackendRemoteOnly(state.wizardPreservedBackend));
    let skipCacheLabel = "";
    if (overrideParams && typeof overrideParams.skip_cache === "boolean") {
      skipCacheLabel = overrideParams.skip_cache ? "Skipped" : "Enabled";
    } else if (state.wizardTouched.has("skip_cache")) {
      skipCacheLabel = getChecked("wiz-skip-cache", false) ? "Skipped (custom override)" : "Enabled (custom override)";
    } else if (isRemoteOnlySummary) {
      skipCacheLabel = "Skipped automatically (remote-only)";
    } else {
      skipCacheLabel = "Enabled (downloads cache if needed)";
    }

    const renderGroup = (title, rows) =>
      `<div class="plan-group"><div class="plan-group-title">${esc(title)}</div>${rows
        .map(
          ([k, v, mono]) =>
            `<div class="plan-row"><span class="plan-row-k">${esc(k)}</span><span class="plan-row-v${mono ? " mono" : ""}">${esc(v)}</span></div>`
        )
        .join("")}</div>`;

    const fleetRows = [
      ["Proof Checker", beSummary, false],
      ["Machine Pace", paceLabel, false],
      [
        "Fleet Size",
        `${totalWorkers} problem solver${totalWorkers === 1 ? "" : "s"}${multiPoolPreserved ? ` across ${existingPools.length} pools` : ""} · ${submitters === "auto" ? "auto-scaled" : submitters} background submitter${submitters === 1 ? "" : "s"}`,
        false,
      ],
      ["Local Mathlib Cache", skipCacheLabel, false],
    ];
    if (multiPoolPreserved) {
      const poolNames = existingPools.map((p) => String((p && p.name) || "default")).join(", ");
      fleetRows.push([
        "Worker Pools",
        `All ${existingPools.length} pools preserved (${poolNames}) — edit in Settings`,
        false,
      ]);
    } else {
      fleetRows.push(
        ["Default Harness", harnessLabel(harness), false],
        ["Model", model, true],
        ["Target Routing", "Overseer-managed (dynamic)", false]
      );
    }

    wrap.innerHTML =
      renderGroup("Proof Checking & Pace", fleetRows) +
      renderGroup("Account & AI Apps", [
        ["GitHub Account", `@${handle || "(unset)"} (${subMode === "site" ? "fast signed uploads" : "Pull Requests"})`, false],
        ["Signing Key", sshStatus, false],
        ["Connected AI Apps", mcpLabel, false],
      ]);
    syncWizardProgressUi();
  }

  function renderStep4McpSummary(regs) {
    const box = $("wiz-step4-mcp-summary");
    if (!box) return;
    const list = Array.isArray(regs) ? regs : [];
    if (!list.length) {
      box.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    box.classList.remove("hidden");
    box.innerHTML = list
      .map((item) => {
        const hName = String((item && item.harness) || "app");
        const isOk = Boolean(item && item.ok);
        const isWritten = Boolean(item && item.written);
        const manualReq = Boolean(
          item && (item.manual_paste || item.manual_required || (isOk && !isWritten && !item.already_registered))
        );
        let badgeCls = "badge-err";
        let badgeTxt = "Failed";
        if (manualReq) {
          badgeCls = "badge-warn";
          badgeTxt = "Manual setup needed";
        } else if (isOk && isWritten) {
          badgeCls = "badge-ok";
          badgeTxt = "Auto-connected";
        } else if (isOk) {
          badgeCls = "badge-accent";
          badgeTxt = "Already configured";
        }
        const msg = String((item && (item.message || item.error)) || "").trim();
        const pathLine = item && item.path ? `<div class="small muted">Config: <code class="mono">${esc(item.path)}</code></div>` : "";
        let snippetStr = "";
        if (item && item.snippet != null && item.snippet !== "") {
          snippetStr =
            typeof item.snippet === "string"
              ? item.snippet
              : JSON.stringify(item.snippet, null, 2);
        }
        const snippetHtml = snippetStr
          ? `<div class="mt-8">
              <div class="subhead-row">
                <span class="small muted">Copy and paste into your ${esc(harnessLabel(hName))} MCP settings:</span>
                <button type="button" class="btn btn-secondary btn-xs" data-copy-cmd="${esc(snippetStr)}">Copy Snippet</button>
              </div>
              <pre class="code-box mono mt-4">${esc(snippetStr)}</pre>
            </div>`
          : "";
        return `<div class="action-card ${manualReq ? "warn-card" : isOk ? "ready-card" : ""} mt-8">
          <div class="action-card-title">
            <strong>${esc(harnessLabel(hName))}</strong>
            <span class="badge ${badgeCls}">${esc(badgeTxt)}</span>
          </div>
          ${msg ? `<p class="small">${esc(msg)}</p>` : ""}
          ${pathLine}
          ${snippetHtml}
        </div>`;
      })
      .join("");
  }

  async function checkActiveProvisionJob(notifyAttach = false) {
    if (state.sessionExpired || state.serverStopped || !authToken) return;
    const reqSeq = ++state.provCheckReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/wizard/provision?since=0");
      if (reqSeq !== state.provCheckReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (!data || (data.status !== "running" && data.status !== "cancelling") || !data.id) return;
      const matchesActive = !data.workspace_root || !state.workspaceRoot || data.workspace_root === state.workspaceRoot;
      const matchesTarget = Boolean(state.provTargetWorkspace && data.workspace_root === state.provTargetWorkspace);
      if (!matchesActive && !matchesTarget) {
        return;
      }
      if (state.provJobId === data.id && state.provTimer) return;

      state.provJobId = data.id;
      if (data.workspace_root) state.provTargetWorkspace = String(data.workspace_root);
      state.provCancelPending = data.status === "cancelling";
      state.provPollErrors = 0;
      state.provPollSeq += 1;
      state.provLogOffset = Number(data.total_lines || 0);
      const provBtn = $("btn-wiz-provision");
      if (provBtn) provBtn.disabled = true;
      const cancelBtn = $("btn-wiz-provision-cancel");
      if (cancelBtn) cancelBtn.disabled = data.status === "cancelling";
      toggleHidden("btn-wiz-provision-cancel", false);
      const provStatus = $("wiz-prov-status");
      if (provStatus) {
        provStatus.classList.remove("hidden");
        provStatus.textContent = data.status === "cancelling" ? "Cancelling..." : "Setting up...";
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
        logEl.classList.remove("hidden");
        logEl.textContent = initialLines.join("\n");
        logEl.scrollTop = logEl.scrollHeight;
      }
      toggleHidden("wiz-prov-log-details", false);
      renderProvisionStages(data);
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
    const wizHarness = getVal("wiz-harness", "generic-mcp") || "generic-mcp";
    const wizModel = getVal("wiz-model", "default").trim() || "default";
    const wizTier = "any";
    const wizWorkers = Number(getVal("wiz-workers", "4") || 4);
    const keepAutoSubmitters = !state.wizardTouched.has("submitters") && Boolean(state.wizardSubmittersAuto);
    const rawWizSubVal = String(getVal("wiz-submitters", "1") || "").trim().toLowerCase();
    const wizSubmitters = keepAutoSubmitters || rawWizSubVal === "auto" ? "auto" : Number(rawWizSubVal || 1);

    const wizardBackend = buildWizardBackendPayload();
    const skipCacheTouched = state.wizardTouched.has("skip_cache");
    const hasExtraSkipCache = Boolean(
      extraParams && Object.prototype.hasOwnProperty.call(extraParams, "skip_cache")
    );

    const hasExistingCfg = Boolean(
      (state.doctor && state.doctor.has_config) ||
        (state.overview && state.overview.has_config) ||
        (state.settings && state.settings.has_config)
    );
    const existingPools = !extraParams && hasExistingCfg ? getExistingConfigPools() : [];
    const singlePoolTouched =
      state.wizardTouched.has("harness") ||
      state.wizardTouched.has("model") ||
      state.wizardTouched.has("workers");
    const preserveExistingPools =
      existingPools.length > 1 || (existingPools.length === 1 && !singlePoolTouched);

    const payload = extraParams
      ? {
          ...extraParams,
          ssh_key_path: subMode === "pr" ? "" : String(extraParams.ssh_key_path || "").trim(),
          ...(hasExtraSkipCache ? { skip_cache: extraParams.skip_cache } : {}),
        }
      : {
          workspace_dir: getVal("wiz-workspace").trim(),
          github_handle: getVal("wiz-handle").trim(),
          aggressiveness: state.wizardSpeed,
          ...(preserveExistingPools
            ? { pools: existingPools }
            : {
                harness: wizHarness,
                model: wizModel,
                tier: wizTier,
                workers: wizWorkers,
              }),
          ...(wizSubmitters === "auto" ? {} : { submitters: wizSubmitters }),
          submission_mode: subMode,
          ssh_key_path: subMode === "pr" ? "" : getVal("wiz-ssh-path").trim(),
          elan_home: state.wizardElanHome || "",
          backend: wizardBackend,
          skip_clone: getChecked("wiz-skip-clone", false),
          ...(skipCacheTouched ? { skip_cache: getChecked("wiz-skip-cache", false) } : {}),
          register_harnesses: getSelectedWizardHarnesses(),
          ...(state.cargoPack.pendingSettings && Object.keys(state.cargoPack.pendingSettings).length
            ? { cargo_pack: { ...state.cargoPack.pendingSettings } }
            : {}),
        };

    toggleHidden("wiz-prov-done-banner", true);
    renderStep4McpSummary([]);
    renderWizardSummary(extraParams ? payload : null);

    if (state.provTimer) {
      clearTimeout(state.provTimer);
      state.provTimer = null;
    }

    const wsEpoch = state.workspaceEpoch;
    const attemptSeq = ++state.provAttemptSeq;
    state.provCancelPending = false;

    const btn = $("btn-wiz-provision");
    if (btn) btn.disabled = true;
    const cancelBtn = $("btn-wiz-provision-cancel");
    if (cancelBtn) cancelBtn.disabled = true;
    toggleHidden("btn-wiz-provision-cancel", false);
    const provStatus = $("wiz-prov-status");
    if (provStatus) {
      provStatus.classList.remove("hidden");
      provStatus.textContent = "Setting up...";
      provStatus.className = "status-pill status-warn";
    }
    const provLogEl = $("wiz-prov-log");
    if (provLogEl) {
      provLogEl.classList.remove("hidden");
      provLogEl.textContent = "";
    }
    toggleHidden("wiz-prov-log-details", false);
    toggleHidden("wiz-prov-progress", true);
    state.provLogOffset = 0;
    state.provJobId = "";
    state.provPollErrors = 0;
    state.provPollSeq += 1;
    state.wizardOverseerCopied = false;
    state.wizardCopiedSolvers = new Set();

    try {
      const { data } = await api("POST", "/api/wizard/provision", payload);
      if (wsEpoch !== state.workspaceEpoch || attemptSeq !== state.provAttemptSeq) {
        return;
      }
      if (state.provCancelPending) {
        state.provCancelPending = false;
        let stillCancelling = false;
        try {
          const cancelResp = await api("POST", "/api/wizard/provision/cancel", {});
          const cData = cancelResp && cancelResp.data;
          stillCancelling = Boolean(cData && (cData.cancelling || cData.status === "cancelling"));
        } catch (_cErr) {
          // Best-effort cancel for mid-start cancellation
        }
        if (stillCancelling && data.id) {
          state.provJobId = data.id;
          state.provTargetWorkspace = data.workspace_root ? String(data.workspace_root) : "";
          if (btn) btn.disabled = true;
          if (cancelBtn) cancelBtn.disabled = true;
          if (provStatus) {
            provStatus.textContent = "Cancelling...";
            provStatus.className = "status-pill status-warn";
          }
          pollProvisionJob(PROV_POLL_MS);
          return;
        }
        state.provJobId = "";
        state.provTargetWorkspace = "";
        if (btn) btn.disabled = false;
        if (cancelBtn) cancelBtn.disabled = false;
        toggleHidden("btn-wiz-provision-cancel", true);
        if (provStatus) {
          provStatus.textContent = "Cancelled";
          provStatus.className = "status-pill status-muted";
        }
        syncWizardProgressUi();
        return;
      }
      state.provJobId = data.id || "";
      if (cancelBtn) cancelBtn.disabled = !state.provJobId;
      // Defer updating state.workspaceRoot until provisioning finishes so active workspace stays locked cleanly.
      state.provTargetWorkspace = data.workspace_root ? String(data.workspace_root) : "";
      appendProvLogs(data.logs || []);
      renderProvisionStages(data);
      state.provLogOffset = Number(data.total_lines || 0);
      syncWizardProgressUi();
      pollProvisionJob(PROV_POLL_MS);
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch || attemptSeq !== state.provAttemptSeq) return;
      state.provCancelPending = false;
      if (btn) btn.disabled = false;
      if (cancelBtn) cancelBtn.disabled = false;
      toggleHidden("btn-wiz-provision-cancel", true);
      if (provStatus) {
        provStatus.textContent = "Error";
        provStatus.className = "status-pill status-err";
      }
      setText("wiz-prov-log", `ERROR: ${err.message}`);
      toggleHidden("wiz-prov-log-details", false);
      syncWizardProgressUi();
      if (!err.handled) toast(`Provision failed: ${err.message}`, "err");
    }
  }

  function renderProvisionStages(job) {
    const box = $("wiz-prov-progress");
    const listEl = $("wiz-prov-stages");
    const barEl = $("wiz-prov-bar-fill");
    const pctEl = $("wiz-prov-pct");
    const sumEl = $("wiz-prov-stage-summary");
    if (!box || !listEl || !barEl || !pctEl || !sumEl) return;
    const stages = job && Array.isArray(job.stages) ? job.stages : [];
    if (!stages.length) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    let doneUnits = 0;
    let activeLabel = "";
    const rowsHtml = stages.map((st) => {
      const status = String(st.status || "pending");
      let icon = "○";
      if (status === "done") {
        doneUnits += 1;
        icon = "✓";
      } else if (status === "skipped") {
        doneUnits += 1;
        icon = "—";
      } else if (status === "running") {
        doneUnits += 0.5;
        icon = "";
        if (!activeLabel) activeLabel = String(st.detail || st.label || "Working...");
      } else if (status === "error") {
        doneUnits += 1;
        icon = "✕";
      }
      const elTxt =
        st.elapsed_sec != null && Number.isFinite(Number(st.elapsed_sec))
          ? `${Number(st.elapsed_sec).toFixed(Number(st.elapsed_sec) < 10 ? 1 : 0)}s`
          : "";
      const detail = String(st.detail || "");
      const detailHtml = detail
        ? `<span class="prov-stage-detail" title="${esc(detail)}">${esc(detail)}</span>`
        : "";
      return `<li class="prov-stage-row is-${esc(status)}">` +
        `<span class="prov-stage-icon" aria-hidden="true">${esc(icon)}</span>` +
        `<span class="prov-stage-main"><span class="prov-stage-label">${esc(st.label || st.id)}</span>${detailHtml}</span>` +
        `<span class="prov-stage-time mono">${esc(elTxt)}</span>` +
        `</li>`;
    });
    listEl.innerHTML = rowsHtml.join("");
    const pct =
      job.status === "done"
        ? 100
        : Math.max(0, Math.min(99, Math.round((doneUnits / stages.length) * 100)));
    barEl.style.width = `${pct}%`;
    pctEl.textContent = `${pct}%`;
    if (job.status === "done") sumEl.textContent = "Workspace setup complete";
    else if (job.status === "cancelled") sumEl.textContent = "Setup cancelled";
    else if (job.status === "error") sumEl.textContent = "Setup stopped with an error";
    else sumEl.textContent = activeLabel || "Preparing workspace...";
  }

  function appendProvLogs(lines) {
    if (!lines || !lines.length) return;
    const el = $("wiz-prov-log");
    if (!el) return;
    toggleHidden("wiz-prov-log-details", false);
    el.textContent += (el.textContent ? "\n" : "") + lines.join("\n");
    el.scrollTop = el.scrollHeight;
  }

  function pollProvisionJob(delayMs = PROV_POLL_MS) {
    if (state.provTimer) clearTimeout(state.provTimer);
    const expectedJobId = state.provJobId;
    const expectedWs = state.provTargetWorkspace || state.workspaceRoot;
    const wsEpoch = state.workspaceEpoch;
    const pollSeq = state.provPollSeq;

    state.provTimer = setTimeout(async () => {
      state.provTimer = null;
      if (
        wsEpoch !== state.workspaceEpoch ||
        pollSeq !== state.provPollSeq ||
        (expectedJobId && state.provJobId !== expectedJobId) ||
        state.sessionExpired ||
        state.serverStopped
      ) {
        return;
      }
      try {
        const { data } = await api("GET", `/api/wizard/provision?since=${state.provLogOffset}`);
        if (
          wsEpoch !== state.workspaceEpoch ||
          pollSeq !== state.provPollSeq ||
          (expectedJobId && state.provJobId !== expectedJobId)
        ) {
          return;
        }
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
        renderProvisionStages(data);
        const nextTotal = Number(data.total_lines || 0);
        if (nextTotal > state.provLogOffset) {
          state.provLogOffset = nextTotal;
        }

        if (data.status === "running" || data.status === "cancelling") {
          const provStatusLive = $("wiz-prov-status");
          if (data.status === "cancelling" && provStatusLive) {
            provStatusLive.textContent = "Cancelling...";
            provStatusLive.className = "status-pill status-warn";
          }
          pollProvisionJob(PROV_POLL_MS);
          return;
        }

        const provBtn = $("btn-wiz-provision");
        if (provBtn) provBtn.disabled = false;
        const cancelBtnDone = $("btn-wiz-provision-cancel");
        if (cancelBtnDone) cancelBtnDone.disabled = false;
        toggleHidden("btn-wiz-provision-cancel", true);
        state.provJobId = "";
        state.provCancelPending = false;
        const completedTargetWs = data.status === "done" && data.workspace_root ? String(data.workspace_root) : "";
        state.provTargetWorkspace = "";
        const provStatus = $("wiz-prov-status");

        if (data.status === "idle") {
          if (provStatus) {
            provStatus.textContent = "Server Reset";
            provStatus.className = "status-pill status-warn";
          }
          syncWizardProgressUi();
          toast(
            "Provisioning job is no longer running on the server (it may have restarted). Check workspace status or start setup again.",
            "warn"
          );
        } else if (data.status === "done") {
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
          if (completedTargetWs) {
            state.workspaceRoot = completedTargetWs;
          }
          state.cargoPack.pendingSettings = {};
          if (!state.settingsDirty) {
            toggleHidden("settings-reload-banner", true);
            state.settings = null;
          } else {
            showSettingsConflictBanner(
              "Workspace setup completed — your unsaved Settings edits were kept. Reload from disk before saving."
            );
          }
          state.wizardProvisionDone = true;
          state.prompts = null;
          const autoPubKey =
            (data.result &&
              (data.result.ssh_public_key ||
                (data.result.ssh_key && data.result.ssh_key.public_key))) ||
            "";
          if (autoPubKey || (data.result && data.result.ssh_key)) {
            state.wizardGhVerify = null;
          }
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
          renderStep4McpSummary(
            data.result && Array.isArray(data.result.mcp_registrations)
              ? data.result.mcp_registrations
              : []
          );
          toggleHidden("wiz-prov-done-banner", false);
          syncWizardProgressUi();
          broadcastSync("provision_done");
          await Promise.all([
            refreshOverview({ silent: true, force: true }),
            loadWizardData(),
            loadPrompts(false),
          ]);
          syncWizardProgressUi();
        } else if (data.status === "cancelled") {
          if (provStatus) {
            provStatus.textContent = "Cancelled";
            provStatus.className = "status-pill status-muted";
          }
          syncWizardProgressUi();
          toast("Setup cancelled and temporary files cleaned up.", "info");
        } else if (data.status === "error") {
          if (provStatus) {
            provStatus.textContent = "Failed";
            provStatus.className = "status-pill status-err";
          }
          syncWizardProgressUi();
          toast(`Provisioning error: ${data.error || "Unknown error"}`, "err");
        } else {
          if (provStatus) {
            provStatus.textContent = String(data.status || "Stopped");
            provStatus.className = "status-pill status-muted";
          }
          syncWizardProgressUi();
        }
      } catch (err) {
        if (
          wsEpoch !== state.workspaceEpoch ||
          pollSeq !== state.provPollSeq ||
          (expectedJobId && state.provJobId !== expectedJobId) ||
          state.sessionExpired ||
          state.serverStopped
        ) {
          return;
        }
        state.provPollErrors += 1;
        if (state.provPollErrors <= PROV_MAX_POLL_RETRIES) {
          const backoff = Math.min(8000, 1000 * Math.pow(2, state.provPollErrors - 1));
          pollProvisionJob(backoff);
          return;
        }
        state.provJobId = "";
        state.provCancelPending = false;
        const provBtn = $("btn-wiz-provision");
        if (provBtn) provBtn.disabled = false;
        const cancelBtnErr = $("btn-wiz-provision-cancel");
        if (cancelBtnErr) cancelBtnErr.disabled = false;
        toggleHidden("btn-wiz-provision-cancel", true);
        const provStatus = $("wiz-prov-status");
        if (provStatus) {
          provStatus.textContent = "Poll Error";
          provStatus.className = "status-pill status-err";
        }
        syncWizardProgressUi();
        if (!err.handled) {
          toast(`Provision poll error: ${err.message}`, "err");
        }
      }
    }, delayMs);
  }

  function computeWizardStep5State() {
    const audit = (state.overview && state.overview.audit) || {};
    const dInfo = audit.daemons || {};
    const servicesUp = getAnyDaemonRunning(state.overview);
    const runningCount = Number(dInfo.running_count || 0);
    const expectedCount = Number(
      dInfo.expected_count || (Array.isArray(dInfo.daemons) ? dInfo.daemons.length : 0) || 0
    );
    const allServicesUp = Boolean(
      servicesUp && (dInfo.all_running || (expectedCount > 0 && runningCount >= expectedCount))
    );
    const solvers = (state.prompts && Array.isArray(state.prompts.solvers)) ? state.prompts.solvers : [];
    const copiedSet = state.wizardCopiedSolvers instanceof Set ? state.wizardCopiedSolvers : new Set();
    const copiedCount = solvers.filter((s) => copiedSet.has(String(s.worker || ""))).length;

    const summary = computePoolLaunchSummary();
    const {
      autoLaunchPools,
      autoLaunchTotal,
      autoLaunchRunning,
      allAutoRunning,
      isPaused,
    } = summary;
    const autoSolvers = solvers.filter((s) => {
      const pName = String(s.pool || lookupSolverMeta(s.worker).pool || "default").toLowerCase();
      return summary.autoLaunchPoolNames.has(pName);
    });
    const manualSolvers = solvers.filter((s) => {
      const pName = String(s.pool || lookupSolverMeta(s.worker).pool || "default").toLowerCase();
      return !summary.autoLaunchPoolNames.has(pName);
    });
    const manualCopiedCount = manualSolvers.filter((s) => copiedSet.has(String(s.worker || ""))).length;
    const ovCounts = getCliOverseerCounts(state.overview);
    const cliOnlyOverseer = autoLaunchPools.length > 0 && manualSolvers.length === 0 && ovCounts.expected > 0;
    const overseerDone = cliOnlyOverseer ? ovCounts.running >= ovCounts.expected : Boolean(state.wizardOverseerCopied);
    const allSolversDone =
      autoLaunchPools.length > 0 && manualSolvers.length > 0
        ? allAutoRunning && manualCopiedCount >= manualSolvers.length
        : autoLaunchPools.length > 0
          ? allAutoRunning || (solvers.length > 0 && copiedCount >= solvers.length)
          : solvers.length > 0 && copiedCount >= solvers.length;
    const active = !servicesUp
      ? "a"
      : !cliOnlyOverseer && !overseerDone
        ? "b"
        : !allSolversDone
          ? "c"
          : !overseerDone
            ? "b"
            : "done";
    return {
      servicesUp,
      allServicesUp,
      runningCount,
      expectedCount,
      overseerDone,
      cliOnlyOverseer,
      ovCounts,
      solvers,
      autoSolvers,
      manualSolvers,
      copiedSet,
      copiedCount,
      manualCopiedCount,
      autoLaunchPools,
      autoLaunchTotal,
      autoLaunchRunning,
      allAutoRunning,
      isPaused,
      allSolversDone,
      active,
    };
  }

  function resolveStep5HarnessLabel() {
    const names = [];
    const seen = new Set();
    const addName = (raw) => {
      const h = String(raw || "").trim().toLowerCase();
      if (!h || h === "generic-mcp" || seen.has(h)) return;
      seen.add(h);
      names.push(harnessLabel(h));
    };
    const hList = Array.isArray(state.harnesses) ? state.harnesses : [];
    hList.forEach((h) => {
      if (h && (h.mcp_registered || h.registered || h.configured_in_fleet)) {
        addName(h.id || h.harness);
      }
    });
    getSelectedWizardHarnesses().forEach(addName);
    const ovPools = (state.overview && Array.isArray(state.overview.pools)) ? state.overview.pools : [];
    ovPools.forEach((p) => { if (p && p.harness) addName(p.harness); });
    if (state.prompts && state.prompts.overseer_by_harness) {
      normalizeHarnessOverseers(state.prompts.overseer_by_harness).forEach((h) => addName(h.harness));
    }
    if (names.length === 0) return "your AI app";
    if (names.length === 1) return names[0];
    if (names.length === 2) return `${names[0]} or ${names[1]}`;
    return `your AI app (${names.slice(0, -1).join(", ")}, or ${names[names.length - 1]})`;
  }

  function ensureStep5StartOverseerBtn() {
    let startOvBtn = $("btn-wiz-start-overseer");
    if (startOvBtn) return startOvBtn;
    const btnB = $("btn-wiz-copy-overseer");
    if (!btnB || !btnB.parentElement) return null;
    startOvBtn = document.createElement("button");
    startOvBtn.type = "button";
    startOvBtn.id = "btn-wiz-start-overseer";
    startOvBtn.className = "btn btn-primary btn-sm hidden";
    startOvBtn.textContent = "Start Overseer";
    startOvBtn.addEventListener("click", async () => {
      if (state.wizardStartingOverseer) return;
      const wsEpoch = state.workspaceEpoch;
      state.wizardStartingOverseer = true;
      startOvBtn.disabled = true;
      startOvBtn.textContent = "Starting...";
      try {
        const unp = await ensureFleetUnpausedForStart();
        if (wsEpoch !== state.workspaceEpoch) return;
        if (!unp.ok) {
          toast(unp.error, "err");
          return;
        }
        const { ok, data } = await api("POST", "/api/overseers/start", { harness: "" });
        if (wsEpoch !== state.workspaceEpoch) return;
        if (!ok || !data || data.ok === false) {
          toast(formatOverseerFailures(data, "Could not start CLI Overseer"), "err");
        } else {
          const partialFail = formatOverseerFailures(data, "CLI Overseer failed to start");
          if (partialFail) toast(partialFail, "warn");
          else toast("Active Overseer started.", "ok");
        }
        await loadWizardStep5();
      } catch (err) {
        if (wsEpoch !== state.workspaceEpoch) return;
        if (!err.handled) {
          toast(
            (err.data && formatOverseerFailures(err.data, "Could not start CLI Overseer")) ||
              `Could not start CLI Overseer: ${err.message}`,
            "err"
          );
        }
        await loadWizardStep5();
      } finally {
        state.wizardStartingOverseer = false;
        renderWizardStep5State();
        syncWizardProgressUi();
      }
    });
    btnB.parentElement.appendChild(startOvBtn);
    return startOvBtn;
  }

  function renderWizardStep5State() {
    const st = computeWizardStep5State();
    const isInit = Boolean((state.overview && state.overview.initialized) || state.wizardProvisionDone);
    const wsPath = resolveWorkspaceRootPath();
    const hideWsBar = st.cliOnlyOverseer && st.manualSolvers.length === 0;
    toggleHidden("wiz-step5-ws-bar", !(isInit && wsPath && !hideWsBar));
    setText("wiz-step5-ws-path", wsPath);
    const copyWsBtn = $("btn-wiz-copy-ws-path");
    if (copyWsBtn) copyWsBtn.disabled = !wsPath;

    // Card A: Background Services
    const cardA = $("wiz-launch-step-a");
    const numA = $("wiz-step-a-num");
    const statusA = $("wiz-step-a-status");
    const btnA = $("btn-wiz-start-daemons");
    if (cardA) {
      cardA.classList.toggle("is-done", st.allServicesUp || (st.servicesUp && st.active !== "a"));
      cardA.classList.toggle("is-active", st.active === "a");
      cardA.classList.toggle("is-upcoming", false);
    }
    if (numA) numA.textContent = st.allServicesUp ? "✓" : "A";
    if (statusA) {
      if (st.allServicesUp) {
        statusA.textContent =
          st.runningCount > 0 || st.expectedCount > 0
            ? `All ${st.runningCount || st.expectedCount} services running`
            : "All background services running";
        statusA.className = "badge badge-ok";
      } else if (st.servicesUp) {
        statusA.textContent =
          st.expectedCount > 0
            ? `${st.runningCount}/${st.expectedCount} services running — click to start all`
            : `${st.runningCount} service(s) running — click to start all`;
        statusA.className = "badge badge-warn";
      } else {
        statusA.textContent = "Not started yet";
        statusA.className = "badge badge-muted";
      }
    }
    if (btnA) {
      const aPrimary = st.active === "a";
      btnA.className = aPrimary ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
      if (st.allServicesUp) {
        btnA.classList.add("hidden");
      } else if (st.servicesUp) {
        btnA.classList.remove("hidden");
        btnA.textContent = "Start Remaining Services";
        btnA.disabled = !isInit;
      } else {
        btnA.classList.remove("hidden");
        btnA.textContent = "Start Background Services";
        btnA.disabled = !isInit;
      }
    }

    const detSum = $("wiz-daemon-details-summary");
    if (detSum) {
      detSum.textContent = st.expectedCount > 0
        ? `Inspect individual service status & logs (${st.runningCount}/${st.expectedCount} running)`
        : "Inspect individual service status & logs";
    }

    // Card B: Active Overseer
    const cardB = $("wiz-launch-step-b");
    const numB = $("wiz-step-b-num");
    const badgeB = $("wiz-step-b-badge");
    const descB = $("wiz-step-b-desc");
    const btnB = $("btn-wiz-copy-overseer");
    const startOvBtn = ensureStep5StartOverseerBtn();
    const isMixedWithCliOverseer =
      st.autoLaunchPools.length > 0 && st.manualSolvers.length > 0 && st.ovCounts.expected > 0;
    if (cardB) {
      cardB.classList.toggle("is-done", st.overseerDone);
      cardB.classList.toggle("is-active", st.active === "b");
      cardB.classList.toggle("is-upcoming", !st.overseerDone && st.active !== "b");
    }
    if (numB) numB.textContent = st.overseerDone ? "✓" : "B";
    if (badgeB) {
      if (st.cliOnlyOverseer) {
        if (st.overseerDone) {
          badgeB.textContent = "✓ Running automatically";
          badgeB.className = "badge badge-ok";
        } else if (st.servicesUp && st.allAutoRunning) {
          badgeB.textContent = "Stopped — start or retry";
          badgeB.className = "badge badge-warn";
        } else {
          badgeB.textContent = "Auto-launches with solvers";
          badgeB.className = "badge badge-accent";
        }
      } else if (st.overseerDone) {
        badgeB.textContent = "✓ Prompt Copied";
        badgeB.className = "badge badge-ok";
      } else if (st.active === "b") {
        badgeB.textContent = "Start First";
        badgeB.className = "badge badge-accent";
      } else {
        badgeB.textContent = "Start First";
        badgeB.className = "badge badge-muted";
      }
    }
    if (descB) {
      if (st.cliOnlyOverseer) {
        descB.textContent = st.overseerDone
          ? "Your Active Overseer is running automatically alongside your CLI solvers — no manual chat or copy-pasting needed."
          : "Your Active Overseer launches automatically with your CLI solvers, or click Start Overseer here to launch/retry it directly.";
      } else if (isMixedWithCliOverseer) {
        descB.textContent =
          "CLI Overseers launch automatically with your CLI pools. For your manual chat solvers, open 1 chat in your AI app inside the workspace folder above and paste this prompt first on a 15–20 min check-in (using your AI app's scheduler if it supports one).";
      } else {
        descB.textContent =
          "Open 1 chat in your AI app inside the workspace folder above and paste this prompt first. Run it on a 15–20 min check-in (using your AI app's scheduler if it supports one) to audit finished proofs and stop stuck loops.";
      }
    }
    if (btnB) {
      btnB.classList.toggle("hidden", st.cliOnlyOverseer);
      const bPrimary = st.active === "b";
      btnB.className = bPrimary ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
      if (st.cliOnlyOverseer) btnB.classList.add("hidden");
      btnB.textContent = st.overseerDone ? "Copy Again" : "Copy Overseer Prompt";
      btnB.disabled = !isInit;
    }
    if (startOvBtn) {
      const showStartOv = st.cliOnlyOverseer && !st.overseerDone;
      startOvBtn.classList.toggle("hidden", !showStartOv);
      if (showStartOv) {
        const bPrimary = st.active === "b";
        startOvBtn.className = bPrimary ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
        startOvBtn.textContent = state.wizardStartingOverseer
          ? "Starting..."
          : st.servicesUp && st.allAutoRunning
            ? "Retry Overseer"
            : "Start Overseer";
        startOvBtn.disabled = !isInit || state.wizardStartingOverseer;
      }
    }

    // Card C: Problem Solvers
    const cardC = $("wiz-launch-step-c");
    const numC = $("wiz-step-c-num");
    const badgeC = $("wiz-step-c-badge");
    const descC = $("wiz-step-c-desc");
    const wrapC = $("wiz-solver-buttons");
    const manualWrapC = $("wiz-manual-solver-buttons");
    const launchBtnC = $("btn-wiz-launch-solvers");
    const stopBtnC = $("btn-wiz-stop-solvers");
    const hasAutoLaunch = st.autoLaunchPools.length > 0;
    const hasManualSolvers = st.manualSolvers.length > 0;

    const buildManualButtonsHtml = (solverList, allowPrimary) => {
      if (!solverList.length) {
        return `<span class="small muted">Set up your workspace in Step 4 first to generate ready prompts.</span>`;
      }
      let highlightedFirst = false;
      return solverList
        .map((s) => {
          const wid = String(s.worker || "");
          const up = wid.toUpperCase();
          const isCopied = st.copiedSet.has(wid);
          let cls = "btn btn-secondary btn-sm js-copy-solver";
          if (allowPrimary && !isCopied && st.active === "c" && !highlightedFirst) {
            cls = "btn btn-primary btn-sm js-copy-solver";
            highlightedFirst = true;
          }
          const label = isCopied ? `✓ Solver ${up} Copied` : `Copy Solver ${up}`;
          return `<button type="button" class="${cls}" data-worker="${esc(wid)}">${esc(label)}</button>`;
        })
        .join("");
    };

    if (cardC) {
      cardC.classList.toggle("is-done", st.allSolversDone);
      cardC.classList.toggle("is-active", st.active === "c");
      cardC.classList.toggle("is-upcoming", !st.allSolversDone && st.active !== "c");
    }
    if (numC) numC.textContent = st.allSolversDone ? "✓" : "C";

    toggleHidden("wiz-step-c-actions", !hasAutoLaunch);
    toggleHidden("wiz-solver-buttons", !hasManualSolvers && hasAutoLaunch);
    toggleHidden("wiz-manual-solvers-details", !hasAutoLaunch);

    if (hasAutoLaunch) {
      const cliNames = [];
      const seenCli = new Set();
      st.autoLaunchPools.forEach((p) => {
        const h = String((p && p.harness) || "").trim().toLowerCase();
        if (!h || seenCli.has(h)) return;
        seenCli.add(h);
        cliNames.push(harnessLabel(h));
      });
      const cliLabel = formatListJoin(cliNames, "&");

      if (badgeC) {
        if (st.allAutoRunning && (!hasManualSolvers || st.manualCopiedCount >= st.manualSolvers.length)) {
          badgeC.textContent = hasManualSolvers
            ? `✓ ${st.autoLaunchRunning}/${st.autoLaunchTotal} CLI + ${st.manualCopiedCount}/${st.manualSolvers.length} chat`
            : `✓ ${st.autoLaunchRunning}/${st.autoLaunchTotal} running`;
          badgeC.className = "badge badge-ok";
        } else if (st.autoLaunchRunning > 0) {
          badgeC.textContent = hasManualSolvers
            ? `${st.autoLaunchRunning}/${st.autoLaunchTotal} CLI · ${st.manualCopiedCount}/${st.manualSolvers.length} chat`
            : `${st.autoLaunchRunning}/${st.autoLaunchTotal} running`;
          badgeC.className = "badge badge-warn";
        } else {
          badgeC.textContent = hasManualSolvers ? "Mixed launch" : "Ready to auto-launch";
          badgeC.className = st.active === "c" ? "badge badge-accent" : "badge badge-muted";
        }
      }
      if (descC) {
        descC.textContent = hasManualSolvers
          ? `Launch your configured CLI solver${st.autoLaunchTotal === 1 ? "" : "s"} automatically below, and open 1 chat tab inside the same workspace folder above for each remaining manual solver:`
          : `Launch your configured solver${st.autoLaunchTotal === 1 ? "" : "s"} automatically in the background — no manual chats or copy-pasting needed.`;
      }
      if (launchBtnC) {
        const cPrimary = st.active === "c" && !st.allAutoRunning;
        launchBtnC.className = cPrimary ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
        if (st.allAutoRunning) {
          launchBtnC.classList.add("hidden");
          launchBtnC.title = "";
        } else if (st.autoLaunchRunning > 0) {
          launchBtnC.classList.remove("hidden");
          launchBtnC.textContent = "Launch Remaining Solvers";
          launchBtnC.disabled = !isInit;
          launchBtnC.title = "";
        } else {
          launchBtnC.classList.remove("hidden");
          launchBtnC.textContent =
            st.autoLaunchTotal === 1
              ? "Launch Solver Automatically"
              : `Launch ${st.autoLaunchTotal} Solvers Automatically`;
          launchBtnC.disabled = !isInit;
          launchBtnC.title = "";
        }
      }
      if (stopBtnC) {
        toggleHidden("btn-wiz-stop-solvers", st.autoLaunchRunning <= 0);
      }
      if (hasManualSolvers && wrapC) {
        wrapC.innerHTML = buildManualButtonsHtml(st.manualSolvers, true);
      }
      if (manualWrapC) {
        manualWrapC.innerHTML = buildManualButtonsHtml(st.autoSolvers.length ? st.autoSolvers : st.solvers, false);
      }
    } else {
      if (badgeC) {
        if (st.allSolversDone) {
          badgeC.textContent = "✓ All Copied";
          badgeC.className = "badge badge-ok";
        } else if (st.solvers.length > 0) {
          badgeC.textContent = `${st.copiedCount}/${st.solvers.length} copied`;
          badgeC.className = st.active === "c" ? "badge badge-accent" : "badge badge-muted";
        } else {
          badgeC.textContent = "0 copied";
          badgeC.className = "badge badge-muted";
        }
      }
      if (descC) {
        descC.textContent = "Open a separate chat tab for each solver inside the same workspace folder above and paste its prompt:";
      }
      if (wrapC) {
        wrapC.innerHTML = buildManualButtonsHtml(st.solvers, true);
      }
    }
  }

  async function loadWizardStep5() {
    const tasks = [refreshOverview({ silent: true }), loadPrompts(false)];
    if (!state.harnesses.length) tasks.push(loadWizardHarnesses());
    await Promise.all(tasks);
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
          showStartButtons: false,
        }
      );
    }
    const isInit = Boolean((state.overview && state.overview.initialized) || state.wizardProvisionDone);
    toggleHidden("wiz-launch-uninit-banner", isInit);
    renderWizardStep5State();
    syncWizardProgressUi();
  }

  // ---------- Settings Tab & Expand Fleet Modal (schema_version: 2) ----------

  const POOL_HARNESS_ORDER = [
    "codex",
    "claude-code",
    "antigravity",
    "gemini-cli",
    "grok-build",
    "generic-mcp",
  ];
  const BUILTIN_REMOTE_PROVIDERS = new Set(["ssh", "http", "hybrid"]);

  function chipHarnessLabel(harness) {
    const h = String(harness || "").trim().toLowerCase();
    if (h === "generic-mcp") return "Other MCP";
    if (h === "antigravity") return "Antigravity";
    return harnessLabel(h);
  }

  function makeSmartPoolName(harness, existingPools = []) {
    const h = String(harness || "generic-mcp").trim().toLowerCase();
    const base = h === "generic-mcp" ? "mcp" : h.replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "pool";
    const taken = new Set(
      (Array.isArray(existingPools) ? existingPools : []).map((p) =>
        String((p && p.name) || "").trim().toLowerCase()
      )
    );
    if (!taken.has(base)) return base;
    let n = 2;
    while (taken.has(`${base}-${n}`)) n += 1;
    return `${base}-${n}`;
  }

  function isAutoPoolName(name, harness) {
    const cur = String(name || "").trim().toLowerCase();
    if (!cur) return true;
    if (cur === "default" || /^pool-\d+$/.test(cur)) return true;
    const h = String(harness || "").trim().toLowerCase();
    const base = h === "generic-mcp" ? "mcp" : h.replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
    if (!base) return false;
    return cur === base || new RegExp(`^${base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}-\\d+$`).test(cur);
  }

  function poolLaunchModeSummary(harness) {
    const h = String(harness || "").trim().toLowerCase();
    const label = harnessLabel(h);
    return CLI_DISPATCH_HARNESSES.has(h)
      ? `Runs automatically · Own ${label} Overseer`
      : `Chat tab via Prompts · Own ${label} Overseer`;
  }

  function buildPoolChangeImpact(basePools, currentPools, opts = {}) {
    const baseList = Array.isArray(basePools) ? basePools.filter(Boolean) : [];
    const curList = Array.isArray(currentPools) ? currentPools.filter(Boolean) : [];
    const paused = Boolean(opts && opts.paused);
    const fmtCount = (n) => `${n} solver${n === 1 ? "" : "s"}`;

    for (let i = 0; i < curList.length; i++) {
      const p = curList[i];
      const origH = String(p._origHarness || "").trim().toLowerCase();
      const curH = String(p.harness || "").trim().toLowerCase();
      if (origH && curH && origH !== curH) {
        const oldLabel = harnessLabel(origH);
        const newLabel = harnessLabel(curH);
        const oldW = Number.isFinite(Number(p._origWorkers)) && Number(p._origWorkers) > 0
          ? Math.floor(Number(p._origWorkers))
          : Math.max(1, Math.floor(Number(p.workers) || 1));
        const newW = Number.isFinite(Number(p.workers)) && Number(p.workers) > 0
          ? Math.floor(Number(p.workers))
          : oldW;
        return {
          kind: "warn",
          replaceIdx: i,
          oldHarness: origH,
          newHarness: curH,
          oldWorkers: oldW,
          newWorkers: newW,
          message: `Replaces ${oldLabel} (${fmtCount(oldW)} + ${oldLabel} Overseer) with ${newLabel} (${fmtCount(newW)} + ${newLabel} Overseer).`,
          actionLabel: `Keep ${oldLabel} & Add ${newLabel} Instead`,
        };
      }
    }

    const baseByKey = new Map();
    const baseHarnessCounts = new Map();
    baseList.forEach((p, idx) => {
      const h = String(p.harness || "").trim().toLowerCase();
      const name = String(p.name || "").trim().toLowerCase() || `pool-${idx}`;
      baseByKey.set(name, { harness: h, name, workers: countPoolWorkers(p) || 1, label: harnessLabel(h) });
      baseHarnessCounts.set(h, (baseHarnessCounts.get(h) || 0) + 1);
    });
    const curHarnessCounts = new Map();
    curList.forEach((p) => {
      const h = String(p.harness || "").trim().toLowerCase();
      curHarnessCounts.set(h, (curHarnessCounts.get(h) || 0) + 1);
    });
    const fmtPoolLabel = (h, name) => {
      const baseLbl = harnessLabel(h);
      const dup = (baseHarnessCounts.get(h) || 0) > 1 || (curHarnessCounts.get(h) || 0) > 1;
      return dup && name ? `${baseLbl} [${name}]` : baseLbl;
    };

    const curOrigKeys = new Set();
    const kept = [];
    const added = [];
    const resized = [];
    const renamed = [];
    const tuned = [];
    curList.forEach((p) => {
      const h = String(p.harness || "").trim().toLowerCase();
      const curName = String(p.name || "").trim().toLowerCase();
      const w = Number.isFinite(Number(p.workers)) && Number(p.workers) > 0 ? Math.floor(Number(p.workers)) : 1;
      const origName = String(p._origName || "").trim().toLowerCase();
      if (origName && baseByKey.has(origName)) {
        curOrigKeys.add(origName);
        const prev = baseByKey.get(origName);
        const origM = String(p._origModel ?? "").trim() || "default";
        const curM = String(p.model ?? "").trim() || "default";
        const origE = String(p._origEffort ?? "").trim().toLowerCase() || "default";
        const curE = String(p.effort ?? "").trim().toLowerCase() || "default";
        const meChanges = [];
        if (origM !== curM) meChanges.push(`model: ${origM} → ${curM}`);
        if (origE !== curE) meChanges.push(`effort: ${origE} → ${curE}`);
        if (curName && curName !== origName) {
          renamed.push(`${prev.label} [${origName}] → [${curName}]`);
          added.push(`${fmtPoolLabel(h, curName)} (${fmtCount(w)})`);
        } else if (prev.workers !== w || meChanges.length) {
          if (prev.workers !== w) {
            resized.push(`${fmtPoolLabel(h, curName)} (${prev.workers} → ${w} solvers)`);
          }
          if (meChanges.length) {
            tuned.push(`${fmtPoolLabel(h, curName)} (${meChanges.join(", ")})`);
          }
        } else {
          kept.push(`${fmtPoolLabel(h, curName)} (${fmtCount(w)})`);
        }
      } else {
        added.push(`${fmtPoolLabel(h, curName)} (${fmtCount(w)} + own ${harnessLabel(h)} Overseer)`);
      }
    });
    const removed = [];
    baseByKey.forEach((info, key) => {
      if (!curOrigKeys.has(key)) {
        removed.push(`${fmtPoolLabel(info.harness, info.name)} (${fmtCount(info.workers)})`);
      }
    });

    if (!added.length && !removed.length && !resized.length && !renamed.length && !tuned.length) {
      return null;
    }
    const parts = [];
    if (added.length && kept.length && !removed.length && !resized.length && !renamed.length && !tuned.length) {
      parts.push(`Keeps ${kept.join(", ")} and adds ${added.join(", ")}.`);
    } else {
      if (kept.length) parts.push(`Keeps ${kept.join(", ")}.`);
      if (renamed.length) parts.push(`Renames ${renamed.join(", ")} (stops old name and creates new one).`);
      if (resized.length) parts.push(`Updates ${resized.join(", ")}.`);
      if (tuned.length) parts.push(`Updates ${tuned.join(", ")} (running solvers restart automatically).`);
      if (added.length) parts.push(`Adds ${added.join(", ")}.`);
      if (removed.length) parts.push(`Removes ${removed.join(", ")}.`);
    }
    if (paused) {
      parts.push("Fleet is paused — changes save now and start when you Resume.");
    }
    return {
      kind: "info",
      replaceIdx: -1,
      message: parts.join(" "),
      actionLabel: "",
    };
  }

  function renderPoolImpactBanner(elId, basePools, currentPools, splitAttr) {
    const el = $(elId);
    if (!el) return null;
    const paused = Boolean(
      (state.overview && (state.overview.paused || state.overview.project_paused)) ||
      (state.settings && state.settings.paused)
    );
    const impact = buildPoolChangeImpact(basePools, currentPools, { paused });
    if (!impact) {
      el.className = "banner hidden mt-8";
      el.innerHTML = "";
      return null;
    }
    const tone = impact.kind === "warn" ? "banner-warn" : "banner-info";
    el.className = `banner ${tone} mt-8`;
    const btnHtml = impact.actionLabel
      ? `<button type="button" class="btn btn-secondary btn-xs" ${splitAttr}="${impact.replaceIdx}">${esc(impact.actionLabel)}</button>`
      : "";
    el.innerHTML = `<div class="pool-impact-row"><span class="small pool-impact-text">${esc(impact.message)}</span>${btnHtml}</div>`;
    return impact;
  }

  function splitReplacedPool(poolList, idx) {
    if (!Array.isArray(poolList) || !poolList[idx]) return -1;
    const row = poolList[idx];
    const origH = String(row._origHarness || "").trim().toLowerCase();
    const newH = String(row.harness || "").trim().toLowerCase();
    if (!origH || !newH || origH === newH) return -1;
    const oldW = Number.isFinite(Number(row._origWorkers)) && Number(row._origWorkers) > 0
      ? Math.floor(Number(row._origWorkers))
      : 1;
    const newW = Number.isFinite(Number(row.workers)) && Number(row.workers) > 0
      ? Math.floor(Number(row.workers))
      : oldW;
    row.harness = origH;
    row.workers = oldW;
    if (row._origName) row.name = row._origName;
    if (row._origModel !== undefined) row.model = row._origModel;
    if (row._origEffort !== undefined) row.effort = row._origEffort;
    const newName = makeSmartPoolName(newH, poolList);
    const added = makeDefaultPool(newName, newH, newW);
    added._origHarness = "";
    added._origName = "";
    poolList.push(added);
    return poolList.length - 1;
  }

  function isMultiNodeBackendConfigured(settingsData = state.settings) {
    const curBe = (settingsData && settingsData.config && settingsData.config.backend) || {};
    const provider = String(getVal("set-backend-provider", curBe.provider || "local"))
      .trim()
      .toLowerCase();
    if (provider === "hybrid") return true;
    if (provider !== "ssh" && provider !== "http") return false;
    if (hasEl("set-backend-nodes-json")) {
      const raw = getVal("set-backend-nodes-json").trim();
      if (raw) {
        try {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed)) return parsed.length > 1;
        } catch (_e) {
          // fall through to saved nodes
        }
      }
    }
    return Array.isArray(curBe.nodes) && curBe.nodes.length > 1;
  }

  function formatCustomProviderLabel(provider) {
    const raw = String(provider || "").trim();
    const clsPart = raw.includes(":") ? raw.split(":").pop() : raw;
    const clean = String(clsPart || raw).replace(/Backend$/, "").trim() || raw;
    return `${clean} (Custom plugin)`;
  }

  function validateAndCollectPools(rawPools, bounds = getPoolBounds("workers", 1, 64)) {
    const errors = {};
    const collectedPools = [];
    const seenPoolNames = new Set();
    let totalWorkers = 0;
    if (!Array.isArray(rawPools) || !rawPools.length) {
      errors["pools"] = "At least one AI app group is required.";
      return { pools: collectedPools, errors, totalWorkers: 0 };
    }
    rawPools.forEach((p, idx) => {
      const name = String(p.name || "").trim().toLowerCase();
      if (!name) {
        errors[`pools.${idx}.name`] = "Group name is required.";
      } else if (!POOL_NAME_RE.test(name)) {
        errors[`pools.${idx}.name`] =
          "Pool name must match lowercase letters, digits, '-' or '_' (max 64 chars, starting with letter/digit).";
      } else if (seenPoolNames.has(name)) {
        errors[`pools.${idx}.name`] = `Duplicate group name '${name}'.`;
      } else {
        seenPoolNames.add(name);
      }
      const workersNum = p.workers === "" ? NaN : Number(p.workers);
      if (!Number.isInteger(workersNum) || workersNum < bounds.min || workersNum > bounds.max) {
        errors[`pools.${idx}.workers`] = `Solvers must be an integer between ${bounds.min} and ${bounds.max}.`;
      } else {
        totalWorkers += workersNum;
      }
      const harnessNorm = String(p.harness || "generic-mcp").trim().toLowerCase();
      const rawEffort = EFFORT_UNSUPPORTED_HARNESSES.has(harnessNorm)
        ? "default"
        : String(p.effort || "default").trim().toLowerCase() || "default";
      const outPool = {
        name,
        harness: harnessNorm,
        model: String(p.model || "default").trim() || "default",
        effort: rawEffort,
        workers: Number.isInteger(workersNum) ? workersNum : p.workers,
        tier: String(p.tier || "any").trim().toLowerCase(),
        on_quota_hit: String(p.on_quota_hit || "cooldown_and_shift").trim().toLowerCase(),
        node_affinity: String(p.node_affinity || "any").trim() || "any",
      };
      if (typeof p.account_group === "string" && p.account_group.trim()) {
        outPool.account_group = p.account_group.trim();
      }
      if (
        Array.isArray(p.worker_names) &&
        Number.isInteger(workersNum) &&
        p.worker_names.length === workersNum
      ) {
        outPool.worker_names = p.worker_names.map((w) => String(w));
      } else {
        delete outPool.worker_names;
      }
      collectedPools.push(outPool);
    });
    if (totalWorkers > bounds.max) {
      errors["pools"] = `Total workers across all pools cannot exceed ${bounds.max} (currently ${totalWorkers}).`;
    }
    return { pools: collectedPools, errors, totalWorkers };
  }

  function renderPoolQuickAddChips(containerEl, dataAttr) {
    if (!containerEl) return;
    const detectedSet = new Set();
    (Array.isArray(state.harnesses) ? state.harnesses : []).forEach((h) => {
      if (h && (h.detected || h.installed || h.available)) {
        const hid = String(h.id || h.harness || "").trim().toLowerCase();
        if (hid) detectedSet.add(hid);
      }
    });
    containerEl.innerHTML = POOL_HARNESS_ORDER.map((hid) => {
      const installed = detectedSet.has(hid);
      const dot = installed ? `<span class="chip-installed-dot" title="Detected on this computer"></span>` : "";
      return `<button type="button" class="btn btn-secondary btn-xs fleet-add-chip" ${dataAttr}="${esc(hid)}">${dot}+ ${esc(chipHarnessLabel(hid))}</button>`;
    }).join("");
  }

  function pickNextSmartHarness(existingPools) {
    const used = new Set(
      (Array.isArray(existingPools) ? existingPools : []).map((p) =>
        String((p && p.harness) || "").trim().toLowerCase()
      )
    );
    const detected = (Array.isArray(state.harnesses) ? state.harnesses : [])
      .filter((h) => h && (h.detected || h.installed || h.available))
      .map((h) => String(h.id || h.harness || "").trim().toLowerCase())
      .filter(Boolean);
    for (const hid of detected) {
      if (VALID_HARNESSES.includes(hid) && !used.has(hid)) return hid;
    }
    for (const hid of POOL_HARNESS_ORDER) {
      if (!used.has(hid)) return hid;
    }
    return "codex";
  }

  function makeDefaultPool(name = "default", harness = "generic-mcp", workers = 4) {
    return {
      name,
      harness,
      model: "default",
      effort: "default",
      workers,
      tier: "any",
      on_quota_hit: "cooldown_and_shift",
      node_affinity: "any",
    };
  }

  function normalizePoolForEditor(p, idx) {
    const base = makeDefaultPool(idx === 0 ? "default" : `pool-${idx + 1}`);
    if (!p || typeof p !== "object") return base;
    const workersNum = countPoolWorkers(p) || base.workers;
    const out = {
      name: String(p.name || base.name),
      harness: String(p.harness || base.harness),
      model: String(p.model || base.model),
      effort: String(p.effort || base.effort).trim().toLowerCase() || "default",
      workers: workersNum,
      tier: String(p.tier || base.tier),
      on_quota_hit: String(p.on_quota_hit || base.on_quota_hit),
      node_affinity: String(p.node_affinity || base.node_affinity),
    };
    if (Array.isArray(p.worker_names)) {
      out.worker_names = p.worker_names.map((w) => String(w));
    }
    if (typeof p.account_group === "string" && p.account_group.trim()) {
      out.account_group = p.account_group.trim();
    }
    return out;
  }

  function toEditablePoolWithBaseline(p, idx) {
    const ed = normalizePoolForEditor(p, idx);
    ed._origHarness = String(ed.harness || "").trim().toLowerCase();
    ed._origWorkers = Number(ed.workers) || 1;
    ed._origName = String(ed.name || "").trim().toLowerCase();
    ed._origModel = ed.model;
    ed._origEffort = ed.effort;
    return ed;
  }

  function getHarnessModelCatalog(harness) {
    const h = String(harness || "").trim().toLowerCase();
    const map = state.harnessModels && typeof state.harnessModels === "object" ? state.harnessModels : {};
    const entry = map[h];
    if (entry && typeof entry === "object") {
      return {
        harness: h,
        source: String(entry.source || "none"),
        default_model: String(entry.default_model || ""),
        default_effort: String(entry.default_effort || ""),
        effort_supported: Boolean(entry.effort_supported),
        supported_efforts: Array.isArray(entry.supported_efforts) ? entry.supported_efforts : [],
        models: Array.isArray(entry.models) ? entry.models : [],
      };
    }
    const effortSupported = !EFFORT_UNSUPPORTED_HARNESSES.has(h);
    return {
      harness: h,
      source: "none",
      default_model: "",
      default_effort: "",
      effort_supported: effortSupported,
      supported_efforts: effortSupported ? getValidPoolEfforts().filter((e) => e !== "default") : [],
      models: [],
    };
  }

  function getEffortsForHarnessModel(harness, model) {
    const h = String(harness || "").trim().toLowerCase();
    if (EFFORT_UNSUPPORTED_HARNESSES.has(h)) return { supported: false, reason: "harness", efforts: [] };
    const cat = getHarnessModelCatalog(h);
    if (!cat.effort_supported) return { supported: false, reason: "harness", efforts: [] };
    const mClean = String(model || "").trim();
    if (mClean && mClean.toLowerCase() !== "default") {
      const hit = cat.models.find((m) => m && String(m.id || "") === mClean);
      if (hit) {
        const effs = Array.isArray(hit.efforts) ? hit.efforts : [];
        return effs.length
          ? { supported: true, reason: "", efforts: effs }
          : { supported: false, reason: "model", efforts: [] };
      }
    }
    const fallback = cat.supported_efforts.length
      ? cat.supported_efforts
      : getValidPoolEfforts().filter((e) => e !== "default");
    return { supported: true, reason: "", efforts: fallback };
  }

  function buildModelOptionsHtml(harness, currentModel, opts = {}) {
    const includeCustom = opts.includeCustom !== false;
    const detectedModel = String(opts.detectedModel || "").trim();
    const cat = getHarnessModelCatalog(harness);
    const cur = String(currentModel || "default").trim() || "default";
    const curIsDefault = cur.toLowerCase() === "default";
    let defLabel = cat.default_model || detectedModel;
    if (cat.default_model) {
      const defItem = cat.models.find((m) => m && m.id === cat.default_model);
      if (defItem && defItem.label && defItem.label !== defItem.id) defLabel = defItem.label;
    }
    const defSuffix = defLabel ? ` (${defLabel})` : "";
    const parts = [
      `<option value="default"${curIsDefault ? " selected" : ""}>App default${esc(defSuffix)}</option>`,
    ];
    const mainModels = [];
    const moreModels = [];
    let matchedCur = curIsDefault;
    cat.models.forEach((m) => {
      if (!m || !m.id) return;
      if (m.id === cur) matchedCur = true;
      const lbl = m.label && m.label !== m.id ? `${m.label} (${m.id})` : m.id;
      const optHtml = `<option value="${esc(m.id)}"${m.id === cur ? " selected" : ""}>${esc(lbl)}</option>`;
      if (String(m.section || "main").toLowerCase() === "overflow") moreModels.push(optHtml);
      else mainModels.push(optHtml);
    });
    parts.push(...mainModels);
    if (moreModels.length) {
      parts.push(`<optgroup label="More models">${moreModels.join("")}</optgroup>`);
    }
    if (!matchedCur) {
      parts.push(`<option value="${esc(cur)}" selected>${esc(cur)} (custom)</option>`);
    }
    if (includeCustom) {
      parts.push(`<option value="__custom__">Custom model…</option>`);
    }
    return parts.join("");
  }

  function buildEffortOptionsHtml(harness, model, currentEffort) {
    const info = getEffortsForHarnessModel(harness, model);
    const cur = String(currentEffort || "default").trim().toLowerCase() || "default";
    const opts = [`<option value="default"${cur === "default" ? " selected" : ""}>App default</option>`];
    const seen = new Set(["default"]);
    if (info.supported) {
      info.efforts.forEach((ef) => {
        const k = String(ef || "").trim().toLowerCase();
        if (!k || seen.has(k)) return;
        seen.add(k);
        opts.push(`<option value="${esc(k)}"${cur === k ? " selected" : ""}>${esc(effortLabel(k))}</option>`);
      });
      if (!seen.has(cur)) {
        opts.push(`<option value="${esc(cur)}" selected>${esc(effortLabel(cur))}</option>`);
      }
    }
    return {
      html: opts.join(""),
      disabled: !info.supported,
      reason: info.reason,
      efforts: info.efforts,
    };
  }

  function syncHarnessModelEffortPair(modelEl, effortEl, harness, curModel, curEffort, opts = {}) {
    const h = String(harness || "").trim().toLowerCase();
    const mVal = String(curModel || "default").trim() || "default";
    const eVal = String(curEffort || "default").trim().toLowerCase() || "default";
    if (modelEl && !opts.effortOnly) {
      modelEl.innerHTML = buildModelOptionsHtml(h, mVal, { includeCustom: false });
      modelEl.value = mVal;
    }
    if (effortEl) {
      const effInfo = buildEffortOptionsHtml(h, mVal, eVal);
      let nextEff = effInfo.disabled ? "default" : eVal;
      if (opts.clampUnsupported && !effInfo.disabled && nextEff !== "default" && !effInfo.efforts.includes(nextEff)) {
        nextEff = "default";
      }
      const finalInfo = nextEff === eVal ? effInfo : buildEffortOptionsHtml(h, mVal, nextEff);
      effortEl.innerHTML = finalInfo.html;
      effortEl.disabled = finalInfo.disabled;
      effortEl.value = nextEff;
    }
  }

  function isQuickSelectFocusedIn(containerEl, opts = {}) {
    if (opts && opts.force) return false;
    if (!containerEl || typeof document === "undefined") return false;
    const active = document.activeElement;
    if (!active || !containerEl.contains(active)) return false;
    return Boolean(
      active.matches && active.matches(".js-pool-quick-model, .js-pool-quick-effort, .js-overseer-quick-model, .js-overseer-quick-effort")
    );
  }

  function renderPoolQuickControlsHtml(pool, opts = {}) {
    if (!pool || typeof pool !== "object") return "";
    const pName = String(pool.name || "default").trim().toLowerCase();
    const hKey = String(pool.harness || "generic-mcp").trim().toLowerCase();
    if (!CLI_DISPATCH_HARNESSES.has(hKey)) return "";
    const busy = Boolean(opts.busy);
    const curModel = String(pool.model || "default").trim() || "default";
    const curEffort = String(pool.effort || "default").trim().toLowerCase() || "default";
    const detModel = String(pool.detected_model || "").trim();
    const modelOpts = buildModelOptionsHtml(hKey, curModel, {
      includeCustom: true,
      detectedModel: detModel,
    });
    const effInfo = buildEffortOptionsHtml(hKey, curModel, curEffort);
    const hLabel = harnessLabel(hKey);
    const effHtml = EFFORT_UNSUPPORTED_HARNESSES.has(hKey)
      ? ""
      : `<select class="solver-group-select js-pool-quick-effort" data-pool="${esc(pName)}" data-harness="${esc(hKey)}" data-prev="${esc(curEffort)}" aria-label="${esc(hLabel)} effort" title="Reasoning effort for ${esc(pName)} (changing automatically restarts running solvers)"${busy || effInfo.disabled ? " disabled" : ""}>${effInfo.html}</select>`;
    return `<select class="solver-group-select js-pool-quick-model" data-pool="${esc(pName)}" data-harness="${esc(hKey)}" data-prev="${esc(curModel)}" aria-label="${esc(hLabel)} model" title="Model for ${esc(pName)} (changing automatically restarts running solvers)"${busy ? " disabled" : ""}>${modelOpts}</select>${effHtml}`;
  }

  function populateWizardModelDatalist() {
    const dl = $("wiz-model-list");
    if (!dl) return;
    const h = getVal("wiz-harness", "generic-mcp");
    const cat = getHarnessModelCatalog(h);
    dl.innerHTML = cat.models
      .map((m) => `<option value="${esc(m.id)}">${esc(m.label || m.id)}</option>`)
      .join("");
  }

  async function quickConfigurePool(poolName, patch = {}) {
    const pName = String(poolName || "").trim().toLowerCase();
    if (!pName || state.poolActionInFlight.has(pName)) return;
    state.poolActionInFlight.add(pName);
    document.querySelectorAll(".js-pool-quick-model, .js-pool-quick-effort").forEach((el) => {
      if (String(el.getAttribute("data-pool") || "").trim().toLowerCase() === pName) {
        el.disabled = true;
      }
    });
    const wsEpoch = state.workspaceEpoch;
    try {
      const payload = {
        pool: pName,
        apply: true,
        expected_config_version: String(
          (state.overview && state.overview.config_version) ||
          (state.settings && state.settings.config_version) ||
          ""
        ).trim(),
      };
      if (Object.prototype.hasOwnProperty.call(patch, "model")) payload.model = patch.model;
      if (Object.prototype.hasOwnProperty.call(patch, "effort")) payload.effort = patch.effort;
      const { ok, data } = await api("POST", "/api/pools/configure", payload);
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!ok || !data || !data.ok) {
        const errTxt =
          (data && data.error) ||
          (data && data.errors && Object.values(data.errors).join("; ")) ||
          "Could not update pool model/effort.";
        toast(errTxt, "err");
      } else {
        if (!state.settingsDirty && state.settings) {
          state.settings.config = data.config;
          if (data.config_version !== undefined) state.settings.config_version = data.config_version;
          populateSettingsForm(state.settings);
        } else if (state.settingsDirty) {
          showSettingsConflictBanner(
            `Pool '${pName}' was updated from Overview. Your unsaved Settings edits were kept — reload from disk before saving.`
          );
        }
        state.prompts = null;
        state.doctor = null;
        broadcastSync("config_saved");
        const modelShown = String(data.model || "default");
        const effShown = String(data.effort || "default");
        let suffix = "";
        if (data.restarted) suffix = " — restarted solvers automatically.";
        else if (data.restart_skipped_reason === "paused") suffix = " — paused, applies on Resume.";
        else if (data.restart_skipped_reason === "pool_stopped") suffix = " — pool is stopped, applies on Start.";
        else suffix = ".";
        toast(`Switched ${pName} to ${modelShown} (${effortLabel(effShown)})${suffix}`, "ok");
      }
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!err.handled) toast(`Update failed: ${err.message}`, "err");
    } finally {
      state.poolActionInFlight.delete(pName);
      if (wsEpoch === state.workspaceEpoch) {
        await refreshOverview({ silent: true, force: true });
      }
    }
  }

  async function quickConfigureOverseer(harness, patch = {}) {
    const hKey = String(harness || "").trim().toLowerCase();
    if (!hKey || state.overseerActionInFlight.has(hKey)) return;
    state.overseerActionInFlight.add(hKey);
    document.querySelectorAll(".js-overseer-quick-model, .js-overseer-quick-effort").forEach((el) => {
      if (String(el.getAttribute("data-overseer-harness") || "").trim().toLowerCase() === hKey) {
        el.disabled = true;
      }
    });
    const wsEpoch = state.workspaceEpoch;
    try {
      const payload = {
        harness: hKey,
        apply: true,
        expected_config_version: String(
          (state.overview && state.overview.config_version) ||
          (state.settings && state.settings.config_version) ||
          ""
        ).trim(),
      };
      if (Object.prototype.hasOwnProperty.call(patch, "model")) payload.model = patch.model;
      if (Object.prototype.hasOwnProperty.call(patch, "effort")) payload.effort = patch.effort;
      const { ok, data } = await api("POST", "/api/overseers/configure", payload);
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!ok || !data || !data.ok) {
        const errTxt =
          (data && data.error) ||
          (data && data.errors && Object.values(data.errors).join("; ")) ||
          "Could not update overseer model/effort.";
        toast(errTxt, "err");
      } else {
        if (!state.settingsDirty && state.settings) {
          state.settings.config = data.config;
          if (data.config_version !== undefined) state.settings.config_version = data.config_version;
          populateSettingsForm(state.settings);
        } else if (state.settingsDirty) {
          showSettingsConflictBanner(
            `Overseer '${hKey}' was updated from Overview. Your unsaved Settings edits were kept — reload from disk before saving.`
          );
        }
        state.prompts = null;
        broadcastSync("config_saved");
        const hLabel = hKey === "all" ? "all" : harnessLabel(hKey);
        const effShown = String(data.effort || "default");
        const modelShown = resolveDisplayModel(hKey, data.model || "default");
        let suffix = "";
        if (data.restarted) suffix = " — restarted overseer automatically.";
        else if (data.restart_skipped_reason === "paused") suffix = " — paused, applies on Resume.";
        else if (data.restart_skipped_reason === "overseer_stopped") suffix = " — overseer is stopped, applies on Start.";
        else suffix = ".";
        toast(`Switched ${hLabel} overseer to ${modelShown} (${effortLabel(effShown)})${suffix}`, "ok");
      }
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!err.handled) toast(`Update failed: ${err.message}`, "err");
    } finally {
      state.overseerActionInFlight.delete(hKey);
      if (wsEpoch === state.workspaceEpoch) {
        await refreshOverview({ silent: true, force: true });
      }
    }
  }

  function renderPoolGroupCardHtml(p, idx, opts = {}) {
    const prefix = opts.prefix || "set-pool";
    const keyAttr = opts.keyAttr || "data-pool-key";
    const idxAttr = opts.idxAttr || "data-pool-idx";
    const rowClass = opts.rowClass || "pool-row-card";
    const rowAttr = opts.rowAttr || "data-pool-row";
    const removeClass = opts.removeClass || "js-remove-pool";
    const removeAttr = opts.removeAttr || "data-pool-idx";
    const stepAttr = opts.stepAttr || "data-set-pool-step";
    const noteAttr = opts.noteAttr || "data-pool-effort-note";
    const canRemove = Boolean(opts.canRemove);
    const detOpen = opts.detOpen ? " open" : "";
    const multiNode = Boolean(opts.showNodeAffinity);
    const errorsMap = opts.errorsMap instanceof Map ? opts.errorsMap : new Map();

    const workersBounds = getPoolBounds("workers", 1, 64);
    const validEfforts = getValidPoolEfforts();
    const hKey = String(p.harness || "generic-mcp").trim().toLowerCase();
    const hDisplay = harnessLabel(hKey);
    const isCli = CLI_DISPATCH_HARNESSES.has(hKey);
    const modelCat = getHarnessModelCatalog(hKey);
    const hasModelChoices = modelCat.models.length > 0;
    const modelVal = String(p.model || "").trim();
    const modelDisplay = modelVal.toLowerCase() === "default" ? "" : modelVal;
    const modelKnown =
      !modelDisplay || modelCat.models.some((m) => m && String(m.id || "") === modelDisplay);
    const modelSelectHtml = hasModelChoices
      ? `<select id="${prefix}-${idx}-model-select" class="mono" ${idxAttr}="${idx}" ${keyAttr}="model-select">${buildModelOptionsHtml(hKey, modelVal || "default", { includeCustom: true })}</select>`
      : "";
    const modelInputClass = hasModelChoices && modelKnown ? "mono mt-4 hidden" : "mono";
    const effRendered = buildEffortOptionsHtml(hKey, modelVal || "default", p.effort);
    const effortUnsupported = effRendered.disabled;
    const effortNoteText = effRendered.disabled
      ? (effRendered.reason === "model" ? "Not supported by this model" : `Not used by ${hDisplay}`)
      : "";

    const harnessOptions = VALID_HARNESSES.map(
      (h) => `<option value="${esc(h)}"${hKey === h ? " selected" : ""}>${esc(harnessLabel(h))}</option>`
    ).join("");
    const tierOptions = VALID_POOL_TIERS.map(
      (t) => `<option value="${esc(t)}"${p.tier === t ? " selected" : ""}>${esc(tierLabel(t))}</option>`
    ).join("");
    const quotaOptions = VALID_QUOTA_POLICIES.map(
      (q) => `<option value="${esc(q)}"${p.on_quota_hit === q ? " selected" : ""}>${esc(QUOTA_LABELS[q] || q)}</option>`
    ).join("");
    const effortOptions = effRendered.html;
    const errSpan = (field) => {
      const key = `pools.${idx}.${field}`;
      return `<span class="field-error" data-err="${key}">${esc(errorsMap.get(key) || "")}</span>`;
    };
    const removeBtn = canRemove
      ? `<button type="button" class="btn btn-danger btn-xs ${removeClass}" ${removeAttr}="${idx}">Remove</button>`
      : "";
    const curWorkersNum = Number(p.workers);
    const decDisabled = Number.isFinite(curWorkersNum) && curWorkersNum <= workersBounds.min ? " disabled" : "";
    const incDisabled = Number.isFinite(curWorkersNum) && curWorkersNum >= workersBounds.max ? " disabled" : "";
    const modeClass = isCli ? "badge-ok" : "badge-accent";
    const affHiddenClass = multiNode ? "" : " hidden";

    const helpTip = (title, text) =>
      `<button type="button" class="help-tip" data-help-title="${esc(title)}" data-help="${esc(text)}" aria-label="Explain ${esc(title)}">?</button>`;
    const labelWithHelp = (forId, labelTxt, helpTitle, helpText) =>
      `<span class="field-label-row label-with-help"><label for="${esc(forId)}">${labelTxt}</label>${helpTip(helpTitle, helpText)}</span>`;

    return `<div class="${rowClass}" ${rowAttr}="${idx}">
      <div class="pool-card-head-row">
        <div class="pool-card-title-row">
          <strong class="js-pool-card-title">${esc(hDisplay)}</strong>
          <span class="badge ${modeClass} pool-mode-hint js-pool-mode-badge">${esc(poolLaunchModeSummary(hKey))}</span>
        </div>
        ${removeBtn}
      </div>
      <div class="form-grid-4">
        <div class="field">
          ${labelWithHelp(`${prefix}-${idx}-harness`, "AI App", "AI App", "Which AI coding app runs these solvers. CLI apps (Codex, Claude Code, Antigravity, Gemini CLI, Grok Build) start and stop automatically; Other MCP connects via chat tabs using Prompts.")}
          <select id="${prefix}-${idx}-harness" ${idxAttr}="${idx}" ${keyAttr}="harness">${harnessOptions}</select>
          ${errSpan("harness")}
        </div>
        <div class="field">
          ${labelWithHelp(`${prefix}-${idx}-workers`, "Solvers", "Solvers", "How many isolated solver folders to run in this group. More than 10 total solvers automatically continue lease-free.")}
          <div class="num-stepper num-stepper-sm">
            <button type="button" ${stepAttr}="-1" ${idxAttr}="${idx}" aria-label="Decrease solvers"${decDisabled}>−</button>
            <input type="number" id="${prefix}-${idx}-workers" min="${workersBounds.min}" max="${workersBounds.max}" ${idxAttr}="${idx}" ${keyAttr}="workers" value="${esc(p.workers)}">
            <button type="button" ${stepAttr}="1" ${idxAttr}="${idx}" aria-label="Increase solvers"${incDisabled}>+</button>
          </div>
          ${errSpan("workers")}
        </div>
        <div class="field">
          ${labelWithHelp(`${prefix}-${idx}-model`, "Model", "Model", "Optional model name for this group. Choose a detected model or pick Custom model to enter any slug; leave as App default to use the AI app's default.")}
          ${modelSelectHtml}
          <input type="text" id="${prefix}-${idx}-model" class="${modelInputClass}" ${idxAttr}="${idx}" ${keyAttr}="model" value="${esc(modelDisplay)}" placeholder="${hasModelChoices ? "Enter custom model ID" : "App default"}">
          ${errSpan("model")}
        </div>
        <div class="field">
          ${labelWithHelp(`${prefix}-${idx}-effort`, "Effort", "Reasoning Effort", "Optional reasoning level for apps and models that support it (such as Codex and Claude Code). Leave as App default if unsure.")}
          <select id="${prefix}-${idx}-effort" ${idxAttr}="${idx}" ${keyAttr}="effort"${effortUnsupported ? " disabled" : ""}>${effortOptions}</select>
          <span class="field-help" ${noteAttr}="${idx}">${esc(effortNoteText)}</span>
          ${errSpan("effort")}
        </div>
      </div>
      <div class="pool-secondary-row">
        <p class="field-help">Targeting is governed dynamically by the Active Overseer based on live conversion rates.</p>
        <details class="subtle-disclosure pool-more-disclosure"${detOpen}>
          <summary>More options</summary>
          <div class="form-grid-2 mt-8">
            <div class="field">
              ${labelWithHelp(`${prefix}-${idx}-name`, "Group Name", "Group Name", "Short lowercase label used in logs, prompts, and solver folders. Generated automatically when you pick an AI app.")}
              <input type="text" id="${prefix}-${idx}-name" class="mono" ${idxAttr}="${idx}" ${keyAttr}="name" value="${esc(p.name)}" placeholder="default">
              ${errSpan("name")}
            </div>
            <div class="field">
              ${labelWithHelp(`${prefix}-${idx}-quota`, "If Rate-Limited", "If Rate-Limited", "What happens if this AI app hits a rate limit: cool down and let other groups continue, or pause this group until resumed.")}
              <select id="${prefix}-${idx}-quota" ${idxAttr}="${idx}" ${keyAttr}="on_quota_hit">${quotaOptions}</select>
              ${errSpan("on_quota_hit")}
            </div>
            <div class="field js-pool-affinity-field${affHiddenClass}">
              ${labelWithHelp(`${prefix}-${idx}-affinity`, "Preferred Compute Machine", "Preferred Compute Machine", "When using multiple proof-checking machines, enter a machine name, tag, or transport. Leave as 'any' to pick automatically.")}
              <input type="text" id="${prefix}-${idx}-affinity" class="mono" ${idxAttr}="${idx}" ${keyAttr}="node_affinity" value="${esc(p.node_affinity)}" placeholder="any">
              ${errSpan("node_affinity")}
            </div>
          </div>
        </details>
      </div>
    </div>`;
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
        if (!key || key === "model-select") return;
        const raw = String(el.value ?? "").trim();
        if (key === "workers") {
          item[key] = raw === "" ? "" : Number(raw);
        } else if (key === "model") {
          item[key] = raw === "" ? "default" : raw;
        } else {
          item[key] = raw;
        }
      });
      return item;
    });
    state.settingsPools = collected;
    return collected;
  }

  function renderSettingsPools(opts = {}) {
    hideHelpPopover();
    const container = $("set-pools-list");
    if (!container) return;
    if (!Array.isArray(state.settingsPools) || !state.settingsPools.length) {
      state.settingsPools = [makeDefaultPool()];
    }
    const removedIdx = Number.isInteger(opts.removedIdx) ? opts.removedIdx : -1;
    const openDetailsRows = new Set();
    const savedPoolErrors = new Map();
    const baseCfgPools =
      state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
        ? state.settings.config.pools
        : [];
    container.querySelectorAll(".pool-row-card[data-pool-row]").forEach((row) => {
      let idx = Number(row.getAttribute("data-pool-row"));
      if (!Number.isInteger(idx) || idx < 0) return;
      if (removedIdx >= 0) {
        if (idx === removedIdx) return;
        if (idx > removedIdx) idx -= 1;
      }
      const det = row.querySelector("details");
      if (det && det.open) openDetailsRows.add(idx);
      row.querySelectorAll(".field-error[data-err]").forEach((errEl) => {
        const txt = String(errEl.textContent || "").trim();
        if (!txt) return;
        const rawKey = String(errEl.getAttribute("data-err") || "");
        const m = rawKey.match(/^pools\.(\d+)\.(.+)$/);
        if (m) savedPoolErrors.set(`pools.${idx}.${m[2]}`, txt);
      });
    });

    const canRemove = state.settingsPools.length > 1;
    const multiNode = isMultiNodeBackendConfigured();
    container.innerHTML = state.settingsPools
      .map((p, idx) =>
        renderPoolGroupCardHtml(p, idx, {
          prefix: "set-pool",
          keyAttr: "data-pool-key",
          idxAttr: "data-pool-idx",
          rowClass: "pool-row-card",
          rowAttr: "data-pool-row",
          removeClass: "js-remove-pool",
          removeAttr: "data-pool-idx",
          stepAttr: "data-set-pool-step",
          noteAttr: "data-pool-effort-note",
          canRemove,
          detOpen: openDetailsRows.has(idx),
          showNodeAffinity: multiNode,
          errorsMap: savedPoolErrors,
        })
      )
      .join("");
    renderPoolQuickAddChips($("set-pools-add-chips"), "data-set-add-harness");
    renderPoolImpactBanner("set-pools-impact", baseCfgPools, state.settingsPools, "data-set-split-replace");
    if (Number.isInteger(opts.focusPoolIdx)) {
      const focusEl = $(`set-pool-${opts.focusPoolIdx}-model`) || $(`set-pool-${opts.focusPoolIdx}-harness`);
      if (focusEl) focusEl.focus();
    }
  }

  function addSettingsPoolRow(preferredHarness = "") {
    syncPoolsFromDom();
    const nextHarness =
      preferredHarness && VALID_HARNESSES.includes(String(preferredHarness).trim().toLowerCase())
        ? String(preferredHarness).trim().toLowerCase()
        : pickNextSmartHarness(state.settingsPools);
    const candidate = makeSmartPoolName(nextHarness, state.settingsPools);
    state.settingsPools.push(makeDefaultPool(candidate, nextHarness, 1));
    renderSettingsPools({ focusPoolIdx: state.settingsPools.length - 1 });
    state.settingsEditSeq += 1;
    setSettingsDirty(true);
  }

  function removeSettingsPoolRow(idx) {
    syncPoolsFromDom();
    if (state.settingsPools.length <= 1) return;
    if (idx < 0 || idx >= state.settingsPools.length) return;
    state.settingsPools.splice(idx, 1);
    renderSettingsPools({ removedIdx: idx });
    state.settingsEditSeq += 1;
    setSettingsDirty(true);
  }

  function syncFleetModalMeta() {
    const total = (Array.isArray(state.fleetModalPools) ? state.fleetModalPools : []).reduce(
      (sum, p) => sum + (Number.isFinite(Number(p && p.workers)) && Number(p.workers) > 0 ? Math.floor(Number(p.workers)) : 0),
      0
    );
    setText("fleet-modal-total", `${total} solver${total === 1 ? "" : "s"}`);
    toggleHidden("fleet-modal-lease-note", total <= 10);
    const baseSettings = state.fleetModalBaseSettings || state.settings;
    const basePools =
      baseSettings && baseSettings.config && Array.isArray(baseSettings.config.pools)
        ? baseSettings.config.pools
        : [];
    renderPoolImpactBanner("fleet-modal-impact", basePools, state.fleetModalPools, "data-fm-split-replace");
  }

  function renderFleetModal(opts = {}) {
    const container = $("fleet-modal-list");
    if (!container) return;
    if (!Array.isArray(state.fleetModalPools) || !state.fleetModalPools.length) {
      state.fleetModalPools = [makeDefaultPool("codex", "codex", 1)];
    }
    const openDetailsRows = new Set();
    const removedIdx = Number.isInteger(opts.removedIdx) ? opts.removedIdx : -1;
    container.querySelectorAll(".fleet-group-card[data-fm-row]").forEach((row) => {
      let idx = Number(row.getAttribute("data-fm-row"));
      if (!Number.isInteger(idx) || idx < 0) return;
      if (removedIdx >= 0) {
        if (idx === removedIdx) return;
        if (idx > removedIdx) idx -= 1;
      }
      const det = row.querySelector("details");
      if (det && det.open) openDetailsRows.add(idx);
    });
    const errorsMap = new Map();
    Object.entries(state.fleetModalErrors || {}).forEach(([k, v]) => {
      if (v) errorsMap.set(k, String(v));
      if (k.startsWith("pools.")) {
        const m = k.match(/^pools\.(\d+)\.name$/);
        if (m) openDetailsRows.add(Number(m[1]));
      }
    });
    const canRemove = state.fleetModalPools.length > 1;
    const baseSettings = state.fleetModalBaseSettings || state.settings;
    const multiNode = isMultiNodeBackendConfigured(baseSettings);
    container.innerHTML = state.fleetModalPools
      .map((p, idx) =>
        renderPoolGroupCardHtml(p, idx, {
          prefix: "fm-pool",
          keyAttr: "data-fm-key",
          idxAttr: "data-fm-idx",
          rowClass: "pool-row-card fleet-group-card",
          rowAttr: "data-fm-row",
          removeClass: "js-fm-remove-pool",
          removeAttr: "data-fm-remove",
          stepAttr: "data-fm-step",
          noteAttr: "data-fm-effort-note",
          canRemove,
          detOpen: openDetailsRows.has(idx),
          showNodeAffinity: multiNode,
          errorsMap,
        })
      )
      .join("");
    renderPoolQuickAddChips($("fleet-modal-add-chips"), "data-fm-add-harness");
    syncFleetModalMeta();
    if (Number.isInteger(opts.focusPoolIdx)) {
      const focusEl = $(`fm-pool-${opts.focusPoolIdx}-workers`) || $(`fm-pool-${opts.focusPoolIdx}-model`);
      if (focusEl) focusEl.focus();
    }
  }

  function addFleetModalPool(harness) {
    const h = VALID_HARNESSES.includes(String(harness || "").trim().toLowerCase())
      ? String(harness).trim().toLowerCase()
      : pickNextSmartHarness(state.fleetModalPools);
    const name = makeSmartPoolName(h, state.fleetModalPools);
    state.fleetModalPools.push(makeDefaultPool(name, h, 1));
    state.fleetModalErrors = {};
    toggleHidden("fleet-modal-error", true);
    toggleHidden("fleet-modal-handoff", true);
    renderFleetModal({ focusPoolIdx: state.fleetModalPools.length - 1 });
  }

  async function openFleetModal() {
    toggleHidden("fleet-modal-error", true);
    toggleHidden("fleet-modal-handoff", true);
    state.fleetModalErrors = {};
    state.fleetModalSaving = false;
    const saveBtn = $("btn-fleet-modal-save");
    if (saveBtn) {
      saveBtn.disabled = false;
      saveBtn.textContent = "Save & Apply";
    }
    const wsEpoch = state.workspaceEpoch;
    let srcSettings = state.settings;
    if (!srcSettings || !srcSettings.config || !srcSettings.config_version) {
      try {
        const { data } = await api("GET", "/api/settings");
        if (wsEpoch !== state.workspaceEpoch) return;
        srcSettings = data;
        if (!state.settingsDirty) {
          state.settings = data;
          populateSettingsForm(data);
        }
      } catch (err) {
        if (wsEpoch !== state.workspaceEpoch) return;
        if (!err.handled) toast(`Could not load current solvers: ${err.message}`, "err");
        return;
      }
    } else if (!state.settingsDirty) {
      // Refresh silently to avoid stale config_version conflicts
      try {
        const { data } = await api("GET", "/api/settings");
        if (wsEpoch !== state.workspaceEpoch) return;
        srcSettings = data;
        state.settings = data;
        populateSettingsForm(data);
      } catch (_e) {
        // Use cached settings snapshot if refresh fails transiently
      }
    }
    state.fleetModalBaseSettings = srcSettings;
    const rawPools =
      srcSettings && srcSettings.config && Array.isArray(srcSettings.config.pools) && srcSettings.config.pools.length
        ? srcSettings.config.pools
        : [makeDefaultPool("codex", "codex", 1)];
    state.fleetModalPools = rawPools.map((p, idx) => toEditablePoolWithBaseline(p, idx));
    renderFleetModal();
    openModal("modal-fleet");
    if (!state.harnesses.length) {
      api("GET", "/api/harnesses")
        .then(({ data }) => {
          if (wsEpoch !== state.workspaceEpoch) return;
          const list = Array.isArray(data) ? data : data && Array.isArray(data.harnesses) ? data.harnesses : [];
          if (list.length) {
            state.harnesses = list;
            if (data && data.harness_models && typeof data.harness_models === "object") {
              state.harnessModels = data.harness_models;
              renderFleetModal();
            }
            renderPoolQuickAddChips($("fleet-modal-add-chips"), "data-fm-add-harness");
          }
        })
        .catch(() => {});
    }
  }

  async function applySavedSettingsImpact(data, { setStatusText = () => {}, wsEpoch = state.workspaceEpoch } = {}) {
    const impact = (data && data.reload_impact) || {};
    const isPausedNow = Boolean(
      data.paused ||
        data.project_paused ||
        data.blocked_external ||
        (data.paused === undefined && resolvePauseState(state.overview).isPaused)
    );
    const autoApply = {
      worktreesSynced: [],
      worktreesError: "",
      needsFullProvision: false,
      servicesRestarted: false,
      daemonsRestarted: [],
      servicesError: "",
      daemonRestartSkipped: false,
      poolsRestarted: [],
      poolsStarted: [],
      poolsStoppedOnly: [],
      poolsRestartSkipped: [],
      poolsManualHandoff: [],
      poolsRemovedStopped: [],
      overseersRemovedStopped: [],
      overseersRestarted: [],
      overseersRestartSkipped: [],
      overseersStarted: [],
      poolsError: "",
      aborted: false,
    };

    if (impact.needs_worktree_provision) {
      setStatusText("Preparing folders...");
      try {
        const { ok: wtOk, data: wtData } = await api("POST", "/api/workspace/sync-worktrees", {});
        if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
        if (wtOk && wtData && wtData.ok) {
          autoApply.worktreesSynced = [
            ...(wtData.created_workers || []),
            ...(wtData.created_submitters || []),
          ];
        } else if (wtData && wtData.needs_full_provision) {
          autoApply.needsFullProvision = true;
        } else {
          autoApply.worktreesError = (wtData && wtData.error) || "Failed to create missing solver folders.";
        }
      } catch (wtErr) {
        if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
        autoApply.worktreesError = wtErr.message || "Failed to create missing solver folders.";
      }
    }

    const daemonsToRestart = Array.isArray(impact.daemons_to_restart)
      ? impact.daemons_to_restart.filter(Boolean)
      : impact.needs_daemon_restart
        ? ["all"]
        : [];
    if (daemonsToRestart.length > 0) {
      if (autoApply.needsFullProvision || autoApply.worktreesError) {
        autoApply.daemonRestartSkipped = true;
      } else {
        const scopes = daemonsToRestart.includes("all") ? ["all"] : daemonsToRestart;
        setStatusText(scopes[0] === "all" ? "Restarting services..." : `Restarting ${scopes.join(", ")}...`);
        state.overviewReqSeq += 1;
        const svcErrs = [];
        for (const scope of scopes) {
          try {
            const { ok: rOk, data: rData } = await api("POST", "/api/daemons/restart", { only: scope });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!rOk || !rData || !rData.ok) {
              svcErrs.push(formatDaemonFailure(`Restart ${scope} failed`, rData));
            } else {
              autoApply.daemonsRestarted.push(scope);
            }
          } catch (rErr) {
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            svcErrs.push(
              rErr.data
                ? formatDaemonFailure(`Restart ${scope} failed`, rErr.data)
                : rErr.message || `Restart ${scope} failed.`
            );
          }
        }
        autoApply.servicesRestarted = autoApply.daemonsRestarted.length > 0;
        if (svcErrs.length) {
          autoApply.servicesError = svcErrs.join("; ");
        }
      }
    }

    const pErrs = [];
    const removedOverseers = Array.isArray(data.removed_running_overseers)
      ? data.removed_running_overseers
      : Array.isArray(impact.removed_running_overseers)
        ? impact.removed_running_overseers
        : [];
    for (const ovH of removedOverseers) {
      try {
        const { ok: oOk, data: oData } = await api("POST", "/api/overseers/stop", { harness: ovH });
        if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
        if (!oOk || !oData || oData.ok === false) {
          pErrs.push(formatOverseerFailures(oData, `stop overseer '${ovH}' failed`));
        } else {
          autoApply.overseersRemovedStopped.push(ovH);
        }
      } catch (oErr) {
        if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
        pErrs.push(`stop overseer '${ovH}': ${oErr.message}`);
      }
    }

    const affectedPools = Array.isArray(impact.affected_running_pools) ? impact.affected_running_pools : [];
    const removedPools = Array.isArray(impact.removed_running_pools) ? impact.removed_running_pools : [];
    if (removedPools.length > 0) {
      setStatusText("Stopping removed groups...");
      for (const pName of removedPools) {
        try {
          const { ok: sOk, data: sData } = await api("POST", "/api/pools/stop", { pool: pName });
          if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
          if (!sOk || !sData || sData.ok === false) {
            pErrs.push((sData && sData.error) || `stop '${pName}' failed`);
          } else {
            autoApply.poolsRemovedStopped.push(pName);
          }
        } catch (sErr) {
          if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
          pErrs.push(`stop '${pName}': ${sErr.message}`);
        }
      }
    }
    if (affectedPools.length > 0) {
      if (isPausedNow || autoApply.needsFullProvision || autoApply.worktreesError) {
        autoApply.poolsRestartSkipped.push(...affectedPools);
      } else {
        setStatusText("Restarting solvers...");
        for (const pName of affectedPools) {
          try {
            const { ok: sOk, data: sData } = await api("POST", "/api/pools/stop", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!sOk || !sData || sData.ok === false) {
              pErrs.push((sData && sData.error) || `stop '${pName}' failed`);
              continue;
            }
            const { ok: stOk, data: stData } = await api("POST", "/api/pools/start", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!stOk || !stData || stData.ok === false) {
              autoApply.poolsStoppedOnly.push(pName);
              pErrs.push((stData && stData.error) || `start '${pName}' failed`);
            } else if (stData.mode === "mcp_attached") {
              autoApply.poolsManualHandoff.push(pName);
            } else {
              autoApply.poolsRestarted.push(pName);
            }
          } catch (pErr) {
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            pErrs.push(`restart '${pName}': ${pErr.message}`);
          }
        }
      }
    }
    const addedPools = Array.isArray(impact.added_pools_to_start) ? impact.added_pools_to_start : [];
    if (addedPools.length > 0) {
      if (isPausedNow || autoApply.needsFullProvision || autoApply.worktreesError) {
        autoApply.poolsRestartSkipped.push(...addedPools);
      } else {
        setStatusText("Starting new solvers...");
        for (const pName of addedPools) {
          try {
            const { ok: stOk, data: stData } = await api("POST", "/api/pools/start", { pool: pName });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!stOk || !stData || stData.ok === false) {
              pErrs.push((stData && stData.error) || `start '${pName}' failed`);
            } else if (stData.mode === "mcp_attached") {
              autoApply.poolsManualHandoff.push(pName);
            } else {
              autoApply.poolsStarted.push(pName);
            }
          } catch (pErr) {
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            pErrs.push(`start '${pName}': ${pErr.message}`);
          }
        }
      }
    }
    const affectedOverseers = Array.isArray(impact.affected_running_overseers)
      ? impact.affected_running_overseers
      : [];
    if (affectedOverseers.length > 0) {
      if (isPausedNow || autoApply.needsFullProvision || autoApply.worktreesError) {
        autoApply.overseersRestartSkipped.push(...affectedOverseers);
      } else {
        for (const ovH of affectedOverseers) {
          try {
            const { ok: oStopOk, data: oStopData } = await api("POST", "/api/overseers/stop", { harness: ovH });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!oStopOk || !oStopData || oStopData.ok === false) {
              pErrs.push(formatOverseerFailures(oStopData, `stop overseer '${ovH}' failed`));
              continue;
            }
            const { ok: oStartOk, data: oStartData } = await api("POST", "/api/overseers/start", { harness: ovH });
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            if (!oStartOk || !oStartData || oStartData.ok === false) {
              pErrs.push(formatOverseerFailures(oStartData, `restart overseer '${ovH}' failed`));
            } else {
              autoApply.overseersRestarted.push(ovH);
            }
          } catch (oErr) {
            if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
            pErrs.push(`restart overseer '${ovH}': ${oErr.message}`);
          }
        }
      }
    }
    const addedOverseers = Array.isArray(impact.added_overseers_to_start) ? impact.added_overseers_to_start : [];
    if (
      addedOverseers.length > 0 &&
      !isPausedNow &&
      !autoApply.needsFullProvision &&
      !autoApply.worktreesError
    ) {
      for (const ovH of addedOverseers) {
        try {
          const { ok: oOk, data: oData } = await api("POST", "/api/overseers/start", { harness: ovH });
          if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
          if (!oOk || !oData || oData.ok === false) {
            pErrs.push(formatOverseerFailures(oData, `start overseer '${ovH}' failed`));
          } else {
            autoApply.overseersStarted.push(ovH);
          }
        } catch (oErr) {
          if (wsEpoch !== state.workspaceEpoch) return { ...autoApply, aborted: true };
          pErrs.push(`start overseer '${ovH}': ${oErr.message}`);
        }
      }
    }
    if (pErrs.length) autoApply.poolsError = pErrs.join("; ");
    return autoApply;
  }

  async function saveFleetModal() {
    if (state.fleetModalSaving) return;
    const baseSettings = state.fleetModalBaseSettings || state.settings || {};
    const prevPools =
      baseSettings && baseSettings.config && Array.isArray(baseSettings.config.pools)
        ? baseSettings.config.pools
        : [];
    const prevManualKeys = new Set(
      prevPools
        .filter((p) => p && !CLI_DISPATCH_HARNESSES.has(String(p.harness || "").trim().toLowerCase()))
        .map((p) => String(p.name || "").trim().toLowerCase())
    );
    const { pools, errors } = validateAndCollectPools(state.fleetModalPools);
    if (Object.keys(errors).length) {
      state.fleetModalErrors = errors;
      setText("fleet-modal-error-title", "Fix these fields");
      setText("fleet-modal-error-text", Object.values(errors).join(" · "));
      toggleHidden("fleet-modal-error", false);
      toggleHidden("fleet-modal-handoff", true);
      renderFleetModal();
      return;
    }
    const cfgVersion = String(baseSettings.config_version || "").trim();
    const cfgExists = Boolean(
      baseSettings.has_config || (state.overview && state.overview.has_config) || (state.doctor && state.doctor.has_config)
    );
    if (cfgExists && !cfgVersion) {
      setText("fleet-modal-error-title", "Reload required");
      setText("fleet-modal-error-text", "Settings changed elsewhere — close and reopen this window to reload.");
      toggleHidden("fleet-modal-error", false);
      return;
    }

    const wsEpoch = state.workspaceEpoch;
    const btn = $("btn-fleet-modal-save");
    state.fleetModalSaving = true;
    state.fleetModalErrors = {};
    toggleHidden("fleet-modal-error", true);
    toggleHidden("fleet-modal-handoff", true);
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Saving...";
    }
    try {
      const payload = {
        schema_version: 2,
        config_version: cfgVersion,
        pools,
      };
      const { ok, data } = await api("POST", "/api/settings", payload);
      if (wsEpoch !== state.workspaceEpoch) return;
      if (!ok || !data || !data.ok) {
        const apiErrs = (data && data.errors) || {};
        state.fleetModalErrors = apiErrs;
        const msg =
          Object.values(apiErrs).join(" · ") || (data && data.error) || "Could not save your changes.";
        setText("fleet-modal-error-title", "Could not save");
        setText("fleet-modal-error-text", msg);
        toggleHidden("fleet-modal-error", false);
        renderFleetModal();
        return;
      }
      if (!state.settingsDirty) {
        if (!state.settings) state.settings = {};
        state.settings.config = data.config;
        if (data.config_version !== undefined) state.settings.config_version = data.config_version;
        state.fleetModalBaseSettings = state.settings;
        populateSettingsForm(state.settings);
      } else {
        state.fleetModalBaseSettings = {
          ...(state.fleetModalBaseSettings || {}),
          config: data.config,
          config_version: data.config_version !== undefined ? data.config_version : (state.fleetModalBaseSettings && state.fleetModalBaseSettings.config_version),
        };
        showSettingsConflictBanner(
          "Pools were updated in Expand Fleet. Your unsaved Settings edits were kept — reload from disk before saving so you do not revert those pool changes."
        );
      }

      const autoApply = await applySavedSettingsImpact(data, {
        wsEpoch,
        setStatusText: (txt) => {
          if (btn) btn.textContent = txt;
        },
      });
      if (autoApply.aborted) return;

      state.prompts = null;
      state.doctor = null;
      broadcastSync("config_saved");
      await refreshOverview({ silent: true, force: true });

      const addedManualNames = pools
        .filter(
          (p) =>
            !CLI_DISPATCH_HARNESSES.has(String(p.harness || "").trim().toLowerCase()) &&
            !prevManualKeys.has(String(p.name || "").trim().toLowerCase())
        )
        .map((p) => harnessLabel(p.harness));
      const allManualHandoff = Array.from(
        new Set([...(autoApply.poolsManualHandoff || []), ...addedManualNames])
      );
      const hasAutoErr = Boolean(
        autoApply.needsFullProvision ||
          autoApply.worktreesError ||
          autoApply.servicesError ||
          autoApply.poolsError ||
          (autoApply.poolsRestartSkipped && autoApply.poolsRestartSkipped.length) ||
          (autoApply.overseersRestartSkipped && autoApply.overseersRestartSkipped.length)
      );
      if (hasAutoErr) {
        const errMsgs = [
          autoApply.needsFullProvision ? "Finish workspace setup before starting new solvers." : "",
          autoApply.worktreesError,
          autoApply.servicesError,
          autoApply.poolsRestartSkipped && autoApply.poolsRestartSkipped.length
            ? `Restart skipped (paused or setup pending): ${autoApply.poolsRestartSkipped.join(", ")}.`
            : "",
          autoApply.overseersRestartSkipped && autoApply.overseersRestartSkipped.length
            ? `Overseer restart skipped (paused or setup pending): ${autoApply.overseersRestartSkipped.join(", ")}.`
            : "",
          autoApply.poolsError,
        ].filter(Boolean);
        setText("fleet-modal-error-title", "Saved with notes");
        setText("fleet-modal-error-text", errMsgs.join(" · "));
        toggleHidden("fleet-modal-error", false);
        return;
      }
      if (allManualHandoff.length > 0) {
        setText(
          "fleet-modal-handoff-text",
          `${allManualHandoff.join(", ")} uses chat tabs inside this workspace folder. Open Prompts to copy the ready prompt.`
        );
        toggleHidden("fleet-modal-handoff", false);
        state.fleetModalPools = (
          Array.isArray(data.config && data.config.pools) ? data.config.pools : pools
        ).map((p, idx) => toEditablePoolWithBaseline(p, idx));
        renderFleetModal();
        toast("Fleet saved — open Prompts to connect chat tabs.", "ok");
        return;
      }

      closeModal("modal-fleet");
      const summaryParts = [];
      if (autoApply.poolsStarted.length) {
        summaryParts.push(`started ${autoApply.poolsStarted.join(", ")}`);
      }
      if (autoApply.poolsRestarted.length) {
        summaryParts.push(`restarted ${autoApply.poolsRestarted.join(", ")}`);
      }
      if (autoApply.poolsRemovedStopped.length) {
        summaryParts.push(`stopped ${autoApply.poolsRemovedStopped.join(", ")}`);
      }
      if (autoApply.worktreesSynced.length) {
        summaryParts.push(`created ${autoApply.worktreesSynced.length} folder${autoApply.worktreesSynced.length === 1 ? "" : "s"}`);
      }
      toast(
        summaryParts.length
          ? `Fleet updated — ${summaryParts.join(", ")}.`
          : "Fleet updated and saved.",
        "ok"
      );
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return;
      if (err && err.code === "config_conflict") {
        setText("fleet-modal-error-title", "Conflict — reload required");
        setText(
          "fleet-modal-error-text",
          "Settings changed elsewhere while this window was open. Close and reopen Expand Fleet to load the latest config before retrying."
        );
      } else {
        setText("fleet-modal-error-title", "Could not save");
        setText("fleet-modal-error-text", err.message || "Unexpected error while saving.");
      }
      toggleHidden("fleet-modal-error", false);
    } finally {
      state.fleetModalSaving = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Save & Apply";
      }
    }
  }

  function setSettingsDirty(dirty) {
    state.settingsDirty = Boolean(dirty);
    if (!state.settingsDirty) {
      state.settingsTouchedAgg = false;
    }
    toggleHidden("settings-unsaved-badge", !state.settingsDirty);
  }

  async function loadSettings(force = false, opts = {}) {
    if (state.settingsDirty && !force) return false;
    const discardDirty = Boolean(opts && opts.discardDirty);
    const respectEditSeq = Boolean(opts && opts.respectEditSeq) || (!discardDirty && !state.settingsDirty);
    const editSeqAtStart = state.settingsEditSeq;
    const reqSeq = ++state.settingsReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/settings");
      if (reqSeq !== state.settingsReqSeq || wsEpoch !== state.workspaceEpoch) return false;
      if (respectEditSeq && state.settingsEditSeq !== editSeqAtStart) return false;
      if (state.settingsDirty && !force) return false;
      if (data.workspace_root) state.workspaceRoot = String(data.workspace_root);
      state.settings = data;
      if (data && data.harness_models && typeof data.harness_models === "object") {
        state.harnessModels = data.harness_models;
      }
      renderGlobalBanners(data);
      populateSettingsForm(data);
      setSettingsDirty(false);
      loadCargoPackStatus();
      return true;
    } catch (err) {
      if (reqSeq !== state.settingsReqSeq || wsEpoch !== state.workspaceEpoch) return false;
      if (!err.handled) toast(`Could not load settings: ${err.message}`, "err");
      return false;
    }
  }

  function setBackendProviderValue(provider) {
    const sel = $("set-backend-provider");
    if (!sel) return;
    sel.querySelectorAll("option[data-custom-provider]").forEach((opt) => opt.remove());
    const val = String(provider || "local").trim() || "local";
    const exists = Array.from(sel.options).some((o) => o.value === val);
    if (!exists) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = formatCustomProviderLabel(val);
      opt.setAttribute("data-custom-provider", "1");
      sel.appendChild(opt);
    }
    sel.value = val;
  }

  function isSettingsRemoteOnly(settingsData = state.settings) {
    const refSettings = settingsData && typeof settingsData === "object" ? settingsData : state.settings;
    const curBe = (refSettings && refSettings.config && refSettings.config.backend) || {};
    const provider = String(getVal("set-backend-provider", curBe.provider || "local"))
      .trim()
      .toLowerCase();
    if (!provider || provider === "local") return false;
    const beOpts = curBe.options && typeof curBe.options === "object" && !Array.isArray(curBe.options)
      ? curBe.options
      : null;
    const fallbackLocal =
      beOpts && typeof beOpts.fallback_local === "boolean"
        ? beOpts.fallback_local
        : getChecked("set-backend-fallback", curBe.fallback_local !== false);
    if (fallbackLocal) return false;
    if (provider !== "hybrid") {
      return true;
    }
    if (hasEl("set-backend-nodes-json")) {
      const nodesRaw = getVal("set-backend-nodes-json").trim();
      if (!nodesRaw) return true;
      try {
        const parsed = JSON.parse(nodesRaw);
        if (!Array.isArray(parsed)) {
          return refSettings && typeof refSettings.uses_local_compute === "boolean"
            ? !refSettings.uses_local_compute
            : false;
        }
        return isBackendRemoteOnly({
          provider,
          fallback_local: false,
          nodes: parsed,
          options: {},
        });
      } catch (_e) {
        if (refSettings && typeof refSettings.uses_local_compute === "boolean") {
          return !refSettings.uses_local_compute;
        }
        return isBackendRemoteOnly({ provider, fallback_local: false, nodes: curBe.nodes, options: {} });
      }
    }
    if (refSettings && typeof refSettings.uses_local_compute === "boolean") {
      return !refSettings.uses_local_compute;
    }
    return isBackendRemoteOnly({ provider, fallback_local: false, nodes: curBe.nodes, options: {} });
  }

  function syncLocalOnlyControlsVisibility(settingsData = state.settings) {
    const remoteOnly = isSettingsRemoteOnly(settingsData);
    const refSettings = settingsData && typeof settingsData === "object" ? settingsData : state.settings;
    const curBe = (refSettings && refSettings.config && refSettings.config.backend) || {};
    const curSub = (refSettings && refSettings.config && refSettings.config.submission) || {};
    const provider = String(getVal("set-backend-provider", curBe.provider || "local"))
      .trim()
      .toLowerCase();
    const subMode = String(getVal("set-sub-mode", curSub.mode || "site")).trim().toLowerCase();
    const showNodes = BUILTIN_REMOTE_PROVIDERS.has(provider);
    const showFallback = provider !== "local";
    const multiNode = isMultiNodeBackendConfigured(refSettings);

    toggleHidden("set-local-pace-field", remoteOnly);
    toggleHidden("set-local-res-slots-field", remoteOnly);
    toggleHidden("set-local-res-reserve-field", remoteOnly);
    toggleHidden("set-local-elan-field", remoteOnly);
    toggleHidden("set-remote-only-note", !remoteOnly);
    toggleHidden("set-backend-fallback-wrap", !showFallback);
    toggleHidden("set-backend-nodes-wrap", !showNodes);
    toggleHidden("set-sub-ssh-field", subMode === "pr");
    const poolsListEl = $("set-pools-list");
    if (poolsListEl && typeof poolsListEl.querySelectorAll === "function") {
      poolsListEl.querySelectorAll(".js-pool-affinity-field").forEach((el) => {
        el.classList.toggle("hidden", !multiNode);
      });
    }
    return remoteOnly;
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

    setBackendProviderValue(be.provider || "local");
    setChecked("set-backend-fallback", be.fallback_local !== false);
    const rawNodesVal = Array.isArray(be.nodes) ? be.nodes : [];
    state.settingsRedactedNodeIds = new Set();
    const displayNodesVal = rawNodesVal.map((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return item;
      const copyNode = { ...item };
      const nid = String(copyNode.id || "").trim();
      const hasSecret =
        Boolean(copyNode.has_token) || String(copyNode.token || "").trim() === REDACTED_SENTINEL;
      if (hasSecret) {
        if (nid) state.settingsRedactedNodeIds.add(nid);
        copyNode.token = REDACTED_SENTINEL;
      }
      delete copyNode.has_token;
      return copyNode;
    });
    state.settingsTouchedBackendNodes = false;
    setVal("set-backend-nodes-json", JSON.stringify(displayNodesVal, null, 2));

    const rawPools = Array.isArray(c.pools) && c.pools.length ? c.pools : [makeDefaultPool()];
    state.settingsPools = rawPools.map((p, idx) => toEditablePoolWithBaseline(p, idx));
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
    setVal("set-sub-count", String(sub.submitters ?? "auto"));
    setVal("set-sub-fmin", sub.flush_min_files ?? 5);
    setVal("set-sub-fidle", sub.flush_idle_sec ?? 90);
    setVal("set-sub-wd", sub.send_watchdog_sec ?? 300);
    setChecked("set-sub-fork-sync", sub.fork_sync_enabled !== false);

    setVal("set-disc-int", disc.refresh_interval_sec ?? 480);

    setChecked("set-hyg-enabled", hyg.enabled !== false);
    setVal("set-hyg-int", hyg.interval_sec ?? 60);
    setVal("set-hyg-race-int", hyg.race_check_interval_sec ?? 90);
    setVal("set-hyg-spot-int", hyg.spot_check_interval_sec ?? 120);
    setChecked("set-hyg-orphan-enabled", hyg.orphan_guard_enabled !== false);

    const ovModels = ov.models && typeof ov.models === "object" ? ov.models : {};
    const ovEff = ov.efforts && typeof ov.efforts === "object" ? ov.efforts : {};
    const ovCritM = ov.critic_models && typeof ov.critic_models === "object" ? ov.critic_models : {};
    const ovCritE = ov.critic_efforts && typeof ov.critic_efforts === "object" ? ov.critic_efforts : {};
    syncHarnessModelEffortPair($("set-ov-model-codex"), $("set-ov-effort-codex"), "codex", ovModels.codex || "default", ovEff.codex || "xhigh");
    syncHarnessModelEffortPair($("set-ov-model-claude"), $("set-ov-effort-claude"), "claude-code", ovModels["claude-code"] || "default", ovEff["claude-code"] || "xhigh");
    syncHarnessModelEffortPair($("set-ov-model-antigravity"), $("set-ov-effort-antigravity"), "antigravity", ovModels.antigravity || "default", ovEff.antigravity || "xhigh");
    syncHarnessModelEffortPair($("set-critic-model-claude"), $("set-critic-effort-claude"), "claude-code", ovCritM["claude-code"] || "claude-fable-5-2", ovCritE["claude-code"] || "high");
    syncHarnessModelEffortPair($("set-critic-model-codex"), $("set-critic-effort-codex"), "codex", ovCritM.codex || "default", ovCritE.codex || "high");
    syncHarnessModelEffortPair($("set-critic-model-antigravity"), $("set-critic-effort-antigravity"), "antigravity", ovCritM.antigravity || "default", ovCritE.antigravity || "high");
    setVal("set-ov-warn", ov.claim_warn_minutes ?? 20);
    setVal("set-ov-stale", ov.claim_stale_minutes ?? 60);
    setVal("set-ov-bytes", ov.max_proof_bytes ?? 1894400);
    setChecked("set-ov-per-harness", ov.per_harness !== false);
    setVal("set-ov-argv", JSON.stringify(ov.nudge_command_argv || []));

    setVal("set-tool-elan", tools.elan_home || "");
    setVal("set-tool-git", tools.git_bin || "git");
    setVal("set-tool-gh", tools.gh_bin || "gh");
    setVal("set-tool-curl", tools.curl_bin || "curl");
    setVal("set-tool-bash", tools.bash_bin || "");

    syncLocalOnlyControlsVisibility(data);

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
        let anc = el;
        while (anc && anc !== document.body) {
          if (anc.classList && anc.classList.contains("hidden")) {
            anc.classList.remove("hidden");
          }
          anc = anc.parentElement;
        }
        let det = el.closest("details");
        while (det) {
          det.open = true;
          det = det.parentElement ? det.parentElement.closest("details") : null;
        }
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

    const backendProviderVal = String(getVal("set-backend-provider", curBe.provider || "local")).trim() || "local";
    const backendProviderLow = backendProviderVal.toLowerCase();
    let nodesParsed = [];
    if (backendProviderLow === "local") {
      nodesParsed = [];
    } else if (hasEl("set-backend-nodes-json")) {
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
            nodesParsed = parsed.map((item) => {
              const outNode = { ...item };
              const nid = String(outNode.id || "").trim();
              const hadRedacted =
                Boolean(outNode.has_token) ||
                (nid && state.settingsRedactedNodeIds.has(nid));
              const rawTok = String(outNode.token || "").trim();
              if (rawTok === REDACTED_SENTINEL) {
                outNode.token = REDACTED_SENTINEL;
              } else if (!rawTok && hadRedacted && !state.settingsTouchedBackendNodes) {
                outNode.token = REDACTED_SENTINEL;
              }
              delete outNode.has_token;
              return outNode;
            });
          }
        } catch (_e) {
          errors["backend.nodes"] = "Invalid JSON array syntax for backend.nodes.";
        }
      }
    } else if (Array.isArray(curBe.nodes)) {
      nodesParsed = curBe.nodes.map((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item)) return item;
        const outNode = { ...item };
        if (Boolean(outNode.has_token) && !String(outNode.token || "").trim()) {
          outNode.token = REDACTED_SENTINEL;
        }
        delete outNode.has_token;
        return outNode;
      });
    }

    const rawPools = syncPoolsFromDom();
    const poolResult = validateAndCollectPools(rawPools, getPoolBounds("workers", 1, 64));
    Object.assign(errors, poolResult.errors);
    const collectedPools = poolResult.pools;

    if (Object.keys(errors).length) {
      toggleHidden("settings-reload-banner", true);
      showFieldErrors(errors);
      toast("Please fix the highlighted validation errors.", "err");
      return null;
    }

    const cfgExists = Boolean(
      (state.settings && state.settings.has_config) ||
        (state.overview && state.overview.has_config) ||
        (state.doctor && state.doctor.has_config)
    );
    const cfgVersion = String((state.settings && state.settings.config_version) || "").trim();
    if (cfgExists && !cfgVersion) {
      toast("Settings version is missing or stale — reload Settings before saving.", "err");
      return null;
    }

    return {
      schema_version: 2,
      config_version: cfgVersion,
      github_handle: getVal("set-handle", curCfg.github_handle || "").trim(),
      aggressiveness: getVal("set-agg", curCfg.aggressiveness || "balanced"),
      pools: collectedPools,
      resources: {
        ...cloneJson(curRes),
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
        ...cloneJson(curSub),
        mode: getVal("set-sub-mode", curSub.mode || "site"),
        submitters:
          getVal("set-sub-count", String(curSub.submitters ?? "auto")).trim().toLowerCase() === "auto"
            ? "auto"
            : numOrRaw("set-sub-count", curSub.submitters ?? "auto"),
        fork_sync_enabled: getChecked("set-sub-fork-sync", curSub.fork_sync_enabled !== false),
        oma_sandbox: getVal("set-sub-sandbox", curSub.oma_sandbox || "auto"),
        ssh_key_path: getVal("set-sub-ssh", curSub.ssh_key_path || "").trim(),
        flush_min_files: numOrRaw("set-sub-fmin", curSub.flush_min_files ?? 5),
        flush_idle_sec: numOrRaw("set-sub-fidle", curSub.flush_idle_sec ?? 90),
        send_watchdog_sec: numOrRaw("set-sub-wd", curSub.send_watchdog_sec ?? 300),
      },
      discovery: {
        ...cloneJson(curDisc),
        refresh_interval_sec: numOrRaw("set-disc-int", curDisc.refresh_interval_sec ?? 480),
        max_depth: curDisc.max_depth ?? 3,
        block_depth_gte: curDisc.block_depth_gte ?? 4,
      },
      hygiene: {
        ...cloneJson(curHyg),
        enabled: getChecked("set-hyg-enabled", curHyg.enabled !== false),
        interval_sec: numOrRaw("set-hyg-int", curHyg.interval_sec ?? 60),
        race_check_interval_sec: numOrRaw("set-hyg-race-int", curHyg.race_check_interval_sec ?? 90),
        spot_check_interval_sec: numOrRaw("set-hyg-spot-int", curHyg.spot_check_interval_sec ?? 120),
        orphan_guard_enabled: getChecked(
          "set-hyg-orphan-enabled",
          curHyg.orphan_guard_enabled !== false
        ),
      },
      overseer: {
        ...cloneJson(curOv),
        claim_warn_minutes: numOrRaw("set-ov-warn", curOv.claim_warn_minutes ?? 20),
        claim_stale_minutes: numOrRaw("set-ov-stale", curOv.claim_stale_minutes ?? 60),
        idle_warn_minutes: curOv.idle_warn_minutes ?? 10,
        max_proof_bytes: numOrRaw("set-ov-bytes", curOv.max_proof_bytes ?? 1894400),
        per_harness: getChecked("set-ov-per-harness", curOv.per_harness !== false),
        models: (() => {
          const base = curOv.models && typeof curOv.models === "object" ? cloneJson(curOv.models) : {};
          if (hasEl("set-ov-model-codex")) {
            const v = getVal("set-ov-model-codex", base.codex || "default").trim() || "default";
            if ("codex" in base || v !== "default") base.codex = v;
          }
          if (hasEl("set-ov-model-claude")) {
            const v = getVal("set-ov-model-claude", base["claude-code"] || "default").trim() || "default";
            if ("claude-code" in base || v !== "default") base["claude-code"] = v;
          }
          if (hasEl("set-ov-model-antigravity")) {
            const v = getVal("set-ov-model-antigravity", base.antigravity || "default").trim() || "default";
            if ("antigravity" in base || v !== "default") base.antigravity = v;
          }
          return base;
        })(),
        efforts: (() => {
          const base = curOv.efforts && typeof curOv.efforts === "object" ? cloneJson(curOv.efforts) : {};
          if (hasEl("set-ov-effort-codex")) {
            const v = getVal("set-ov-effort-codex", base.codex || "xhigh").trim().toLowerCase() || "xhigh";
            if ("codex" in base || v !== "xhigh") base.codex = v;
          }
          if (hasEl("set-ov-effort-claude")) {
            const v = getVal("set-ov-effort-claude", base["claude-code"] || "xhigh").trim().toLowerCase() || "xhigh";
            if ("claude-code" in base || v !== "xhigh") base["claude-code"] = v;
          }
          if (hasEl("set-ov-effort-antigravity")) {
            const v = getVal("set-ov-effort-antigravity", base.antigravity || "xhigh").trim().toLowerCase() || "xhigh";
            if ("antigravity" in base || v !== "xhigh") base.antigravity = v;
          }
          return base;
        })(),
        critic_models: (() => {
          const base = curOv.critic_models && typeof curOv.critic_models === "object" ? cloneJson(curOv.critic_models) : {};
          if (hasEl("set-critic-model-claude")) {
            const v = getVal("set-critic-model-claude", base["claude-code"] || "claude-fable-5-2").trim() || "claude-fable-5-2";
            if ("claude-code" in base || v !== "claude-fable-5-2") base["claude-code"] = v;
          }
          if (hasEl("set-critic-model-codex")) {
            const v = getVal("set-critic-model-codex", base.codex || "default").trim() || "default";
            if ("codex" in base || v !== "default") base.codex = v;
          }
          if (hasEl("set-critic-model-antigravity")) {
            const v = getVal("set-critic-model-antigravity", base.antigravity || "default").trim() || "default";
            if ("antigravity" in base || v !== "default") base.antigravity = v;
          }
          return base;
        })(),
        critic_efforts: (() => {
          const base = curOv.critic_efforts && typeof curOv.critic_efforts === "object" ? cloneJson(curOv.critic_efforts) : {};
          if (hasEl("set-critic-effort-claude")) {
            const v = getVal("set-critic-effort-claude", base["claude-code"] || "high").trim().toLowerCase() || "high";
            if ("claude-code" in base || v !== "high") base["claude-code"] = v;
          }
          if (hasEl("set-critic-effort-codex")) {
            const v = getVal("set-critic-effort-codex", base.codex || "high").trim().toLowerCase() || "high";
            if ("codex" in base || v !== "high") base.codex = v;
          }
          if (hasEl("set-critic-effort-antigravity")) {
            const v = getVal("set-critic-effort-antigravity", base.antigravity || "high").trim().toLowerCase() || "high";
            if ("antigravity" in base || v !== "high") base.antigravity = v;
          }
          return base;
        })(),
        nudge_command_argv: argvParsed,
      },
      backend: backendProviderLow === "local"
        ? {
            provider: "local",
            fallback_local: true,
            nodes: [],
            options: {},
          }
        : {
            provider: backendProviderVal,
            fallback_local: getChecked("set-backend-fallback", curBe.fallback_local !== false),
            nodes: nodesParsed,
            options:
              String(curBe.provider || "").trim().toLowerCase() === backendProviderLow &&
              !BUILTIN_REMOTE_PROVIDERS.has(backendProviderLow) &&
              curBe.options &&
              typeof curBe.options === "object"
                ? cloneJson(curBe.options)
                : {},
          },
      tools: {
        ...cloneJson(curTools),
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
    const curBe = (state.settings && state.settings.config && state.settings.config.backend) || {};
    const providerVal = String(getVal("set-backend-provider", curBe.provider || "local")).trim() || "local";
    const providerLow = providerVal.toLowerCase();
    let nodesParsed = [];
    if (providerLow === "local") {
      nodesParsed = [];
    } else if (hasEl("set-backend-nodes-json")) {
      const nodesRaw = getVal("set-backend-nodes-json").trim();
      if (nodesRaw) {
        try {
          const parsed = JSON.parse(nodesRaw);
          if (!Array.isArray(parsed) || parsed.some((it) => !it || typeof it !== "object" || Array.isArray(it))) {
            showFieldErrors({
              "backend.nodes": "Every entry in backend.nodes must be a JSON object inside a JSON array.",
            });
            if (outEl) {
              outEl.textContent = "Fix Compute Nodes JSON before testing.";
              outEl.title = "";
            }
            return;
          }
          nodesParsed = parsed.map((item) => {
            const outNode = { ...item };
            const nid = String(outNode.id || "").trim();
            const hadRedacted =
              Boolean(outNode.has_token) ||
              (nid && state.settingsRedactedNodeIds.has(nid));
            const rawTok = String(outNode.token || "").trim();
            if (rawTok === REDACTED_SENTINEL || (!rawTok && hadRedacted && !state.settingsTouchedBackendNodes)) {
              outNode.token = REDACTED_SENTINEL;
            }
            delete outNode.has_token;
            return outNode;
          });
        } catch (_e) {
          showFieldErrors({
            "backend.nodes": "Invalid JSON array syntax for backend.nodes.",
          });
          if (outEl) {
            outEl.textContent = "Fix Compute Nodes JSON before testing.";
            outEl.title = "";
          }
          return;
        }
      }
    } else if (Array.isArray(curBe.nodes)) {
      nodesParsed = cloneJson(curBe.nodes);
    }
    const draftBackend = providerLow === "local"
      ? {
          provider: "local",
          fallback_local: true,
          nodes: [],
          options: {},
        }
      : {
          provider: providerVal,
          fallback_local: getChecked("set-backend-fallback", curBe.fallback_local !== false),
          nodes: nodesParsed,
          options:
            String(curBe.provider || "").trim().toLowerCase() === providerLow &&
            !BUILTIN_REMOTE_PROVIDERS.has(providerLow) &&
            curBe.options &&
            typeof curBe.options === "object"
              ? cloneJson(curBe.options)
              : {},
        };

    if (btn) btn.disabled = true;
    if (outEl) {
      outEl.textContent = "Probing draft compute backend nodes...";
      outEl.title = "";
    }
    const reqSeq = ++state.backendHealthReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { ok, data } = await api("POST", "/api/wizard/test-backend", { backend: draftBackend });
      if (reqSeq !== state.backendHealthReqSeq || wsEpoch !== state.workspaceEpoch) return;
      const health =
        data && data.health && typeof data.health === "object" ? data.health : data || {};
      const isOk = Boolean(ok && (!data || data.ok !== false) && health.ok !== false);
      const bName = health.backend_name || health.provider || draftBackend.provider || "local";
      const totalSlots = health.max_slots ?? health.total_slots ?? 0;
      const freeSlots = health.free_slots ?? 0;
      const lat = Number(health.latency_ms);
      const latPart = Number.isFinite(lat) && lat > 0 ? ` · ${Math.round(lat)}ms` : "";
      const nodes = Array.isArray(health.nodes) ? health.nodes : [];
      const multiNodeSummaries =
        nodes.length > 1
          ? nodes.map((n) => {
              const nOk = n.ok !== false ? "Ready" : "Offline";
              const nLat = Number.isFinite(Number(n.latency_ms)) && Number(n.latency_ms) > 0
                ? ` ${Math.round(Number(n.latency_ms))}ms`
                : "";
              return `${n.id || n.node_id || "node"}: ${nOk} (${n.free_slots ?? 0}/${n.max_slots ?? n.total_slots ?? 0}${nLat})`;
            })
          : [];
      const summary =
        `${isOk ? "✓ Ready" : "✗ Offline"} · ${bName} · ${freeSlots}/${totalSlots} slots free${latPart}` +
        (multiNodeSummaries.length ? ` · ${multiNodeSummaries.join(", ")}` : "") +
        (!isOk && (health.message || (data && data.error)) ? ` · ${health.message || data.error}` : "");
      if (outEl) {
        outEl.textContent = summary;
        outEl.title = health.message || summary;
      }
      toast(
        isOk
          ? `Draft backend '${bName}' healthy (${freeSlots}/${totalSlots} slots free).`
          : `Draft backend '${bName}' check reported errors.`,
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

  function showSettingsConflictBanner(message) {
    const banner = $("settings-reload-banner");
    const textEl = $("settings-reload-text");
    const actEl = $("settings-reload-actions");
    if (!banner || !textEl || !actEl) return;

    const msg = String(
      message ||
        "Settings changed elsewhere. Your unsaved edits have been kept — reload from disk before saving."
    );
    banner.className = "banner banner-warn";
    textEl.innerHTML = `<strong>Settings changed elsewhere.</strong> <span>${esc(msg)}</span>`;
    actEl.innerHTML = "";

    const reloadBtn = document.createElement("button");
    reloadBtn.type = "button";
    reloadBtn.className = "btn btn-primary btn-sm";
    reloadBtn.textContent = "Reload from Disk";
    reloadBtn.addEventListener("click", async () => {
      if (
        state.settingsDirty &&
        !window.confirm("Discard your unsaved Settings changes and reload the latest config from disk?")
      ) {
        return;
      }
      reloadBtn.disabled = true;
      try {
        const reloaded = await loadSettings(true, { discardDirty: true });
        if (reloaded) {
          toggleHidden("settings-reload-banner", true);
          toast("Reloaded latest settings from disk.", "info");
        }
      } finally {
        reloadBtn.disabled = false;
      }
    });
    actEl.appendChild(reloadBtn);
  }

  function renderReloadImpact(impact, savedConfig, autoApply = null) {
    const banner = $("settings-reload-banner");
    const textEl = $("settings-reload-text");
    const actEl = $("settings-reload-actions");
    if (!banner || !textEl || !actEl) return;
    const imp = impact && typeof impact === "object" ? impact : {};

    const aa = autoApply || {
      worktreesSynced: [],
      worktreesError: "",
      needsFullProvision: false,
      servicesRestarted: false,
      servicesError: "",
      daemonRestartSkipped: false,
      poolsRestarted: [],
      poolsStarted: [],
      poolsStoppedOnly: [],
      poolsRestartSkipped: [],
      poolsManualHandoff: [],
      poolsRemovedStopped: [],
      overseersRemovedStopped: [],
      overseersStarted: [],
      poolsError: "",
    };

    const notes = [];
    const warnings = [];
    if (imp.hot_reloaded && imp.hot_reloaded.length) {
      notes.push(`Hot-reloaded live: ${imp.hot_reloaded.join(", ")}.`);
    }
    if (imp.will_apply_on_start && imp.will_apply_on_start.length) {
      notes.push(`Will apply when services start: ${imp.will_apply_on_start.join(", ")}.`);
    }
    if (imp.prompts_regenerated) {
      notes.push("Prompts updated automatically.");
    }
    if (aa.worktreesSynced && aa.worktreesSynced.length) {
      notes.push(`Created solver folders: ${aa.worktreesSynced.join(", ")}.`);
    }
    if (aa.servicesRestarted) {
      const dr = Array.isArray(aa.daemonsRestarted) ? aa.daemonsRestarted.filter(Boolean) : [];
      if (dr.length && !dr.includes("all")) {
        notes.push(`Restarted background service(s): ${dr.join(", ")}.`);
      } else {
        notes.push("Background services restarted automatically.");
      }
    }
    if (aa.poolsRestarted && aa.poolsRestarted.length) {
      notes.push(`Restarted active solver pool${aa.poolsRestarted.length === 1 ? "" : "s"}: ${aa.poolsRestarted.join(", ")}.`);
    }
    if (aa.poolsStarted && aa.poolsStarted.length) {
      notes.push(`Started new solver pool${aa.poolsStarted.length === 1 ? "" : "s"}: ${aa.poolsStarted.join(", ")}.`);
    }
    if (aa.poolsRemovedStopped && aa.poolsRemovedStopped.length) {
      notes.push(`Stopped removed pool${aa.poolsRemovedStopped.length === 1 ? "" : "s"}: ${aa.poolsRemovedStopped.join(", ")}.`);
    } else if (!autoApply && Array.isArray(imp.removed_running_pools) && imp.removed_running_pools.length) {
      warnings.push(`Removed running pool(s) need stopping: ${imp.removed_running_pools.join(", ")}.`);
    }
    if (aa.overseersRestarted && aa.overseersRestarted.length) {
      notes.push(`Restarted overseer${aa.overseersRestarted.length === 1 ? "" : "s"}: ${aa.overseersRestarted.join(", ")}.`);
    }
    if (aa.overseersStarted && aa.overseersStarted.length) {
      notes.push(`Started new overseer${aa.overseersStarted.length === 1 ? "" : "s"}: ${aa.overseersStarted.join(", ")}.`);
    }
    if (aa.overseersRemovedStopped && aa.overseersRemovedStopped.length) {
      notes.push(`Stopped removed overseer${aa.overseersRemovedStopped.length === 1 ? "" : "s"}: ${aa.overseersRemovedStopped.join(", ")}.`);
    } else if (!autoApply && Array.isArray(imp.removed_running_overseers) && imp.removed_running_overseers.length) {
      warnings.push(`Removed running overseer(s) need stopping: ${imp.removed_running_overseers.join(", ")}.`);
    }

    if (Array.isArray(imp.notes) && imp.notes.length) {
      imp.notes.forEach((n) => {
        if (n) warnings.push(String(n));
      });
    }
    if (Array.isArray(imp.warnings) && imp.warnings.length) {
      imp.warnings.forEach((w) => {
        if (w) warnings.push(String(w));
      });
    }
    if (aa.overseersRestartSkipped && aa.overseersRestartSkipped.length) {
      warnings.push(
        `Affected CLI overseer${aa.overseersRestartSkipped.length === 1 ? "" : "s"} not restarted yet (fleet paused or folder setup pending): ${aa.overseersRestartSkipped.join(", ")}.`
      );
    }
    if (aa.needsFullProvision) {
      warnings.push("Base repositories are not cloned yet — finish Setup Step 4 to create workspace folders.");
    } else if (aa.worktreesError) {
      warnings.push(`Could not create missing solver folders automatically: ${aa.worktreesError}`);
    }
    if (aa.daemonRestartSkipped) {
      warnings.push("Background service restart was skipped until workspace folder setup completes.");
    } else if (aa.servicesError) {
      warnings.push(`Automatic service restart failed: ${aa.servicesError}`);
    }
    if (aa.poolsStoppedOnly && aa.poolsStoppedOnly.length) {
      warnings.push(
        `Stopped pool${aa.poolsStoppedOnly.length === 1 ? "" : "s"} without restarting: ${aa.poolsStoppedOnly.join(", ")}.`
      );
    }
    if (aa.poolsRestartSkipped && aa.poolsRestartSkipped.length) {
      warnings.push(
        `Affected running pool${aa.poolsRestartSkipped.length === 1 ? "" : "s"} not restarted yet (fleet paused or folder setup pending): ${aa.poolsRestartSkipped.join(", ")}.`
      );
    }
    if (aa.poolsManualHandoff && aa.poolsManualHandoff.length) {
      warnings.push(
        `Manual chat (MCP) pool${aa.poolsManualHandoff.length === 1 ? "" : "s"} ready — open chat tab(s) using updated Prompts: ${aa.poolsManualHandoff.join(", ")}.`
      );
    }
    if (aa.poolsError) {
      warnings.push(`Could not restart affected solver pool(s): ${aa.poolsError}`);
    }

    actEl.innerHTML = "";
    if (!warnings.length) {
      if (!notes.length) {
        notes.push("Settings saved.");
      }
      banner.className = "banner banner-ok";
      textEl.innerHTML = `<strong>Settings Saved.</strong> <span>${esc(notes.join(" "))}</span>`;
      return;
    }

    banner.className = "banner banner-warn";
    textEl.innerHTML = `<strong>Settings Saved (attention needed).</strong> <span>${esc([...notes, ...warnings].join(" "))}</span>`;

    if (aa.needsFullProvision || aa.worktreesError) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = aa.needsFullProvision ? "Open Setup Step 4" : "Retry Folder Setup";
      btn.addEventListener("click", () => {
        const cfg = savedConfig || {};
        const sub = cfg.submission || {};
        const subMode = sub.mode || "site";
        const pools = Array.isArray(cfg.pools) ? cfg.pools : [];
        const firstPool = pools[0] || {};
        const totalW = countWorkersFromPools(pools) || 4;
        switchTab("wizard");
        setWizardStep(4);
        if (!aa.needsFullProvision) {
          startWizardProvision({
            workspace_dir: state.workspaceRoot || "",
            github_handle: cfg.github_handle || "",
            aggressiveness: cfg.aggressiveness || "balanced",
            pools,
            harness: firstPool.harness || "generic-mcp",
            model: firstPool.model || "default",
            tier: firstPool.tier || "any",
            workers: totalW,
            submitters:
              String(sub.submitters ?? "auto").trim().toLowerCase() === "auto"
                ? "auto"
                : Number(sub.submitters || 1),
            submission_mode: subMode,
            ssh_key_path: subMode === "pr" ? "" : sub.ssh_key_path || "",
            skip_clone: false,
            register_harnesses: [],
          });
        }
      });
      actEl.appendChild(btn);
    }

    if (aa.servicesError) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Retry Restart";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/daemons/restart", { only: "all" });
          if (!ok || !data || !data.ok) {
            toast(formatDaemonFailure("Service restart failed", data), "err");
          } else {
            toast("Restarted background services with new config.", "ok");
            banner.classList.add("hidden");
          }
          await refreshOverview({ silent: true });
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data
                ? formatDaemonFailure("Service restart failed", err.data)
                : `Service restart failed: ${err.message}`,
              "err"
            );
          }
        } finally {
          btn.disabled = false;
        }
      });
      actEl.appendChild(btn);
    }
  }

  // ---------- Deliver Cargo (5-step community pack modal) ----------

  const CARGO_CATEGORY_LABELS = {
    lean_pattern: "Lean 4 Pattern",
    sop_guardrail: "SOP Guardrail",
    prompt_refinement: "Prompt Refinement",
    systematization: "Systematization",
    telemetry_insight: "Telemetry Insight",
    anti_pattern: "Anti-Pattern",
    safety_trigger: "Safety Trigger",
    custom: "Custom Optimization",
  };

  function getSelectedCargoItems() {
    return (state.cargo.items || []).filter((it) => it && it.selected !== false && (String(it.title || "").trim() || String(it.content || "").trim()));
  }

  function setCargoStep(step) {
    const next = Math.max(1, Math.min(5, Number(step) || 1));
    if (next >= 4 && !(state.cargo.prepared && state.cargo.prepared.security_scan && state.cargo.prepared.security_scan.passed)) {
      return;
    }
    state.cargo.step = next;
    state.cargo.error = "";
    renderCargoModal();
  }

  function syncCargoHeaderFields() {
    const titleEl = $("cargo-title-input");
    const notesEl = $("cargo-notes-input");
    if (titleEl) state.cargo.title = String(titleEl.value || "");
    if (notesEl) state.cargo.notes = String(notesEl.value || "");
  }

  function addCustomCargoItem() {
    syncCargoHeaderFields();
    if (!Array.isArray(state.cargo.items)) state.cargo.items = [];
    const idx = state.cargo.items.length + 1;
    state.cargo.items.push({
      id: `custom:${Date.now()}:${idx}`,
      category: "custom",
      category_label: CARGO_CATEGORY_LABELS.custom,
      target_file: "intake/README.md",
      source: "Manual entry",
      title: "",
      summary: "",
      content: "",
      selected: true,
    });
    state.cargo.prepared = null;
    state.cargo.uploadResult = null;
    renderCargoModal();
  }

  function syncCargoGatingUi() {
    const h = state.cargo;
    const step = Math.max(1, Math.min(5, Number(h.step) || 1));
    const busy = Boolean(h.loading || h.uploading);
    const prepPassed = Boolean(
      !busy && h.prepared && h.prepared.security_scan && h.prepared.security_scan.passed
    );
    const stepper = $("cargo-stepper");
    if (stepper && typeof stepper.querySelectorAll === "function") {
      stepper.querySelectorAll("[data-cargo-step]").forEach((btn) => {
        const s = Number(btn.getAttribute("data-cargo-step") || 0);
        btn.classList.toggle("is-active", s === step);
        btn.classList.toggle("is-done", s < step || (s === 3 && prepPassed));
        btn.disabled = busy || (s >= 4 && !prepPassed);
      });
    }
    const selectedItems = getSelectedCargoItems();
    setText("cargo-selected-count", `${selectedItems.length} selected`);
    const toSanitizeBtn = $("btn-cargo-to-sanitize");
    if (toSanitizeBtn) toSanitizeBtn.disabled = busy || selectedItems.length === 0;
    const toReviewBtn = $("btn-cargo-to-review");
    if (toReviewBtn) toReviewBtn.disabled = !prepPassed;
    const back2Btn = $("btn-cargo-back-2");
    if (back2Btn) back2Btn.disabled = busy;
    const rerunBtn = $("btn-cargo-rerun-sanitize");
    if (rerunBtn) rerunBtn.disabled = busy;
    const ghBtn = $("btn-cargo-upload-gh");
    if (ghBtn) ghBtn.disabled = busy || !prepPassed;
    const openUrlBtn = $("btn-cargo-open-url");
    if (openUrlBtn) openUrlBtn.disabled = busy || !prepPassed || !(h.prepared && h.prepared.manual_issue_url);
  }

  function renderCargoModal() {
    const h = state.cargo;
    const step = Math.max(1, Math.min(5, Number(h.step) || 1));
    const busy = Boolean(h.loading || h.uploading);
    const prepPassed = Boolean(!busy && h.prepared && h.prepared.security_scan && h.prepared.security_scan.passed);
    setText("cargo-target-repo", h.targetRepo || "ordinarybob/lefttosolve-fleet-pack");

    syncCargoGatingUi();

    for (let i = 1; i <= 5; i += 1) {
      const panel = $(`cargo-step-${i}`);
      if (panel) panel.classList.toggle("hidden", i !== step);
    }

    const errBanner = $("cargo-error-banner");
    if (errBanner) {
      errBanner.classList.toggle("hidden", !h.error);
      setText("cargo-error-text", h.error || "");
    }

    // Step 1: Harvest
    const scanStatusEl = $("cargo-scan-status");
    const sourcesEl = $("cargo-sources-list");
    const chipsEl = $("cargo-category-chips");
    if (h.loading) {
      if (scanStatusEl) scanStatusEl.textContent = "Scanning workspace locally (read-only)...";
    } else if (h.scan) {
      const total = Array.isArray(h.items) ? h.items.length : 0;
      if (scanStatusEl) {
        scanStatusEl.textContent = total > 0
          ? `Found ${total} candidate optimization${total === 1 ? "" : "s"} ready to review.`
          : "No differences from the bundled baseline were found. You can still add a custom entry in Step 2.";
      }
      if (sourcesEl) {
        const srcs = Array.isArray(h.scan.sources_checked) ? h.scan.sources_checked : [];
        sourcesEl.innerHTML = srcs
          .map((s) => {
            const count = Number(s.candidates || 0);
            const badgeCls = s.present ? (count > 0 ? "badge-ok" : "badge-muted") : "badge-muted";
            const badgeTxt = !s.present ? "Absent" : (count > 0 ? `${count} found` : "Clean");
            return `<div class="cargo-source-row"><span class="mono">${esc(s.source || "")}</span><span class="badge ${badgeCls}">${esc(badgeTxt)}</span></div>`;
          })
          .join("");
      }
      if (chipsEl) {
        const counts = (h.scan && h.scan.counts) || {};
        const entries = Object.entries(counts);
        chipsEl.innerHTML = entries.length
          ? entries
              .map(([k, v]) => `<span class="badge badge-info">${esc(CARGO_CATEGORY_LABELS[k] || k)}: ${esc(String(v))}</span>`)
              .join("")
          : "";
      }
    } else if (scanStatusEl) {
      scanStatusEl.textContent = "Ready to scan workspace.";
    }
    const rescanBtn = $("btn-cargo-rescan");
    if (rescanBtn) rescanBtn.disabled = Boolean(h.loading);
    const toLitBtn = $("btn-cargo-to-litigate");
    if (toLitBtn) toLitBtn.disabled = Boolean(h.loading);

    // Step 2: Litigate
    const selectedItems = getSelectedCargoItems();
    setText("cargo-selected-count", `${selectedItems.length} selected`);
    const titleEl = $("cargo-title-input");
    if (titleEl && titleEl.value !== h.title) titleEl.value = h.title || "";
    const notesEl = $("cargo-notes-input");
    if (notesEl && notesEl.value !== h.notes) notesEl.value = h.notes || "";
    const itemsEl = $("cargo-items-list");
    if (itemsEl) {
      if (!h.items.length) {
        itemsEl.innerHTML = `<div class="cargo-redactions-box muted">No candidates discovered yet. Click <strong>+ Add Custom Entry</strong> above to draft a Lean pattern, SOP guardrail, or note manually.</div>`;
      } else {
        itemsEl.innerHTML = h.items
          .map((it, idx) => {
            const checked = it.selected !== false ? "checked" : "";
            const uncheckedCls = it.selected === false ? " is-unchecked" : "";
            const catLbl = CARGO_CATEGORY_LABELS[it.category] || it.category_label || "Custom";
            return `
              <div class="cargo-item-card${uncheckedCls}" data-cargo-idx="${idx}">
                <div class="cargo-item-head">
                  <label class="checkbox-row">
                    <input type="checkbox" class="js-cargo-check" data-cargo-idx="${idx}" ${checked}>
                    <strong>Include</strong>
                  </label>
                  <div class="cargo-item-meta">
                    <span class="badge badge-info">${esc(catLbl)}</span>
                    <span class="badge badge-muted mono">${esc(it.target_file || "intake/README.md")}</span>
                    <span class="small muted">${esc(it.source || "")}</span>
                  </div>
                </div>
                <input type="text" class="js-cargo-title" data-cargo-idx="${idx}" value="${esc(it.title || "")}" placeholder="Short descriptive title">
                <textarea class="js-cargo-content mono" data-cargo-idx="${idx}" placeholder="Sanitized Markdown or JSON content (no raw logs or secrets)">${esc(it.content || "")}</textarea>
              </div>
            `;
          })
          .join("");
      }
    }
    const toSanitizeBtn = $("btn-cargo-to-sanitize");
    if (toSanitizeBtn) toSanitizeBtn.disabled = Boolean(h.loading) || selectedItems.length === 0;

    // Step 3: Sanitize
    const redBox = $("cargo-redactions-box");
    const privCard = $("cargo-privacy-card");
    const safeCard = $("cargo-safety-card");
    const privBadge = $("cargo-privacy-status");
    const safeBadge = $("cargo-safety-status");
    const findingsEl = $("cargo-findings-list");
    const toReviewBtn = $("btn-cargo-to-review");
    if (h.loading) {
      if (redBox) redBox.textContent = "Scrubbing and running privacy + prompt-safety checks...";
      if (toReviewBtn) toReviewBtn.disabled = true;
    } else if (h.prepared) {
      const reds = Array.isArray(h.prepared.redactions) ? h.prepared.redactions : [];
      if (redBox) {
        redBox.textContent = reds.length
          ? `Auto-redacted ${reds.length} sensitive pattern type${reds.length === 1 ? "" : "s"}: ${reds.join(", ")}.`
          : "No sensitive paths, host identifiers, tokens, or emails needed automatic redaction.";
      }
      const sc = h.prepared.security_scan || {};
      const pFindings = Array.isArray(sc.privacy_findings) ? sc.privacy_findings : [];
      const sFindings = Array.isArray(sc.safety_findings) ? sc.safety_findings : [];
      const pOk = pFindings.length === 0;
      const sOk = sFindings.length === 0;
      if (privCard) {
        privCard.classList.toggle("cargo-check-ok", pOk);
        privCard.classList.toggle("cargo-check-fail", !pOk);
      }
      if (safeCard) {
        safeCard.classList.toggle("cargo-check-ok", sOk);
        safeCard.classList.toggle("cargo-check-fail", !sOk);
      }
      if (privBadge) {
        privBadge.textContent = pOk ? "Passed" : `${pFindings.length} finding${pFindings.length === 1 ? "" : "s"}`;
        privBadge.className = `badge ${pOk ? "badge-ok" : "badge-err"}`;
      }
      if (safeBadge) {
        safeBadge.textContent = sOk ? "Passed" : `${sFindings.length} finding${sFindings.length === 1 ? "" : "s"}`;
        safeBadge.className = `badge ${sOk ? "badge-ok" : "badge-err"}`;
      }
      setText(
        "cargo-privacy-detail",
        pOk ? "No private paths, IPs, emails, tokens, or host names remain." : "Resolve the blocked privacy findings below before uploading."
      );
      setText(
        "cargo-safety-detail",
        sOk ? "No prompt injections, hidden Unicode, untrusted URLs, or banned Lean shortcuts found." : "Resolve the blocked safety findings below before uploading."
      );
      const allFindings = [...pFindings, ...sFindings];
      if (findingsEl) {
        findingsEl.classList.toggle("hidden", allFindings.length === 0);
        findingsEl.innerHTML = allFindings
          .map(
            (f) => `<div class="cargo-finding-row"><strong>[${esc(String(f.kind || "check").toUpperCase())}]</strong> line ${esc(String(f.line || 0))} · <code>${esc(String(f.rule || ""))}</code> — ${esc(String(f.detail || ""))}</div>`
          )
          .join("");
      }
      if (toReviewBtn) toReviewBtn.disabled = !prepPassed;
    } else {
      if (redBox) redBox.textContent = "Run Sanitize from Step 2 to inspect redactions and security checks.";
      if (privCard) privCard.classList.remove("cargo-check-ok", "cargo-check-fail");
      if (safeCard) safeCard.classList.remove("cargo-check-ok", "cargo-check-fail");
      if (privBadge) {
        privBadge.textContent = "Pending";
        privBadge.className = "badge badge-muted";
      }
      if (safeBadge) {
        safeBadge.textContent = "Pending";
        safeBadge.className = "badge badge-muted";
      }
      setText("cargo-privacy-detail", "Waiting for scan.");
      setText("cargo-safety-detail", "Waiting for scan.");
      if (findingsEl) {
        findingsEl.classList.add("hidden");
        findingsEl.innerHTML = "";
      }
      if (toReviewBtn) toReviewBtn.disabled = true;
    }

    // Step 4: Review
    const reviewModes = $("cargo-review-modes");
    if (reviewModes && typeof reviewModes.querySelectorAll === "function") {
      reviewModes.querySelectorAll("[data-cargo-mode]").forEach((btn) => {
        btn.classList.toggle("active", btn.getAttribute("data-cargo-mode") === h.reviewMode);
      });
    }
    const preEl = $("cargo-review-preview");
    if (preEl) {
      preEl.textContent = h.prepared
        ? h.reviewMode === "json"
          ? JSON.stringify(h.prepared.bundle_json || {}, null, 2)
          : String(h.prepared.issue_markdown || "")
        : "";
    }

    // Step 5: Upload
    const gh = (h.prepared && h.prepared.gh) || (h.scan && h.scan.gh) || {};
    const ghReady = Boolean(gh.available && gh.authenticated);
    const upSum = $("cargo-upload-summary");
    if (upSum) {
      if (h.prepared) {
        const count = Array.isArray(h.prepared.bundle_json && h.prepared.bundle_json.items)
          ? h.prepared.bundle_json.items.length
          : selectedItems.length;
        upSum.innerHTML = `<strong>Target:</strong> <span class="mono">${esc(h.targetRepo)}</span> · <strong>Items:</strong> ${esc(String(count))} · <strong>Security Scan:</strong> <span class="badge badge-ok">Passed</span> · <strong>GitHub CLI:</strong> ${ghReady ? `Signed in${gh.login ? ` as ${esc(gh.login)}` : ""}` : "Not signed in (manual form ready)"}`;
      } else {
        upSum.innerHTML = "";
      }
    }
    const ghBtn = $("btn-cargo-upload-gh");
    if (ghBtn) {
      ghBtn.disabled = busy || !prepPassed;
      ghBtn.textContent = h.uploading ? "Delivering..." : "Deliver via GitHub CLI";
      ghBtn.className = `btn btn-sm ${ghReady ? "btn-primary" : "btn-secondary"}`;
    }
    const openUrlBtn = $("btn-cargo-open-url");
    if (openUrlBtn) {
      openUrlBtn.disabled = busy || !prepPassed || !(h.prepared && h.prepared.manual_issue_url);
      openUrlBtn.className = `btn btn-sm ${ghReady ? "btn-secondary" : "btn-primary"}`;
    }
    const hintEl = $("cargo-gh-hint");
    if (hintEl) {
      if (ghReady) {
        hintEl.textContent = "Submissions land as labeled intake issues and are never auto-merged or auto-applied without review.";
      } else {
        hintEl.textContent = "gh CLI is not signed in. Click Open Pre-filled GitHub Form (and Copy Sanitized Bundle if the bundle was too long for a browser URL).";
      }
    }
    const resBanner = $("cargo-upload-result");
    const linkWrap = $("cargo-upload-link-wrap");
    const linkEl = $("cargo-upload-link");
    if (resBanner) {
      if (!h.uploadResult) {
        resBanner.classList.add("hidden");
      } else {
        resBanner.classList.remove("hidden");
        const ok = Boolean(h.uploadResult.ok);
        resBanner.classList.toggle("banner-ok", ok);
        resBanner.classList.toggle("banner-err", !ok && h.uploadResult.fallback !== "manual_url");
        resBanner.classList.toggle("banner-warn", !ok && h.uploadResult.fallback === "manual_url");
        setText("cargo-upload-result-title", ok ? "Delivered to GitHub" : "Delivery not completed");
        setText("cargo-upload-result-text", ok ? "Your sanitized bundle is now queued for security review." : String(h.uploadResult.error || "Use the manual GitHub form or copy the bundle."));
        const issueUrl = String(h.uploadResult.issue_url || "");
        const safeUrl = issueUrl.startsWith("https://github.com/") ? issueUrl : "";
        if (linkWrap && linkEl) {
          linkWrap.classList.toggle("hidden", !safeUrl);
          if (safeUrl) {
            linkEl.setAttribute("href", safeUrl);
            linkEl.textContent = safeUrl;
          }
        }
      }
    }
  }

  async function runCargoScan() {
    const reqSeq = ++state.cargoReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.cargo.loading = true;
    state.cargo.error = "";
    state.cargo.prepared = null;
    state.cargo.uploadResult = null;
    renderCargoModal();
    try {
      const { data } = await api("GET", "/api/cargo/scan");
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return;
      state.cargo.scan = data;
      state.cargo.targetRepo = String((data && data.target_repo) || state.cargo.targetRepo || "ordinarybob/lefttosolve-fleet-pack");
      state.cargo.items = Array.isArray(data && data.candidates)
        ? data.candidates.map((it) => ({ ...it }))
        : [];
      if (!state.cargo.title && state.cargo.items.length > 0) {
        state.cargo.title = `Deliver Cargo (${state.cargo.items.filter((x) => x.selected !== false).length} items)`;
      }
    } catch (err) {
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return;
      state.cargo.error = (err && err.message) || "Failed to scan workspace.";
    } finally {
      if (reqSeq === state.cargoReqSeq && wsEpoch === state.workspaceEpoch) {
        state.cargo.loading = false;
        renderCargoModal();
      }
    }
  }

  async function runCargoPrepare() {
    syncCargoHeaderFields();
    const selected = getSelectedCargoItems();
    if (!selected.length) {
      state.cargo.error = "Select at least one item before sanitizing.";
      renderCargoModal();
      return false;
    }
    const reqSeq = ++state.cargoReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.cargo.loading = true;
    state.cargo.error = "";
    state.cargo.prepared = null;
    state.cargo.uploadResult = null;
    state.cargo.step = 3;
    renderCargoModal();
    try {
      const { data } = await api("POST", "/api/cargo/prepare", {
        items: selected,
        title: state.cargo.title,
        notes: state.cargo.notes,
      });
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return false;
      state.cargo.prepared = data;
      return Boolean(data && data.security_scan && data.security_scan.passed);
    } catch (err) {
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return false;
      state.cargo.prepared = null;
      state.cargo.error = (err && err.message) || "Sanitize scan failed.";
      return false;
    } finally {
      if (reqSeq === state.cargoReqSeq && wsEpoch === state.workspaceEpoch) {
        state.cargo.loading = false;
        renderCargoModal();
      }
    }
  }

  async function runCargoUpload() {
    syncCargoHeaderFields();
    const selected = getSelectedCargoItems();
    if (!selected.length) {
      state.cargo.error = "Select at least one item before delivering.";
      renderCargoModal();
      return null;
    }
    const reqSeq = ++state.cargoReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.cargo.uploading = true;
    state.cargo.error = "";
    state.cargo.uploadResult = null;
    renderCargoModal();
    try {
      const { data } = await api("POST", "/api/cargo/upload", {
        items: selected,
        title: state.cargo.title,
        notes: state.cargo.notes,
      });
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      state.cargo.uploadResult = data;
      if (data && data.manual_issue_url && state.cargo.prepared) {
        state.cargo.prepared.manual_issue_url = data.manual_issue_url;
        state.cargo.prepared.url_truncated = Boolean(data.url_truncated);
      }
      if (data && data.ok) {
        toast("Sanitized Deliver Cargo bundle delivered to GitHub.", "ok");
      } else if (data && data.fallback === "manual_url") {
        toast("GitHub CLI not signed in — use Open Pre-filled GitHub Form.", "warn");
      }
      return data;
    } catch (err) {
      if (reqSeq !== state.cargoReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      const errData = err && err.data && typeof err.data === "object" ? err.data : null;
      state.cargo.uploadResult = errData || { ok: false, error: (err && err.message) || "Delivery failed." };
      if (errData && errData.security_scan) {
        if (!state.cargo.prepared) state.cargo.prepared = {};
        state.cargo.prepared.security_scan = errData.security_scan;
        if (!errData.security_scan.passed) {
          state.cargo.step = 3;
        }
      }
      state.cargo.error = (err && err.message) || "Delivery blocked.";
      return state.cargo.uploadResult;
    } finally {
      if (reqSeq === state.cargoReqSeq && wsEpoch === state.workspaceEpoch) {
        state.cargo.uploading = false;
        renderCargoModal();
      }
    }
  }

  async function openCargoManualUrl() {
    const prep = state.cargo.prepared;
    if (!prep || !prep.manual_issue_url) return;
    const url = String(prep.manual_issue_url);
    if (!url.startsWith("https://github.com/")) return;
    if (prep.url_truncated && prep.issue_markdown) {
      await copyText(prep.issue_markdown, "sanitized bundle");
    }
    try {
      window.open(url, "_blank", "noopener,noreferrer");
    } catch (_e) {
      toast("Could not open browser tab — copy the bundle instead.", "warn");
    }
  }

  async function openCargoModal() {
    state.cargo.step = 1;
    state.cargo.error = "";
    state.cargo.scan = null;
    state.cargo.items = [];
    state.cargo.title = "";
    state.cargo.notes = "";
    state.cargo.prepared = null;
    state.cargo.uploadResult = null;
    state.cargo.reviewMode = "issue";
    openModal("modal-cargo", $("btn-cargo-rescan"));
    await runCargoScan();
  }

  // ---------- Cargo Pack (Settings card & Load Cargo modal) ----------

  function renderCargoPackCard() {
    const p = state.cargoPack || {};
    const st = p.status || null;
    const ck = p.check || null;
    const targets = [
      {
        badge: "cargo-pack-status-badge",
        sum: "cargo-pack-status-summary",
        meta: "cargo-pack-status-meta",
        rules: "cargo-pack-rules-summary",
        banner: "cargo-pack-check-result",
        bannerTitle: "cargo-pack-check-result-title",
        bannerText: "cargo-pack-check-result-text",
        checkBtn: "btn-cargo-pack-check",
        loadBtn: "btn-cargo-pack-load",
        forceBtn: "btn-cargo-pack-force-load",
      },
      {
        badge: "load-cargo-status-badge",
        sum: "load-cargo-status-summary",
        meta: "load-cargo-status-meta",
        rules: "load-cargo-rules-summary",
        banner: "load-cargo-check-result",
        bannerTitle: "load-cargo-check-result-title",
        bannerText: "load-cargo-check-result-text",
        checkBtn: "btn-load-cargo-check",
        loadBtn: "btn-load-cargo-apply",
        forceBtn: "btn-load-cargo-force",
      },
    ];

    let badgeText = st ? "Built-in" : "Loading";
    let badgeClass = "badge badge-muted";
    if (p.syncing) {
      badgeText = "Loading";
      badgeClass = "badge badge-info";
    } else if (p.error) {
      badgeText = "Error";
      badgeClass = "badge badge-err";
    } else if (ck && ck.update_available) {
      badgeText = `Update v${ck.latest_version}`;
      badgeClass = "badge badge-warn";
    } else if (st && st.source === "synced") {
      badgeText = `Loaded v${st.pack_version || "?"}`;
      badgeClass = "badge badge-ok";
    } else if (st && st.source === "bundled" && st.pack_version) {
      badgeText = `Bundled v${st.pack_version}`;
    }

    let sumText = "Checking local pack state...";
    if (st && st.source === "synced") {
      const pVer = String(st.pack_version || "?");
      const pRef = String(st.ref || "").trim();
      const showRef = Boolean(pRef && pRef !== pVer && pRef !== `v${pVer}`);
      sumText = `Installed: v${pVer}${showRef ? ` (${pRef})` : ""}`;
    } else if (st && st.source === "bundled" && st.pack_version) {
      sumText = `Bundled snapshot: v${st.pack_version} (not yet loaded online)`;
    } else if (st) {
      sumText = "Using built-in rules (no Cargo Pack loaded yet)";
    }

    let metaText = "";
    if (st && st.synced_utc) {
      const localTime = typeof fmtTimeShort === "function" ? fmtTimeShort(st.synced_utc) : st.synced_utc;
      metaText = `Last loaded ${localTime} · ${st.files_verified || 0} verified file${st.files_verified === 1 ? "" : "s"}`;
    } else if (st && st.bundled_version) {
      metaText = `App snapshot v${st.bundled_version}`;
    }

    const rulesText =
      st && Array.isArray(st.rules_loaded) && st.rules_loaded.length
        ? `Dynamic rules active: ${st.rules_loaded.join(", ")}.`
        : "Load Cargo verifies SHA-256 hashes and runs privacy & prompt-safety scans before applying updates.";

    let bannerClass = "banner banner-info hidden mt-8";
    let bannerTitle = "Status";
    let bannerText = "";
    if (p.error) {
      bannerClass = "banner banner-err mt-8";
      bannerTitle = "Cargo Pack check/load failed";
      bannerText = String(p.error);
    } else if (ck) {
      if (!ck.compatible) {
        bannerClass = "banner banner-warn mt-8";
        bannerTitle = "App update required";
        bannerText = `Cargo Pack v${ck.latest_version} requires LeftToSolve Fleet >= v${ck.min_fleet_version}.`;
      } else if (ck.update_available) {
        bannerClass = "banner banner-info mt-8";
        bannerTitle = "Update available";
        bannerText = `v${ck.latest_version} (${ck.latest_ref}) is ready — ${ck.files_count || 0} verified file${ck.files_count === 1 ? "" : "s"}.`;
      } else {
        bannerClass = "banner banner-ok mt-8";
        bannerTitle = "Up to date";
        bannerText = `v${ck.latest_version} is the latest compatible Cargo Pack.`;
      }
    } else if (st && st.has_customized_docs) {
      bannerClass = "banner banner-warn mt-8";
      bannerTitle = "Custom docs preserved";
      bannerText = "Your edited LEAN4_PATTERNS.md or FLEET_SOP.md was kept. Click Replace Customized Docs to adopt the Cargo Pack copy.";
    } else if (st && Array.isArray(st.migrated_docs) && st.migrated_docs.length) {
      bannerClass = "banner banner-ok mt-8";
      bannerTitle = "Local notes preserved";
      bannerText = "Cargo Pack updated cleanly. Local edits were moved to docs/LOCAL_PATTERNS.md / docs/LOCAL_SOP_NOTES.md.";
    }

    const busy = Boolean(p.loading || p.syncing);
    const hasCustom = Boolean(st && st.has_customized_docs);
    for (const t of targets) {
      const checkBtn = $(t.checkBtn);
      if (checkBtn) checkBtn.disabled = busy;
      const loadBtn = $(t.loadBtn);
      if (loadBtn) {
        loadBtn.disabled = busy;
        loadBtn.textContent = p.syncing ? "Loading..." : "Load Cargo";
      }
      const forceBtn = $(t.forceBtn);
      if (forceBtn) {
        forceBtn.disabled = busy;
        forceBtn.classList.toggle("hidden", !hasCustom);
      }
      const badgeEl = $(t.badge);
      if (badgeEl) {
        badgeEl.textContent = badgeText;
        badgeEl.className = badgeClass;
      }
      const sumEl = $(t.sum);
      if (sumEl) sumEl.textContent = sumText;
      const metaEl = $(t.meta);
      if (metaEl) metaEl.textContent = metaText;
      const rulesEl = $(t.rules);
      if (rulesEl) rulesEl.textContent = rulesText;
      const resBanner = $(t.banner);
      if (resBanner) {
        resBanner.className = bannerClass;
        if (bannerText) {
          setText(t.bannerTitle, bannerTitle);
          setText(t.bannerText, bannerText);
        }
      }
    }
  }

  async function openLoadCargoModal() {
    openModal("modal-load-cargo", $("btn-load-cargo-check"));
    await loadCargoPackStatus();
    await runCargoPackCheck();
  }

  async function loadCargoPackStatus() {
    const reqSeq = ++state.cargoPackReqSeq;
    const wsEpoch = state.workspaceEpoch;
    try {
      const { data } = await api("GET", "/api/cargo-pack/status");
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return;
      if (data && data.ok) {
        state.cargoPack.status = data;
        state.cargoPack.error = "";
      }
    } catch (_err) {
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return;
      // Keep status card fail-soft during initial Settings load
    }
    renderCargoPackCard();
  }

  async function runCargoPackCheck() {
    const reqSeq = ++state.cargoPackReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.cargoPack.loading = true;
    state.cargoPack.error = "";
    renderCargoPackCard();
    try {
      const { data } = await api("GET", "/api/cargo-pack/check");
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      state.cargoPack.check = data;
      return data;
    } catch (err) {
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      state.cargoPack.error = (err && err.message) || "Could not check for Cargo Pack updates.";
      return null;
    } finally {
      if (reqSeq === state.cargoPackReqSeq && wsEpoch === state.workspaceEpoch) {
        state.cargoPack.loading = false;
        renderCargoPackCard();
      }
    }
  }

  async function runCargoPackLoad(forceDocs = false) {
    const reqSeq = ++state.cargoPackReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.cargoPack.syncing = true;
    state.cargoPack.error = "";
    renderCargoPackCard();
    try {
      const { data } = await api("POST", "/api/cargo-pack/load", { force_docs: Boolean(forceDocs) });
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      if (data && data.ok) {
        state.cargoPack.status = data;
        state.cargoPack.check = null;
        toast(`Cargo Pack v${data.pack_version} loaded and verified.`, "ok");
      } else {
        state.cargoPack.error = (data && data.error) || "Cargo Pack load was blocked.";
      }
      return data;
    } catch (err) {
      if (reqSeq !== state.cargoPackReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      state.cargoPack.error = (err && err.message) || "Cargo Pack load failed.";
      return null;
    } finally {
      if (reqSeq === state.cargoPackReqSeq && wsEpoch === state.workspaceEpoch) {
        state.cargoPack.syncing = false;
        renderCargoPackCard();
      }
    }
  }

  // ---------- Cargo Pack Auto-Update & Armada Controllers ----------

  const CARGO_PREF_CHECKBOX_MAP = [
    ["set-cargo-auto-update", "auto_update"],
    ["wiz-cargo-auto-update", "auto_update"],
    ["set-cargo-share-prompt", "share_prompt_enabled"],
    ["wiz-cargo-share-prompt", "share_prompt_enabled"],
  ];

  function syncCargoPackSettingsCheckboxes(settings, { force = false } = {}) {
    if (!settings || typeof settings !== "object") return;
    const activeEl = typeof document !== "undefined" ? document.activeElement : null;
    CARGO_PREF_CHECKBOX_MAP.forEach(([id, key]) => {
      if (!Object.prototype.hasOwnProperty.call(settings, key)) return;
      const el = $(id);
      if (!el) return;
      if (!force) {
        if (activeEl && el === activeEl) return;
        if (el.dataset && el.dataset.dirty === "1") return;
        if (typeof el.getAttribute === "function" && el.getAttribute("data-dirty") === "true") return;
      } else if (el.dataset && el.dataset.dirty === "1") {
        delete el.dataset.dirty;
      }
      el.checked = Boolean(settings[key]);
    });
  }

  async function updateCargoPackAutoSettings(patch) {
    const body = {};
    if (patch && typeof patch === "object") {
      if (Object.prototype.hasOwnProperty.call(patch, "auto_update")) {
        body.auto_update = Boolean(patch.auto_update);
      }
      if (Object.prototype.hasOwnProperty.call(patch, "check_interval_hours")) {
        const hrs = Number(patch.check_interval_hours);
        if (Number.isFinite(hrs)) body.check_interval_hours = hrs;
      }
      if (Object.prototype.hasOwnProperty.call(patch, "share_prompt_enabled")) {
        body.share_prompt_enabled = Boolean(patch.share_prompt_enabled);
      }
      if (Object.prototype.hasOwnProperty.call(patch, "share_prompt_min_items")) {
        const minN = Number(patch.share_prompt_min_items);
        if (Number.isFinite(minN)) body.share_prompt_min_items = minN;
      }
    }
    const prevSettings =
      state.cargoPack.settings && typeof state.cargoPack.settings === "object"
        ? Object.assign({}, state.cargoPack.settings)
        : null;
    const hasConfig =
      (state.overview && state.overview.has_config === true) ||
      (state.settings && state.settings.has_config === true) ||
      (state.doctor && state.doctor.has_config === true) ||
      state.wizardProvisionDone;
    const cfgExplicitlyMissing =
      (state.overview && state.overview.has_config === false) ||
      (state.settings && state.settings.has_config === false) ||
      (state.doctor && state.doctor.has_config === false);
    if (!hasConfig && cfgExplicitlyMissing) {
      state.cargoPack.pendingSettings = Object.assign({}, state.cargoPack.pendingSettings || {}, body);
      const staged = Object.assign({}, prevSettings || {}, body);
      state.cargoPack.settings = staged;
      syncCargoPackSettingsCheckboxes(staged, { force: true });
      toast("Cargo Pack preferences staged — they will be saved when setup finishes.", "info");
      return { ok: true, staged: true, cargo_pack: staged };
    }
    const revertFailed = () => {
      if (prevSettings) {
        syncCargoPackSettingsCheckboxes(prevSettings, { force: true });
      } else {
        const inv = {};
        Object.keys(body).forEach((k) => {
          if (typeof body[k] === "boolean") inv[k] = !body[k];
        });
        syncCargoPackSettingsCheckboxes(inv, { force: true });
      }
    };
    const wsEpoch = state.workspaceEpoch;
    try {
      const { ok, data } = await api("POST", "/api/cargo-pack/settings", body);
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!ok || (data && data.ok === false)) {
        toast((data && data.error) || "Could not update Cargo Pack preferences.", "err");
        revertFailed();
        return null;
      }
      let nextSettings;
      if (data && data.cargo_pack_settings && typeof data.cargo_pack_settings === "object") {
        nextSettings = data.cargo_pack_settings;
      } else if (data && data.cargo_pack && typeof data.cargo_pack === "object") {
        nextSettings = data.cargo_pack;
      } else if (data && data.settings && typeof data.settings === "object") {
        nextSettings = data.settings;
      } else {
        nextSettings = Object.assign({}, prevSettings || {}, body);
        if (data && typeof data === "object") {
          ["auto_update", "check_interval_hours", "share_prompt_enabled", "share_prompt_min_items"].forEach((k) => {
            if (Object.prototype.hasOwnProperty.call(data, k)) nextSettings[k] = data[k];
          });
        }
      }
      state.cargoPack.settings = nextSettings;
      if (data && data.config_version !== undefined) {
        if (state.settings) state.settings.config_version = data.config_version;
        if (state.overview) state.overview.config_version = data.config_version;
      }
      if (state.settings && state.settings.config && typeof state.settings.config === "object") {
        state.settings.config.cargo_pack = Object.assign({}, nextSettings);
      }
      syncCargoPackSettingsCheckboxes(nextSettings, { force: true });
      broadcastSync("config_saved");
      toast("Cargo Pack preferences saved.", "ok");
      return data;
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!err || !err.handled) {
        toast((err && err.message) || "Could not update Cargo Pack preferences.", "err");
      }
      revertFailed();
      return null;
    } finally {
      CARGO_PREF_CHECKBOX_MAP.forEach(([id, key]) => {
        if (!Object.prototype.hasOwnProperty.call(body, key)) return;
        const el = $(id);
        if (el && el.dataset && el.dataset.dirty) delete el.dataset.dirty;
      });
    }
  }

  function getArmadaState(data) {
    const raw = data && data.armada && typeof data.armada === "object" ? data.armada : null;
    const nodes = raw && Array.isArray(raw.nodes) ? raw.nodes : [];
    const active = Boolean(raw && raw.active);
    return {
      raw: raw || { active: false, nodes: [] },
      active,
      nodes,
      multiNode: active && nodes.length >= 2,
    };
  }

  function isArmadaNodeOnline(node) {
    if (!node || typeof node !== "object") return false;
    const st = String(node.state || "").trim().toLowerCase();
    return st === "online" || st === "ready" || st === "active" || st === "healthy" || st === "up";
  }

  function formatArmadaQuotaRemaining(q) {
    if (!q || typeof q !== "object") return "";
    if (q.cooldown_until) {
      const ms = Date.parse(String(q.cooldown_until));
      if (Number.isFinite(ms)) {
        const rem = Math.max(0, Math.round((ms - Date.now()) / 1000));
        return rem > 0 ? `${fmtSec(rem)} left` : "expiring";
      }
    }
    return "";
  }

  function renderHostBadgeHtml(item, showHostBadge) {
    if (!showHostBadge || !item || typeof item !== "object") return "";
    const hostTxt = String(item.node_id || item.host || "").trim();
    if (!hostTxt) return "";
    return ` <span class="host-badge mono" title="Host: ${esc(hostTxt)}">${esc(hostTxt)}</span>`;
  }

  function renderArmadaOverview(data) {
    const armInfo = getArmadaState(data);
    const armada = armInfo.raw;
    const isActive = armInfo.active;
    const nodes = armInfo.nodes;

    state.armada.active = isActive;

    const tabBtn = $("tab-armada");
    if (tabBtn) tabBtn.hidden = !isActive;
    toggleHidden("tab-armada", !isActive);
    const ovCard = $("ov-card-armada");
    if (ovCard) ovCard.hidden = !isActive;
    toggleHidden("ov-card-armada", !isActive);
    const tabCountEl = $("tab-armada-count");
    if (tabCountEl) {
      const onlineFallback = Number(armada.online_count ?? armada.node_count ?? 0);
      const countVal = isActive ? (nodes.length || onlineFallback) : 0;
      tabCountEl.textContent = String(countVal);
      tabCountEl.hidden = !isActive;
      toggleHidden("tab-armada-count", !isActive);
    }

    const cargoReady = data && data.cargo_ready && typeof data.cargo_ready === "object" ? data.cargo_ready : null;
    const isCargoReady = Boolean(cargoReady && cargoReady.ready);
    toggleHidden("deliver-cargo-ready-dot", !isCargoReady);
    const cargoDot = $("deliver-cargo-ready-dot");
    if (cargoDot && isCargoReady) {
      const readyCount = Number(cargoReady.candidate_count ?? cargoReady.count ?? cargoReady.pending_count ?? 0);
      cargoDot.title = readyCount > 0
        ? `${readyCount} shareable improvement${readyCount === 1 ? "" : "s"} ready to deliver`
        : String(cargoReady.reason || "Shareable improvements ready to deliver");
    }

    if (data && data.cargo_pack_settings && typeof data.cargo_pack_settings === "object") {
      state.cargoPack.settings = Object.assign({}, data.cargo_pack_settings);
      syncCargoPackSettingsCheckboxes(data.cargo_pack_settings);
    }

    const sumEl = $("ov-armada-summary");
    const listEl = $("ov-armada-nodes-list");
    if (!isActive) {
      if (sumEl) sumEl.textContent = "";
      if (listEl) listEl.innerHTML = "";
      return;
    }

    const onlineCount = nodes.filter((n) => isArmadaNodeOnline(n)).length;
    const totalCount = nodes.length;
    const leasesObj = armada.desk_leases && typeof armada.desk_leases === "object" ? armada.desk_leases : null;
    const deskActive = Number(
      armada.desk_leases_active ?? (leasesObj && leasesObj.active) ?? 0
    );
    const deskCap = Number(
      armada.desk_leases_cap ?? (leasesObj && leasesObj.cap) ?? 0
    );
    const quotaArr = Array.isArray(armada.quota_groups) ? armada.quota_groups : [];
    const coolingGroups = quotaArr.filter(
      (q) => q && String(q.state || "").trim().toLowerCase() === "cooldown"
    ).length;

    if (sumEl) {
      const parts = [
        `${onlineCount}/${totalCount} online`,
        `desk leases ${deskActive}/${deskCap}`,
        coolingGroups > 0
          ? `${coolingGroups} quota group${coolingGroups === 1 ? "" : "s"} cooling`
          : "0 cooling",
        "Experimental",
      ];
      sumEl.textContent = parts.join(" · ");
    }

    if (listEl) {
      if (!nodes.length) {
        listEl.innerHTML = `<span class="small muted">No armada nodes registered (multi-host enrollment is experimental).</span>`;
      } else {
        listEl.innerHTML = nodes
          .map((n) => {
            const nid = String((n && n.node_id) || "node");
            const role = String((n && n.role) || "").trim();
            const stLow = String((n && n.state) || "offline").trim().toLowerCase();
            const revoked = stLow === "revoked";
            const draining = stLow === "draining";
            const online = isArmadaNodeOnline(n);
            const statusCls = revoked ? " is-revoked" : draining ? " is-draining" : online ? " is-online" : " is-offline";
            const statusTxt = revoked ? "revoked" : draining ? "draining" : online ? "online" : stLow || "offline";
            const roleHtml = role ? ` <span class="muted">(${esc(role)})</span>` : "";
            const tipParts = [nid];
            if (role) tipParts.push(role);
            tipParts.push(statusTxt);
            if (n && n.latency_ms !== undefined && n.latency_ms !== null && Number.isFinite(Number(n.latency_ms))) {
              tipParts.push(`${Math.round(Number(n.latency_ms))}ms`);
            }
            if (n && n.last_heartbeat_at) {
              tipParts.push(`heartbeat ${fmtTimeShort(n.last_heartbeat_at)}`);
            }
            return `<span class="armada-node-chip${statusCls}" title="${esc(tipParts.join(" · "))}"><span class="mono">${esc(nid)}</span>${roleHtml} <span class="small muted">&middot; ${esc(statusTxt)}</span></span>`;
          })
          .join("");
      }
    }
  }

  function renderArmadaTab(topo, findings, waves) {
    const topoObj = topo && typeof topo === "object" ? topo : {};
    const nodes = Array.isArray(topoObj.nodes)
      ? topoObj.nodes
      : Array.isArray(topo)
        ? topo
        : [];
    const quotaGroups = Array.isArray(topoObj.quota_groups) ? topoObj.quota_groups : [];
    const findingsArr = Array.isArray(findings)
      ? findings
      : findings && Array.isArray(findings.findings)
        ? findings.findings
        : [];
    const wavesArr = Array.isArray(waves)
      ? waves
      : waves && Array.isArray(waves.waves)
        ? waves.waves
        : [];

    const nodesBody = $("armada-nodes-tbody");
    if (nodesBody) {
      if (!nodes.length) {
        nodesBody.innerHTML = `<tr><td colspan="7" class="empty-cell">No armada nodes enrolled yet (multi-host enrollment is experimental).</td></tr>`;
      } else {
        nodesBody.innerHTML = nodes
          .map((n) => {
            const nid = String((n && n.node_id) || "");
            const role = String((n && n.role) || "solver_host");
            const stLow = String((n && n.state) || "offline").trim().toLowerCase();
            const revoked = stLow === "revoked";
            const draining = stLow === "draining";
            const online = isArmadaNodeOnline(n);
            const statusBadge = revoked
              ? `<span class="badge badge-err">Revoked</span>`
              : draining
                ? `<span class="badge badge-warn">Draining</span>`
                : online
                  ? `<span class="badge badge-ok">Online</span>`
                  : `<span class="badge badge-muted">Offline</span>`;
            const ramFree = n && Number.isFinite(Number(n.ram_free_gb)) ? Number(n.ram_free_gb) : null;
            const ramTotal = n && Number.isFinite(Number(n.ram_total_gb)) ? Number(n.ram_total_gb) : null;
            const cpuCores = n && Number.isFinite(Number(n.cpu_cores)) ? Number(n.cpu_cores) : 0;
            const resParts = [];
            if (ramTotal && ramTotal > 0) {
              resParts.push(`${ramFree != null ? ramFree.toFixed(1) : "?"}/${ramTotal.toFixed(1)} GiB`);
            }
            if (cpuCores > 0) {
              resParts.push(`${cpuCores}c`);
            }
            const resourcesTxt = resParts.length ? resParts.join(" · ") : "—";
            const slotsAct = n && Number.isFinite(Number(n.slots_active)) ? Number(n.slots_active) : 0;
            const slotsTot = n && Number.isFinite(Number(n.slots_total)) ? Number(n.slots_total) : 0;
            const tcSha = n && n.toolchain_sha256 ? String(n.toolchain_sha256).slice(0, 8) : "";
            const slotsParts = [];
            if (slotsTot > 0 || slotsAct > 0) slotsParts.push(`${slotsAct}/${slotsTot} slots`);
            if (tcSha) slotsParts.push(tcSha);
            const slotsTxt = slotsParts.length ? slotsParts.join(" · ") : "—";
            const latVal = n && Number.isFinite(Number(n.latency_ms)) ? Number(n.latency_ms) : null;
            const hbTxt = n && n.last_heartbeat_at ? fmtTimeShort(n.last_heartbeat_at) : "";
            const latencyParts = [];
            if (latVal !== null && latVal >= 0) latencyParts.push(`${Math.round(latVal)} ms`);
            if (hbTxt) latencyParts.push(hbTxt);
            const latencyTxt = latencyParts.length ? latencyParts.join(" · ") : "—";
            const drainLabel = draining ? "Undrain" : "Drain";
            const drainNext = draining ? "0" : "1";
            const actionsHtml = nid
              ? `<div class="btn-row">
                  <button type="button" class="btn btn-secondary btn-xs js-armada-drain" data-node-id="${esc(nid)}" data-draining="${drainNext}"${revoked ? " disabled" : ""}>${drainLabel}</button>
                  <button type="button" class="btn btn-danger btn-xs js-armada-revoke" data-node-id="${esc(nid)}"${revoked ? " disabled" : ""}>Revoke</button>
                </div>`
              : `<span class="muted">&mdash;</span>`;
            return `<tr>
              <td class="mono"><strong>${esc(nid || "—")}</strong></td>
              <td><span class="badge badge-accent">${esc(role)}</span></td>
              <td>${statusBadge}</td>
              <td class="mono small">${esc(resourcesTxt)}</td>
              <td class="mono small">${esc(slotsTxt)}</td>
              <td class="small muted mono">${esc(latencyTxt)}</td>
              <td class="col-right">${actionsHtml}</td>
            </tr>`;
          })
          .join("");
      }
    }

    const quotaEl = $("armada-quota-list");
    if (quotaEl) {
      if (!quotaGroups.length) {
        quotaEl.innerHTML = `<div class="small muted">No shared quota groups reported.</div>`;
      } else {
        quotaEl.innerHTML = quotaGroups
          .map((q) => {
            const gName = String((q && q.account_group) || (q && q.harness) || "quota");
            const harnessTxt = q && q.harness && !gName.startsWith(`${q.harness}:`) ? ` (${q.harness})` : "";
            const cooling = Boolean(q && String(q.state || "").trim().toLowerCase() === "cooldown");
            const badgeCls = cooling ? "badge-warn" : "badge-ok";
            const badgeTxt = cooling ? "Cooling" : String((q && q.state) || "Active");
            const detailParts = [];
            const remTxt = formatArmadaQuotaRemaining(q);
            if (remTxt) detailParts.push(remTxt);
            if (q && q.reason) detailParts.push(String(q.reason));
            if (q && q.reported_by_node_id) detailParts.push(`by ${q.reported_by_node_id}`);
            const detailHtml = detailParts.length ? ` <span class="small muted">${esc(detailParts.join(" · "))}</span>` : "";
            return `<div class="feed-item"><div><strong class="mono">${esc(gName)}</strong>${esc(harnessTxt)} <span class="badge ${badgeCls}">${esc(badgeTxt)}</span>${detailHtml}</div></div>`;
          })
          .join("");
      }
    }

    const findingsBody = $("armada-findings-tbody");
    if (findingsBody) {
      if (!findingsArr.length) {
        findingsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No shared armada findings yet.</td></tr>`;
      } else {
        findingsBody.innerHTML = findingsArr
          .map((f) => {
            const fid = String((f && f.finding_id) || "—");
            const prob = String((f && f.problem_id) || "");
            const rootTxt = String((f && f.root_id) || prob || "—");
            const kindRaw = String((f && f.kind) || "note");
            const kindLow = kindRaw.toLowerCase();
            const kindCls = kindLow === "proof_win"
              ? "badge-ok"
              : kindLow === "obstruction" || kindLow === "misstated"
                ? "badge-err"
                : kindLow === "dead_branch" || kindLow === "lint_trap"
                  ? "badge-warn"
                  : "badge-accent";
            const stRaw = String((f && f.state) || "active");
            const stLow = stRaw.toLowerCase();
            const stCls = stLow === "active" ? "badge-ok" : stLow === "invalidated" ? "badge-muted" : "badge-accent";
            const sumBase = String((f && f.summary) || "—");
            const author = f && f.author_node_id ? ` · ${f.author_node_id}` : "";
            const titleTip = [prob && `problem: ${prob}`, f && f.created_at && fmtTimeShort(f.created_at)].filter(Boolean).join(" · ");
            return `<tr>
              <td class="mono"${titleTip ? ` title="${esc(titleTip)}"` : ""}>${esc(fid)}</td>
              <td class="mono small">${esc(rootTxt)}</td>
              <td><span class="badge ${kindCls}">${esc(kindRaw)}</span></td>
              <td><span class="badge ${stCls}">${esc(stRaw)}</span></td>
              <td class="small">${esc(sumBase)}${author ? `<span class="muted">${esc(author)}</span>` : ""}</td>
            </tr>`;
          })
          .join("");
      }
    }

    const wavesBody = $("armada-waves-tbody");
    if (wavesBody) {
      if (!wavesArr.length) {
        wavesBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No armada waves recorded yet.</td></tr>`;
      } else {
        wavesBody.innerHTML = wavesArr
          .map((w) => {
            const wid = String((w && w.wave_id) || "—");
            const rootTxt = String((w && w.root_id) || "—");
            const stageRaw = String((w && w.stage) || "staging");
            const stageLow = stageRaw.toLowerCase();
            const stageCls = stageLow === "merged"
              ? "badge-ok"
              : stageLow === "failed"
                ? "badge-err"
                : stageLow === "blocked"
                  ? "badge-warn"
                  : "badge-accent";
            const members = w && Array.isArray(w.members) ? w.members : [];
            const memberLabels = members
              .map((m) => (typeof m === "string" ? m : String((m && (m.problem_id || m.id)) || "")))
              .filter(Boolean);
            const membersTxt = members.length
              ? `${members.length} member${members.length === 1 ? "" : "s"}`
              : "0 members";
            const membersTip = memberLabels.length ? memberLabels.join(", ") : "";
            const refTxt = String((w && (w.pr_or_batch_ref || w.upstream_sha)) || "—");
            return `<tr>
              <td class="mono">${esc(wid)}</td>
              <td class="mono small">${esc(rootTxt)}</td>
              <td><span class="badge ${stageCls}">${esc(stageRaw)}</span></td>
              <td class="mono small"${membersTip ? ` title="${esc(membersTip)}"` : ""}>${esc(membersTxt)}</td>
              <td class="small muted mono">${esc(refTxt)}</td>
            </tr>`;
          })
          .join("");
      }
    }
  }

  async function refreshArmadaTab() {
    if (state.sessionExpired || !authToken) return null;
    const reqSeq = ++state.armadaReqSeq;
    const wsEpoch = state.workspaceEpoch;
    state.armada.loading = true;
    state.armada.error = "";
    try {
      const [topoRes, findingsRes, wavesRes] = await Promise.all([
        api("GET", "/api/armada/topology"),
        api("GET", "/api/armada/findings"),
        api("GET", "/api/armada/waves"),
      ]);
      if (reqSeq !== state.armadaReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      const topo = (topoRes && topoRes.data) || {};
      const findings = (findingsRes && findingsRes.data) || [];
      const waves = (wavesRes && wavesRes.data) || [];
      state.armada.topology = topo;
      state.armada.findings = Array.isArray(findings) ? findings : (findings.findings || []);
      state.armada.waves = Array.isArray(waves) ? waves : (waves.waves || []);
      renderArmadaTab(topo, findings, waves);
      return { topo, findings, waves };
    } catch (err) {
      if (reqSeq !== state.armadaReqSeq || wsEpoch !== state.workspaceEpoch) return null;
      state.armada.error = (err && err.message) || "Failed to load Armada status.";
      if (!err || !err.handled) {
        toast(state.armada.error, "err");
      }
      return null;
    } finally {
      if (reqSeq === state.armadaReqSeq && wsEpoch === state.workspaceEpoch) {
        state.armada.loading = false;
      }
    }
  }

  async function addArmadaNode() {
    const nodeId = getVal("armada-add-node-id", "").trim();
    const role = getVal("armada-add-node-role", "solver_host").trim() || "solver_host";
    if (!nodeId) {
      toast("Enter a node ID before generating a join code.", "warn");
      return null;
    }
    const wsEpoch = state.workspaceEpoch;
    const btn = $("btn-armada-add-node");
    if (btn) btn.disabled = true;
    try {
      const { ok, data } = await api("POST", "/api/armada/nodes/add", { node_id: nodeId, role });
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!ok || (data && data.ok === false)) {
        toast((data && data.error) || "Could not add Armada node.", "err");
        return null;
      }
      const enrollTxt = String(
        (data && (data.code || data.join_code || data.command)) || ""
      ).trim();
      const enrollNote = String((data && data.enroll_note) || "").trim();
      const isExperimental = Boolean(data && data.experimental !== false);
      state.armada.lastEnroll = enrollTxt;
      setText("armada-join-code-text", enrollTxt);
      const joinBox = $("armada-join-code-box");
      if (joinBox) {
        let noteEl = $("armada-join-note");
        if (!noteEl && typeof document.createElement === "function" && typeof joinBox.appendChild === "function") {
          noteEl = document.createElement("span");
          noteEl.id = "armada-join-note";
          noteEl.className = "small muted";
          joinBox.appendChild(noteEl);
        }
        if (noteEl) {
          const noteParts = [];
          if (isExperimental) noteParts.push("Experimental multi-host enrollment.");
          if (enrollNote) noteParts.push(enrollNote);
          const noteTxt = noteParts.join(" ");
          noteEl.textContent = noteTxt;
          noteEl.classList.toggle("hidden", !noteTxt);
        }
        joinBox.hidden = !enrollTxt;
      }
      toggleHidden("armada-join-code-box", !enrollTxt);
      setVal("armada-add-node-id", "");
      toast(
        isExperimental
          ? `Experimental enrollment code ready for ${nodeId}.`
          : `Enrollment code ready for ${nodeId}.`,
        "ok"
      );
      await refreshArmadaTab();
      return data;
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!err || !err.handled) {
        toast((err && err.message) || "Could not add Armada node.", "err");
      }
      return null;
    } finally {
      if (btn && wsEpoch === state.workspaceEpoch) btn.disabled = false;
    }
  }

  async function setArmadaNodeDrain(nodeId, draining, btn = null) {
    if (!nodeId) return null;
    const wsEpoch = state.workspaceEpoch;
    if (btn) btn.disabled = true;
    try {
      const { ok, data } = await api("POST", "/api/armada/nodes/drain", {
        node_id: nodeId,
        draining: Boolean(draining),
      });
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!ok || (data && data.ok === false)) {
        toast((data && data.error) || `Could not update drain state for ${nodeId}.`, "err");
        return null;
      }
      toast(`${nodeId} ${draining ? "marked draining" : "undrained"}.`, "ok");
      await refreshArmadaTab();
      refreshOverview({ silent: true, force: true });
      return data;
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!err || !err.handled) {
        toast((err && err.message) || `Could not update drain state for ${nodeId}.`, "err");
      }
      return null;
    } finally {
      if (btn && wsEpoch === state.workspaceEpoch) btn.disabled = false;
    }
  }

  async function revokeArmadaNode(nodeId, btn = null) {
    if (!nodeId) return null;
    if (
      typeof window.confirm === "function" &&
      !window.confirm(
        `Revoke node '${nodeId}'? This immediately clears its token and releases all active claims and desk leases held by this node.`
      )
    ) {
      return null;
    }
    const wsEpoch = state.workspaceEpoch;
    if (btn) btn.disabled = true;
    try {
      const { ok, data } = await api("POST", "/api/armada/nodes/revoke", {
        node_id: nodeId,
        reason: "revoked_via_gui",
      });
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!ok || (data && data.ok === false)) {
        toast((data && data.error) || `Could not revoke ${nodeId}.`, "err");
        return null;
      }
      toast(`Revoked node ${nodeId}.`, "ok");
      await refreshArmadaTab();
      refreshOverview({ silent: true, force: true });
      return data;
    } catch (err) {
      if (wsEpoch !== state.workspaceEpoch) return null;
      if (!err || !err.handled) {
        toast((err && err.message) || `Could not revoke ${nodeId}.`, "err");
      }
      return null;
    } finally {
      if (btn && wsEpoch === state.workspaceEpoch) btn.disabled = false;
    }
  }

  // ---------- Event Wiring ----------

  function bindEvents() {
    const themeBtn = $("btn-theme-toggle");
    if (themeBtn) themeBtn.addEventListener("click", toggleTheme);

    const animToggleBtn = $("btn-animations-toggle");
    if (animToggleBtn) animToggleBtn.addEventListener("click", toggleBgAnimations);

    const paletteBtn = $("btn-palette-picker");
    if (paletteBtn) {
      paletteBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        togglePaletteMenu();
      });
    }
    const paletteMenu = $("palette-menu");
    if (paletteMenu && typeof paletteMenu.querySelectorAll === "function") {
      paletteMenu.querySelectorAll(".palette-opt").forEach((opt) => {
        opt.addEventListener("click", (ev) => {
          ev.stopPropagation();
          applyPalette(opt.dataset && opt.dataset.palette, { persist: true });
          closePaletteMenu();
        });
      });
    }
    document.addEventListener("click", (ev) => {
      const wrap = $("palette-picker-wrap");
      const menu = $("palette-menu");
      if (!menu || menu.classList.contains("hidden")) return;
      if (wrap && ev.target && typeof wrap.contains === "function" && wrap.contains(ev.target)) return;
      closePaletteMenu();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closePaletteMenu();
        closeHarnessViewMenu();
      }
    });

    const hvBtn = $("btn-harness-view");
    if (hvBtn) {
      hvBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closePaletteMenu();
        toggleHarnessViewMenu();
      });
    }
    const hvMenu = $("harness-view-menu");
    if (hvMenu) {
      hvMenu.addEventListener("click", (ev) => {
        const opt = ev.target && typeof ev.target.closest === "function"
          ? ev.target.closest(".js-harness-view-opt[data-harness]")
          : null;
        if (!opt) return;
        ev.stopPropagation();
        const hk = opt.getAttribute("data-harness") || "all";
        setOverviewHarnessView(hk, { persist: true, switchToOverview: true });
        closeHarnessViewMenu();
      });
    }
    document.addEventListener("click", (ev) => {
      const wrap = $("harness-view-wrap");
      const menu = $("harness-view-menu");
      if (!menu || menu.classList.contains("hidden")) return;
      if (wrap && ev.target && typeof wrap.contains === "function" && wrap.contains(ev.target)) return;
      closeHarnessViewMenu();
    });

    const contrastBtn = $("btn-contrast-toggle");
    if (contrastBtn) contrastBtn.addEventListener("click", toggleHighContrast);

    const autoCollapseBtn = $("btn-solvers-auto-collapse");
    if (autoCollapseBtn) autoCollapseBtn.addEventListener("click", toggleSolversAutoCollapse);

    const loadCargoOpenBtn = $("btn-load-cargo");
    if (loadCargoOpenBtn) loadCargoOpenBtn.addEventListener("click", () => openLoadCargoModal());

    const cargoOpenBtn = $("btn-deliver-cargo");
    if (cargoOpenBtn) cargoOpenBtn.addEventListener("click", openCargoModal);

    const opacitySlider = $("ui-opacity-slider");
    if (opacitySlider) {
      opacitySlider.addEventListener("input", () => {
        applyUiOpacity(opacitySlider.value, { persist: true, immediate: false });
      });
      opacitySlider.addEventListener("change", () => {
        applyUiOpacity(opacitySlider.value, { persist: true, immediate: true });
      });
    }

    // Side-rail Overseer Feeds & Solvers Feeds sort / expand-collapse / open-state persistence
    const ovSortSel = $("ov-overseer-sort");
    if (ovSortSel) {
      ovSortSel.addEventListener("change", () => {
        state.overseerFeedSort = normalizeFeedSort(ovSortSel.value);
        safeStorageSet(window.localStorage, "lts_overseer_feed_sort", state.overseerFeedSort);
        saveUiPrefsToServer({ overseer_feed_sort: state.overseerFeedSort }, { immediate: true });
        if (state.overview) renderSideFeeds(state.overview);
      });
    }
    const svSortSel = $("ov-solver-sort");
    if (svSortSel) {
      svSortSel.addEventListener("change", () => {
        state.solverFeedSort = normalizeFeedSort(svSortSel.value);
        safeStorageSet(window.localStorage, "lts_solver_feed_sort", state.solverFeedSort);
        saveUiPrefsToServer({ solver_feed_sort: state.solverFeedSort }, { immediate: true });
        if (state.overview) renderSideFeeds(state.overview);
      });
    }
    const ovToggleBtn = $("btn-overseer-feeds-toggle");
    if (ovToggleBtn) {
      ovToggleBtn.addEventListener("click", () => {
        const { items, groupKeys } = getRenderedRailGroupData("left");
        const allOpen = items.length > 0 && items.every((it) => state.openFeedItems.has(String(it.id || "")));
        if (!allOpen) {
          groupKeys.forEach((k) => state.closedFeedGroups.delete(k));
        }
        items.forEach((it) => {
          const id = String(it.id || "");
          if (!id) return;
          if (allOpen) state.openFeedItems.delete(id);
          else state.openFeedItems.add(id);
        });
        if (state.overview) renderSideFeeds(state.overview);
        if (!allOpen) refreshOpenFeedTranscripts();
      });
    }
    const svToggleBtn = $("btn-solver-feeds-toggle");
    if (svToggleBtn) {
      svToggleBtn.addEventListener("click", () => {
        const { items, groupKeys } = getRenderedRailGroupData("right");
        const allOpen = items.length > 0 && items.every((it) => state.openFeedItems.has(String(it.id || "")));
        if (!allOpen) {
          groupKeys.forEach((k) => state.closedFeedGroups.delete(k));
        }
        items.forEach((it) => {
          const id = String(it.id || "");
          if (!id) return;
          if (allOpen) state.openFeedItems.delete(id);
          else state.openFeedItems.add(id);
        });
        if (state.overview) renderSideFeeds(state.overview);
        if (!allOpen) refreshOpenFeedTranscripts();
      });
    }
    ["ov-overseer-feeds-list", "ov-solver-feeds-list"].forEach((railId) => {
      const el = $(railId);
      if (!el) return;
      el.addEventListener(
        "toggle",
        (ev) => {
          if (state._renderingFeeds) return;
          const det = ev.target;
          if (!det || det.tagName !== "DETAILS") return;
          const txToolKey = det.getAttribute("data-tx-tool-key");
          if (txToolKey) {
            if (det.open) state.openTxToolKeys.add(txToolKey);
            else state.openTxToolKeys.delete(txToolKey);
            return;
          }
          const itemId = det.getAttribute("data-feed-item-id");
          if (itemId) {
            if (det.open) {
              state.openFeedItems.add(itemId);
              if (getFeedViewMode(itemId) === "session") {
                fetchFeedTranscript(itemId, { force: true });
              }
            } else {
              state.openFeedItems.delete(itemId);
            }
            const side = railId === "ov-overseer-feeds-list" ? "left" : "right";
            const btnId = side === "left" ? "btn-overseer-feeds-toggle" : "btn-solver-feeds-toggle";
            const { items } = getRenderedRailGroupData(side);
            const btn = $(btnId);
            if (btn && items.length) {
              btn.textContent = items.every((it) => state.openFeedItems.has(String(it.id || ""))) ? "Collapse All" : "Expand All";
            }
            return;
          }
          const grpKey = det.getAttribute("data-feed-group-key");
          if (grpKey) {
            if (det.open) state.closedFeedGroups.delete(grpKey);
            else state.closedFeedGroups.add(grpKey);
          }
        },
        true
      );
      el.addEventListener("click", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const modeBtn = t.closest(".js-feed-mode-btn");
        if (modeBtn) {
          ev.stopPropagation();
          const fid = modeBtn.getAttribute("data-feed-id") || "";
          const nextMode = modeBtn.getAttribute("data-feed-mode") === "events" ? "events" : "session";
          if (!fid) return;
          state.feedViewMode.set(fid, nextMode);
          if (state.overview) renderSideFeeds(state.overview);
          if (nextMode === "session") fetchFeedTranscript(fid, { force: true });
          return;
        }
        const jumpBtn = t.closest(".js-tx-jump-latest");
        if (jumpBtn) {
          ev.stopPropagation();
          const fid = jumpBtn.getAttribute("data-feed-id") || "";
          const safeId = CSS.escape ? CSS.escape(fid) : fid;
          const scroller = el.querySelector(`[data-feed-tx-container="${safeId}"]`);
          state.feedPinnedBottom.set(fid, true);
          if (scroller) scroller.scrollTop = scroller.scrollHeight;
          jumpBtn.classList.add("hidden");
        }
      });
      el.addEventListener(
        "scroll",
        (ev) => {
          if (state._renderingFeeds) return;
          const sc = ev.target;
          if (!(sc instanceof Element) || !sc.hasAttribute("data-feed-tx-container")) return;
          const fid = sc.getAttribute("data-feed-tx-container") || "";
          if (!fid) return;
          const dist = sc.scrollHeight - sc.scrollTop - sc.clientHeight;
          const pinned = dist <= 36;
          state.feedPinnedBottom.set(fid, pinned);
          const safeId = CSS.escape ? CSS.escape(fid) : fid;
          const jumpBtn = el.querySelector(`[data-tx-jump-btn="${safeId}"]`);
          if (jumpBtn) jumpBtn.classList.toggle("hidden", pinned);
        },
        true
      );
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Quit always stops the entire fleet and exits.
    const quitBtn = $("btn-quit-gui");
    if (quitBtn) {
      quitBtn.addEventListener("click", async () => {
        quitBtn.disabled = true;
        quitBtn.textContent = "Stopping...";
        const prevStopped = state.serverStopped;
        try {
          await flushPendingUiPrefs({ keepalive: true });
          if (state.sessionExpired) return;
          const { ok, data } = await api("POST", "/api/shutdown", {});
          if (!ok || !data || data.ok === false || !data.stopping) {
            quitBtn.disabled = false;
            quitBtn.textContent = "Quit";
            toast((data && data.error) || "One or more fleet processes failed to stop.", "err");
            await refreshOverview({ silent: true, force: true });
            return;
          }
          state.serverStopped = true;
          applyServerStoppedState({ broadcast: true, showToast: true });
        } catch (err) {
          if (state.sessionExpired) return;
          state.serverStopped = prevStopped;
          quitBtn.disabled = false;
          quitBtn.textContent = "Quit";
          if (!err || !err.handled) {
            toast(`Could not stop LeftToSolve Fleet: ${(err && err.message) || "Request failed."}`, "err");
          }
        }
      });
    }

    // Reconnect retry button
    const retryBtn = $("btn-reconnect-retry");
    if (retryBtn) {
      retryBtn.addEventListener("click", async () => {
        if (retryBtn.disabled) return;
        retryBtn.disabled = true;
        const origLabel = retryBtn.textContent;
        retryBtn.textContent = "Retrying...";
        try {
          if (!authToken && pendingBootstrapNonce) {
            const exchanged = await exchangeBootstrapToken(pendingBootstrapNonce);
            if (!exchanged) return;
            const bootstrapped = await completeBootstrap();
            if (bootstrapped && !state.sessionExpired && !state.serverStopped) {
              if (quitBtn) quitBtn.disabled = false;
              hideDisconnectBanner();
            }
            if (!state.sessionExpired && !state.serverStopped) {
              scheduleNextPoll();
            }
            return;
          }
          if (state.sessionExpired) {
            toast(SESSION_EXPIRED_MSG, "warn");
            return;
          }
          state.pollFailureCount = 0;
          const ok = await refreshOverview({
            manual: true,
            refreshProfile: true,
          });
          if (ok) {
            if (quitBtn) quitBtn.disabled = false;
            scheduleNextPoll();
          }
        } finally {
          retryBtn.disabled = false;
          retryBtn.textContent = origLabel || "Retry";
        }
      });
    }

    // Global Workspace Repair / Backup Restore button (shown only on config errors)
    const repairBtn = $("btn-repair-workspace");
    if (repairBtn) {
      repairBtn.addEventListener("click", async () => {
        repairBtn.disabled = true;
        try {
          const { ok, data } = await api("POST", "/api/workspace/repair", {});
          if (!ok) {
            toast((data && data.error) || "Workspace repair failed.", "err");
          } else {
            const fixedN = (data && Array.isArray(data.fixed) ? data.fixed.length : 0);
            const cleanN = (data && Array.isArray(data.cleaned) ? data.cleaned.length : 0);
            const manN = (data && Array.isArray(data.manual_review) ? data.manual_review.length : 0);
            if (fixedN || cleanN) {
              toast(`Repaired workspace (${fixedN} fixed, ${cleanN} cleaned${manN ? `, ${manN} need review` : ""}).`, "ok");
            } else if (manN) {
              toast(`${manN} item(s) need manual review: ${data.manual_review[0]}`, "warn");
            } else {
              toast("Workspace checked — no broken artifacts found.", "info");
            }
            broadcastSync("config_saved");
          }
          await refreshOverview({ silent: true, force: true });
          await loadWizardData();
          if (state.activeTab === "settings") await loadSettings();
        } catch (err) {
          if (!err.handled) toast(`Repair failed: ${err.message}`, "err");
        } finally {
          repairBtn.disabled = false;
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
          await refreshOverview({ silent: true, force: true });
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
        if (refreshBtn.disabled) return;
        if (state.sessionExpired) {
          toast(SESSION_EXPIRED_MSG, "warn");
          return;
        }
        refreshBtn.disabled = true;
        const origLabel = refreshBtn.textContent;
        refreshBtn.textContent = "Refreshing...";
        try {
          state.pollFailureCount = 0;
          const ok = await refreshOverview({
            manual: true,
            refreshProfile: true,
          });
          if (ok && quitBtn) {
            quitBtn.disabled = false;
          }
          if (ok && !state.sessionExpired && !state.serverStopped) {
            scheduleNextPoll();
          }
          if (!ok && state.serverStopped) return;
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
            await loadSettings(true, { discardDirty: true });
          } else if (state.activeTab === "armada") {
            await refreshArmadaTab();
          }
        } finally {
          refreshBtn.disabled = false;
          refreshBtn.textContent = origLabel || "Refresh";
        }
      });
    }

    const gotoWizBtn = $("btn-goto-wizard");
    if (gotoWizBtn) gotoWizBtn.addEventListener("click", () => switchTab("wizard"));
    const promptsWizBtn = $("btn-prompts-goto-wizard");
    if (promptsWizBtn) promptsWizBtn.addEventListener("click", () => switchTab("wizard"));
    const promptsRegenBtn = $("btn-prompts-regenerate");
    if (promptsRegenBtn) {
      promptsRegenBtn.addEventListener("click", () => loadPrompts(true));
    }
    const settingsWizBtn = $("btn-settings-goto-wizard");
    if (settingsWizBtn) settingsWizBtn.addEventListener("click", () => switchTab("wizard"));
    const ovSwitchWsBtn = $("btn-ov-switch-ws");
    if (ovSwitchWsBtn) {
      ovSwitchWsBtn.addEventListener("click", () => {
        const swBtn = $("btn-switch-workspace");
        if (swBtn) swBtn.click();
      });
    }

    const decW = $("btn-wiz-workers-dec");
    const incW = $("btn-wiz-workers-inc");
    const adjustWorkers = (delta) => {
      const el = $("wiz-workers");
      if (!el) return;
      const cur = Number(el.value || 4);
      const next = Math.max(1, Math.min(64, (Number.isFinite(cur) ? cur : 4) + delta));
      el.value = String(next);
      state.wizardTouched.add("workers");
      updateWizardLeaseNote();
      syncWizardProgressUi();
      if (state.wizardStep === 4) renderWizardSummary();
    };
    if (decW) decW.addEventListener("click", () => adjustWorkers(-1));
    if (incW) incW.addEventListener("click", () => adjustWorkers(1));

    const ovPromptsBtn = $("btn-ov-prompts");
    if (ovPromptsBtn) ovPromptsBtn.addEventListener("click", () => switchTab("prompts"));

    const editPoolsBtn = $("btn-ov-edit-pools");
    if (editPoolsBtn) editPoolsBtn.addEventListener("click", () => openFleetModal());
    const cfgPoolsBtn = $("btn-ov-configure-pools");
    if (cfgPoolsBtn) cfgPoolsBtn.addEventListener("click", () => openFleetModal());

    // Manage Solvers & AI Apps modal
    const fmSettingsBtn = $("btn-fleet-modal-settings");
    if (fmSettingsBtn) {
      fmSettingsBtn.addEventListener("click", () => {
        closeModal("modal-fleet");
        switchTab("settings");
      });
    }
    const fmOpenPromptsBtn = $("btn-fleet-modal-open-prompts");
    if (fmOpenPromptsBtn) {
      fmOpenPromptsBtn.addEventListener("click", () => {
        closeModal("modal-fleet");
        switchTab("prompts");
      });
    }
    const fmSaveBtn = $("btn-fleet-modal-save");
    if (fmSaveBtn) fmSaveBtn.addEventListener("click", () => saveFleetModal());
    const fmChips = $("fleet-modal-add-chips");
    if (fmChips) {
      fmChips.addEventListener("click", (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-fm-add-harness]") : null;
        if (!btn) return;
        addFleetModalPool(btn.getAttribute("data-fm-add-harness") || "");
      });
    }
    const fmImpact = $("fleet-modal-impact");
    if (fmImpact) {
      fmImpact.addEventListener("click", (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-fm-split-replace]") : null;
        if (!btn) return;
        const idx = Number(btn.getAttribute("data-fm-split-replace"));
        const addedIdx = splitReplacedPool(state.fleetModalPools, idx);
        if (addedIdx >= 0) renderFleetModal({ focusPoolIdx: addedIdx });
      });
    }
    const setPoolsImpact = $("set-pools-impact");
    if (setPoolsImpact) {
      setPoolsImpact.addEventListener("click", (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-set-split-replace]") : null;
        if (!btn) return;
        const idx = Number(btn.getAttribute("data-set-split-replace"));
        const addedIdx = splitReplacedPool(state.settingsPools, idx);
        if (addedIdx >= 0) {
          renderSettingsPools({ focusPoolIdx: addedIdx });
          state.settingsEditSeq += 1;
          setSettingsDirty(true);
        }
      });
    }
    const fmList = $("fleet-modal-list");
    if (fmList) {
      const updateFmField = (ev) => {
        const el = ev.target;
        if (!(el instanceof Element) || !el.hasAttribute("data-fm-key")) return;
        const idx = Number(el.getAttribute("data-fm-idx"));
        const key = el.getAttribute("data-fm-key");
        if (!Number.isInteger(idx) || !state.fleetModalPools[idx] || !key) return;
        const raw = String(el.value ?? "").trim();
        const curPool = state.fleetModalPools[idx];
        const prevHarness = curPool.harness;
        if (key === "workers") {
          curPool.workers = raw === "" ? "" : Number(raw);
          const bounds = getPoolBounds("workers", 1, 64);
          const row = el.closest(".fleet-group-card");
          const decBtn = row && row.querySelector('[data-fm-step="-1"]');
          const incBtn = row && row.querySelector('[data-fm-step="1"]');
          const wn = Number(curPool.workers);
          if (decBtn) decBtn.disabled = Number.isFinite(wn) && wn <= bounds.min;
          if (incBtn) incBtn.disabled = Number.isFinite(wn) && wn >= bounds.max;
          syncFleetModalMeta();
        } else if (key === "model-select") {
          const row = el.closest(".fleet-group-card");
          const modelInp = $(`fm-pool-${idx}-model`);
          const effSel = row && row.querySelector('select[data-fm-key="effort"]');
          const effNote = row && row.querySelector(`[data-fm-effort-note="${idx}"]`);
          if (raw === "__custom__") {
            if (modelInp) {
              modelInp.classList.remove("hidden");
              modelInp.focus();
            }
          } else {
            curPool.model = raw || "default";
            if (modelInp) {
              modelInp.value = curPool.model === "default" ? "" : curPool.model;
              modelInp.classList.add("hidden");
            }
            if (effSel) {
              const effRendered = buildEffortOptionsHtml(curPool.harness, curPool.model, curPool.effort);
              if (effRendered.disabled) {
                curPool.effort = "default";
                effSel.innerHTML = effRendered.html;
                effSel.value = "default";
              } else {
                const keep = effRendered.efforts.includes(String(curPool.effort || "").toLowerCase());
                if (!keep) curPool.effort = "default";
                effSel.innerHTML = buildEffortOptionsHtml(curPool.harness, curPool.model, curPool.effort).html;
                effSel.value = curPool.effort;
              }
              effSel.disabled = effRendered.disabled;
              if (effNote) {
                effNote.textContent = effRendered.disabled
                  ? (effRendered.reason === "model" ? "Not supported by this model" : `Not used by ${harnessLabel(curPool.harness)}`)
                  : "";
              }
            }
          }
        } else if (key === "model") {
          curPool.model = raw === "" ? "default" : raw;
        } else if (key === "harness") {
          const nextH = raw.toLowerCase();
          curPool.harness = nextH;
          if (isAutoPoolName(curPool.name, prevHarness)) {
            const others = state.fleetModalPools.filter((_p, j) => j !== idx);
            curPool.name = makeSmartPoolName(nextH, others);
          }
          if (EFFORT_UNSUPPORTED_HARNESSES.has(nextH)) {
            curPool.effort = "default";
          }
          renderFleetModal();
          const hSelFocus = $(`fm-pool-${idx}-harness`);
          if (hSelFocus) hSelFocus.focus();
        } else {
          curPool[key] = raw;
        }
        syncFleetModalMeta();
        toggleHidden("fleet-modal-handoff", true);
      };
      fmList.addEventListener("input", updateFmField);
      fmList.addEventListener("change", updateFmField);
      fmList.addEventListener("click", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const rmBtn = t.closest("[data-fm-remove]");
        if (rmBtn) {
          const idx = Number(rmBtn.getAttribute("data-fm-remove"));
          if (state.fleetModalPools.length > 1 && Number.isInteger(idx) && idx >= 0 && idx < state.fleetModalPools.length) {
            state.fleetModalPools.splice(idx, 1);
            state.fleetModalErrors = {};
            toggleHidden("fleet-modal-error", true);
            toggleHidden("fleet-modal-handoff", true);
            renderFleetModal({ removedIdx: idx });
          }
          return;
        }
        const stepBtn = t.closest("[data-fm-step]");
        if (stepBtn) {
          const idx = Number(stepBtn.getAttribute("data-fm-idx"));
          const delta = Number(stepBtn.getAttribute("data-fm-step"));
          if (!Number.isInteger(idx) || !state.fleetModalPools[idx] || !Number.isFinite(delta)) return;
          const bounds = getPoolBounds("workers", 1, 64);
          const cur = Number(state.fleetModalPools[idx].workers);
          const next = Math.max(bounds.min, Math.min(bounds.max, (Number.isFinite(cur) ? cur : 1) + delta));
          state.fleetModalPools[idx].workers = next;
          const inp = $(`fm-pool-${idx}-workers`);
          if (inp) inp.value = String(next);
          const row = stepBtn.closest(".fleet-group-card");
          const decBtn = row && row.querySelector('[data-fm-step="-1"]');
          const incBtn = row && row.querySelector('[data-fm-step="1"]');
          if (decBtn) decBtn.disabled = next <= bounds.min;
          if (incBtn) incBtn.disabled = next >= bounds.max;
          syncFleetModalMeta();
          toggleHidden("fleet-modal-handoff", true);
        }
      });
    }

    document.addEventListener("change", (ev) => {
      const el = ev.target;
      if (!(el instanceof Element)) return;
      if (el.matches(".js-pool-quick-model")) {
        const pName = String(el.getAttribute("data-pool") || "").trim().toLowerCase();
        const val = String(el.value || "default").trim() || "default";
        if (val === "__custom__") {
          const prev = String(el.getAttribute("data-prev") || "default");
          el.value = prev;
          openFleetModal();
          return;
        }
        quickConfigurePool(pName, { model: val });
        return;
      }
      if (el.matches(".js-pool-quick-effort")) {
        const pName = String(el.getAttribute("data-pool") || "").trim().toLowerCase();
        const val = String(el.value || "default").trim().toLowerCase() || "default";
        quickConfigurePool(pName, { effort: val });
        return;
      }
      if (el.matches(".js-overseer-quick-model")) {
        const hKey = String(el.getAttribute("data-overseer-harness") || "").trim().toLowerCase();
        const val = String(el.value || "default").trim() || "default";
        quickConfigureOverseer(hKey, { model: val });
        return;
      }
      if (el.matches(".js-overseer-quick-effort")) {
        const hKey = String(el.getAttribute("data-overseer-harness") || "").trim().toLowerCase();
        const val = String(el.value || "default").trim().toLowerCase() || "default";
        quickConfigureOverseer(hKey, { effort: val });
        return;
      }
      if (el.matches("[data-model-effort-harness][data-effort-target]")) {
        const hKey = String(el.getAttribute("data-model-effort-harness") || "").trim().toLowerCase();
        const effId = String(el.getAttribute("data-effort-target") || "").trim();
        const effEl = effId ? $(effId) : null;
        if (hKey && effEl) {
          syncHarnessModelEffortPair(el, effEl, hKey, el.value || "default", effEl.value || "default", {
            effortOnly: true,
            clampUnsupported: true,
          });
        }
        return;
      }
    });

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
          const speedPayload = { aggressiveness: speed };
          const knownVer = String(
            (state.overview && state.overview.config_version) ||
              (state.settings && state.settings.config_version) ||
              ""
          ).trim();
          if (knownVer) {
            speedPayload.expected_config_version = knownVer;
          }
          const { ok, data } = await api("POST", "/api/fleet/speed", speedPayload);
          if (!ok || !data || !data.ok) {
            const errTxt =
              (data && data.error) ||
              (data && data.errors && Object.values(data.errors).join("; ")) ||
              "Speed switch failed.";
            toast(errTxt, "err");
          } else {
            state.prompts = null;
            if (state.overview && data.config_version !== undefined) {
              state.overview.config_version = data.config_version;
            }
            if (!state.settingsDirty) {
              if (state.settings && state.settings.config) {
                state.settings.config.aggressiveness = speed;
              }
              if (state.settings && data.config_version !== undefined) {
                state.settings.config_version = data.config_version;
              }
              if (state.settings) setVal("set-agg", speed);
            } else {
              showSettingsConflictBanner(
                "Speed mode was changed in the top bar. Your unsaved Settings edits were kept — reload from disk before saving."
              );
            }
            broadcastSync("speed_changed", { aggressiveness: speed });
            const impact = (data && data.reload_impact) || {};
            if (impact.needs_daemon_restart) {
              try {
                const { ok: rOk, data: rData } = await api("POST", "/api/daemons/restart", { only: "all" });
                if (!rOk || !rData || !rData.ok) {
                  toast(
                    formatDaemonFailure(`Switched speed mode to '${speed}', but restart failed`, rData),
                    "warn"
                  );
                } else {
                  toast(`Switched speed mode to '${speed}' and restarted services.`, "ok");
                }
              } catch (rErr) {
                toast(`Switched speed mode to '${speed}', but restart failed: ${rErr.message}`, "warn");
              }
            } else {
              toast(`Switched speed mode to '${speed}' (hot-reloaded live).`, "ok");
            }
            await refreshOverview({ silent: true, force: true });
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

    // Daemons & Fleet Start / Stop (single unified topbar lifecycle control)
    const daemonsBtn = $("btn-daemons-toggle");
    const stopAllBtn = $("btn-fleet-stop-all");
    if (stopAllBtn) {
      stopAllBtn.addEventListener("click", async () => {
        stopAllBtn.disabled = true;
        if (daemonsBtn) daemonsBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          await stopEntireFleet();
          await refreshOverview({ silent: true, force: true });
          if (state.activeTab === "prompts" && state.prompts) renderPromptsRuntimeState();
          if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
        } catch (err) {
          if (!err.handled) toast(`Failed to stop fleet: ${err.message}`, "err");
          await refreshOverview({ silent: true, force: true });
        } finally {
          syncDaemonToggleDisabled();
        }
      });
    }

    if (daemonsBtn) {
      daemonsBtn.addEventListener("click", async () => {
        const anyRunning = getAnyDaemonRunning(state.overview);
        const hasAutoPools = getAutoLaunchPoolsFromOverview(state.overview).length > 0;
        const action =
          daemonsBtn.dataset.action ||
          (hasAutoPools
            ? "start_fleet"
            : anyRunning
              ? "stop_services"
              : "start_services");
        const isStopAction = action === "stop_fleet" || action === "stop_services";
        daemonsBtn.disabled = true;
        if (stopAllBtn) stopAllBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          if (action === "stop_fleet") {
            await stopEntireFleet();
          } else if (action === "stop_services") {
            const { ok, data } = await api("POST", "/api/daemons/down", { only: "all" });
            const ext = extractExternalRunningDaemons(data);
            if (!ok || !data || !data.ok || ext.length > 0) {
              const kind = ext.length > 0 && ok && !hasHardDaemonFailure(data) ? "warn" : "err";
              toast(formatDaemonFailure("Failed to stop one or more services", data), kind);
            } else {
              toast("Stopped background services.", "ok");
            }
          } else if (action === "start_services") {
            const { ok, data } = await api("POST", "/api/daemons/up", { only: "all" });
            if (!ok || !data || !data.ok) {
              toast(formatDaemonFailure("One or more services failed to start", data), "err");
            } else {
              toast("Started background services.", "ok");
            }
          } else {
            if (hasAutoPools) {
              const unp = await ensureFleetUnpausedForStart();
              if (!unp.ok) {
                toast(`Could not start fleet: ${unp.error}`, "err");
                return;
              }
            }
            const { ok, data } = await api("POST", "/api/daemons/up", { only: "all" });
            const daemonWarn =
              !ok || !data || !data.ok
                ? formatDaemonFailure("One or more services failed to start", data)
                : "";
            if (!ok && !data) {
              toast(daemonWarn || "One or more services failed to start.", "err");
            } else if (hasAutoPools) {
              const pRes = await startAllAutoLaunchPools();
                let startedOverseers = 0;
                let ovErrMsg = "";
                try {
                  const { ok: ovOk, data: ovData } = await api("POST", "/api/overseers/start", { harness: "" });
                  if (ovOk && ovData && ovData.ok !== false) {
                    if (Array.isArray(ovData.overseers)) {
                      startedOverseers = ovData.overseers.filter((o) => o && o.status === "started").length;
                    }
                    ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
                  } else {
                    ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
                  }
                } catch (ovStartErr) {
                  ovErrMsg =
                    (ovStartErr.data &&
                      formatOverseerFailures(ovStartErr.data, "CLI overseer launch failed")) ||
                    `CLI overseer launch failed: ${ovStartErr.message}`;
                }
                if (daemonWarn || pRes.failedErrors.length || ovErrMsg) {
                  const warnParts = [];
                  if (daemonWarn) warnParts.push(daemonWarn);
                  if (pRes.failedErrors.length) warnParts.push(`solver launch failed: ${pRes.failedErrors.join("; ")}`);
                  if (ovErrMsg) warnParts.push(ovErrMsg);
                  toast(`Started fleet with warnings: ${warnParts.join("; ")}`, "err");
                } else {
                  const parts = ["background services"];
                  if (pRes.started > 0) parts.push(`${pRes.started} solver${pRes.started === 1 ? "" : "s"}`);
                  if (startedOverseers > 0) parts.push(`${startedOverseers} overseer${startedOverseers === 1 ? "" : "s"}`);
                  if (pRes.skippedCooling > 0) {
                    toast(`Started ${parts.join(" + ")} (CLI pool is cooling down).`, "warn");
                  } else {
                    toast(`Started fleet: ${parts.join(" + ")}.`, "ok");
                  }
                }
            } else if (daemonWarn) {
              toast(daemonWarn, "err");
            } else {
              toast("Started background services.", "ok");
            }
          }
          await refreshOverview({ silent: true, force: true });
          if (state.activeTab === "prompts" && state.prompts) renderPromptsRuntimeState();
          if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data
                ? formatDaemonFailure(
                    isStopAction ? "Failed to stop fleet" : "Fleet start failed",
                    err.data
                  )
                : err.message,
              "err"
            );
          }
          await refreshOverview({ silent: true, force: true });
        } finally {
          syncDaemonToggleDisabled();
        }
      });
    }

    // Pause / Resume (normal Resume never clears PROJECT_PAUSED.flag)
    const doPauseToggle = async () => {
      const pauseBtn = $("btn-pause-toggle");
      if (!pauseBtn || pauseBtn.disabled) return;
      pauseBtn.disabled = true;
      state.overviewReqSeq += 1;
      const { isPaused } = resolvePauseState(state.overview);
      try {
        if (isPaused) {
          const { ok, data } = await api("POST", "/api/fleet/resume", {
            project_wide: false,
          });
          if (!ok || !data || !data.ok) {
            toast((data && data.error) || "Could not resume fleet.", "err");
          } else if (data.project_paused_remaining) {
            toast(
              "PROJECT_PAUSED.flag is still active — use 'Clear Project-Wide Pause' in the pause banner to clear it.",
              "warn"
            );
          } else {
            const hasAutoPools = getAutoLaunchPoolsFromOverview(state.overview).length > 0;
            const servicesUp = getAnyDaemonRunning(state.overview);
            const isInit = Boolean(state.overview && state.overview.initialized);
            let startedServices = false;
            if (!servicesUp && isInit) {
              try {
                const { ok: uOk, data: uData } = await api("POST", "/api/daemons/up", { only: "all" });
                if (!uOk || !uData || !uData.ok) {
                  toast(formatDaemonFailure("Fleet resumed, but background services failed to start", uData), "warn");
                } else {
                  startedServices = true;
                }
              } catch (uErr) {
                toast(`Fleet resumed, but background services failed to start: ${uErr.message}`, "warn");
              }
            }
            if (hasAutoPools && (servicesUp || startedServices)) {
              const pRes = await startAllAutoLaunchPools();
              let ovErrMsg = "";
              try {
                const { ok: ovOk, data: ovData } = await api("POST", "/api/overseers/start", { harness: "" });
                if (!ovOk || !ovData || ovData.ok === false) {
                  ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
                } else {
                  ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
                }
              } catch (ovStartErr) {
                ovErrMsg =
                  (ovStartErr.data &&
                    formatOverseerFailures(ovStartErr.data, "CLI overseer launch failed")) ||
                  `CLI overseer launch failed: ${ovStartErr.message}`;
              }
              if (pRes.failedErrors.length || ovErrMsg) {
                const warnParts = [];
                if (pRes.failedErrors.length) warnParts.push(`solver launch failed: ${pRes.failedErrors.join("; ")}`);
                if (ovErrMsg) warnParts.push(ovErrMsg);
                toast(`Fleet resumed, but ${warnParts.join("; ")}`, "err");
              } else if (pRes.started > 0 && startedServices) {
                toast(
                  `Fleet resumed — started background services and launched ${pRes.started} solver${pRes.started === 1 ? "" : "s"}.`,
                  "ok"
                );
              } else if (pRes.started > 0) {
                toast(
                  `Fleet resumed — launched ${pRes.started} solver${pRes.started === 1 ? "" : "s"}.`,
                  "ok"
                );
              } else if (startedServices) {
                toast("Fleet resumed — started background services.", "ok");
              } else {
                toast("Fleet resumed — workers may claim new targets.", "ok");
              }
            } else if (startedServices) {
              toast("Fleet resumed — started background services.", "ok");
            } else {
              toast("Fleet resumed — workers may claim new targets.", "ok");
            }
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
        await refreshOverview({ silent: true, force: true });
        if (state.activeTab === "prompts" && state.prompts) renderPromptsRuntimeState();
        if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      } finally {
        const curPause = resolvePauseState(state.overview).isPaused;
        const hasCfg = Boolean(state.overview && state.overview.has_config);
        if (pauseBtn) pauseBtn.disabled = !hasCfg && !curPause;
      }
    };
    const pauseToggleBtn = $("btn-pause-toggle");
    if (pauseToggleBtn) pauseToggleBtn.addEventListener("click", doPauseToggle);

    const clearProjectPauseBtn = $("btn-banner-clear-project-pause");
    if (clearProjectPauseBtn) {
      clearProjectPauseBtn.addEventListener("click", async () => {
        if (clearProjectPauseBtn.disabled) return;
        const confirmed = window.confirm(
          "PROJECT_PAUSED.flag pauses the fleet project-wide. Clear PROJECT_PAUSED.flag and allow work to resume?"
        );
        if (!confirmed) return;
        clearProjectPauseBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const { ok, data } = await api("POST", "/api/fleet/resume", {
            project_wide: true,
          });
          if (!ok || !data || !data.ok) {
            toast((data && data.error) || "Could not clear project-wide pause.", "err");
          } else {
            toast("Cleared PROJECT_PAUSED.flag — fleet may resume claiming targets.", "ok");
            broadcastSync("config_saved");
          }
          await refreshOverview({ silent: true, force: true });
          if (state.activeTab === "prompts" && state.prompts) renderPromptsRuntimeState();
          if (state.activeTab === "wizard" && state.wizardStep === 5) await loadWizardStep5();
        } catch (err) {
          if (!err.handled) toast(`Clear project pause failed: ${err.message}`, "err");
        } finally {
          clearProjectPauseBtn.disabled = false;
        }
      });
    }

    const clearCooldownBannerBtn = $("btn-banner-clear-cooldown");
    if (clearCooldownBannerBtn) {
      clearCooldownBannerBtn.addEventListener("click", () => {
        clearCooldownAndResume({
          worker: clearCooldownBannerBtn.getAttribute("data-worker") || "",
          btn: clearCooldownBannerBtn,
        });
      });
    }

    const copyOvQuick = $("btn-copy-overseer-quick");
    if (copyOvQuick) {
      copyOvQuick.addEventListener("click", () => copyPromptByKey("overseer"));
    }

    // Global keyboard handler for modal Escape & focus trapping
    document.addEventListener("keydown", (ev) => {
      if (!state.activeModalId) return;
      if (ev.key === "Escape") {
        if (isHelpPopoverOpenFn()) {
          ev.preventDefault();
          hideHelpPopover();
          return;
        }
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

    // Delegated clicks for dynamic elements & modal backdrops (require pointerdown to start on backdrop)
    let backdropPointerDownId = "";
    document.addEventListener("pointerdown", (ev) => {
      const target = ev.target;
      if (target instanceof Element && target.classList.contains("modal-backdrop") && target.id) {
        backdropPointerDownId = target.id;
      } else {
        backdropPointerDownId = "";
      }
    });
    document.addEventListener("click", async (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;

      if (target.classList.contains("modal-backdrop") && target.id) {
        if (backdropPointerDownId === target.id) {
          closeModal(target.id);
        }
        backdropPointerDownId = "";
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
            toast(`Started ${serviceDisplayMeta(dname, kind).label}.`, "ok");
          } else {
            toast(formatDaemonFailure(`Failed to start ${dname}`, data), "err");
          }
          await refreshOverview({ silent: true, force: true });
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
          await refreshOverview({ silent: true, force: true });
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

      const toggleSolverGrpBtn = target.closest(".js-toggle-solver-group");
      if (toggleSolverGrpBtn) {
        toggleSolverHarnessGroup(toggleSolverGrpBtn.getAttribute("data-solver-group") || "");
        return;
      }

      const clearCdBtn = target.closest(".js-clear-cooldown");
      if (clearCdBtn) {
        clearCooldownAndResume({
          worker: clearCdBtn.getAttribute("data-worker") || "",
          pool: clearCdBtn.getAttribute("data-pool") || "",
          btn: clearCdBtn,
        });
        return;
      }

      const clearHarnessCdBtn = target.closest(".js-clear-harness-cooldown");
      if (clearHarnessCdBtn) {
        const poolsList = String(clearHarnessCdBtn.getAttribute("data-pools") || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (!poolsList.length) return;
        clearHarnessCdBtn.disabled = true;
        try {
          let totalCleared = 0;
          let totalRestarted = 0;
          const failPools = [];
          for (const poolName of poolsList) {
            const res = await clearCooldownAndResume({
              pool: poolName,
              manageBtn: false,
              skipRefresh: true,
              silentToast: true,
            });
            totalCleared += res.cleared;
            totalRestarted += res.restarted;
            if (!res.ok) failPools.push(`${poolName}: ${res.error}`);
          }
          if (failPools.length > 0) {
            toast(`Cleared ${totalCleared} cooldown(s) with error(s): ${failPools.join("; ")}`, "warn");
          } else if (totalCleared > 0 || totalRestarted > 0) {
            toast(`Cleared cooldown across ${poolsList.length} pool(s) (${totalRestarted} restarted).`, totalRestarted > 0 ? "ok" : "info");
            broadcastSync("config_saved");
          } else {
            toast("No active cooldowns found for these pools.", "info");
          }
          await refreshOverview({ silent: true, force: true });
        } finally {
          clearHarnessCdBtn.disabled = false;
        }
        return;
      }

      const armadaDrainBtn = target.closest(".js-armada-drain");
      if (armadaDrainBtn) {
        const nid = armadaDrainBtn.getAttribute("data-node-id") || "";
        const nextDraining = armadaDrainBtn.getAttribute("data-draining") === "1";
        setArmadaNodeDrain(nid, nextDraining, armadaDrainBtn);
        return;
      }

      const armadaRevokeBtn = target.closest(".js-armada-revoke");
      if (armadaRevokeBtn) {
        const nid = armadaRevokeBtn.getAttribute("data-node-id") || "";
        revokeArmadaNode(nid, armadaRevokeBtn);
        return;
      }

      const inboxBtn = target.closest(".js-open-inbox");
      if (inboxBtn) {
        openInboxModal(inboxBtn.getAttribute("data-worker"));
        return;
      }

      const logBtn = target.closest(".js-open-log");
      if (logBtn) {
        openLogModal(logBtn.getAttribute("data-daemon"), {
          mode: logBtn.getAttribute("data-log-mode") || "",
        });
        return;
      }

      const jumpPromptBtn = target.closest(".js-jump-worker-prompt");
      if (jumpPromptBtn) {
        jumpToWorkerPrompt(jumpPromptBtn.getAttribute("data-worker"));
        return;
      }

      const ovPromptBtn = target.closest(".js-open-overseer-prompt");
      if (ovPromptBtn) {
        jumpToOverseerPrompt(ovPromptBtn.getAttribute("data-harness") || "");
        return;
      }

      const ovSettingsBtn = target.closest(".js-open-overseer-settings");
      if (ovSettingsBtn) {
        switchTab("settings");
        const det = $("set-details-overseer");
        if (det) {
          det.open = true;
          let parentDet = det.parentElement ? det.parentElement.closest("details") : null;
          while (parentDet) {
            parentDet.open = true;
            parentDet = parentDet.parentElement ? parentDet.parentElement.closest("details") : null;
          }
          if (typeof det.scrollIntoView === "function") {
            det.scrollIntoView({ behavior: "smooth", block: "center" });
          }
        }
        return;
      }

      const csBtn = target.closest(".js-copy-solver");
      if (csBtn) {
        const wid = String(csBtn.getAttribute("data-worker") || "");
        const wsEpoch = state.workspaceEpoch;
        copyPromptByKey(wid).then((ok) => {
          if (wsEpoch !== state.workspaceEpoch) return;
          if (ok && wid) {
            state.wizardCopiedSolvers.add(wid);
            if (state.wizardStep === 5) {
              renderWizardStep5State();
              syncWizardProgressUi();
            }
          }
        });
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
          const isSel = c === pCard;
          c.classList.toggle("selected", isSel);
          c.setAttribute("aria-checked", isSel ? "true" : "false");
        });
        setVal("wiz-workers", pCard.getAttribute("data-recw") || "4");
        setVal("wiz-submitters", pCard.getAttribute("data-recs") || "1");
        updateWizardLeaseNote();
        syncWizardProgressUi();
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
          } else if (state.activeTab === "wizard") {
            switchTab("overview");
          } else if (state.activeTab === "settings") {
            await loadSettings(true);
          } else if (state.activeTab === "prompts") {
            await loadPrompts(false);
          }
          await checkActiveProvisionJob();
        } catch (err) {
          if (!err.handled) toast(err.message, "err");
        }
      });
    }

    const logRefreshBtn = $("btn-log-refresh");
    if (logRefreshBtn) logRefreshBtn.addEventListener("click", refreshLogModal);

    const logModesEl = $("modal-log-modes");
    if (logModesEl) {
      logModesEl.addEventListener("click", (ev) => {
        const btn = ev.target && ev.target.closest ? ev.target.closest("[data-log-mode]") : null;
        if (!btn) return;
        const nextMode = String(btn.getAttribute("data-log-mode") || "");
        if (!nextMode || (nextMode === "session" && !state.currentLogFeedId)) return;
        if (nextMode === state.currentLogMode) return;
        state.currentLogMode = nextMode;
        syncLogModalModeUi();
        refreshLogModal();
      });
    }

    const logStructEl = $("modal-log-structured");
    if (logStructEl) {
      logStructEl.addEventListener(
        "toggle",
        (ev) => {
          const det = ev.target;
          if (!det || det.tagName !== "DETAILS") return;
          const txToolKey = det.getAttribute("data-tx-tool-key");
          if (!txToolKey) return;
          if (det.open) state.openTxToolKeys.add(txToolKey);
          else state.openTxToolKeys.delete(txToolKey);
        },
        true
      );
    }

    // Deliver Cargo 5-step modal bindings
    const hStepper = $("cargo-stepper");
    if (hStepper) {
      hStepper.addEventListener("click", (ev) => {
        const btn = ev.target && ev.target.closest ? ev.target.closest("[data-cargo-step]") : null;
        if (!btn || btn.disabled) return;
        const targetStep = Number(btn.getAttribute("data-cargo-step") || 0);
        if (targetStep === 3) {
          runCargoPrepare();
        } else if (targetStep >= 1 && targetStep <= 5) {
          setCargoStep(targetStep);
        }
      });
    }
    const hRescan = $("btn-cargo-rescan");
    if (hRescan) hRescan.addEventListener("click", runCargoScan);
    const hToLit = $("btn-cargo-to-litigate");
    if (hToLit) hToLit.addEventListener("click", () => setCargoStep(2));
    const hBack1 = $("btn-cargo-back-1");
    if (hBack1) hBack1.addEventListener("click", () => setCargoStep(1));
    const hSelAll = $("btn-cargo-select-all");
    if (hSelAll) {
      hSelAll.addEventListener("click", () => {
        state.cargo.items.forEach((it) => { it.selected = true; });
        state.cargo.prepared = null;
        state.cargo.uploadResult = null;
        renderCargoModal();
      });
    }
    const hSelNone = $("btn-cargo-select-none");
    if (hSelNone) {
      hSelNone.addEventListener("click", () => {
        state.cargo.items.forEach((it) => { it.selected = false; });
        state.cargo.prepared = null;
        state.cargo.uploadResult = null;
        renderCargoModal();
      });
    }
    const hAddCustom = $("btn-cargo-add-custom");
    if (hAddCustom) hAddCustom.addEventListener("click", addCustomCargoItem);
    const hTitleIn = $("cargo-title-input");
    if (hTitleIn) {
      hTitleIn.addEventListener("input", () => {
        state.cargo.title = String(hTitleIn.value || "");
        state.cargo.prepared = null;
        state.cargo.uploadResult = null;
        syncCargoGatingUi();
      });
    }
    const hNotesIn = $("cargo-notes-input");
    if (hNotesIn) {
      hNotesIn.addEventListener("input", () => {
        state.cargo.notes = String(hNotesIn.value || "");
        state.cargo.prepared = null;
        state.cargo.uploadResult = null;
        syncCargoGatingUi();
      });
    }
    const hItemsList = $("cargo-items-list");
    if (hItemsList) {
      hItemsList.addEventListener("change", (ev) => {
        const el = ev.target;
        if (!el || !el.classList || !el.classList.contains("js-cargo-check")) return;
        const idx = Number(el.getAttribute("data-cargo-idx"));
        if (Number.isInteger(idx) && state.cargo.items[idx]) {
          state.cargo.items[idx].selected = Boolean(el.checked);
          state.cargo.prepared = null;
          state.cargo.uploadResult = null;
          renderCargoModal();
        }
      });
      hItemsList.addEventListener("input", (ev) => {
        const el = ev.target;
        if (!el || !el.classList) return;
        const idx = Number(el.getAttribute("data-cargo-idx"));
        if (!Number.isInteger(idx) || !state.cargo.items[idx]) return;
        if (el.classList.contains("js-cargo-title")) {
          state.cargo.items[idx].title = String(el.value || "");
          state.cargo.prepared = null;
          state.cargo.uploadResult = null;
          syncCargoGatingUi();
        } else if (el.classList.contains("js-cargo-content")) {
          state.cargo.items[idx].content = String(el.value || "");
          state.cargo.prepared = null;
          state.cargo.uploadResult = null;
          syncCargoGatingUi();
        }
      });
    }
    const hToSan = $("btn-cargo-to-sanitize");
    if (hToSan) hToSan.addEventListener("click", runCargoPrepare);
    const hBack2 = $("btn-cargo-back-2");
    if (hBack2) hBack2.addEventListener("click", () => setCargoStep(2));
    const hRerunSan = $("btn-cargo-rerun-sanitize");
    if (hRerunSan) hRerunSan.addEventListener("click", runCargoPrepare);
    const hToRev = $("btn-cargo-to-review");
    if (hToRev) hToRev.addEventListener("click", () => setCargoStep(4));
    const hRevModes = $("cargo-review-modes");
    if (hRevModes) {
      hRevModes.addEventListener("click", (ev) => {
        const btn = ev.target && ev.target.closest ? ev.target.closest("[data-cargo-mode]") : null;
        if (!btn) return;
        state.cargo.reviewMode = btn.getAttribute("data-cargo-mode") === "json" ? "json" : "issue";
        renderCargoModal();
      });
    }
    const hCopyPrev = $("btn-cargo-copy-preview");
    if (hCopyPrev) {
      hCopyPrev.addEventListener("click", () => {
        const prep = state.cargo.prepared;
        if (!prep) return;
        const txt = state.cargo.reviewMode === "json"
          ? JSON.stringify(prep.bundle_json || {}, null, 2)
          : String(prep.issue_markdown || "");
        copyText(txt, state.cargo.reviewMode === "json" ? "JSON bundle" : "issue preview");
      });
    }
    const hBack3 = $("btn-cargo-back-3");
    if (hBack3) hBack3.addEventListener("click", () => setCargoStep(3));
    const hToUp = $("btn-cargo-to-upload");
    if (hToUp) hToUp.addEventListener("click", () => setCargoStep(5));
    const hBack4 = $("btn-cargo-back-4");
    if (hBack4) {
      hBack4.addEventListener("click", () => {
        const prepPassed = Boolean(
          state.cargo.prepared && state.cargo.prepared.security_scan && state.cargo.prepared.security_scan.passed
        );
        setCargoStep(prepPassed ? 4 : 3);
      });
    }
    const hUploadGh = $("btn-cargo-upload-gh");
    if (hUploadGh) hUploadGh.addEventListener("click", runCargoUpload);
    const hOpenUrl = $("btn-cargo-open-url");
    if (hOpenUrl) hOpenUrl.addEventListener("click", openCargoManualUrl);
    const hCopyBundle = $("btn-cargo-copy-bundle");
    if (hCopyBundle) {
      hCopyBundle.addEventListener("click", () => {
        const prep = state.cargo.prepared;
        if (prep && prep.issue_markdown) copyText(prep.issue_markdown, "sanitized bundle");
      });
    }

    const packCheckBtn = $("btn-cargo-pack-check");
    if (packCheckBtn) packCheckBtn.addEventListener("click", () => runCargoPackCheck());
    const packLoadBtn = $("btn-cargo-pack-load");
    if (packLoadBtn) packLoadBtn.addEventListener("click", () => runCargoPackLoad(false));
    const packForceBtn = $("btn-cargo-pack-force-load");
    if (packForceBtn) packForceBtn.addEventListener("click", () => runCargoPackLoad(true));
    const loadCargoCheckBtn = $("btn-load-cargo-check");
    if (loadCargoCheckBtn) loadCargoCheckBtn.addEventListener("click", () => runCargoPackCheck());
    const loadCargoApplyBtn = $("btn-load-cargo-apply");
    if (loadCargoApplyBtn) loadCargoApplyBtn.addEventListener("click", () => runCargoPackLoad(false));
    const loadCargoForceBtn = $("btn-load-cargo-force");
    if (loadCargoForceBtn) loadCargoForceBtn.addEventListener("click", () => runCargoPackLoad(true));

    CARGO_PREF_CHECKBOX_MAP.forEach(([id, key]) => {
      const cb = $(id);
      if (!cb) return;
      cb.addEventListener("change", () => {
        if (cb.dataset) cb.dataset.dirty = "1";
        updateCargoPackAutoSettings({ [key]: Boolean(cb.checked) });
      });
    });

    const armadaAddBtn = $("btn-armada-add-node");
    if (armadaAddBtn) armadaAddBtn.addEventListener("click", () => addArmadaNode());

    // Prompts tab buttons
    const promptsCopyWsBtn = $("btn-prompts-copy-ws");
    if (promptsCopyWsBtn) {
      promptsCopyWsBtn.addEventListener("click", () =>
        copyText(resolveWorkspaceRootPath(), "workspace folder path")
      );
    }
    const wizCopyWsBtn = $("btn-wiz-copy-ws-path");
    if (wizCopyWsBtn) {
      wizCopyWsBtn.addEventListener("click", () =>
        copyText(resolveWorkspaceRootPath(), "workspace folder path")
      );
    }
    async function launchAutoSolversWithServices() {
      state.overviewReqSeq += 1;
      const unp = await ensureFleetUnpausedForStart();
      if (!unp.ok) {
        toast(unp.error, "err");
        return;
      }
      const dInfo = (state.overview && state.overview.audit && state.overview.audit.daemons) || {};
      if (!getAnyDaemonRunning(state.overview) || !dInfo.all_running) {
        try {
          const { ok: dOk, data: dData } = await api("POST", "/api/daemons/up", { only: "all" });
          if (!dOk || !dData || !dData.ok) {
            toast(formatDaemonFailure("Could not start background services", dData), "warn");
          }
        } catch (dErr) {
          if (!dErr.handled) toast(`Could not start background services: ${dErr.message}`, "warn");
        }
      }
      const pRes = await startAllAutoLaunchPools();
      let ovErrMsg = "";
      if (pRes.started > 0 || pRes.already > 0) {
        try {
          const { ok: ovOk, data: ovData } = await api("POST", "/api/overseers/start", { harness: "" });
          if (!ovOk || !ovData || ovData.ok === false) {
            ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
          } else {
            ovErrMsg = formatOverseerFailures(ovData, "CLI overseer launch failed");
          }
        } catch (ovStartErr) {
          ovErrMsg =
            (ovStartErr.data &&
              formatOverseerFailures(ovStartErr.data, "CLI overseer launch failed")) ||
            `CLI overseer launch failed: ${ovStartErr.message}`;
        }
      }
      if (pRes.failedErrors.length || ovErrMsg) {
        const errs = [...pRes.failedErrors];
        if (ovErrMsg) errs.push(ovErrMsg);
        toast(errs.join("; "), "err");
      } else if (pRes.skippedCooling > 0 && pRes.started === 0) {
        toast("Skipped cooling-down CLI pool(s).", "warn");
      } else if (pRes.started > 0) {
        toast(
          `Started ${pRes.started} solver${pRes.started === 1 ? "" : "s"}${pRes.skippedCooling > 0 ? ` (${pRes.skippedCooling} pool cooling down)` : ""}.`,
          pRes.skippedCooling > 0 ? "warn" : "ok"
        );
      } else if (pRes.eligibleCount === 0 && pRes.already > 0) {
        toast("All eligible CLI solvers are already running.", "info");
      }
      await refreshOverview({ silent: true, force: true });
    }

    const promptsStartBtn = $("btn-prompts-start-solvers");
    if (promptsStartBtn) {
      promptsStartBtn.addEventListener("click", async () => {
        const summary = computePoolLaunchSummary();
        if (!summary.autoLaunchPools.length) return;
        promptsStartBtn.disabled = true;
        try {
          await launchAutoSolversWithServices();
        } finally {
          renderPromptsRuntimeState();
        }
      });
    }
    const promptsAllAutoStartBtn = $("btn-prompts-all-auto-start");
    if (promptsAllAutoStartBtn) {
      promptsAllAutoStartBtn.addEventListener("click", async () => {
        const summary = computePoolLaunchSummary();
        if (!summary.autoLaunchPools.length) return;
        promptsAllAutoStartBtn.disabled = true;
        try {
          await launchAutoSolversWithServices();
        } finally {
          renderPromptsRuntimeState();
        }
      });
    }
    const promptsGotoOvBtn = $("btn-prompts-goto-overview");
    if (promptsGotoOvBtn) {
      promptsGotoOvBtn.addEventListener("click", () => {
        switchTab("overview");
      });
    }
    const promptsStopBtn = $("btn-prompts-stop-solvers");
    if (promptsStopBtn) {
      promptsStopBtn.addEventListener("click", async () => {
        const summary = computePoolLaunchSummary();
        if (!summary.autoLaunchPools.length) return;
        promptsStopBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const sRes = await stopAllRunningCliPools();
          if (!sRes.ok) {
            toast(sRes.error || "Failed to stop running CLI solvers.", "err");
          } else {
            toast(
              sRes.stopped > 0
                ? `Stopped ${sRes.stopped} CLI solver${sRes.stopped === 1 ? "" : "s"}.`
                : "All CLI solvers are already stopped.",
              "ok"
            );
          }
          await refreshOverview({ silent: true, force: true });
        } finally {
          renderPromptsRuntimeState();
        }
      });
    }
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

    // Wizard navigation
    const wizPrevBtn = $("btn-wiz-prev");
    if (wizPrevBtn) {
      wizPrevBtn.addEventListener("click", () => setWizardStep(state.wizardStep - 1));
    }
    const wizNextBtn = $("btn-wiz-next");
    if (wizNextBtn) {
      wizNextBtn.addEventListener("click", () => {
        if (state.wizardStep === 1 && isWizardAlreadyConfigured()) {
          if (isStep1Switching()) saveWizardStep1Backend();
          else switchTab("overview");
        } else if (state.wizardStep === 5) {
          switchTab("overview");
        } else {
          setWizardStep(state.wizardStep + 1);
        }
      });
    }
    const wizStepper = $("wiz-stepper");
    if (wizStepper) {
      const handleStepJump = (targetNode) => {
        if (!isWizardAlreadyConfigured()) return;
        const stepEl = targetNode instanceof Element ? targetNode.closest(".step[data-step]") : null;
        if (!stepEl || stepEl.classList.contains("step-locked")) return;
        const targetStep = Number(stepEl.getAttribute("data-step") || 0);
        if (targetStep >= 1 && targetStep <= 5 && targetStep !== state.wizardStep) {
          setWizardStep(targetStep, { force: true });
        }
      };
      wizStepper.addEventListener("click", (ev) => {
        handleStepJump(ev.target);
      });
      wizStepper.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter" && ev.key !== " ") return;
        const stepEl = ev.target instanceof Element ? ev.target.closest(".step[data-step]") : null;
        if (!stepEl || !isWizardAlreadyConfigured() || stepEl.classList.contains("step-locked")) return;
        ev.preventDefault();
        handleStepJump(stepEl);
      });
    }

    // Step 1: Compile location cards & dynamic multi-machine pool builder
    document.querySelectorAll("#wiz-compile-choices .choice-card").forEach((card) => {
      card.addEventListener("click", () => {
        setWizardCompileMode(card.dataset.compileMode || "local", { userInitiated: true });
      });
    });
    const addRemoteBtn = $("btn-wiz-add-remote");
    if (addRemoteBtn) {
      addRemoteBtn.addEventListener("click", () => {
        const nodes = ensureWizardRemoteNodes();
        const lastTr = nodes.length ? nodes[nodes.length - 1].transport : "ssh";
        nodes.push(makeEmptyRemoteNode(lastTr));
        state.wizardTouched.add("compile_mode");
        state.wizardTouched.add("remote_fields");
        state.wizardRemoteTestedOk = false;
        state.wizardRemoteTestMsg = "";
        state.wizardRemoteTestDetail = null;
        renderWizardRemoteNodes();
        renderStep1Triage();
        if (state.wizardStep === 4) renderWizardSummary();
        const newIdx = nodes.length - 1;
        const focusEl = $(lastTr === "http" ? `wiz-rn-url-${newIdx}` : `wiz-rn-host-${newIdx}`);
        if (focusEl) focusEl.focus();
      });
    }
    const remoteNodesList = $("wiz-remote-nodes-list");
    if (remoteNodesList) {
      remoteNodesList.addEventListener("input", (ev) => {
        const el = ev.target;
        if (!(el instanceof HTMLInputElement)) return;
        const idx = Number(el.dataset.rnIdx);
        const field = el.dataset.rnField;
        const nodes = ensureWizardRemoteNodes();
        if (!Number.isInteger(idx) || idx < 0 || idx >= nodes.length || !field) return;
        nodes[idx][field] = el.value;
        if (field === "id") {
          const titleEl = remoteNodesList.querySelector(`[data-rn-title="${idx}"]`);
          if (titleEl) titleEl.textContent = el.value.trim() || `Computer ${idx + 1}`;
        }
        if (field === "token") {
          const typedVal = el.value.trim();
          if (typedVal) {
            nodes[idx].token_redacted = false;
            nodes[idx].token_empty_saved = false;
          } else if (nodes[idx].has_token) {
            nodes[idx].token_redacted = true;
          } else {
            nodes[idx].token_empty_saved = true;
          }
          const cmds = buildCompileWorkerPairCommands(
            nodes[idx].token_redacted ? REDACTED_SENTINEL : el.value,
            nodes[idx].token_redacted || nodes[idx].has_token
          );
          const syncCmd = (sel, txt) => {
            const cmdEl = remoteNodesList.querySelector(sel);
            if (!cmdEl) return;
            cmdEl.textContent = txt;
            const copyBtn = cmdEl.parentElement && cmdEl.parentElement.querySelector("[data-copy-cmd]");
            if (copyBtn) copyBtn.setAttribute("data-copy-cmd", txt);
          };
          syncCmd(`[data-rn-pair-cmd="${idx}"]`, cmds.pairCmd);
          syncCmd(`[data-rn-pair-ps-cmd="${idx}"]`, cmds.pairPsCmd);
          syncCmd(`[data-rn-lan-cmd="${idx}"]`, cmds.lanCmd);
          syncCmd(`[data-rn-lan-ps-cmd="${idx}"]`, cmds.lanPsCmd);
        }
        state.wizardTouched.add("compile_mode");
        state.wizardTouched.add("remote_fields");
        state.wizardRemoteTestedOk = false;
        state.wizardRemoteTestMsg = "";
        state.wizardRemoteTestDetail = null;
        renderStep1Triage();
        if (state.wizardStep === 4) renderWizardSummary();
      });
      remoteNodesList.addEventListener("click", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const toggleTokBtn = t.closest("[data-rn-toggle-token]");
        if (toggleTokBtn) {
          const idx = Number(toggleTokBtn.getAttribute("data-rn-toggle-token"));
          const nodes = ensureWizardRemoteNodes();
          if (Number.isInteger(idx) && idx >= 0 && idx < nodes.length) {
            nodes[idx].token_revealed = !nodes[idx].token_revealed;
            const tokInput = $(`wiz-rn-token-${idx}`);
            if (tokInput) {
              tokInput.type = nodes[idx].token_revealed ? "text" : "password";
            }
            toggleTokBtn.textContent = nodes[idx].token_revealed ? "Hide" : "Reveal";
            toggleTokBtn.setAttribute(
              "aria-label",
              nodes[idx].token_revealed ? "Hide pairing code" : "Reveal pairing code"
            );
          }
          return;
        }
        const regenBtn = t.closest("[data-rn-regen-token]");
        if (regenBtn) {
          const idx = Number(regenBtn.getAttribute("data-rn-regen-token"));
          const nodes = ensureWizardRemoteNodes();
          if (Number.isInteger(idx) && idx >= 0 && idx < nodes.length) {
            nodes[idx].token = generatePairingToken();
            nodes[idx].has_token = false;
            nodes[idx].token_redacted = false;
            nodes[idx].token_empty_saved = false;
            state.wizardTouched.add("compile_mode");
            state.wizardTouched.add("remote_fields");
            state.wizardRemoteTestedOk = false;
            state.wizardRemoteTestMsg = "";
            state.wizardRemoteTestDetail = null;
            renderWizardRemoteNodes();
            renderStep1Triage();
          }
          return;
        }
        const trBtn = t.closest("[data-rn-transport]");
        if (trBtn) {
          const idx = Number(trBtn.getAttribute("data-rn-idx"));
          const nextTr = trBtn.getAttribute("data-rn-transport") === "ssh" ? "ssh" : "http";
          const nodes = ensureWizardRemoteNodes();
          if (Number.isInteger(idx) && idx >= 0 && idx < nodes.length && nodes[idx].transport !== nextTr) {
            nodes[idx].transport = nextTr;
            if (
              nextTr === "http" &&
              !nodes[idx].token_redacted &&
              !nodes[idx].has_token &&
              !nodes[idx].token_empty_saved &&
              !String(nodes[idx].token || "").trim()
            ) {
              nodes[idx].token = generatePairingToken();
            }
            state.wizardTouched.add("compile_mode");
            state.wizardTouched.add("remote_fields");
            state.wizardRemoteTestedOk = false;
            state.wizardRemoteTestMsg = "";
            state.wizardRemoteTestDetail = null;
            renderWizardRemoteNodes();
            renderStep1Triage();
            if (state.wizardStep === 4) renderWizardSummary();
          }
          return;
        }
        const rmBtn = t.closest("[data-rn-remove]");
        if (rmBtn) {
          const idx = Number(rmBtn.getAttribute("data-rn-remove"));
          const nodes = ensureWizardRemoteNodes();
          if (nodes.length > 1 && Number.isInteger(idx) && idx >= 0 && idx < nodes.length) {
            nodes.splice(idx, 1);
            state.wizardTouched.add("compile_mode");
            state.wizardTouched.add("remote_fields");
            state.wizardRemoteTestedOk = false;
            state.wizardRemoteTestMsg = "";
            state.wizardRemoteTestDetail = null;
            renderWizardRemoteNodes({ removedIdx: idx });
            renderStep1Triage();
            if (state.wizardStep === 4) renderWizardSummary();
          }
        }
      });
    }
    const testRemoteBtn = $("btn-wiz-test-remote");
    if (testRemoteBtn) testRemoteBtn.addEventListener("click", () => testWizardRemoteBackend());

    const wizSkipCacheEl = $("wiz-skip-cache");
    if (wizSkipCacheEl) {
      wizSkipCacheEl.addEventListener("change", () => {
        state.wizardTouched.add("skip_cache");
      });
    }

    // Delegated clicks inside wizard dynamic cards (Copy command, Switch to Remote, Re-check, Verify SSH, Create SSH, PR mode, Step jump)
    const wizardPanel = $("panel-wizard");
    if (wizardPanel) {
      wizardPanel.addEventListener("click", (ev) => {
        const t = ev.target instanceof Element ? ev.target : null;
        if (!t) return;
        const copyBtn = t.closest("[data-copy-cmd]");
        if (copyBtn) {
          copyText(copyBtn.getAttribute("data-copy-cmd") || "", "Command / key");
          return;
        }
        if (t.closest("[data-wiz-keep-current]")) {
          revertWizardStep1ToSaved();
          return;
        }
        if (t.closest("[data-wiz-locate-elan]")) {
          locateExistingElanFolder();
          return;
        }
        if (t.closest("[data-wiz-recheck]")) {
          loadWizardData();
          return;
        }
        if (t.closest("[data-wiz-verify-ssh]")) {
          verifyWizardGithubSsh({ silent: false });
          return;
        }
        const createSshBtn = t.closest("[data-wiz-create-ssh]");
        if (createSshBtn) {
          createWizardSshKey(createSshBtn);
          return;
        }
        if (t.closest("[data-wiz-use-pr]")) {
          const mEl = getWizModeEl();
          if (mEl) {
            mEl.value = "pr";
            state.wizardTouched.add("sub_mode");
            renderStep2GuidedCard();
          }
          return;
        }
        const jumpBtn = t.closest("[data-wiz-goto-step]");
        if (jumpBtn) {
          setWizardStep(Number(jumpBtn.getAttribute("data-wiz-goto-step") || 1));
        }
      });
    }

    const browseForInput = async (inputId, btnEl) => {
      const inp = $(inputId);
      if (btnEl) btnEl.disabled = true;
      try {
        const { ok, data } = await api("POST", "/api/workspace/browse", {
          initial_dir: inp ? inp.value.trim() : state.workspaceRoot || "",
        });
        if (!ok || !data || data.ok === false) {
          toast((data && data.error) || "Folder picker unavailable on this host.", "warn");
          return;
        }
        if (!data.cancelled && data.path && inp) {
          inp.value = String(data.path);
          inp.dispatchEvent(new Event("input", { bubbles: true }));
        }
      } catch (err) {
        if (!err.handled) toast(`Could not open folder picker: ${err.message}`, "warn");
      } finally {
        if (btnEl) btnEl.disabled = false;
      }
    };
    const wizBrowseBtn = $("btn-wiz-ws-browse");
    if (wizBrowseBtn) {
      wizBrowseBtn.addEventListener("click", () => browseForInput("wiz-workspace", wizBrowseBtn));
    }
    const wsModalBrowseBtn = $("btn-ws-browse");
    if (wsModalBrowseBtn) {
      wsModalBrowseBtn.addEventListener("click", () => browseForInput("ws-switch-path", wsModalBrowseBtn));
    }

    // Wizard touched-field listeners & live Step 4 summary sync
    const wizWsEl = $("wiz-workspace");
    if (wizWsEl) {
      wizWsEl.addEventListener("input", () => {
        state.wizardTouched.add("workspace");
        setText("wiz-ws-preview", wizWsEl.value.trim() || "...");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const scheduleWizardGhVerify = () => {
      if (state.wizardGhVerifyTimer) {
        clearTimeout(state.wizardGhVerifyTimer);
        state.wizardGhVerifyTimer = null;
      }
      const modeElNow = getWizModeEl();
      const subModeNow = modeElNow ? modeElNow.value : "site";
      const hNow = getVal("wiz-handle").trim();
      if (subModeNow !== "site" || !hNow) return;
      state.wizardGhVerifyTimer = setTimeout(() => {
        state.wizardGhVerifyTimer = null;
        verifyWizardGithubSsh({ silent: true });
      }, 650);
    };
    const wizHandleEl = $("wiz-handle");
    if (wizHandleEl) {
      wizHandleEl.addEventListener("input", () => {
        state.wizardTouched.add("handle");
        state.wizardGhVerify = null;
        renderStep2GuidedCard();
        scheduleWizardGhVerify();
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const modeEl = getWizModeEl();
    if (modeEl) {
      modeEl.addEventListener("change", () => {
        state.wizardTouched.add("sub_mode");
        toggleHidden("wiz-ssh-box", modeEl.value !== "site");
        renderStep2GuidedCard();
        if (modeEl.value === "site" && getVal("wiz-handle").trim()) {
          verifyWizardGithubSsh({ silent: true });
        }
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizSshPathEl = $("wiz-ssh-path");
    if (wizSshPathEl) {
      wizSshPathEl.addEventListener("input", () => {
        state.wizardTouched.add("ssh_path");
        state.wizardGhVerify = null;
        const docSsh = state.doctor && state.doctor.ssh_key_info;
        const curPath = wizSshPathEl.value.trim();
        const matchesDocReady = Boolean(docSsh && docSsh.ok && docSsh.path === curPath);
        state.wizardSshReady = matchesDocReady;
        const sshBadge = $("wiz-ssh-status-badge");
        if (sshBadge) {
          sshBadge.textContent = matchesDocReady ? "Key ready on disk" : "Not verified yet";
          sshBadge.className = matchesDocReady ? "badge badge-ok" : "badge badge-warn";
        }
        renderStep2GuidedCard();
        scheduleWizardGhVerify();
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    const wizWorkersEl = $("wiz-workers");
    if (wizWorkersEl) {
      wizWorkersEl.addEventListener("input", () => {
        state.wizardTouched.add("workers");
        updateWizardLeaseNote();
        syncWizardProgressUi();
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
        populateWizardModelDatalist();
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }
    ["wiz-harnesses-list", "wiz-other-harnesses-list"].forEach((id) => {
      const listEl = $(id);
      if (listEl) {
        listEl.addEventListener("change", (ev) => {
          if (ev.target && ev.target.matches('input[type="checkbox"][data-harness]')) {
            syncWizardDefaultHarnessFromChecked();
            if (state.wizardStep === 4) renderWizardSummary();
            if (state.wizardStep === 5) renderWizardStep5State();
          }
        });
      }
    });
    const wizModelEl = $("wiz-model");
    if (wizModelEl) {
      wizModelEl.addEventListener("input", () => {
        state.wizardTouched.add("model");
        if (state.wizardStep === 4) renderWizardSummary();
      });
    }

    const regMcpBtn = $("btn-wiz-register-mcp");
    if (regMcpBtn) regMcpBtn.addEventListener("click", registerCheckedHarnessesMcp);

    async function createWizardSshKey(triggerBtn = null) {
      if (triggerBtn) triggerBtn.disabled = true;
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
        state.wizardGhVerify = null;
        renderStep2GuidedCard();
        if (state.wizardStep === 4) renderWizardSummary();
        toast(
          data.created ? "Generated new Ed25519 SSH key." : "Loaded existing SSH key.",
          "ok"
        );
        verifyWizardGithubSsh({ silent: true });
      } catch (err) {
        if (!err.handled) toast(err.message, "err");
      } finally {
        if (triggerBtn) triggerBtn.disabled = false;
      }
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
    const provCancelBtn = $("btn-wiz-provision-cancel");
    if (provCancelBtn) {
      provCancelBtn.addEventListener("click", async () => {
        const wsEpoch = state.workspaceEpoch;
        state.provPollSeq += 1;
        if (!state.provJobId) {
          state.provCancelPending = true;
          provCancelBtn.disabled = true;
          return;
        }
        provCancelBtn.disabled = true;
        if (state.provTimer) {
          clearTimeout(state.provTimer);
          state.provTimer = null;
        }
        let stillCancelling = false;
        try {
          const cancelResp = await api("POST", "/api/wizard/provision/cancel", {});
          if (wsEpoch !== state.workspaceEpoch) return;
          const cData = cancelResp && cancelResp.data;
          stillCancelling = Boolean(cData && (cData.cancelling || cData.status === "cancelling"));
          if (stillCancelling) {
            state.provCancelPending = true;
            const provStatus = $("wiz-prov-status");
            if (provStatus) {
              provStatus.textContent = "Cancelling...";
              provStatus.className = "status-pill status-warn";
            }
            const pBtn = $("btn-wiz-provision");
            if (pBtn) pBtn.disabled = true;
            appendProvLogs(["[wizard] Cancellation requested — waiting for active step to exit..."]);
            toast("Cancelling setup — waiting for current step to finish...", "info");
            pollProvisionJob(PROV_POLL_MS);
            return;
          }
          state.provJobId = "";
          state.provTargetWorkspace = "";
          state.provCancelPending = false;
          toggleHidden("btn-wiz-provision-cancel", true);
          const pBtn = $("btn-wiz-provision");
          if (pBtn) pBtn.disabled = false;
          const provStatus = $("wiz-prov-status");
          if (provStatus) {
            provStatus.textContent = "Cancelled";
            provStatus.className = "status-pill status-muted";
          }
          appendProvLogs(["[wizard] Setup cancelled by user — cleaned up temporary files."]);
          syncWizardProgressUi();
          toast("Setup cancelled and temporary files cleaned up.", "info");
        } catch (err) {
          if (wsEpoch !== state.workspaceEpoch) return;
          if (!err.handled) toast(`Cancel failed: ${err.message}`, "err");
          if (state.provJobId && !state.sessionExpired && !state.serverStopped) {
            pollProvisionJob(PROV_POLL_MS);
          }
        } finally {
          if (wsEpoch === state.workspaceEpoch) {
            provCancelBtn.disabled = stillCancelling;
          }
        }
      });
    }

    const startDaemonsWizBtn = $("btn-wiz-start-daemons");
    if (startDaemonsWizBtn) {
      startDaemonsWizBtn.addEventListener("click", async () => {
        startDaemonsWizBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const unp = await ensureFleetUnpausedForStart();
          if (!unp.ok) {
            toast(unp.error, "err");
            return;
          }
          const { ok, data } = await api("POST", "/api/daemons/up", { only: "all" });
          if (ok && data && data.ok) {
            toast("Background services started.", "ok");
          } else {
            toast(formatDaemonFailure("Check service logs for startup errors", data), "err");
          }
          await loadWizardStep5();
        } catch (err) {
          if (!err.handled) {
            toast(
              err.data ? formatDaemonFailure("Service start failed", err.data) : err.message,
              "err"
            );
          }
          await loadWizardStep5();
        } finally {
          renderWizardStep5State();
          syncWizardProgressUi();
        }
      });
    }

    const launchSolversWizBtn = $("btn-wiz-launch-solvers");
    if (launchSolversWizBtn) {
      launchSolversWizBtn.addEventListener("click", async () => {
        const st = computeWizardStep5State();
        if (!st.autoLaunchPools.length) return;
        launchSolversWizBtn.disabled = true;
        try {
          await launchAutoSolversWithServices();
        } finally {
          renderWizardStep5State();
          syncWizardProgressUi();
        }
      });
    }

    const stopSolversWizBtn = $("btn-wiz-stop-solvers");
    if (stopSolversWizBtn) {
      stopSolversWizBtn.addEventListener("click", async () => {
        const st = computeWizardStep5State();
        if (!st.autoLaunchPools.length) return;
        stopSolversWizBtn.disabled = true;
        state.overviewReqSeq += 1;
        try {
          const sRes = await stopAllRunningCliPools();
          if (!sRes.ok) {
            toast(sRes.error || "Failed to stop running CLI solvers.", "err");
          } else {
            toast(
              sRes.stopped > 0
                ? `Stopped ${sRes.stopped} CLI solver${sRes.stopped === 1 ? "" : "s"}.`
                : "All CLI solvers are already stopped.",
              "ok"
            );
          }
          await refreshOverview({ silent: true, force: true });
        } finally {
          stopSolversWizBtn.disabled = false;
          renderWizardStep5State();
          syncWizardProgressUi();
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
              detailsEl.innerHTML = badChecks.map((c) => renderCheckRow(c, true)).join("");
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
      copyOvWizBtn.addEventListener("click", async () => {
        const wsEpoch = state.workspaceEpoch;
        const ok = await copyPromptByKey("overseer");
        if (wsEpoch !== state.workspaceEpoch) return;
        if (ok) {
          state.wizardOverseerCopied = true;
          renderWizardStep5State();
          syncWizardProgressUi();
        }
      });
    }

    // Settings form, pools editor, and backend health test
    const addPoolBtn = $("btn-add-pool");
    if (addPoolBtn) addPoolBtn.addEventListener("click", () => addSettingsPoolRow());

    const setAddChips = $("set-pools-add-chips");
    if (setAddChips) {
      setAddChips.addEventListener("click", (ev) => {
        const btn = ev.target instanceof Element ? ev.target.closest("[data-set-add-harness]") : null;
        if (!btn) return;
        addSettingsPoolRow(btn.getAttribute("data-set-add-harness") || "");
      });
    }

    const setPoolsContainer = $("set-pools-list");
    if (setPoolsContainer) {
      setPoolsContainer.addEventListener("click", (ev) => {
        const stepBtn = ev.target instanceof Element ? ev.target.closest("[data-set-pool-step]") : null;
        if (!stepBtn) return;
        const idx = Number(stepBtn.getAttribute("data-pool-idx"));
        const delta = Number(stepBtn.getAttribute("data-set-pool-step"));
        if (!Number.isInteger(idx) || !state.settingsPools[idx] || !Number.isFinite(delta)) return;
        const bounds = getPoolBounds("workers", 1, 64);
        const cur = Number(state.settingsPools[idx].workers);
        const next = Math.max(bounds.min, Math.min(bounds.max, (Number.isFinite(cur) ? cur : 1) + delta));
        state.settingsPools[idx].workers = next;
        const inp = $(`set-pool-${idx}-workers`);
        if (inp) inp.value = String(next);
        const row = stepBtn.closest(".pool-row-card");
        const decBtn = row && row.querySelector('[data-set-pool-step="-1"]');
        const incBtn = row && row.querySelector('[data-set-pool-step="1"]');
        if (decBtn) decBtn.disabled = next <= bounds.min;
        if (incBtn) incBtn.disabled = next >= bounds.max;
        state.settingsEditSeq += 1;
        setSettingsDirty(true);
        const baseCfgPools =
          state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
            ? state.settings.config.pools
            : [];
        renderPoolImpactBanner("set-pools-impact", baseCfgPools, state.settingsPools, "data-set-split-replace");
      });
    }

    const testBackendBtn = $("btn-test-backend");
    if (testBackendBtn) testBackendBtn.addEventListener("click", testBackendHealth);

    const settingsForm = $("settings-form");
    if (settingsForm) {
      const markSettingsDirty = (ev) => {
        state.settingsEditSeq += 1;
        setSettingsDirty(true);
        if (ev.target && ev.target.id === "set-agg") {
          state.settingsTouchedAgg = true;
        }
        if (ev.target && ev.target.id === "set-backend-nodes-json") {
          state.settingsTouchedBackendNodes = true;
        }
        if (
          ev.target &&
          (ev.target.id === "set-backend-provider" ||
            ev.target.id === "set-backend-fallback" ||
            ev.target.id === "set-backend-nodes-json" ||
            ev.target.id === "set-sub-mode")
        ) {
          syncLocalOnlyControlsVisibility();
        }
        if (ev.target instanceof Element && ev.target.hasAttribute("data-pool-key")) {
          const idx = Number(ev.target.getAttribute("data-pool-idx"));
          const key = ev.target.getAttribute("data-pool-key");
          if (Number.isInteger(idx) && state.settingsPools[idx] && key) {
            const raw = String(ev.target.value ?? "").trim();
            const curPool = state.settingsPools[idx];
            const prevHarness = curPool.harness;
            if (key === "workers") {
              curPool[key] = raw === "" ? "" : Number(raw);
              const bounds = getPoolBounds("workers", 1, 64);
              const row = ev.target.closest(".pool-row-card");
              const decBtn = row && row.querySelector('[data-set-pool-step="-1"]');
              const incBtn = row && row.querySelector('[data-set-pool-step="1"]');
              const wn = Number(curPool.workers);
              if (decBtn) decBtn.disabled = Number.isFinite(wn) && wn <= bounds.min;
              if (incBtn) incBtn.disabled = Number.isFinite(wn) && wn >= bounds.max;
            } else if (key === "model-select") {
              const row = ev.target.closest(".pool-row-card");
              const modelInp = $(`set-pool-${idx}-model`);
              const effortSel = row && row.querySelector('select[data-pool-key="effort"]');
              const effortNote = row && row.querySelector(`[data-pool-effort-note="${idx}"]`);
              if (raw === "__custom__") {
                if (modelInp) {
                  modelInp.classList.remove("hidden");
                  modelInp.focus();
                }
              } else {
                curPool.model = raw || "default";
                if (modelInp) {
                  modelInp.value = curPool.model === "default" ? "" : curPool.model;
                  modelInp.classList.add("hidden");
                }
                if (effortSel) {
                  const effRendered = buildEffortOptionsHtml(curPool.harness, curPool.model, curPool.effort);
                  if (effRendered.disabled) {
                    curPool.effort = "default";
                    effortSel.innerHTML = effRendered.html;
                    effortSel.value = "default";
                  } else {
                    const keep = effRendered.efforts.includes(String(curPool.effort || "").toLowerCase());
                    if (!keep) curPool.effort = "default";
                    effortSel.innerHTML = buildEffortOptionsHtml(curPool.harness, curPool.model, curPool.effort).html;
                    effortSel.value = curPool.effort;
                  }
                  effortSel.disabled = effRendered.disabled;
                  if (effortNote) {
                    effortNote.textContent = effRendered.disabled
                      ? (effRendered.reason === "model" ? "Not supported by this model" : `Not used by ${harnessLabel(curPool.harness)}`)
                      : "";
                  }
                }
              }
            } else if (key === "model") {
              curPool[key] = raw === "" ? "default" : raw;
            } else if (key === "harness") {
              const nextH = raw.toLowerCase();
              curPool.harness = nextH;
              if (isAutoPoolName(curPool.name, prevHarness)) {
                const others = state.settingsPools.filter((_p, j) => j !== idx);
                curPool.name = makeSmartPoolName(nextH, others);
              }
              if (EFFORT_UNSUPPORTED_HARNESSES.has(nextH)) {
                curPool.effort = "default";
              }
              renderSettingsPools();
              const hSelFocus = $(`set-pool-${idx}-harness`);
              if (hSelFocus) hSelFocus.focus();
            } else {
              curPool[key] = raw;
            }
            const baseCfgPools =
              state.settings && state.settings.config && Array.isArray(state.settings.config.pools)
                ? state.settings.config.pools
                : [];
            renderPoolImpactBanner("set-pools-impact", baseCfgPools, state.settingsPools, "data-set-split-replace");
          }
        }
      };
      settingsForm.addEventListener("input", markSettingsDirty);
      settingsForm.addEventListener("change", markSettingsDirty);

      settingsForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        if (!state.settingsDirty) {
          toggleHidden("settings-reload-banner", true);
          toast("No settings changed.", "info");
          return;
        }
        const payload = readSettingsFormPayload();
        if (!payload) return;
        const wsEpoch = state.workspaceEpoch;
        const saveSeq = ++state.settingsSaveSeq;
        const editSeqAtSubmit = state.settingsEditSeq;
        const btn = $("btn-settings-save");
        const origLabel = btn ? btn.textContent : "Save Settings";
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Saving...";
        }
        try {
          const { ok, data } = await api("POST", "/api/settings", payload);
          if (wsEpoch !== state.workspaceEpoch || saveSeq !== state.settingsSaveSeq) return;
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
          if (!state.settings) state.settings = {};
          state.settings.config = data.config;
          if (data.config_version !== undefined) {
            state.settings.config_version = data.config_version;
          }
          const editedMidSave = state.settingsEditSeq !== editSeqAtSubmit;
          if (!editedMidSave) {
            setSettingsDirty(false);
            populateSettingsForm(state.settings);
          }
          if (data.no_changes) {
            toggleHidden("settings-reload-banner", true);
            toast("No settings changed.", "info");
            return;
          }

          const impact = (data && data.reload_impact) || {};
          const autoApply = await applySavedSettingsImpact(data, {
            wsEpoch,
            setStatusText: (txt) => {
              if (btn) btn.textContent = txt;
            },
          });
          if (autoApply.aborted) return;

          renderReloadImpact(impact, data.config, autoApply);
          const hasAutoErr = Boolean(
            editedMidSave ||
              (Array.isArray(impact.warnings) && impact.warnings.length) ||
              autoApply.needsFullProvision ||
              autoApply.worktreesError ||
              autoApply.daemonRestartSkipped ||
              autoApply.servicesError ||
              autoApply.poolsStoppedOnly.length ||
              autoApply.poolsRestartSkipped.length ||
              autoApply.poolsManualHandoff.length ||
              autoApply.poolsError
          );
          if (editedMidSave) {
            toast("Saved previous snapshot — newer edits made during save were kept unsaved.", "warn");
          } else if (hasAutoErr) {
            toast("Settings saved — review the banner above for details.", "warn");
          } else if (
            autoApply.servicesRestarted ||
            autoApply.poolsRestarted.length ||
            autoApply.poolsStarted.length ||
            autoApply.overseersStarted.length ||
            autoApply.worktreesSynced.length ||
            autoApply.poolsRemovedStopped.length ||
            autoApply.overseersRemovedStopped.length
          ) {
            toast("Settings saved and applied automatically.", "ok");
          } else {
            toast("Settings saved.", "ok");
          }
          state.prompts = null;
          state.doctor = null;
          broadcastSync("config_saved");
          await refreshOverview({ silent: true, force: true });
        } catch (err) {
          if (wsEpoch !== state.workspaceEpoch || saveSeq !== state.settingsSaveSeq) return;
          if (!(err && err.code === "config_conflict" && state.settingsDirty)) {
            toggleHidden("settings-reload-banner", true);
          }
          if (!err.handled) toast(`Save failed: ${err.message}`, "err");
        } finally {
          if (btn && wsEpoch === state.workspaceEpoch && saveSeq === state.settingsSaveSeq) {
            btn.disabled = false;
            btn.textContent = origLabel;
          }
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
      resetSettingsBtn.addEventListener("click", async () => {
        const reloadBanner = $("settings-reload-banner");
        const hasConflictBanner = Boolean(
          reloadBanner &&
          !reloadBanner.classList.contains("hidden") &&
          reloadBanner.classList.contains("banner-warn") &&
          /changed elsewhere|reloaded|setup completed|expand fleet|speed mode/i.test(
            String(reloadBanner.textContent || "")
          )
        );
        if (hasConflictBanner) {
          const reloaded = await loadSettings(true, { discardDirty: true });
          if (reloaded) {
            toggleHidden("settings-reload-banner", true);
            toast("Reverted unsaved changes and reloaded latest settings from disk.", "info");
          }
          return;
        }
        toggleHidden("settings-reload-banner", true);
        if (state.settings) {
          populateSettingsForm(state.settings);
          setSettingsDirty(false);
          toast("Reverted unsaved settings changes.", "info");
        }
      });
    }
  }

  // ---------- Contextual Help Popovers (hover + click + focus) ----------

  function initHelpPopovers() {
    const pop = $("lts-help-popover");
    const titleEl = $("lts-help-title");
    const bodyEl = $("lts-help-body");
    if (!pop || !titleEl || !bodyEl) return;

    const HOVER_DELAY_MS = 250;
    let pinnedBtn = null;
    let activeBtn = null;
    let pendingBtn = null;
    let showTimer = null;
    let hideTimer = null;

    function clearShowTimer() {
      if (showTimer) {
        clearTimeout(showTimer);
        showTimer = null;
      }
      pendingBtn = null;
    }

    function clearHideTimer() {
      if (hideTimer) {
        clearTimeout(hideTimer);
        hideTimer = null;
      }
    }

    function clearAria(btn) {
      if (!btn) return;
      btn.setAttribute("aria-expanded", "false");
      if (btn.getAttribute("aria-describedby") === "lts-help-popover") {
        btn.removeAttribute("aria-describedby");
      }
    }

    function hideAll() {
      clearShowTimer();
      clearHideTimer();
      if (activeBtn) {
        activeBtn.classList.remove("open");
        clearAria(activeBtn);
      }
      activeBtn = null;
      pinnedBtn = null;
      pop.classList.add("hidden");
    }

    function isClippedByScrollAncestor(btn, rect) {
      let node = btn.parentElement;
      while (node && node !== document.body && node !== document.documentElement) {
        const cs = window.getComputedStyle(node);
        const oy = cs ? String(cs.overflowY || "") : "";
        const ox = cs ? String(cs.overflowX || "") : "";
        const clipsY = oy === "auto" || oy === "scroll" || oy === "hidden" || oy === "clip";
        const clipsX = ox === "auto" || ox === "scroll" || ox === "hidden" || ox === "clip";
        if (clipsY || clipsX) {
          const pr = node.getBoundingClientRect();
          if (clipsY && (rect.bottom < pr.top + 2 || rect.top > pr.bottom - 2)) return true;
          if (clipsX && (rect.right < pr.left + 2 || rect.left > pr.right - 2)) return true;
        }
        node = node.parentElement;
      }
      return false;
    }

    function positionPopover(btn) {
      if (!btn || !btn.isConnected) {
        hideAll();
        return;
      }
      const rect = btn.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) {
        hideAll();
        return;
      }
      if (
        rect.bottom < 0 ||
        rect.top > window.innerHeight ||
        rect.right < 0 ||
        rect.left > window.innerWidth ||
        isClippedByScrollAncestor(btn, rect)
      ) {
        hideAll();
        return;
      }
      pop.classList.remove("hidden");
      const pw = pop.offsetWidth || 320;
      const ph = pop.offsetHeight || 100;
      let left = rect.left + rect.width / 2 - pw / 2;
      left = Math.max(12, Math.min(window.innerWidth - pw - 12, left));
      let top = rect.bottom + 8;
      if (top + ph > window.innerHeight - 12 && rect.top - ph - 8 >= 12) {
        top = rect.top - ph - 8;
      }
      top = Math.max(12, Math.min(window.innerHeight - ph - 12, top));
      pop.style.left = `${Math.round(left)}px`;
      pop.style.top = `${Math.round(top)}px`;
    }

    function showFor(btn, pin = false) {
      clearShowTimer();
      clearHideTimer();
      if (!btn || !btn.isConnected) {
        hideAll();
        return;
      }
      if (activeBtn && activeBtn !== btn) {
        activeBtn.classList.remove("open");
        clearAria(activeBtn);
      }
      activeBtn = btn;
      if (pin) pinnedBtn = btn;
      btn.classList.add("open");
      btn.setAttribute("aria-expanded", "true");
      btn.setAttribute("aria-describedby", "lts-help-popover");
      titleEl.textContent = btn.getAttribute("data-help-title") || "Help";
      bodyEl.textContent = btn.getAttribute("data-help") || "";
      positionPopover(btn);
    }

    function scheduleHide() {
      clearHideTimer();
      hideTimer = setTimeout(() => {
        hideTimer = null;
        if (!pinnedBtn) hideAll();
      }, 140);
    }

    hideHelpPopoverFn = hideAll;
    isHelpPopoverOpenFn = () => !pop.classList.contains("hidden") && Boolean(activeBtn);

    document.addEventListener("mouseover", (ev) => {
      const t = ev.target instanceof Element ? ev.target : null;
      if (t && t.closest("#lts-help-popover")) {
        clearHideTimer();
        return;
      }
      const btn = t ? t.closest(".help-tip") : null;
      if (!btn || pinnedBtn) return;
      if (activeBtn === btn) {
        clearHideTimer();
        return;
      }
      // Switch immediately when moving from an already-open popover to another help tip
      if (activeBtn && activeBtn !== btn) {
        showFor(btn, false);
        return;
      }
      if (pendingBtn === btn) return;
      clearShowTimer();
      clearHideTimer();
      pendingBtn = btn;
      showTimer = setTimeout(() => {
        showTimer = null;
        pendingBtn = null;
        if (!pinnedBtn && btn.isConnected) showFor(btn, false);
      }, HOVER_DELAY_MS);
    });
    document.addEventListener("mouseout", (ev) => {
      const t = ev.target instanceof Element ? ev.target : null;
      const related = ev.relatedTarget instanceof Element ? ev.relatedTarget : null;
      const btn = t ? t.closest(".help-tip") : null;
      if (btn) {
        if (related && btn.contains(related)) return;
        if (pendingBtn === btn) clearShowTimer();
        if (!pinnedBtn && activeBtn && !(related && related.closest("#lts-help-popover"))) {
          scheduleHide();
        }
        return;
      }
      if (t && t.closest("#lts-help-popover")) {
        if (related && pop.contains(related)) return;
        if (!pinnedBtn && !(related && activeBtn && activeBtn.contains(related))) {
          scheduleHide();
        }
      }
    });
    document.addEventListener("focusin", (ev) => {
      const t = ev.target instanceof Element ? ev.target : null;
      const btn = t ? t.closest(".help-tip") : null;
      if (!btn) return;
      if (pinnedBtn && btn !== pinnedBtn) {
        hideAll();
      }
      if (pinnedBtn === btn) return;
      showFor(btn, false);
    });
    document.addEventListener("focusout", (ev) => {
      const t = ev.target instanceof Element ? ev.target : null;
      const btn = t ? t.closest(".help-tip") : null;
      if (!btn || pinnedBtn) return;
      const related = ev.relatedTarget instanceof Element ? ev.relatedTarget : null;
      if (related && (related.closest("#lts-help-popover") || related.closest(".help-tip"))) return;
      if (activeBtn === btn) hideAll();
    });
    document.addEventListener("click", (ev) => {
      const t = ev.target instanceof Element ? ev.target : null;
      const btn = t ? t.closest(".help-tip") : null;
      if (btn) {
        ev.preventDefault();
        ev.stopPropagation();
        if (pinnedBtn === btn) hideAll();
        else showFor(btn, true);
        return;
      }
      if (t && t.closest("#lts-help-popover")) return;
      if (pinnedBtn || activeBtn) hideAll();
    });
    document.addEventListener(
      "toggle",
      (ev) => {
        const det = ev.target;
        if (det && det.tagName === "DETAILS" && !det.open && activeBtn && det.contains(activeBtn)) {
          hideAll();
        }
      },
      true
    );
    document.addEventListener(
      "keydown",
      (ev) => {
        if (ev.key === "Escape" && (pinnedBtn || activeBtn)) {
          ev.preventDefault();
          ev.stopPropagation();
          hideAll();
        }
      },
      true
    );
    window.addEventListener(
      "scroll",
      () => {
        if (activeBtn && !pop.classList.contains("hidden")) positionPopover(activeBtn);
      },
      true
    );
    window.addEventListener("resize", () => {
      if (activeBtn && !pop.classList.contains("hidden")) positionPopover(activeBtn);
    });
    window.addEventListener("blur", hideAll);
    if (typeof MutationObserver === "function" && document.body) {
      const detachObserver = new MutationObserver(() => {
        if (activeBtn && !activeBtn.isConnected) {
          hideAll();
        }
      });
      detachObserver.observe(document.body, { childList: true, subtree: true });
    }
  }

  // ---------- Bootstrap ----------

  async function completeBootstrap({ skipInitialOverview = false } = {}) {
    if (bootstrapInFlight || state.bootstrapped || !authToken || state.sessionExpired || state.serverStopped) {
      return false;
    }
    bootstrapInFlight = true;
    try {
      const bootPromise = api("GET", "/api/bootstrap");
      const initialOvPromise = skipInitialOverview
        ? null
        : refreshOverview({ silent: true, force: true });
      const { data: boot } = await bootPromise;
      state.bootInitialized = Boolean(boot && boot.initialized);
      syncOverviewWideLayout();
      state.trayActive = Boolean(boot && boot.tray_active);
      setText(
        "footer-bg-note",
        state.trayActive
          ? "Closing this window hides to the system tray (fleet keeps running). Click Quit to stop the fleet and exit."
          : "Closing this window keeps the fleet running. Click Quit to stop the fleet and exit."
      );
      const quitBtnInit = $("btn-quit-gui");
      if (quitBtnInit) {
        quitBtnInit.title = "Stop fleet and quit LeftToSolve Fleet";
      }
      if (boot && boot.ui_prefs) {
        applyServerUiPrefs(boot.ui_prefs, { respectLocalDirty: true });
      }
      if (boot && boot.cargo_pack_settings && typeof boot.cargo_pack_settings === "object") {
        state.cargoPack.settings = Object.assign({}, boot.cargo_pack_settings);
        syncCargoPackSettingsCheckboxes(boot.cargo_pack_settings);
      }
      if (boot && boot.cargo_ready && typeof boot.cargo_ready === "object") {
        toggleHidden("deliver-cargo-ready-dot", !boot.cargo_ready.ready);
      }
      if (Object.keys(pendingUiPrefs).length > 0) {
        flushPendingUiPrefs();
      }
      if (boot && boot.workspace_root) state.workspaceRoot = String(boot.workspace_root);
      if (!state.overview) {
        tryHydrateCachedOverview(state.workspaceRoot);
      }
      renderGlobalBanners(boot);
      state.bootstrapped = true;
      if (initialOvPromise) {
        await initialOvPromise;
      }
      if (boot && !boot.initialized) {
        clearBootPending();
        switchTab("wizard");
      }
      await checkActiveProvisionJob(true);
      return true;
    } catch (err) {
      clearBootPending();
      if (state.sessionExpired) return false;
      if (!skipInitialOverview) {
        state.disconnected = true;
        state.pollFailureCount = 1;
        setText("sync-indicator", "Disconnected");
        showDisconnectBanner(
          "Could not reach the local GUI server (background services continue running). Retrying automatically...",
          { title: "GUI Server Disconnected", showRetry: true }
        );
        if (!err.handled) toast(`Bootstrap failed: ${err.message}`, "err");
      }
      return false;
    } finally {
      bootstrapInFlight = false;
    }
  }

  async function init() {
    initTheme();
    initPalette();
    initHighContrast();
    initSolversAutoCollapse();
    initUiOpacity();
    initBgAnimations();
    initRailResizers();
    initOverviewComposability();
    bindEvents();
    initHelpPopovers();
    initCrossTabSync();

    window.addEventListener("pagehide", () => {
      flushPendingUiPrefs({ keepalive: true });
    });
    window.addEventListener("beforeunload", (ev) => {
      flushPendingUiPrefs({ keepalive: true });
      if (state.settingsDirty && !state.serverStopped) {
        ev.preventDefault();
        ev.returnValue = "";
      }
    });

    // Silent, rate-limited frontend error telemetry (max 5/min, zero UI popups).
    const _clientErrTimes = [];
    const _reportClientError = (payload) => {
      try {
        if (!authToken) return;
        const now = Date.now();
        while (_clientErrTimes.length && now - _clientErrTimes[0] > 60000) {
          _clientErrTimes.shift();
        }
        if (_clientErrTimes.length >= 5) return;
        _clientErrTimes.push(now);
        const body = JSON.stringify(payload).slice(0, 1900);
        fetch("/api/dev/client-error", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-LTS-Token": authToken,
          },
          credentials: "same-origin",
          keepalive: true,
          body,
        }).catch(() => {});
      } catch (_e) {
        // Silent fail-open.
      }
    };
    window.addEventListener("error", (ev) => {
      _reportClientError({
        message: String((ev && ev.message) || "Window error").slice(0, 320),
        source: String((ev && ev.filename) || "").slice(0, 160),
        lineno: Number((ev && ev.lineno) || 0) || 0,
        colno: Number((ev && ev.colno) || 0) || 0,
        stack: String((ev && ev.error && ev.error.stack) || "").slice(0, 600),
      });
    });
    window.addEventListener("unhandledrejection", (ev) => {
      const reason = ev && ev.reason;
      const msg = reason && reason.message ? reason.message : String(reason || "Unhandled rejection");
      _reportClientError({
        message: String(msg).slice(0, 320),
        source: "unhandledrejection",
        stack: String((reason && reason.stack) || "").slice(0, 600),
      });
    });

    pendingBootstrapNonce = consumeBootstrapHash();
    if (pendingBootstrapNonce) {
      const ok = await exchangeBootstrapToken(pendingBootstrapNonce);
      if (!ok) return;
    } else {
      authToken = safeStorageGet(window.sessionStorage, SESSION_TOKEN_KEY);
      if (!authToken) {
        handleSessionExpired();
        return;
      }
    }

    await completeBootstrap();
    scheduleNextPoll();
  }

  if (typeof globalThis !== "undefined" && globalThis.__LTS_NODE_TEST_HARNESS__ === true) {
    globalThis.__LTS_TEST_EXPORTS__ = {
      state,
      applyRailGeometry,
      normalizeOverviewLayout,
      applyOverviewLayout,
      setOverviewWindowGeometry,
      promoteToFreeCanvas,
      snapDragPosition,
      snapResizeEdges,
      reflowFreeCanvasPositions,
      renderPoolsList,
      toggleOverviewWindowCollapse,
      moveHarnessGroupToGutter,
      saveOverviewLayout,
      resetOverviewLayout,
      renderSideFeeds,
      readSettingsFormPayload,
      populateSettingsForm,
      renderPrompts,
      renderPromptsRuntimeState,
      jumpToWorkerPrompt,
      jumpToOverseerPrompt,
      normalizePoolForEditor,
      makeSmartPoolName,
      poolLaunchModeSummary,
      buildPoolChangeImpact,
      splitReplacedPool,
      openFleetModal,
      renderFleetModal,
      addFleetModalPool,
      saveFleetModal,
      isSettingsRemoteOnly,
      syncLocalOnlyControlsVisibility,
      saveWizardStep1Backend,
      buildWizardBackendPayload,
      renderReloadImpact,
      renderWizardDoctor,
      renderWizardSummary,
      stopEntireFleet,
      ensureFleetUnpausedForStart,
      consumeBootstrapHash,
      pollProvisionJob,
      renderOverview,
      setOverviewHarnessView,
      getConfiguredHarnesses,
      clearBootPending,
      syncOverviewWideLayout,
      tryHydrateCachedOverview,
      formatFeedEvent,
      initHelpPopovers,
      resetWorkspaceUiState,
      saveUiPrefsToServer,
      applyServerUiPrefs,
      getCliOverseerCounts,
      resolvePauseState,
      resolveBlockedExternal,
      applyBgAnimations,
      initBgAnimations,
      toggleBgAnimations,
      applySolversAutoCollapse,
      initSolversAutoCollapse,
      toggleSolversAutoCollapse,
      bindEvents,
      toggleSolverHarnessGroup,
      openCargoModal,
      setCargoStep,
      runCargoScan,
      runCargoPrepare,
      runCargoUpload,
      addCustomCargoItem,
      renderCargoModal,
      openLoadCargoModal,
      loadCargoPackStatus,
      runCargoPackCheck,
      runCargoPackLoad,
      renderCargoPackCard,
      renderArmadaOverview,
      renderArmadaTab,
      updateCargoPackAutoSettings,
    };
    return;
  }

  document.addEventListener("DOMContentLoaded", init);
})();

// Decorative Overview flight. No network, solver state or game clock outside this view.
(() => {
  "use strict";
  const live = document.getElementById("ov-live-content");
  const panel = document.getElementById("panel-overview");
  if (!live || !panel || typeof ResizeObserver !== "function") return;

  // Waypoints are time, horizontal and vertical framing, and distance from camera.
  // The outer ten units on each side fit the actual gaps around the feed rails.
  const period = 120;
  const routes = [
    [
      [0,5.2,91,1.16],[19.9,10,14,.74],[23,35,29,1.32],[26,47,73,.86],[29,64,86,.55],
      [31.5,87,69,.92],[34,85,31,1.42],[36.7,66,21,.95],[39,65,56,.66],[41,83,78,.48],
      [43,95,65,.54],[45.4,97,50,.95],[47.5,98,23,1.46],[50,87,18,1],[53,76,33,.59],
      [56,87,72,.83],[58,94,90,1.26],
      [77.8,87,14,.7],[81,65,29,1.34],[84.5,55,68,.85],[87,19,58,.53],[88.9,5,25,.78],
      [90.6,2.2,34,1.4],[92.3,5.6,48,.98],[94.8,8.2,80,.59],[97,20,90,.43],
      [100,42,60,.91],[103,11,35,1.38],[105,3,39,.7],[107,7.8,61,.52],[110,21,86,.8],
      [113,30,59,1.4],[115,13,47,.79],[117.2,7,68,.53],[118.8,7.4,89,.61]
    ],
    [
      [0,1.2,83,1.4],[18.75,1.94,23.5,.96],[19.35,.95,27.5,.82],[19.95,2.2,35,.58],[20.65,5,36,.46],[21.3,5.7,29.4,.55],
      [21.9,3.56,27,.78],[22.6,3,36.8,1.03],[23.3,5,49.5,.79],
      [24.4,7.7,57,.53],[27,5.6,85,.68],[29.4,20,70,1.15],[32.3,21,15,1.33],
      [34.5,4.5,19,.75],[36.2,2.4,28,.51],[38,7,43,.72],[40,9,69,1.34],[42.6,2.8,84,1.13],
      [45.2,3,56,.64],[47,11,48,.48],[50,13,75,.95],[52.1,4,73,1.49],[54,12,48,.86],
      [56.2,47,57,.51],[58.3,84,89,.63],
      [78.2,78,37,1.28],[80,63,73,.88],[83.1,37,86,.58],[86,9,68,.87],[88.1,4,41,1.22],
      [89.7,6.7,37,.63],[91.8,8.7,49,.49],[93.5,13,68,.6],[96,32,58,.91],
      [99,46,24,1.4],[102,22,22,.8],[105,11.5,52,.5],[106.3,9.4,40,.94],[107.3,3.3,30,1.25],
      [109.4,9,15,.74],[112,16,33,.56],[115,6.7,56,.92],[117.4,2.2,71,1.39],[119,1.1,77,1.05]
    ],
    [
      [0,13,84,.84],[20,18,38,1.28],[22.4,60,66,.66],[25,93,19,.53],[27,86,25,1.04],
      [29.3,93,35,.64],[31.2,98,49,.5],[33.2,96,80,.8],[36.5,79,67,1.26],[39,85,29,.85],
      [41,98,43,.52],[42.8,94,80,.7],[44.6,91.6,63,1.31],[45.5,91,55,.97],[47,80,27,.55],
      [50,42,26,.78],[52.7,47,73,1.46],[55,84,88,.88],[56.8,98,72,.53],[58.5,99,85,1.01],
      [76.77,98.15,22.9,1.33],[77.46,99,26.3,1.04],[78.2,97.1,34,.78],[78.9,94,34.8,.55],[79.5,93.4,27,.62],
      [80.2,96.4,24.5,.87],[81,97,34.5,1.31],[82,95.2,42,.84],[84,92,54,.52],
      [86,98,75,.69],[89,83,86,1.02],[91,68,55,1.35],[94,80,18,.84],[96,96,27,.56],
      [97.9,97.5,70,.64],[99.6,92.4,64,1.19],[101.6,87,41,1.46],[103.6,95,27,.79],
      [106.5,98,52,.5],[109,92,77,.85],[111.8,96,75,1.18],[113.6,93,54,.85],
      [115,82,35,.53],[117.4,44,48,.75],[119,20,71,1.29]
    ]
  ];
  // Shared beats in each climb. Let the wings widen, tuck in and trail by
  // slightly different amounts instead of copying the leader's movement.
  const climbs = [[0,0],[58,1]];
  // The long pass dives, levels out for the volley and pulls up. On side
  // passes the V crosses the open bay twice, banking between firing runs.
  // Each point is seconds, fraction of available width and fraction of height.
  const crossing = [
    [0,.895,.50],[2,.84,.66],[3.45,.81,.30],[5.8,.64,.68],
    [7.4,.55,.35],[9,.54,.25],[10.2,.48,.63],[11.6,.37,.43],
    [13.1,.32,.24],[14.6,.31,.67],[16.8,.18,.39],[18,.12,.55],[19.4,.08,.34]
  ];
  const banking = [
    [0,.29,.52],[1.6,.57,.15],[3,.90,.65],[4,.75,.85],
    [5.9,.20,.49],[7,.09,.14],[8.3,.39,.06],[9.85,.91,.66],
    [11.55,.57,.16],[12.65,.19,.27],[14,.53,.76],[15,.86,.83],
    [16.8,.33,.33],[17.9,.11,.56],[19.4,.17,.45]
  ];
  // In portrait lanes reverse the climb between salvos so the pilots
  // pass the vertical equation only after it clears.
  const climbing = [
    [0,.48,.74],[1.7,.87,.32],[3.5,.17,.91],[5.2,.67,.78],
    [6.6,.82,.64],[8.8,.14,.08],[10.3,.47,.22],[11.9,.85,.36],
    [13.6,.35,.85],[14.85,.15,.95],[16.75,.79,.62],[19.4,.18,.14]
  ];
  function arc(path,t) {
    const i=path.findLastIndex(k=>k[0]<=t);
    const a=path[i], b=path[i+1], prev=path[i-1]||a, next=path[i+2]||b;
    const duration=b[0]-a[0], u=(t-a[0])/duration, v=1-u;
    const pos=k=>mix(a[k],b[k],u*u*(3-2*u))+duration*u*v*(
      v*(b[k]-prev[k])/(b[0]-prev[0])-u*(next[k]-a[k])/(next[0]-a[0]));
    return {x:pos(1),y:pos(2)};
  }
  const echelon = [
    // Time, altitude, drift, half span, lag, camera distances for each climb.
    [2,82,0,1.48,1.35,[.72,.93,1.17],[1.02,.63,.87]],
    [4,75,-.025,1.23,1.14,[.41,.63,.54],[.62,.52,.77]],
    [6.6,67,.025,1.38,1.21,[.62,.49,.88],[.44,.78,.54]],
    [9.1,57,.10,1.57,1.03,[1.26,.86,.60],[.92,1.24,.73]],
    [11.6,49,.025,1.28,1.22,[.91,.53,.45],[.57,.93,1.22]],
    [14,40,-.085,1.08,1.48,[.56,.75,.88],[.91,.54,.76]],
    [16.6,31,-.03,1.44,1.15,[.43,1.16,.63],[1.24,.78,.45]],
    [18,24,0,1.63,1.36,[.55,1.28,.91],[.76,.96,.74]]
  ];
  const rows = [
    ["E","=","m","c²"], ["eⁱπ","+","1","=","0"], ["a²","+","b²","=","c²"],
    ["2³","=","8"], ["3²","=","9"], ["π","×","2","=","τ"],
    ["F","=","m","a"], ["φ²","=","φ","+","1"], ["C","=","2","π","r"],
    ["0!","=","1"], ["x²","+","y²","=","1"], ["V","=","I","R"],
    ["F","=","−","k","x"], ["√4","=","2"], ["i²","=","−1"],
    ["A","=","π","r²"], ["p","=","h","/","λ"], ["8","÷","2","=","4"],
    ["1","+","1","=","10₂"], ["6","×","7","=","42"]
  ];
  // First shot, side, altitude, shooters, equation. Some passes are crossfire.
  // The stacked waves are listed from the closest equation to the farthest.
  const raids = [
    [4,0,34,[0,1,2],[1,2,0]], [10.55,0,29,[1,2],4], [15.45,0,17,[0],3],
    [23.25,0,80,[1],6], [29.3,1,73,[2],7], [36.25,0,67,[1],8],
    [43.8,1,29,[0,2],5], [51.6,0,38,[1],9],
    [62,1,35,[0,1,2],[10,11,12]], [68.55,1,29,[0],13], [73.45,1,17,[1,2],14],
    [82.1,1,76,[2],15], [90.6,0,75,[0,1],16], [98.25,1,31,[2],17],
    [105.25,0,79,[0],18], [112,1,34,[2],19]
  ];
  const colors = ["#ffb42c","#38cfff","#ff57bb"];
  const trails = ["#4bcbff","#9874ff","#fa83e4"];
  const clamp = (v,lo=0,hi=1) => Math.min(hi,Math.max(lo,v));
  const mix = (a,b,u) => a+(b-a)*u;
  const smooth = (a,b,t) => { const u=clamp((t-a)/(b-a)); return u*u*(3-2*u); };
  const angle = (x,y) => Math.atan2(x,-y);
  const delta = a => Math.atan2(Math.sin(a),Math.cos(a));
  const tau = 2*Math.PI;
  const art = new Image();
  art.src = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAA0gAAByYCAMAAABJkc/hAAADAFBMVEVMaXH/Vrn/Ys7/tCv/syo50P//V7r///9G2///sSs4z/820P//Vrz/Xbk41v84z///V7z/sSP/V7g4zP//Vbn/V7z/Urj/sDI1zf9K2f//siw40P//zDP//105yv//WrL/f2D/si9V//9D2v9A0v9d////o///sjD/pi3/Wbo70v//VbY2zv//siw40v//V7n+kUj/szD+SNr/rCX/z0D/tCz/sSb/siv/si3/XLk4zP//pzc90P8/v///tib/tzP/U7j/W8E40P//Uqz/Vrr/uDT/ujD/b8//sDH/Vbr/Vrr/tCo3zv//Vbw3zf880v82z///U7c4zv88wv82zf82z/81z///tCn/tSv/qjj/Vrn/sy3/WLr/qjD/tSg44v86zf870v/+sS3/tCr+Vbr/WLr/Vbv/V7c3zv//syr/Vbf/Vbs4zP//Vbr/Vrr/siw3zP/+Vro3z///syr/Var/V7n/syv/Vbv/Vrr/si1W1v//vkz/sys4zv//sS45zv//Vrv/syr/csU4zf7/ZsA3zv8/yP607P7+yWz/syr/mNT/Wr7/siw9yv//V7Y4zv82zf7/U7X+WLr/V7j/Vbn/ti3+tCr+Vrj+sSz+rS04zv43zv//syz/V7v/0H5K0v82zv84zP44zf+F4f/+4q81zf/+ic7/V7r/ukD/sSj+syv/tCz/siz/syv+v+N03f44z///tCuZ5v//4vP/8dr/2JPc9v//qdwQCSLaOBoIBiH/////+u81VOXKEVn//ef/9rH/rB76YxmUFEnq//+7+/8iyP//9fsXePklIZT/QHwTFEfyGFRkD1z/5YD/3ug5U6J/6f//vNMFamedsuEQ36IgOItl/6tcd609/5QQD0xVJrkiRLr/UDUgJ136/f///P+03f/K/+L/8eSVvN4VJVsIZ0kZDVYJEksNDz7/3kZEZrOez//lvP9R//L/p8T/OXkSlf8ILzbz/f8bkP8g7//6Wf8j+///vEP/fsxX3P9Beur/3f/Y//+WSfnK//+oOVzqAAAAuHRSTlMAPQo9NR8uAQomMCQkEBI1NRceKSonGxE5Bh8+CgImFwQpBA4WAgIPCxItFRg6GjoHLwcaBXchYjEhPA0hEC4ZDhliDGITHQUjommioktLEYUwWxWXi1ZWSQmETlYVKwlOMziyzUZ4IHiETpd0jnSOsjhGWwlbcbK/atjYxb9MaomJ2MrVfRzu35XjM70dQ8a2NHCrnkPKtrYcz499fePVnnCr4+5D38bVRc9nq5ju32ee6Pf36PfomxYe0AAAAAlwSFlzAAALEgAACxIB0t1+/AAAy15JREFUeNrs3Xu8XHV98Pt9cvo0j/YAigdpBWpUbq0oMdzvl0CCKBeJJAQSg2C4GQIkIRSxXFTQSkFFUamgoqJSvGDP6em+sDeQCCSQcDscTkouynlyChKBpMdqW/v0Oa/X/F7791pZa2b2mpk1a2bPfr//6GtnnNnfrLV+H5q1stZOXx8kTJ48eY+KKRXh68mTJ5cwd6+99npnwl577VXO3L0rwvaGr0uYi5CEBEISEu2zxx57HHjggVOnTp07d+7uFftWhK/nzp07derUAw88cI899ih2bmjmT/7kTxYsWPBfMxYsWPAnf/In4T3Fzt17771nzpw5bdq0ZcuWTcpYtmzZtGnTZs6cuffee1sbCElICElIjKMzoilTpkydOjWUc8QRR+xawxFHHBG6mjp16pQpU1o8i5g8eXLoJwTzrne966ijjjrttNN2TDjttNOOOuqod73rXeE9oajW506ZMmXatGmTJk2aPn36scceu8MOO/xZxg477HDsscdOnz590qRJ06ZNa317EZKQhISQhEQJ50UhodDPiSeeOH/+/DdXHJMQXpk/f/6JJ54Yigo5NX2+FBMK/ey4446zZs3ac88998vYc889Z82ateOOO8aiQk5NnxeFhGI/7373u99ecVxCeOXd7353LCrk5HwJIQkJIQmJrj01OvDAA+fOnRsTevOb33zAAQfccccdM2bMeFvFwRXh6xkzZtxxxx0HHHDAm9/85pjT3LlzDzzwwIZOHsKp0YIFC971rneddtppe1a8973vvemmm/7LqCMr4i9vuumm9773veGdp5122rve9a4FCxY0erI0efLkmTNnLlu2bPr06bGft1bsvPPOF1YcVhG+3nnnncP/GouaPn36smXLZs6c6WQJIQkJIQmJLqxo33333WeffWJCM2bMOPjgg0866aQ3jHpHRfzlSSeddPDBB8+YMSPmtM8+++y77775W5o8eXI8Ndpxxx1DQqGcP6r404q3VISvw+uhq5DTjjvuGE+W8s+dOXPmpEmTwnlRSGjnnXc+7LDD/peKXTLC64cddlgo6u1vf3s4X5o0aZKWEJKQEJKQ6KqKpk6duu++++66667z588/5phjkgm94x3v+MhHPnL00Ue/L+Hoo4/+yEc+EqKKOR1zzDHz58/fdddd991336lTp465tmJFRx111KxZs/bbb79bbrklJBTi+fOKNyaEV0JUIadbbrllv/32mzVr1lFHHZWzpcmTJ0+bNm369Ok77LDDu9/97uOOOy4mtMsuu/yvFX+YEV4PRYWcjjvuuHe/+9077LDD9OnTp02bpiUhCUlICKknQxoaGrI0x+PZ0a677hpOjd72treFhEI/h1b8QUZ4PRQVcnrb294WTpZCS/XPlGJF4ZJ3ODUKCcV+PvrRj+6U8dGPfjQWFXKKJ0unnXbamC2Fs6N4yfutb33rhRdeGBP6wz/8ww996EM333zzmzJuvvnmD33oQ6GokNOFF1741re+NV4KL/hMSUhCEpKQhCQkIdG4bEXhvCgk9Ad/8AfnnXfee97znv854z3vec95550Xijr66KPD+VK2pVpz3/nOd4azo2RF4bzojW9840477fTHFYdX7FYRvg6v77TTTiGnt7zlLcmWwplSnXtY41XvZEUxoTe96U1XXHHF/vvv/z9l7L///ldcccWb3vSmmFOypXgdXEhCEpKQEFIvhTQ0NPTiiy9qabzYY4895s6du88++8yfPz9Z0fve975kQrfffvtZZ5117bXXnlNx7bXXnnXWWbfffnsyp/e9733JlubPn7/PPvvMnTu36hNK8S7VWbNmJSsK50Whn9122+2ee+5ZsmTJqaeeem7FqaeeumTJknvuuSdE9cd//MfhfCnZ0qxZs+I9rNm5e++997Jly6pW9KUvfSkmdOutty5cuPCUU065pOKUU05ZuHDhrbfeGnP60pe+VLWlZcuWFfOEkpCEJCQhCUlIQqLxC99Tp0494ogjTjzxxGOOOSZVUUjo3nvvPeecc+bMmbN06dJDEpYuXTpnzpxzzjnn3nvvDTmlWjrmmGNOPPHEI444InuLQ7jwHe5S3W+//ZIVhVOj3XbbbcmSJeeee+7s2bPPOOOM4xPOOOOM2bNnn3vuuUuWLNltt93iyVJsab/99gv3sGYvgscbGv7sz/7suOOOixWFU6OQ0MKFCy+55JJ58+ZdeeWVJyRceeWV8+bNu+SSSxYuXBhyCidLsaXjjjsuXAQv5hYHIQlJSEISkpC6IKSNGzcODQ298sorQ0NDGzduLHlZ/OIXv+jIcvzlL3/ZPW384z/+4/8z6h//8R/rv3nKlCm77757uPA9Y8aMk046KVXRWWedNWfOnEMOOeTqq69evnz5QQnLly+/+uqrDznkkDlz5px11lmplk466aQZM2aEi+C77777lClTshe+ww0Nt9xyS7aiU089dfbs2ccff/x111139913L1q06KKKRYsW3X333dddd93xxx8/e/bsU089NdvSLbfcEm9xSJ0mTZkyZdKkSeHpo5133jmeHcWKTjnllHnz5p1wwgknn3zybbfdtnjx4gsqFi9efNttt5188sknnHDCvHnzTjnllNhSPFPaeeedwxNKkyZNSm2vkIQkJCEJSUjjOqTf//735Yf0i1/84te//nX5Lf3yl7989dVXu6SlVEVjhhRPkA444ICDDz74DW94w9FHHx0ruvbaa5cuXXrfffctX778zjvvvPjii2+44YbLKm644YaLL774zjvvXL58+X333bd06dJrr702tnT00Ue/4Q1vOPjggw844IB4mpScG06Qwg0NRx55ZLhLNVz1DhWdccYZ999//6JFi2688cbTTz/9zITTTz/9xhtvXLRo0f3333/GGWfElj760Y+Ge1iPPPLIcItDOE1Kzp02bdqxxx4bLnwfdthhu+yyS7jqHSu68sorTz755MWLF991111nn3329ddff2nF9ddff/bZZ991112LFy8++eSTr7zyythSuA6+yy67HHbYYeEi+LHHHjtt2jQhCUlIQhKSkMZRSLWubj///PNDo55//vmGPiukwiuqH9Iee+yROkH6yEc+cuihh5533nnh7Gjp0qVXX331QQcddPHFF1922WU//vGPf/azn32g4mc/+9mPf/zjyy677OKLLz7ooIOuvvrqpUuXhjOl884779BDD/3IRz6SOk2K9zck71UNF77DXarJiq677rqLLrro9NNP/8Y3vvHhD3/429/+9gcrvv3tb3/4wx/+xje+cfrpp1900UXXXXddsqVwD2u4CJ69e3XvvfcO96omT5A+9KEPXXHFFcmKLrjggrPPPvvSSy/9+Mc//pWvfOX9FV/5ylc+/vGPX3rppWefffYFF1yQbOmKK66IF8HDaVK4ezXX/Q1CEpKQhCQkIXVHSC+++GL9iuq0VPWzhYT02muvdSSk119/veMhVa2ofkjhMaSqJ0j33nvvnDlz7rvvvoMOOuiGG274q7/6qw984AM/+tGPzj///K9XnH/++T/60Y8+8IEP/NVf/dUNN9xw0EEH3XfffXPmzLn33nurniYlH0wKIe24447JE6Sddtrp8MMPX7JkyezZs++///5Q0Yc//OEPfvCD3/nOdy6//PIvVlx++eXf+c53PvjBD374wx8OLd1///2zZ89esmTJ4YcfvtNOOyVPk3bcccdkSPHx8uQJUrjwvXDhwnnz5oWKrr/++o9//OPvf//7v/zlL1911VVfq7jqqqu+/OUvv//97//4xz9+/fXXh5bmzZu3cOHCeBE8nibFx86FJCQhCUlIQhoXIdW6JzW8/sKocPdq1XOkwlsKZ0chpF//+telLd9wdhRCevXVV7uton/6p38a89r3/Pnz77jjjnBPQzxBOueccw455JDly5dffPHFoaLzzz//r//6rz/5yU9+teKTn/zkX//1X59//vmhpYsvvnj58uWHHHLIOeecE0+Twv0Nd9xxx/z585NXwMO171mzZt10003xnoZwgnTuuecef/zxixYtihVdfvnlf/mXf/mFL3zh0xVf+MIX/vIv//Lyyy+PLS1atOj4448/99xz42lSuL/hpptuCg8mxSvgyWvfqROkSy655IQTTli8ePHZZ58dKrrqqqv+4i/+4gc/+MHHKn7wgx/8xV/8xVVXXRVaOvvssxcvXnzCCSdccsklqdOkBq6AC0lIQhKSkITUxSHFiv7fUbVaaj2k7InQL7Y35vubPh3KvpI05vtLrqhOSJMnT547d2689h1+FuShhx76nve85/bbb58zZ87VV1995513XnbZZbGiv/3bv/3hD394TcUPf/jDv/3bv40tXXbZZXfeeefVV189Z86c22+//T3veU+4Av6GN7whXgGfO3fu5IoFCxakrn2Hexruueee2bNnX3fddTfeeOM3vvGNWNHf/M3ffOtb3/pExbe+9a2/+Zu/iS194xvfuPHGG6+77rrZs2ffc8898f6G5BXwBQsWhLnhCfPkte+bb755//33v/XWW8MJ0l133XXppZfGij72sY995jOf+VTFZz7zmY997GOxpUsvvfSuu+4Kp0m33nrr/vvvf/PNN6eugC9btmyMp5KEJCQhCUlIQuqOkF555ZVsCflDevHFF1955ZUCQwonSC+Pyp4mtSmkcIL00qjsaVIJIdWv6J//+Z/z3NYQnjAP177jPQ3hBOnHP/7xj370o1DRNddc87nPfe6bFZ/73Oeuueaa0NKPfvSjH//4x+E0Kd7fEK+Av+1tb0ve3LDXXnuFJ5HCE+apa99nnHHG3XffHU6QvvOd74SKPvGJT/z0pz/9bsVPf/rTT3ziE6Gl73znO+E06e677z7jjDNSV8DDM+fhqaS99tor3NYQnkS68MIL47Xv8Gz5lVdeedttt4UTpC9/+cuhok996lPf//73P1/x/e9//1Of+lRo6ctf/nI4TbrtttuuvPLK8OR5vAJ+4YUXxqeSxri5QUhCEpKQhCSk7ghpY0X9iuq0lP14o1577bVUJy+//HIcGlqq8/6mvf7666lOXnrppTg3tFTn/a0UUmxFyZDiDw8KT5iHx5AOOeSQcE/Dz372s/PPP/+Tn/zkD3/4w8997nN///d//72Kv//7v//c5z73wx/+8JOf/OT555//s5/9LNzfcMghh4QHk8Iz5/HHCcWQ4m0NMaTwhPnhhx9+6qmnhmvfZ5555re//e3LL7/8C1/4wre+9a2f/vSnf/d3f/fZir/7u7/76U9/+q1vfesLX/jC5Zdf/u1vf/vMM88MV8BPPfXUENIb3/jGGFK8uSGGFH54UDKkU045JVz7vv7667/yla9cddVVP/jBDz7zmc98//vf/4d/+IefVPzDP/zD97///c985jM/+MEPrrrqqq985SvXX399uAIebl1NhhR+nJCQhCQkIQlJSOM0pHivaq2QUnevth7Stm3bsidIqZCSp0nJ97di69at2ROkVEjJ06Tk+5sIqX5LrVQUfp5O+KdcjjnmmIMPPjj+8KB4W8NBBx0Urn1//etf/+pXv3rNNdd885vf/N73vve/V3zve9/75je/ec0113z1q1/9+te/Hq6Ah5DCzQ3xxwkdfPDBIaR99913ypQpyZCOPPLI+MOD4m0NF1100ZlnnvnBD37wi1/84qc//elPfOIT3/3udz/72c/+HxWf/exnv/vd737iE5/49Kc//cUvfvGDH/zgmWeeedFFF8WbG+KPEzryyCOTIcWfH3Tccccl71iNtzVccMEF4dr31772tXCC9PnPf/4nP/nJ/1bxk5/85POf/3w4Tfra174WroBfcMEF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";

  const layer = document.createElement("div");
  layer.className = "fleet-sky";
  layer.setAttribute("aria-hidden","true");
  live.prepend(layer);
  function surface() {
    const canvas = document.createElement("canvas");
    layer.append(canvas);
    return canvas.getContext("2d");
  }
  const ships = routes.map(surface);
  const effects = surface();
  if (!effects || ships.some(g=>!g)) { layer.remove(); return; }
  let width,height,dpr,hull,margins,tracks,waves,active,screenKey,shelf,fields;
  let stamp = 0, elapsed = 0, frame = 0, lap = 0;
  function size(g,w,h) {
    const c=g.canvas;
    c.width=Math.ceil(w*dpr);
    c.height=Math.ceil(h*dpr);
    c.style.width=w+"px";
    c.style.height=h+"px";
    g.setTransform(dpr,0,0,dpr,0,0);
  }

  // Alternating near and far turns, in seconds. Each pilot passes through
  // the middle on a different beat, including during the shared volleys.
  const depthTurns=[
    [4,10,18.8,25,31,38,42,49,55,63,69.5,76,83,91,95,100,110,116],
    [9,12.5,15.5,21,27,32,39.5,45,48,52,57,65,74,83,88.5,98,106,118],
    [0,4,12.5,18,23,30,35,42,48,57.5,64,73,81,88,96,103,110,116]
  ];
  const depthScale=.70;
  // Frame the waypoints in the open lanes, then fly a 3D spline through them.
  function makeTrack(route,id) {
    const side=[0,-1,1][id], wingspan=hull*(id ? .81 : 1);
    const attacks=raids.filter(([start,,,team])=>team.includes(id) &&
      !climbs.some(([begin])=>start>=begin && start<begin+19.4));
    const clearance=Math.min(...margins)*.49;
    const near=wingspan/Math.max(hull,Math.min(clearance,shelf ? shelf.gap*.36 : height*.19));
    if (shelf) {
      const approach=[
        [[115,47,53,1.3],[118,76,77,.64]],
        [[114.5,36,75,.67],[117.5,65,38,1.28],[119,85,43,1.03]],
        [[115.7,98,33,.56],[118,99,66,1.07]]
      ];
      route=[...route.filter(([t])=>t>0 && t<114),...approach[id]];
    }
    const p=route.map(([t,x,y,distance])=>{
      const [l,r]=margins, z=Math.max(near,distance);
      const edge=(u,span)=>mix(Math.max(0,19-.15*span),span,u/10);
      const px=x<10 ? edge(x,l) : x>90 ? width-edge(100-x,r) : l+(x-10)*(width-l-r)/80;
      const pad=wingspan*.65/z;
      return {t,x:clamp(px,pad,width-pad),y:y*height/100,z};
    });
    if (shelf) {
      p.push({t:0,x:width*[.895,.92,.955][id],y:shelf.y+[.04,-.30,.30][id]*shelf.gap,
        z:Math.max(near,[1.23,.82,1.31][id])});
    }
    for (const [start,right] of climbs) {
      const low=shelf && !right;
      const span=margins[right], center=right ? width-span/2 : span/2;
      const sweep=[.834,.754,.653,.548,.445,.345,.225,.134];
      echelon.forEach(([dt,alt,drift,spread,lag,leftZ,rightZ],i)=>{
        const depths=right ? rightZ : leftZ;
        const z=Math.max(near,depths[id]);
        // Far wings tuck in. A near wing needs room to clear the lead's tail.
        const spacing=hull*(.52/Math.max(near,depths[0])+.48/z);
        const rear=side ? spacing*(lag+.11*side*Math.sin(dt)) : 0;
        const step=side*Math.min(spacing*spread,low ? shelf.gap*.27 : span*.295);
        const pad=.67*wingspan/z;
        const across=center+span*drift*(right?-1:1)+step;
        const x=low ? width*sweep[i]+rear : clamp(across,pad,width-pad);
        const y=low ? shelf.y+drift*.63*shelf.gap+step : Math.min(height*alt/100+rear,height-1.23*pad);
        p.push({t:start+dt,x,y,z});
      });
    }
    p.sort((a,b)=>a.t-b.t);
    const n=p.length;
    p.forEach((v,i)=>{
      const a=p[(i+n-1)%n], b=p[(i+1)%n];
      const before=(v.t-a.t+period)%period, after=(b.t-v.t+period)%period;
      for (const k of ["x","y"]) {
        const u=(v[k]-a[k])/before, w=(b[k]-v[k])/after;
        v["d"+k]=(u*after+w*before)/(before+after);
      }
      // Monotone depth tangents keep the nearest pass in front of the camera.
      const approach=(v.z-a.z)/before, depart=(b.z-v.z)/after;
      v.dz=approach*depart>0 ? 2*approach*depart/(approach+depart) : 0;
      // Limit lateral overshoot when a long crossing leads into a tight turn.
      const limit=1.5*Math.min(v.x,width-v.x)/Math.max(before,after);
      v.dx=clamp(v.dx,-limit,limit);
    });
    const last={...p[0],t:period};
    const turns=depthTurns[id];
    const closest=Math.max(near-.03,.27), farthest=Math.max(.925,near*1.85);
    const midpoint=(closest+farthest)/2;
    const camera=d=>depthScale*mix(midpoint,Math.max(near,d),.60);
    const track=time=>{
      const t=(time+period)%period;
      let i=0;
      while (i+1<n && p[i+1].t<=t) i++;
      const a=p[i], b=p[i+1]||last, duration=b.t-a.t;
      const u=(t-a.t)/duration, v=1-u, f=u*u*(3-2*u);
      // Interpolate (x*z, y*z, z) in camera space before the perspective divide.
      const h=duration*u*v, za=(1-f)*a.z+h*v*a.dz, zb=f*b.z-h*u*b.dz;
      const z=za+zb;
      const pos=k=>(za*a[k]+zb*b[k]+h*(v*a.z*a["d"+k]-u*b.z*b["d"+k]))/z;
      // Apply the depth curve after projection, preserving the screen route.
      const j=turns.findLastIndex(at=>at<=t);
      const from=j<0 ? turns.at(-1)-period : turns[j];
      const to=turns[j+1] ?? turns[0]+period;
      const phase=smooth(from,to,t);
      const distance=mix(closest,farthest,j%2===0 ? phase : 1-phase);
      const x=pos("x"), y=pos("y");
      const space=Math.max(1,Math.min(x,width-x,y,height-y));
      const depth=camera(mix(distance,z,.10));
      const pose={x,y,z:Math.max(.56*wingspan/space,depth)};
      for (const [start,right] of climbs) {
        const age=t-start;
        if (age>0 && age<19.4) {
          flyFormation(pose,side,t,age,right);
          return pose;
        }
      }
      // Give solo and paired shooters a running start, then peel out of the
      // shot line. The same track is used by the guns and the renderer.
      for (const [start,right,,team,row] of attacks) {
        const age=t-start;
        if (age> -2 && age<3.6) {
          strafe(pose,age,right,row,team.length===1 ? 0 : team[0]===id ? -1 : 1);
          break;
        }
      }
      return pose;
    };
    track.front=camera(closest);
    return track;
  }

  function strafe(p,age,right,row,wing) {
    const field=fields[right], span=field.span, depth=field.bottom-field.top;
    const mixIn=smooth(-2,-.48,age)*(1-smooth(1.85,3.6,age));
    const u=clamp((age+.67+.12*wing)/2.94), turn=Math.sin(Math.PI*u);
    const diagonal=row%2 ? u : 1-u;
    const bow=(row%4<2 ? 1 : -1)*turn;
    if (field.pocket && depth<9*hull) return;
    if (field.pocket) {
      const x=span*(.16+.64*diagonal);
      const y=field.top+depth*(.5+.24*bow+.14*wing+.14*Math.sin(row)*Math.sin(2*Math.PI*u));
      p.x=mix(p.x,right ? width-x : x,mixIn);
      p.y=mix(p.y,y,mixIn);
    } else {
      // Keep the existing solo route and add a curved lateral dodge.
      const pad=.58*hull/p.z;
      const x=p.x+Math.min(2.6*hull,span*.22)*bow*(right?-1:1);
      const y=p.y+Math.min(2*hull,depth*.18)*(2*diagonal-1);
      p.x=mix(p.x,clamp(x,pad,width-pad),mixIn);
      p.y=mix(p.y,clamp(y,field.top+pad,field.bottom-pad),mixIn);
    }
  }

  // Steer the centre of the V through the space below the feeds. The wings
  // open on each attack and bank independently as they change direction.
  function flyFormation(p,side,t,age,right) {
    const low=shelf && !right, field=fields[right];
    const floor=low || (shelf && shelf.gap>=height*.45);
    const tight=field.pocket && field.bottom-field.top<9*hull;
    const top=floor ? field.floorTop : tight ? 0 : field.top;
    const depth=(tight ? field.top : field.bottom)-top;
    const span=low ? width : floor ? Math.max(field.span,width*.54) : tight ? margins[right] : field.span;
    const lead=side ? tracks[0](t) : p;
    const size=hull/lead.z, pad=.56*(side ? .81*hull : hull)/p.z;
    const blend=smooth(0,1.85,age)*(1-smooth(17.65,19.4,age));
    const path=low ? crossing : span<210 ? climbing : banking;
    const route=arc(path,age);
    const cross=low ? depth : span;
    const rim=Math.min(cross*.41,1.52*size);
    const x=low ? width*route.x : mix(rim,span-rim,route.x);
    const y=low ? mix(rim,depth-rim,route.y) : mix(.65*size,depth-1.85*size,tight ? .8-.63*route.y : route.y);
    let cx=right ? width-x : x, cy=top+y;
    if (side) {
      const mean=(size+.81*hull/p.z)/2;
      const fan=Math.sin(age*1.27+side*.55);
      const step=mean*(1.36+.20*fan);
      const stagger=side===(right?-1:1) ? 2.3*hull*(1-smooth(3,6,cross/hull)) : 0;
      const tail=mean*(1.16+.22*Math.cos(age*1.41+side))+.53*Math.max(0,step-cross*.35)+stagger;
      // Swing the whole V into each lateral turn, leaving space to bank
      // against the near edge of a panel.
      const ahead=arc(path,Math.min(19.39,age+.42));
      const back=arc(path,Math.max(0,age-.42));
      const bend=(low ? back.y-ahead.y : (ahead.x-back.x)*(right?-1:1));
      const bank=Math.atan(3.2*bend)*smooth(3.8,6.5,cross/mean);
      const lateral=side*step*Math.cos(bank)-tail*Math.sin(bank);
      const trail=tail*Math.cos(bank)+side*step*Math.sin(bank);
      cx=clamp(cx+(low ? trail : lateral),(right?width-span:0)+pad,(right?width:span)-pad);
      cy=clamp(cy+(low ? lateral : trail),top+pad,field.bottom-pad);
    }
    p.x=mix(p.x,cx,blend);
    p.y=mix(p.y,cy,blend);
  }

  const glyphSize=(w,z)=>Math.min(w.unit,Math.max(36,w.mass/z));
  // Each glyph swoops in, settles into reading order and keeps its own hover phase.
  function target(w,i,t) {
    const age=t-w.start, p=i-(w.count-1)/2;
    const entry=w.follow ? 1-smooth(-.05,.21,age) : 1-smooth(-2.05+.097*i,-.68+.064*i,age);
    // Keep the entire equation on the attack leader's moving plane. Only
    // the approach starts behind it. Aim and rendering use this same pose.
    const z=w.pilot(t).z/(1-.40*entry);
    const unit=glyphSize(w,z);
    const wave=age*1.5+w.index*1.81;
    const free=w.roomX-unit*(w.vertical ? .60 : .57*w.count+.04);
    const drift=Math.sin(wave)*Math.max(0,Math.min(free,.09*w.span,unit*(w.stacked ? .44 : 1.08)));
    const hover=.22*Math.cos(wave*.68)+.06*Math.sin(3*age+i*1.1);
    const slide=w.follow ? 0 : entry;
    return {
      x:w.x+(w.vertical ? 0 : p*1.14*unit)+drift+slide*(w.entryX+p*unit*.28),
      y:w.y+unit*((w.vertical ? p*1.14 : w.offset||0)+hover)
        +slide*(w.entryY+unit*.65*Math.sin(i*2)),
      z,unit,alpha:w.follow ? 1-entry : smooth(0,.47,age+2.05-.097*i)
    };
  }
  // One pellet from each pilot. Keep the README's ∴ upright on both passes.
  const salvoInterval=.82, salvoFlight=.72;
  function lemmaVolley(shots,low) {
    const mean=(point,axis)=>shots.reduce((sum,s)=>sum+s[point][axis],0)/shots.length;
    const start={x:mean("origin","x"),y:mean("origin","y"),z:mean("origin","z")};
    const end={x:mean("b","x"),y:mean("b","y"),z:mean("b","z")};
    const offsets=[[0,-6],[-6,4.5],[6,4.5]];
    for (const s of shots) {
      const [dx,dy]=offsets[low ? [1,0,2][s.id] : s.id];
      s.lemma={start,end,dx,dy,tail:low ? dx>=0 : dy>0};
    }
    return shots;
  }
  function cluster(w) {
    // Three stacked equations, one synchronized volley for each. Each wing
    // covers its own flank. The lead breaks the middle of the row.
    const lines=w.row.map((row,k)=>({
      ...w,stacked:true,row,count:rows[row].length,offset:w.serial ? 0 : (1-k)*1.37,
      index:w.index+k,start:w.start+(w.serial ? k*salvoInterval : -.13*k),follow:w.serial && k>0
    }));
    w.targets=[];
    w.shots=lines.flatMap((line,k)=>{
      const fire=w.start+k*salvoInterval, hit=fire+salvoFlight;
      const center=(line.count-1)/2;
      const enemies=rows[line.row].map((_,glyph)=>{
        const offset=glyph-center;
        const id=Math.abs(offset)<1 ? 0 : offset<0 ? 1 : 2;
        const time=hit+Math.abs(offset)*.047;
        return {id,glyph,hit:time,b:target(line,glyph,time),line,j:glyph};
      });
      w.targets.push(...enemies);
      const volley=w.team.map(id=>{
        const enemy=enemies[id===1 ? 0 : line.count-1];
        const b=id ? enemy.b : target(line,center,hit);
        const a=tracks[id](fire);
        const heading=angle(b.x-a.x,b.y-a.y);
        const origin=muzzle(id,fire,heading);
        return {id,fire,origin,heading,hit:id?enemy.hit:hit,b};
      });
      return lemmaVolley(volley,false);
    });
    w.end=Math.max(...w.targets.map(s=>s.hit));
    return w;
  }
  // On a horizontal pass each pilot takes one readable equation, striking
  // from the near end to the far end in three synchronized salvos.
  function broadside(w) {
    w.targets=[];
    const volleys=[[],[],[]];
    for (const id of w.team) {
      const side=[0,-1,1][id], row=w.row[id], count=rows[row].length;
      const line={...w,stacked:true,row,count,offset:side*1.37,index:w.index+id};
      const enemies=rows[row].map((_,glyph)=>{
        const col=count-1-glyph;
        const rank=Math.round(2*col/(count-1));
        const hit=w.start+rank*salvoInterval+salvoFlight+(col-rank*(count-1)/2)*.055;
        return {line,glyph,id,hit,rank,j:glyph,b:target(line,glyph,hit)};
      });
      w.targets.push(...enemies);
      volleys.forEach((salvo,k)=>{
        const fire=w.start+k*salvoInterval, a=tracks[id](fire);
        const {hit,b}=enemies.findLast(e=>e.rank===k);
        const heading=angle(b.x-a.x,b.y-a.y), origin=muzzle(id,fire,heading);
        salvo.push({fire,hit,heading,origin,b,id});
      });
    }
    w.shots=volleys.flatMap(salvo=>lemmaVolley(salvo,true));
    w.end=Math.max(...w.targets.map(s=>s.hit));
    return w;
  }
  const pitchAngle=(a,b)=>Math.atan((a.z-b.z)*1.94);
  function muzzle(id,t,heading) {
    const track=tracks[id], a=track(t), pitch=pitchAngle(track(t-.48),track(t+.54));
    const nose=shipSize(id,a)*.43*Math.cos(pitch);
    return {x:a.x+nose*Math.sin(heading),y:a.y-nose*Math.cos(heading),z:a.z};
  }
  // Choose once per wave, before aiming. Keep the whole formation in open
  // space, separated from the firing ships and from recent encounters.
  function placeWave(w,wide,tall,placed,previous) {
    const field=fields[w.right], rx=wide*w.unit/2, ry=tall*w.unit/2;
    const stack=Array.isArray(w.row);
    const times=[-.35,0,.35,.72,1.05,1.38,1.7,1.95];
    if (stack) times.push(2.2,2.46);
    const pilots=w.team.flatMap(id=>times.map(dt=>{
      const p=tracks[id](w.start+dt);
      return {...p,r:shipSize(id,p)*.78,unit:glyphSize(w,w.pilot(w.start+dt).z)};
    }));
    const lead=pilots[3];
    const dx=lead.x-pilots[1].x, dy=lead.y-pilots[1].y;
    const speed=Math.max(hull,Math.hypot(dx,dy));
    const recent=placed.slice(-3);
    let best=-Infinity;
    function sample(left,right,top,bottom) {
      if (right-left<2*rx-.001 || bottom-top<2*ry-.001) return;
      // Low-discrepancy samples cover the rectangle without a visible grid.
      for (let i=0;i<32;i++) {
        const n=1+i+32*(w.index+raids.length*lap);
        const x=mix(left+rx,right-rx,n*.754877666%1);
        const y=mix(top+ry,bottom-ry,n*.569840296%1);
        const separation=p=>Math.hypot(p.x-x,p.y-y);
        const clearance=Math.min(...pilots.map(p=>Math.max(
          Math.abs(p.x-x)-Math.min(wide*p.unit/2+Math.min(p.unit,.09*w.span),x-left,right-x),
          Math.abs(p.y-y)-tall*p.unit/2)/p.r));
        const gap=Math.min(hull*10,...placed.map(separation));
        const lastGap=Math.min(hull*14,...recent.map(separation));
        const moved=previous ? Math.min(hull*7,separation(previous)) : 0;
        const distance=separation(lead);
        const behind=Math.max(0,((lead.x-x)*dx+(lead.y-y)*dy)/speed);
        const score=gap+lastGap*.6+moved*.75
          -hull*42*Math.max(0,1-clearance)-Math.max(0,distance-width*.38)-.75*behind;
        if (score>best) {
          best=score;
          w.x=x; w.y=y;
          w.roomX=Math.min(x-left,right-x);
        }
      }
    }
    if (w.low) {
      // The opening broadside travels right to left across the full shelf.
      const [left,right]=stack ? [.23,.62] : w.index===1 ? [.14,.46] : [0,.26];
      sample(width*left,width*right,height-shelf.gap,height);
    } else {
      const left=w.right ? width-field.span : 0;
      const bottom=stack && !field.pocket ? Math.min(field.bottom,lead.y-lead.r) : field.bottom;
      sample(left,left+field.span,field.top,Math.max(field.top+ry*2,bottom));
      if ((!stack || w.serial) && field.floorTop<field.bottom)
        sample(w.right ? width*.44 : 0,w.right ? width : width*.56,field.floorTop,field.bottom);
    }
    const bearing=(w.index+1+lap*raids.length)*2.39996323;
    w.entryX=Math.cos(bearing)*Math.min(3*w.unit,w.span*.45);
    w.entryY=Math.sin(bearing)*2.6*w.unit;
  }
  function planWaves(previous=[]) {
    // Keep the end of the previous circuit in the spacing check at the seam.
    const placed=previous.slice(-3);
    const first=placed.length;
    for (const [i,raid] of raids.entries())
      placed.push(battle(raid,i,placed,previous[i]));
    return placed.slice(first);
  }
  function battle([start,right,y,team,row],index,placed,previous) {
    const span=margins[right], x=right?width-span/2:span/2;
    const stack=Array.isArray(row);
    const count=stack ? 5 : rows[row].length;
    const pilot=tracks[team[0]], low=!!shelf && start<18;
    const aimX=low ? width*(stack ? .505 : start<14 ? .298 : .084) : x;
    const aimY=low ? shelf.y+(stack ? 0 : (start<14 ? -.08 : .085)*shelf.gap) : height*y/100;
    const field=fields[right], pocket=!low && field.pocket;
    const room=low ? Math.min(.27*width,2*aimX,2*(width-aimX)) : field.span;
    let top=low ? height-shelf.gap : field.top, bottom=low ? height : field.bottom;
    const down=pilot(start).y>aimY;
    // Leave the pilot and its muzzle clear of the equation during the pass.
    if (!low && !pocket) {
      const pass=pilot(start+.72), clearance=.74*shipSize(team[0],pass);
      const reserve=Math.min(bottom-top,Math.max((bottom-top)*.32,(count*1.14+.70)*30));
      if (down) bottom=clamp(pass.y-clearance,top+reserve,bottom);
      else top=clamp(pass.y+clearance,top,bottom-reserve);
    }
    // A slim gutter can hold upright symbols in a column. In tight spaces
    // bring in the three rows one volley at a time instead of shrinking them.
    const vertical=!low && room<count*1.14*35 && bottom-top>room;
    const serial=stack && !low && (vertical || bottom-top<148 || (pocket && bottom-top<16*hull));
    const wide=vertical ? 1.28 : count*1.14+.12;
    const tall=vertical ? count*1.14+.70 : stack && !serial ? 4.46 : 1.76;
    // Fit at the nearest pass, then project with the pilot's actual depth.
    const mass=Math.min(Math.max(28,hull*(team[0] ? .81 : 1)),room/wide*pilot.front);
    const unit=Math.min(room/wide,(bottom-top)/tall,Math.max(36,mass/pilot.front));
    const w={start,index,count,row,team,right,span:room,unit,mass,pilot,low,vertical,serial,pocket};
    placeWave(w,wide,tall,placed,previous);
    if (low && stack) return broadside(w);
    if (stack) return cluster(w);
    // Offset the pilots' volleys so each projectile has a distinct destination.
    const order=[[0,1,3,2],[4,3,2,1,0],[0,4,1,3,2],[4,0,3,1,2],[0,2,1]][
      count===3?4:count===4?0:team.length>1?2:index%2?1:3];
    w.shots=order.map((glyph,j)=>{
      const id=team[j%team.length], fire=start+j*(team.length>1 ? .245 : .315)+(j>=2 ? .14 : 0);
      const a=tracks[id](fire);
      const travel=clamp(Math.hypot(aimX-a.x,aimY-a.y)/height*.99+.126,.3,.55);
      const hit=fire+travel, b=target(w,glyph,hit);
      const heading=angle(b.x-a.x,b.y-a.y);
      const origin=muzzle(id,fire,heading);
      return {id,fire,hit,heading,origin,b,glyph,j};
    });
    // Fire back at a pilot's previous position on the wider strafing passes.
    const from=tracks[team[0]](start-.85), to=tracks[team[0]](start+.19);
    if (!w.low && team.length===1 && Math.abs(to.x-from.x)>hull*1.16) {
      const a=target(w,Math.floor(count/2),start-.85);
      w.reply={a,b:{x:from.x,y:to.y,z:to.z}};
    }
    w.targets=w.shots;
    w.end=Math.max(...w.shots.map(s=>s.hit));
    return w;
  }
  const exposure = (x,y) => {
    const edge=1-smooth(.84,2.3,Math.min(x/margins[0],(width-x)/margins[1]));
    if (shelf) return Math.max(edge,smooth(height-shelf.gap-hull,height-shelf.gap+hull,y));
    const field=fields[+(x>width/2)];
    if (!field.pocket) return edge;
    const below=smooth(field.top-hull,field.top+hull,y);
    return Math.max(edge,below*(1-smooth(field.span,field.span+hull,Math.min(x,width-x))));
  };
  const shipSize = (id,p) => hull*(id ? .81 : 1)*(.7+.3*exposure(p.x,p.y))/p.z;
  function layout() {
    const w=document.documentElement.clientWidth, h=innerHeight;
    const center=live.querySelector(".ov-center-col").getBoundingClientRect();
    const edge=(side)=>{
      const rail=live.querySelector(".feed-rail-"+side+" .rail-shell");
      return w>=1540 && rail ? rail.getBoundingClientRect():center;
    };
    const rails=[edge("left"),edge("right")], factor=Math.min(devicePixelRatio||1,1.5);
    const [left,right]=[rails[0].left,w-rails[1].right].map(n=>clamp(n,Math.min(w*.14,68),w*.18));
    const feeds=Math.max(...Array.from(live.querySelectorAll(".rail-shell"),el=>el.getBoundingClientRect().bottom));
    const floor=Math.min(h,document.querySelector(".app-footer").getBoundingClientRect().top)-6;
    const gap=Math.floor(floor-Math.max(feeds,center.bottom)-10);
    const across=w>=1540 && gap>=Math.max(148,.12*h);
    const top=across && Math.min(left,right)<135 ? Math.ceil(feeds+6) : 0;
    const key=[w,h,left,right,factor,top,gap,floor,center.left,center.right,rails[0].bottom,rails[1].bottom].join(",");
    if (screenKey===key) return;
    screenKey=key;
    width=w; height=across ? floor-top : h; dpr=factor;
    layer.style.top=top+"px";
    shelf=across ? {gap,y:height-gap/2} : null;
    margins=top ? [center.left-12,w-center.right-12].map(m=>Math.min(w*.245,m)) : [left,right];
    fields=rails.map((rail,i)=>{
      const space=(i ? w-center.right : center.left)-10;
      const pocket=!top && rail!==center && margins[i]<200 && space>margins[i] && floor-rail.bottom>84;
      return {pocket,span:pocket ? space : margins[i],floorTop:floor-top-gap,
        top:pocket ? rail.bottom+6 : Math.max(0,center.top-top),bottom:floor-top};
    });
    hull=clamp(Math.min(w*.0205,h*.041,.078*height,.34*Math.min(...margins)),21,60);
    if (shelf) hull=Math.min(hull,.218*gap);
    tracks=routes.map(makeTrack);
    waves=planWaves();
    for (const g of ships) size(g,Math.ceil(6.4*hull),Math.ceil(6.4*hull));
    active=null;
  }

  function sprite(g,col,row,x,y,size) {
    g.drawImage(art,col*120,row*120,120,120,x-size/2,y-size/2,size,size);
  }
  function segment(g,x,y,dx,dy,weight,color) {
    g.strokeStyle=color;
    g.lineWidth=weight;
    g.beginPath(); g.moveTo(x,y); g.lineTo(dx,dy); g.stroke();
  }
  function spark(g,x,y,r,color) {
    g.fillStyle=color;
    g.fillRect(x-r,y-r*.19,2*r,.38*r);
    g.fillRect(x-r*.19,y-r,.38*r,2*r);
    g.fillStyle="#fff";
    g.fillRect(x-r*.24,y-r*.24,.48*r,.48*r);
  }
  const rolls=[[[18,19.6],[75.8,77.4]],[[116.65,118.25]],[[31.35,32.75]]];
  function wake(g,id,track,p,t) {
    const age=id===1 ? t-18.25 : t-76.25;
    if (id===0 || age<=0 || age>=5) return;
    const fade=smooth(0,.55,age)*(1-smooth(3.7,5,age));
    // Trace past positions so the contrail follows the loop through the turn.
    g.save();
    let last=p;
    for (let k=1;k<=22;k++) {
      const q=track(t-k*.034);
      const d=Math.hypot(q.x-p.x,q.y-p.y)/hull;
      g.globalAlpha=fade*.64*(1-k/22)*(1-smooth(1.6,2.34,d));
      segment(g,last.x-p.x,last.y-p.y,q.x-p.x,q.y-p.y,
        hull*.064*(1-k/25)/q.z,trails[id]);
      last=q;
    }
    g.restore();
  }
  function pilot(g,id,t,w) {
    const track=tracks[id], p=track(t), a=track(t-.48), b=track(t+.54);
    const speed=Math.hypot(b.x-a.x,b.y-a.y,(b.z-a.z)*height*.46)/height/1.02;
    const throttle=clamp(speed*6,.22,1);
    const incoming=angle(p.x-a.x,p.y-a.y);
    const turn=delta(angle(b.x-p.x,b.y-p.y)-incoming);
    const bank=clamp(Math.sin(turn)*1.12,-1,1);
    const shots=w && w.team.includes(id) ? w.shots.filter(s=>s.id===id) : null;
    // Turn from the incoming course onto the target, then lead the exit.
    // Anchor each turn to one heading so it can't flip halfway through a bank.
    const enter=shots && shots[0].fire-.85, exit=shots && shots.at(-1).fire+.85;
    const course=shots && t>=enter && t<exit ? (t<shots[0].fire ? enter : exit) : t;
    // A sliding second of course samples keeps the nose turning smoothly
    // even when a tight manoeuvre briefly brings the pilot to a standstill.
    const sample=Math.floor(course*8), fraction=course*8-sample;
    let yaw=0, previous=incoming, lastPoint=track((sample-4)/8);
    for (let i=0;i<=8;i++) {
      const next=track((sample-3+i)/8);
      previous+=delta(angle(next.x-lastPoint.x,next.y-lastPoint.y)-previous);
      const weight=i===0 ? 1-fraction : i===8 ? fraction : 1;
      yaw+=previous*weight/8;
      lastPoint=next;
    }
    let kick=0, muzzle=0;
    if (shots) {
      const first=shots[0], last=shots[shots.length-1];
      let aim=first.heading;
      for (let i=0;i<shots.length;i++) {
        const s=shots[i], dt=t-s.fire;
        if (i) aim+=delta(s.heading-aim)*smooth(shots[i-1].fire+.042,s.fire-.025,t);
        if (dt>=0 && dt<.21) {
          kick=Math.sin(Math.PI*Math.pow(dt/.21,.56));
          muzzle=1-smooth(0,.14,dt);
        }
      }
      yaw+=delta(aim-yaw)*smooth(enter,first.fire-.02,t)*(1-smooth(last.fire+.12,exit,t));
    }
    const scale=shipSize(id,p);
    // Allow 1.8 ship lengths for the exhaust on close passes. Resize in
    // steps so the canvas stays small at a distance and stable in flight.
    const side=Math.ceil(hull*Math.max(6.4,4*Math.ceil(.9*scale/hull)));
    if (g.canvas.width!==Math.ceil(side*dpr)) size(g,side,side);
    const radius=g.canvas.width/(dpr*2);
    const alpha=(.16+.79*exposure(p.x,p.y))*(1-.38*smooth(.64,1.53,p.z));
    g.canvas.style.zIndex=String(Math.round(100/p.z));
    g.canvas.style.transform="translate3d("+(p.x-radius)+"px,"+(p.y-radius)+"px,0)";
    g.clearRect(0,0,radius*2,radius*2);
    g.save();
    g.translate(radius,radius);
    wake(g,id,track,p,t);
    g.rotate(yaw);
    const roll=rolls[id].find(([start,end])=>t>=start && t<end);
    const spin=roll ? tau*smooth(roll[0],roll[1],t) : 0;
    const face=Math.cos(spin), rim=Math.sin(spin);
    const rollAngle=spin+.69*bank*(1-Math.abs(rim));
    const tilt=Math.sin(rollAngle), incline=pitchAngle(a,b), pitch=Math.sin(incline);
    const breadth=Math.hypot(Math.cos(rollAngle),.17*tilt);
    const cell=id ? 40/23 : 40/31;
    g.scale(scale,scale);
    g.translate(rim*.046,0);
    // Project the wing plane, then offset the metal sides and raised canopy
    // along its normal so the hull shows thickness as it dives and banks.
    g.transform(breadth,tilt*pitch,0,Math.cos(incline),0,0);
    g.translate(0,kick*.085);
    // Exhaust length responds to acceleration and bends away from the bank.
    const phase=t*tau/period;
    const length=.35+.88*throttle+.061*Math.sin(336*phase+id*5)+.042*Math.cos(535*phase);
    for (const j of [-1,0,1]) {
      const port=j*.132, len=length*(j ? .67 : 1);
      for (let k=0;k<14;k++) {
        const u=k/14;
        const x=port+bank*u*u*len*.26;
        g.globalAlpha=alpha*(1-u)**1.65*(j ? .68 : .92);
        g.fillStyle=k<3?"#ecffff":trails[id];
        const r=.026-.016*u;
        g.fillRect(x-r,.35+u*len,2*r,len/14+.012);
      }
    }
    g.globalAlpha=alpha;
    const liftX=tilt*.052/breadth, liftY=pitch*.067;
    sprite(g,6,id+2,-liftX,-liftY,cell);
    sprite(g,face<0 ? 5 : id,face<0 ? id+1 : 0,0,0,cell);
    if (face>=0) sprite(g,6,id+5,liftX*.8,liftY,cell);
    if (Math.abs(rim)>.66) {
      g.globalAlpha=alpha*smooth(.66,1,Math.abs(rim));
      segment(g,-rim*.16,-.32,-rim*.16,.29,.037/breadth,"#cee8ff");
    }
    if (muzzle) {
      g.globalAlpha=muzzle;
      const lemma=w.shots[0].lemma;
      if (!lemma) sprite(g,4+id,0,0,-.44,.26);
      spark(g,0,-.44,.095*muzzle,lemma ? "#65ffab" : colors[id]);
    }
    g.restore();
  }
  function traverse(a,b,u) {
    const z=mix(a.z,b.z,u), f=u*b.z/z;
    return {x:mix(a.x,b.x,f),y:mix(a.y,b.y,f),z};
  }
  const pelletPixel=z=>Math.max(3.5,hull*.15/z)/7;
  function beam(s,t) {
    const u=(t-s.fire)/(s.hit-s.fire);
    if (u<0 || u>=1) return null;
    const p=traverse(s.origin,s.b,s.lemma ? u : u*(.73+.27*u));
    if (!s.lemma) return p;
    // Hold the three points together in mid-flight, then peel off to hit each flank.
    const {start,end,dx,dy}=s.lemma;
    const v=(t-s.fire)/salvoFlight;
    const join=smooth(0,.27,v)*(1-smooth(.70,1,Math.max(u,v)));
    const center=traverse(start,end,v), pixel=pelletPixel(center.z);
    return {x:mix(p.x,center.x+dx*pixel,join),y:mix(p.y,center.y+dy*pixel,join),
            z:mix(p.z,center.z,join)};
  }
  function projectile(g,s,t) {
    const p=beam(s,t);
    if (!p) return;
    const {x,y}=p;
    if (s.lemma) {
      const pixel=pelletPixel(p.z);
      if (s.lemma.tail) {
        const ux=Math.sin(s.heading)*pixel, uy=-Math.cos(s.heading)*pixel;
        segment(g,x,y,x-ux*9,y-uy*9,pixel*1.8,"#056a67");
        segment(g,x,y,x-ux*6,y-uy*6,pixel,"#10dfa2");
      }
      sprite(g,6,1,x,y,pixel*10);
      return;
    }
    const scale=shipSize(s.id,p);
    const length=Math.min(scale*.32,Math.hypot(x-s.origin.x,y-s.origin.y));
    const dx=Math.sin(s.heading)*length, dy=-Math.cos(s.heading)*length;
    segment(g,x,y,x-dx,y-dy,Math.max(1.5,scale*.078),colors[s.id]);
    segment(g,x,y,x-.8*dx,y-.8*dy,Math.max(.7,scale*.026),"#fff");
  }

  function impact(g,s,w,t) {
    const age=t-s.hit;
    if (age<0 || age>.85) return;
    const {x,y}=s.b, color=s.line ? "#65ffab" : colors[s.id], unit=Math.min(hull*.42/s.b.z,s.b.unit*.86);
    const flash=1-smooth(.035,.26,age);
    g.save();
    g.globalAlpha=flash;
    if (!s.line) sprite(g,4+s.id,0,x,y,unit*2);
    spark(g,x,y,unit*(.25+.55*flash),color);
    const scatter=1-(1-clamp(age/.41))**3;
    for (let i=0;i<10;i++) {
      const a=i*2.4+s.j*1.91;
      const r=unit*scatter*(.65+((i*17)%9)*.102);
      const dx=Math.cos(a)*r, dy=Math.sin(a)*r+.35*unit*age;
      const collect=smooth(.27,.82,age);
      const x1=mix(x+dx,w.x,collect), y1=mix(y+dy,w.y,collect);
      const size=Math.max(1,unit*.135)*(1-.58*collect);
      g.globalAlpha=(1-smooth(.22,.81,age))*(i%2 ? 1 : .78);
      g.fillStyle=collect>.25?"#4bffb1":i%3===0?"#fffee3":i%2?color:"#ffa354";
      g.fillRect(x1-size/2,y1-size/2,size,size);
      if(i%3===1 && age<.22) segment(g,x1,y1,x1-dx*.36,y1-dy*.36,1.15,color);
    }
    g.restore();
  }

  function counterfire(g,w,t) {
    const u=(t-w.start+.85)/1.04;
    if (!w.reply || u<0 || u>1.21) return;
    const {a,b}=w.reply;
    const {x,y,z}=traverse(a,b,u);
    const r=hull*.066/z;
    g.save();
    g.translate(x,y);
    g.rotate(angle(b.x-a.x,b.y-a.y));
    g.globalAlpha=.9*(1-smooth(1,1.21,u));
    sprite(g,6,0,0,0,r*6);
    for (const k of [0,1,2]) {
      const dy=k*r*1.5;
      const c=k===0?"#fff3cc":"#ff5472";
      segment(g,-r,dy,0,dy-r,r*.56,c);
      segment(g,r,dy,0,dy-r,r*.56,c);
      g.globalAlpha*=.65;
    }
    g.restore();
  }

  function encounter(w,t) {
    const g=effects;
    if (active!==w) {
      active=w;
      g.canvas.hidden=!w;
      if (!w) return;
      const margin=2.35*hull;
      const points=[...w.shots.map(s=>s.origin),{x:w.x,y:w.y}];
      if (w.reply) points.push(w.reply.b);
      const xs=points.map(p=>p.x), ys=points.map(p=>p.y);
      const pad=4*w.unit;
      w.left=Math.floor(Math.max(0,Math.min(...xs.map(x=>x-margin),w.x-pad+Math.min(0,w.entryX))));
      const right=Math.ceil(Math.min(width,Math.max(...xs.map(x=>x+margin),w.x+pad+Math.max(0,w.entryX))));
      w.top=Math.floor(Math.max(0,Math.min(...ys.map(y=>y-margin),w.y-pad+Math.min(0,w.entryY))));
      const bottom=Math.ceil(Math.min(height,Math.max(...ys.map(y=>y+margin),w.y+pad+Math.max(0,w.entryY))));
      size(g,right-w.left,bottom-w.top);
      g.canvas.style.transform="translate3d("+w.left+"px,"+w.top+"px,0)";
    }
    if (!w) return;
    g.canvas.style.zIndex=String(Math.round(100/w.pilot(t).z));
    g.clearRect(0,0,g.canvas.width/dpr,g.canvas.height/dpr);
    g.save(); g.translate(-w.left,-w.top);
    for (const s of w.targets) {
      if (t>=s.hit) continue;
      const line=s.line||w, i=s.glyph, p=target(line,i,t);
      g.globalAlpha=(.94-.25*smooth(.76,1.65,p.z))*p.alpha;
      const wing=[0,1,2,1][Math.floor((t+i*.17)*5.2)%4];
      sprite(g,i,1+3*line.row+wing,p.x,p.y,p.unit*(40/28));
    }
    g.globalAlpha=1;
    for (const s of w.shots) projectile(g,s,t);
    for (const s of w.targets) impact(g,s,w,t);
    counterfire(g,w,t);
    const age=t-w.end;
    if (age>.24) {
      const pop=smooth(.24,.51,age);
      g.globalAlpha=.95*pop*(1-smooth(1.07,1.68,age));
      const size=Math.min(hull*1.44,w.unit*1.93)*(1-.22*smooth(.6,1.68,age));
      sprite(g,3,0,w.x,w.y-hull*.31*age,size*pop*(1+.16*Math.sin(Math.PI*pop)));
    }
    g.restore();
  }
  function draw(t) {
    const wave=waves.find(w=>t>=w.start-2.05 && t<w.end+1.7);
    ships.forEach((g,id)=>pilot(g,id,t,wave));
    encounter(wave,t);
  }
  function animate(now) {
    if (stamp) elapsed+=Math.max(0,now-stamp)/1000;
    if (elapsed>=period) {
      elapsed%=period;
      lap++;
      waves=planWaves(waves);
    }
    stamp=now;
    draw(elapsed);
    frame=requestAnimationFrame(animate);
  }
  // Only the Overview's small sprite surfaces update. Stop the clock off-tab.
  function sync() {
    const enabled = document.documentElement.getAttribute("data-animations") !== "off";
    layer.hidden = !enabled;
    const visible = enabled && !document.hidden && panel.classList.contains("active") && !live.classList.contains("hidden");
    if (!visible) {
      cancelAnimationFrame(frame);
      stamp=frame=0;
      return;
    }
    layout();
    if (!frame) frame=requestAnimationFrame(animate);
  }
  art.decode().then(()=>{
    const visibility=new MutationObserver(sync);
    for(const node of [panel,live]) visibility.observe(node,{attributes:true,attributeFilter:["class"]});
    visibility.observe(document.documentElement,{attributes:true,attributeFilter:["data-animations"]});
    const sizing=new ResizeObserver(sync);
    for (const node of live.querySelectorAll(".rail-shell,.ov-center-col")) sizing.observe(node);
    window.addEventListener("resize",sync);
    document.addEventListener("visibilitychange",sync);
    sync();
  });
})();
