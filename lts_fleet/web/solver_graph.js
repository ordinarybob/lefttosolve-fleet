(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var ZOOM_MIN = 0.3;
  var ZOOM_MAX = 2.6;
  var ZOOM_STEP = 1.22;
  var AUTO_FIT_MAX_ZOOM = 1.25;
  var FIT_PADDING = 40;
  var TOOLTIP_PADDING = 10;
  var TOOLTIP_OFFSET_X = 16;
  var TOOLTIP_OFFSET_Y = 14;
  var STATEMENT_MAX_LEN = 180;
  var RESCUE_NOTE_MAX_LEN = 160;
  var PAN_DRAG_THRESHOLD = 4;

  var LAYOUT_NODE_W = 148;
  var LAYOUT_NODE_H = 56;
  var LAYOUT_ROOT_W = 180;
  var LAYOUT_ROOT_H = 62;
  var LAYOUT_LEAF_WIDTH = 176;
  var LAYOUT_SIBLING_GAP = 28;
  var LAYOUT_COMPONENT_GAP = 42;
  var LAYOUT_LEVEL_SPACING = 118;

  var DEFAULT_HARNESS_LABELS = {
    antigravity: "Antigravity (agy)",
    "claude-code": "Claude Code",
    codex: "Codex",
    "gemini-cli": "Gemini CLI",
    "grok-build": "Grok Build",
    "generic-mcp": "Any AI App (MCP)",
  };

  function defaultEsc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function defaultFmtNumber(val) {
    var n = Number(val);
    if (!Number.isFinite(n)) return "0";
    try {
      return n.toLocaleString("en-US");
    } catch (_err) {
      return String(n);
    }
  }

  function defaultFmtSec(sec) {
    if (sec === null || sec === undefined || sec === "") return "n/a";
    var s = Math.round(Number(sec));
    if (!Number.isFinite(s)) return "n/a";
    if (s < 60) return s + "s";
    if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
    return (s / 3600).toFixed(1) + "h";
  }

  function defaultHarnessLabel(harness) {
    var key = String(harness || "").trim().toLowerCase();
    return DEFAULT_HARNESS_LABELS[key] || key || "Generic MCP";
  }

  function noop() {}

  function createDefaultDeps() {
    return {
      api: function () {
        return Promise.reject(new Error("Solver Graph API client is not initialized."));
      },
      esc: defaultEsc,
      fmtNumber: defaultFmtNumber,
      fmtSec: defaultFmtSec,
      harnessLabel: defaultHarnessLabel,
      switchTab: noop,
      getActiveTab: function () {
        return "solver-graph";
      },
      showToast: noop,
    };
  }

  var deps = createDefaultDeps();

  var state = {
    index: null,
    currentRootId: "",
    graph: null,
    layout: null,
    category: "all",
    search: "",
    activeContributor: null,
    viewMode: "web",
    zoom: 1,
    panX: 0,
    panY: 0,
    loading: false,
    reqSeq: 0,
    indexReqSeq: 0,
    pinnedNodeId: null,
    needsFit: false,
    hasUserTransformed: false,
    nodeById: Object.create(null),
    contribLookup: Object.create(null),
  };

  var boundElements = typeof WeakSet === "function" ? new WeakSet() : null;
  var boundElementsFallback = boundElements ? null : [];
  var windowKeyBound = false;
  var windowBlurBound = false;
  var isInitialized = false;
  var resizeObserver = null;
  var observedStage = null;
  var panDrag = null;
  var suppressNextNodeClick = false;
  var activeHoverNodeId = null;

  function hasDoc() {
    return typeof document !== "undefined" && document && typeof document.getElementById === "function";
  }

  function hasWin() {
    return typeof window !== "undefined" && window;
  }

  function getSolverWeb() {
    return hasWin() && window.LtsSolverWeb && typeof window.LtsSolverWeb === "object"
      ? window.LtsSolverWeb
      : null;
  }

  function endPanDrag(ev, stageEl) {
    if (!panDrag) return;
    if (ev && ev.pointerId !== undefined && ev.pointerId !== panDrag.pointerId) return;
    var stage = stageEl || getEl("sg-stage");
    var wasMoved = panDrag.moved;
    var pid = panDrag.pointerId;
    var wasCaptured = panDrag.captured && !(ev && ev.type === "lostpointercapture");
    panDrag = null;
    if (stage) stage.classList.remove("is-panning");
    if (
      wasCaptured &&
      stage &&
      typeof stage.releasePointerCapture === "function" &&
      pid !== undefined
    ) {
      try {
        stage.releasePointerCapture(pid);
      } catch (_err) {
        // Ignore capture release errors.
      }
    }
    if (wasMoved && ev && (ev.type === "pointerup" || ev.type === "pointercancel")) {
      suppressNextNodeClick = true;
      if (typeof setTimeout === "function") {
        setTimeout(function () {
          suppressNextNodeClick = false;
        }, 0);
      }
    }
  }

  function deactivate() {
    state.indexReqSeq++;
    state.reqSeq++;
    state.loading = false;
    var stage = getEl("sg-stage");
    if (stage) stage.classList.remove("is-loading");
    endPanDrag(null, stage);
    var web = getSolverWeb();
    if (web && typeof web.deactivate === "function") {
      web.deactivate();
    }
  }

  function applyViewModeDom() {
    if (!hasDoc()) return;
    var isWeb = state.viewMode === "web";
    var shell = getEl("sg-shell");
    if (shell) shell.classList.toggle("is-web-mode", isWeb);
    var stage = getEl("sg-stage");
    if (stage) stage.classList.toggle("is-web-mode", isWeb);

    var btnWeb = getEl("sg-btn-mode-web");
    if (btnWeb) {
      btnWeb.classList.toggle("active", isWeb);
      btnWeb.setAttribute("aria-pressed", isWeb ? "true" : "false");
    }
    var btnSimple = getEl("sg-btn-mode-simple");
    if (btnSimple) {
      btnSimple.classList.toggle("active", !isWeb);
      btnSimple.setAttribute("aria-pressed", !isWeb ? "true" : "false");
    }

    var webIds = ["sg-web-layer", "sg-web-hud-card", "sg-web-crumbs"];
    for (var i = 0; i < webIds.length; i++) {
      var wel = getEl(webIds[i]);
      if (wel) wel.classList.toggle("hidden", !isWeb);
    }

    var webStatus = getEl("sg-web-status");
    if (webStatus && !getSolverWeb()) {
      if (isWeb) {
        webStatus.textContent =
          "Restart required to load Web View — click Quit (closing the window only hides to the system tray) and relaunch LeftToSolve Fleet. You can use Simple View in the meantime.";
        webStatus.classList.add("is-error");
        webStatus.classList.remove("hidden");
        webStatus.hidden = false;
      } else {
        webStatus.classList.remove("is-error");
        webStatus.classList.add("hidden");
        webStatus.hidden = true;
      }
    }
  }

  function setViewMode(mode, opts) {
    var options = opts && typeof opts === "object" ? opts : {};
    var nextMode = String(mode || "").trim().toLowerCase() === "simple" ? "simple" : "web";
    state.viewMode = nextMode;
    applyViewModeDom();

    var web = getSolverWeb();
    if (nextMode === "web") {
      endPanDrag();
      unpinTooltip();
      hideTooltip(true);
      if (web && typeof web.activate === "function") {
        web.activate();
      }
      return;
    }

    if (web && typeof web.deactivate === "function") {
      web.deactivate();
    }
    if (!state.currentRootId && !options.skipAutoLoad) {
      var filtered = getFilteredProblems();
      var firstId = filtered.length > 0 && filtered[0].root_id
        ? String(filtered[0].root_id).trim()
        : "";
      if (!firstId && !state.index) {
        var probSel = getEl("sg-problem-select");
        if (probSel && probSel.value) firstId = String(probSel.value).trim();
      }
      if (firstId) {
        loadProblem(firstId);
      }
    } else if (state.layout && state.needsFit) {
      fitGraphToStage();
    }
  }

  function getEl(id) {
    if (!hasDoc()) return null;
    return document.getElementById(id);
  }

  function markBound(el) {
    if (!el) return false;
    if (boundElements) {
      if (boundElements.has(el)) return false;
      boundElements.add(el);
      return true;
    }
    if (boundElementsFallback.indexOf(el) !== -1) return false;
    boundElementsFallback.push(el);
    return true;
  }

  function clamp(val, min, max) {
    if (!Number.isFinite(val)) return min;
    if (val < min) return min;
    if (val > max) return max;
    return val;
  }

  function sanitizeToken(raw, fallback) {
    var s = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return s || (fallback || "neutral");
  }

  function safeUrl(raw) {
    if (!raw) return "";
    var s = String(raw).trim();
    if (!s) return "";
    if (/^https?:\/\//i.test(s)) return s;
    return "";
  }

  function truncateText(raw, maxLen) {
    if (raw === null || raw === undefined) return "";
    var s = String(raw).replace(/\s+/g, " ").trim();
    if (!s) return "";
    if (s.length <= maxLen) return s;
    if (maxLen <= 1) return s.slice(0, maxLen);
    return s.slice(0, maxLen - 1).trimEnd() + "\u2026";
  }

  function stripAt(handle) {
    return String(handle || "").trim().replace(/^@+/, "");
  }

  function formatCompactTime(raw) {
    if (!raw) return "";
    var s = String(raw).trim();
    if (!s) return "";
    var m = s.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})/);
    if (m) return m[1] + " " + m[2];
    var d = new Date(s);
    if (!Number.isNaN(d.getTime())) {
      var yyyy = String(d.getUTCFullYear());
      var mm = String(d.getUTCMonth() + 1).padStart(2, "0");
      var dd = String(d.getUTCDate()).padStart(2, "0");
      var hh = String(d.getUTCHours()).padStart(2, "0");
      var mi = String(d.getUTCMinutes()).padStart(2, "0");
      return yyyy + "-" + mm + "-" + dd + " " + hh + ":" + mi;
    }
    return truncateText(s, 24);
  }

  function naturalCompare(a, b) {
    var sa = String(a == null ? "" : a);
    var sb = String(b == null ? "" : b);
    var ra = sa.match(/\d+|\D+/g) || [sa];
    var rb = sb.match(/\d+|\D+/g) || [sb];
    var len = Math.min(ra.length, rb.length);
    for (var i = 0; i < len; i++) {
      var pa = ra[i];
      var pb = rb[i];
      var na = /^\d+$/.test(pa);
      var nb = /^\d+$/.test(pb);
      if (na && nb) {
        var diff = Number(pa) - Number(pb);
        if (diff !== 0) return diff;
      } else if (pa !== pb) {
        return pa < pb ? -1 : 1;
      }
    }
    return ra.length - rb.length;
  }

  function pickNumber() {
    for (var i = 0; i < arguments.length; i++) {
      var v = arguments[i];
      if (v === null || v === undefined || v === "") continue;
      var n = Number(v);
      if (Number.isFinite(n)) return n;
    }
    return null;
  }

  function formatPoints(raw) {
    var n = pickNumber(raw);
    if (n === null) return "";
    var rounded = Number.isInteger(n) ? String(n) : n.toFixed(1).replace(/\.0$/, "");
    return n > 0 ? "+" + rounded : rounded;
  }

  function getNodeId(node) {
    if (!node || typeof node !== "object") return "";
    var id = node.id !== undefined ? node.id : (node.node_id !== undefined ? node.node_id : "");
    return id === null || id === undefined ? "" : String(id);
  }

  function isRootNode(node) {
    if (!node || typeof node !== "object") return false;
    if (node.is_root === true) return true;
    var kind = String(node.kind || node.type || node.role || "").trim().toLowerCase();
    return kind === "root" || kind === "problem";
  }

  function edgeEndpoints(edge) {
    if (!edge || typeof edge !== "object") return { parent: "", child: "" };
    var p = edge.parent_id !== undefined ? edge.parent_id
      : (edge.parent !== undefined ? edge.parent
        : (edge.source !== undefined ? edge.source : edge.from));
    var c = edge.child_id !== undefined ? edge.child_id
      : (edge.child !== undefined ? edge.child
        : (edge.target !== undefined ? edge.target : edge.to));
    return {
      parent: p === null || p === undefined ? "" : String(p),
      child: c === null || c === undefined ? "" : String(c),
    };
  }

  function getNodeLocal(node) {
    if (!node || typeof node !== "object") return null;
    if (node.local && typeof node.local === "object") return node.local;
    return null;
  }

  function getNodeAuthor(node) {
    if (!node || typeof node !== "object") return null;
    if (node.author && typeof node.author === "object") return node.author;
    return null;
  }

  function isRacedLocalAttempt(local) {
    return Boolean(local && String(local.local_status || "").trim().toLowerCase() === "raced");
  }

  function shouldPreferAuthorOverLocal(node) {
    if (!node || typeof node !== "object") return false;
    if (node.is_local_fleet === false) return true;
    return isRacedLocalAttempt(getNodeLocal(node));
  }

  function getNodeContribKey(node) {
    if (!node || typeof node !== "object") return "";
    if (node.contributor_key) return String(node.contributor_key);
    if (node.contrib_key) return String(node.contrib_key);
    var local = getNodeLocal(node);
    var author = getNodeAuthor(node);
    if (shouldPreferAuthorOverLocal(node)) {
      if (author && author.handle) {
        return "user:" + stripAt(author.handle).toLowerCase();
      }
      return "";
    }
    if (local) {
      var solver = local.solver || local.solver_name || local.worker || local.name;
      if (solver) return "local:" + String(solver).trim().toLowerCase();
    }
    if (author && author.handle) {
      return "user:" + stripAt(author.handle).toLowerCase();
    }
    return "";
  }

  function getNodeContribMatchTokens(node) {
    var tokens = [];
    if (!node || typeof node !== "object") return tokens;
    var primary = getNodeContribKey(node);
    if (primary) tokens.push(primary.toLowerCase());
    var local = getNodeLocal(node);
    var author = getNodeAuthor(node);
    var preferAuthor = shouldPreferAuthorOverLocal(node);

    function appendAuthorTokens() {
      if (author && author.handle) {
        var hLower = stripAt(author.handle).toLowerCase();
        if (hLower) {
          if (tokens.indexOf(hLower) === -1) tokens.push(hLower);
          if (tokens.indexOf("@" + hLower) === -1) tokens.push("@" + hLower);
          if (tokens.indexOf("user:" + hLower) === -1) tokens.push("user:" + hLower);
          if (tokens.indexOf("gh:" + hLower) === -1) tokens.push("gh:" + hLower);
        }
      }
    }

    function appendLocalTokens() {
      if (local) {
        var solver = local.solver || local.solver_name || local.worker || local.name;
        if (solver) {
          var sLower = String(solver).trim().toLowerCase();
          if (tokens.indexOf(sLower) === -1) tokens.push(sLower);
          if (tokens.indexOf("local:" + sLower) === -1) tokens.push("local:" + sLower);
        }
      }
    }

    if (preferAuthor) {
      appendAuthorTokens();
    } else {
      appendLocalTokens();
      appendAuthorTokens();
    }
    return tokens;
  }

  function isLocalFleetNode(node) {
    if (!node || typeof node !== "object") return false;
    if (typeof node.is_local_fleet === "boolean") return node.is_local_fleet;
    var local = getNodeLocal(node);
    if (!local) return false;
    if (isRacedLocalAttempt(local)) return false;
    return true;
  }

  function isOwnAccountNode(node) {
    if (!node || typeof node !== "object") return false;
    if (node.is_own_account === true) return true;
    var author = getNodeAuthor(node);
    return Boolean(author && author.is_own_account === true);
  }

  function resolveNodeStatus(node) {
    if (!node || typeof node !== "object") {
      return { label: "Open", tone: "open", shortTag: "open", isProved: false, isRescue: false, isLocal: false };
    }
    var raw = String(node.status || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
    var isLocal = isLocalFleetNode(node);
    var isRescue = Boolean(
      node.is_rescue === true ||
      raw === "rescue" ||
      raw === "rescue_local" ||
      raw === "rescue_in_progress" ||
      raw === "rescuing"
    );

    if (isRescue) {
      return { label: "Rescue In Progress", tone: "rescue", shortTag: "rescue", isProved: false, isRescue: true, isLocal: isLocal };
    }
    if (raw === "refuted" || raw === "disproved" || raw === "counterexample") {
      return { label: "Refuted", tone: "refuted", shortTag: "refuted", isProved: false, isRescue: false, isLocal: isLocal };
    }
    if (raw === "queued_local" || raw === "queued_locally" || raw === "queued" || raw === "pending_upload") {
      return { label: "Queued Locally", tone: "queued", shortTag: "queued", isProved: false, isRescue: false, isLocal: true };
    }
    if (raw === "proved_local" || (raw === "proved" && isLocal) || (raw === "closed_local") || (raw === "solved_local")) {
      return { label: "Proved (Local)", tone: "proved-local", shortTag: "local", isProved: true, isRescue: false, isLocal: true };
    }
    if (raw === "reduced_local" || (raw === "reduced" && isLocal)) {
      return { label: "Reduced (Local)", tone: "reduced-local", shortTag: "reduced", isProved: false, isRescue: false, isLocal: true };
    }
    if (raw === "proved_upstream" || raw === "proved_lefttosolve" || raw === "proved_external" || raw === "proved_lts" || raw === "proved" || raw === "solved" || raw === "closed" || raw === "verified") {
      return { label: "Proved (LeftToSolve)", tone: "proved-ext", shortTag: "proved", isProved: true, isRescue: false, isLocal: false };
    }
    if (raw === "reduced_upstream" || raw === "reduced_lefttosolve" || raw === "reduced_external" || raw === "reduced_lts" || raw === "reduced") {
      return { label: "Reduced (LeftToSolve)", tone: "reduced-ext", shortTag: "reduced", isProved: false, isRescue: false, isLocal: false };
    }
    if (raw === "open" || raw === "unsolved" || raw === "active") {
      return { label: "Open", tone: "open", shortTag: "open", isProved: false, isRescue: false, isLocal: isLocal };
    }
    var customLabel = node.status_label ? String(node.status_label) : (raw ? raw.replace(/_/g, " ") : "Open");
    var isProvedHint = customLabel.toLowerCase().indexOf("proved") !== -1 || customLabel.toLowerCase().indexOf("solved") !== -1;
    var tone = isProvedHint ? (isLocal ? "proved-local" : "proved-ext") : "open";
    return {
      label: customLabel,
      tone: tone,
      shortTag: isProvedHint ? (isLocal ? "local" : "proved") : "open",
      isProved: isProvedHint,
      isRescue: false,
      isLocal: isLocal,
    };
  }

  function getNodeShortLabel(node, isRoot) {
    var raw = node.short_label || node.label || node.title || getNodeId(node);
    var maxLen = isRoot ? 20 : 12;
    return truncateText(raw, maxLen) || "node";
  }

  function getNodeSubtitle(node) {
    var local = getNodeLocal(node);
    var author = getNodeAuthor(node);
    if (shouldPreferAuthorOverLocal(node)) {
      if (author && author.handle) {
        return truncateText("@" + stripAt(author.handle), 22);
      }
      if (node.contributor_label) {
        return truncateText(node.contributor_label, 22);
      }
      var stPref = resolveNodeStatus(node);
      if (isRootNode(node)) return node.category_label ? truncateText(node.category_label, 24) : "Root problem";
      return stPref.label;
    }
    if (local) {
      var solver = local.solver || local.solver_name || local.worker || "";
      var hLabel = local.harness ? deps.harnessLabel(local.harness) : "";
      var compactH = hLabel.replace(/\s*\([^)]*\)\s*/g, "").trim();
      if (solver && compactH) return truncateText(solver + " \u00b7 " + compactH, 22);
      if (solver) return truncateText(solver, 22);
      if (compactH) return truncateText(compactH, 22);
    }
    if (author && author.handle) {
      return truncateText("@" + stripAt(author.handle), 22);
    }
    if (node.contributor_label) {
      return truncateText(node.contributor_label, 22);
    }
    var st = resolveNodeStatus(node);
    if (isRootNode(node)) return node.category_label ? truncateText(node.category_label, 24) : "Root problem";
    return st.label;
  }

  function getNodeTag(node, statusInfo) {
    var local = getNodeLocal(node);
    var pts = shouldPreferAuthorOverLocal(node)
      ? pickNumber(node.points, node.author ? node.author.points : undefined)
      : pickNumber(local ? local.points : undefined, node.points, node.author ? node.author.points : undefined);
    if (statusInfo.isRescue) return "rescue";
    if (statusInfo.tone === "queued") return "queued";
    if (statusInfo.tone === "refuted") return "refuted";
    if (pts !== null && pts !== 0) return formatPoints(pts);
    return statusInfo.shortTag;
  }

  // ---------- Pure Layout Engine ----------

  function computeTreeLayout(nodes, edges) {
    var nodeList = Array.isArray(nodes) ? nodes : [];
    var edgeList = Array.isArray(edges) ? edges : [];
    if (!nodeList.length) {
      return { positions: {}, width: 0, height: 0, minX: 0, minY: 0, maxX: 0, maxY: 0 };
    }

    var nodeMap = Object.create(null);
    var orderedIds = [];
    for (var i = 0; i < nodeList.length; i++) {
      var n = nodeList[i];
      var id = getNodeId(n);
      if (!id || nodeMap[id]) continue;
      nodeMap[id] = n;
      orderedIds.push(id);
    }
    if (!orderedIds.length) {
      return { positions: {}, width: 0, height: 0, minX: 0, minY: 0, maxX: 0, maxY: 0 };
    }

    var adj = Object.create(null);
    var inDegree = Object.create(null);
    for (var j = 0; j < orderedIds.length; j++) {
      adj[orderedIds[j]] = [];
      inDegree[orderedIds[j]] = 0;
    }

    var seenEdge = Object.create(null);
    for (var eIdx = 0; eIdx < edgeList.length; eIdx++) {
      var ep = edgeEndpoints(edgeList[eIdx]);
      if (!ep.parent || !ep.child || ep.parent === ep.child) continue;
      if (!nodeMap[ep.parent] || !nodeMap[ep.child]) continue;
      var ek = ep.parent + "\u0000" + ep.child;
      if (seenEdge[ek]) continue;
      seenEdge[ek] = true;
      adj[ep.parent].push(ep.child);
      inDegree[ep.child] += 1;
    }

    function sortKeyForId(id) {
      var nd = nodeMap[id];
      return String(nd.short_label || nd.label || id);
    }

    for (var k = 0; k < orderedIds.length; k++) {
      var pid = orderedIds[k];
      if (adj[pid].length > 1) {
        adj[pid].sort(function (a, b) {
          return naturalCompare(sortKeyForId(a), sortKeyForId(b));
        });
      }
    }

    var rootCandidates = [];
    for (var r = 0; r < orderedIds.length; r++) {
      var rid = orderedIds[r];
      if (inDegree[rid] === 0 || isRootNode(nodeMap[rid])) {
        rootCandidates.push(rid);
      }
    }
    rootCandidates.sort(function (a, b) {
      var ra = isRootNode(nodeMap[a]) ? 0 : 1;
      var rb = isRootNode(nodeMap[b]) ? 0 : 1;
      if (ra !== rb) return ra - rb;
      var da = inDegree[a] === 0 ? 0 : 1;
      var db = inDegree[b] === 0 ? 0 : 1;
      if (da !== db) return da - db;
      return orderedIds.indexOf(a) - orderedIds.indexOf(b);
    });

    var visited = Object.create(null);
    var treeChildren = Object.create(null);
    var roots = [];

    function buildSpanningTree(startId) {
      if (visited[startId]) return;
      visited[startId] = true;
      roots.push(startId);
      var queue = [startId];
      var qHead = 0;
      while (qHead < queue.length) {
        var cur = queue[qHead++];
        var kids = [];
        var rawKids = adj[cur] || [];
        for (var c = 0; c < rawKids.length; c++) {
          var cid = rawKids[c];
          if (!visited[cid]) {
            visited[cid] = true;
            kids.push(cid);
            queue.push(cid);
          }
        }
        treeChildren[cur] = kids;
      }
    }

    for (var rc = 0; rc < rootCandidates.length; rc++) {
      buildSpanningTree(rootCandidates[rc]);
    }
    for (var rem = 0; rem < orderedIds.length; rem++) {
      buildSpanningTree(orderedIds[rem]);
    }

    var rootSet = Object.create(null);
    for (var rs = 0; rs < roots.length; rs++) {
      if (isRootNode(nodeMap[roots[rs]]) || rs === 0) {
        rootSet[roots[rs]] = isRootNode(nodeMap[roots[rs]]) || (roots.length === 1 && inDegree[roots[rs]] === 0);
      }
    }

    function nodeDims(id) {
      var big = isRootNode(nodeMap[id]) || Boolean(rootSet[id] && roots.length === 1);
      return {
        w: big ? LAYOUT_ROOT_W : LAYOUT_NODE_W,
        h: big ? LAYOUT_ROOT_H : LAYOUT_NODE_H,
      };
    }

    var spans = Object.create(null);
    function measureSubtree(id) {
      var dims = nodeDims(id);
      var base = Math.max(LAYOUT_LEAF_WIDTH, dims.w);
      var kids = treeChildren[id] || [];
      if (!kids.length) {
        spans[id] = base;
        return base;
      }
      var total = 0;
      for (var m = 0; m < kids.length; m++) {
        total += measureSubtree(kids[m]);
        if (m > 0) total += LAYOUT_SIBLING_GAP;
      }
      spans[id] = Math.max(base, total);
      return spans[id];
    }

    var positions = {};
    function assignCoords(id, leftX, depth) {
      var dims = nodeDims(id);
      var span = spans[id];
      var centerX = leftX + span / 2;
      var x = Math.round(centerX - dims.w / 2);
      var y = Math.round(depth * LAYOUT_LEVEL_SPACING);
      positions[id] = { x: x, y: y, w: dims.w, h: dims.h, depth: depth };

      var kids = treeChildren[id] || [];
      if (!kids.length) return;
      var kidsTotal = 0;
      for (var m = 0; m < kids.length; m++) {
        kidsTotal += spans[kids[m]];
        if (m > 0) kidsTotal += LAYOUT_SIBLING_GAP;
      }
      var cursorX = leftX + (span - kidsTotal) / 2;
      for (var c = 0; c < kids.length; c++) {
        var cid = kids[c];
        assignCoords(cid, cursorX, depth + 1);
        cursorX += spans[cid] + LAYOUT_SIBLING_GAP;
      }
    }

    var rootCursor = 0;
    for (var idx = 0; idx < roots.length; idx++) {
      var rtId = roots[idx];
      var rtSpan = measureSubtree(rtId);
      assignCoords(rtId, rootCursor, 0);
      rootCursor += rtSpan + LAYOUT_COMPONENT_GAP;
    }

    var minX = Infinity;
    var minY = Infinity;
    var maxX = -Infinity;
    var maxY = -Infinity;
    for (var p = 0; p < orderedIds.length; p++) {
      var pos = positions[orderedIds[p]];
      if (!pos) continue;
      if (pos.x < minX) minX = pos.x;
      if (pos.y < minY) minY = pos.y;
      if (pos.x + pos.w > maxX) maxX = pos.x + pos.w;
      if (pos.y + pos.h > maxY) maxY = pos.y + pos.h;
    }

    if (!Number.isFinite(minX)) {
      return { positions: {}, width: 0, height: 0, minX: 0, minY: 0, maxX: 0, maxY: 0 };
    }

    return {
      positions: positions,
      width: maxX - minX,
      height: maxY - minY,
      minX: minX,
      minY: minY,
      maxX: maxX,
      maxY: maxY,
    };
  }

  // ---------- Pure Tooltip Formatter ----------

  function buildTtRow(label, valueHtml, e) {
    return (
      '<div class="sg-tt-row">' +
      '<span class="sg-tt-k">' + e(label) + "</span>" +
      '<span class="sg-tt-v">' + valueHtml + "</span>" +
      "</div>"
    );
  }

  function formatNodeTooltipHtml(node) {
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var fmtSec = typeof deps.fmtSec === "function" ? deps.fmtSec : defaultFmtSec;
    var hLabel = typeof deps.harnessLabel === "function" ? deps.harnessLabel : defaultHarnessLabel;

    if (!node || typeof node !== "object") {
      return '<div class="sg-tt-card"><div class="sg-tt-empty">No node details available.</div></div>';
    }

    var statusInfo = resolveNodeStatus(node);
    var idText = getNodeId(node);
    var shortLabel = node.short_label ? String(node.short_label) : (node.label ? String(node.label) : idText);
    var headerTitle = shortLabel || idText || "Node";
    var showIdSub = idText && idText !== headerTitle;

    var parts = [];
    parts.push('<div class="sg-tt-card">');
    parts.push(
      '<div class="sg-tt-head">' +
      '<div class="sg-tt-title-wrap">' +
      '<div class="sg-tt-title mono">' + e(headerTitle) + "</div>" +
      (showIdSub ? '<div class="sg-tt-id mono">' + e(idText) + "</div>" : "") +
      "</div>" +
      '<span class="sg-tt-status sg-status-' + e(sanitizeToken(statusInfo.tone, "open")) + '">' +
      e(statusInfo.label) +
      "</span>" +
      "</div>"
    );

    var local = getNodeLocal(node);
    var author = getNodeAuthor(node);
    var hasAuthor = Boolean(author && author.handle);
    var showRacedLocal = Boolean(local && (isRacedLocalAttempt(local) || node.is_local_fleet === false));

    function pushAuthorSection() {
      if (!hasAuthor) return;
      parts.push('<div class="sg-tt-section sg-tt-author">');
      var handle = "@" + stripAt(author.handle);
      parts.push(
        buildTtRow(
          "Contributor",
          '<span class="mono sg-tt-strong">' + e(handle) + "</span>" +
          (author.is_own_account || node.is_own_account ? ' <span class="sg-tt-you">you</span>' : ""),
          e
        )
      );
      if (author.agent) {
        parts.push(buildTtRow("Agent", e(String(author.agent)), e));
      }
      if (author.model) {
        parts.push(buildTtRow("Model", '<span class="mono">' + e(String(author.model)) + "</span>", e));
      }
      if (author.polarity || node.polarity) {
        parts.push(buildTtRow("Polarity", e(String(author.polarity || node.polarity)), e));
      }
      var ptsAuth = pickNumber(author.points, node.points);
      if (ptsAuth !== null) {
        parts.push(buildTtRow("Points", '<span class="mono sg-tt-pts">' + e(formatPoints(ptsAuth)) + "</span>", e));
      }
      var created = formatCompactTime(author.created_at || node.created_at);
      if (created) {
        parts.push(buildTtRow("Created", '<span class="mono">' + e(created) + "</span>", e));
      }
      parts.push("</div>");
    }

    function pushLocalSection(isRaced) {
      if (!local) return;
      parts.push(
        isRaced
          ? '<div class="sg-tt-section sg-tt-local sg-tt-raced">'
          : '<div class="sg-tt-section sg-tt-local">'
      );
      if (isRaced) {
        parts.push(
          '<div class="sg-tt-row sg-tt-raced-head">' +
          '<span class="sg-tt-strong">' + e("Local Attempt (Raced)") + "</span>" +
          "</div>"
        );
      }
      var solverName = local.worker_label || local.solver || local.solver_name || local.worker || "local-solver";
      var harnessKey = sanitizeToken(local.harness || "", "generic-mcp");
      parts.push(buildTtRow("Solver", '<span class="mono sg-tt-strong">' + e(solverName) + "</span>", e));
      if (local.harness) {
        parts.push(
          buildTtRow(
            "Harness",
            '<span class="sg-tt-harness"><span class="sg-harness-dot sg-harness-' + e(harnessKey) + '" aria-hidden="true"></span>' +
            e(hLabel(local.harness)) +
            "</span>",
            e
          )
        );
      }

      var model = local.model ? String(local.model).trim() : "";
      var effort = local.effort ? String(local.effort).trim() : "";
      var modelEffort = model && effort ? model + " \u00b7 " + effort : (model || effort);
      if (modelEffort) {
        parts.push(buildTtRow("Model", '<span class="mono">' + e(modelEffort) + "</span>", e));
      }

      var dur = pickNumber(local.duration_sec, local.duration_s, local.elapsed_sec, local.duration);
      if (dur !== null) {
        parts.push(buildTtRow("Duration", '<span class="mono">' + e(fmtSec(dur)) + "</span>", e));
      }

      var checksPass = pickNumber(local.lean_checks_pass, local.checks_pass);
      var checksTotal = pickNumber(local.lean_checks_total, local.checks_total);
      if (checksPass !== null && checksTotal !== null) {
        parts.push(buildTtRow("Lean Checks", '<span class="mono">' + e(checksPass + "/" + checksTotal) + "</span>", e));
      } else if (typeof local.lean_checks === "string" && local.lean_checks.trim()) {
        parts.push(buildTtRow("Lean Checks", '<span class="mono">' + e(local.lean_checks.trim()) + "</span>", e));
      }

      var sizeParts = [];
      var sizeKb = pickNumber(local.size_kb, local.file_size_kb);
      if (sizeKb === null) {
        var sizeBytes = pickNumber(local.proof_bytes, local.size_bytes, local.bytes);
        if (sizeBytes !== null) sizeKb = Math.round((sizeBytes / 1024) * 10) / 10;
      }
      if (sizeKb !== null) {
        sizeParts.push((Number.isInteger(sizeKb) ? sizeKb : sizeKb.toFixed(1)) + " KB");
      }
      var lemmas = pickNumber(local.proven_lemmas, local.lemmas, local.lemma_count);
      if (lemmas !== null) sizeParts.push(lemmas + (lemmas === 1 ? " lemma" : " lemmas"));
      var sorry = pickNumber(local.sorry, local.sorry_count, local.sorries);
      if (sorry !== null) sizeParts.push(sorry + " sorry");
      if (sizeParts.length) {
        parts.push(buildTtRow("Size / Lemmas", '<span class="mono">' + e(sizeParts.join(" \u00b7 ")) + "</span>", e));
      }

      var attempts = pickNumber(local.attempts, local.attempt_count);
      if (attempts !== null) {
        parts.push(buildTtRow("Attempts", '<span class="mono">' + e(String(attempts)) + "</span>", e));
      }

      var ptsLocal = isRaced ? pickNumber(local.points) : pickNumber(local.points, node.points);
      if (ptsLocal !== null) {
        parts.push(buildTtRow("Points", '<span class="mono sg-tt-pts">' + e(formatPoints(ptsLocal)) + "</span>", e));
      }

      if (local.rescue_note) {
        parts.push(
          '<div class="sg-tt-rescue-note">' +
          '<span class="sg-tt-k">Rescue: </span>' +
          e(truncateText(local.rescue_note, RESCUE_NOTE_MAX_LEN)) +
          "</div>"
        );
      }
      parts.push("</div>");
    }

    if (showRacedLocal) {
      pushAuthorSection();
      pushLocalSection(true);
    } else if (local) {
      pushLocalSection(false);
    } else if (hasAuthor) {
      pushAuthorSection();
    }

    if (node.statement) {
      var stmt = truncateText(node.statement, STATEMENT_MAX_LEN);
      if (stmt) {
        parts.push('<div class="sg-tt-statement mono">' + e(stmt) + "</div>");
      }
    }

    var prNum = node.pr_number !== undefined && node.pr_number !== null && node.pr_number !== "" ? String(node.pr_number) : "";
    var linkUrl = safeUrl(node.pr_url || node.url || node.commit_url);
    if (prNum || linkUrl) {
      var linkText = prNum ? ("PR #" + prNum.replace(/^#/, "")) : "Open link";
      if (linkUrl) {
        parts.push(
          '<div class="sg-tt-foot">' +
          '<a class="sg-tt-link mono" href="' + e(linkUrl) + '" target="_blank" rel="noopener noreferrer">' +
          e(linkText) + " \u2197" +
          "</a>" +
          "</div>"
        );
      } else {
        parts.push('<div class="sg-tt-foot"><span class="sg-tt-link-muted mono">' + e(linkText) + "</span></div>");
      }
    }

    parts.push("</div>");
    return parts.join("");
  }

  // ---------- Index & Filtering ----------

  function getIndexProblems() {
    if (!state.index || !Array.isArray(state.index.problems)) return [];
    return state.index.problems;
  }

  function getFilteredProblems() {
    var problems = getIndexProblems();
    var cat = String(state.category || "all").trim().toLowerCase();
    var q = String(state.search || "").trim().toLowerCase();
    var out = [];
    for (var i = 0; i < problems.length; i++) {
      var p = problems[i];
      if (!p || typeof p !== "object") continue;
      if (cat && cat !== "all") {
        var pCat = String(p.category || p.category_key || p.category_slug || "").trim().toLowerCase();
        var pCatLabel = String(p.category_label || "").trim().toLowerCase();
        if (pCat !== cat && pCatLabel !== cat) continue;
      }
      if (q) {
        var hay = (
          String(p.root_id || "") + " " +
          String(p.category_label || "") + " " +
          String(p.category || "") + " " +
          String(p.title || "")
        ).toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      out.push(p);
    }
    return out;
  }

  function formatProblemOptionLabel(p) {
    var rootId = String(p.root_id || "");
    var bits = [rootId];
    var partsCount = pickNumber(p.local_total, p.parts_count, p.part_count, p.parts, p.node_count, p.total_nodes);
    var rescueCount = pickNumber(p.local_rescues, p.rescue_count, p.rescues);
    var solvedCount = pickNumber(p.local_proofs, p.solved_count, p.proved_count, p.solved, p.local_proved_count);
    var queuedCount = pickNumber(p.local_queued, p.queued_count, p.queued, p.local_queued_count);

    var indicators = 0;
    if (partsCount !== null && partsCount > 0) {
      bits.push(partsCount + (partsCount === 1 ? " part" : " parts"));
      indicators++;
    }
    if (rescueCount !== null && rescueCount > 0) {
      bits.push(rescueCount + (rescueCount === 1 ? " rescue" : " rescues"));
      indicators++;
    }
    if (indicators < 3 && solvedCount !== null && solvedCount > 0) {
      bits.push(solvedCount + " solved");
      indicators++;
    }
    if (indicators < 3 && queuedCount !== null && queuedCount > 0) {
      bits.push(queuedCount + " queued");
    }
    return bits.join(" \u00b7 ");
  }

  function populateCategorySelect() {
    var sel = getEl("sg-category-select");
    if (!sel) return;
    var fmtNum = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var problems = getIndexProblems();
    var total = state.index && pickNumber(state.index.total_problems) !== null
      ? pickNumber(state.index.total_problems)
      : problems.length;

    var categories = [];
    if (state.index && Array.isArray(state.index.categories) && state.index.categories.length) {
      for (var i = 0; i < state.index.categories.length; i++) {
        var c = state.index.categories[i];
        if (!c || typeof c !== "object") continue;
        var key = String(c.key !== undefined ? c.key : (c.id !== undefined ? c.id : (c.slug !== undefined ? c.slug : (c.category || ""))));
        var label = String(c.label || key || "Other");
        var count = pickNumber(c.count);
        categories.push({ key: key, label: label, count: count !== null ? count : 0 });
      }
    } else {
      var counts = Object.create(null);
      var labels = Object.create(null);
      for (var j = 0; j < problems.length; j++) {
        var p = problems[j];
        var ck = String(p.category || p.category_key || p.category_slug || "other");
        counts[ck] = (counts[ck] || 0) + 1;
        if (!labels[ck]) labels[ck] = String(p.category_label || ck);
      }
      var keys = Object.keys(counts).sort();
      for (var k = 0; k < keys.length; k++) {
        categories.push({ key: keys[k], label: labels[keys[k]], count: counts[keys[k]] });
      }
    }

    var opts = ['<option value="">All Categories (' + e(fmtNum(total)) + ")</option>"];
    var validKeys = { "": true, all: true };
    for (var idx = 0; idx < categories.length; idx++) {
      var cat = categories[idx];
      validKeys[cat.key.toLowerCase()] = true;
      opts.push(
        '<option value="' + e(cat.key) + '">' +
        e(cat.label + " (" + fmtNum(cat.count) + ")") +
        "</option>"
      );
    }
    sel.innerHTML = opts.join("");

    var currentLower = String(state.category || "all").toLowerCase();
    if (!validKeys[currentLower]) {
      state.category = "all";
    }
    sel.value = state.category === "all" ? "" : state.category;
  }

  function populateProblemSelect(options) {
    var sel = getEl("sg-problem-select");
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var filtered = getFilteredProblems();
    if (!sel) return filtered;

    if (!filtered.length) {
      sel.innerHTML = '<option value="">No matching problems</option>';
      sel.value = "";
      return filtered;
    }

    var opts = [];
    var hasCurrent = false;
    for (var i = 0; i < filtered.length; i++) {
      var p = filtered[i];
      var rid = String(p.root_id || "");
      if (rid === state.currentRootId) hasCurrent = true;
      opts.push(
        '<option value="' + e(rid) + '">' +
        e(formatProblemOptionLabel(p)) +
        "</option>"
      );
    }
    sel.innerHTML = opts.join("");

    if (hasCurrent) {
      sel.value = state.currentRootId;
    } else if (options && options.selectFirst) {
      sel.value = String(filtered[0].root_id || "");
    } else {
      sel.value = "";
    }
    return filtered;
  }

  function showEmptyState(message, isError) {
    var emptyEl = getEl("sg-empty");
    if (!emptyEl) return;
    emptyEl.classList.remove("hidden");
    emptyEl.classList.toggle("is-error", Boolean(isError));
    emptyEl.textContent = message;
  }

  function hideEmptyState() {
    var emptyEl = getEl("sg-empty");
    if (!emptyEl) return;
    emptyEl.classList.add("hidden");
    emptyEl.classList.remove("is-error");
  }

  function clearSvgContent() {
    var edgesLayer = getEl("sg-edges");
    var nodesLayer = getEl("sg-nodes");
    if (edgesLayer) edgesLayer.innerHTML = "";
    if (nodesLayer) nodesLayer.innerHTML = "";
    state.nodeById = Object.create(null);
    state.contribLookup = Object.create(null);
  }

  function updateTopbarCount(total) {
    var el = getEl("sg-topbar-count");
    if (!el) return;
    var fmtNum = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var n = pickNumber(total);
    el.textContent = n === null ? "0" : fmtNum(n);
  }

  function normalizeFreshness(graph) {
    var raw = "";
    if (graph && typeof graph === "object") {
      if (graph.freshness) raw = graph.freshness;
      else if (graph.upstream_freshness) raw = graph.upstream_freshness;
      else if (graph.upstream_status) raw = graph.upstream_status;
      else if (graph.upstream && typeof graph.upstream === "object") {
        raw = graph.upstream.freshness || graph.upstream.status || graph.upstream.state || "";
      } else if (graph.source) {
        raw = graph.source;
      }
    }
    var key = String(raw || "").trim().toLowerCase();
    if (key.indexOf("live") !== -1) return { key: "live", label: "live" };
    if (key.indexOf("backoff") !== -1 || key.indexOf("cooldown") !== -1) return { key: "backoff", label: "backoff" };
    if (key.indexOf("offline") !== -1 || key.indexOf("stale") !== -1 || key.indexOf("error") !== -1) return { key: "offline", label: "offline" };
    if (key.indexOf("cache") !== -1) return { key: "cached", label: "cached" };
    return { key: "cached", label: key || "cached" };
  }

  function computeGraphCounts(graph) {
    var nodes = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
    var c = (graph && (graph.counts || graph.summary || graph.stats)) || {};
    var proved = 0;
    var local = 0;
    var rescues = 0;
    var contribSet = Object.create(null);

    for (var i = 0; i < nodes.length; i++) {
      var nd = nodes[i];
      var st = resolveNodeStatus(nd);
      if (st.isProved) proved++;
      if (isLocalFleetNode(nd)) local++;
      if (st.isRescue) rescues++;
      var ck = getNodeContribKey(nd);
      if (ck) contribSet[ck] = true;
    }

    var contribCount = graph && Array.isArray(graph.contributors) && graph.contributors.length
      ? graph.contributors.length
      : Object.keys(contribSet).length;

    return {
      nodes: pickNumber(c.nodes, c.total_nodes, nodes.length) || 0,
      proved: pickNumber(c.proved, c.proved_nodes, c.proved_count, c.solved, proved) || 0,
      local: pickNumber(c.local, c.local_nodes, c.local_count, local) || 0,
      rescues: pickNumber(c.rescues, c.local_rescues, c.rescue_count, rescues) || 0,
      contributors: pickNumber(c.contributors, c.contributor_count, contribCount) || 0,
    };
  }

  function renderProblemRibbon(graph) {
    var ribbon = getEl("sg-problem-ribbon");
    if (!ribbon) return;
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var fmtNum = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;

    var problem = (graph && graph.problem && typeof graph.problem === "object") ? graph.problem : {};
    var rootId = String(problem.root_id || problem.id || state.currentRootId || "");
    var problemUrl = safeUrl(problem.url);
    var titleText = problem.title && String(problem.title).trim() !== rootId
      ? truncateText(problem.title, 72)
      : "";
    var catLabel = String(problem.category_label || problem.category || "");
    var statusInfo = resolveNodeStatus(problem);
    var counts = computeGraphCounts(graph);
    var fresh = normalizeFreshness(graph);

    var idHtml = problemUrl
      ? '<a class="sg-ribbon-id mono" href="' + e(problemUrl) + '" target="_blank" rel="noopener noreferrer">' + e(rootId) + " \u2197</a>"
      : '<span class="sg-ribbon-id mono">' + e(rootId) + "</span>";

    ribbon.innerHTML =
      '<div class="sg-ribbon-main">' +
      idHtml +
      (titleText ? '<span class="sg-ribbon-title">' + e(titleText) + "</span>" : "") +
      (catLabel ? '<span class="sg-badge sg-badge-cat">' + e(catLabel) + "</span>" : "") +
      '<span class="sg-badge sg-status-' + e(sanitizeToken(statusInfo.tone, "open")) + '">' + e(statusInfo.label) + "</span>" +
      '<span class="sg-badge sg-fresh sg-fresh-' + e(fresh.key) + '">' + e(fresh.label) + "</span>" +
      "</div>" +
      '<div class="sg-ribbon-metrics">' +
      '<span class="sg-metric"><strong class="mono">' + e(fmtNum(counts.nodes)) + "</strong> nodes</span>" +
      '<span class="sg-metric"><strong class="mono">' + e(fmtNum(counts.proved)) + "</strong> proved</span>" +
      '<span class="sg-metric"><strong class="mono">' + e(fmtNum(counts.local)) + "</strong> local</span>" +
      '<span class="sg-metric"><strong class="mono">' + e(fmtNum(counts.rescues)) + "</strong> rescues</span>" +
      '<span class="sg-metric"><strong class="mono">' + e(fmtNum(counts.contributors)) + "</strong> contributors</span>" +
      "</div>";
  }

  function buildContributorList(graph) {
    var nodes = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
    var rawContribs = graph && Array.isArray(graph.contributors) ? graph.contributors : [];
    var byKey = Object.create(null);
    var list = [];

    function upsert(item) {
      var key = String(item.key || "").trim();
      if (!key) return;
      var norm = key.toLowerCase();
      if (!byKey[norm]) {
        byKey[norm] = {
          key: key,
          label: item.label || key,
          count: 0,
          proved: 0,
          harness: item.harness || "",
          is_local_fleet: Boolean(item.is_local_fleet),
          is_own_account: Boolean(item.is_own_account),
          matchTokens: [norm],
        };
        list.push(byKey[norm]);
      }
      var rec = byKey[norm];
      if (item.label && rec.label === rec.key) rec.label = item.label;
      if (item.harness && !rec.harness) rec.harness = item.harness;
      if (item.is_local_fleet) rec.is_local_fleet = true;
      if (item.is_own_account) rec.is_own_account = true;
      if (item.count !== null && item.count !== undefined) {
        rec.count = Math.max(rec.count, Number(item.count) || 0);
      }
      if (item.proved !== null && item.proved !== undefined) {
        rec.proved = Math.max(rec.proved, Number(item.proved) || 0);
      }
      if (item.extraTokens) {
        for (var t = 0; t < item.extraTokens.length; t++) {
          var tok = String(item.extraTokens[t] || "").toLowerCase();
          if (tok && rec.matchTokens.indexOf(tok) === -1) rec.matchTokens.push(tok);
        }
      }
    }

    if (rawContribs.length) {
      for (var i = 0; i < rawContribs.length; i++) {
        var rc = rawContribs[i];
        if (!rc || typeof rc !== "object") continue;
        var isLocal = Boolean(rc.is_local_fleet || rc.is_local_solver || rc.local || rc.kind === "local");
        var isOwn = Boolean(rc.is_own_account || rc.own_account || rc.is_self);
        var rawKey = rc.key || rc.id || (isLocal && rc.solver ? "local:" + String(rc.solver).toLowerCase() : (rc.handle ? "user:" + stripAt(rc.handle).toLowerCase() : ""));
        if (!rawKey) continue;
        var label = rc.label || rc.solver || (rc.handle ? "@" + stripAt(rc.handle) : rawKey);
        var tokens = [];
        if (rc.solver) {
          tokens.push(String(rc.solver).toLowerCase());
          tokens.push("local:" + String(rc.solver).toLowerCase());
        }
        if (rc.handle) {
          var hl = stripAt(rc.handle).toLowerCase();
          tokens.push(hl);
          tokens.push("@" + hl);
          tokens.push("user:" + hl);
        }
        upsert({
          key: String(rawKey),
          label: String(label),
          count: pickNumber(rc.count, rc.node_count, rc.nodes),
          proved: pickNumber(rc.proved, rc.proved_count, rc.solved),
          harness: rc.harness || "",
          is_local_fleet: isLocal,
          is_own_account: isOwn,
          extraTokens: tokens,
        });
      }
    } else {
      for (var n = 0; n < nodes.length; n++) {
        var nd = nodes[n];
        var ck = getNodeContribKey(nd);
        if (!ck) continue;
        var local = getNodeLocal(nd);
        var author = getNodeAuthor(nd);
        var isLocal = isLocalFleetNode(nd);
        var st = resolveNodeStatus(nd);
        var lbl = (isLocal && local)
          ? String(local.solver || local.solver_name || local.worker || ck)
          : (author && author.handle ? "@" + stripAt(author.handle) : ck);
        upsert({
          key: ck,
          label: lbl,
          count: null,
          proved: null,
          harness: (isLocal && local) ? (local.harness || "") : "",
          is_local_fleet: isLocal,
          is_own_account: isOwnAccountNode(nd),
          extraTokens: getNodeContribMatchTokens(nd),
        });
        var rec = byKey[ck.toLowerCase()];
        if (rec) {
          rec.count += 1;
          if (st.isProved) rec.proved += 1;
        }
      }
    }

    list.sort(function (a, b) {
      var rankA = a.is_local_fleet ? 0 : (a.is_own_account ? 1 : 2);
      var rankB = b.is_local_fleet ? 0 : (b.is_own_account ? 1 : 2);
      if (rankA !== rankB) return rankA - rankB;
      if (b.proved !== a.proved) return b.proved - a.proved;
      if (b.count !== a.count) return b.count - a.count;
      return naturalCompare(a.label, b.label);
    });

    state.contribLookup = Object.create(null);
    for (var idx = 0; idx < list.length; idx++) {
      state.contribLookup[list[idx].key.toLowerCase()] = list[idx];
    }
    return list;
  }

  function renderContributorBar(graph) {
    var bar = getEl("sg-contrib-bar");
    var contribs = buildContributorList(graph);

    if (state.activeContributor) {
      var stillExists = false;
      var activeLower = state.activeContributor.toLowerCase();
      for (var i = 0; i < contribs.length; i++) {
        if (contribs[i].key.toLowerCase() === activeLower) {
          stillExists = true;
          break;
        }
      }
      if (!stillExists) state.activeContributor = null;
    }

    if (!bar) return;
    if (!contribs.length) {
      bar.innerHTML = "";
      return;
    }

    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var fmtNum = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var activeKey = state.activeContributor ? state.activeContributor.toLowerCase() : "";

    var html = [];
    for (var c = 0; c < contribs.length; c++) {
      var item = contribs[c];
      var isActive = activeKey && item.key.toLowerCase() === activeKey;
      var classes = ["sg-contrib-chip"];
      if (item.is_local_fleet) classes.push("is-local-fleet");
      else if (item.is_own_account) classes.push("is-own-account");
      if (isActive) classes.push("is-active");

      var dotHtml = "";
      if (item.is_local_fleet) {
        var hKey = sanitizeToken(item.harness || "generic-mcp", "generic-mcp");
        dotHtml = '<span class="sg-contrib-dot sg-harness-dot sg-harness-' + e(hKey) + '" aria-hidden="true"></span>';
      } else if (item.is_own_account) {
        dotHtml = '<span class="sg-contrib-dot sg-dot-own" aria-hidden="true"></span>';
      } else {
        dotHtml = '<span class="sg-contrib-dot sg-dot-ext" aria-hidden="true"></span>';
      }

      var countHtml = item.count > 0 ? '<span class="sg-contrib-count mono">' + e(fmtNum(item.count)) + "</span>" : "";
      html.push(
        '<button type="button" class="' + classes.join(" ") + '" data-contrib-key="' + e(item.key) + '" aria-pressed="' + (isActive ? "true" : "false") + '">' +
        dotHtml +
        '<span class="sg-contrib-label">' + e(item.label) + "</span>" +
        countHtml +
        "</button>"
      );
    }
    bar.innerHTML = html.join("");
  }

  function tokenSetMatchesActive(rawTokens, activeLower) {
    if (!activeLower) return false;
    var activeRec = state.contribLookup[activeLower];
    var accepted = activeRec && activeRec.matchTokens ? activeRec.matchTokens : [activeLower];
    for (var i = 0; i < rawTokens.length; i++) {
      var t = rawTokens[i];
      if (!t) continue;
      if (accepted.indexOf(t) !== -1) return true;
    }
    return false;
  }

  function applyContributorHighlight() {
    var activeLower = state.activeContributor ? String(state.activeContributor).toLowerCase() : "";
    var bar = getEl("sg-contrib-bar");
    if (bar && typeof bar.querySelectorAll === "function") {
      var chips = bar.querySelectorAll(".sg-contrib-chip");
      for (var c = 0; c < chips.length; c++) {
        var chip = chips[c];
        var ck = String(chip.getAttribute("data-contrib-key") || "").toLowerCase();
        var isOn = Boolean(activeLower && ck === activeLower);
        chip.classList.toggle("is-active", isOn);
        chip.setAttribute("aria-pressed", isOn ? "true" : "false");
      }
    }

    var matchingIds = Object.create(null);
    var nodesLayer = getEl("sg-nodes");
    if (nodesLayer && typeof nodesLayer.querySelectorAll === "function") {
      var nodeEls = nodesLayer.querySelectorAll(".sg-node");
      for (var n = 0; n < nodeEls.length; n++) {
        var nel = nodeEls[n];
        if (!activeLower) {
          nel.classList.remove("is-dimmed");
          nel.classList.remove("is-highlighted");
          continue;
        }
        var nid = String(nel.getAttribute("data-node-id") || "");
        var nodeObj = state.nodeById[nid];
        var tokens = nodeObj ? getNodeContribMatchTokens(nodeObj) : [];
        var rawAttr = String(nel.getAttribute("data-contrib-key") || "").toLowerCase();
        if (rawAttr && tokens.indexOf(rawAttr) === -1) tokens.push(rawAttr);
        var match = tokenSetMatchesActive(tokens, activeLower);
        if (match) matchingIds[nid] = true;
        nel.classList.toggle("is-highlighted", match);
        nel.classList.toggle("is-dimmed", !match);
      }
    }

    var edgesLayer = getEl("sg-edges");
    if (edgesLayer && typeof edgesLayer.querySelectorAll === "function") {
      var edgeEls = edgesLayer.querySelectorAll(".sg-edge, .sg-edge-flow");
      for (var e = 0; e < edgeEls.length; e++) {
        var eel = edgeEls[e];
        if (!activeLower) {
          eel.classList.remove("is-dimmed");
          eel.classList.remove("is-highlighted");
          continue;
        }
        var childId = String(eel.getAttribute("data-child") || "");
        var parentId = String(eel.getAttribute("data-parent") || "");
        var edgeMatch = Boolean(matchingIds[childId]);
        eel.classList.toggle("is-highlighted", edgeMatch);
        eel.classList.toggle("is-dimmed", !edgeMatch);
      }
    }
  }

  // ---------- SVG Rendering ----------

  function createSvgEl(tag) {
    if (!hasDoc()) return null;
    if (typeof document.createElementNS === "function") {
      return document.createElementNS(SVG_NS, tag);
    }
    return document.createElement(tag);
  }

  function ensureSvgLayers() {
    var svg = getEl("sg-svg");
    if (!svg) return null;

    var defs = getEl("sg-defs");
    if (!defs) {
      defs = createSvgEl("defs");
      defs.setAttribute("id", "sg-defs");
      svg.appendChild(defs);
    }

    var viewport = getEl("sg-viewport");
    if (!viewport) {
      viewport = createSvgEl("g");
      viewport.setAttribute("id", "sg-viewport");
      svg.appendChild(viewport);
    }

    var edges = getEl("sg-edges");
    if (!edges) {
      edges = createSvgEl("g");
      edges.setAttribute("id", "sg-edges");
      viewport.appendChild(edges);
    }

    var nodes = getEl("sg-nodes");
    if (!nodes) {
      nodes = createSvgEl("g");
      nodes.setAttribute("id", "sg-nodes");
      viewport.appendChild(nodes);
    }

    if (nodes && isInitialized) {
      bindNodesLayerListeners(nodes);
    }

    return { svg: svg, defs: defs, viewport: viewport, edges: edges, nodes: nodes };
  }

  function buildArrowMarker(id, fillColor) {
    var marker = createSvgEl("marker");
    marker.setAttribute("id", id);
    marker.setAttribute("viewBox", "0 0 10 10");
    marker.setAttribute("refX", "8.5");
    marker.setAttribute("refY", "5");
    marker.setAttribute("markerWidth", "6");
    marker.setAttribute("markerHeight", "6");
    marker.setAttribute("orient", "auto-start-reverse");
    var path = createSvgEl("path");
    path.setAttribute("d", "M 1 1.5 L 9 5 L 1 8.5 z");
    path.setAttribute("fill", fillColor);
    marker.appendChild(path);
    return marker;
  }

  function buildGlowFilter(id, stdDev) {
    var filter = createSvgEl("filter");
    filter.setAttribute("id", id);
    filter.setAttribute("x", "-35%");
    filter.setAttribute("y", "-35%");
    filter.setAttribute("width", "170%");
    filter.setAttribute("height", "170%");
    var blur = createSvgEl("feGaussianBlur");
    blur.setAttribute("in", "SourceGraphic");
    blur.setAttribute("stdDeviation", String(stdDev));
    blur.setAttribute("result", "sgBlur");
    var merge = createSvgEl("feMerge");
    var m1 = createSvgEl("feMergeNode");
    m1.setAttribute("in", "sgBlur");
    var m2 = createSvgEl("feMergeNode");
    m2.setAttribute("in", "SourceGraphic");
    merge.appendChild(m1);
    merge.appendChild(m2);
    filter.appendChild(blur);
    filter.appendChild(merge);
    return filter;
  }

  function populateDefs(defs) {
    defs.innerHTML = "";
    defs.appendChild(buildArrowMarker("sg-arrow-default", "#64748b"));
    defs.appendChild(buildArrowMarker("sg-arrow-proved", "#10b981"));
    defs.appendChild(buildArrowMarker("sg-arrow-local", "#38bdf8"));
    defs.appendChild(buildArrowMarker("sg-arrow-rescue", "#f59e0b"));
    defs.appendChild(buildArrowMarker("sg-arrow-refuted", "#f87171"));
    defs.appendChild(buildGlowFilter("sg-glow-local", 4));
    defs.appendChild(buildGlowFilter("sg-glow-own", 3.2));
    defs.appendChild(buildGlowFilter("sg-glow-rescue", 3));
  }

  function edgeToneForChild(childNode, statusInfo) {
    if (statusInfo.isRescue) return "rescue";
    if (statusInfo.tone === "refuted") return "refuted";
    if (statusInfo.tone === "proved-local" || statusInfo.tone === "queued" || statusInfo.tone === "reduced-local") return "local";
    if (statusInfo.isProved || statusInfo.tone === "reduced-ext") return "proved";
    if (isLocalFleetNode(childNode)) return "local";
    return "default";
  }

  function renderGraph(graph) {
    var nodesList = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
    var edgesList = graph && Array.isArray(graph.edges) ? graph.edges : [];
    var layout = computeTreeLayout(nodesList, edgesList);
    state.graph = graph || null;
    state.layout = layout;
    state.nodeById = Object.create(null);

    for (var i = 0; i < nodesList.length; i++) {
      var nid = getNodeId(nodesList[i]);
      if (nid && !state.nodeById[nid]) state.nodeById[nid] = nodesList[i];
    }

    var layers = ensureSvgLayers();
    if (!layers) return layout;

    populateDefs(layers.defs);
    layers.edges.innerHTML = "";
    layers.nodes.innerHTML = "";

    if (!nodesList.length) {
      showEmptyState("No solver graph nodes available for this problem.", false);
      return layout;
    }
    hideEmptyState();

    // Render edges (parent -> child base curve + child -> parent animated flow on proved/local edges)
    for (var eIdx = 0; eIdx < edgesList.length; eIdx++) {
      var edge = edgesList[eIdx];
      var ep = edgeEndpoints(edge);
      var pPos = layout.positions[ep.parent];
      var cPos = layout.positions[ep.child];
      if (!pPos || !cPos) continue;

      var childNode = state.nodeById[ep.child] || {};
      var childStatus = resolveNodeStatus(childNode);
      var edgeTone = edgeToneForChild(childNode, childStatus);
      var childContrib = getNodeContribKey(childNode);

      var x1 = pPos.x + pPos.w / 2;
      var y1 = pPos.y + pPos.h;
      var x2 = cPos.x + cPos.w / 2;
      var y2 = cPos.y;
      var midY = (y1 + y2) / 2;

      var dDown = "M " + x1 + " " + y1 + " C " + x1 + " " + midY + ", " + x2 + " " + midY + ", " + x2 + " " + y2;
      var dUp = "M " + x2 + " " + y2 + " C " + x2 + " " + midY + ", " + x1 + " " + midY + ", " + x1 + " " + y1;

      var edgeClasses = ["sg-edge", "sg-edge-" + edgeTone];
      if (childStatus.isProved) edgeClasses.push("is-proved");
      if (isLocalFleetNode(childNode)) edgeClasses.push("is-local");
      if (childStatus.isRescue) edgeClasses.push("is-rescue");
      if (!childStatus.isProved && !isLocalFleetNode(childNode) && !childStatus.isRescue) edgeClasses.push("is-open");

      var basePath = createSvgEl("path");
      basePath.setAttribute("class", edgeClasses.join(" "));
      basePath.setAttribute("d", dDown);
      basePath.setAttribute("fill", "none");
      basePath.setAttribute("marker-end", "url(#sg-arrow-" + edgeTone + ")");
      basePath.setAttribute("data-parent", ep.parent);
      basePath.setAttribute("data-child", ep.child);
      if (childContrib) basePath.setAttribute("data-contrib-key", childContrib);
      layers.edges.appendChild(basePath);

      if (childStatus.isProved || isLocalFleetNode(childNode) || childStatus.isRescue) {
        var flowPath = createSvgEl("path");
        flowPath.setAttribute("class", "sg-edge-flow sg-edge-flow-" + edgeTone);
        flowPath.setAttribute("d", dUp);
        flowPath.setAttribute("fill", "none");
        flowPath.setAttribute("data-parent", ep.parent);
        flowPath.setAttribute("data-child", ep.child);
        if (childContrib) flowPath.setAttribute("data-contrib-key", childContrib);
        layers.edges.appendChild(flowPath);
      }
    }

    // Render nodes
    var ids = Object.keys(layout.positions);
    for (var nIdx = 0; nIdx < ids.length; nIdx++) {
      var id = ids[nIdx];
      var pos = layout.positions[id];
      var node = state.nodeById[id];
      if (!node || !pos) continue;

      var statusInfo = resolveNodeStatus(node);
      var isRoot = isRootNode(node) || (pos.depth === 0 && pos.w === LAYOUT_ROOT_W);
      var isLocal = isLocalFleetNode(node);
      var isOwn = isOwnAccountNode(node);
      var contribKey = getNodeContribKey(node);

      var gClasses = ["sg-node", "sg-node-" + sanitizeToken(statusInfo.tone, "open")];
      if (isRoot) gClasses.push("is-root");
      if (isLocal) {
        gClasses.push("is-local");
        gClasses.push("is-local-fleet");
        var hkNode = sanitizeToken((getNodeLocal(node) || {}).harness || "", "other");
        var hkClass = (hkNode === "codex" || hkNode === "claude-code" || hkNode === "antigravity") ? hkNode : "other";
        gClasses.push("harness-" + hkClass);
      } else {
        gClasses.push("is-upstream");
      }
      if (isOwn) gClasses.push("is-own-account");
      if (statusInfo.isRescue) gClasses.push("is-rescue");
      if (statusInfo.tone === "open") gClasses.push("is-open");
      if (statusInfo.tone === "refuted") gClasses.push("is-refuted");
      if (state.pinnedNodeId && state.pinnedNodeId === id) gClasses.push("is-selected");

      var g = createSvgEl("g");
      g.setAttribute("class", gClasses.join(" "));
      g.setAttribute("data-node-id", id);
      if (contribKey) g.setAttribute("data-contrib-key", contribKey);
      g.setAttribute("transform", "translate(" + pos.x + "," + pos.y + ")");
      g.setAttribute("tabindex", "0");
      g.setAttribute("role", "button");

      var shortLabel = getNodeShortLabel(node, isRoot);
      var subLabel = getNodeSubtitle(node);
      var tagLabel = getNodeTag(node, statusInfo);
      g.setAttribute("aria-label", shortLabel + " \u2014 " + statusInfo.label + (subLabel ? " (" + subLabel + ")" : ""));

      if (isLocal || isOwn || statusInfo.isRescue) {
        var halo = createSvgEl("rect");
        halo.setAttribute("class", "sg-node-halo");
        halo.setAttribute("x", "-3");
        halo.setAttribute("y", "-3");
        halo.setAttribute("width", String(pos.w + 6));
        halo.setAttribute("height", String(pos.h + 6));
        halo.setAttribute("rx", "13");
        halo.setAttribute("ry", "13");
        halo.setAttribute("filter", isLocal ? "url(#sg-glow-local)" : (isOwn ? "url(#sg-glow-own)" : "url(#sg-glow-rescue)"));
        g.appendChild(halo);
      }

      var core = createSvgEl("rect");
      core.setAttribute("class", "sg-node-core");
      core.setAttribute("x", "0");
      core.setAttribute("y", "0");
      core.setAttribute("width", String(pos.w));
      core.setAttribute("height", String(pos.h));
      core.setAttribute("rx", "10");
      core.setAttribute("ry", "10");
      g.appendChild(core);

      var dot = createSvgEl("circle");
      dot.setAttribute("class", "sg-node-dot sg-dot-" + sanitizeToken(statusInfo.tone, "open"));
      dot.setAttribute("cx", "14");
      dot.setAttribute("cy", isRoot ? "20" : "18");
      dot.setAttribute("r", "4.5");
      g.appendChild(dot);

      var title = createSvgEl("text");
      title.setAttribute("class", "sg-node-title");
      title.setAttribute("x", "25");
      title.setAttribute("y", isRoot ? "24" : "22");
      title.textContent = shortLabel;
      g.appendChild(title);

      if (tagLabel) {
        var tag = createSvgEl("text");
        tag.setAttribute("class", "sg-node-tag sg-tag-" + sanitizeToken(statusInfo.tone, "open"));
        tag.setAttribute("x", String(pos.w - 10));
        tag.setAttribute("y", isRoot ? "24" : "22");
        tag.setAttribute("text-anchor", "end");
        tag.textContent = truncateText(tagLabel, 8);
        g.appendChild(tag);
      }

      var sub = createSvgEl("text");
      sub.setAttribute("class", "sg-node-sub");
      sub.setAttribute("x", "14");
      sub.setAttribute("y", isRoot ? "45" : "41");
      sub.textContent = subLabel;
      g.appendChild(sub);

      layers.nodes.appendChild(g);
    }

    applyTransform();
    applyContributorHighlight();
    return layout;
  }

  // ---------- Pan, Zoom & Fit ----------

  function applyTransform() {
    var viewport = getEl("sg-viewport");
    if (!viewport) return;
    viewport.setAttribute(
      "transform",
      "translate(" + Math.round(state.panX * 100) / 100 + "," + Math.round(state.panY * 100) / 100 + ") scale(" + Math.round(state.zoom * 1000) / 1000 + ")"
    );
  }

  function getStageSize() {
    var stage = getEl("sg-stage");
    if (!stage) return { w: 0, h: 0, rect: null };
    var rect = typeof stage.getBoundingClientRect === "function" ? stage.getBoundingClientRect() : null;
    var w = rect && rect.width > 0 ? rect.width : (stage.clientWidth || 0);
    var h = rect && rect.height > 0 ? rect.height : (stage.clientHeight || 0);
    return { w: w, h: h, rect: rect };
  }

  function fitGraphToStage() {
    if (!state.layout || state.layout.width <= 0 || state.layout.height <= 0) {
      state.zoom = 1;
      state.panX = 0;
      state.panY = 0;
      state.needsFit = false;
      applyTransform();
      return;
    }
    var size = getStageSize();
    if (size.w <= 0 || size.h <= 0) {
      state.needsFit = true;
      return;
    }
    var availW = Math.max(80, size.w - FIT_PADDING * 2);
    var availH = Math.max(80, size.h - FIT_PADDING * 2);
    var fitScale = Math.min(
      availW / Math.max(state.layout.width, 1),
      availH / Math.max(state.layout.height, 1),
      AUTO_FIT_MAX_ZOOM
    );
    state.zoom = clamp(fitScale, ZOOM_MIN, ZOOM_MAX);
    state.panX = (size.w - state.layout.width * state.zoom) / 2 - state.layout.minX * state.zoom;
    if (state.layout.height * state.zoom <= availH) {
      state.panY = (size.h - state.layout.height * state.zoom) / 2 - state.layout.minY * state.zoom;
    } else {
      state.panY = FIT_PADDING - state.layout.minY * state.zoom;
    }
    state.needsFit = false;
    state.hasUserTransformed = false;
    applyTransform();
  }

  function zoomAroundPoint(factor, anchorX, anchorY) {
    var oldZoom = state.zoom || 1;
    var nextZoom = clamp(oldZoom * factor, ZOOM_MIN, ZOOM_MAX);
    if (nextZoom === oldZoom) return;
    var worldX = (anchorX - state.panX) / oldZoom;
    var worldY = (anchorY - state.panY) / oldZoom;
    state.zoom = nextZoom;
    state.panX = anchorX - worldX * nextZoom;
    state.panY = anchorY - worldY * nextZoom;
    state.hasUserTransformed = true;
    applyTransform();
  }

  function zoomAroundStageCenter(factor) {
    var size = getStageSize();
    zoomAroundPoint(factor, size.w / 2, size.h / 2);
  }

  // ---------- Tooltip Management ----------

  function clampAndPositionTooltip(anchorX, anchorY) {
    var tip = getEl("sg-tooltip");
    if (!tip) return;
    var size = getStageSize();
    var stageW = size.w || 640;
    var stageH = size.h || 420;
    var tipW = tip.offsetWidth || 290;
    var tipH = tip.offsetHeight || 190;

    var left = anchorX + TOOLTIP_OFFSET_X;
    var top = anchorY + TOOLTIP_OFFSET_Y;

    if (left + tipW + TOOLTIP_PADDING > stageW) {
      left = anchorX - tipW - TOOLTIP_OFFSET_X;
    }
    if (top + tipH + TOOLTIP_PADDING > stageH) {
      top = anchorY - tipH - TOOLTIP_OFFSET_Y;
    }

    left = clamp(left, TOOLTIP_PADDING, Math.max(TOOLTIP_PADDING, stageW - tipW - TOOLTIP_PADDING));
    top = clamp(top, TOOLTIP_PADDING, Math.max(TOOLTIP_PADDING, stageH - tipH - TOOLTIP_PADDING));

    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
  }

  function getAnchorForNodeEl(nodeEl, nodeId) {
    var size = getStageSize();
    if (nodeEl && typeof nodeEl.getBoundingClientRect === "function" && size.rect) {
      var nr = nodeEl.getBoundingClientRect();
      if (nr && nr.width > 0) {
        return {
          x: nr.right - size.rect.left,
          y: nr.top - size.rect.top + nr.height / 2,
        };
      }
    }
    var pos = state.layout && state.layout.positions ? state.layout.positions[nodeId] : null;
    if (pos) {
      return {
        x: state.panX + (pos.x + pos.w) * state.zoom,
        y: state.panY + (pos.y + pos.h / 2) * state.zoom,
      };
    }
    return { x: size.w / 2, y: size.h / 2 };
  }

  function showTooltipForNode(nodeId, anchorX, anchorY, pinned) {
    var tip = getEl("sg-tooltip");
    var node = state.nodeById[nodeId];
    if (!tip || !node) return;
    tip.innerHTML = formatNodeTooltipHtml(node);
    tip.classList.remove("hidden");
    tip.classList.toggle("is-pinned", Boolean(pinned));
    clampAndPositionTooltip(anchorX, anchorY);
  }

  function hideTooltip(force) {
    if (state.pinnedNodeId && !force) return;
    var tip = getEl("sg-tooltip");
    if (tip) {
      tip.classList.add("hidden");
      tip.classList.remove("is-pinned");
      tip.innerHTML = "";
    }
    activeHoverNodeId = null;
  }

  function syncSelectedNodeClasses() {
    var nodesLayer = getEl("sg-nodes");
    if (!nodesLayer || typeof nodesLayer.querySelectorAll !== "function") return;
    var nodeEls = nodesLayer.querySelectorAll(".sg-node");
    for (var i = 0; i < nodeEls.length; i++) {
      var el = nodeEls[i];
      var nid = String(el.getAttribute("data-node-id") || "");
      el.classList.toggle("is-selected", Boolean(state.pinnedNodeId && nid === state.pinnedNodeId));
    }
  }

  function unpinTooltip() {
    if (!state.pinnedNodeId) return;
    state.pinnedNodeId = null;
    syncSelectedNodeClasses();
    hideTooltip(true);
  }

  function findNodeEl(target) {
    if (!target) return null;
    if (typeof target.closest === "function") {
      return target.closest(".sg-node");
    }
    var cur = target;
    while (cur && cur !== document) {
      if (cur.classList && typeof cur.classList.contains === "function" && cur.classList.contains("sg-node")) {
        return cur;
      }
      cur = cur.parentNode;
    }
    return null;
  }

  function targetMatchesControl(target) {
    if (!target) return false;
    var selector = "button, a, input, select, textarea, label, .sg-contrib-chip, #sg-tooltip, .sg-tooltip, #sg-web-layer, #sg-web-canvas, #sg-web-tooltip, #sg-web-filter, #sg-view-hud, [data-sg-no-pan]";
    if (typeof target.closest === "function") {
      return Boolean(target.closest(selector));
    }
    return false;
  }

  // ---------- Async Loaders ----------

  function unwrapApiResponse(res) {
    if (
      res &&
      typeof res === "object" &&
      !Array.isArray(res) &&
      res.data &&
      typeof res.data === "object" &&
      ("ok" in res || "status" in res)
    ) {
      return res.data;
    }
    return res;
  }

  function loadIndex(opts) {
    var options = opts && typeof opts === "object" ? opts : {};
    var silent = Boolean(options.silent);
    var autoSelect = Boolean(options.autoSelect);
    var reqId = ++state.indexReqSeq;

    return Promise.resolve()
      .then(function () {
        return deps.api("GET", "/api/solver-graph/index");
      })
      .then(function (res) {
        if (reqId !== state.indexReqSeq) return null;
        var payload = unwrapApiResponse(res);
        if (payload && typeof payload === "object" && payload.ok === false) {
          throw new Error(payload.error || "Failed to load Solver Graph index");
        }
        var data = payload && typeof payload === "object" ? payload : { total_problems: 0, categories: [], problems: [] };
        state.index = data;

        var total = pickNumber(data.total_problems);
        if (total === null) total = Array.isArray(data.problems) ? data.problems.length : 0;
        updateTopbarCount(total);

        populateCategorySelect();
        var web = getSolverWeb();
        var stayInWeb = Boolean(web && state.viewMode === "web");
        var hasGetActiveTab = typeof deps.getActiveTab === "function";
        var tabActive = hasGetActiveTab ? deps.getActiveTab() === "solver-graph" : autoSelect;
        var shouldAutoLoadSimple = Boolean(tabActive && (autoSelect || state.viewMode === "simple"));
        var filtered = populateProblemSelect({ selectFirst: shouldAutoLoadSimple && !stayInWeb && !state.currentRootId });

        if (stayInWeb) {
          applyViewModeDom();
          if (tabActive && typeof web.activate === "function") {
            web.activate();
          }
          if (!filtered.length && !state.currentRootId) {
            showEmptyState("No solver graph problems found yet.", false);
          }
          return data;
        }

        if (!filtered.length && !state.currentRootId) {
          showEmptyState("No solver graph problems found yet.", false);
        } else if (shouldAutoLoadSimple && !state.currentRootId && filtered.length > 0 && filtered[0].root_id) {
          return loadProblem(filtered[0].root_id, { refresh: false, silent: silent }).then(function () {
            return data;
          });
        }
        return data;
      })
      .catch(function (err) {
        if (reqId !== state.indexReqSeq) return null;
        var msg = err && err.message ? err.message : String(err || "Unknown error");
        if (!state.currentRootId) {
          showEmptyState("Unable to load Solver Graph index: " + msg, true);
        }
        if (!silent && typeof deps.showToast === "function") {
          deps.showToast("Solver Graph index failed: " + msg, "err");
        }
        return null;
      });
  }

  function loadProblem(rootId, opts) {
    var options = opts && typeof opts === "object" ? opts : {};
    var refresh = Boolean(options.refresh);
    var silent = Boolean(options.silent);
    var id = String(rootId || "").trim();
    if (!id) return Promise.resolve(null);

    var reqId = ++state.reqSeq;
    var switching = id !== state.currentRootId;
    state.currentRootId = id;
    state.loading = true;

    if (switching) {
      unpinTooltip();
      state.activeContributor = null;
    }

    var sel = getEl("sg-problem-select");
    if (sel && sel.value !== id) sel.value = id;

    var stage = getEl("sg-stage");
    if (stage) stage.classList.add("is-loading");

    var url = "/api/solver-graph/problem?root=" + encodeURIComponent(id) + (refresh ? "&refresh=1" : "");

    return Promise.resolve()
      .then(function () {
        return deps.api("GET", url);
      })
      .then(function (res) {
        if (reqId !== state.reqSeq) return null;
        state.loading = false;
        if (stage) stage.classList.remove("is-loading");

        var payload = unwrapApiResponse(res);
        if (payload && typeof payload === "object" && payload.ok === false) {
          throw new Error(payload.error || "Failed to load problem graph");
        }
        var graph = (payload && payload.graph && Array.isArray(payload.graph.nodes)) ? payload.graph : (payload || {});
        state.graph = graph;

        if (state.pinnedNodeId) {
          var stillPresent = false;
          var nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
          for (var i = 0; i < nodes.length; i++) {
            if (getNodeId(nodes[i]) === state.pinnedNodeId) {
              stillPresent = true;
              break;
            }
          }
          if (!stillPresent) unpinTooltip();
        }

        renderProblemRibbon(graph);
        renderContributorBar(graph);
        renderGraph(graph);
        fitGraphToStage();
        return graph;
      })
      .catch(function (err) {
        if (reqId !== state.reqSeq) return null;
        state.loading = false;
        if (stage) stage.classList.remove("is-loading");
        var msg = err && err.message ? err.message : String(err || "Unknown error");
        state.graph = null;
        state.layout = null;
        unpinTooltip();
        clearSvgContent();
        showEmptyState("Unable to load problem " + id + ": " + msg, true);
        if (!silent && typeof deps.showToast === "function") {
          deps.showToast("Failed to load " + id + ": " + msg, "err");
        }
        return null;
      });
  }

  // ---------- Event Binding ----------

  function bindResizeObserver() {
    var stage = getEl("sg-stage");
    if (!stage || typeof ResizeObserver !== "function") return;
    if (observedStage === stage && resizeObserver) return;
    if (resizeObserver && observedStage) {
      try {
        resizeObserver.unobserve(observedStage);
      } catch (_err) {
        // Ignore teardown failures on detached nodes.
      }
    }
    observedStage = stage;
    resizeObserver = new ResizeObserver(function () {
      if (state.needsFit && state.layout && !state.hasUserTransformed) {
        fitGraphToStage();
      }
      if (state.pinnedNodeId) {
        var nodesLayer = getEl("sg-nodes");
        var pinnedEl = null;
        if (nodesLayer && typeof nodesLayer.querySelectorAll === "function") {
          var list = nodesLayer.querySelectorAll(".sg-node");
          for (var i = 0; i < list.length; i++) {
            if (list[i].getAttribute("data-node-id") === state.pinnedNodeId) {
              pinnedEl = list[i];
              break;
            }
          }
        }
        var anchor = getAnchorForNodeEl(pinnedEl, state.pinnedNodeId);
        clampAndPositionTooltip(anchor.x, anchor.y);
      }
    });
    resizeObserver.observe(stage);
  }

  function bindNodesLayerListeners(nodesLayer) {
    if (!nodesLayer || !markBound(nodesLayer)) return;

    nodesLayer.addEventListener("mouseover", function (ev) {
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      var nid = String(nodeEl.getAttribute("data-node-id") || "");
      if (!nid || (state.pinnedNodeId && state.pinnedNodeId !== nid)) return;
      activeHoverNodeId = nid;
      var size = getStageSize();
      var ax = size.rect ? ev.clientX - size.rect.left : getAnchorForNodeEl(nodeEl, nid).x;
      var ay = size.rect ? ev.clientY - size.rect.top : getAnchorForNodeEl(nodeEl, nid).y;
      showTooltipForNode(nid, ax, ay, state.pinnedNodeId === nid);
    });

    nodesLayer.addEventListener("mousemove", function (ev) {
      if (state.pinnedNodeId || !activeHoverNodeId) return;
      var size = getStageSize();
      if (!size.rect) return;
      clampAndPositionTooltip(ev.clientX - size.rect.left, ev.clientY - size.rect.top);
    });

    nodesLayer.addEventListener("mouseout", function (ev) {
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      if (ev.relatedTarget && typeof nodeEl.contains === "function" && nodeEl.contains(ev.relatedTarget)) return;
      if (!state.pinnedNodeId) hideTooltip(false);
    });

    nodesLayer.addEventListener("focusin", function (ev) {
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      var nid = String(nodeEl.getAttribute("data-node-id") || "");
      if (!nid || (state.pinnedNodeId && state.pinnedNodeId !== nid)) return;
      var anchor = getAnchorForNodeEl(nodeEl, nid);
      showTooltipForNode(nid, anchor.x, anchor.y, state.pinnedNodeId === nid);
    });

    nodesLayer.addEventListener("focusout", function (ev) {
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      var tip = getEl("sg-tooltip");
      if (ev.relatedTarget && tip && typeof tip.contains === "function" && tip.contains(ev.relatedTarget)) return;
      if (!state.pinnedNodeId) hideTooltip(false);
    });

    nodesLayer.addEventListener("click", function (ev) {
      if (suppressNextNodeClick) {
        suppressNextNodeClick = false;
        return;
      }
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      var nid = String(nodeEl.getAttribute("data-node-id") || "");
      if (!nid) return;
      if (state.pinnedNodeId === nid) {
        unpinTooltip();
        return;
      }
      state.pinnedNodeId = nid;
      syncSelectedNodeClasses();
      var anchor = getAnchorForNodeEl(nodeEl, nid);
      showTooltipForNode(nid, anchor.x, anchor.y, true);
    });

    nodesLayer.addEventListener("keydown", function (ev) {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      var nodeEl = findNodeEl(ev.target);
      if (!nodeEl) return;
      if (typeof ev.preventDefault === "function") ev.preventDefault();
      var nid = String(nodeEl.getAttribute("data-node-id") || "");
      if (!nid) return;
      if (state.pinnedNodeId === nid) {
        unpinTooltip();
      } else {
        state.pinnedNodeId = nid;
        syncSelectedNodeClasses();
        var anchor = getAnchorForNodeEl(nodeEl, nid);
        showTooltipForNode(nid, anchor.x, anchor.y, true);
      }
    });
  }

  function init(userDeps) {
    isInitialized = true;
    var fresh = createDefaultDeps();
    if (userDeps && typeof userDeps === "object") {
      var keys = Object.keys(fresh);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (typeof userDeps[k] === "function") {
          fresh[k] = userDeps[k];
        }
      }
    }
    deps = fresh;

    if (!hasDoc()) return;

    var modeWebBtn = getEl("sg-btn-mode-web");
    if (modeWebBtn && markBound(modeWebBtn)) {
      modeWebBtn.addEventListener("click", function () {
        setViewMode("web");
      });
    }

    var modeSimpleBtn = getEl("sg-btn-mode-simple");
    if (modeSimpleBtn && markBound(modeSimpleBtn)) {
      modeSimpleBtn.addEventListener("click", function () {
        setViewMode("simple");
      });
    }

    applyViewModeDom();

    var web = getSolverWeb();
    if (web && typeof web.init === "function") {
      web.init({
        api: deps.api,
        esc: deps.esc,
        fmtNumber: deps.fmtNumber,
        harnessLabel: deps.harnessLabel,
        onOpenProblem: function (rootId) {
          setViewMode("simple", { skipAutoLoad: true });
          loadProblem(rootId);
        },
      });
    }

    var catSel = getEl("sg-category-select");
    if (catSel && markBound(catSel)) {
      catSel.addEventListener("change", function () {
        state.category = catSel.value ? String(catSel.value) : "all";
        if (state.viewMode === "web") {
          populateProblemSelect({ selectFirst: false });
          return;
        }
        var filtered = populateProblemSelect({ selectFirst: true });
        if (!filtered.length) {
          state.reqSeq++;
          state.currentRootId = "";
          state.graph = null;
          state.layout = null;
          unpinTooltip();
          clearSvgContent();
          renderContributorBar(null);
          showEmptyState("No problems match this category.", false);
          return;
        }
        var stillIn = false;
        for (var j = 0; j < filtered.length; j++) {
          if (String(filtered[j].root_id || "") === state.currentRootId) {
            stillIn = true;
            break;
          }
        }
        if (!stillIn && filtered[0].root_id) {
          loadProblem(filtered[0].root_id);
        }
      });
    }

    var searchInput = getEl("sg-problem-search");
    if (searchInput && markBound(searchInput)) {
      searchInput.addEventListener("input", function () {
        state.search = String(searchInput.value || "");
        populateProblemSelect({ selectFirst: false });
      });
    }

    var probSel = getEl("sg-problem-select");
    if (probSel && markBound(probSel)) {
      probSel.addEventListener("change", function () {
        var val = String(probSel.value || "").trim();
        if (!val) return;
        if (state.viewMode === "web") {
          setViewMode("simple", { skipAutoLoad: true });
        }
        loadProblem(val);
      });
    }

    var fitBtn = getEl("sg-btn-fit");
    if (fitBtn && markBound(fitBtn)) {
      fitBtn.addEventListener("click", function () {
        fitGraphToStage();
      });
    }

    var zoomInBtn = getEl("sg-btn-zoom-in");
    if (zoomInBtn && markBound(zoomInBtn)) {
      zoomInBtn.addEventListener("click", function () {
        zoomAroundStageCenter(ZOOM_STEP);
      });
    }

    var zoomOutBtn = getEl("sg-btn-zoom-out");
    if (zoomOutBtn && markBound(zoomOutBtn)) {
      zoomOutBtn.addEventListener("click", function () {
        zoomAroundStageCenter(1 / ZOOM_STEP);
      });
    }

    var refreshBtn = getEl("sg-btn-refresh");
    if (refreshBtn && markBound(refreshBtn)) {
      refreshBtn.addEventListener("click", function () {
        var activeWeb = getSolverWeb();
        if (state.viewMode === "web" && activeWeb && typeof activeWeb.refresh === "function") {
          activeWeb.refresh();
          return;
        }
        if (state.currentRootId) {
          loadProblem(state.currentRootId, { refresh: true });
        } else {
          loadIndex({ silent: false, autoSelect: true });
        }
      });
    }

    var backBtn = getEl("sg-btn-back-overview");
    if (backBtn && markBound(backBtn)) {
      backBtn.addEventListener("click", function () {
        deps.switchTab("overview");
      });
    }

    var stage = getEl("sg-stage");
    if (stage && markBound(stage)) {
      stage.addEventListener("pointerdown", function (ev) {
        if (state.viewMode === "web") return;
        if (ev.button !== undefined && ev.button !== 0) return;
        if (targetMatchesControl(ev.target)) return;
        panDrag = {
          pointerId: ev.pointerId,
          startX: ev.clientX,
          startY: ev.clientY,
          startPanX: state.panX,
          startPanY: state.panY,
          moved: false,
          captured: false,
        };
      });

      stage.addEventListener("pointermove", function (ev) {
        if (state.viewMode === "web") {
          if (panDrag) endPanDrag(ev, stage);
          return;
        }
        if (!panDrag || (ev.pointerId !== undefined && ev.pointerId !== panDrag.pointerId)) return;
        if (ev.pointerType === "mouse" && typeof ev.buttons === "number" && (ev.buttons & 1) === 0) {
          endPanDrag(ev, stage);
          return;
        }
        var dx = ev.clientX - panDrag.startX;
        var dy = ev.clientY - panDrag.startY;
        if (!panDrag.moved && Math.hypot(dx, dy) > PAN_DRAG_THRESHOLD) {
          panDrag.moved = true;
          stage.classList.add("is-panning");
          if (!panDrag.captured && typeof stage.setPointerCapture === "function" && ev.pointerId !== undefined) {
            try {
              stage.setPointerCapture(ev.pointerId);
              panDrag.captured = true;
            } catch (_err) {
              // Ignore synthetic pointer events without capture support.
            }
          }
        }
        if (panDrag.moved) {
          state.panX = panDrag.startPanX + dx;
          state.panY = panDrag.startPanY + dy;
          state.hasUserTransformed = true;
          applyTransform();
        }
      });

      function onStagePanEnd(ev) {
        endPanDrag(ev, stage);
      }

      stage.addEventListener("pointerup", onStagePanEnd);
      stage.addEventListener("pointercancel", onStagePanEnd);
      stage.addEventListener("lostpointercapture", onStagePanEnd);

      stage.addEventListener("click", function (ev) {
        if (state.viewMode === "web") return;
        if (suppressNextNodeClick) {
          suppressNextNodeClick = false;
          return;
        }
        if (targetMatchesControl(ev.target)) return;
        if (findNodeEl(ev.target)) return;
        unpinTooltip();
      });

      stage.addEventListener(
        "wheel",
        function (ev) {
          if (state.viewMode === "web") return;
          var tip = getEl("sg-tooltip");
          if (tip && typeof tip.contains === "function" && tip.contains(ev.target)) return;
          if (typeof ev.preventDefault === "function") ev.preventDefault();
          var size = getStageSize();
          var cx = size.rect ? ev.clientX - size.rect.left : size.w / 2;
          var cy = size.rect ? ev.clientY - size.rect.top : size.h / 2;
          var delta = Number(ev.deltaY) || 0;
          if (delta === 0) return;
          var factor = delta < 0
            ? Math.min(1.25, Math.pow(1.0015, -delta))
            : Math.max(0.8, Math.pow(1.0015, -delta));
          zoomAroundPoint(factor, cx, cy);
        },
        { passive: false }
      );
    }

    var nodesLayer = getEl("sg-nodes");
    if (nodesLayer) {
      bindNodesLayerListeners(nodesLayer);
    }

    var contribBar = getEl("sg-contrib-bar");
    if (contribBar && markBound(contribBar)) {
      contribBar.addEventListener("click", function (ev) {
        var target = ev.target;
        var chip = target && typeof target.closest === "function" ? target.closest(".sg-contrib-chip") : null;
        if (!chip) return;
        var key = String(chip.getAttribute("data-contrib-key") || "").trim();
        if (!key || (state.activeContributor && state.activeContributor.toLowerCase() === key.toLowerCase())) {
          state.activeContributor = null;
        } else {
          state.activeContributor = key;
        }
        applyContributorHighlight();
      });
    }

    if (!windowKeyBound && hasDoc() && typeof document.addEventListener === "function") {
      windowKeyBound = true;
      document.addEventListener("keydown", function (ev) {
        if (ev.key !== "Escape" || state.viewMode !== "simple" || !state.pinnedNodeId) return;
        if (typeof deps.getActiveTab === "function" && deps.getActiveTab() !== "solver-graph") return;
        if (hasDoc() && typeof document.querySelector === "function" && document.querySelector(".modal-backdrop:not(.hidden)")) return;
        unpinTooltip();
      });
    }

    if (!windowBlurBound && hasWin() && typeof window.addEventListener === "function") {
      windowBlurBound = true;
      window.addEventListener("blur", function (ev) {
        endPanDrag(ev);
      });
    }

    bindResizeObserver();
  }

  // ---------- Workspace Reset & State Snapshot ----------

  function resetWorkspaceState() {
    state.reqSeq++;
    state.indexReqSeq++;
    state.index = null;
    state.currentRootId = "";
    state.graph = null;
    state.layout = null;
    state.category = "all";
    state.search = "";
    state.activeContributor = null;
    state.zoom = 1;
    state.panX = 0;
    state.panY = 0;
    state.loading = false;
    state.pinnedNodeId = null;
    state.needsFit = false;
    state.hasUserTransformed = false;
    state.nodeById = Object.create(null);
    state.contribLookup = Object.create(null);
    activeHoverNodeId = null;
    panDrag = null;
    suppressNextNodeClick = false;
    state.viewMode = "web";

    var web = getSolverWeb();
    if (web && typeof web.resetWorkspaceState === "function") {
      web.resetWorkspaceState();
    }

    if (!hasDoc()) return;

    applyViewModeDom();

    var countEl = getEl("sg-topbar-count");
    if (countEl) countEl.textContent = "\u2014";

    var searchInput = getEl("sg-problem-search");
    if (searchInput) searchInput.value = "";

    var catSel = getEl("sg-category-select");
    if (catSel) {
      catSel.innerHTML = '<option value="">All Categories (0)</option>';
      catSel.value = "";
    }

    var probSel = getEl("sg-problem-select");
    if (probSel) {
      probSel.innerHTML = '<option value="">Select a problem\u2026</option>';
      probSel.value = "";
    }

    var ribbon = getEl("sg-problem-ribbon");
    if (ribbon) ribbon.innerHTML = "";

    var contribBar = getEl("sg-contrib-bar");
    if (contribBar) contribBar.innerHTML = "";

    var stage = getEl("sg-stage");
    if (stage) {
      stage.classList.remove("is-loading");
      stage.classList.remove("is-panning");
    }

    clearSvgContent();
    applyTransform();
    hideTooltip(true);
    showEmptyState("Select a problem to inspect its solver graph.", false);
  }

  function getState() {
    return {
      index: state.index,
      currentRootId: state.currentRootId,
      graph: state.graph,
      category: state.category,
      search: state.search,
      activeContributor: state.activeContributor,
      viewMode: state.viewMode,
      zoom: state.zoom,
      panX: state.panX,
      panY: state.panY,
      loading: state.loading,
    };
  }

  var apiExport = {
    init: init,
    setViewMode: setViewMode,
    deactivate: deactivate,
    loadIndex: loadIndex,
    loadProblem: loadProblem,
    computeTreeLayout: computeTreeLayout,
    renderGraph: renderGraph,
    formatNodeTooltipHtml: formatNodeTooltipHtml,
    resetWorkspaceState: resetWorkspaceState,
    getState: getState,
  };

  if (hasWin()) {
    window.LtsSolverGraph = apiExport;
  }
  if (typeof module !== "undefined" && module && module.exports) {
    module.exports = apiExport;
  }
})();
