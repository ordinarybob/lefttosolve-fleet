(function () {
  "use strict";

  var GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));
  var BASE_DISTANCE = 640;
  var BASE_FOV = 560;
  var DIST_MIN_MULT = 0.42;
  var DIST_MAX_MULT = 2.6;
  var PITCH_LIMIT = 1.42;
  var WARP_DURATION_MS = 550;
  var REDUCED_FADE_MS = 220;
  var SEARCH_DEBOUNCE_MS = 260;
  var NEBULA_CAP = 500;
  var MAX_DPR = 2;
  var DRAG_THRESHOLD_PX = 4;
  var AUTO_ORBIT_SPEED = 0.085;
  var ORBIT_DAMPING = 0.9;
  var STAR_COUNT = 165;
  var MAX_CONSTELLATION_EDGES = 150;
  var TOOLTIP_PAD = 12;
  var TOOLTIP_OFFSET = 16;

  var DEFAULT_HARNESS_LABELS = {
    antigravity: "Antigravity (agy)",
    "claude-code": "Claude Code",
    codex: "Codex",
    "gemini-cli": "Gemini CLI",
    "grok-build": "Grok Build",
    "generic-mcp": "Any AI App (MCP)",
  };

  var CHIP_BASE_LABELS = {
    all: "All",
    worked: "Mine",
    upstream: "Upstream",
    catalog: "Catalog",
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
      return String(Math.round(n));
    }
  }

  function defaultHarnessLabel(harness) {
    var key = String(harness || "").trim().toLowerCase();
    return DEFAULT_HARNESS_LABELS[key] || key || "Generic MCP";
  }

  function noop() {}

  function createDefaultDeps() {
    return {
      api: function () {
        return Promise.reject(new Error("Solver Web API client is not initialized."));
      },
      esc: defaultEsc,
      fmtNumber: defaultFmtNumber,
      harnessLabel: defaultHarnessLabel,
      onOpenProblem: noop,
      onModeChange: noop,
    };
  }

  var deps = createDefaultDeps();

  // ---------- Environment Guards ----------

  function hasWin() {
    return typeof window !== "undefined" && window !== null;
  }

  function hasDoc() {
    return typeof document !== "undefined" && document !== null && typeof document.getElementById === "function";
  }

  function getEl(id) {
    if (!hasDoc()) return null;
    return document.getElementById(id);
  }

  function nowMs() {
    if (typeof performance !== "undefined" && performance && typeof performance.now === "function") {
      return performance.now();
    }
    return Date.now();
  }

  function prefersReducedMotion() {
    if (!hasWin() || typeof window.matchMedia !== "function") return false;
    try {
      return window.matchMedia("(prefers-reduced-motion: reduce)").matches === true;
    } catch (_err) {
      return false;
    }
  }

  function reqFrame(cb) {
    if (hasWin() && typeof window.requestAnimationFrame === "function") {
      return window.requestAnimationFrame(cb);
    }
    if (typeof requestAnimationFrame === "function") {
      return requestAnimationFrame(cb);
    }
    return setTimeout(function () {
      cb(nowMs());
    }, 16);
  }

  function cancelFrame(id) {
    if (id === null || id === undefined) return;
    if (hasWin() && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(id);
      return;
    }
    if (typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(id);
      return;
    }
    clearTimeout(id);
  }

  // ---------- Utility & Deterministic Math Helpers ----------

  function clamp(val, min, max) {
    if (!Number.isFinite(val)) return min;
    if (val < min) return min;
    if (val > max) return max;
    return val;
  }

  function easeOutCubic(t) {
    var x = clamp(t, 0, 1);
    return 1 - Math.pow(1 - x, 3);
  }

  function easeInOutCubic(t) {
    var x = clamp(t, 0, 1);
    return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
  }

  function hashString32(str) {
    var s = String(str == null ? "" : str);
    var h = 2166136261;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }

  function hashUnit(seed) {
    return hashString32(seed) / 4294967296;
  }

  function hashSigned(seed) {
    return hashUnit(seed) * 2 - 1;
  }

  function safeNum(val, fallback) {
    var n = Number(val);
    return Number.isFinite(n) ? n : (fallback === undefined ? 0 : fallback);
  }

  function sanitizeToken(raw, fallback) {
    var s = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return s || (fallback || "neutral");
  }

  function truncate(raw, maxLen) {
    var s = String(raw == null ? "" : raw).replace(/\s+/g, " ").trim();
    if (!s || s.length <= maxLen) return s;
    return s.slice(0, Math.max(1, maxLen - 1)).trimEnd() + "\u2026";
  }

  function unwrapApiResponse(res) {
    if (
      res &&
      typeof res === "object" &&
      Object.prototype.hasOwnProperty.call(res, "data") &&
      (Object.prototype.hasOwnProperty.call(res, "status") || Object.prototype.hasOwnProperty.call(res, "ok"))
    ) {
      return res.data;
    }
    return res;
  }

  function normalizeLevel(raw) {
    var s = String(raw || "").trim().toLowerCase();
    if (s === "fields" || s === "field") return "fields";
    if (s === "problems" || s === "problem") return "problems";
    return "categories";
  }

  function normalizeFilter(raw) {
    var s = String(raw || "").trim().toLowerCase();
    if (s === "worked" || s === "upstream" || s === "catalog") return s;
    return "all";
  }

  function nodeKeyOf(node, index) {
    if (!node || typeof node !== "object") return "node:" + index;
    if (node.id !== undefined && node.id !== null && String(node.id) !== "") return String(node.id);
    if (node.key !== undefined && node.key !== null && String(node.key) !== "") return String(node.key);
    if (node.label !== undefined && node.label !== null && String(node.label) !== "") return String(node.label);
    return "node:" + index;
  }

  function nodeLabelOf(node) {
    if (!node || typeof node !== "object") return "";
    if (node.label) return String(node.label);
    if (node.title) return String(node.title);
    if (node.id) return String(node.id);
    if (node.key) return String(node.key);
    return "";
  }

  function classifyNodeStatus(node) {
    if (!node || typeof node !== "object") return "catalog";
    var explicit = String(node.status || "").trim().toLowerCase();
    if (explicit === "worked" || explicit === "upstream" || explicit === "catalog") {
      return explicit;
    }
    var localStatus = String(node.local_status || "").trim().toLowerCase();
    if (
      localStatus ||
      safeNum(node.worked, 0) > 0 ||
      safeNum(node.local_proofs, 0) > 0 ||
      safeNum(node.local_reductions, 0) > 0 ||
      safeNum(node.local_queued, 0) > 0 ||
      safeNum(node.local_rescues, 0) > 0
    ) {
      return "worked";
    }
    if (node.upstream_reduced === true || safeNum(node.upstream_reduced, 0) > 0) {
      return "upstream";
    }
    return "catalog";
  }

  function problemTone(node) {
    var status = classifyNodeStatus(node);
    if (status === "upstream") return "upstream";
    if (status === "catalog") return "catalog";
    var ls = String((node && node.local_status) || "").trim().toLowerCase();
    if (ls === "proved") return "proved";
    if (ls === "queued" || ls === "rescue") return "queued";
    if (ls === "reduced") return "reduced";
    if (node && safeNum(node.local_proofs, 0) > 0) return "proved";
    if (node && (safeNum(node.local_rescues, 0) > 0 || safeNum(node.local_queued, 0) > 0)) return "queued";
    return "reduced";
  }

  function aggregateTone(node) {
    if (!node || typeof node !== "object") return "catalog";
    if (safeNum(node.proved, 0) > 0) return "proved";
    if (safeNum(node.reduced, 0) > 0) return "reduced";
    if (safeNum(node.queued, 0) > 0 || safeNum(node.rescue, 0) > 0) return "queued";
    if (safeNum(node.worked, 0) > 0) return "reduced";
    if (safeNum(node.upstream_reduced, 0) > 0) return "upstream";
    return "catalog";
  }

  function primaryHarness(node) {
    if (!node || !Array.isArray(node.harnesses) || !node.harnesses.length) return "";
    return String(node.harnesses[0] || "").trim().toLowerCase();
  }

  function hexToRgba(hex, alpha) {
    var h = String(hex || "").replace("#", "");
    if (h.length === 3) {
      h = h.charAt(0) + h.charAt(0) + h.charAt(1) + h.charAt(1) + h.charAt(2) + h.charAt(2);
    }
    var n = parseInt(h, 16);
    if (!Number.isFinite(n) || h.length !== 6) return "rgba(148,163,184," + clamp(alpha, 0, 1) + ")";
    var r = (n >> 16) & 255;
    var g = (n >> 8) & 255;
    var b = n & 255;
    return "rgba(" + r + "," + g + "," + b + "," + clamp(alpha, 0, 1).toFixed(3) + ")";
  }

  // ---------- Pure Exported Helpers ----------

  function computeClusterPositions(nodes, level) {
    if (!Array.isArray(nodes) || nodes.length === 0) return [];
    var normLevel = normalizeLevel(level);
    var count = nodes.length;
    var out = new Array(count);

    if (normLevel === "problems") {
      var groups = { worked: [], upstream: [], catalog: [] };
      for (var i = 0; i < count; i++) {
        var status = classifyNodeStatus(nodes[i]);
        groups[status].push(i);
      }

      var shells = [
        { list: groups.worked, minR: 46, maxR: 138, oblate: 0.72 },
        { list: groups.upstream, minR: 142, maxR: 214, oblate: 0.82 },
        { list: groups.catalog, minR: 204, maxR: 306, oblate: 0.9 },
      ];

      for (var sIdx = 0; sIdx < shells.length; sIdx++) {
        var sh = shells[sIdx];
        var len = sh.list.length;
        for (var j = 0; j < len; j++) {
          var origIdx = sh.list[j];
          var node = nodes[origIdx] || {};
          var seed = normLevel + ":" + nodeKeyOf(node, origIdx);
          var r;
          if (sIdx === 0) {
            var fameBoost = Math.min(2.6, Math.log1p(Math.max(0, safeNum(node.fame, 0))) * 0.65);
            var localBoost = Math.min(2.2, Math.log1p(Math.max(0, safeNum(node.local_proofs, 0) + safeNum(node.local_reductions, 0))) * 0.8);
            r = clamp(5.8 + fameBoost + localBoost, 6.0, 11.2);
          } else if (sIdx === 1) {
            r = clamp(4.2 + hashUnit(seed + ":size") * 1.9, 4.0, 6.4);
          } else {
            r = clamp(2.1 + hashUnit(seed + ":size") * 1.5, 2.0, 3.8);
          }

          if (len === 1 && sIdx === 0) {
            out[origIdx] = {
              x: hashSigned(seed + ":x") * 18,
              y: hashSigned(seed + ":y") * 12,
              z: hashSigned(seed + ":z") * 18,
              r: r,
            };
            continue;
          }

          var t = len <= 1 ? 0.5 : (j + 0.5) / len;
          var yUnit = 1 - 2 * t;
          var ring = Math.sqrt(Math.max(0, 1 - yUnit * yUnit));
          var theta = j * GOLDEN_ANGLE + sIdx * 1.7 + hashSigned(seed + ":ang") * 0.24;
          var shellSpread = hashUnit(seed + ":rad");
          var rad = sh.minR + (sh.maxR - sh.minR) * (sIdx === 0 ? Math.pow(shellSpread, 0.78) : shellSpread);

          out[origIdx] = {
            x: Math.cos(theta) * ring * rad + hashSigned(seed + ":jx") * 10,
            y: yUnit * rad * sh.oblate + hashSigned(seed + ":jy") * 9,
            z: Math.sin(theta) * ring * rad + hashSigned(seed + ":jz") * 10,
            r: r,
          };
        }
      }
      return out;
    }

    // Layer 1 (categories) & Layer 2 (fields): organic golden-angle Fibonacci sphere.
    var isCat = normLevel === "categories";
    var baseRadius = isCat ? (count <= 4 ? 145 : 210) : (count <= 6 ? 160 : 230);
    var minNodeR = isCat ? 13 : 9.5;
    var maxNodeR = isCat ? 34 : 25;
    var oblate = isCat ? 0.8 : 0.84;

    for (var k = 0; k < count; k++) {
      var item = nodes[k] || {};
      var keySeed = normLevel + ":" + nodeKeyOf(item, k);
      var total = Math.max(0, safeNum(item.total, 0));
      var worked = Math.max(0, safeNum(item.worked, 0));
      var logScale = Math.log1p(total) / Math.log1p(25000);
      var workedBoost = worked > 0 ? Math.min(4.5, 1.5 + Math.log1p(worked) * 0.9) : 0;
      var nr = clamp(minNodeR + logScale * (maxNodeR - minNodeR - 2.5) + workedBoost, minNodeR, maxNodeR);

      if (count === 1) {
        out[k] = { x: 0, y: 0, z: 0, r: nr };
        continue;
      }

      var ty = 1 - (2 * (k + 0.5)) / count;
      var ringR = Math.sqrt(Math.max(0, 1 - ty * ty));
      var phi = k * GOLDEN_ANGLE + hashSigned(keySeed + ":phi") * 0.22;
      var workedPull = worked > 0 ? 0.84 : 1.03;
      var radial = baseRadius * workedPull * (0.82 + hashUnit(keySeed + ":rad") * 0.34);

      out[k] = {
        x: Math.cos(phi) * ringR * radial,
        y: ty * radial * oblate + hashSigned(keySeed + ":jy") * 12,
        z: Math.sin(phi) * ringR * radial,
        r: nr,
      };
    }

    // Light deterministic repulsion pass so large stars do not crowd each other.
    if (count > 1 && count <= 120) {
      for (var iter = 0; iter < 10; iter++) {
        for (var a = 0; a < count; a++) {
          for (var b = a + 1; b < count; b++) {
            var pa = out[a];
            var pb = out[b];
            var dx = pb.x - pa.x;
            var dy = pb.y - pa.y;
            var dz = pb.z - pa.z;
            var distSq = dx * dx + dy * dy + dz * dz;
            var minDist = (pa.r + pb.r) * 2.55 + 24;
            if (distSq < minDist * minDist) {
              var dist = Math.sqrt(Math.max(0.01, distSq));
              var push = (minDist - dist) * 0.26;
              var nx = distSq < 0.01 ? hashSigned("rep:" + a + ":" + b) : dx / dist;
              var ny = distSq < 0.01 ? 0.4 : dy / dist;
              var nz = distSq < 0.01 ? hashSigned("repz:" + a + ":" + b) : dz / dist;
              pa.x -= nx * push;
              pa.y -= ny * push;
              pa.z -= nz * push;
              pb.x += nx * push;
              pb.y += ny * push;
              pb.z += nz * push;
            }
          }
        }
      }
    }

    return out;
  }

  function project3D(point, cam, width, height) {
    var p = point || {};
    var c = cam || {};
    var w = Math.max(1, safeNum(width, 1));
    var h = Math.max(1, safeNum(height, 1));

    var px = safeNum(p.x, 0) - safeNum(c.tx, 0);
    var py = safeNum(p.y, 0) - safeNum(c.ty, 0);
    var pz = safeNum(p.z, 0) - safeNum(c.tz, 0);

    var yaw = safeNum(c.yaw, 0);
    var pitch = safeNum(c.pitch, 0);
    var distance = safeNum(c.distance, BASE_DISTANCE);
    var fov = safeNum(c.fov, BASE_FOV);
    var zoomBoost = safeNum(c.zoomBoost, 1);
    var cx = c.cx !== undefined && Number.isFinite(Number(c.cx)) ? Number(c.cx) : w * 0.5;
    var cy = c.cy !== undefined && Number.isFinite(Number(c.cy)) ? Number(c.cy) : h * 0.5;

    var cosY = Math.cos(yaw);
    var sinY = Math.sin(yaw);
    var x1 = px * cosY - pz * sinY;
    var z1 = px * sinY + pz * cosY;

    var cosP = Math.cos(pitch);
    var sinP = Math.sin(pitch);
    var y2 = py * cosP - z1 * sinP;
    var z2 = py * sinP + z1 * cosP;

    var depth = distance + z2;
    if (!Number.isFinite(depth) || depth <= 12) {
      return {
        sx: cx,
        sy: cy,
        depth: Number.isFinite(depth) ? depth : 0,
        scale: 0,
        visible: false,
      };
    }

    var scale = (fov * zoomBoost) / depth;
    if (!Number.isFinite(scale) || scale <= 0) {
      return { sx: cx, sy: cy, depth: depth, scale: 0, visible: false };
    }

    var sx = cx + x1 * scale;
    var sy = cy + y2 * scale;
    var visible = sx >= -180 && sx <= w + 180 && sy >= -180 && sy <= h + 180;

    return { sx: sx, sy: sy, depth: depth, scale: scale, visible: visible };
  }

  function filterVisibleNodes(nodes, filter, query) {
    if (!Array.isArray(nodes)) return [];
    var normFilter = normalizeFilter(filter);
    var q = String(query == null ? "" : query).trim().toLowerCase();
    var out = [];

    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (!node || typeof node !== "object") continue;

      if (normFilter !== "all") {
        var st = classifyNodeStatus(node);
        if (st !== normFilter) continue;
      }

      if (q) {
        var idStr = node.id != null ? String(node.id).toLowerCase() : "";
        var titleStr = node.title != null ? String(node.title).toLowerCase() : "";
        var labelStr = node.label != null ? String(node.label).toLowerCase() : "";
        var keyStr = node.key != null ? String(node.key).toLowerCase() : "";
        if (
          idStr.indexOf(q) === -1 &&
          titleStr.indexOf(q) === -1 &&
          labelStr.indexOf(q) === -1 &&
          keyStr.indexOf(q) === -1
        ) {
          continue;
        }
      }

      out.push(node);
    }

    return out;
  }

  // ---------- Precomputed Deterministic Ambient Starfield ----------

  function buildAmbientStars() {
    var stars = new Array(STAR_COUNT);
    for (var i = 0; i < STAR_COUNT; i++) {
      var s = "star:" + i;
      var layer = i % 3; // 0 = far, 1 = mid, 2 = near
      stars[i] = {
        x: hashSigned(s + ":x"),
        y: hashSigned(s + ":y"),
        layer: layer,
        size: layer === 2 ? 1.5 + hashUnit(s + ":r") * 1.1 : (layer === 1 ? 0.95 + hashUnit(s + ":r") * 0.8 : 0.55 + hashUnit(s + ":r") * 0.55),
        alpha: 0.2 + layer * 0.14 + hashUnit(s + ":a") * 0.28,
        phase: hashUnit(s + ":p") * Math.PI * 2,
        speed: 0.8 + hashUnit(s + ":sp") * 1.6,
        tint: hashUnit(s + ":c"),
      };
    }
    return stars;
  }

  var AMBIENT_STARS = buildAmbientStars();

  // ---------- Constellation Edge Builder ----------

  function buildConstellationEdges(nodes, positions, level) {
    var edges = [];
    var count = nodes.length;
    if (count < 2) return edges;

    var seen = Object.create(null);

    function addEdge(i, j, kind, harness) {
      if (i === j || edges.length >= MAX_CONSTELLATION_EDGES) return;
      var lo = i < j ? i : j;
      var hi = i < j ? j : i;
      var k = lo + ":" + hi;
      if (seen[k]) return;
      seen[k] = true;
      edges.push({ a: lo, b: hi, kind: kind, harness: harness || "" });
    }

    function connectNearest(indices, maxNeighbors, kind, harness) {
      for (var m = 0; m < indices.length; m++) {
        var ia = indices[m];
        var pa = positions[ia];
        var best = [];
        for (var n = 0; n < indices.length; n++) {
          if (m === n) continue;
          var ib = indices[n];
          var pb = positions[ib];
          var dx = pb.x - pa.x;
          var dy = pb.y - pa.y;
          var dz = pb.z - pa.z;
          var d2 = dx * dx + dy * dy + dz * dz;
          best.push({ idx: ib, d2: d2 });
        }
        best.sort(function (u, v) {
          return u.d2 - v.d2;
        });
        var take = Math.min(maxNeighbors, best.length);
        for (var t = 0; t < take; t++) {
          addEdge(ia, best[t].idx, kind, harness);
        }
      }
    }

    if (level === "problems") {
      var byHarness = Object.create(null);
      var workedIdx = [];
      for (var i = 0; i < count; i++) {
        if (classifyNodeStatus(nodes[i]) === "worked") {
          workedIdx.push(i);
          var h = primaryHarness(nodes[i]) || "generic";
          if (!byHarness[h]) byHarness[h] = [];
          byHarness[h].push(i);
        }
      }
      var harnessKeys = Object.keys(byHarness).sort();
      for (var hk = 0; hk < harnessKeys.length; hk++) {
        var key = harnessKeys[hk];
        var list = byHarness[key];
        if (list.length >= 2) {
          connectNearest(list, 2, "harness", key);
        }
      }
      // Subtle tie between worked nodes and nearest neighbor if fewer harnesses formed links.
      if (workedIdx.length >= 2 && edges.length < 18) {
        connectNearest(workedIdx, 1, "worked", "");
      }
      return edges;
    }

    var allIdx = new Array(count);
    for (var j = 0; j < count; j++) allIdx[j] = j;
    connectNearest(allIdx, 2, "neighbor", "");
    return edges;
  }

  // ---------- Theme Palette ----------

  function getPalette() {
    var theme = "dark";
    var highContrast = false;
    if (hasDoc() && document.documentElement) {
      var t = document.documentElement.getAttribute("data-theme");
      if (t === "light") theme = "light";
      highContrast = document.documentElement.getAttribute("data-contrast") === "high";
    }

    if (theme === "light") {
      return {
        theme: "light",
        highContrast: highContrast,
        bgInner: highContrast ? "#ffffff" : "#f8fbff",
        bgOuter: highContrast ? "#eef2f6" : "#dde7f5",
        nebulaA: "rgba(37, 99, 235, 0.08)",
        nebulaB: "rgba(16, 185, 129, 0.07)",
        nebulaC: "rgba(124, 58, 237, 0.05)",
        star: highContrast ? "#334155" : "#475569",
        streak: "#1d4ed8",
        filament: highContrast ? "rgba(30, 41, 59, 0.34)" : "rgba(51, 65, 85, 0.16)",
        ringTrack: highContrast ? "rgba(15, 23, 42, 0.3)" : "rgba(30, 41, 59, 0.18)",
        label: "#0f172a",
        labelSub: highContrast ? "#1e293b" : "#334155",
        labelBg: highContrast ? "rgba(255, 255, 255, 0.96)" : "rgba(248, 250, 252, 0.88)",
        labelBorder: highContrast ? "#0f172a" : "rgba(30, 41, 59, 0.22)",
        coreStroke: highContrast ? "#0f172a" : "rgba(15, 23, 42, 0.45)",
        specular: "rgba(255, 255, 255, 0.86)",
        tones: {
          proved: "#059669",
          reduced: "#0284c7",
          queued: "#b45309",
          upstream: "#2563eb",
          catalog: "#475569",
        },
        harnesses: {
          codex: "#1d4ed8",
          "claude-code": "#7e22ce",
          antigravity: "#0f766e",
          "gemini-cli": "#be185d",
          "grok-build": "#c2410c",
          default: "#0284c7",
        },
      };
    }

    return {
      theme: "dark",
      highContrast: highContrast,
      bgInner: highContrast ? "#020617" : "#0b1428",
      bgOuter: highContrast ? "#000208" : "#030712",
      nebulaA: "rgba(56, 189, 248, 0.12)",
      nebulaB: "rgba(52, 211, 153, 0.08)",
      nebulaC: "rgba(192, 132, 252, 0.08)",
      star: "#cbd5e1",
      streak: "#93c5fd",
      filament: highContrast ? "rgba(226, 232, 240, 0.34)" : "rgba(148, 163, 184, 0.16)",
      ringTrack: highContrast ? "rgba(226, 232, 240, 0.32)" : "rgba(148, 163, 184, 0.22)",
      label: "#f1f5f9",
      labelSub: highContrast ? "#e2e8f0" : "#94a3b8",
      labelBg: highContrast ? "rgba(2, 6, 23, 0.96)" : "rgba(8, 15, 30, 0.82)",
      labelBorder: highContrast ? "#e2e8f0" : "rgba(148, 163, 184, 0.28)",
      coreStroke: highContrast ? "#f8fafc" : "rgba(255, 255, 255, 0.32)",
      specular: "rgba(255, 255, 255, 0.82)",
      tones: {
        proved: "#34d399",
        reduced: "#38bdf8",
        queued: "#fbbf24",
        upstream: "#93c5fd",
        catalog: "#64748b",
      },
      harnesses: {
        codex: "#60a5fa",
        "claude-code": "#c084fc",
        antigravity: "#2dd4bf",
        "gemini-cli": "#f472b6",
        "grok-build": "#fb923c",
        default: "#38bdf8",
      },
    };
  }

  function harnessColor(palette, harness) {
    var h = String(harness || "").trim().toLowerCase();
    return palette.harnesses[h] || palette.harnesses.default;
  }

  // ---------- Internal State ----------

  var state = {
    level: "categories",
    category: "",
    categoryLabel: "",
    field: "",
    q: "",
    filter: "all",
    rawNodes: [],
    positions: [],
    posByKey: Object.create(null),
    edges: [],
    visibleNodes: [],
    payload: null,
    totalInSlice: 0,
    truncated: false,
    loading: false,
    error: "",
    active: false,
    loaded: false,
    lastOpenedRootId: "",
    reqSeq: 0,
    cache: Object.create(null),
    hoveredKey: null,
    pinnedKey: null,
    lastRenderItems: [],
  };

  var cam = {
    yaw: 0.36,
    pitch: 0.2,
    distance: BASE_DISTANCE,
    targetDistance: BASE_DISTANCE,
    velYaw: 0,
    velPitch: 0,
    tx: 0,
    ty: 0,
    tz: 0,
  };

  var warp = {
    active: false,
    direction: "none",
    startMs: 0,
    durationMs: WARP_DURATION_MS,
    reduced: false,
    outgoing: null,
    focusX: 0,
    focusY: 0,
    focusZ: 0,
    pendingOpen: false,
  };

  var viewW = 800;
  var viewH = 520;
  var dpr = 1;
  var rafId = null;
  var lastFrameMs = 0;
  var drag = null;
  var suppressNextClick = false;
  var searchTimer = null;
  var openProblemTimer = null;
  var resizeObserver = null;
  var observedContainer = null;
  var boundElements = typeof WeakSet === "function" ? new WeakSet() : null;
  var boundFallback = boundElements ? null : [];
  var globalListenersBound = false;
  var windowBlurBound = false;
  var pointerX = 0;
  var pointerY = 0;
  var isInitialized = false;

  function markBound(el) {
    if (!el) return false;
    if (boundElements) {
      if (boundElements.has(el)) return false;
      boundElements.add(el);
      return true;
    }
    if (boundFallback.indexOf(el) !== -1) return false;
    boundFallback.push(el);
    return true;
  }

  function cacheKeyFor(category, field, q) {
    return String(category || "") + "\0" + String(field || "") + "\0" + String(q || "");
  }

  function emitModeChange() {
    if (typeof deps.onModeChange !== "function") return;
    try {
      deps.onModeChange({
        level: state.level,
        category: state.category,
        field: state.field,
        active: state.active,
      });
    } catch (_err) {
      // Do not break rendering if host callback fails.
    }
  }

  function cancelSearchTimer() {
    if (searchTimer !== null) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
  }

  function cancelOpenProblemTimer() {
    if (openProblemTimer !== null) {
      clearTimeout(openProblemTimer);
      openProblemTimer = null;
    }
  }

  // ---------- Payload Application & Filtered Views ----------

  function applyVisibleFilter() {
    state.visibleNodes = filterVisibleNodes(state.rawNodes, state.filter, state.q);
    updateChipCounts();
    updateStatusLine();
    if (state.pinnedKey) {
      var foundPinned = findNodeRecord(state.pinnedKey);
      if (!foundPinned) {
        unpinTooltip();
      } else {
        updateTooltipContent(foundPinned.node, true);
      }
    }
    scheduleDraw();
  }

  function applyPayload(payload, levelHint, opts) {
    var data = payload && typeof payload === "object" ? payload : {};
    var level = normalizeLevel(data.level || levelHint);
    var nodes = Array.isArray(data.nodes) ? data.nodes : [];

    var o = opts || {};
    var prevSnapshot = null;
    if (o.withOutgoingSnapshot && state.rawNodes.length > 0) {
      prevSnapshot = {
        nodes: state.rawNodes.slice(0),
        positions: state.positions.slice(0),
        edges: state.edges.slice(0),
        level: state.level,
        yaw: cam.yaw,
        pitch: cam.pitch,
        distance: cam.distance,
      };
    }

    state.payload = data;
    state.level = level;
    if (level === "categories") {
      state.category = "";
      state.categoryLabel = "";
      state.field = "";
      state.totalInSlice = safeNum(data.catalog_total, nodes.length);
      state.truncated = false;
    } else if (level === "fields") {
      state.category = String(data.category !== undefined ? data.category : (o.category || state.category || ""));
      state.categoryLabel = String(data.category_label || state.category || "Category");
      state.field = "";
      state.totalInSlice = safeNum(data.total_in_category, nodes.length);
      state.truncated = false;
    } else {
      state.category = String(data.category !== undefined ? data.category : (o.category || state.category || ""));
      state.categoryLabel = String(data.category_label || state.category || "Category");
      state.field = String(data.field !== undefined ? data.field : (o.field || state.field || ""));
      state.totalInSlice = safeNum(data.total_in_slice, nodes.length);
      state.truncated = Boolean(data.truncated);
    }

    state.rawNodes = nodes;
    state.positions = computeClusterPositions(nodes, level);
    state.posByKey = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      state.posByKey[nodeKeyOf(nodes[i], i)] = {
        index: i,
        node: nodes[i],
        pos: state.positions[i],
      };
    }
    state.edges = buildConstellationEdges(nodes, state.positions, level);
    state.loaded = true;
    state.error = "";
    state.hoveredKey = null;
    if (!o.keepPinned) {
      state.pinnedKey = null;
      hideTooltip();
    }

    cam.targetDistance = BASE_DISTANCE;
    cam.tx = 0;
    cam.ty = 0;
    cam.tz = 0;
    if (o.resetOrbit !== false) {
      cam.velYaw = 0;
      cam.velPitch = 0;
    }

    if (o.direction === "in" || o.direction === "out") {
      startWarp(o.direction, prevSnapshot || (o.preserveOutgoing ? warp.outgoing : null), o.anchor);
    } else {
      warp.active = false;
      warp.outgoing = null;
    }

    syncFilterBarVisibility();
    updateBreadcrumbs();
    applyVisibleFilter();
    emitModeChange();
    scheduleLoop();
  }

  function findNodeRecord(key) {
    if (!key) return null;
    return state.posByKey[key] || null;
  }

  function startWarp(direction, outgoing, anchor) {
    var reduced = prefersReducedMotion();
    warp.active = true;
    warp.direction = direction;
    warp.startMs = nowMs();
    warp.durationMs = reduced ? REDUCED_FADE_MS : WARP_DURATION_MS;
    warp.reduced = reduced;
    warp.outgoing = outgoing || null;
    warp.focusX = anchor ? safeNum(anchor.x, 0) : 0;
    warp.focusY = anchor ? safeNum(anchor.y, 0) : 0;
    warp.focusZ = anchor ? safeNum(anchor.z, 0) : 0;
    warp.pendingOpen = false;
    scheduleLoop();
  }

  // ---------- API Loading ----------

  function buildQueryString(category, field, q) {
    var parts = [];
    if (category) {
      parts.push("category=" + encodeURIComponent(category));
      if (field) {
        parts.push("field=" + encodeURIComponent(field));
        if (q) {
          parts.push("q=" + encodeURIComponent(q));
        }
        parts.push("cap=" + NEBULA_CAP);
      }
    }
    return parts.length ? "?" + parts.join("&") : "";
  }

  function loadLevel(opts) {
    var o = opts || {};
    var category = o.category !== undefined ? String(o.category || "").trim() : "";
    var field = category && o.field !== undefined ? String(o.field || "").trim() : "";
    var q = category && field && o.q !== undefined ? String(o.q || "").trim() : "";
    var direction = o.direction === "in" || o.direction === "out" ? o.direction : "none";
    var targetLevel = !category ? "categories" : (!field ? "fields" : "problems");
    var cKey = cacheKeyFor(category, field, q);
    var isSameSlice =
      state.loaded &&
      state.level === targetLevel &&
      state.category === category &&
      state.field === field;

    if (!isSameSlice) {
      cancelSearchTimer();
      state.filter = "all";
      state.q = q;
      syncSearchInput();
      syncChipActiveState();
      unpinTooltip();
    } else {
      state.q = q;
    }

    var seq = ++state.reqSeq;

    // Serve from cache immediately when available.
    if (!o.skipCache && Object.prototype.hasOwnProperty.call(state.cache, cKey)) {
      state.loading = false;
      state.error = "";
      applyPayload(state.cache[cKey], targetLevel, {
        category: category,
        field: field,
        direction: direction,
        anchor: o.anchor,
        withOutgoingSnapshot: direction !== "none" && !isSameSlice,
        resetOrbit: !isSameSlice,
      });
      return Promise.resolve(state.cache[cKey]);
    }

    // Start visual pull-in motion immediately if diving/backing while awaiting network.
    if (direction !== "none" && !isSameSlice && state.rawNodes.length > 0) {
      startWarp(
        direction,
        {
          nodes: state.rawNodes.slice(0),
          positions: state.positions.slice(0),
          edges: state.edges.slice(0),
          level: state.level,
          yaw: cam.yaw,
          pitch: cam.pitch,
          distance: cam.distance,
        },
        o.anchor
      );
    }

    state.loading = true;
    state.error = "";
    updateStatusLine();

    if (typeof deps.api !== "function") {
      state.loading = false;
      state.error = "Solver Web API client is unavailable.";
      updateStatusLine();
      return Promise.reject(new Error(state.error));
    }

    var url = "/api/solver-graph/web" + buildQueryString(category, field, q);
    var reqQuery = q;
    var prevSnapshotForCommit =
      direction !== "none" && !isSameSlice && state.rawNodes.length > 0
        ? {
            nodes: state.rawNodes.slice(0),
            positions: state.positions.slice(0),
            edges: state.edges.slice(0),
            level: state.level,
            yaw: cam.yaw,
            pitch: cam.pitch,
            distance: cam.distance,
          }
        : null;

    var reqPromise;
    try {
      reqPromise = Promise.resolve(deps.api("GET", url));
    } catch (syncErr) {
      reqPromise = Promise.reject(syncErr);
    }

    return reqPromise
      .then(function (res) {
        if (seq !== state.reqSeq) return null;
        var payload = unwrapApiResponse(res);
        if (payload && typeof payload === "object" && payload.ok === false) {
          throw new Error(payload.error || "Failed to load Solver Web layer");
        }
        if (!payload || typeof payload !== "object") {
          throw new Error("Invalid Solver Web response");
        }
        state.cache[cKey] = payload;
        state.loading = false;
        state.error = "";
        if (
          targetLevel === "problems" &&
          state.level === "problems" &&
          state.category === category &&
          state.field === field &&
          state.q !== reqQuery
        ) {
          updateStatusLine();
          return payload;
        }
        applyPayload(payload, targetLevel, {
          category: category,
          field: field,
          direction: direction,
          anchor: o.anchor,
          withOutgoingSnapshot: Boolean(prevSnapshotForCommit) && !warp.outgoing,
          preserveOutgoing: Boolean(warp.outgoing),
          resetOrbit: !isSameSlice,
        });
        return payload;
      })
      .catch(function (err) {
        if (seq !== state.reqSeq) return null;
        state.loading = false;
        state.error = err && err.message ? String(err.message) : "Unable to load Solver Web data.";
        warp.active = false;
        warp.outgoing = null;
        updateStatusLine();
        scheduleDraw();
        return null;
      });
  }

  function stepBack() {
    if (state.level === "problems") {
      loadLevel({ category: state.category, field: "", q: "", direction: "out" });
      return true;
    }
    if (state.level === "fields") {
      loadLevel({ category: "", field: "", q: "", direction: "out" });
      return true;
    }
    return false;
  }

  function refresh() {
    var cKey = cacheKeyFor(state.category, state.field, state.q);
    delete state.cache[cKey];
    return loadLevel({
      category: state.category,
      field: state.field,
      q: state.q,
      direction: "none",
      skipCache: true,
    });
  }

  function resetWorkspaceState() {
    state.reqSeq++;
    cancelSearchTimer();
    cancelOpenProblemTimer();
    state.cache = Object.create(null);
    state.level = "categories";
    state.category = "";
    state.categoryLabel = "";
    state.field = "";
    state.q = "";
    state.filter = "all";
    state.rawNodes = [];
    state.positions = [];
    state.posByKey = Object.create(null);
    state.edges = [];
    state.visibleNodes = [];
    state.payload = null;
    state.totalInSlice = 0;
    state.truncated = false;
    state.loading = false;
    state.error = "";
    state.loaded = false;
    state.lastOpenedRootId = "";
    state.hoveredKey = null;
    state.pinnedKey = null;
    state.lastRenderItems = [];

    cam.yaw = 0.36;
    cam.pitch = 0.2;
    cam.distance = BASE_DISTANCE;
    cam.targetDistance = BASE_DISTANCE;
    cam.velYaw = 0;
    cam.velPitch = 0;
    cam.tx = 0;
    cam.ty = 0;
    cam.tz = 0;

    warp.active = false;
    warp.outgoing = null;
    warp.pendingOpen = false;

    syncSearchInput();
    syncFilterBarVisibility();
    syncChipActiveState();
    updateBreadcrumbs();
    updateStatusLine();
    hideTooltip();
    clearCanvas();
    emitModeChange();

    if (state.active) {
      loadLevel({ category: "", field: "", q: "", direction: "none" });
    }
  }

  // ---------- DOM Sync: Breadcrumbs, Status, Filter, Tooltip ----------

  function syncFilterBarVisibility() {
    var filterEl = getEl("sg-web-filter");
    if (!filterEl) return;
    var show = state.level === "problems";
    filterEl.hidden = !show;
    if (filterEl.classList) {
      filterEl.classList.toggle("hidden", !show);
    }
  }

  function syncSearchInput() {
    var input = getEl("sg-web-search");
    if (!input) return;
    if (input.value !== state.q) {
      input.value = state.q;
    }
  }

  function syncChipActiveState() {
    var chipsWrap = getEl("sg-web-chips");
    if (!chipsWrap || typeof chipsWrap.querySelectorAll !== "function") return;
    var buttons = chipsWrap.querySelectorAll("[data-web-filter]");
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      var f = normalizeFilter(btn.getAttribute("data-web-filter"));
      var active = f === state.filter;
      if (btn.classList) btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
  }

  function updateChipCounts() {
    var chipsWrap = getEl("sg-web-chips");
    if (!chipsWrap || typeof chipsWrap.querySelectorAll !== "function") return;
    var counts = { all: 0, worked: 0, upstream: 0, catalog: 0 };
    var qMatched = filterVisibleNodes(state.rawNodes, "all", state.q);
    counts.all = qMatched.length;
    for (var i = 0; i < qMatched.length; i++) {
      var st = classifyNodeStatus(qMatched[i]);
      counts[st] = (counts[st] || 0) + 1;
    }
    var fmt = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var buttons = chipsWrap.querySelectorAll("[data-web-filter]");
    for (var b = 0; b < buttons.length; b++) {
      var btn = buttons[b];
      var f = normalizeFilter(btn.getAttribute("data-web-filter"));
      var countEl = typeof btn.querySelector === "function" ? btn.querySelector(".sg-web-chip-count") : null;
      if (countEl) {
        countEl.textContent = fmt(counts[f] || 0);
      } else {
        var base = btn.getAttribute("data-web-base-label");
        if (!base) {
          base = CHIP_BASE_LABELS[f] || String(btn.textContent || "").trim() || f;
          btn.setAttribute("data-web-base-label", base);
        }
        btn.textContent = state.level === "problems" ? base + " (" + fmt(counts[f] || 0) + ")" : base;
      }
    }
  }

  function updateBreadcrumbs() {
    var el = getEl("sg-web-crumbs");
    if (!el) return;
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var fmt = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var parts = [];

    if (state.level === "categories") {
      parts.push('<span class="sg-web-crumb is-current">Galaxy</span>');
    } else {
      parts.push('<button type="button" class="sg-web-crumb sg-web-crumb-btn" data-web-crumb="categories">Galaxy</button>');
      parts.push('<span class="sg-web-crumb-sep" aria-hidden="true">\u203a</span>');
      var catLbl = state.categoryLabel || state.category || "Category";
      if (state.level === "fields") {
        parts.push('<span class="sg-web-crumb is-current">' + e(catLbl) + "</span>");
      } else {
        parts.push('<button type="button" class="sg-web-crumb sg-web-crumb-btn" data-web-crumb="fields">' + e(catLbl) + "</button>");
        parts.push('<span class="sg-web-crumb-sep" aria-hidden="true">\u203a</span>');
        parts.push('<span class="sg-web-crumb is-current">' + e(state.field || "Field") + "</span>");
        if (state.truncated && state.totalInSlice > state.rawNodes.length) {
          parts.push(
            '<span class="sg-web-crumb-badge mono">' +
            e(fmt(state.rawNodes.length) + "/" + fmt(state.totalInSlice)) +
            "</span>"
          );
        }
      }
    }

    el.innerHTML = parts.join("");
  }

  function updateStatusLine() {
    var el = getEl("sg-web-status");
    if (!el) return;

    var hasErr = Boolean(state.error);
    var isEmpty = !state.loading && !hasErr && state.loaded && state.visibleNodes.length === 0;
    var show = Boolean(hasErr || state.loading || isEmpty);

    el.hidden = !show;
    if (el.classList) {
      el.classList.toggle("hidden", !show);
      el.classList.toggle("is-error", hasErr);
    }

    if (!show) {
      el.textContent = "";
      return;
    }
    if (hasErr) {
      el.textContent = "Error: " + state.error;
      return;
    }
    if (state.loading && !state.loaded) {
      el.textContent = "Loading star cluster\u2026";
      return;
    }
    if (state.loading) {
      el.textContent = "Scanning deeper sector\u2026";
      return;
    }
    el.textContent = state.rawNodes.length === 0
      ? "No stars found in this sector."
      : "No stars match the current filter.";
  }

  function formatHarnessesList(harnesses, e, hLabel) {
    if (!Array.isArray(harnesses) || !harnesses.length) return "";
    var labels = [];
    for (var i = 0; i < harnesses.length && i < 5; i++) {
      labels.push(hLabel(harnesses[i]));
    }
    if (harnesses.length > 5) labels.push("+" + (harnesses.length - 5));
    return e(labels.join(", "));
  }

  function formatTooltipHtml(node, pinned) {
    var e = typeof deps.esc === "function" ? deps.esc : defaultEsc;
    var fmt = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;
    var hLabel = typeof deps.harnessLabel === "function" ? deps.harnessLabel : defaultHarnessLabel;

    var parts = [];
    parts.push('<div class="sg-wt-head">');
    var titleText = nodeLabelOf(node) || "Node";
    parts.push('<div class="sg-wt-title mono">' + e(truncate(titleText, 64)) + "</div>");

    if (state.level === "categories") {
      parts.push('<span class="sg-wt-badge">Category</span>');
      parts.push("</div>");
      parts.push('<div class="sg-wt-grid">');
      parts.push(tipKv("Total", fmt(safeNum(node.total, 0)), e));
      parts.push(tipKv("Fields", fmt(safeNum(node.field_count, 0)), e));
      parts.push(tipKv("Worked", fmt(safeNum(node.worked, 0)), e));
      parts.push(tipKv("Proved", fmt(safeNum(node.proved, 0)), e));
      parts.push(tipKv("Reduced", fmt(safeNum(node.reduced, 0)), e));
      parts.push(tipKv("Queued / Rescue", fmt(safeNum(node.queued, 0) + safeNum(node.rescue, 0)), e));
      parts.push(tipKv("Upstream", fmt(safeNum(node.upstream_reduced, 0)), e));
      parts.push(tipKv("Open / Unform.", fmt(safeNum(node.open, 0) + safeNum(node.unformalized, 0)), e));
      parts.push("</div>");
      var catHarnesses = formatHarnessesList(node.harnesses, e, hLabel);
      if (catHarnesses) {
        parts.push('<div class="sg-wt-harnesses">Harnesses: ' + catHarnesses + "</div>");
      }
      parts.push('<div class="sg-wt-cta"><span>Double-click to explore fields</span></div>');
      return parts.join("");
    }

    if (state.level === "fields") {
      parts.push('<span class="sg-wt-badge">Field</span>');
      parts.push("</div>");
      parts.push('<div class="sg-wt-grid">');
      parts.push(tipKv("Total", fmt(safeNum(node.total, 0)), e));
      parts.push(tipKv("Worked", fmt(safeNum(node.worked, 0)), e));
      parts.push(tipKv("Proved", fmt(safeNum(node.proved, 0)), e));
      parts.push(tipKv("Reduced", fmt(safeNum(node.reduced, 0)), e));
      parts.push(tipKv("Queued / Rescue", fmt(safeNum(node.queued, 0) + safeNum(node.rescue, 0)), e));
      parts.push(tipKv("Upstream", fmt(safeNum(node.upstream_reduced, 0)), e));
      parts.push(tipKv("Known", fmt(safeNum(node.known, 0)), e));
      parts.push(tipKv("Open / Unform.", fmt(safeNum(node.open, 0) + safeNum(node.unformalized, 0)), e));
      parts.push("</div>");
      var fldHarnesses = formatHarnessesList(node.harnesses, e, hLabel);
      if (fldHarnesses) {
        parts.push('<div class="sg-wt-harnesses">Harnesses: ' + fldHarnesses + "</div>");
      }
      parts.push('<div class="sg-wt-cta"><span>Double-click to enter problem nebula</span></div>');
      return parts.join("");
    }

    // Layer 3: problem node.
    var st = classifyNodeStatus(node);
    var tone = problemTone(node);
    var ls = String(node.local_status || "").trim().toLowerCase();
    var badgeLabel = st === "catalog"
      ? "Catalog"
      : (st === "upstream"
          ? "Upstream"
          : (ls ? ls.charAt(0).toUpperCase() + ls.slice(1) : "Worked"));
    var badgeToneCls = " is-" + e(sanitizeToken(tone, "catalog"));

    parts.push('<span class="sg-wt-badge' + badgeToneCls + '">' + e(badgeLabel) + "</span>");
    parts.push("</div>");

    if (node.title && node.id && String(node.title) !== String(node.id)) {
      parts.push('<div class="sg-wt-sub">' + e(truncate(node.title, 140)) + "</div>");
    }

    parts.push('<div class="sg-wt-grid">');
    if (node.kind) parts.push(tipKv("Kind", String(node.kind), e));
    if (node.difficulty !== undefined && node.difficulty !== null && String(node.difficulty) !== "") {
      parts.push(tipKv("Difficulty", String(node.difficulty), e));
    }
    if (node.fame !== undefined && node.fame !== null && safeNum(node.fame, 0) > 0) {
      parts.push(tipKv("Fame", fmt(safeNum(node.fame, 0)), e));
    }
    if (st === "worked") {
      parts.push(tipKv("Proofs", fmt(safeNum(node.local_proofs, 0)), e));
      parts.push(tipKv("Reductions", fmt(safeNum(node.local_reductions, 0)), e));
      parts.push(tipKv("Queued / Rescue", fmt(safeNum(node.local_queued, 0) + safeNum(node.local_rescues, 0)), e));
    } else if (st === "upstream") {
      parts.push(tipKv("Upstream", "Reduced", e));
    }
    parts.push("</div>");

    var probHarnesses = formatHarnessesList(node.harnesses, e, hLabel);
    if (probHarnesses) {
      parts.push('<div class="sg-wt-harnesses">Harnesses: ' + probHarnesses + "</div>");
    }
    if (Array.isArray(node.workers) && node.workers.length) {
      parts.push('<div class="sg-wt-harnesses">Workers: ' + e(node.workers.slice(0, 4).join(", ")) + "</div>");
    }

    if (pinned) {
      parts.push('<div class="sg-wt-cta">');
      if (node.id) {
        parts.push(
          '<button type="button" class="sg-wt-action sg-web-open-btn" data-open-problem="' +
          e(String(node.id)) +
          '">Open Simple View</button>'
        );
      }
      parts.push('<button type="button" class="btn btn-ghost btn-xs" data-web-close-tip="1">Close</button>');
      parts.push("</div>");
    } else {
      parts.push('<div class="sg-wt-cta"><span>Click to pin \u00b7 Double-click to open Simple View</span></div>');
    }

    return parts.join("");
  }

  function tipKv(label, value, e) {
    return '<div class="sg-wt-row"><span class="sg-wt-lbl">' + e(label) + '</span><span class="sg-wt-val mono">' + e(value) + "</span></div>";
  }

  function positionTooltip(x, y) {
    var tip = getEl("sg-web-tooltip");
    if (!tip) return;
    var tw = tip.offsetWidth || 240;
    var th = tip.offsetHeight || 130;
    var left = x + TOOLTIP_OFFSET;
    var top = y + TOOLTIP_OFFSET;
    if (left + tw + TOOLTIP_PAD > viewW) {
      left = Math.max(TOOLTIP_PAD, x - tw - TOOLTIP_OFFSET);
    }
    if (top + th + TOOLTIP_PAD > viewH) {
      top = Math.max(TOOLTIP_PAD, y - th - TOOLTIP_OFFSET);
    }
    tip.style.left = Math.round(clamp(left, TOOLTIP_PAD, Math.max(TOOLTIP_PAD, viewW - tw - TOOLTIP_PAD))) + "px";
    tip.style.top = Math.round(clamp(top, TOOLTIP_PAD, Math.max(TOOLTIP_PAD, viewH - th - TOOLTIP_PAD))) + "px";
  }

  function updateTooltipContent(node, pinned) {
    var tip = getEl("sg-web-tooltip");
    if (!tip || !node) return;
    tip.innerHTML = formatTooltipHtml(node, pinned);
    tip.hidden = false;
    if (tip.classList) {
      tip.classList.remove("hidden");
      tip.classList.toggle("is-pinned", Boolean(pinned));
    }
    tip.style.pointerEvents = pinned ? "auto" : "none";
  }

  function hideTooltip() {
    var tip = getEl("sg-web-tooltip");
    if (!tip) return;
    tip.hidden = true;
    if (tip.classList) {
      tip.classList.add("hidden");
      tip.classList.remove("is-pinned");
    }
    tip.style.pointerEvents = "none";
  }

  function unpinTooltip() {
    if (!state.pinnedKey) {
      if (!state.hoveredKey) hideTooltip();
      return;
    }
    state.pinnedKey = null;
    if (state.hoveredKey) {
      var rec = findNodeRecord(state.hoveredKey);
      if (rec) {
        updateTooltipContent(rec.node, false);
        positionTooltip(pointerX, pointerY);
      } else {
        hideTooltip();
      }
    } else {
      hideTooltip();
    }
    scheduleDraw();
  }

  // ---------- Canvas Sizing & Context ----------

  function getCanvasContext() {
    var canvas = getEl("sg-web-canvas");
    if (!canvas || typeof canvas.getContext !== "function") return null;
    try {
      return canvas.getContext("2d");
    } catch (_err) {
      return null;
    }
  }

  function resizeCanvas() {
    var canvas = getEl("sg-web-canvas");
    if (!canvas) return;
    var host = canvas.parentElement || getEl("sg-web-layer");
    var rect = host && typeof host.getBoundingClientRect === "function"
      ? host.getBoundingClientRect()
      : null;
    if (!rect || rect.width <= 0 || rect.height <= 0) return;
    var w = Math.floor(rect.width);
    var h = Math.floor(rect.height);
    var nextDpr = hasWin() ? clamp(safeNum(window.devicePixelRatio, 1), 1, MAX_DPR) : 1;

    viewW = w;
    viewH = h;
    dpr = nextDpr;

    var targetW = Math.round(w * dpr);
    var targetH = Math.round(h * dpr);
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    canvas.style.width = w + "px";
    canvas.style.height = h + "px";
    scheduleDraw();
  }

  function clearCanvas() {
    var ctx = getCanvasContext();
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, viewW, viewH);
  }

  // ---------- 3D Star Cluster Renderer ----------

  function drawBackground(ctx, palette, nowSec, warpStrength, warpDir) {
    var cx = viewW * 0.5;
    var cy = viewH * 0.5;
    var maxR = Math.hypot(cx, cy);

    var bg = ctx.createRadialGradient(cx, cy * 0.92, Math.max(10, maxR * 0.05), cx, cy, Math.max(80, maxR * 1.12));
    bg.addColorStop(0, palette.bgInner);
    bg.addColorStop(1, palette.bgOuter);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, viewW, viewH);

    // Subtle soft nebula clouds orbiting gently with camera yaw.
    if (!palette.highContrast) {
      var ox = Math.sin(cam.yaw * 0.7) * viewW * 0.14;
      var oy = Math.sin(cam.pitch * 0.9) * viewH * 0.1;

      var neb1 = ctx.createRadialGradient(cx + ox, cy + oy, 10, cx + ox, cy + oy, maxR * 0.62);
      neb1.addColorStop(0, palette.nebulaA);
      neb1.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = neb1;
      ctx.fillRect(0, 0, viewW, viewH);

      var neb2 = ctx.createRadialGradient(cx - ox * 0.8 + 40, cy - oy * 0.6 - 24, 10, cx - ox * 0.8 + 40, cy - oy * 0.6 - 24, maxR * 0.45);
      neb2.addColorStop(0, state.level === "problems" ? palette.nebulaB : palette.nebulaC);
      neb2.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = neb2;
      ctx.fillRect(0, 0, viewW, viewH);
    }

    // Parallax ambient starfield + radial hyperspace warp streaks.
    var wrapW = Math.max(1, viewW);
    var wrapH = Math.max(1, viewH);
    ctx.save();
    for (var i = 0; i < AMBIENT_STARS.length; i++) {
      var st = AMBIENT_STARS[i];
      var parallax = (st.layer + 1) * 0.24;
      var rawX = (st.x * 0.5 + 0.5) * wrapW - cam.yaw * 130 * parallax;
      var rawY = (st.y * 0.5 + 0.5) * wrapH - cam.pitch * 95 * parallax;
      var sx = ((rawX % wrapW) + wrapW) % wrapW;
      var sy = ((rawY % wrapH) + wrapH) % wrapH;
      var twinkle = palette.highContrast ? 1 : (0.72 + 0.28 * Math.sin(nowSec * st.speed + st.phase));
      var alpha = clamp(st.alpha * twinkle, 0.08, 0.88);

      if (warpStrength > 0.02) {
        var dx = sx - cx;
        var dy = sy - cy;
        var dist = Math.hypot(dx, dy);
        if (dist > 4) {
          var dirSign = warpDir === "out" ? -1 : 1;
          var streakLen = Math.min(dist * 0.55, (14 + st.layer * 28) * warpStrength * (dist / Math.max(120, maxR * 0.65)));
          var tx = sx + (dx / dist) * streakLen * dirSign;
          var ty = sy + (dy / dist) * streakLen * dirSign;
          ctx.strokeStyle = hexToRgba(palette.streak, clamp(alpha * (0.65 + warpStrength * 0.6), 0.12, 0.9));
          ctx.lineWidth = st.size * (0.85 + warpStrength * 0.5);
          ctx.beginPath();
          ctx.moveTo(sx, sy);
          ctx.lineTo(tx, ty);
          ctx.stroke();
        }
      }

      ctx.fillStyle = st.tint > 0.82
        ? hexToRgba(palette.tones.upstream, alpha)
        : (st.tint < 0.12 ? hexToRgba(palette.tones.proved, alpha * 0.85) : hexToRgba(palette.star, alpha));
      ctx.beginPath();
      ctx.arc(sx, sy, st.size, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }

  function renderClusterPass(ctx, palette, params) {
    var nodes = params.nodes;
    var positions = params.positions;
    var edges = params.edges;
    var level = params.level;
    var camObj = params.camObj;
    var alphaMult = clamp(params.alpha, 0, 1);
    var visibleSet = params.visibleSet;
    var interactive = Boolean(params.interactive);
    var nowSec = params.nowSec;

    if (!nodes.length || alphaMult <= 0.01) return [];

    var projected = new Array(nodes.length);
    for (var i = 0; i < nodes.length; i++) {
      projected[i] = project3D(positions[i], camObj, viewW, viewH);
    }

    // Draw constellation filaments behind nodes.
    if (edges && edges.length) {
      ctx.save();
      ctx.lineCap = "round";
      for (var eIdx = 0; eIdx < edges.length; eIdx++) {
        var edge = edges[eIdx];
        if (visibleSet && (!visibleSet[edge.a] || !visibleSet[edge.b])) continue;
        var pa = projected[edge.a];
        var pb = projected[edge.b];
        if (!pa || !pb || !pa.visible || !pb.visible) continue;
        var naKey = interactive ? nodeKeyOf(nodes[edge.a], edge.a) : "";
        var nbKey = interactive ? nodeKeyOf(nodes[edge.b], edge.b) : "";
        var isHot = interactive && (naKey === state.hoveredKey || nbKey === state.hoveredKey || naKey === state.pinnedKey || nbKey === state.pinnedKey);
        var avgScale = (pa.scale + pb.scale) * 0.5;
        if (edge.kind === "harness") {
          var hc = harnessColor(palette, edge.harness);
          ctx.strokeStyle = hexToRgba(hc, (isHot ? 0.58 : (palette.highContrast ? 0.44 : 0.24)) * alphaMult);
          ctx.lineWidth = isHot ? 1.8 : clamp(avgScale * 1.1, 0.75, 1.5);
        } else {
          ctx.strokeStyle = isHot
            ? hexToRgba(palette.tones.reduced, 0.52 * alphaMult)
            : hexToRgba(palette.theme === "light" ? "#334155" : "#94a3b8", (palette.highContrast ? 0.34 : 0.16) * alphaMult);
          ctx.lineWidth = isHot ? 1.6 : clamp(avgScale * 0.9, 0.65, 1.3);
        }
        ctx.beginPath();
        ctx.moveTo(pa.sx, pa.sy);
        ctx.lineTo(pb.sx, pb.sy);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Build painter's-order list (farthest first).
    var renderList = [];
    for (var j = 0; j < nodes.length; j++) {
      if (visibleSet && !visibleSet[j]) continue;
      var pr = projected[j];
      if (!pr || !pr.visible) continue;
      var node = nodes[j];
      var pos = positions[j];
      var key = nodeKeyOf(node, j);
      var drawR = Math.max(1.5, pos.r * pr.scale);
      renderList.push({
        index: j,
        key: key,
        node: node,
        pos: pos,
        sx: pr.sx,
        sy: pr.sy,
        depth: pr.depth,
        scale: pr.scale,
        drawR: drawR,
      });
    }

    renderList.sort(function (u, v) {
      return v.depth - u.depth;
    });

    // Draw stars & halos.
    var isProblemLevel = level === "problems";
    var labelCandidates = [];

    for (var k = 0; k < renderList.length; k++) {
      var item = renderList[k];
      var nd = item.node;
      var isHovered = interactive && item.key === state.hoveredKey;
      var isPinned = interactive && item.key === state.pinnedKey;
      var isActive = isHovered || isPinned;
      var status = isProblemLevel ? classifyNodeStatus(nd) : (safeNum(nd.worked, 0) > 0 ? "worked" : (safeNum(nd.upstream_reduced, 0) > 0 ? "upstream" : "catalog"));
      var tone = isProblemLevel ? problemTone(nd) : aggregateTone(nd);
      var color = palette.tones[tone] || palette.tones.catalog;
      var hColor = primaryHarness(nd) ? harnessColor(palette, primaryHarness(nd)) : color;
      var depthFade = clamp(1.12 - (item.depth - BASE_DISTANCE * 0.4) / (BASE_DISTANCE * 1.9), 0.34, 1);
      var a = alphaMult * (isActive ? 1 : depthFade);
      var r = item.drawR * (isActive ? 1.24 : 1);

      // Glow aura for worked / active / aggregate stars.
      var showGlow = !isProblemLevel || status === "worked" || status === "upstream" || isActive;
      if (showGlow) {
        var glowMult = isActive ? 3.2 : (status === "worked" ? 2.8 : (status === "upstream" ? 2.1 : 1.7));
        var glowR = Math.max(8, r * glowMult);
        var glowAlpha = isActive
          ? 0.48
          : (status === "worked" ? (palette.theme === "light" ? 0.28 : 0.36) : (status === "upstream" ? 0.16 : 0.12));
        if (palette.highContrast) glowAlpha *= 0.55;
        var grad = ctx.createRadialGradient(item.sx, item.sy, Math.max(0.5, r * 0.25), item.sx, item.sy, glowR);
        grad.addColorStop(0, hexToRgba(color, glowAlpha * a));
        grad.addColorStop(1, hexToRgba(color, 0));
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, glowR, 0, Math.PI * 2);
        ctx.fill();
      }

      // Layer 1 & 2 fleet share ring around star.
      if (!isProblemLevel && r >= 5) {
        var total = Math.max(0, safeNum(nd.total, 0));
        var worked = Math.max(0, safeNum(nd.worked, 0));
        var upstream = Math.max(0, safeNum(nd.upstream_reduced, 0));
        var ringR = r + Math.max(3, r * 0.28);
        var ringW = clamp(r * 0.16, 1.5, 3.2);

        ctx.strokeStyle = hexToRgba(palette.theme === "light" ? "#1e293b" : "#94a3b8", (palette.highContrast ? 0.38 : 0.2) * a);
        ctx.lineWidth = ringW;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, ringR, 0, Math.PI * 2);
        ctx.stroke();

        if (total > 0 && upstream > 0) {
          var upFrac = clamp(upstream / total, 0.03, 1);
          ctx.strokeStyle = hexToRgba(palette.tones.upstream, 0.55 * a);
          ctx.lineWidth = ringW * 0.85;
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, ringR, -Math.PI * 0.5, -Math.PI * 0.5 + upFrac * Math.PI * 2);
          ctx.stroke();
        }
        if (total > 0 && worked > 0) {
          var wFrac = clamp(worked / total, 0.04, 1);
          ctx.strokeStyle = hexToRgba(color, 0.92 * a);
          ctx.lineWidth = ringW;
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, ringR, -Math.PI * 0.5, -Math.PI * 0.5 + wFrac * Math.PI * 2);
          ctx.stroke();
        }
        if (primaryHarness(nd) && worked > 0) {
          ctx.strokeStyle = hexToRgba(hColor, 0.45 * a);
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, ringR + ringW + 2.2, 0, Math.PI * 2);
          ctx.stroke();
        }
      }

      // Layer 3 worked harness accent halo & rescue/queued pulse ring.
      if (isProblemLevel && status === "worked") {
        ctx.strokeStyle = hexToRgba(hColor, (isActive ? 0.92 : 0.6) * a);
        ctx.lineWidth = isActive ? 2.1 : 1.3;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, r + 3.2, 0, Math.PI * 2);
        ctx.stroke();

        if (tone === "queued" && !prefersReducedMotion()) {
          var pulsePhase = (nowSec * 1.4 + item.index * 0.37) % 1;
          ctx.strokeStyle = hexToRgba(palette.tones.queued, (1 - pulsePhase) * 0.55 * a);
          ctx.lineWidth = 1.3;
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, r + 4 + pulsePhase * 12, 0, Math.PI * 2);
          ctx.stroke();
        }
      }

      // Core sphere.
      var coreAlpha = isProblemLevel && status === "catalog" && !isActive
        ? clamp((palette.theme === "light" ? 0.52 : 0.58) * a, 0.16, 0.85)
        : clamp(0.95 * a, 0.2, 1);

      ctx.fillStyle = hexToRgba(color, coreAlpha);
      ctx.beginPath();
      ctx.arc(item.sx, item.sy, r, 0, Math.PI * 2);
      ctx.fill();

      if (r >= 3.5 || isActive) {
        ctx.strokeStyle = isActive
          ? (palette.theme === "light" ? "#0f172a" : "#ffffff")
          : hexToRgba(palette.theme === "light" ? "#0f172a" : "#ffffff", (palette.highContrast ? 0.88 : 0.32) * a);
        ctx.lineWidth = isActive ? 2.0 : (palette.highContrast ? 1.8 : 0.9);
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, r, 0, Math.PI * 2);
        ctx.stroke();
      }

      if (r >= 4.2) {
        ctx.fillStyle = hexToRgba("#ffffff", (palette.theme === "light" ? 0.65 : 0.58) * a);
        ctx.beginPath();
        ctx.arc(item.sx - r * 0.3, item.sy - r * 0.3, Math.max(1, r * 0.24), 0, Math.PI * 2);
        ctx.fill();
      }

      // Active target reticle.
      if (isActive) {
        ctx.strokeStyle = hexToRgba(color, 0.85);
        ctx.lineWidth = 1.4;
        ctx.setLineDash([4, 3]);
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, r + (isProblemLevel ? 8 : 11), 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);
      }

      if (interactive) {
        var shouldConsiderLabel = false;
        var priority = 0;
        if (isActive) {
          shouldConsiderLabel = true;
          priority = 10000;
        } else if (level === "categories") {
          shouldConsiderLabel = true;
          priority = 500 + safeNum(nd.worked, 0) * 10 + Math.log1p(safeNum(nd.total, 0)) * 5;
        } else if (level === "fields") {
          shouldConsiderLabel = nodes.length <= 36 || safeNum(nd.worked, 0) > 0 || r >= 11;
          priority = 300 + safeNum(nd.worked, 0) * 10 + Math.log1p(safeNum(nd.total, 0)) * 4;
        } else if (status === "worked") {
          shouldConsiderLabel = true;
          priority = 200 + safeNum(nd.local_proofs, 0) * 10 + safeNum(nd.fame, 0);
        } else if (status === "upstream" && renderList.length <= 28) {
          shouldConsiderLabel = true;
          priority = 40;
        }

        if (shouldConsiderLabel) {
          labelCandidates.push({
            item: item,
            priority: priority,
            isActive: isActive,
            status: status,
          });
        }
      }
    }

    // Draw crisp collision-avoiding labels on top of stars.
    if (interactive && labelCandidates.length) {
      labelCandidates.sort(function (u, v) {
        return v.priority - u.priority;
      });
      var placed = [];
      var maxLabels = isProblemLevel ? 18 : 42;
      var fmt = typeof deps.fmtNumber === "function" ? deps.fmtNumber : defaultFmtNumber;

      ctx.save();
      ctx.textBaseline = "middle";
      ctx.textAlign = "center";

      for (var lc = 0; lc < labelCandidates.length && placed.length < maxLabels; lc++) {
        var cand = labelCandidates[lc];
        var it = cand.item;
        var rawText = isProblemLevel
          ? String(it.node.id || nodeLabelOf(it.node))
          : truncate(nodeLabelOf(it.node), level === "categories" ? 24 : 22);
        if (!rawText) continue;

        var subText = "";
        if (!isProblemLevel) {
          var wNum = safeNum(it.node.worked, 0);
          var tNum = safeNum(it.node.total, 0);
          subText = wNum > 0 ? fmt(wNum) + " / " + fmt(tNum) : fmt(tNum);
        }

        var fontSize = cand.isActive ? 12.5 : (level === "categories" ? 12 : (level === "fields" ? 11.2 : 10.6));
        ctx.font = (cand.isActive || level === "categories" ? "600 " : "500 ") + fontSize + "px ui-sans-serif, system-ui, sans-serif";
        var wMain = ctx.measureText(rawText).width;
        var wSub = 0;
        if (subText) {
          ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
          wSub = ctx.measureText(subText).width;
        }
        var boxW = Math.max(wMain, wSub) + 12;
        var boxH = subText ? 30 : 18;
        var lx = clamp(it.sx, boxW * 0.5 + 6, Math.max(boxW * 0.5 + 6, viewW - boxW * 0.5 - 6));
        var ly = it.sy + it.drawR + (isProblemLevel ? 14 : 18);
        if (ly + boxH * 0.5 > viewH - 6) {
          ly = it.sy - it.drawR - (isProblemLevel ? 14 : 18);
        }

        var rect = {
          x1: lx - boxW * 0.5,
          y1: ly - boxH * 0.5,
          x2: lx + boxW * 0.5,
          y2: ly + boxH * 0.5,
        };

        var collides = false;
        if (!cand.isActive) {
          for (var pbIdx = 0; pbIdx < placed.length; pbIdx++) {
            var qRect = placed[pbIdx];
            if (rect.x1 < qRect.x2 + 4 && rect.x2 > qRect.x1 - 4 && rect.y1 < qRect.y2 + 2 && rect.y2 > qRect.y1 - 2) {
              collides = true;
              break;
            }
          }
        }
        if (collides) continue;
        placed.push(rect);

        // Label pill backdrop for legibility over filaments & stars.
        ctx.fillStyle = hexToRgba(palette.theme === "light" ? "#f8fafc" : "#080f1e", (cand.isActive ? 0.96 : 0.78) * alphaMult);
        drawRoundRect(ctx, rect.x1, rect.y1, boxW, boxH, 5);
        ctx.fill();
        if (cand.isActive || palette.highContrast) {
          ctx.strokeStyle = palette.labelBorder;
          ctx.lineWidth = 1;
          drawRoundRect(ctx, rect.x1, rect.y1, boxW, boxH, 5);
          ctx.stroke();
        }

        ctx.fillStyle = palette.label;
        ctx.font = (cand.isActive || level === "categories" ? "600 " : "500 ") + fontSize + "px ui-sans-serif, system-ui, sans-serif";
        ctx.fillText(rawText, lx, subText ? ly - 6 : ly + 0.5);

        if (subText) {
          ctx.fillStyle = palette.labelSub;
          ctx.font = "500 10px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillText(subText, lx, ly + 8);
        }
      }
      ctx.restore();
    }

    return renderList;
  }

  function drawRoundRect(ctx, x, y, w, h, r) {
    var rad = Math.min(r, w * 0.5, h * 0.5);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.lineTo(x + w - rad, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
    ctx.lineTo(x + w, y + h - rad);
    ctx.quadraticCurveTo(x + w, y + h, x + w - rad, y + h);
    ctx.lineTo(x + rad, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - rad);
    ctx.lineTo(x, y + rad);
    ctx.quadraticCurveTo(x, y, x + rad, y);
    ctx.closePath();
  }

  function renderFrame(now) {
    var ctx = getCanvasContext();
    if (!ctx) return false;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var palette = getPalette();
    var nowSec = now * 0.001;

    var warpT = 1;
    var warpStrength = 0;
    if (warp.active) {
      warpT = clamp((now - warp.startMs) / Math.max(1, warp.durationMs), 0, 1);
      if (!warp.reduced) {
        warpStrength = Math.sin(warpT * Math.PI);
      }
    }

    drawBackground(ctx, palette, nowSec, warpStrength, warp.direction);

    var visibleSet = null;
    if (state.filter !== "all" || state.q) {
      visibleSet = Object.create(null);
      var visibleRefSet = typeof Set === "function" ? new Set(state.visibleNodes) : null;
      for (var ri = 0; ri < state.rawNodes.length; ri++) {
        if (visibleRefSet ? visibleRefSet.has(state.rawNodes[ri]) : state.visibleNodes.indexOf(state.rawNodes[ri]) !== -1) {
          visibleSet[ri] = true;
        }
      }
    }

    // Draw outgoing cluster during warp crossfade.
    if (warp.active && warp.outgoing && warp.outgoing.nodes && warp.outgoing.nodes.length) {
      var outEase = easeInOutCubic(warpT);
      var outCam = {
        yaw: warp.outgoing.yaw,
        pitch: warp.outgoing.pitch,
        distance: warp.outgoing.distance,
        fov: BASE_FOV,
        tx: warp.direction === "in" ? warp.focusX * outEase * 0.65 : 0,
        ty: warp.direction === "in" ? warp.focusY * outEase * 0.65 : 0,
        tz: warp.direction === "in" ? warp.focusZ * outEase * 0.65 : 0,
        zoomBoost: warp.reduced ? 1 : (warp.direction === "in" ? 1 + outEase * 3.1 : 1 - outEase * 0.62),
      };
      renderClusterPass(ctx, palette, {
        nodes: warp.outgoing.nodes,
        positions: warp.outgoing.positions,
        edges: warp.outgoing.edges,
        level: warp.outgoing.level,
        camObj: outCam,
        alpha: 1 - outEase,
        visibleSet: null,
        interactive: false,
        nowSec: nowSec,
      });
    }

    // Draw active incoming cluster.
    var inEase = warp.active ? easeOutCubic(warpT) : 1;
    var inZoomBoost = 1;
    var inAlpha = 1;
    if (warp.active) {
      if (warp.reduced) {
        inAlpha = inEase;
        inZoomBoost = 1;
      } else if (warp.direction === "in") {
        inZoomBoost = warp.pendingOpen ? (1 + easeInOutCubic(warpT) * 2.8) : (0.18 + inEase * 0.82);
        inAlpha = warp.pendingOpen ? (1 - inEase * 0.35) : clamp((warpT - 0.12) / 0.82, 0, 1);
      } else {
        inZoomBoost = 1.65 - inEase * 0.65;
        inAlpha = clamp(inEase * 1.15, 0, 1);
      }
    }

    var activeCam = {
      yaw: cam.yaw,
      pitch: cam.pitch,
      distance: cam.distance,
      fov: BASE_FOV,
      tx: warp.pendingOpen && !warp.reduced ? warp.focusX * easeInOutCubic(warpT) * 0.72 : cam.tx,
      ty: warp.pendingOpen && !warp.reduced ? warp.focusY * easeInOutCubic(warpT) * 0.72 : cam.ty,
      tz: warp.pendingOpen && !warp.reduced ? warp.focusZ * easeInOutCubic(warpT) * 0.72 : cam.tz,
      zoomBoost: inZoomBoost,
    };

    state.lastRenderItems = renderClusterPass(ctx, palette, {
      nodes: state.rawNodes,
      positions: state.positions,
      edges: state.edges,
      level: state.level,
      camObj: activeCam,
      alpha: inAlpha,
      visibleSet: visibleSet,
      interactive: !warp.active || warpT > 0.75,
      nowSec: nowSec,
    });

    if (warp.active && warpT >= 1) {
      warp.active = false;
      warp.outgoing = null;
      warp.pendingOpen = false;
    }
    return true;
  }

  // ---------- Animation Loop (Zero Idle CPU When Inactive) ----------

  function isDocHidden() {
    return hasDoc() && document.visibilityState === "hidden";
  }

  function stepAnimation(now) {
    rafId = null;
    if (!state.active || isDocHidden()) return;

    var dt = lastFrameMs > 0 ? clamp((now - lastFrameMs) * 0.001, 0.001, 0.05) : 0.016;
    lastFrameMs = now;

    // Smooth camera wheel distance easing.
    var distDelta = cam.targetDistance - cam.distance;
    if (Math.abs(distDelta) > 0.25) {
      cam.distance += distDelta * clamp(dt * 11, 0.08, 0.45);
    } else {
      cam.distance = cam.targetDistance;
    }

    // Orbit inertia or gentle idle auto-orbit.
    var reduced = prefersReducedMotion();
    if (!drag) {
      if (Math.abs(cam.velYaw) > 0.00015 || Math.abs(cam.velPitch) > 0.00015) {
        cam.yaw += cam.velYaw;
        cam.pitch = clamp(cam.pitch + cam.velPitch, -PITCH_LIMIT, PITCH_LIMIT);
        var damp = Math.pow(ORBIT_DAMPING, dt * 60);
        cam.velYaw *= damp;
        cam.velPitch *= damp;
      } else {
        cam.velYaw = 0;
        cam.velPitch = 0;
        if (!reduced && !state.hoveredKey && !state.pinnedKey && !warp.active) {
          cam.yaw += AUTO_ORBIT_SPEED * dt;
        }
      }
    }

    if (!renderFrame(now)) return;

    var needsNext =
      warp.active ||
      Boolean(drag) ||
      Math.abs(cam.velYaw) > 0.00015 ||
      Math.abs(cam.velPitch) > 0.00015 ||
      Math.abs(cam.targetDistance - cam.distance) > 0.25 ||
      !reduced;

    if (needsNext && state.active && !isDocHidden()) {
      rafId = reqFrame(stepAnimation);
    }
  }

  function scheduleLoop() {
    if (!state.active || isDocHidden()) return;
    if (rafId !== null) return;
    lastFrameMs = nowMs();
    rafId = reqFrame(stepAnimation);
  }

  function scheduleDraw() {
    if (!state.active || isDocHidden()) return;
    if (rafId === null) {
      rafId = reqFrame(stepAnimation);
    }
  }

  function stopLoop() {
    if (rafId !== null) {
      cancelFrame(rafId);
      rafId = null;
    }
    lastFrameMs = 0;
  }

  // ---------- Hit Testing & Pointer Interaction ----------

  function hitTestNode(x, y) {
    // Check front-to-back (lastRenderItems is sorted back-to-front).
    for (var i = state.lastRenderItems.length - 1; i >= 0; i--) {
      var item = state.lastRenderItems[i];
      var hitR = Math.max(item.drawR + 6, 12);
      var dx = x - item.sx;
      var dy = y - item.sy;
      if (dx * dx + dy * dy <= hitR * hitR) {
        return item;
      }
    }
    return null;
  }

  function triggerOpenProblem(problemId, anchor) {
    var id = String(problemId || "").trim();
    if (!id) return;
    state.lastOpenedRootId = id;
    cancelOpenProblemTimer();

    if (typeof deps.onOpenProblem !== "function") return;
    if (prefersReducedMotion()) {
      deps.onOpenProblem(id);
      return;
    }

    warp.active = true;
    warp.direction = "in";
    warp.startMs = nowMs();
    warp.durationMs = 260;
    warp.reduced = false;
    warp.outgoing = null;
    warp.pendingOpen = true;
    warp.focusX = anchor ? safeNum(anchor.x, 0) : 0;
    warp.focusY = anchor ? safeNum(anchor.y, 0) : 0;
    warp.focusZ = anchor ? safeNum(anchor.z, 0) : 0;
    scheduleLoop();

    openProblemTimer = setTimeout(function () {
      openProblemTimer = null;
      warp.pendingOpen = false;
      warp.active = false;
      deps.onOpenProblem(id);
    }, 180);
  }

  function updateCursor(canvas, hit) {
    if (!canvas) return;
    if (drag && drag.moved) {
      canvas.style.cursor = "grabbing";
    } else if (hit) {
      canvas.style.cursor = "pointer";
    } else {
      canvas.style.cursor = "grab";
    }
  }

  function endCanvasDrag(ev, canvasEl) {
    if (!drag) return false;
    if (ev && ev.pointerId !== undefined && ev.pointerId !== drag.pointerId) return false;
    var canvas = canvasEl || getEl("sg-web-canvas");
    var wasMoved = drag.moved;
    var pid = drag.pointerId;
    var wasCaptured = drag.captured && !(ev && ev.type === "lostpointercapture");
    drag = null;
    if (
      wasCaptured &&
      canvas &&
      typeof canvas.releasePointerCapture === "function" &&
      pid !== undefined
    ) {
      try {
        canvas.releasePointerCapture(pid);
      } catch (_err) {
        // Ignore release errors.
      }
    }
    updateCursor(canvas, hitTestNode(pointerX, pointerY));
    if (wasMoved && ev && (ev.type === "pointerup" || ev.type === "pointercancel")) {
      suppressNextClick = true;
      setTimeout(function () {
        suppressNextClick = false;
      }, 0);
    }
    scheduleLoop();
    return true;
  }

  function bindEvents() {
    var canvas = getEl("sg-web-canvas");
    if (canvas && markBound(canvas)) {
      canvas.style.cursor = "grab";

      canvas.addEventListener("pointerdown", function (ev) {
        if (!state.active) return;
        if (ev.button !== undefined && ev.button !== 0) return;
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        var rect = typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : { left: 0, top: 0 };
        var px = ev.clientX - rect.left;
        var py = ev.clientY - rect.top;
        drag = {
          pointerId: ev.pointerId,
          startX: px,
          startY: py,
          lastX: px,
          lastY: py,
          moved: false,
          captured: false,
        };
        cam.velYaw = 0;
        cam.velPitch = 0;
        if (typeof canvas.setPointerCapture === "function" && ev.pointerId !== undefined) {
          try {
            canvas.setPointerCapture(ev.pointerId);
            drag.captured = true;
          } catch (_err) {
            // Ignore capture errors in synthetic events.
          }
        }
      });

      canvas.addEventListener("pointermove", function (ev) {
        if (!state.active) return;
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        var rect = typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : { left: 0, top: 0 };
        var px = ev.clientX - rect.left;
        var py = ev.clientY - rect.top;
        pointerX = px;
        pointerY = py;

        if (drag && (ev.pointerId === undefined || ev.pointerId === drag.pointerId)) {
          if (ev.pointerType === "mouse" && typeof ev.buttons === "number" && (ev.buttons & 1) === 0) {
            endCanvasDrag(ev, canvas);
          } else {
            var dx = px - drag.lastX;
            var dy = py - drag.lastY;
            drag.lastX = px;
            drag.lastY = py;
            if (!drag.moved && Math.hypot(px - drag.startX, py - drag.startY) >= DRAG_THRESHOLD_PX) {
              drag.moved = true;
              if (!state.pinnedKey) hideTooltip();
            }
            if (drag.moved) {
              var dyaw = dx * 0.0068;
              var dpitch = dy * 0.0062;
              cam.yaw += dyaw;
              cam.pitch = clamp(cam.pitch + dpitch, -PITCH_LIMIT, PITCH_LIMIT);
              cam.velYaw = dyaw * 0.65;
              cam.velPitch = dpitch * 0.65;
              updateCursor(canvas, null);
              scheduleLoop();
            }
            return;
          }
        }

        var hit = hitTestNode(px, py);
        var nextKey = hit ? hit.key : null;
        if (nextKey !== state.hoveredKey) {
          state.hoveredKey = nextKey;
          updateCursor(canvas, hit);
          if (!state.pinnedKey) {
            if (hit) {
              updateTooltipContent(hit.node, false);
              positionTooltip(px, py);
            } else {
              hideTooltip();
            }
          }
          scheduleDraw();
        } else if (hit && !state.pinnedKey) {
          positionTooltip(px, py);
        }
      });

      function onCanvasPointerEnd(ev) {
        if (!state.active && !drag) return;
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        endCanvasDrag(ev, canvas);
      }

      canvas.addEventListener("pointerup", onCanvasPointerEnd);
      canvas.addEventListener("pointercancel", onCanvasPointerEnd);
      canvas.addEventListener("lostpointercapture", function (ev) {
        endCanvasDrag(ev, canvas);
      });

      canvas.addEventListener("pointerleave", function () {
        if (drag) return;
        if (state.hoveredKey) {
          state.hoveredKey = null;
          if (!state.pinnedKey) hideTooltip();
          scheduleDraw();
        }
      });

      canvas.addEventListener("click", function (ev) {
        if (!state.active) return;
        if (suppressNextClick) {
          suppressNextClick = false;
          return;
        }
        var rect = typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : { left: 0, top: 0 };
        var px = ev.clientX - rect.left;
        var py = ev.clientY - rect.top;
        var hit = hitTestNode(px, py);
        if (hit) {
          state.pinnedKey = hit.key;
          updateTooltipContent(hit.node, true);
          positionTooltip(hit.sx, hit.sy);
          scheduleDraw();
        } else {
          unpinTooltip();
        }
      });

      canvas.addEventListener("dblclick", function (ev) {
        if (!state.active) return;
        var rect = typeof canvas.getBoundingClientRect === "function"
          ? canvas.getBoundingClientRect()
          : { left: 0, top: 0 };
        var px = ev.clientX - rect.left;
        var py = ev.clientY - rect.top;
        var hit = hitTestNode(px, py);
        if (!hit) return;

        var nd = hit.node;
        if (state.level === "categories") {
          loadLevel({ category: nd.key, field: "", q: "", direction: "in", anchor: hit.pos });
        } else if (state.level === "fields") {
          loadLevel({ category: state.category, field: nd.key, q: "", direction: "in", anchor: hit.pos });
        } else if (nd.id) {
          unpinTooltip();
          triggerOpenProblem(nd.id, hit.pos);
        }
      });

      canvas.addEventListener("contextmenu", function (ev) {
        if (!state.active) return;
        if (typeof ev.preventDefault === "function") ev.preventDefault();
        stepBack();
      });

      canvas.addEventListener(
        "wheel",
        function (ev) {
          if (!state.active) return;
          if (typeof ev.preventDefault === "function") ev.preventDefault();
          var delta = safeNum(ev.deltaY, 0);
          if (delta === 0) return;
          var mult = delta > 0 ? 1.12 : 0.89;
          cam.targetDistance = clamp(
            cam.targetDistance * mult,
            BASE_DISTANCE * DIST_MIN_MULT,
            BASE_DISTANCE * DIST_MAX_MULT
          );
          scheduleLoop();
        },
        { passive: false }
      );
    }

    var tipEl = getEl("sg-web-tooltip");
    if (tipEl && markBound(tipEl)) {
      tipEl.addEventListener("click", function (ev) {
        var target = ev.target;
        if (!target || typeof target.closest !== "function") return;
        var closeBtn = target.closest("[data-web-close-tip]");
        if (closeBtn) {
          unpinTooltip();
          return;
        }
        var openBtn = target.closest("[data-open-problem]");
        if (openBtn) {
          var pid = openBtn.getAttribute("data-open-problem");
          var rec = findNodeRecord(pid);
          unpinTooltip();
          triggerOpenProblem(pid, rec ? rec.pos : null);
        }
      });
    }

    var crumbsEl = getEl("sg-web-crumbs");
    if (crumbsEl && markBound(crumbsEl)) {
      crumbsEl.addEventListener("click", function (ev) {
        var target = ev.target;
        if (!target || typeof target.closest !== "function") return;
        var btn = target.closest("[data-web-crumb]");
        if (!btn) return;
        var dest = btn.getAttribute("data-web-crumb");
        if (dest === "categories") {
          loadLevel({ category: "", field: "", q: "", direction: "out" });
        } else if (dest === "fields") {
          loadLevel({ category: state.category, field: "", q: "", direction: "out" });
        }
      });
    }

    var chipsWrap = getEl("sg-web-chips");
    if (chipsWrap && markBound(chipsWrap)) {
      chipsWrap.addEventListener("click", function (ev) {
        var target = ev.target;
        if (!target || typeof target.closest !== "function") return;
        var chip = target.closest("[data-web-filter]");
        if (!chip) return;
        state.filter = normalizeFilter(chip.getAttribute("data-web-filter"));
        syncChipActiveState();
        applyVisibleFilter();
      });
    }

    var searchInput = getEl("sg-web-search");
    if (searchInput && markBound(searchInput)) {
      searchInput.addEventListener("input", function () {
        if (state.level !== "problems") return;
        var nextQ = String(searchInput.value || "").trim();
        state.q = nextQ;
        applyVisibleFilter();
        cancelSearchTimer();
        var cat = state.category;
        var fld = state.field;
        searchTimer = setTimeout(function () {
          searchTimer = null;
          if (state.level !== "problems" || state.category !== cat || state.field !== fld) return;
          loadLevel({ category: cat, field: fld, q: nextQ, direction: "none" });
        }, SEARCH_DEBOUNCE_MS);
      });
    }

    if (!globalListenersBound && hasDoc() && typeof document.addEventListener === "function") {
      globalListenersBound = true;

      document.addEventListener("keydown", function (ev) {
        if (!state.active || ev.key !== "Escape") return;
        if (typeof document.querySelectorAll === "function") {
          var modals = document.querySelectorAll(".modal-backdrop");
          for (var mi = 0; mi < modals.length; mi++) {
            var m = modals[mi];
            if (!m.hidden && !(m.classList && m.classList.contains("hidden"))) {
              return;
            }
          }
        }
        if (state.pinnedKey) {
          if (typeof ev.preventDefault === "function") ev.preventDefault();
          unpinTooltip();
          return;
        }
        var activeEl = document.activeElement;
        if (activeEl && activeEl.tagName) {
          var tag = String(activeEl.tagName).toLowerCase();
          if (tag === "input" || tag === "textarea" || tag === "select") {
            return;
          }
        }
        if (stepBack() && typeof ev.preventDefault === "function") {
          ev.preventDefault();
        }
      });

      document.addEventListener("visibilitychange", function () {
        if (isDocHidden()) {
          stopLoop();
        } else if (state.active) {
          scheduleLoop();
        }
      });
    }

    if (!windowBlurBound && hasWin() && typeof window.addEventListener === "function") {
      windowBlurBound = true;
      window.addEventListener("blur", function (ev) {
        endCanvasDrag(ev);
      });
    }

    bindResizeObserver();
  }

  function bindResizeObserver() {
    if (!hasDoc()) return;
    var canvas = getEl("sg-web-canvas");
    var host = (canvas && canvas.parentElement) || getEl("sg-web-layer");
    if (!host) return;
    if (typeof ResizeObserver === "function") {
      if (observedContainer === host && resizeObserver) return;
      if (resizeObserver) {
        try {
          resizeObserver.disconnect();
        } catch (_err) {
          // Ignore disconnect errors.
        }
      }
      observedContainer = host;
      resizeObserver = new ResizeObserver(function () {
        if (state.active) resizeCanvas();
      });
      resizeObserver.observe(host);
    } else if (hasWin() && typeof window.addEventListener === "function" && markBound(window)) {
      window.addEventListener("resize", function () {
        if (state.active) resizeCanvas();
      });
    }
  }

  // ---------- Public Lifecycle API ----------

  function init(userDeps) {
    var d = userDeps && typeof userDeps === "object" ? userDeps : {};
    deps = {
      api: typeof d.api === "function" ? d.api : createDefaultDeps().api,
      esc: typeof d.esc === "function" ? d.esc : defaultEsc,
      fmtNumber: typeof d.fmtNumber === "function" ? d.fmtNumber : defaultFmtNumber,
      harnessLabel: typeof d.harnessLabel === "function" ? d.harnessLabel : defaultHarnessLabel,
      onOpenProblem: typeof d.onOpenProblem === "function" ? d.onOpenProblem : noop,
      onModeChange: typeof d.onModeChange === "function" ? d.onModeChange : noop,
    };
    isInitialized = true;
    if (hasDoc()) {
      bindEvents();
      syncFilterBarVisibility();
      syncChipActiveState();
      updateBreadcrumbs();
      updateStatusLine();
    }
  }

  function activate() {
    if (!isInitialized) init();
    state.active = true;
    if (hasDoc()) {
      bindEvents();
      resizeCanvas();
      syncFilterBarVisibility();
      syncChipActiveState();
      updateBreadcrumbs();
      updateStatusLine();
    }
    emitModeChange();
    if (!state.loaded && !state.loading) {
      loadLevel({ category: "", field: "", q: "", direction: "none" });
    } else {
      scheduleLoop();
    }
  }

  function deactivate() {
    state.active = false;
    state.reqSeq++;
    state.loading = false;
    stopLoop();
    cancelSearchTimer();
    cancelOpenProblemTimer();
    warp.active = false;
    warp.outgoing = null;
    warp.pendingOpen = false;
    endCanvasDrag();
    state.hoveredKey = null;
    if (state.pinnedKey) {
      state.pinnedKey = null;
      hideTooltip();
    } else {
      hideTooltip();
    }
    emitModeChange();
  }

  function getState() {
    return {
      level: state.level,
      category: state.category,
      field: state.field,
      q: state.q,
      filter: state.filter,
      nodeCount: state.visibleNodes.length,
      totalInSlice: state.totalInSlice,
      truncated: state.truncated,
      loading: state.loading,
      error: state.error,
      active: state.active,
      lastOpenedRootId: state.lastOpenedRootId,
    };
  }

  var apiExport = {
    init: init,
    activate: activate,
    deactivate: deactivate,
    loadLevel: loadLevel,
    stepBack: stepBack,
    refresh: refresh,
    resetWorkspaceState: resetWorkspaceState,
    getState: getState,
    computeClusterPositions: computeClusterPositions,
    project3D: project3D,
    filterVisibleNodes: filterVisibleNodes,
  };

  if (hasWin()) {
    window.LtsSolverWeb = apiExport;
  }
  if (typeof module !== "undefined" && module && module.exports) {
    module.exports = apiExport;
  }
})();
