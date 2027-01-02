import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_JS_PATH = path.resolve(__dirname, "..", "lts_fleet", "web", "app.js");
const APP_JS_SOURCE = fs.readFileSync(APP_JS_PATH, "utf8");

function matchesSimpleSelector(el, selector) {
  if (!el || el.nodeType !== 1) return false;
  const sel = String(selector || "").trim();
  if (!sel) return false;

  // Support comma-separated selector lists
  if (sel.includes(",")) {
    return sel.split(",").some((part) => matchesSimpleSelector(el, part.trim()));
  }

  // Handle single-level descendant selectors like "details .foo" sparingly
  const attrParts = [];
  const stripped = sel.replace(/\[([^\]]+)\]/g, (_m, inner) => {
    attrParts.push(inner.trim());
    return "";
  });

  const tagMatch = stripped.match(/^[a-zA-Z][a-zA-Z0-9-]*/);
  if (tagMatch && el.tagName.toLowerCase() !== tagMatch[0].toLowerCase()) {
    return false;
  }

  const idMatch = stripped.match(/#([a-zA-Z0-9_-]+)/);
  if (idMatch && el.id !== idMatch[1]) {
    return false;
  }

  const classRe = /\.([a-zA-Z0-9_-]+)/g;
  let cm;
  while ((cm = classRe.exec(stripped)) !== null) {
    if (!el.classList.contains(cm[1])) return false;
  }

  for (const attrExpr of attrParts) {
    const eqIdx = attrExpr.indexOf("=");
    if (eqIdx === -1) {
      if (!el.hasAttribute(attrExpr)) return false;
    } else {
      const name = attrExpr.slice(0, eqIdx).trim();
      const rawVal = attrExpr.slice(eqIdx + 1).trim();
      const expected = rawVal.replace(/^["']|["']$/g, "");
      if (String(el.getAttribute(name) ?? "") !== expected) return false;
    }
  }
  return true;
}

class MockClassList {
  constructor(el) {
    this._el = el;
  }
  _tokens() {
    return String(this._el._className || "")
      .split(/\s+/)
      .filter(Boolean);
  }
  _save(tokens) {
    this._el._className = Array.from(new Set(tokens)).join(" ");
  }
  add(...names) {
    const set = new Set(this._tokens());
    for (const n of names) {
      if (n) set.add(String(n));
    }
    this._save(set);
  }
  remove(...names) {
    const drop = new Set(names.map(String));
    this._save(this._tokens().filter((t) => !drop.has(t)));
  }
  contains(name) {
    return this._tokens().includes(String(name));
  }
  toggle(name, force) {
    const key = String(name);
    const has = this.contains(key);
    const next = force === undefined ? !has : Boolean(force);
    if (next) this.add(key);
    else this.remove(key);
    return next;
  }
}

class MockStyle {
  constructor() {
    this._props = new Map();
  }
  setProperty(k, v) {
    this._props.set(String(k), String(v));
  }
  removeProperty(k) {
    this._props.delete(String(k));
  }
  getPropertyValue(k) {
    return this._props.get(String(k)) || "";
  }
}

class MockElement {
  constructor(tagName = "div", id = "") {
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this._id = String(id || "");
    this._className = "";
    this.classList = new MockClassList(this);
    this.style = new MockStyle();
    this._attrs = new Map();
    this._listeners = new Map();
    this._children = [];
    this.parentElement = null;
    this.ownerDocument = null;
    this.textContent = "";
    this._innerHTML = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.open = false;
    this.title = "";
    this.href = "";
    this.placeholder = "";
    this.scrollTop = 0;
    this.scrollHeight = 100;
    this.offsetWidth = 300;
    this.offsetHeight = 100;
    this.isConnected = true;
    this.options = [];
    this._rect = { left: 20, top: 20, right: 340, bottom: 44, width: 320, height: 24 };
    if (this._id) this._attrs.set("id", this._id);
  }
  get id() {
    return this._id;
  }
  set id(val) {
    this._id = String(val || "");
    if (this._id) this._attrs.set("id", this._id);
    else this._attrs.delete("id");
    if (this.ownerDocument && this._id) {
      this.ownerDocument._register(this);
    }
  }
  get className() {
    return this._className;
  }
  set className(val) {
    this._className = String(val || "");
    this._attrs.set("class", this._className);
  }
  get innerHTML() {
    return this._innerHTML;
  }
  set innerHTML(val) {
    this._innerHTML = String(val ?? "");
    if (this._innerHTML === "") {
      this._children = [];
    }
  }
  get children() {
    return this._children.slice();
  }
  get firstElementChild() {
    return this._children[0] || null;
  }
  getAttribute(name) {
    const key = String(name);
    if (key === "id") return this._id || null;
    if (key === "class") return this._className || null;
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }
  hasAttribute(name) {
    const key = String(name);
    if (key === "id") return Boolean(this._id);
    if (key === "class") return Boolean(this._className);
    return this._attrs.has(key);
  }
  setAttribute(name, val) {
    const key = String(name);
    const s = String(val);
    this._attrs.set(key, s);
    if (key === "id") this.id = s;
    else if (key === "class") this._className = s;
    else if (key === "value") this.value = s;
    else if (key === "open") this.open = true;
  }
  removeAttribute(name) {
    const key = String(name);
    this._attrs.delete(key);
    if (key === "open") this.open = false;
  }
  appendChild(child) {
    if (!child) return child;
    if (child.parentElement) child.parentElement.removeChild(child);
    child.parentElement = this;
    child.ownerDocument = this.ownerDocument;
    child.isConnected = this.isConnected;
    this._children.push(child);
    if (this.tagName === "SELECT" && child.tagName === "OPTION") {
      this.options.push(child);
    }
    if (this.ownerDocument) {
      this.ownerDocument._registerTree(child);
    }
    return child;
  }
  removeChild(child) {
    const idx = this._children.indexOf(child);
    if (idx !== -1) this._children.splice(idx, 1);
    if (this.tagName === "SELECT") {
      const oi = this.options.indexOf(child);
      if (oi !== -1) this.options.splice(oi, 1);
    }
    child.parentElement = null;
    return child;
  }
  remove() {
    if (this.parentElement) this.parentElement.removeChild(this);
    this.isConnected = false;
  }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
  }
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSimpleSelector(cur, selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selector) {
    const results = [];
    const visit = (node) => {
      for (const ch of node._children) {
        if (matchesSimpleSelector(ch, selector)) results.push(ch);
        visit(ch);
      }
    };
    visit(this);
    return results;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
  addEventListener(type, fn) {
    const k = String(type);
    if (!this._listeners.has(k)) this._listeners.set(k, []);
    this._listeners.get(k).push(fn);
  }
  removeEventListener(type, fn) {
    const k = String(type);
    const arr = this._listeners.get(k);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx !== -1) arr.splice(idx, 1);
  }
  dispatchEvent(ev) {
    const event = {
      type: ev.type,
      target: ev.target || this,
      relatedTarget: ev.relatedTarget || null,
      key: ev.key || "",
      bubbles: ev.bubbles !== false,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
    };
    let cur = this;
    while (cur) {
      const fns = cur._listeners.get(event.type) || [];
      for (const fn of fns.slice()) fn(event);
      if (!event.bubbles) break;
      cur = cur.parentElement || (cur === this.ownerDocument?.body ? this.ownerDocument : null);
    }
    return event;
  }
  getBoundingClientRect() {
    return { ...this._rect };
  }
  focus() {}
  blur() {}
  select() {}
  scrollIntoView() {}
}

class MockStorage {
  constructor() {
    this._map = new Map();
  }
  getItem(k) {
    const key = String(k);
    return this._map.has(key) ? this._map.get(key) : null;
  }
  setItem(k, v) {
    this._map.set(String(k), String(v));
  }
  removeItem(k) {
    this._map.delete(String(k));
  }
}

class MockClock {
  constructor() {
    this.now = 1000000;
    this._nextId = 1;
    this._timers = new Map();
  }
  setTimeout(fn, delay = 0) {
    const id = this._nextId++;
    this._timers.set(id, { id, fn, at: this.now + Math.max(0, Number(delay) || 0) });
    return id;
  }
  clearTimeout(id) {
    this._timers.delete(id);
  }
  async advance(ms) {
    const target = this.now + Math.max(0, Number(ms) || 0);
    while (true) {
      let next = null;
      for (const t of this._timers.values()) {
        if (t.at <= target && (!next || t.at < next.at || (t.at === next.at && t.id < next.id))) {
          next = t;
        }
      }
      if (!next) break;
      this._timers.delete(next.id);
      this.now = next.at;
      next.fn();
      await flushMicrotasks();
    }
    this.now = target;
  }
  get pendingCount() {
    return this._timers.size;
  }
}

async function flushMicrotasks(turns = 6) {
  for (let i = 0; i < turns; i++) {
    await Promise.resolve();
  }
}

function makeSandbox({ harnessMode = true, hash = "", fetchImpl = null, prefillElements = [], authToken = "", extraTestExports = [] } = {}) {
  const clock = new MockClock();
  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  const documentElement = new MockElement("html");
  documentElement.setAttribute("data-theme", "dark");
  const body = new MockElement("body");

  const document = {
    documentElement,
    body,
    hidden: false,
    _register(el) {
      if (el.id) byId.set(el.id, el);
    },
    _registerTree(el) {
      if (el.id) byId.set(el.id, el);
      for (const ch of el._children) this._registerTree(ch);
    },
    createElement(tag) {
      const el = new MockElement(tag);
      el.ownerDocument = document;
      return el;
    },
    ensureElement(id, tag = "div") {
      if (byId.has(id)) return byId.get(id);
      const el = new MockElement(tag, id);
      body.appendChild(el);
      byId.set(id, el);
      return el;
    },
    getElementById(id) {
      return byId.get(String(id)) || null;
    },
    querySelectorAll(selector) {
      return body.querySelectorAll(selector);
    },
    querySelector(selector) {
      return body.querySelector(selector);
    },
    addEventListener(type, fn) {
      const k = String(type);
      if (!docListeners.has(k)) docListeners.set(k, []);
      docListeners.get(k).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = docListeners.get(String(type));
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx !== -1) arr.splice(idx, 1);
    },
    dispatchEvent(ev) {
      const event = {
        type: ev.type,
        target: ev.target || body,
        relatedTarget: ev.relatedTarget || null,
        key: ev.key || "",
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {},
      };
      const fns = docListeners.get(event.type) || [];
      for (const fn of fns.slice()) fn(event);
      return event;
    },
    execCommand() {
      return false;
    },
  };

  documentElement.ownerDocument = document;
  body.ownerDocument = document;
  documentElement.appendChild(body);

  // Common elements used across UI tests
  const commonIds = [
    ["toast-stack", "div"],
    ["disconnect-banner", "div"],
    ["disconnect-banner-title", "strong"],
    ["disconnect-banner-text", "span"],
    ["btn-reconnect-retry", "button"],
    ["sync-indicator", "span"],
    ["btn-theme-toggle", "button"],
    ["ui-opacity-slider", "input"],
    ["ui-opacity-val", "span"],
    ["ov-uninit-hero", "div"],
    ["ov-live-content", "div"],
    ["ov-rail-overseers", "aside"],
    ["ov-rail-solvers", "aside"],
    ["overview-paused-banner", "div"],
    ["paused-banner-title", "strong"],
    ["paused-banner-detail", "span"],
    ["btn-banner-clear-project-pause", "button"],
    ["ov-rt-sub", "span"],
    ["ov-pending-points", "span"],
    ["ov-pending-points-sub", "span"],
    ["ov-tile-pending-pts", "div"],
    ["ov-solves-total", "span"],
    ["ov-local-proofs-sub", "span"],
    ["ov-solves-1h", "span"],
    ["ov-pts-1h", "span"],
    ["ov-solves-4h", "span"],
    ["ov-solves-24h", "span"],
    ["ov-local-active", "span"],
    ["ov-local-queue-sub", "span"],
    ["ov-ext-handle-link", "a"],
    ["ov-ext-sync-meta", "span"],
    ["ov-earned-points", "span"],
    ["ov-earned-points-sub", "span"],
    ["ov-credited-proofs", "span"],
    ["ov-credited-proofs-sub", "span"],
    ["ov-ext-waiting", "span"],
    ["ov-ext-waiting-sub", "span"],
    ["ov-ext-leases", "span"],
    ["ov-ext-leases-sub", "span"],
    ["ov-workers-tbody", "tbody"],
    ["ov-hygiene-status", "span"],
    ["ov-fleet-flags", "div"],
    ["ov-feed-list", "div"],
    ["ov-results-list", "div"],
    ["ov-pools-list", "div"],
    ["ov-daemon-list", "div"],
    ["ov-overseer-feeds-list", "div"],
    ["ov-solver-feeds-list", "div"],
    ["ov-overseer-feed-count", "span"],
    ["ov-solver-feed-count", "span"],
    ["ov-overseer-sort", "select"],
    ["ov-solver-sort", "select"],
    ["btn-overseer-feeds-toggle", "button"],
    ["btn-solver-feeds-toggle", "button"],
    ["btn-wiz-provision", "button"],
    ["btn-wiz-provision-cancel", "button"],
    ["wiz-prov-status", "span"],
    ["wiz-prov-progress", "div"],
    ["wiz-prov-stages", "ol"],
    ["wiz-prov-bar-fill", "div"],
    ["wiz-prov-pct", "span"],
    ["wiz-prov-stage-summary", "span"],
    ["wiz-prov-done-banner", "div"],
    ["wiz-prov-log-details", "details"],
    ["wiz-prov-log", "pre"],
    ["wiz-step4-mcp-summary", "div"],
    ["wiz-ssh-path", "input"],
    ["wiz-ssh-status-badge", "span"],
    ["wiz-ssh-pub", "pre"],
    ["wiz-ssh-pub-wrap", "div"],
    ["wiz-skip-clone", "input"],
    ["wiz-skip-cache", "input"],
    ["wiz-workers", "input"],
    ["wiz-submitters", "input"],
    ["wiz-handle", "input"],
    ["wiz-sub-mode", "select"],
    ["wiz-workspace", "input"],
    ["wiz-harness", "select"],
    ["wiz-model", "input"],
    ["wiz-tier", "select"],
    ["wiz-remote-nodes-list", "div"],
    ["wiz-remote-test-result", "div"],
    ["wiz-lease-cap-note", "div"],
    ["wiz-hw-summary", "span"],
    ["wiz-profile-cards", "div"],
    ["set-pools-list", "div"],
    ["set-backend-provider", "select"],
    ["settings-reload-banner", "div"],
    ["settings-unsaved-badge", "span"],
    ["blocked-external-banner", "div"],
    ["blocked-external-text", "span"],
    ["lts-help-popover", "div"],
    ["lts-help-title", "div"],
    ["lts-help-body", "div"],
  ];
  for (const [id, tag] of commonIds) {
    document.ensureElement(id, tag);
  }
  for (const [id, tag] of prefillElements) {
    document.ensureElement(id, tag);
  }

  const sessionStorage = new MockStorage();
  const localStorage = new MockStorage();
  const location = {
    pathname: "/",
    search: "",
    hash,
    port: "8787",
  };
  const history = {
    replaceState(_state, _title, url) {
      const s = String(url || "");
      const hashIdx = s.indexOf("#");
      const beforeHash = hashIdx === -1 ? s : s.slice(0, hashIdx);
      location.hash = hashIdx === -1 ? "" : s.slice(hashIdx);
      const qIdx = beforeHash.indexOf("?");
      location.pathname = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);
      location.search = qIdx === -1 ? "" : beforeHash.slice(qIdx);
    },
  };

  const fetchCalls = [];
  const defaultFetch = async (url, opts = {}) => {
    fetchCalls.push({ url: String(url), opts });
    if (typeof fetchImpl === "function") {
      return fetchImpl(String(url), opts);
    }
    return jsonResponse(200, { ok: true });
  };

  const window = {
    location,
    history,
    sessionStorage,
    localStorage,
    innerWidth: 1440,
    innerHeight: 900,
    getComputedStyle() {
      return { overflowY: "visible", overflowX: "visible", maxHeight: "none" };
    },
    addEventListener(type, fn) {
      const k = String(type);
      if (!winListeners.has(k)) winListeners.set(k, []);
      winListeners.get(k).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = winListeners.get(String(type));
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx !== -1) arr.splice(idx, 1);
    },
    dispatchEvent(ev) {
      const fns = winListeners.get(String(ev.type)) || [];
      for (const fn of fns.slice()) fn(ev);
    },
  };

  const contextObj = {
    window,
    document,
    navigator: {},
    Element: MockElement,
    HTMLElement: MockElement,
    location,
    history,
    fetch: defaultFetch,
    setTimeout: (fn, ms) => clock.setTimeout(fn, ms),
    clearTimeout: (id) => clock.clearTimeout(id),
    console,
    URL,
    URLSearchParams,
    Date,
    Math,
    JSON,
    Map,
    Set,
    Array,
    Object,
    RegExp,
    Number,
    String,
    Boolean,
    Error,
    Promise,
  };
  if (harnessMode) {
    contextObj.__LTS_NODE_TEST_HARNESS__ = true;
  }
  contextObj.globalThis = contextObj;

  const ctx = vm.createContext(contextObj);
  let srcToRun = authToken
    ? APP_JS_SOURCE.replace('let authToken = "";', () => `let authToken = ${JSON.stringify(String(authToken))};`)
    : APP_JS_SOURCE;
  if (extraTestExports.length > 0) {
    const marker = "globalThis.__LTS_TEST_EXPORTS__ = {";
    const startIdx = srcToRun.indexOf(marker);
    const endIdx = startIdx >= 0 ? srcToRun.indexOf("};", startIdx) : -1;
    const block = startIdx >= 0 && endIdx > startIdx ? srcToRun.slice(startIdx, endIdx) : srcToRun.slice(startIdx);
    const missing = extraTestExports.filter((name) => !new RegExp(`\\b${name}\\b`).test(block));
    if (missing.length > 0) {
      srcToRun = srcToRun.replace(marker, `${marker}\n      ${missing.join(",\n      ")},`);
    }
  }
  vm.runInContext(srcToRun, ctx, { filename: APP_JS_PATH });

  return {
    ctx,
    exports: contextObj.__LTS_TEST_EXPORTS__ || null,
    document,
    window,
    location,
    sessionStorage,
    localStorage,
    clock,
    fetchCalls,
    docListeners,
    toastTexts() {
      return document.getElementById("toast-stack").children.map((c) => c.textContent);
    },
  };
}

function jsonResponse(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() {
      return body;
    },
  };
}

function addPoolRow(document, container, idx, fields) {
  const row = document.createElement("div");
  row.className = "pool-row-card";
  row.setAttribute("data-pool-row", String(idx));
  for (const [k, v] of Object.entries(fields)) {
    const inp = document.createElement("input");
    inp.setAttribute("data-pool-idx", String(idx));
    inp.setAttribute("data-pool-key", k);
    inp.value = v == null ? "" : String(v);
    row.appendChild(inp);
  }
  container.appendChild(row);
}

test("applyRailGeometry clamps dimensions and preserves null auto-width on height-only drag", () => {
  const sb = makeSandbox();
  const leftRail = sb.document.getElementById("ov-rail-overseers");
  const leftShell = sb.document.createElement("div");
  leftShell.className = "rail-shell";
  leftRail.appendChild(leftShell);
  leftRail._rect = { left: 0, top: 80, right: 500, bottom: 800, width: 500, height: 720 };

  // Height-only drag while width is auto (null) must keep width null and gap 0
  const autoRes = sb.exports.applyRailGeometry("left", { height: 420, persist: true, skipServer: true });
  assert.equal(autoRes.width, null);
  assert.equal(autoRes.gap, 0);
  assert.equal(autoRes.height, 420);
  assert.equal(sb.exports.state.railLeftW, null);
  assert.equal(sb.exports.state.railLeftH, 420);
  assert.equal(leftShell.classList.contains("has-custom-height"), true);

  // Out-of-range width/gap/height are clamped to container bounds; below-min height resets to auto (null)
  const clamped = sb.exports.applyRailGeometry("left", { width: 900, gap: 250, height: 90, persist: true, skipServer: true });
  assert.equal(clamped.width, 500);
  assert.equal(clamped.gap, 0);
  assert.equal(clamped.height, null);

  const shrunk = sb.exports.applyRailGeometry("left", { width: 100, gap: 400, height: 9999, persist: true, skipServer: true });
  assert.equal(shrunk.width, null);
  assert.equal(shrunk.gap, 0);
  assert.equal(shrunk.height, 808);
});

test("readSettingsFormPayload validates pool names, 64-worker cap, 40+24 acceptance, and canonical bounds", () => {
  const sb = makeSandbox();
  const poolsBox = sb.document.getElementById("set-pools-list");
  sb.exports.state.settings = {
    has_config: true,
    config_version: "abc123",
    config: {},
    validation_bounds: {
      pools: {
        workers: { min: 1, max: 64 },
      },
    },
  };

  // Create field error targets for inspection
  const errPools = sb.document.createElement("span");
  errPools.className = "field-error";
  errPools.setAttribute("data-err", "pools");
  sb.document.body.appendChild(errPools);
  const errName0 = sb.document.createElement("span");
  errName0.className = "field-error";
  errName0.setAttribute("data-err", "pools.0.name");
  sb.document.body.appendChild(errName0);
  const errWorkers0 = sb.document.createElement("span");
  errWorkers0.className = "field-error";
  errWorkers0.setAttribute("data-err", "pools.0.workers");
  sb.document.body.appendChild(errWorkers0);
  const errWorkers1 = sb.document.createElement("span");
  errWorkers1.className = "field-error";
  errWorkers1.setAttribute("data-err", "pools.1.workers");
  sb.document.body.appendChild(errWorkers1);

  // Invalid pool name rejected
  addPoolRow(sb.document, poolsBox, 0, {
    name: "Invalid Name!",
    harness: "codex",
    workers: 2,
    tier: "any",
  });
  sb.exports.state.settingsPools = [{ name: "Invalid Name!" }];
  assert.equal(sb.exports.readSettingsFormPayload(), null);
  assert.match(errName0.textContent, /Pool name must match/);

  // 40 + 25 = 65 > 64 rejected
  poolsBox.innerHTML = "";
  addPoolRow(sb.document, poolsBox, 0, {
    name: "alpha",
    harness: "codex",
    workers: 40,
    tier: "any",
  });
  addPoolRow(sb.document, poolsBox, 1, {
    name: "beta",
    harness: "claude-code",
    workers: 25,
    tier: "any",
  });
  sb.exports.state.settingsPools = [{ name: "alpha" }, { name: "beta" }];
  assert.equal(sb.exports.readSettingsFormPayload(), null);
  assert.match(errPools.textContent, /exceed 64/);

  // 40 + 24 = 64 accepted
  poolsBox.querySelectorAll("[data-pool-idx]").forEach((el) => {
    if (el.getAttribute("data-pool-idx") === "1" && el.getAttribute("data-pool-key") === "workers") {
      el.value = "24";
    }
  });
  const okPayload = sb.exports.readSettingsFormPayload();
  assert.ok(okPayload);
  assert.equal(okPayload.pools[0].workers + okPayload.pools[1].workers, 64);

  // Canonical validation_bounds overrides respected (pool 0's 40 exceeds new max 32)
  sb.exports.state.settings.validation_bounds.pools.workers = { min: 1, max: 32 };
  assert.equal(sb.exports.readSettingsFormPayload(), null);
  assert.match(errWorkers0.textContent, /between 1 and 32/);
});

test("normalizePoolForEditor fills missing and invalid pool fields cleanly", () => {
  const sb = makeSandbox();
  const empty = sb.exports.normalizePoolForEditor(null, 1);
  assert.equal(empty.name, "pool-2");
  assert.equal(empty.effort, "default");
  assert.ok(empty.workers >= 1);

  const normalized = sb.exports.normalizePoolForEditor(
    {
      name: "mixed",
      harness: "codex",
      effort: " HIGH ",
      workers: ["w1", "w2", "w3"],
      worker_names: ["w1", "w2", "w3"],
    },
    0
  );
  assert.equal(normalized.effort, "high");
  assert.equal(normalized.workers, 3);
  assert.deepEqual(Array.from(normalized.worker_names), ["w1", "w2", "w3"]);
  assert.equal("max_attempt_minutes" in normalized, false);
  assert.equal("daily_budget_usd" in normalized, false);
});

test("saveWizardStep1Backend keeps running pools untouched on failed save and restarts only previously running ones on success", async () => {
  // Failure path: /api/settings returns ok:false -> zero stop calls
  const sbFail = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url) => {
      if (url === "/api/settings") {
        return jsonResponse(400, { ok: false, errors: { backend: "Invalid backend" } });
      }
      return jsonResponse(200, { ok: true });
    },
  });
  sbFail.exports.state.wizardCompileMode = "local";
  sbFail.exports.state.overview = {
    has_config: true,
    config_version: "v1",
    audit: { daemons: { running_count: 1, daemons: [{ name: "submitter-1", running: true }] } },
    pools: [
      { name: "running-pool", harness: "codex", running_count: 2 },
      { name: "stopped-pool", harness: "claude-code", running_count: 0 },
    ],
    overseers_runtime: {
      overseers: [
        { harness: "codex", mode: "cli_dispatch", running: true, binary_available: true },
        { harness: "claude-code", mode: "cli_dispatch", running: false, binary_available: true },
      ],
    },
  };
  await sbFail.exports.saveWizardStep1Backend();
  const failUrls = sbFail.fetchCalls.map((c) => c.url);
  assert.ok(failUrls.includes("/api/settings"));
  assert.equal(failUrls.includes("/api/pools/stop"), false);
  assert.equal(failUrls.includes("/api/overseers/stop"), false);

  // Success path: restarts only running-pool and codex overseer
  const calls = [];
  const sbOk = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: opts.body ? JSON.parse(opts.body) : null });
      if (url === "/api/settings") {
        return jsonResponse(200, {
          ok: true,
          config_version: "v2",
          config: { backend: { provider: "local", fallback_local: true, nodes: [] } },
          paused: false,
          project_paused: false,
          blocked_external: false,
          reload_impact: { needs_daemon_restart: false, needs_worktree_provision: false },
          removed_running_overseers: [],
        });
      }
      return jsonResponse(200, { ok: true, overseers: [] });
    },
  });
  sbOk.exports.state.wizardCompileMode = "local";
  sbOk.exports.state.overview = {
    has_config: true,
    config_version: "v1",
    audit: { daemons: { running_count: 1, daemons: [{ name: "submitter-1", running: true }] } },
    pools: [
      { name: "running-pool", harness: "codex", running_count: 2 },
      { name: "stopped-pool", harness: "claude-code", running_count: 0 },
    ],
    overseers_runtime: {
      overseers: [
        { harness: "codex", mode: "cli_dispatch", running: true, binary_available: true },
        { harness: "claude-code", mode: "cli_dispatch", running: false, binary_available: true },
      ],
    },
  };
  await sbOk.exports.saveWizardStep1Backend();
  assert.deepEqual(
    calls.filter((c) => c.url === "/api/pools/start").map((c) => c.body.pool),
    ["running-pool"]
  );
  assert.deepEqual(
    calls.filter((c) => c.url === "/api/overseers/start").map((c) => c.body.harness),
    ["codex"]
  );
});

test("stopEntireFleet surfaces overseer stop failure and ensureFleetUnpausedForStart passes project_wide false", async () => {
  const sb = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url, opts) => {
      if (url === "/api/pools/stop") return jsonResponse(200, { ok: true, stopped_count: 1 });
      if (url === "/api/overseers/stop") {
        return jsonResponse(500, {
          ok: false,
          overseers: [{ harness: "codex", ok: false, error: "pid protected" }],
        });
      }
      if (url === "/api/daemons/down") return jsonResponse(200, { ok: true, results: [] });
      if (url === "/api/fleet/resume") {
        const body = JSON.parse(opts.body);
        assert.equal(body.project_wide, false);
        return jsonResponse(200, { ok: true, project_paused_remaining: false });
      }
      return jsonResponse(200, { ok: true });
    },
  });
  sb.exports.state.overview = {
    paused: "PAUSED.flag",
    paused_flag: "PAUSED.flag",
    audit: { daemons: { running_count: 1, daemons: [] }, halt: { paused: true } },
  };

  const stopRes = await sb.exports.stopEntireFleet();
  assert.equal(stopRes.ok, false);
  assert.ok(stopRes.errors.some((e) => e.includes("codex") && e.includes("pid protected")));
  assert.ok(sb.toastTexts().some((t) => t.includes("pid protected")));

  const unpauseRes = await sb.exports.ensureFleetUnpausedForStart();
  assert.equal(unpauseRes.ok, true);
  assert.equal(unpauseRes.unpaused, true);
  const resumeCall = sb.fetchCalls.find((c) => c.url === "/api/fleet/resume");
  assert.ok(resumeCall);
  assert.equal(JSON.parse(resumeCall.opts.body).project_wide, false);
});

test("consumeBootstrapHash preserves hash on 503 failure and strips it after successful exchange", async () => {
  // Direct helper preserves #bootstrap=
  const sbDirect = makeSandbox({ hash: "#bootstrap=nonce%2Dabc&tab=overview" });
  const nonce = sbDirect.exports.consumeBootstrapHash();
  assert.equal(nonce, "nonce-abc");
  assert.equal(sbDirect.location.hash, "#bootstrap=nonce%2Dabc&tab=overview");

  // Full bootstrap: 503 transient failure keeps #bootstrap=
  const sb503 = makeSandbox({
    harnessMode: false,
    hash: "#bootstrap=retry-token&keep=1",
    fetchImpl: async (url) => {
      if (url === "/api/auth/exchange") {
        return jsonResponse(503, { ok: false, error: "temporarily unavailable" });
      }
      return jsonResponse(200, { ok: true });
    },
  });
  const init503 = sb503.docListeners.get("DOMContentLoaded")[0];
  await init503();
  assert.ok(sb503.location.hash.includes("bootstrap=retry-token"));

  // Full bootstrap: 200 success strips #bootstrap= while preserving unrelated fragment params
  const sb200 = makeSandbox({
    harnessMode: false,
    hash: "#bootstrap=good-token&keep=1",
    fetchImpl: async (url) => {
      if (url === "/api/auth/exchange") {
        return jsonResponse(200, { ok: true, token: "session-xyz" });
      }
      if (url === "/api/bootstrap") {
        return jsonResponse(200, { ok: true, initialized: true, workspace_root: "/tmp/ws" });
      }
      if (url.startsWith("/api/overview")) {
        return jsonResponse(200, { ok: true, initialized: true, has_config: true, audit: {}, pools: [] });
      }
      if (url.startsWith("/api/wizard/provision")) {
        return jsonResponse(200, { status: "idle" });
      }
      return jsonResponse(200, { ok: true });
    },
  });
  const init200 = sb200.docListeners.get("DOMContentLoaded")[0];
  await init200();
  await flushMicrotasks();
  assert.equal(sb200.location.hash.includes("bootstrap="), false);
  assert.equal(sb200.location.hash, "#keep=1");
  assert.equal(sb200.sessionStorage.getItem("lts_api_token"), "session-xyz");
});

test("pollProvisionJob clears provJobId on idle/retry exhaustion and renders MCP snippet & clears ghVerify on done", async () => {
  // idle clears provJobId
  const sbIdle = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async () => jsonResponse(200, { status: "idle", total_lines: 0, logs: [] }),
  });
  sbIdle.exports.state.provJobId = "job-1";
  sbIdle.exports.pollProvisionJob(1);
  await sbIdle.clock.advance(5);
  assert.equal(sbIdle.exports.state.provJobId, "");
  assert.equal(sbIdle.document.getElementById("wiz-prov-status").textContent, "Server Reset");

  // retry exhaustion clears provJobId
  let errCount = 0;
  const sbErr = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async () => {
      errCount += 1;
      throw new Error("boom");
    },
  });
  sbErr.exports.state.provJobId = "job-2";
  sbErr.exports.pollProvisionJob(1);
  await sbErr.clock.advance(60000);
  assert.equal(errCount, 6);
  assert.equal(sbErr.exports.state.provJobId, "");
  assert.equal(sbErr.document.getElementById("wiz-prov-status").textContent, "Poll Error");

  // done renders mcp_registrations snippet and clears wizardGhVerify when SSH key was created
  const sbDone = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url) => {
      if (url.startsWith("/api/wizard/provision")) {
        return jsonResponse(200, {
          id: "job-3",
          status: "done",
          total_lines: 1,
          logs: ["done"],
          result: {
            ssh_key: { path: "/tmp/u/.ssh/id_ed25519", public_key: "ssh-ed25519 AAAATEST" },
            mcp_registrations: [
              {
                harness: "generic-mcp",
                ok: true,
                written: false,
                manual_required: true,
                snippet: { mcpServers: { lts: { command: "lts-fleet" } } },
                message: "Paste manually",
              },
            ],
          },
        });
      }
      return jsonResponse(200, { ok: true, audit: {}, pools: [] });
    },
  });
  sbDone.exports.state.provJobId = "job-3";
  sbDone.exports.state.wizardGhVerify = { handle: "olduser", on_github: false };
  sbDone.exports.pollProvisionJob(1);
  await sbDone.clock.advance(5);
  assert.equal(sbDone.exports.state.wizardGhVerify, null);
  const sumEl = sbDone.document.getElementById("wiz-step4-mcp-summary");
  assert.equal(sumEl.classList.contains("hidden"), false);
  assert.match(sumEl.innerHTML, /Manual setup needed/);
  assert.match(sumEl.innerHTML, /mcpServers/);
});

test("renderOverview renders stale hygiene, fallback est, graduated count placement, sync unavailable, blocked/paused, FAIL on rc=0, and bare hidden", () => {
  const sb = makeSandbox();
  sb.exports.renderOverview({
    initialized: true,
    has_config: true,
    project_paused: false,
    paused: false,
    hygiene: { status: "stale", snapshot_age_sec: 300 },
    realtime_metrics: {
      pending_points_total: 12,
      pending_points_direct: 8,
      pending_points_step_held: 4,
      pending_points_has_fallback_estimates: true,
      pending_points_has_catalog_estimates: false,
      local_verified_total: 5,
      pending_proofs_queued: 1,
      pending_proofs_uploading: 1,
      pending_proofs_sent: 1,
      graduated_proofs_total: 2,
      active_solvers_count: 2,
      configured_workers_count: 4,
      active_claims_count: 2,
      local_queue_count: 3,
      solves_per_hour: { "1h": 1, "4h": 0.5, "24h": 0.25 },
      pts_per_hour: { "1h": 12 },
    },
    external_profile: {
      status: "stale",
      handle: "tester",
      earned_points: null,
      age_sec: null,
    },
    audit: {
      host: { ram_used_gb: 8, ram_total_gb: 32, ram_avail_gb: 24, ram_used_pct: 25, cpus: 8 },
      daemons: { running_count: 0, daemons: [] },
      fleet_flags: ["NO_AUTO_FLAGS"],
      workers: [
        { worker: "a", harness: "antigravity", state: "BLOCKED_EXTERNAL", active_claims: [], flags: [] },
        { worker: "b", harness: "antigravity", state: "PAUSED", active_claims: [], flags: [] },
      ],
    },
    pools: [],
    feed: [],
    recent_results: [
      { event: "submit_fail_no_transfer", rc: 0, problem: "prob_xyz", ts: "2026-12-29T10:00:00Z" },
      { event: "send", submitter: "submitter-2", files: 3, rc: 1, defer_reason: "site_pending_cap", ts: "2026-12-29T10:01:00Z" },
      { event: "send", submitter: "submitter-3", files: 1, rc: 1, output: "network error", ts: "2026-12-29T10:02:00Z" },
    ],
  });

  assert.equal(sb.document.getElementById("ov-hygiene-status").textContent, "Health Monitor: Stale");
  assert.equal(sb.document.getElementById("ov-rt-sub").textContent, "Closed-only pipeline");
  assert.equal(sb.document.getElementById("ov-solves-total").textContent, "5");
  assert.equal(sb.document.getElementById("ov-local-proofs-sub").textContent, "0 direct roots · 5 closed steps");
  assert.equal(sb.document.getElementById("ov-credited-proofs-sub").textContent.includes("credited"), false);
  assert.equal(sb.document.getElementById("ov-ext-sync-meta").textContent, "Sync unavailable");
  assert.equal(sb.document.getElementById("ov-ext-sync-meta").textContent.includes("(stale)"), false);
  const tbodyHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(tbodyHtml, />Blocked</);
  assert.match(tbodyHtml, />Paused</);
  const resultsHtml = sb.document.getElementById("ov-results-list").innerHTML;
  assert.match(resultsHtml, /badge-err">FAIL</);
  assert.match(resultsHtml, /badge-warn">WAIT</);
  assert.match(resultsHtml, /Site 100 MB pending cap \(paused\)/);
  assert.match(resultsHtml, /Batch upload \(submitter-3\) 1 file\(s\) · Failed \(code 1\)/);
  assert.equal(sb.document.getElementById("btn-banner-clear-project-pause").hidden, true);

  // Project-paused flips bare hidden to false; closed/direct/legacy breakdown renders cleanly
  sb.exports.renderOverview({
    initialized: true,
    has_config: true,
    project_paused: true,
    paused: "PROJECT_PAUSED.flag",
    realtime_metrics: {
      closing_total: 12,
      direct_roots_total: 3,
      closed_steps_total: 9,
      unclosed_partial_total: 40,
      rescue_summary: { open: 10, cap: 150, hydrated_6h: 4, closed_6h: 1 },
    },
    audit: { halt: { paused: true, project_paused: true }, workers: [], daemons: { daemons: [] } },
    pools: [],
  });
  assert.equal(sb.document.getElementById("btn-banner-clear-project-pause").hidden, false);
  assert.equal(sb.document.getElementById("ov-solves-total").textContent, "12");
  assert.equal(
    sb.document.getElementById("ov-local-proofs-sub").textContent,
    "3 direct roots · 9 closed steps · 40 legacy unclosed"
  );
  assert.match(sb.document.getElementById("ov-local-queue-sub").textContent, /10\/150 rescues \(1\/4 closed\)/);
});

test("initHelpPopovers switches immediately between tips and hides cleanly on leave", async () => {
  const sb = makeSandbox();
  const tip1 = sb.document.createElement("button");
  tip1.className = "help-tip";
  tip1.setAttribute("data-help-title", "Tip One");
  tip1.setAttribute("data-help", "Body one");
  const tip2 = sb.document.createElement("button");
  tip2.className = "help-tip";
  tip2.setAttribute("data-help-title", "Tip Two");
  tip2.setAttribute("data-help", "Body two");
  sb.document.body.appendChild(tip1);
  sb.document.body.appendChild(tip2);

  sb.exports.initHelpPopovers();
  const pop = sb.document.getElementById("lts-help-popover");

  sb.document.dispatchEvent({ type: "mouseover", target: tip1 });
  await sb.clock.advance(250);
  assert.equal(pop.classList.contains("hidden"), false);
  assert.equal(tip1.classList.contains("open"), true);
  assert.equal(sb.document.getElementById("lts-help-title").textContent, "Tip One");

  // Move directly to tip2 then leave before 250ms
  sb.document.dispatchEvent({ type: "mouseout", target: tip1, relatedTarget: tip2 });
  sb.document.dispatchEvent({ type: "mouseover", target: tip2 });
  assert.equal(tip1.classList.contains("open"), false);
  assert.equal(tip1.getAttribute("aria-expanded"), "false");
  assert.equal(tip2.classList.contains("open"), true);
  assert.equal(sb.document.getElementById("lts-help-title").textContent, "Tip Two");

  sb.document.dispatchEvent({ type: "mouseout", target: tip2, relatedTarget: sb.document.body });
  await sb.clock.advance(250);
  assert.equal(pop.classList.contains("hidden"), true);
  assert.equal(tip1.classList.contains("open"), false);
  assert.equal(tip2.classList.contains("open"), false);
});

test("saveUiPrefsToServer dirtied keys are not clobbered by older applyServerUiPrefs payloads", () => {
  const sb = makeSandbox();
  sb.exports.saveUiPrefsToServer({ theme: "light", ui_opacity: 75 });
  sb.exports.applyServerUiPrefs(
    { theme: "dark", ui_opacity: 20, overseer_feed_sort: "recent" },
    { respectLocalDirty: true }
  );
  // Dirtied keys were ignored; non-dirty key applied
  assert.equal(sb.localStorage.getItem("lts_theme"), null);
  assert.equal(sb.localStorage.getItem("lts_ui_opacity"), null);
  assert.equal(sb.exports.state.overseerFeedSort, "recent");

  // Older msgTs also cannot clobber dirty key
  sb.exports.applyServerUiPrefs({ theme: "dark" }, { msgTs: 1 });
  assert.equal(sb.localStorage.getItem("lts_theme"), null);
});

test("renderWizardDoctor reads saved submitter_count and sets skip_cache on remote-only configs", () => {
  const sb = makeSandbox();
  sb.exports.renderWizardDoctor({
    has_config: true,
    workspace_root: "/tmp/ws",
    submitter_count: 3,
    backend: { provider: "ssh", nodes: [{ id: "r1", transport: "ssh", host: "box" }] },
    pools: [{ name: "default", harness: "codex", workers: 2 }],
    host: { platform: "linux", logical_cpus: 8, total_ram_gb: 32, avail_ram_gb: 24 },
    checks: [],
    profiles: [],
  });
  assert.equal(sb.document.getElementById("wiz-submitters").value, "3");
  assert.equal(sb.document.getElementById("wiz-skip-cache").checked, true);

  // Local config leaves skip_cache unchecked
  const sbLocal = makeSandbox();
  sbLocal.exports.renderWizardDoctor({
    has_config: true,
    workspace_root: "/tmp/ws",
    submission: { submitters: 2 },
    backend: { provider: "local", nodes: [{ id: "local", transport: "local" }] },
    pools: [{ name: "default", harness: "codex", workers: 2 }],
    host: { platform: "linux", logical_cpus: 8, total_ram_gb: 32, avail_ram_gb: 24 },
    checks: [],
    profiles: [],
  });
  assert.equal(sbLocal.document.getElementById("wiz-submitters").value, "2");
  assert.equal(sbLocal.document.getElementById("wiz-skip-cache").checked, false);
});

test("resetWorkspaceUiState clears wizardStep, skip boxes, custom provider options, feed state, and MCP summary", () => {
  const sb = makeSandbox();
  sb.exports.state.wizardStep = 4;
  sb.document.getElementById("wiz-skip-clone").checked = true;
  sb.document.getElementById("wiz-skip-cache").checked = true;
  const provSel = sb.document.getElementById("set-backend-provider");
  const customOpt = sb.document.createElement("option");
  customOpt.value = "my.plugin:Backend";
  customOpt.setAttribute("data-custom-provider", "1");
  provSel.appendChild(customOpt);
  sb.exports.state.openFeedItems.add("solver:a");
  sb.exports.state.closedFeedGroups.add("codex");
  sb.exports.state.feedViewMode.set("solver:a", "tx");
  sb.exports.state.feedTranscripts.set("solver:a", { entries: [] });
  sb.exports.state.feedPinnedBottom.set("solver:a", false);
  sb.exports.state.openTxToolKeys.add("k1");
  const mcpSum = sb.document.getElementById("wiz-step4-mcp-summary");
  mcpSum.classList.remove("hidden");
  mcpSum.innerHTML = "<div>old summary</div>";

  sb.exports.resetWorkspaceUiState();

  assert.equal(sb.exports.state.wizardStep, 1);
  assert.equal(sb.document.getElementById("wiz-skip-clone").checked, false);
  assert.equal(sb.document.getElementById("wiz-skip-cache").checked, false);
  assert.equal(provSel.querySelectorAll("option[data-custom-provider]").length, 0);
  assert.equal(sb.exports.state.openFeedItems.size, 0);
  assert.equal(sb.exports.state.closedFeedGroups.size, 0);
  assert.equal(sb.exports.state.feedViewMode.size, 0);
  assert.equal(sb.exports.state.feedTranscripts.size, 0);
  assert.equal(sb.exports.state.feedPinnedBottom.size, 0);
  assert.equal(sb.exports.state.openTxToolKeys.size, 0);
  assert.equal(mcpSum.classList.contains("hidden"), true);
  assert.equal(mcpSum.innerHTML, "");
});

test("getCliOverseerCounts keeps stray running overseer counted when binary_available is false", () => {
  const sb = makeSandbox();
  const counts = sb.exports.getCliOverseerCounts({
    overseers_runtime: {
      overseers: [
        { harness: "codex", mode: "cli_dispatch", running: true, stray: true, binary_available: false },
        { harness: "claude-code", mode: "cli_dispatch", running: false, stray: true, binary_available: false },
      ],
    },
  });
  assert.deepEqual({ ...counts }, { expected: 1, running: 1 });
});

test("formatFeedEvent avoids colliding Armada label and raw rc= strings", () => {
  const sb = makeSandbox();
  const adv = sb.exports.formatFeedEvent({
    kind: "bus_advisory",
    topic: "WIN",
    summary: "reuse simp lemma",
  });
  assert.equal(adv.includes("Armada"), false);
  assert.match(adv, /Cross-harness advisory/);

  for (const ev of [
    { kind: "nudge_hook_fail", target_worker: "a", rc: 2, reason: "hook error" },
    { kind: "submit_fail", problem: "p1", rc: 1 },
    { kind: "compile_lint_fail", file: "Foo.lean", rc: 3 },
  ]) {
    const out = sb.exports.formatFeedEvent(ev);
    assert.equal(out.includes("rc="), false, out);
    assert.match(out, /code \d+/);
  }
});

test("stale in-flight pollProvisionJob does not resurrect polling or overwrite cancelled state", async () => {
  let resolvePoll;
  const sb = makeSandbox({
    authToken: "tok-test",
    fetchImpl: (url) => {
      if (url.startsWith("/api/wizard/provision")) {
        return new Promise((res) => { resolvePoll = res; });
      }
      return Promise.resolve(jsonResponse(200, { ok: true }));
    },
  });
  sb.exports.state.provJobId = "job-stale-1";
  sb.exports.state.provPollSeq = 1;
  sb.exports.pollProvisionJob(1);
  await sb.clock.advance(5);
  assert.ok(resolvePoll, "expected in-flight poll GET");

  // Simulate Cancel: clear provJobId and bump provPollSeq before stale GET resolves
  sb.exports.state.provJobId = "";
  sb.exports.state.provPollSeq += 1;
  sb.document.getElementById("wiz-prov-status").textContent = "Cancelled";

  resolvePoll(jsonResponse(200, { id: "job-stale-1", status: "done", total_lines: 1, logs: ["late"] }));
  await flushMicrotasks();
  assert.equal(sb.document.getElementById("wiz-prov-status").textContent, "Cancelled");
  assert.equal(sb.exports.state.wizardProvisionDone, false);
});

test("saveWizardStep1Backend stops stray running overseers without restarting them", async () => {
  const calls = [];
  const sb = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: opts.body ? JSON.parse(opts.body) : null });
      if (url === "/api/settings") {
        return jsonResponse(200, {
          ok: true,
          config_version: "v2",
          config: { backend: { provider: "local", fallback_local: true, nodes: [] } },
          paused: false,
          project_paused: false,
          blocked_external: false,
          reload_impact: { needs_daemon_restart: false, needs_worktree_provision: false },
          removed_running_overseers: [],
        });
      }
      return jsonResponse(200, { ok: true, overseers: [] });
    },
  });
  sb.exports.state.wizardCompileMode = "local";
  sb.exports.state.overview = {
    has_config: true,
    config_version: "v1",
    audit: { daemons: { running_count: 0, daemons: [] } },
    pools: [],
    overseers_runtime: {
      overseers: [
        { harness: "codex", mode: "cli_dispatch", running: true, stray: false, binary_available: true },
        { harness: "all", mode: "cli_dispatch", running: true, stray: true, binary_available: true },
      ],
    },
  };
  await sb.exports.saveWizardStep1Backend();
  const stopped = calls.filter((c) => c.url === "/api/overseers/stop").map((c) => c.body.harness);
  const started = calls.filter((c) => c.url === "/api/overseers/start").map((c) => c.body.harness);
  assert.ok(stopped.includes("codex"));
  assert.ok(stopped.includes("all"));
  assert.deepEqual(started, ["codex"]);
});

test("failed non-unload ui_prefs POST retries once after backoff and stops on success", async () => {
  let attempts = 0;
  const sb = makeSandbox({
    authToken: "tok-test",
    fetchImpl: async (url) => {
      if (url === "/api/ui-prefs") {
        attempts += 1;
        if (attempts === 1) return jsonResponse(503, { ok: false, error: "busy" });
        return jsonResponse(200, { ok: true });
      }
      return jsonResponse(200, { ok: true });
    },
  });
  sb.exports.saveUiPrefsToServer({ ui_opacity: 40 });
  await sb.clock.advance(400);
  assert.equal(attempts, 1);
  await sb.clock.advance(5100);
  assert.equal(attempts, 2);
  await sb.clock.advance(15000);
  assert.equal(attempts, 2);
});

test("remote-only config hides topbar-speed and local-only settings fields while showing remote-only note", () => {
  const prefill = [
    ["topbar-speed", "div"],
    ["set-local-pace-field", "div"],
    ["set-local-res-slots-field", "div"],
    ["set-local-res-reserve-field", "div"],
    ["set-local-elan-field", "div"],
    ["set-remote-only-note", "div"],
    ["set-hyg-orphan-enabled", "input"],
  ];
  const sb = makeSandbox({ prefillElements: prefill, extraTestExports: ["populateSettingsForm"] });

  // Overview hides #topbar-speed on uses_local_compute === false, keeps visible on local
  sb.exports.renderOverview({
    initialized: true,
    has_config: true,
    uses_local_compute: false,
    audit: { workers: [], daemons: { running_count: 0, daemons: [] } },
    pools: [],
  });
  assert.equal(sb.document.getElementById("topbar-speed").classList.contains("hidden"), true);

  sb.exports.renderOverview({
    initialized: true,
    has_config: true,
    uses_local_compute: true,
    audit: { workers: [], daemons: { running_count: 0, daemons: [] } },
    pools: [],
  });
  assert.equal(sb.document.getElementById("topbar-speed").classList.contains("hidden"), false);

  // Settings hides local-only fields and shows remote-only note on remote-only config
  sb.exports.populateSettingsForm({
    uses_local_compute: false,
    config: {
      schema_version: 2,
      github_handle: "alice",
      pools: [{ name: "default", harness: "codex", workers: 1, worker_names: ["a"], tier: "any" }],
      backend: { provider: "ssh", fallback_local: false, nodes: [{ id: "r1", transport: "ssh", host: "box" }] },
      hygiene: { enabled: true, orphan_guard_enabled: true },
    },
  });
  for (const id of [
    "set-local-pace-field",
    "set-local-res-slots-field",
    "set-local-res-reserve-field",
    "set-local-elan-field",
  ]) {
    assert.equal(sb.document.getElementById(id).classList.contains("hidden"), true, `${id} should be hidden`);
  }
  assert.equal(sb.document.getElementById("set-remote-only-note").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("set-hyg-orphan-enabled").checked, true);
});

test("cooldown banner, remote-only resources card, old rerun suppression, and overseer notes wording", () => {
  const prefill = [
    ["ov-live-status-banner", "div"],
    ["ov-live-status-title", "strong"],
    ["ov-live-status-detail", "span"],
    ["btn-banner-clear-cooldown", "button"],
    ["ov-resources-subtitle", "p"],
    ["ov-local-ram-block", "div"],
    ["ov-local-cpu-strip", "div"],
    ["ov-workers-tbody", "tbody"],
    ["ov-overseer-flags", "div"],
    ["modal-inbox-list", "div"],
  ];
  const sb = makeSandbox({
    prefillElements: prefill,
    extraTestExports: [
      "formatCooldownSummary",
      "renderInboxMessages",
      "markInboxViewed",
      "getUnviewedInboxCount",
      "feedMetricBadge",
      "buildFeedDropdownHtml",
    ],
  });

  const info = sb.exports.formatCooldownSummary({
    remaining_sec: 1500,
    until_utc: "2026-12-30T01:17:36Z",
    reason: "quota",
  });
  assert.equal(info.short, "25m left");
  assert.equal(info.reason, "rate limit / quota");

  sb.exports.renderOverview({
    initialized: true,
    has_config: true,
    uses_local_compute: false,
    rescue_count: 5,
    audit: {
      backend: "custom-remote",
      daemons: { running_count: 3, daemons: [{ name: "refresher", running: true }] },
      workers: [
        {
          worker: "a",
          state: "QUOTA_COOLDOWN",
          pool: "default",
          harness: "codex",
          unread_inbox: 1,
          unread_inbox_ids: ["m1"],
          cooldown: { remaining_sec: 1500, until_utc: "2026-12-30T01:17:36Z", reason: "quota" },
          flags: ["RERUN_SERIES_BLOAT (old: 6 versioned scratch files in 48h without handoff)"],
          active_claims: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 0 },
        },
        {
          worker: "b",
          state: "ACTIVE",
          pool: "default",
          harness: "codex",
          unread_inbox: 0,
          unread_inbox_ids: [],
          flags: [
            "META_WORK_RATIO (100% meta/scratch, 0 prod .lean)",
            "RERUN_SERIES_BLOAT (foo: 5 versioned scratch files)",
            "CROSS_WINDOW_RETRY_BURN (7 failures)",
            "HIGH_COMPILE_RETRY_BURN (6 failed checks)",
            "ZERO_COMPILE_SHOPPING",
            "OVERSIZED_SCRATCH (big.lean)",
            "CLAIM_OVER_20M (mo-1: 25m)",
          ],
          active_claims: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 1 },
        },
        {
          worker: "c",
          state: "IDLE",
          pool: "default",
          harness: "codex",
          unread_inbox: 0,
          unread_inbox_ids: [],
          idle_min: 16,
          flags: [],
          active_claims: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 0 },
        },
      ],
    },
    pools: [
      {
        name: "default",
        harness: "codex",
        mode: "cli_dispatch",
        workers: [
          { worker: "a", mode: "cli_dispatch", running: false, stale: false },
          { worker: "b", mode: "cli_dispatch", running: true, stale: false },
          { worker: "c", mode: "cli_dispatch", running: false, stale: false },
        ],
      },
    ],
  });

  assert.equal(sb.document.getElementById("ov-live-status-banner").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("btn-banner-clear-cooldown").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-local-ram-block").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-local-cpu-strip").classList.contains("hidden"), true);
  const tbodyHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.ok(tbodyHtml.includes("25m left"));
  assert.ok(tbodyHtml.includes("Resume Now"));
  assert.ok(tbodyHtml.includes("1 note"));
  assert.ok(tbodyHtml.includes("Screening"));
  assert.ok(tbodyHtml.includes("Screening queue"));
  assert.ok(tbodyHtml.includes("Stopped"));

  // Unclaimed running worker with an active compile slot shows its file + (unclaimed), not "Screening queue"
  sb.exports.renderOverview({
    audit: {
      fleet_flags: [],
      daemons: [],
      workers: [
        {
          worker: "v",
          state: "COMPILING",
          pool: "claude-code",
          harness: "claude-code",
          active_claims: [],
          active_compile_slot: true,
          active_compile_file: "bench20.lean",
          active_compile_age_sec: 42,
          flags: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 0 },
        },
      ],
    },
    pools: [
      {
        name: "claude-code",
        harness: "claude-code",
        mode: "cli_dispatch",
        workers: [{ worker: "v", mode: "cli_dispatch", running: true, stale: false }],
      },
    ],
  });
  const unclHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.ok(unclHtml.includes("bench20.lean"));
  assert.ok(unclHtml.includes("(unclaimed)"));
  assert.ok(!unclHtml.includes("Screening queue"));
  const cRow = tbodyHtml.split("solver-c")[1] || "";
  assert.ok(!cRow.includes("Healthy"), "Stopped CLI solver-c must never show Healthy");
  assert.ok(tbodyHtml.includes("Healthy"));
  assert.ok(!tbodyHtml.includes("scratch work"));
  assert.ok(!tbodyHtml.includes("repeat drafts"));
  assert.ok(!tbodyHtml.includes("Repeating scratch"));
  assert.ok(!tbodyHtml.includes("retries, no proof"));
  assert.ok(!tbodyHtml.includes("failed checks"));
  assert.ok(!tbodyHtml.includes("Zero compile shopping"));
  assert.ok(!tbodyHtml.includes("Large scratch"));
  assert.ok(!tbodyHtml.includes("Claim over"));
  assert.ok(!tbodyHtml.includes("1 unread"));
  assert.ok(!sb.document.getElementById("ov-overseer-flags").innerHTML.includes("saved partial proofs"));

  // QUEUE_STALE surfaces a warning badge while Problem Refresher is live with no error, and refresh failure when failing
  sb.exports.renderOverview({
    audit: {
      fleet_flags: ["QUEUE_STALE"],
      refresher: { last_error: "" },
      daemons: {
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: [],
    },
    pools: [],
  });
  const staleFlagsHtml = sb.document.getElementById("ov-overseer-flags").innerHTML;
  assert.ok(staleFlagsHtml.includes("Problem list stale"));
  assert.ok(staleFlagsHtml.includes("badge-warn"));
  assert.ok(!staleFlagsHtml.includes("All checks healthy"));
  sb.exports.renderOverview({
    audit: {
      fleet_flags: ["QUEUE_STALE"],
      refresher: { last_error: "timeout" },
      daemons: {
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: [],
    },
    pools: [],
  });
  assert.ok(sb.document.getElementById("ov-overseer-flags").innerHTML.includes("Problem list refresh failed"));

  sb.exports.renderInboxMessages("a", [
    { id: "m1", severity: "warn", sender: "overseer", acked: false, message: "check proof", ts: "2026-12-30T00:00:00Z" },
    { id: "m2", severity: "info", sender: "overseer", acked: true, message: "done", ts: "2026-12-29T23:00:00Z" },
  ]);
  const inboxHtml = sb.document.getElementById("modal-inbox-list").innerHTML;
  assert.equal(inboxHtml.includes("Waiting for solver-a"), true);
  assert.ok(inboxHtml.includes("Read by solver-a"));
  assert.ok(!inboxHtml.includes("Mark Read"));
  assert.ok(!inboxHtml.includes("Mark All Read"));

  // Viewing marks m1 viewed (0 unviewed), while a brand-new m3 still surfaces as 1 note
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m1"] }), 1);
  sb.exports.markInboxViewed("a", [{ id: "m1", acked: false }]);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m1"] }), 0);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 2, unread_inbox_ids: ["m1", "m3"] }), 1);

  // Unactionable alert badges are hidden from Overseer Feeds & Overview flags; badge uses closing count
  const pill = sb.exports.feedMetricBadge({ alert_count: 3, closing_total: 5, pending_points: 39, events: [] }, "harness");
  assert.equal(pill.text, "5 closed");
  assert.notEqual(pill.cls, "is-alert");
  const alertModePill = sb.exports.feedMetricBadge({ alert_count: 3, pending_points: 39, events: [] }, "alerts");
  assert.notEqual(alertModePill.cls, "is-alert");
  const ovCardHtml = sb.exports.buildFeedDropdownHtml(
    { id: "overseer:codex", label: "Codex Overseer", harness: "codex", status: "live", alert_count: 3, pending_points: 39, solves_1h: 0, events: [] },
    "overseer",
    "harness"
  );
  assert.ok(!ovCardHtml.includes("3 alert(s)"));
  assert.ok(!ovCardHtml.includes("3!"));
  sb.exports.renderOverview({
    audit: {
      fleet_flags: [
        "LOW_CONVERSION_COLLAPSE (1/54 = 1.9%)",
        "THROUGHPUT_ASYMMETRY",
        "UNSYSTEMATIZED_REPEAT",
        "OWNERLESS_CLAIM_LOCKS",
        "STALE_GIT_OR_BATCH_LOCKS",
      ],
      unsystematized_repeats: [{ category: "x", open_nudges: 3 }],
      daemons: {
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: [],
    },
    pools: [],
  });
  const flagsHtml = sb.document.getElementById("ov-overseer-flags").innerHTML;
  assert.ok(!flagsHtml.includes("All checks healthy"));
  assert.ok(flagsHtml.includes("Ownerless claim locks"));
  assert.ok(flagsHtml.includes("Stale git/batch locks"));
  assert.ok(flagsHtml.includes("badge-warn"));
  assert.ok(!flagsHtml.includes("recurring issue"));
  assert.ok(!flagsHtml.includes("Low conversion collapse"));
  sb.exports.renderOverview({
    audit: {
      fleet_flags: [
        "LOW_CONVERSION_COLLAPSE (1/54 = 1.9%)",
        "THROUGHPUT_ASYMMETRY",
        "UNSYSTEMATIZED_REPEAT",
      ],
      unsystematized_repeats: [{ category: "x", open_nudges: 3 }],
      daemons: {
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: [],
    },
    pools: [],
  });
  assert.ok(sb.document.getElementById("ov-overseer-flags").innerHTML.includes("All checks healthy"));
});

test("openFleetModal, quick-add smart naming, and saveFleetModal handle CLI auto-start and MCP handoff", async () => {
  const prefill = [
    ["modal-fleet", "div"],
    ["fleet-modal-total", "span"],
    ["fleet-modal-error", "div"],
    ["fleet-modal-error-title", "strong"],
    ["fleet-modal-error-text", "span"],
    ["fleet-modal-handoff", "div"],
    ["fleet-modal-handoff-text", "span"],
    ["fleet-modal-list", "div"],
    ["fleet-modal-add-chips", "div"],
    ["fleet-modal-impact", "div"],
    ["fleet-modal-lease-note", "p"],
    ["btn-fleet-modal-save", "button"],
    ["btn-fleet-modal-open-prompts", "button"],
    ["btn-fleet-modal-settings", "button"],
  ];
  const calls = [];
  const sb = makeSandbox({
    authToken: "tok-test",
    prefillElements: prefill,
    fetchImpl: async (url, opts) => {
      const body = opts && opts.body ? JSON.parse(opts.body) : null;
      calls.push({ method: opts.method || "GET", url, body });
      if (url === "/api/settings" && (opts.method || "GET") === "GET") {
        return jsonResponse(200, {
          ok: true,
          has_config: true,
          config_version: "v1",
          config: {
            schema_version: 2,
            github_handle: "bob",
            pools: [{ name: "default", harness: "codex", model: "default", effort: "xhigh", workers: 1, tier: "any" }],
            backend: { provider: "custom_remote:RemoteBackend", fallback_local: false, nodes: [] },
          },
        });
      }
      if (url === "/api/harnesses") {
        return jsonResponse(200, { harnesses: [{ id: "codex", installed: true }, { id: "claude-code", installed: true }] });
      }
      if (url === "/api/settings" && opts.method === "POST") {
        return jsonResponse(200, {
          ok: true,
          config_version: "v2",
          config: {
            schema_version: 2,
            github_handle: "bob",
            pools: body.pools,
            backend: { provider: "custom_remote:RemoteBackend", fallback_local: false, nodes: [] },
          },
          paused: false,
          project_paused: false,
          blocked_external: false,
          reload_impact: {
            needs_worktree_provision: true,
            needs_daemon_restart: false,
            added_pools_to_start: body.pools
              .filter((p) => p.name !== "default" && ["antigravity", "codex", "claude-code", "gemini-cli", "grok-build"].includes(p.harness))
              .map((p) => p.name),
            added_overseers_to_start: Array.from(
              new Set(
                body.pools
                  .filter((p) => ["antigravity", "claude-code"].includes(p.harness))
                  .map((p) => p.harness)
              )
            ),
            affected_running_pools: [],
            removed_running_pools: [],
          },
        });
      }
      if (url === "/api/workspace/sync-worktrees") {
        return jsonResponse(200, { ok: true, created_workers: ["b"], created_submitters: [] });
      }
      if (url === "/api/pools/start") {
        const isMcp = body.pool.startsWith("mcp");
        return jsonResponse(200, { ok: true, mode: isMcp ? "mcp_attached" : "cli_dispatch" });
      }
      if (url === "/api/overseers/start") {
        return jsonResponse(200, { ok: true, overseers: [{ harness: body.harness, status: "started" }] });
      }
      return jsonResponse(200, { ok: true, audit: { workers: [], daemons: { daemons: [] } }, pools: [] });
    },
  });

  // Smart naming avoids generic pool-2 and deduplicates cleanly
  assert.equal(sb.exports.makeSmartPoolName("codex", [{ name: "default" }]), "codex");
  assert.equal(sb.exports.makeSmartPoolName("codex", [{ name: "codex" }]), "codex-2");
  assert.equal(sb.exports.makeSmartPoolName("generic-mcp", []), "mcp");

  await sb.exports.openFleetModal();
  assert.equal(sb.document.getElementById("modal-fleet").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("fleet-modal-total").textContent, "1 solver");

  // Add Claude Code CLI pool and save -> auto-starts pool + overseer and closes modal
  sb.exports.addFleetModalPool("claude-code");
  assert.equal(sb.document.getElementById("fleet-modal-total").textContent, "2 solvers");
  assert.equal(sb.exports.state.fleetModalPools[1].name, "claude-code");
  await sb.exports.saveFleetModal();

  const postSave = calls.find((c) => c.url === "/api/settings" && c.method === "POST");
  assert.ok(postSave);
  assert.equal(postSave.body.config_version, "v1");
  assert.deepEqual(Object.keys(postSave.body).sort(), ["config_version", "pools", "schema_version"]);
  assert.ok(calls.some((c) => c.url === "/api/workspace/sync-worktrees"));
  assert.ok(calls.some((c) => c.url === "/api/pools/start" && c.body.pool === "claude-code"));
  assert.ok(calls.some((c) => c.url === "/api/overseers/start" && c.body.harness === "claude-code"));
  assert.equal(sb.document.getElementById("modal-fleet").classList.contains("hidden"), true);

  // Reopen, add Antigravity (CLI auto-dispatch), and save -> auto-starts pool + overseer and closes modal
  await sb.exports.openFleetModal();
  sb.exports.addFleetModalPool("antigravity");
  await sb.exports.saveFleetModal();
  assert.ok(calls.some((c) => c.url === "/api/pools/start" && c.body.pool === "antigravity"));
  assert.ok(calls.some((c) => c.url === "/api/overseers/start" && c.body.harness === "antigravity"));
  assert.equal(sb.document.getElementById("modal-fleet").classList.contains("hidden"), true);

  // Reopen, add Generic MCP (manual chat tab), and save -> keeps modal open with Open Prompts handoff
  await sb.exports.openFleetModal();
  sb.exports.addFleetModalPool("generic-mcp");
  await sb.exports.saveFleetModal();
  assert.equal(sb.document.getElementById("modal-fleet").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("fleet-modal-handoff").classList.contains("hidden"), false);
  assert.match(sb.document.getElementById("fleet-modal-handoff-text").textContent, /Any AI App \(MCP\)/);

  // Explicit Overseer ownership badges + live replace-vs-add warning & 1-click split recovery
  assert.match(sb.exports.poolLaunchModeSummary("claude-code"), /Own Claude Code Overseer/);
  assert.match(sb.exports.poolLaunchModeSummary("antigravity"), /Runs automatically · Own Antigravity \(agy\) Overseer/);
  await sb.exports.openFleetModal();
  const basePools = sb.exports.state.fleetModalBaseSettings.config.pools;
  sb.exports.state.fleetModalPools[0].harness = "claude-code";
  sb.exports.state.fleetModalPools[0].name = "claude-code";
  sb.exports.renderFleetModal();
  const warnImpact = sb.exports.buildPoolChangeImpact(basePools, sb.exports.state.fleetModalPools, { paused: false });
  assert.equal(warnImpact.kind, "warn");
  assert.match(warnImpact.message, /Replaces Codex/);
  assert.equal(warnImpact.actionLabel, "Keep Codex & Add Claude Code Instead");
  const addedIdx = sb.exports.splitReplacedPool(sb.exports.state.fleetModalPools, 0);
  assert.equal(addedIdx, 1);
  assert.equal(sb.exports.state.fleetModalPools[0].harness, "codex");
  assert.equal(sb.exports.state.fleetModalPools[1].harness, "claude-code");
  const infoImpact = sb.exports.buildPoolChangeImpact(basePools, sb.exports.state.fleetModalPools, { paused: false });
  assert.equal(infoImpact.kind, "info");
  assert.match(infoImpact.message, /Keeps Codex/);
  assert.match(infoImpact.message, /own Claude Code Overseer/);
});

test("settings visibility hides nodes JSON for local/custom plugin, fallback for local, and SSH key for PR mode", () => {
  const prefill = [
    ["set-local-pace-field", "div"],
    ["set-local-res-slots-field", "div"],
    ["set-local-res-reserve-field", "div"],
    ["set-local-elan-field", "div"],
    ["set-remote-only-note", "p"],
    ["set-backend-fallback", "input"],
    ["set-backend-fallback-wrap", "div"],
    ["set-backend-nodes-wrap", "details"],
    ["set-backend-nodes-json", "textarea"],
    ["set-sub-mode", "select"],
    ["set-sub-ssh-field", "div"],
  ];
  const sb = makeSandbox({ prefillElements: prefill, extraTestExports: ["populateSettingsForm"] });

  // Custom plugin remote-only + PR mode
  sb.exports.populateSettingsForm({
    uses_local_compute: false,
    config: {
      schema_version: 2,
      submission: { mode: "pr" },
      backend: { provider: "custom_remote:RemoteBackend", fallback_local: false, nodes: [] },
      pools: [{ name: "default", harness: "codex", workers: 1 }],
    },
  });
  assert.equal(sb.document.getElementById("set-backend-nodes-wrap").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("set-backend-fallback-wrap").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("set-local-pace-field").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("set-sub-ssh-field").classList.contains("hidden"), true);

  // Local provider + site mode
  sb.exports.populateSettingsForm({
    uses_local_compute: true,
    config: {
      schema_version: 2,
      submission: { mode: "site" },
      backend: { provider: "local", fallback_local: true, nodes: [] },
      pools: [{ name: "default", harness: "codex", workers: 1 }],
    },
  });
  assert.equal(sb.document.getElementById("set-backend-nodes-wrap").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("set-backend-fallback-wrap").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("set-sub-ssh-field").classList.contains("hidden"), false);

  // Built-in SSH provider -> nodes disclosure visible
  sb.exports.populateSettingsForm({
    uses_local_compute: false,
    config: {
      schema_version: 2,
      submission: { mode: "site" },
      backend: { provider: "ssh", fallback_local: false, nodes: [{ id: "r1", transport: "ssh", host: "box" }] },
      pools: [{ name: "default", harness: "codex", workers: 1 }],
    },
  });
  assert.equal(sb.document.getElementById("set-backend-nodes-wrap").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("set-backend-fallback-wrap").classList.contains("hidden"), false);
});

test("shutdown signal closes UI window and updates stopped banner", async () => {
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });

  // 1) /api/overview reporting shutting_down: true stops client and calls window.close()
  let closeCalls1 = 0;
  const sb1 = makeSandbox({
    authToken: "tok-shutdown-1",
    prefillElements: [
      ["btn-quit-gui", "button"],
      ["sync-indicator", "span"],
      ["disconnect-banner", "div"],
      ["disconnect-banner-title", "strong"],
      ["disconnect-banner-text", "span"],
      ["btn-reconnect-retry", "button"],
    ],
    fetchImpl: async (url) => {
      if (url.includes("/api/overview")) {
        return mkResp(200, { ok: true, shutting_down: true });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: ["refreshOverview", "handleSyncMessage"],
  });
  sb1.window.close = () => {
    closeCalls1 += 1;
  };
  const ok1 = await sb1.exports.refreshOverview({ silent: true, force: true });
  assert.equal(ok1, false);
  assert.equal(closeCalls1, 1);
  assert.equal(sb1.document.getElementById("btn-quit-gui").disabled, true);
  assert.equal(sb1.document.getElementById("sync-indicator").textContent, "Server stopped");
  assert.equal(sb1.document.getElementById("disconnect-banner").classList.contains("hidden"), false);

  // 2) server_shutdown sync message also stops client and calls window.close()
  let closeCalls2 = 0;
  const sb2 = makeSandbox({
    authToken: "tok-shutdown-2",
    prefillElements: [
      ["btn-quit-gui", "button"],
      ["sync-indicator", "span"],
      ["disconnect-banner", "div"],
      ["disconnect-banner-title", "strong"],
      ["disconnect-banner-text", "span"],
      ["btn-reconnect-retry", "button"],
    ],
    extraTestExports: ["handleSyncMessage"],
  });
  sb2.window.close = () => {
    closeCalls2 += 1;
  };
  await sb2.exports.handleSyncMessage({ kind: "server_shutdown", sender: "other-tab", eventId: "evt-1" });
  assert.equal(closeCalls2, 1);
  assert.equal(sb2.document.getElementById("btn-quit-gui").disabled, true);
  assert.equal(sb2.document.getElementById("sync-indicator").textContent, "Server stopped");
  assert.equal(sb2.document.getElementById("disconnect-banner").classList.contains("hidden"), false);
});

test("humanizeWorkerFlag hides internal coaching flags and renders Screening + Healthy", () => {
  const sb = makeSandbox({
    prefillElements: [["ov-workers-tbody", "tbody"]],
    extraTestExports: ["humanizeWorkerFlag", "renderOverview"],
  });
  assert.equal(sb.exports.humanizeWorkerFlag("MILESTONE_STALL (98m active without verified solve)"), null);
  assert.equal(sb.exports.humanizeWorkerFlag("IDLE_OR_STALLED (32m)"), null);
  assert.equal(sb.exports.humanizeWorkerFlag("META_WORK_RATIO (100% meta/scratch)"), null);
  assert.equal(sb.exports.humanizeWorkerFlag("SOME_INTERNAL_FLAG (foo)"), null);
  const uncfg = sb.exports.humanizeWorkerFlag("UNCONFIGURED_WORKER");
  assert.equal(uncfg && uncfg.text, "Not configured");
  assert.equal(uncfg && uncfg.raw, "UNCONFIGURED_WORKER");

  sb.exports.renderOverview({
    has_config: true,
    initialized: true,
    pools: [
      {
        name: "default",
        harness: "codex",
        mode: "cli_dispatch",
        configured_workers: 1,
        running_count: 1,
        runtime_workers: [
          {
            worker: "b",
            pool: "default",
            harness: "codex",
            mode: "cli_dispatch",
            running: true,
            effective_model: "gpt-5.4",
            effective_effort: "xhigh",
            model_source: "live",
            effort_source: "live",
          },
        ],
      },
    ],
    audit: {
      fleet_flags: [],
      workers: [
        {
          worker: "b",
          pool: "default",
          harness: "codex",
          state: "IDLE",
          active_claims: [],
          flags: ["MILESTONE_STALL (98m active without verified solve)"],
          idle_min: 4.1,
          verified_solves_per_hour: { "1h": 0, total: 1 },
          window_stats: { compile: 2, compile_fail: 2, handoff: 0 },
        },
      ],
    },
  });
  const html = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(html, />Screening</);
  assert.match(html, />Healthy</);
  assert.doesNotMatch(html, /No solve in/i);
});

test("openLogModal defaults to structured session/events views and switches to raw cleanly", async () => {
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const requestedUrls = [];
  const sb = makeSandbox({
    authToken: "tok-log-modal",
    prefillElements: [
      ["modal-log", "div"],
      ["modal-log-title", "h3"],
      ["modal-log-path", "p"],
      ["modal-log-modes", "div"],
      ["modal-log-structured", "div"],
      ["modal-log-content", "pre"],
      ["btn-log-refresh", "button"],
    ],
    fetchImpl: async (url) => {
      requestedUrls.push(url);
      if (url.includes("/api/feeds/transcript")) {
        return mkResp(200, {
          ok: true,
          source_label: "CLI · Codex",
          file_name: "pool_default_a.log",
          live: true,
          entries: [
            { kind: "assistant", title: "Codex", body: "Checking next queue target." },
            { kind: "tool", status: "ok", title: "MCP: github.fetch_file", command: "codex_apps/github.fetch_file", output: "", meta: "×3" },
          ],
        });
      }
      if (url.includes("/api/daemons/log")) {
        return mkResp(200, {
          ok: true,
          log_path: "C:\\ws\\logs\\daemons\\submitter.log",
          lines: [
            "[2026-12-30T15:40:13Z] [submitter] ACCEPTED Demo.main in 81.6s [local]",
            "raw second line",
          ],
        });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: ["openLogModal", "state"],
  });

  // 1) Solver log defaults to structured Session transcript view
  await sb.exports.openLogModal("pool_default_a");
  assert.ok(requestedUrls.some((u) => u.includes("/api/feeds/transcript?id=solver%3Aa")));
  assert.equal(sb.document.getElementById("modal-log-structured").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("modal-log-content").classList.contains("hidden"), true);
  assert.match(sb.document.getElementById("modal-log-structured").innerHTML, /MCP: github\.fetch_file/);
  assert.match(sb.document.getElementById("modal-log-title").textContent, /Solver Activity/);

  // 2) Explicit raw mode opens raw daemon log
  await sb.exports.openLogModal("pool_default_a", { mode: "raw" });
  assert.equal(sb.document.getElementById("modal-log-structured").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("modal-log-content").classList.contains("hidden"), false);
  assert.match(sb.document.getElementById("modal-log-content").textContent, /ACCEPTED Demo\.main/);

  // 3) Background service defaults to parsed Events view
  await sb.exports.openLogModal("submitter");
  assert.equal(sb.document.getElementById("modal-log-structured").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("modal-log-content").classList.contains("hidden"), true);
  assert.match(sb.document.getElementById("modal-log-structured").innerHTML, /sev-ok/);
  assert.match(sb.document.getElementById("modal-log-structured").innerHTML, /ACCEPTED Demo\.main/);
});

test("fmtTimeShort and sync-indicator convert UTC ISO timestamps to local machine timezone", async () => {
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const isoUtc = "2026-12-30T17:31:53Z";
  const dt = new Date(isoUtc);
  const expectedLocal = dt.toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  });
  const sb = makeSandbox({
    authToken: "tok-tz-1",
    prefillElements: [["sync-indicator", "span"]],
    fetchImpl: async (url) => {
      if (url.includes("/api/overview")) {
        return mkResp(200, { ok: true, has_config: false, ts: isoUtc });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: ["fmtTimeShort", "formatTxTimestamp", "refreshOverview"],
  });

  assert.equal(sb.exports.fmtTimeShort(isoUtc), expectedLocal);
  assert.equal(sb.exports.fmtTimeShort("2026-12-30T11:31:53-06:00"), expectedLocal);
  assert.equal(sb.exports.fmtTimeShort("2026-12-30T17:31:53.456789Z"), expectedLocal);
  assert.equal(sb.exports.fmtTimeShort("2026-12-30T17:31:53"), expectedLocal);
  assert.equal(sb.exports.fmtTimeShort("2026-12-30 17:31:53Z"), expectedLocal);
  assert.equal(sb.exports.formatTxTimestamp("2026-12-30 17:31:53Z"), expectedLocal);
  assert.equal(sb.exports.fmtTimeShort(""), "");
  assert.equal(sb.exports.fmtTimeShort("just now"), "just now");

  await sb.exports.refreshOverview({ silent: true, force: true });
  const indicator = sb.document.getElementById("sync-indicator").textContent;
  assert.equal(indicator, `Updated ${expectedLocal}`);
  if (dt.getTimezoneOffset() !== 0) {
    assert.notEqual(indicator, "Updated 17:31:53");
  }
});

test("animations toggle persists locally, updates DOM/aria, and syncs ui_prefs", async () => {
  const sentPrefs = [];
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const sb = makeSandbox({
    authToken: "tok-anim-1",
    prefillElements: [["btn-animations-toggle", "button"]],
    fetchImpl: async (url, opts) => {
      if (url.includes("/api/ui-prefs") && opts && opts.method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        sentPrefs.push(parsed);
        return mkResp(200, { ok: true, ui_prefs: parsed });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: ["initBgAnimations", "toggleBgAnimations", "applyServerUiPrefs"],
  });

  sb.exports.initBgAnimations();
  const btn = sb.document.getElementById("btn-animations-toggle");
  assert.equal(sb.document.documentElement.getAttribute("data-animations"), "on");
  assert.equal(btn.textContent, "Animations: On");
  assert.equal(btn.getAttribute("aria-pressed"), "true");

  sb.exports.toggleBgAnimations();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sb.document.documentElement.getAttribute("data-animations"), "off");
  assert.equal(btn.textContent, "Animations: Off");
  assert.equal(btn.getAttribute("aria-pressed"), "false");
  assert.equal(btn.classList.contains("is-off"), true);
  assert.equal(sb.window.localStorage.getItem("lts_bg_animations"), "off");
  assert.ok(sentPrefs.some((p) => p.bg_animations === false));

  sb.exports.applyServerUiPrefs({ bg_animations: true }, { respectLocalDirty: false });
  assert.equal(sb.document.documentElement.getAttribute("data-animations"), "on");
  assert.equal(btn.textContent, "Animations: On");
  assert.equal(btn.getAttribute("aria-pressed"), "true");
});

test("palette picker and high-contrast toggle persist locally, update DOM/aria, and sync ui_prefs", async () => {
  const sentPrefs = [];
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const sb = makeSandbox({
    authToken: "tok-pal-1",
    prefillElements: [
      ["btn-palette-picker", "button"],
      ["palette-btn-swatch", "span"],
      ["palette-btn-label", "span"],
      ["palette-menu", "div"],
      ["btn-contrast-toggle", "button"],
    ],
    fetchImpl: async (url, opts) => {
      if (url.includes("/api/ui-prefs") && opts && opts.method === "POST") {
        const parsed = JSON.parse(String(opts.body || "{}"));
        sentPrefs.push(parsed);
        return mkResp(200, { ok: true, ui_prefs: parsed });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: [
      "initPalette",
      "applyPalette",
      "togglePaletteMenu",
      "closePaletteMenu",
      "initHighContrast",
      "toggleHighContrast",
      "applyServerUiPrefs",
    ],
  });

  const menu = sb.document.getElementById("palette-menu");
  menu.classList.add("hidden");
  const optEls = ["purple", "red", "green", "orange", "blue", "black"].map((p) => {
    const el = sb.document.createElement("button");
    el.className = "palette-opt";
    el.dataset = { palette: p };
    el.setAttribute("aria-checked", "false");
    return el;
  });
  menu.querySelectorAll = (sel) => (sel === ".palette-opt" ? optEls : []);

  sb.exports.initPalette();
  assert.equal(sb.document.documentElement.getAttribute("data-palette"), "blue");
  assert.equal(sb.document.getElementById("palette-btn-label").textContent, "Palette: Blue");
  assert.equal(optEls[4].classList.contains("is-selected"), true);

  sb.exports.togglePaletteMenu();
  assert.equal(menu.classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("btn-palette-picker").getAttribute("aria-expanded"), "true");
  sb.exports.closePaletteMenu();
  assert.equal(menu.classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("btn-palette-picker").getAttribute("aria-expanded"), "false");

  sb.exports.applyPalette("green", { persist: true });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sb.document.documentElement.getAttribute("data-palette"), "green");
  assert.equal(sb.document.getElementById("palette-btn-label").textContent, "Palette: Green");
  assert.equal(sb.document.getElementById("palette-btn-swatch").className, "palette-swatch swatch-green");
  assert.equal(optEls[2].getAttribute("aria-checked"), "true");
  assert.equal(optEls[0].getAttribute("aria-checked"), "false");
  assert.equal(sb.window.localStorage.getItem("lts_palette"), "green");
  assert.ok(sentPrefs.some((p) => p.palette === "green"));

  sb.exports.applyPalette("invalid-neon", { persist: false });
  assert.equal(sb.document.documentElement.getAttribute("data-palette"), "blue");

  sb.exports.initHighContrast();
  const hcBtn = sb.document.getElementById("btn-contrast-toggle");
  assert.equal(sb.document.documentElement.getAttribute("data-contrast"), "normal");
  assert.equal(hcBtn.textContent, "High Contrast: Off");
  assert.equal(hcBtn.getAttribute("aria-pressed"), "false");

  sb.exports.toggleHighContrast();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sb.document.documentElement.getAttribute("data-contrast"), "high");
  assert.equal(hcBtn.textContent, "High Contrast: On");
  assert.equal(hcBtn.getAttribute("aria-pressed"), "true");
  assert.equal(hcBtn.classList.contains("is-active"), true);
  assert.equal(sb.window.localStorage.getItem("lts_high_contrast"), "on");
  assert.ok(sentPrefs.some((p) => p.high_contrast === true));

  sb.exports.applyServerUiPrefs({ palette: "orange", high_contrast: false }, { respectLocalDirty: false });
  assert.equal(sb.document.documentElement.getAttribute("data-palette"), "orange");
  assert.equal(sb.document.documentElement.getAttribute("data-contrast"), "normal");
  assert.equal(hcBtn.textContent, "High Contrast: Off");
});

test("Deliver Cargo modal enforces 5-step gate, blocks unsafe payloads, previews, and handles delivery/fallback", async () => {
  let preparePass = false;
  let uploadMode = "gh_ok";
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const sb = makeSandbox({
    authToken: "tok-harv-1",
    prefillElements: [
      ["modal-cargo", "div"],
      ["cargo-target-repo", "span"],
      ["cargo-stepper", "div"],
      ["cargo-error-banner", "div"],
      ["cargo-error-text", "span"],
      ["cargo-step-1", "section"],
      ["cargo-scan-status", "div"],
      ["cargo-sources-list", "div"],
      ["cargo-category-chips", "div"],
      ["btn-cargo-rescan", "button"],
      ["btn-cargo-to-litigate", "button"],
      ["cargo-step-2", "section"],
      ["cargo-selected-count", "span"],
      ["cargo-title-input", "input"],
      ["cargo-notes-input", "textarea"],
      ["cargo-items-list", "div"],
      ["btn-cargo-to-sanitize", "button"],
      ["cargo-step-3", "section"],
      ["cargo-redactions-box", "div"],
      ["cargo-privacy-card", "div"],
      ["cargo-privacy-status", "span"],
      ["cargo-privacy-detail", "p"],
      ["cargo-safety-card", "div"],
      ["cargo-safety-status", "span"],
      ["cargo-safety-detail", "p"],
      ["cargo-findings-list", "div"],
      ["btn-cargo-to-review", "button"],
      ["cargo-step-4", "section"],
      ["cargo-review-modes", "div"],
      ["cargo-review-preview", "pre"],
      ["cargo-step-5", "section"],
      ["cargo-upload-summary", "div"],
      ["cargo-upload-result", "div"],
      ["cargo-upload-result-title", "strong"],
      ["cargo-upload-result-text", "span"],
      ["cargo-upload-link-wrap", "div"],
      ["cargo-upload-link", "a"],
      ["btn-cargo-upload-gh", "button"],
      ["btn-cargo-open-url", "button"],
      ["cargo-gh-hint", "p"],
    ],
    fetchImpl: async (url) => {
      if (url.includes("/api/cargo/scan")) {
        return mkResp(200, {
          ok: true,
          target_repo: "ordinarybob/lefttosolve-fleet-pack",
          gh: { available: true, authenticated: true, login: "tester" },
          sources_checked: [{ source: "LEAN4_PATTERNS.md", present: true, candidates: 1 }],
          counts: { lean_pattern: 1 },
          candidates: [
            {
              id: "lean_pattern:1",
              category: "lean_pattern",
              category_label: "Lean 4 Pattern",
              target_file: "knowledge/LEAN4_PATTERNS.md",
              source: "LEAN4_PATTERNS.md",
              title: "Pattern 42",
              content: "Clean lemma split.",
              selected: true,
            },
          ],
        });
      }
      if (url.includes("/api/cargo/prepare")) {
        if (!preparePass) {
          return mkResp(200, {
            ok: true,
            target_repo: "ordinarybob/lefttosolve-fleet-pack",
            redactions: ["windows_users_path"],
            security_scan: {
              passed: false,
              privacy_findings: [],
              safety_findings: [{ kind: "safety", rule: "prompt_injection_override", line: 1, detail: "Blocked." }],
              findings: [{ kind: "safety", rule: "prompt_injection_override", line: 1, detail: "Blocked." }],
            },
            issue_markdown: "## Unsafe",
            bundle_json: { schema_version: 1, items: [] },
            manual_issue_url: "https://github.com/ordinarybob/lefttosolve-fleet-pack/issues/new",
            gh: { available: true, authenticated: true, login: "tester" },
          });
        }
        return mkResp(200, {
          ok: true,
          target_repo: "ordinarybob/lefttosolve-fleet-pack",
          redactions: ["windows_users_path"],
          security_scan: { passed: true, privacy_findings: [], safety_findings: [], findings: [] },
          issue_markdown: "## Deliver Cargo Submission\nPattern 42",
          bundle_json: { schema_version: 1, items: [{ title: "Pattern 42" }] },
          manual_issue_url: "https://github.com/ordinarybob/lefttosolve-fleet-pack/issues/new?labels=deliver-cargo",
          gh: { available: true, authenticated: true, login: "tester" },
        });
      }
      if (url.includes("/api/cargo/upload")) {
        if (uploadMode === "gh_ok") {
          return mkResp(200, {
            ok: true,
            method: "gh_cli",
            issue_url: "https://github.com/ordinarybob/lefttosolve-fleet-pack/issues/7",
          });
        }
        return mkResp(200, {
          ok: false,
          fallback: "manual_url",
          error: "gh not signed in",
          manual_issue_url: "https://github.com/ordinarybob/lefttosolve-fleet-pack/issues/new?labels=deliver-cargo",
        });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: [
      "state",
      "openCargoModal",
      "setCargoStep",
      "addCustomCargoItem",
      "runCargoPrepare",
      "runCargoUpload",
      "renderCargoModal",
    ],
  });

  await sb.exports.openCargoModal();
  assert.equal(sb.exports.state.cargo.items.length, 1);
  assert.equal(sb.document.getElementById("cargo-target-repo").textContent, "ordinarybob/lefttosolve-fleet-pack");

  sb.exports.setCargoStep(2);
  sb.exports.addCustomCargoItem();
  assert.equal(sb.exports.state.cargo.items.length, 2);

  // Blocked sanitize stops progression to Review (step 4)
  const badOk = await sb.exports.runCargoPrepare();
  assert.equal(badOk, false);
  assert.equal(sb.document.getElementById("btn-cargo-to-review").disabled, true);
  assert.equal(sb.document.getElementById("cargo-findings-list").classList.contains("hidden"), false);
  sb.exports.setCargoStep(4);
  assert.equal(sb.exports.state.cargo.step, 3);

  // Clean sanitize enables Review and switches between Issue/JSON preview
  preparePass = true;
  const goodOk = await sb.exports.runCargoPrepare();
  assert.equal(goodOk, true);
  assert.equal(sb.document.getElementById("btn-cargo-to-review").disabled, false);
  sb.exports.setCargoStep(4);
  assert.equal(sb.exports.state.cargo.step, 4);
  assert.match(sb.document.getElementById("cargo-review-preview").textContent, /Pattern 42/);
  sb.exports.state.cargo.reviewMode = "json";
  sb.exports.renderCargoModal();
  assert.match(sb.document.getElementById("cargo-review-preview").textContent, /"schema_version": 1/);

  // Upload success via gh
  sb.exports.setCargoStep(5);
  await sb.exports.runCargoUpload();
  assert.equal(sb.document.getElementById("cargo-upload-link").getAttribute("href"), "https://github.com/ordinarybob/lefttosolve-fleet-pack/issues/7");
  assert.equal(sb.document.getElementById("cargo-upload-link-wrap").classList.contains("hidden"), false);

  // Manual URL fallback
  uploadMode = "fallback";
  await sb.exports.runCargoUpload();
  assert.equal(sb.document.getElementById("cargo-upload-result").classList.contains("banner-warn"), true);
});

test("Settings Cargo Pack card renders status, checks updates, and handles customized docs on load", async () => {
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });
  const sb = makeSandbox({
    authToken: "tok-pack-1",
    prefillElements: [
      ["modal-load-cargo", "div"],
      ["cargo-pack-status-badge", "span"],
      ["cargo-pack-status-summary", "strong"],
      ["cargo-pack-status-meta", "span"],
      ["cargo-pack-rules-summary", "p"],
      ["cargo-pack-check-result", "div"],
      ["cargo-pack-check-result-title", "strong"],
      ["cargo-pack-check-result-text", "span"],
      ["btn-cargo-pack-check", "button"],
      ["btn-cargo-pack-load", "button"],
      ["btn-cargo-pack-force-load", "button"],
      ["load-cargo-status-badge", "span"],
      ["load-cargo-status-summary", "strong"],
      ["load-cargo-status-meta", "span"],
      ["load-cargo-rules-summary", "p"],
      ["load-cargo-check-result", "div"],
      ["load-cargo-check-result-title", "strong"],
      ["load-cargo-check-result-text", "span"],
      ["btn-load-cargo-check", "button"],
      ["btn-load-cargo-apply", "button"],
      ["btn-load-cargo-force", "button"],
    ],
    fetchImpl: async (url) => {
      if (url.includes("/api/cargo-pack/status")) {
        return mkResp(200, {
          ok: true,
          repo: "ordinarybob/lefttosolve-fleet-pack",
          source: "bundled",
          pack_version: "0.1.0",
          ref: "v0.1.0",
          bundled_version: "0.1.0",
          synced_utc: "",
          files_verified: 4,
          rules_loaded: [],
          has_customized_docs: false,
        });
      }
      if (url.includes("/api/cargo-pack/check")) {
        return mkResp(200, {
          ok: true,
          repo: "ordinarybob/lefttosolve-fleet-pack",
          installed_version: "0.1.0",
          installed_source: "bundled",
          latest_version: "0.2.0",
          latest_ref: "v0.2.0",
          min_fleet_version: "0.4.4",
          compatible: true,
          update_available: true,
          files_count: 6,
        });
      }
      if (url.includes("/api/cargo-pack/load")) {
        return mkResp(200, {
          ok: true,
          repo: "ordinarybob/lefttosolve-fleet-pack",
          source: "synced",
          pack_version: "0.2.0",
          ref: "v0.2.0",
          synced_utc: "2026-12-30T19:10:00Z",
          files_verified: 6,
          rules_loaded: ["failure_clusters", "discovery_priors"],
          has_customized_docs: true,
        });
      }
      return mkResp(200, { ok: true });
    },
  });

  await sb.exports.openLoadCargoModal();
  assert.equal(sb.document.getElementById("modal-load-cargo").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("cargo-pack-status-badge").textContent, "Update v0.2.0");
  assert.equal(sb.document.getElementById("load-cargo-status-badge").textContent, "Update v0.2.0");
  assert.match(sb.document.getElementById("load-cargo-check-result-text").textContent, /v0\.2\.0/);
  assert.equal(sb.document.getElementById("btn-load-cargo-force").classList.contains("hidden"), true);

  await sb.exports.runCargoPackLoad(false);
  assert.equal(sb.document.getElementById("cargo-pack-status-badge").textContent, "Loaded v0.2.0");
  assert.equal(sb.document.getElementById("load-cargo-status-badge").textContent, "Loaded v0.2.0");
  assert.equal(sb.document.getElementById("cargo-pack-status-summary").textContent, "Installed: v0.2.0");
  assert.equal(sb.document.getElementById("load-cargo-status-summary").textContent, "Installed: v0.2.0");
  assert.equal(sb.document.getElementById("btn-cargo-pack-force-load").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("btn-load-cargo-force").classList.contains("hidden"), false);
  assert.match(sb.document.getElementById("cargo-pack-rules-summary").textContent, /failure_clusters/);
  assert.match(sb.document.getElementById("load-cargo-status-meta").textContent, /Last loaded /);
});

test("renderOverview displays proof-level submitted/accepted counts, Last 20m label, and local site record time", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-ho-done", "span"],
      ["ov-ho-pending", "span"],
      ["ov-ho-proc", "span"],
      ["ov-ho-raced", "span"],
      ["ov-ho-failed", "span"],
      ["ov-site-receipts", "span"],
      ["ov-site-rejected", "span"],
      ["ov-sent-prs", "span"],
      ["ov-batch-queue", "span"],
      ["ov-ext-sync-meta", "span"],
      ["ov-workers-tbody", "tbody"],
    ],
  });
  sb.exports.renderOverview({
    initialized: true,
    submission_mode: "site",
    realtime_metrics: { local_verified_total: 11, pending_proofs_sent: 11 },
    external_profile: {
      status: "ok",
      handle: "tester",
      earned_points: 469,
      credited_proofs: 191,
      record_as_of: "2026-12-30 14:46 UTC",
      age_sec: 120,
    },
    audit: {
      window_minutes: 20,
      handoff: { done: 8, done_proofs: 11, pending: 0, processing: 0, raced: 1, failed: 0 },
      submitter: {
        handoff: { done: 8, done_proofs: 11, pending: 0, processing: 0, raced: 1, failed: 0 },
        batch: { site_receipts: 12, site_proof_receipts: 11, site_reduction_receipts: 1, site_rejected: 0, queue: 0, sending: 0, sent_prs: 12 },
        heartbeats: {},
      },
      workers: [
        {
          worker: "a",
          state: "ACTIVE",
          harness: "codex",
          verified_solves_per_hour: { "1h": 0, total: 4 },
          window_stats: { compile: 3, compile_fail: 2, handoff: 0 },
          active_claims: [],
          flags: [],
        },
      ],
    },
  });
  assert.equal(sb.document.getElementById("ov-ho-done").textContent, "8");
  assert.match(sb.document.getElementById("ov-ho-done").title, /11 proof record\(s\) across 8 completed bundle\(s\)/);
  assert.equal(sb.document.getElementById("ov-site-receipts").textContent, "11");
  assert.match(sb.document.getElementById("ov-site-receipts").title, /11 proof files accepted \(\+1 reduction files\)/);
  assert.match(sb.document.getElementById("ov-workers-tbody").innerHTML, /Last 20m: 3 checks · .*1 pass.*\(2 err\)/);
  const metaText = sb.document.getElementById("ov-ext-sync-meta").textContent;
  assert.match(metaText, /^Site record /);
  assert.equal(metaText.includes("UTC"), false);
  assert.match(sb.document.getElementById("ov-ext-sync-meta").title, /2026-12-30 14:46 UTC/);
});

test("renderOverview shows live remote compile slots, checks/hr, critic strip, and feedMetricBadge live states", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-solves-total", "span"],
      ["ov-local-proofs-sub", "span"],
      ["ov-solves-1h", "span"],
      ["ov-checks-1h", "span"],
      ["ov-closing-rate-sub", "span"],
      ["ov-solves-4h", "span"],
      ["ov-solves-24h", "span"],
      ["ov-tile-quality", "div"],
      ["ov-quality-val", "span"],
      ["ov-quality-sec", "span"],
      ["ov-quality-sub", "span"],
      ["ov-critic-strip", "div"],
      ["ov-slots-text", "span"],
      ["ov-slot-pips", "div"],
      ["ov-slot-chips", "div"],
      ["ov-workers-tbody", "tbody"],
    ],
    extraTestExports: ["feedMetricBadge"],
  });

  sb.exports.renderOverview({
    initialized: true,
    submission_mode: "site",
    realtime_metrics: {
      local_verified_total: 12,
      closing_total: 5,
      direct_roots_total: 2,
      closed_steps_total: 3,
      unclosed_partial_total: 7,
      verified_reductions_total: 1,
      checks_1h: 42,
      checks_pass_1h: 19,
      pending_proofs_sent: 12,
      conversion_6h: { claims: 50, solves: 5, conversion_rate: 0.1, rescues: { hydrated: 4, solves: 1 } },
      by_worker: {
        f: { pending_points: 71, reductions_total: 1 },
        c: { pending_points: 0, reductions_total: 0 },
      },
    },
    compile_gate: {
      source: "remote",
      active_count: 1,
      max_slots: 10,
      active_slots: [{ slot: 0, label: "solver-c: PaleyFrame.lean", age_sec: 14 }],
    },
    audit: {
      backend: "remote_stub",
      window_minutes: 20,
      checks_1h: 42,
      checks_pass_1h: 19,
      step_back_critic: {
        ts: "2027-01-01T19:00:00Z",
        ts_epoch: 1798830000,
        health: "RED",
        pathology: "Open-core parking",
        summary: "Unclosed splits parked in front of open conjectures.",
        metrics: { weighted_bad_submit_rate: 0.6, weighted_dead_end_rate: 0.36 },
        runner: { model: "claude-fable-5-2" },
        recommended_adjustments: ["Stay closed-only"],
        bundles: [{ id: "B1", problem: "oeis-a1", label: "DEAD_END", reason: "open wall" }],
        rescues: [],
      },
      handoff: { done: 12, done_proofs: 12, pending: 0, processing: 0, raced: 0, failed: 0 },
      submitter: {
        handoff: { done: 12, done_proofs: 12, pending: 0, processing: 0, raced: 0, failed: 0 },
        batch: { site_receipts: 13, site_proof_receipts: 12, site_reduction_receipts: 1, site_rejected: 0, queue: 0, sending: 0 },
        heartbeats: {},
      },
      workers: [
        {
          worker: "f",
          state: "ACTIVE",
          harness: "codex",
          verified_solves_per_hour: { "1h": 0, "4h": 0.5, total: 4, closing_total: 2, closing_4h: 0.5, unclosed_partial_total: 2, reductions_total: 1 },
          window_stats: { compile: 2, compile_pass: 2, compile_fail: 0, checks_1h: 5, checks_pass_1h: 3, handoff: 0 },
          active_claims: [],
          flags: [],
        },
        {
          worker: "c",
          state: "COMPILING",
          harness: "codex",
          active_compile_slot: true,
          active_compile_file: "PaleyFrame.lean",
          active_compile_age_sec: 14,
          verified_solves_per_hour: { "1h": 0, "4h": 0, total: 0, closing_total: 0, reductions_total: 0 },
          window_stats: { compile: 8, compile_pass: 5, compile_fail: 3, checks_1h: 22, checks_pass_1h: 11, handoff: 0 },
          active_claims: [],
          flags: [],
        },
      ],
    },
  });

  assert.equal(sb.document.getElementById("ov-solves-total").textContent, "5");
  assert.equal(sb.document.getElementById("ov-local-proofs-sub").textContent, "2 direct roots · 3 closed steps · 7 legacy unclosed");
  assert.equal(sb.document.getElementById("ov-checks-1h").textContent, "42 checks/hr");
  assert.match(sb.document.getElementById("ov-closing-rate-sub").innerHTML, /45% pass/);
  assert.equal(sb.document.getElementById("ov-quality-val").textContent, "Critic: RED");
  assert.equal(sb.document.getElementById("ov-quality-sec").textContent, "60% bad");
  assert.match(sb.document.getElementById("ov-quality-sub").textContent, /10\.0% claim→close \(5\/50\)/);
  assert.match(sb.document.getElementById("ov-critic-strip").innerHTML, /Blind Critic: RED/);
  assert.match(sb.document.getElementById("ov-critic-strip").innerHTML, /Open-core parking/);
  assert.equal(sb.document.getElementById("ov-slots-text").textContent, "1 / 10 active (remote)");
  assert.match(sb.document.getElementById("ov-slot-chips").innerHTML, /slot-chip is-live/);
  assert.match(sb.document.getElementById("ov-slot-chips").innerHTML, /solver-c: PaleyFrame\.lean \(14s\)/);
  const tbodyHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(tbodyHtml, /2 closed/);
  assert.equal(tbodyHtml.includes("solver-red-pill"), false);
  assert.equal(tbodyHtml.includes("solver-pts-pill"), false);
  assert.match(tbodyHtml, /0\.5\/hr \(4h\)/);
  assert.match(tbodyHtml, /22 checks\/hr/);
  assert.match(tbodyHtml, /Checking PaleyFrame\.lean \(14s\)/);

  assert.equal(sb.exports.feedMetricBadge({ state: "compiling", active_compile_file: "A.lean" }, "harness").text, "checking");
  assert.equal(sb.exports.feedMetricBadge({ state: "active", closing_total: 4, closing_1h: 2.0 }, "harness").text, "2.0/hr · 4 cl");
  assert.equal(sb.exports.feedMetricBadge({ state: "active", closing_total: 4, closing_1h: 0 }, "harness").text, "4 closed");
  assert.equal(sb.exports.feedMetricBadge({ state: "active", pending_points: 0, reductions_total: 0, checks_1h: 12, checks_pass_1h: 5 }, "harness").text, "5/12 ok");
});

test("renderOverview hides rank_of=0, uses Last active for stopped CLI solvers, and shows auth-wait banner", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-earned-points-sub", "span"],
      ["ov-live-status-banner", "div"],
      ["ov-live-status-title", "strong"],
      ["ov-live-status-detail", "span"],
      ["btn-banner-clear-cooldown", "button"],
      ["ov-workers-tbody", "tbody"],
    ],
  });
  sb.exports.renderOverview({
    initialized: true,
    submission_mode: "site",
    external_profile: {
      status: "ok",
      github_handle: "example",
      earned_points: 537,
      rank: 1,
      rank_of: 0,
    },
    pools: [{ name: "default", harness: "codex", mode: "cli_dispatch", running_count: 0, workers: [{ worker: "a", running: false, mode: "cli_dispatch" }] }],
    audit: {
      backend: "local",
      daemons: { running_count: 3 },
      hygiene: {
        auth_waiting_pools: {
          default: { harness: "codex", reason: "auth_error:token_revoked" },
        },
      },
      submitter: { heartbeats: { daemon_submitter: 5.0 } },
      refresher: { hb_age_sec: 10.0 },
      workers: [
        {
          worker: "a",
          state: "STOPPED",
          harness: "codex",
          idle_min: 12,
          active_claims: [],
          flags: [],
        },
      ],
    },
  });

  assert.equal(sb.document.getElementById("ov-earned-points-sub").textContent, "Rank #1");
  assert.equal(sb.document.getElementById("ov-live-status-title").textContent, "Waiting for Codex sign-in");
  assert.match(sb.document.getElementById("ov-live-status-detail").textContent, /resume automatically/i);
  const tbodyHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(tbodyHtml, /Last active 12m ago/);
  assert.doesNotMatch(tbodyHtml, /Stopped · 12m ago/);
});

test("Settings payload preserves dynamic depth and idle defaults without removed DOM fields", () => {
  const sb = makeSandbox({
    prefillElements: [["set-disc-int", "input"]],
  });
  const poolsBox = sb.document.getElementById("set-pools-list");
  addPoolRow(sb.document, poolsBox, 0, {
    name: "default",
    harness: "codex",
    workers: 2,
    tier: "any",
  });
  sb.exports.state.settingsPools = [{ name: "default" }];
  sb.document.getElementById("set-disc-int").value = "480";
  sb.exports.state.settings = {
    has_config: true,
    config_version: "ver-1",
    config: {
      discovery: { refresh_interval_sec: 480, max_depth: 3, block_depth_gte: 4 },
      overseer: { idle_warn_minutes: 10 },
      pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
    },
    validation_bounds: { pools: { workers: { min: 1, max: 64 } } },
  };
  const payload = sb.exports.readSettingsFormPayload();
  assert.ok(payload);
  assert.equal(payload.discovery.max_depth, 3);
  assert.equal(payload.discovery.block_depth_gte, 4);
  assert.equal(payload.overseer.idle_warn_minutes, 10);
});

test("Problem Solvers table locks column widths and prevents mid-word status breaks", () => {
  const webDir = path.dirname(APP_JS_PATH);
  const indexHtml = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
  const appCss = fs.readFileSync(path.join(webDir, "app.css"), "utf8");
  assert.match(indexHtml, /<table class="data-table solvers-table">/);
  for (const colClass of [
    "col-solver",
    "col-app",
    "col-model",
    "col-problem",
    "col-activity",
    "col-solved",
    "col-status",
    "col-action",
  ]) {
    assert.match(indexHtml, new RegExp(`<col class="${colClass}"\\s*/>`));
  }
  assert.match(appCss, /\.solvers-table\s*\{[^}]*table-layout:\s*fixed;/);
  assert.match(
    appCss,
    /\.solvers-table\s+\.solver-status-cell\s+\.badge\s*\{[^}]*white-space:\s*nowrap;[^}]*overflow-wrap:\s*normal;/
  );

  const sb = makeSandbox({
    prefillElements: [["ov-workers-tbody", "tbody"]],
  });
  sb.exports.renderOverview({
    initialized: true,
    pools: [{ name: "default", harness: "codex", mode: "cli_dispatch", running_count: 1, workers: [{ worker: "a", running: true, mode: "cli_dispatch" }] }],
    audit: {
      backend: "local",
      daemons: { running_count: 3 },
      workers: [
        {
          worker: "a",
          state: "COMPILING",
          harness: "codex",
          idle_min: 0,
          active_compile_slot: "slot-1",
          active_compile_file: "NoThinTileB.lean",
          active_compile_age_sec: 12,
          active_claims: [{ problem: "oeis-a186080.R2.H2", age_min: 4 }],
          flags: [],
        },
      ],
    },
  });
  const tbodyHtml = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(tbodyHtml, /solver-status-stack/);
  assert.match(tbodyHtml, /solver-problem-id/);
  assert.match(tbodyHtml, /solver-live-compile-text/);
  assert.match(tbodyHtml, /Checking NoThinTileB\.lean \(12s\)/);
});

test("Overview windows are composable on a 2D free canvas (collapsible, movable, 8-dir resizable) and gutter harness groups move across rails", () => {
  const webDir = path.dirname(APP_JS_PATH);
  const indexHtml = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
  const appCss = fs.readFileSync(path.join(webDir, "app.css"), "utf8");
  const appJs = fs.readFileSync(APP_JS_PATH, "utf8");
  assert.doesNotMatch(appCss, /canvas-snap-guide/);
  assert.doesNotMatch(appJs, /canvas-snap-guide|renderSnapGuides|clearSnapGuides/);
  assert.match(indexHtml, /id="btn-reset-layout"/);
  assert.match(indexHtml, /id="ov-center-deck"/);
  assert.match(indexHtml, /id="ov-banners-bar"/);
  for (const wid of ["hero-internal", "hero-external", "resources", "pipeline", "services", "pools", "solvers", "health", "activity", "uploads"]) {
    assert.match(indexHtml, new RegExp(`data-win-id="${wid}"`));
    assert.match(indexHtml, new RegExp(`data-collapse-win="${wid}"`));
    assert.match(indexHtml, new RegExp(`data-win-drag-handle="${wid}"`));
    for (const dir of ["n", "s", "e", "w", "nw", "ne", "sw", "se"]) {
      assert.match(indexHtml, new RegExp(`data-win-resize="${wid}"[^>]*data-resize-dir="${dir}"`));
    }
  }
  for (const rw of ["rail-overseers", "rail-solvers"]) {
    assert.match(indexHtml, new RegExp(`data-collapse-win="${rw}"`));
  }
  for (const side of ["left", "right"]) {
    for (const dir of ["n", "s", "e", "w", "nw", "ne", "sw", "se"]) {
      assert.match(indexHtml, new RegExp(`data-rail-side="${side}"[^>]*data-resize-dir="${dir}"`));
    }
  }
  const activityColMatch = appCss.match(/\.solvers-table\s+col\.col-activity\s*\{\s*width:\s*(\d+)px;/);
  assert.ok(activityColMatch && Number(activityColMatch[1]) >= 108, "col-activity must be >= 108px so LAST ACTIVITY does not truncate");

  const sb = makeSandbox({
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["ov-rail-overseers", "aside"],
      ["ov-rail-solvers", "aside"],
      ["ov-overseer-feeds-list", "div"],
      ["ov-solver-feeds-list", "div"],
      ["ov-overseer-feed-count", "span"],
      ["ov-solver-feed-count", "span"],
      ["btn-overseer-feeds-toggle", "button"],
      ["btn-solver-feeds-toggle", "button"],
      ["btn-reset-layout", "button"],
    ],
  });

  // Populate deck window nodes and rail shells
  const liveContent = sb.document.getElementById("ov-live-content");
  const deck = sb.document.getElementById("ov-center-deck");
  const winEls = new Map();
  for (const wid of ["hero-internal", "hero-external", "resources", "pipeline", "services", "pools", "solvers", "health", "activity", "uploads"]) {
    const el = sb.document.createElement("article");
    el.className = "card ov-win";
    el.setAttribute("data-win-id", wid);
    deck.appendChild(el);
    winEls.set(wid, el);
  }
  const leftShell = sb.document.createElement("div");
  leftShell.className = "rail-shell";
  sb.document.getElementById("ov-rail-overseers").appendChild(leftShell);
  const rightShell = sb.document.createElement("div");
  rightShell.className = "rail-shell";
  sb.document.getElementById("ov-rail-solvers").appendChild(rightShell);

  // Collapse center window & gutter rail
  assert.equal(sb.exports.toggleOverviewWindowCollapse("resources", { persist: true }), true);
  assert.equal(winEls.get("resources").classList.contains("is-collapsed"), true);
  assert.equal(sb.exports.toggleOverviewWindowCollapse("rail-overseers", { persist: true }), true);
  assert.equal(leftShell.classList.contains("is-collapsed"), true);

  // Free 2D canvas geometry promotes mode -> "free", clamps values, sets CSS vars, keeps auto height when h: null
  const gAuto = sb.exports.setOverviewWindowGeometry("resources", { x: -15, y: 140, w: 9999, h: null, z: 7, persist: true });
  assert.equal(sb.exports.state.overviewLayout.mode, "free");
  assert.equal(liveContent.classList.contains("is-free-canvas"), true);
  assert.deepEqual(JSON.parse(JSON.stringify(gAuto)), { x: 0, y: 140, w: 3600, h: null, z: 7 });
  assert.equal(winEls.get("resources").style.getPropertyValue("--wx"), "0px");
  assert.equal(winEls.get("resources").style.getPropertyValue("--wy"), "140px");
  assert.equal(winEls.get("resources").style.getPropertyValue("--ww"), "3600px");
  assert.equal(winEls.get("resources").style.getPropertyValue("--wh"), "auto");
  assert.equal(winEls.get("resources").style.getPropertyValue("--wz"), "7");
  assert.equal(winEls.get("resources").classList.contains("has-custom-height"), false);

  const gSized = sb.exports.setOverviewWindowGeometry("solvers", { x: 260, y: 9999, w: 120, h: 40, z: 9999, persist: true });
  assert.deepEqual(JSON.parse(JSON.stringify(gSized)), { x: 260, y: 6000, w: 220, h: 100, z: 1000 });
  assert.equal(winEls.get("solvers").classList.contains("has-custom-height"), true);
  assert.equal(winEls.get("solvers").style.getPropertyValue("--wh"), "100px");

  // Apply server ui_prefs overview_layout (new free-canvas schema)
  sb.exports.applyServerUiPrefs({
    overview_layout: {
      mode: "free",
      windows: {
        solvers: { x: 310, y: 220, w: 720, h: 420, z: 12 },
        resources: { x: 10, y: 80, w: 180, h: null, z: 4 },
      },
      collapsed: { pipeline: true, "rail-solvers": true },
      gutter_groups: { left: ["overseer:codex", "solver:claude-code"], right: ["solver:codex"] },
    },
  });
  assert.equal(sb.exports.state.overviewLayout.mode, "free");
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.w, 720);
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.h, 420);
  assert.equal(sb.exports.state.overviewLayout.windows.resources.w, 220);
  assert.equal(sb.exports.state.overviewLayout.windows.resources.h, null);
  assert.equal(winEls.get("pipeline").classList.contains("is-collapsed"), true);
  assert.equal(rightShell.classList.contains("is-collapsed"), true);

  // Gutter harness DnD: move solver harness group to left gutter and overseer group to right gutter
  sb.exports.state.overview = {
    feeds: {
      overseers: [
        { id: "ov:codex", harness: "codex", label: "Codex Overseer", events: [] },
        { id: "ov:claude", harness: "claude-code", label: "Claude Overseer", events: [] },
      ],
      solvers: [
        { id: "sv:codex", harness: "codex", label: "solver-a", worker: "a", events: [] },
        { id: "sv:claude", harness: "claude-code", label: "solver-b", worker: "b", events: [] },
      ],
    },
  };
  sb.exports.state.overviewLayout = {};
  sb.exports.renderSideFeeds(sb.exports.state.overview);
  assert.match(sb.document.getElementById("ov-overseer-feeds-list").innerHTML, /data-feed-group-key="overseer:codex"/);
  assert.match(sb.document.getElementById("ov-solver-feeds-list").innerHTML, /data-feed-group-key="solver:claude-code"/);

  // Move solver:claude-code from right -> left before overseer:codex
  sb.exports.moveHarnessGroupToGutter("solver:claude-code", "left", { beforeKey: "overseer:codex", persist: true });
  const leftHtml = sb.document.getElementById("ov-overseer-feeds-list").innerHTML;
  const rightHtml = sb.document.getElementById("ov-solver-feeds-list").innerHTML;
  assert.match(leftHtml, /data-feed-group-key="solver:claude-code"/);
  assert.match(leftHtml, /harness-role-tag">Solvers<\/span>/);
  assert.doesNotMatch(rightHtml, /data-feed-group-key="solver:claude-code"/);
  assert.ok(leftHtml.indexOf("solver:claude-code") < leftHtml.indexOf("overseer:codex"));

  // Move overseer:claude-code from left -> right after solver:codex
  sb.exports.moveHarnessGroupToGutter("overseer:claude-code", "right", { afterKey: "solver:codex", persist: true });
  const rightHtml2 = sb.document.getElementById("ov-solver-feeds-list").innerHTML;
  assert.match(rightHtml2, /data-feed-group-key="overseer:claude-code"/);
  assert.match(rightHtml2, /harness-role-tag">Overseers<\/span>/);
  assert.ok(rightHtml2.indexOf("solver:codex") < rightHtml2.indexOf("overseer:claude-code"));

  // Reset restores defaults cleanly
  sb.exports.resetOverviewLayout({ persist: true });
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.overviewLayout)), {});
  assert.equal(liveContent.classList.contains("is-free-canvas"), false);
  assert.equal(winEls.get("pipeline").classList.contains("is-collapsed"), false);
  assert.equal(leftShell.classList.contains("is-collapsed"), false);
  assert.equal(rightShell.classList.contains("is-collapsed"), false);
  const leftHtmlReset = sb.document.getElementById("ov-overseer-feeds-list").innerHTML;
  const rightHtmlReset = sb.document.getElementById("ov-solver-feeds-list").innerHTML;
  assert.doesNotMatch(leftHtmlReset, /data-feed-group-key="solver:claude-code"/);
  assert.match(rightHtmlReset, /data-feed-group-key="solver:claude-code"/);
});

test("renderArmadaOverview hides Armada in standalone mode, shows chips and host badges when active, and toggles cargo ready dot", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["tab-armada", "button"],
      ["tab-armada-count", "span"],
      ["ov-card-armada", "article"],
      ["ov-armada-summary", "span"],
      ["ov-armada-nodes-list", "div"],
      ["deliver-cargo-ready-dot", "span"],
      ["ov-workers-tbody", "tbody"],
    ],
  });

  // Standalone mode: hidden UI, zero .host-badge, cargo dot hidden
  const standalonePayload = {
    initialized: true,
    armada: { active: false, nodes: [] },
    cargo_ready: { enabled: true, ready: false, count: 1 },
    pools: [{ name: "default", harness: "codex", mode: "cli_dispatch", running_count: 1, workers: [{ worker: "a", running: true, mode: "cli_dispatch", node_id: "host-a" }] }],
    audit: {
      backend: "local",
      daemons: { running_count: 1 },
      workers: [{ worker: "a", node_id: "host-a", state: "IDLE", harness: "codex", idle_min: 1, active_claims: [], flags: [] }],
    },
  };
  sb.exports.renderOverview(standalonePayload);
  sb.exports.renderArmadaOverview(standalonePayload);
  assert.equal(sb.document.getElementById("tab-armada").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-card-armada").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("tab-armada-count").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("deliver-cargo-ready-dot").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-armada-summary").textContent, "");
  assert.equal(sb.document.getElementById("ov-armada-nodes-list").innerHTML, "");
  assert.doesNotMatch(sb.document.getElementById("ov-workers-tbody").innerHTML, /class="host-badge/);

  // Active multi-node armada: visible chips, host-badge rendered, cargo dot toggled on
  const activePayload = {
    initialized: true,
    armada: {
      active: true,
      online_count: 1,
      node_count: 2,
      desk_leases: { active: 3, cap: 10 },
      quota_groups: [{ account_group: "codex:default", harness: "codex", state: "cooldown" }],
      nodes: [
        { node_id: "alpha-1", role: "coordinator", state: "online", last_heartbeat_at: "2027-01-01T00:00:00Z" },
        { node_id: "beta-2", role: "solver_host", state: "draining", last_heartbeat_at: "2027-01-01T00:00:00Z" },
      ],
    },
    cargo_ready: { enabled: true, ready: true, count: 4 },
    pools: [{ name: "default", harness: "codex", mode: "cli_dispatch", running_count: 1, workers: [{ worker: "a", running: true, mode: "cli_dispatch", node_id: "alpha-1" }] }],
    audit: {
      backend: "local",
      daemons: { running_count: 1 },
      workers: [{ worker: "a", node_id: "alpha-1", state: "IDLE", harness: "codex", idle_min: 1, active_claims: [], flags: [] }],
    },
  };
  sb.exports.renderOverview(activePayload);
  sb.exports.renderArmadaOverview(activePayload);
  assert.equal(sb.document.getElementById("tab-armada").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("ov-card-armada").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("tab-armada-count").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("tab-armada-count").textContent, "2");
  assert.equal(sb.document.getElementById("deliver-cargo-ready-dot").classList.contains("hidden"), false);
  assert.match(sb.document.getElementById("deliver-cargo-ready-dot").title, /4 shareable improvements/);
  assert.match(sb.document.getElementById("ov-armada-summary").textContent, /1\/2 online/);
  assert.match(sb.document.getElementById("ov-armada-summary").textContent, /desk leases 3\/10/);
  assert.match(sb.document.getElementById("ov-armada-summary").textContent, /1 quota group cooling/);
  const chipHtml = sb.document.getElementById("ov-armada-nodes-list").innerHTML;
  assert.match(chipHtml, /armada-node-chip is-online/);
  assert.match(chipHtml, /armada-node-chip is-draining/);
  assert.match(chipHtml, /alpha-1/);
  assert.match(chipHtml, /beta-2/);
  assert.match(sb.document.getElementById("ov-workers-tbody").innerHTML, /<span class="host-badge mono" title="Host: alpha-1">alpha-1<\/span>/);
});

test("renderArmadaTab uses 7/5/5 colspans, renders nodes/quota/findings/waves, and escapes XSS", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["armada-nodes-tbody", "tbody"],
      ["armada-quota-list", "div"],
      ["armada-findings-tbody", "tbody"],
      ["armada-waves-tbody", "tbody"],
    ],
  });

  // Empty states verify exact 7/5/5 colspans
  sb.exports.renderArmadaTab({}, [], []);
  assert.match(sb.document.getElementById("armada-nodes-tbody").innerHTML, /colspan="7"/);
  assert.match(sb.document.getElementById("armada-findings-tbody").innerHTML, /colspan="5"/);
  assert.match(sb.document.getElementById("armada-waves-tbody").innerHTML, /colspan="5"/);

  const xss = '<img src=x onerror="alert(1)">';
  const xssScript = "<script>alert(2)</script>";
  const futureIso = new Date(Date.now() + 90_000).toISOString();
  sb.exports.renderArmadaTab(
    {
      nodes: [
        {
          node_id: `node-${xss}`,
          role: xssScript,
          state: "online",
          scopes: [`scope-${xss}`],
          ram_free_gb: 24.5,
          ram_total_gb: 64.0,
          cpu_cores: 16,
          slots_active: 2,
          slots_total: 5,
          toolchain_sha256: "abcdef0123456789",
          latency_ms: 14,
        },
        {
          node_id: "node-drain",
          role: "compute",
          state: "draining",
          ram_free_gb: 8.0,
          ram_total_gb: 32.0,
          cpu_cores: 8,
          slots_active: 1,
          slots_total: 2,
        },
      ],
      quota_groups: [
        {
          account_group: `grp-${xss}`,
          harness: "codex",
          state: "cooldown",
          cooldown_until: futureIso,
          reason: xssScript,
          reported_by_node_id: "node-drain",
        },
      ],
    },
    {
      findings: [
        {
          finding_id: `find-${xss}`,
          root_id: `root-${xss}`,
          problem_id: `prob-${xss}`,
          kind: "obstruction",
          state: "active",
          author_node_id: "node-drain",
          summary: xssScript,
        },
      ],
    },
    {
      waves: [
        {
          wave_id: `wave-${xss}`,
          root_id: `root-${xss}`,
          stage: "merged",
          members: [xssScript, "prob-2", "prob-3"],
          pr_or_batch_ref: "pr#42",
        },
      ],
    }
  );

  const nodesHtml = sb.document.getElementById("armada-nodes-tbody").innerHTML;
  const quotaHtml = sb.document.getElementById("armada-quota-list").innerHTML;
  const findingsHtml = sb.document.getElementById("armada-findings-tbody").innerHTML;
  const wavesHtml = sb.document.getElementById("armada-waves-tbody").innerHTML;

  for (const html of [nodesHtml, quotaHtml, findingsHtml, wavesHtml]) {
    assert.doesNotMatch(html, /<img\b/i);
    assert.doesNotMatch(html, /<script\b/i);
    assert.match(html, /&lt;/);
  }
  assert.match(nodesHtml, /js-armada-drain/);
  assert.match(nodesHtml, /Undrain/);
  assert.match(nodesHtml, /js-armada-revoke/);
  assert.match(nodesHtml, /24\.5\/64\.0 GiB/);
  assert.match(nodesHtml, /2\/5 slots/);
  assert.match(quotaHtml, /Cooling/);
  assert.match(findingsHtml, /badge-err/);
  assert.match(findingsHtml, /obstruction/);
  assert.match(wavesHtml, /3 members/);
  assert.match(wavesHtml, /merged/);
  assert.match(wavesHtml, /badge-ok/);
});

test("updateCargoPackAutoSettings POSTs /api/cargo-pack/settings and syncs all 4 checkboxes", async () => {
  const calls = [];
  const sb = makeSandbox({
    authToken: "tok-cargo-test",
    prefillElements: [
      ["wiz-cargo-auto-update", "input"],
      ["wiz-cargo-share-prompt", "input"],
      ["set-cargo-auto-update", "input"],
      ["set-cargo-share-prompt", "input"],
    ],
    fetchImpl: async (url, opts) => {
      calls.push({ url, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null });
      return jsonResponse(200, {
        ok: true,
        cargo_pack: {
          auto_update: true,
          check_interval_hours: 12,
          share_prompt_enabled: false,
          share_prompt_min_items: 5,
        },
      });
    },
  });

  // Start with opposite states across all 4 checkboxes
  for (const id of ["wiz-cargo-auto-update", "set-cargo-auto-update"]) {
    sb.document.getElementById(id).checked = false;
  }
  for (const id of ["wiz-cargo-share-prompt", "set-cargo-share-prompt"]) {
    sb.document.getElementById(id).checked = true;
  }

  await sb.exports.updateCargoPackAutoSettings({
    auto_update: true,
    check_interval_hours: 12,
    share_prompt_enabled: false,
    share_prompt_min_items: 5,
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].url, "/api/cargo-pack/settings");
  assert.deepEqual(calls[0].body, {
    auto_update: true,
    check_interval_hours: 12,
    share_prompt_enabled: false,
    share_prompt_min_items: 5,
  });

  assert.equal(sb.document.getElementById("wiz-cargo-auto-update").checked, true);
  assert.equal(sb.document.getElementById("set-cargo-auto-update").checked, true);
  assert.equal(sb.document.getElementById("wiz-cargo-share-prompt").checked, false);
  assert.equal(sb.document.getElementById("set-cargo-share-prompt").checked, false);
});

test("boot hydration keeps wide overview layout, hydrates cached overview, and clears cache on reset", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-boot-loader", "div"],
      ["ov-live-content", "div"],
      ["ov-uninit-hero", "div"],
      ["topbar-speed", "div"],
      ["sync-indicator", "span"],
      ["tab-armada", "button"],
      ["ov-card-armada", "article"],
    ],
  });
  const mainEl = sb.document.createElement("main");
  mainEl.className = "main-content";
  const origQS = sb.document.querySelector.bind(sb.document);
  sb.document.querySelector = (sel) => (sel === "main.main-content" ? mainEl : origQS(sel));
  sb.document.body.classList.add("ov-boot-pending");

  // Defaults to wide overview while bootInitialized is unknown (null)
  sb.exports.state.activeTab = "overview";
  sb.exports.state.overview = null;
  sb.exports.state.bootInitialized = null;
  sb.exports.syncOverviewWideLayout();
  assert.equal(mainEl.classList.contains("main-wide-overview"), true);

  // Turns off when explicitly uninitialized or off Overview tab
  sb.exports.state.bootInitialized = false;
  sb.exports.syncOverviewWideLayout();
  assert.equal(mainEl.classList.contains("main-wide-overview"), false);
  sb.exports.state.bootInitialized = null;
  sb.exports.state.activeTab = "settings";
  sb.exports.syncOverviewWideLayout();
  assert.equal(mainEl.classList.contains("main-wide-overview"), false);

  // Hydrates fresh cached overview from sessionStorage and clears boot-pending
  sb.exports.state.activeTab = "overview";
  sb.window.sessionStorage.setItem(
    "lts_overview_cache_v1",
    JSON.stringify({
      ts: Date.now(),
      data: {
        initialized: true,
        has_config: true,
        workspace_root: "/tmp/cached-ws",
        audit: { host: {}, submitter: { handoff: {}, batch: {} }, refresher: {}, workers: [], daemons: { daemons: [] } },
      },
    })
  );
  assert.equal(sb.exports.tryHydrateCachedOverview(), true);
  assert.equal(sb.document.body.classList.contains("ov-boot-pending"), false);
  assert.equal(sb.document.getElementById("ov-boot-loader").classList.contains("hidden"), true);
  assert.equal(mainEl.classList.contains("main-wide-overview"), true);
  assert.equal(sb.document.getElementById("sync-indicator").textContent, "Cached · Syncing...");
  assert.equal(sb.document.getElementById("sync-indicator").classList.contains("is-cached"), true);

  // Workspace reset clears cached overview and bootInitialized
  sb.exports.resetWorkspaceUiState();
  assert.equal(sb.window.sessionStorage.getItem("lts_overview_cache_v1"), null);
  assert.equal(sb.exports.state.bootInitialized, null);
});

test("Problem Solvers per-harness accordions auto-close/open on cooldown set/clear and honor toggle", async () => {
  const uiPrefsCalls = [];
  const sb = makeSandbox({
    authToken: "tok-cd",
    prefillElements: [
      ["ov-workers-tbody", "tbody"],
      ["btn-solvers-auto-collapse", "button"],
    ],
    fetchImpl: async (url, opts) => {
      if (url === "/api/ui-prefs" && opts && opts.method === "POST") {
        const body = JSON.parse(opts.body);
        uiPrefsCalls.push(body);
        return jsonResponse(200, { ok: true, ui_prefs: body });
      }
      return jsonResponse(200, { ok: true });
    },
  });

  const makeOverview = (codexCooling) => ({
    initialized: true,
    has_config: true,
    audit: {
      workers: [
        {
          worker: "a",
          pool: "default",
          harness: "codex",
          state: codexCooling ? "QUOTA_COOLDOWN" : "ACTIVE",
          cooldown: codexCooling ? { remaining_sec: 3000, reason: "quota_hit:usage_limit" } : null,
          active_claims: [],
          flags: [],
          verified_solves_per_hour: { "1h": 5, total: 10 },
        },
        {
          worker: "b",
          pool: "default",
          harness: "codex",
          state: codexCooling ? "QUOTA_COOLDOWN" : "ACTIVE",
          cooldown: codexCooling ? { remaining_sec: 3000, reason: "quota_hit:usage_limit" } : null,
          active_claims: [],
          flags: [],
          verified_solves_per_hour: { "1h": 2, total: 4 },
        },
        {
          worker: "m",
          pool: "claude-code",
          harness: "claude-code",
          state: "ACTIVE",
          cooldown: null,
          active_claims: [],
          flags: [],
          verified_solves_per_hour: { "1h": 8, total: 20 },
        },
      ],
      daemons: { daemons: [] },
    },
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: [{ worker: "a", running: !codexCooling }, { worker: "b", running: !codexCooling }] },
      { name: "claude-code", harness: "claude-code", mode: "cli_dispatch", workers: [{ worker: "m", running: true }] },
    ],
  });

  // 1) Initial load with Auto-Hide ON: cooling codex collapses & closes feed group; active claude-code stays open
  sb.exports.initSolversAutoCollapse();
  sb.exports.renderOverview(makeOverview(true));
  let html = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(html, /solver-group-row is-collapsed is-cooling" data-solver-group="codex"/);
  assert.match(html, /solver-member-row hidden" data-solver-group="codex"/);
  assert.match(html, /Resume All/);
  assert.match(html, /14 closed/);
  assert.match(html, /solver-group-row" data-solver-group="claude-code"/);
  assert.match(html, /solver-member-row" data-solver-group="claude-code"/);
  assert.equal(sb.exports.state.closedFeedGroups.has("solver:codex"), true);

  // 2) Manual expand survives re-render while still cooling
  sb.exports.toggleSolverHarnessGroup("codex");
  assert.equal(sb.exports.state.solverCollapsedHarnesses.has("codex"), false);
  sb.exports.renderOverview(makeOverview(true));
  html = sb.document.getElementById("ov-workers-tbody").innerHTML;
  assert.match(html, /solver-group-row is-cooling" data-solver-group="codex"/);
  assert.match(html, /solver-member-row" data-solver-group="codex"/);

  // 3) Re-collapse, then cooldown clear auto-opens codex and removes solver:codex from closedFeedGroups
  sb.exports.toggleSolverHarnessGroup("codex");
  assert.equal(sb.exports.state.solverCollapsedHarnesses.has("codex"), true);
  sb.exports.renderOverview(makeOverview(false));
  assert.equal(sb.exports.state.solverCollapsedHarnesses.has("codex"), false);
  assert.equal(sb.exports.state.closedFeedGroups.has("solver:codex"), false);

  // 4) Entering cooldown again auto-closes codex
  sb.exports.renderOverview(makeOverview(true));
  assert.equal(sb.exports.state.solverCollapsedHarnesses.has("codex"), true);
  assert.equal(sb.exports.state.closedFeedGroups.has("solver:codex"), true);

  // 5) Turning Auto-Hide OFF persists via /api/ui-prefs and stops auto-opening on clear
  sb.exports.toggleSolversAutoCollapse();
  await flushMicrotasks();
  assert.equal(sb.exports.state.solversAutoCollapseCooldown, false);
  assert.equal(sb.document.getElementById("btn-solvers-auto-collapse").textContent, "Cooldown Auto-Hide: Off");
  assert.deepEqual(uiPrefsCalls, [{ solvers_auto_collapse_cooldown: false }]);
  sb.exports.renderOverview(makeOverview(false));
  assert.equal(sb.exports.state.solverCollapsedHarnesses.has("codex"), true);
});

test("topbar does not show Partial or Start Missing for auto-restarting or cooling workers", () => {
  const sb = makeSandbox({
    extraTestExports: ["renderTopbar"],
    prefillElements: [
      ["topbar-status", "span"],
      ["btn-daemons-toggle", "button"],
      ["btn-fleet-stop-all", "button"],
      ["btn-pause-toggle", "button"],
    ],
  });
  sb.document.getElementById("btn-daemons-toggle").dataset = {};
  const makeTopbarOverview = ({ staleP = false, coolingCount = 0, suppressed = [], hygieneRunning = true } = {}) => {
    const codexWorkers = Array.from({ length: 12 }, (_, i) => {
      const id = String.fromCharCode(97 + i);
      const isCooling = i < coolingCount;
      return { worker: id, mode: "cli_dispatch", running: !isCooling, stale: false, cooling_down: isCooling };
    });
    const claudeWorkers = Array.from({ length: 12 }, (_, i) => {
      const id = String.fromCharCode(109 + i);
      const isDownP = id === "p" && staleP;
      return { worker: id, mode: "cli_dispatch", running: !isDownP, stale: isDownP, cooling_down: false };
    });
    const runningCodex = codexWorkers.filter((w) => w.running).length;
    const runningClaude = claudeWorkers.filter((w) => w.running).length;
    return {
      has_config: true,
      initialized: true,
      audit: {
        daemons: {
          expected_count: 14,
          running_count: hygieneRunning ? 14 : 13,
          all_running: hygieneRunning,
          daemons: [{ name: "hygiene", running: hygieneRunning }],
        },
        hygiene: {
          auth_waiting_pools: {},
          suppressed_workers: suppressed,
        },
        cooldowns: { cooling_worker_ids: [] },
        workers: [],
      },
      pools: [
        { name: "default", harness: "codex", mode: "cli_dispatch", binary_available: true, running_count: runningCodex, workers: codexWorkers },
        { name: "claude-code", harness: "claude-code", mode: "cli_dispatch", binary_available: true, running_count: runningClaude, workers: claudeWorkers },
      ],
    };
  };

  // 1) Transient stale worker while hygiene is running -> Running + restarting 1, button stays Stop Fleet
  sb.exports.renderTopbar(makeTopbarOverview({ staleP: true }));
  let pill = sb.document.getElementById("topbar-status");
  let btn = sb.document.getElementById("btn-daemons-toggle");
  assert.ok(pill.innerHTML.includes("Running (14/14 services · 23/24 solvers · restarting 1)"), pill.innerHTML);
  assert.equal(pill.className, "status-pill status-ok");
  assert.equal(btn.textContent, "Stop Fleet");

  // 2) Quota cooldown workers -> Running + 12 cooling, button stays Stop Fleet
  sb.exports.renderTopbar(makeTopbarOverview({ coolingCount: 12 }));
  pill = sb.document.getElementById("topbar-status");
  btn = sb.document.getElementById("btn-daemons-toggle");
  assert.ok(pill.innerHTML.includes("Running (14/14 services · 12/24 solvers · 12 cooling)"), pill.innerHTML);
  assert.equal(pill.className, "status-pill status-ok");
  assert.equal(btn.textContent, "Stop Fleet");

  // 3) Suppressed stale worker -> genuinely actionable Partial + Start Missing
  sb.exports.renderTopbar(makeTopbarOverview({ staleP: true, suppressed: ["claude-code:p"] }));
  pill = sb.document.getElementById("topbar-status");
  btn = sb.document.getElementById("btn-daemons-toggle");
  assert.ok(pill.innerHTML.includes("Partial (14/14 services · 23/24 solvers)"), pill.innerHTML);
  assert.equal(pill.className, "status-pill status-warn");
  assert.equal(btn.textContent, "Start Missing");
  assert.ok(btn.title.includes("1 solver"), btn.title);
});

test("Quit button directly calls POST /api/shutdown and handles failure cleanly", async () => {
  const mkResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  });

  const baseEls = [
    ["btn-quit-gui", "button"],
    ["sync-indicator", "span"],
    ["disconnect-banner", "div"],
    ["disconnect-banner-title", "strong"],
    ["disconnect-banner-text", "span"],
    ["btn-reconnect-retry", "button"],
  ];

  // 1) First click fails -> button re-enables with label "Quit", app stays open
  // 2) Second click succeeds -> stops and closes window with no modal or confirm prompt
  const calls = [];
  let failFirst = true;
  const sb = makeSandbox({
    authToken: "tok-quit",
    prefillElements: baseEls,
    fetchImpl: async (url, opts = {}) => {
      if (url.includes("/api/shutdown")) {
        calls.push(JSON.parse(opts.body || "{}"));
        if (failFirst) {
          failFirst = false;
          return mkResp(200, { ok: false, stopping: false, error: "worker-x busy" });
        }
        return mkResp(200, { ok: true, stopping: true });
      }
      return mkResp(200, { ok: true });
    },
    extraTestExports: ["bindEvents"],
  });
  let closeCalls = 0;
  sb.window.close = () => {
    closeCalls += 1;
  };
  sb.exports.bindEvents();
  const quitBtn = sb.document.getElementById("btn-quit-gui");

  await quitBtn.dispatchEvent({ type: "click" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], {});
  assert.equal(quitBtn.disabled, false);
  assert.equal(quitBtn.textContent, "Quit");
  assert.equal(closeCalls, 0);

  await quitBtn.dispatchEvent({ type: "click" });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1], {});
  assert.equal(quitBtn.disabled, true);
  assert.equal(closeCalls, 1);
  assert.equal(sb.document.getElementById("disconnect-banner-title").textContent, "LeftToSolve Fleet Stopped");
});

test("serviceDisplayMeta and renderDaemonList label shared MCP server without Unconfigured badge", () => {
  const sb = makeSandbox({
    prefillElements: [["ov-daemons-list", "div"]],
    extraTestExports: ["serviceDisplayMeta", "renderDaemonList"],
  });
  const mcpMeta = sb.exports.serviceDisplayMeta("mcp", "mcp");
  assert.equal(mcpMeta.label, "Shared MCP Server");
  assert.equal(sb.exports.serviceDisplayMeta("submitter", "submitter").label, "Proof Submitter #1");
  const container = sb.document.getElementById("ov-daemons-list");
  sb.exports.renderDaemonList(
    container,
    [
      { name: "submitter", kind: "submitter", configured: true, running: true },
      { name: "mcp", kind: "mcp", configured: false, running: true },
      { name: "submitter-5", kind: "submitter", configured: false, running: true },
      { name: "submitter-8", kind: "submitter", configured: false, running: true, draining: true },
    ],
    {},
    { initialized: true }
  );
  const rows = container.innerHTML.split('<div class="daemon-row"').slice(1);
  assert.equal(rows.length, 4);
  assert.match(rows[0], /Proof Submitter #1/);
  assert.match(rows[1], /Shared MCP Server/);
  assert.match(rows[1], /shared by AI solvers/);
  assert.doesNotMatch(rows[1], /Unconfigured/);
  assert.match(rows[2], /Proof Submitter #5/);
  assert.match(rows[2], /Unconfigured/);
  assert.match(rows[3], /Proof Submitter #8/);
  assert.match(rows[3], /badge badge-muted[^>]*>Draining<\/span>/);
  assert.doesNotMatch(rows[3], /Unconfigured/);
});

test("readSettingsFormPayload preserves independent overseer and blind critic model/effort settings", () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const ovDetailsMatch = indexHtml.match(/<details[^>]*id="set-details-overseer"[\s\S]*?<\/details>/);
  assert.ok(ovDetailsMatch, "index.html must contain #set-details-overseer");
  const ovHtml = ovDetailsMatch[0];
  for (const val of ["xhigh", "high", "medium", "low", "max", "ultra", "persistent"]) {
    assert.ok(
      !new RegExp(`<option[^>]+value="${val}"`, "i").test(ovHtml),
      `#set-details-overseer must not hardcode effort option value="${val}"`
    );
  }
  assert.match(ovHtml, /<select[^>]+id="set-critic-model-claude"[^>]+data-model-effort-harness="claude-code"[^>]+data-effort-target="set-critic-effort-claude"/);
  assert.match(ovHtml, /<select[^>]+id="set-critic-model-codex"[^>]+data-model-effort-harness="codex"[^>]+data-effort-target="set-critic-effort-codex"/);

  const sb = makeSandbox({
    prefillElements: [
      ["set-ov-model-codex", "select"],
      ["set-ov-model-claude", "select"],
      ["set-ov-effort-codex", "select"],
      ["set-ov-effort-claude", "select"],
      ["set-critic-model-claude", "select"],
      ["set-critic-effort-claude", "select"],
      ["set-critic-model-codex", "select"],
      ["set-critic-effort-codex", "select"],
      ["set-pools-list", "div"],
      ["settings-reload-banner", "div"],
    ],
    extraTestExports: ["populateSettingsForm", "buildEffortOptionsHtml", "bindEvents"],
  });
  sb.exports.state.harnessModels = {
    codex: {
      harness: "codex",
      effort_supported: true,
      supported_efforts: ["low", "medium", "high", "xhigh", "max", "ultra", "persistent"],
      models: [
        { id: "gpt-6.3-astra", label: "GPT-6.3-Astra", efforts: ["low", "medium", "high", "xhigh", "max", "ultra", "persistent"] },
        { id: "gpt-lite", label: "GPT Lite", efforts: ["low", "medium"] },
      ],
    },
    "claude-code": {
      harness: "claude-code",
      effort_supported: true,
      supported_efforts: ["low", "medium", "high", "xhigh", "max"],
      models: [
        { id: "claude-fable-5-2", label: "Fable 5.2", efforts: ["low", "medium", "high", "xhigh", "max"] },
      ],
    },
  };
  sb.exports.state.settings = {
    has_config: true,
    config_version: "v-test",
    config: {
      github_handle: "tester",
      aggressiveness: "balanced",
      pools: [{ name: "default", harness: "codex", model: "default", effort: "high", workers: 1, tier: "any" }],
      overseer: {
        per_harness: true,
        models: { codex: "gpt-6.3-astra", "claude-code": "claude-fable-5-2" },
        efforts: { codex: "max", "claude-code": "xhigh" },
        critic_models: { "claude-code": "claude-fable-5-2", codex: "gpt-6.3-astra" },
        critic_efforts: { "claude-code": "max", codex: "persistent" },
      },
    },
    validation_bounds: { pools: { workers: { min: 1, max: 64 } } },
  };
  sb.exports.state.settingsPools = [{ name: "default", harness: "codex", model: "default", effort: "high", workers: 1, tier: "any" }];
  sb.exports.populateSettingsForm(sb.exports.state.settings);

  // All 4 Settings effort dropdowns match single-source buildEffortOptionsHtml (no blank max/persistent)
  assert.equal(
    sb.document.getElementById("set-ov-effort-codex").innerHTML,
    sb.exports.buildEffortOptionsHtml("codex", "gpt-6.3-astra", "max").html
  );
  assert.equal(
    sb.document.getElementById("set-ov-effort-claude").innerHTML,
    sb.exports.buildEffortOptionsHtml("claude-code", "claude-fable-5-2", "xhigh").html
  );
  assert.equal(
    sb.document.getElementById("set-critic-effort-claude").innerHTML,
    sb.exports.buildEffortOptionsHtml("claude-code", "claude-fable-5-2", "max").html
  );
  assert.equal(
    sb.document.getElementById("set-critic-effort-codex").innerHTML,
    sb.exports.buildEffortOptionsHtml("codex", "gpt-6.3-astra", "persistent").html
  );
  assert.equal(sb.document.getElementById("set-ov-effort-codex").value, "max");
  assert.equal(sb.document.getElementById("set-critic-effort-claude").value, "max");
  assert.equal(sb.document.getElementById("set-critic-effort-codex").value, "persistent");

  const payloadMax = sb.exports.readSettingsFormPayload();
  assert.equal(payloadMax.overseer.efforts.codex, "max");
  assert.equal(payloadMax.overseer.critic_efforts["claude-code"], "max");
  assert.equal(payloadMax.overseer.critic_efforts.codex, "persistent");

  // Switching model to one with fewer supported efforts clamps effort via syncHarnessModelEffortPair
  sb.exports.bindEvents();
  const ovCodexModel = sb.document.getElementById("set-ov-model-codex");
  ovCodexModel.setAttribute("data-model-effort-harness", "codex");
  ovCodexModel.setAttribute("data-effort-target", "set-ov-effort-codex");
  ovCodexModel.matches = (sel) => sel === "[data-model-effort-harness][data-effort-target]";
  ovCodexModel.value = "gpt-lite";
  sb.document.dispatchEvent({ type: "change", target: ovCodexModel });
  assert.equal(sb.document.getElementById("set-ov-effort-codex").value, "default");

  sb.document.getElementById("set-ov-model-codex").value = "gpt-6.3-astra";
  sb.document.getElementById("set-ov-model-claude").value = "claude-fable-5-2";
  sb.document.getElementById("set-ov-effort-codex").value = "xhigh";
  sb.document.getElementById("set-ov-effort-claude").value = "medium";
  sb.document.getElementById("set-critic-model-claude").value = "claude-fable-5-2";
  sb.document.getElementById("set-critic-effort-claude").value = "xhigh";
  sb.document.getElementById("set-critic-model-codex").value = "gpt-6.3-astra";
  sb.document.getElementById("set-critic-effort-codex").value = "high";
  const payload = sb.exports.readSettingsFormPayload();
  assert.ok(payload);
  assert.deepEqual(payload.overseer.models, { codex: "gpt-6.3-astra", "claude-code": "claude-fable-5-2" });
  assert.deepEqual(payload.overseer.efforts, { codex: "xhigh", "claude-code": "medium" });
  assert.deepEqual(payload.overseer.critic_models, { "claude-code": "claude-fable-5-2", codex: "gpt-6.3-astra" });
  assert.deepEqual(payload.overseer.critic_efforts, { "claude-code": "xhigh", codex: "high" });
});

test("Overview free canvas auto-reflows collisions on open/resize and magnetically snaps drag/resize edges", () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const midGridMatch = indexHtml.match(/<div class="ov-deck-mid-grid">([\s\S]*?)<!-- Window 8: Armada Nodes/);
  assert.ok(midGridMatch, "index.html must contain .ov-deck-mid-grid");
  const midGridHtml = midGridMatch[1];
  assert.ok(midGridHtml.indexOf('data-win-id="resources"') < midGridHtml.indexOf('data-win-id="pools"'));
  assert.ok(midGridHtml.indexOf('data-win-id="pools"') < midGridHtml.indexOf('data-win-id="pipeline"'));
  assert.ok(indexHtml.indexOf('data-win-id="health"') < indexHtml.indexOf('data-win-id="solvers"'));

  const sb = makeSandbox({
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["ov-rail-overseers", "aside"],
      ["ov-rail-solvers", "aside"],
      ["ov-pools-list", "div"],
      ["ov-card-pools", "article"],
      ["ov-solvers-subtitle", "span"],
      ["btn-ov-configure-pools", "button"],
      ["btn-reset-layout", "button"],
    ],
  });
  const liveContent = sb.document.getElementById("ov-live-content");
  liveContent.getBoundingClientRect = () => ({ left: 0, top: 0, width: 2560, height: 1400 });
  const deck = sb.document.getElementById("ov-center-deck");
  const winHeights = new Map([
    ["health", 620],
    ["solvers", 400],
    ["pools", 211],
    ["hero-internal", 278],
    ["hero-external", 274],
    ["resources", 235],
    ["pipeline", 485],
    ["rail-overseers", 325],
    ["rail-solvers", 942],
  ]);
  const winEls = new Map();
  for (const wid of ["hero-internal", "hero-external", "resources", "pipeline", "services", "pools", "solvers", "health", "activity", "uploads"]) {
    const el = sb.document.createElement("article");
    el.className = "card ov-win";
    el.setAttribute("data-win-id", wid);
    el.getBoundingClientRect = () => ({ left: 0, top: 0, width: 500, height: winHeights.get(wid) || 0 });
    deck.appendChild(el);
    winEls.set(wid, el);
  }
  const railOv = sb.document.getElementById("ov-rail-overseers");
  railOv.getBoundingClientRect = () => ({ left: 0, top: 0, width: 420, height: winHeights.get("rail-overseers") });
  winEls.set("rail-overseers", railOv);
  const railSv = sb.document.getElementById("ov-rail-solvers");
  railSv.getBoundingClientRect = () => ({ left: 0, top: 0, width: 420, height: winHeights.get("rail-solvers") });
  winEls.set("rail-solvers", railSv);

  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: {
      pools: { x: 2, y: 0, w: 701, h: 211, z: 1 },
      "hero-internal": { x: 0, y: 224, w: 395, h: 278, z: 2 },
      "hero-external": { x: 401, y: 223, w: 300, h: 274, z: 3 },
      resources: { x: 6, y: 511, w: 700, h: 235, z: 4 },
      pipeline: { x: 3, y: 758, w: 705, h: 485, z: 5 },
      health: { x: 717, y: 0, w: 1089, h: null, z: 6 },
      solvers: { x: 717, y: 499, w: 1100, h: null, z: 7 },
      "rail-overseers": { x: 1820, y: 0, w: 420, h: 325, z: 8 },
      "rail-solvers": { x: 1828, y: 329, w: 420, h: 942, z: 9 },
    },
  };

  // Auto-reflow pushes colliding solvers below expanded auto-height health (620 + 12 = 632) without mutating saved y=499
  sb.exports.applyOverviewLayout({ persist: false });
  assert.equal(winEls.get("health").style.getPropertyValue("--wy"), "0px");
  assert.equal(winEls.get("solvers").style.getPropertyValue("--wy"), "632px");
  assert.equal(winEls.get("resources").style.getPropertyValue("--wy"), "511px");
  assert.equal(winEls.get("rail-overseers").style.getPropertyValue("--wy"), "0px");
  assert.equal(winEls.get("rail-solvers").style.getPropertyValue("--wy"), "329px");
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.y, 499);

  // Shrinking health back to 487 automatically restores solvers to saved y=499
  winHeights.set("health", 487);
  sb.exports.reflowFreeCanvasPositions();
  assert.equal(winEls.get("solvers").style.getPropertyValue("--wy"), "499px");

  // Re-expand health and test magnetic drag snapping (edge-align & 12px gap) + Alt bypass
  winHeights.set("health", 620);
  sb.exports.reflowFreeCanvasPositions();
  assert.equal(winEls.get("solvers").style.getPropertyValue("--wy"), "632px");
  // x=725 is 5px from pipeline right+12 (720) vs 8px from health left (717), so closest snap is 720
  const snappedGap = sb.exports.snapDragPosition("solvers", 725, 625, 1100, 400, { altKey: false, canvasW: 2560 });
  assert.equal(snappedGap.x, 720);
  assert.equal(snappedGap.y, 632);
  assert.equal(snappedGap.snappedX, true);
  assert.equal(snappedGap.snappedY, true);
  // With only health as sibling, x=725 snaps directly to health's left edge (717)
  const snappedEdge = sb.exports.snapDragPosition("solvers", 725, 625, 1100, 400, {
    altKey: false,
    canvasW: 2560,
    siblings: [{ id: "health", x: 717, y: 0, w: 1089, h: 620 }],
  });
  assert.equal(snappedEdge.x, 717);
  assert.equal(snappedEdge.y, 632);
  const bypassed = sb.exports.snapDragPosition("solvers", 725, 625, 1100, 400, { altKey: true, canvasW: 2560 });
  assert.equal(bypassed.x, 725);
  assert.equal(bypassed.y, 625);
  assert.equal(bypassed.snappedX, false);
  assert.equal(bypassed.snappedY, false);

  // Magnetic resize snapping + horizontal-only keeps h: null
  // With rail-solvers at x=1828, right edge 717+1096=1813 is 3px from rail-solvers left-12 (1816) -> w=1099
  const rHorizGap = sb.exports.snapResizeEdges(
    "solvers",
    "e",
    { x: 717, y: 632, w: 1096, h: null, hasCustomH: false },
    { altKey: false, canvasW: 2560 }
  );
  assert.equal(rHorizGap.w, 1099);
  assert.equal(rHorizGap.h, null);
  // With only health as sibling, right edge snaps flush to health right (1806 -> w=1089)
  const rHoriz = sb.exports.snapResizeEdges(
    "solvers",
    "e",
    { x: 717, y: 632, w: 1096, h: null, hasCustomH: false },
    { altKey: false, canvasW: 2560, siblings: [{ id: "health", x: 717, y: 0, w: 1089, h: 620 }] }
  );
  assert.equal(rHoriz.w, 1089);
  assert.equal(rHoriz.h, null);
  const rVert = sb.exports.snapResizeEdges(
    "health",
    "s",
    { x: 717, y: 0, w: 1089, h: 615, hasCustomH: true },
    { altKey: false, canvasW: 2560 }
  );
  assert.equal(rVert.h, 620);

  // Regression: moving a tall auto-height window overlapping top windows & grazing rails never scatters them or mutates saved y
  winHeights.set("solvers", 1500);
  sb.exports.state.overviewLayout.windows.solvers.y = 200;
  sb.exports.state.overviewLayout.windows.solvers.x = 740;
  sb.exports.applyOverviewLayout({ persist: false });
  assert.equal(winEls.get("health").style.getPropertyValue("--wy"), "0px");
  assert.equal(winEls.get("rail-overseers").style.getPropertyValue("--wy"), "0px");
  assert.equal(winEls.get("rail-solvers").style.getPropertyValue("--wy"), "329px");
  assert.equal(sb.exports.state.overviewLayout.windows.health.y, 0);
  assert.equal(sb.exports.state.overviewLayout.windows["rail-overseers"].y, 0);
  assert.equal(sb.exports.state.overviewLayout.windows["rail-solvers"].y, 329);
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.y, 200);

  // renderPoolsList renders separate labeled Solvers & Overseer rows with resolved default_model
  sb.exports.state.harnessModels = {
    codex: {
      default_model: "gpt-6.3-astra",
      effort_supported: true,
      supported_efforts: ["low", "medium", "high", "xhigh"],
      models: [{ id: "gpt-6.3-astra", label: "GPT-6.3-Astra", efforts: ["low", "medium", "high", "xhigh"] }],
    },
    "claude-code": {
      default_model: "claude-opus-5-6",
      effort_supported: true,
      supported_efforts: ["low", "medium", "high", "xhigh"],
      models: [{ id: "claude-opus-5-6", label: "Opus 5.6", efforts: ["low", "medium", "high", "xhigh"] }],
    },
  };
  sb.exports.renderPoolsList({
    has_config: true,
    initialized: true,
    pools: [
      { name: "default", harness: "codex", model: "default", effort: "high", workers: 12, running_count: 0, worker_names: ["a"] },
      { name: "claude-code", harness: "claude-code", model: "claude-opus-5-6", effort: "high", workers: 12, running_count: 0, worker_names: ["m"] },
    ],
    overseers_runtime: {
      overseers: [
        { harness: "codex", running: false, model: "default", effort: "xhigh" },
        { harness: "claude-code", running: false, model: "claude-opus-5-6", effort: "xhigh" },
      ],
    },
    audit: { workers: [] },
  });
  const poolsHtml = sb.document.getElementById("ov-pools-list").innerHTML;
  assert.match(poolsHtml, /<span class="pool-control-lbl">Solvers<\/span>/);
  assert.match(poolsHtml, /<span class="pool-control-lbl">Overseer<\/span>/);
  assert.match(poolsHtml, /js-overseer-quick-model"[^>]*data-overseer-harness="codex"[^>]*>[\s\S]*?<option value="default" selected>App default \(GPT-6\.3-Astra\)<\/option>/);
  assert.match(poolsHtml, /js-overseer-quick-model"[^>]*data-overseer-harness="claude-code"[^>]*>[\s\S]*?<option value="claude-opus-5-6" selected>/);
  assert.match(poolsHtml, /title="Overseer \(stopped\) — model and effort are configured independently of solver pools"/);
  assert.match(poolsHtml, /js-pool-quick-effort"[^>]*data-pool="default"/);
  assert.match(poolsHtml, /js-overseer-quick-effort"[^>]*data-overseer-harness="codex"/);
  assert.match(poolsHtml, /js-overseer-quick-effort"[^>]*data-overseer-harness="claude-code"/);
  assert.match(poolsHtml, /data-overseer-harness="codex"[^>]*data-prev="xhigh"[^>]*>[\s\S]*?<option value="xhigh" selected>/);
});

test("Save Layout button sits left of Reset Layout, saves preference, and Reset restores saved before app default", async () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const saveIdx = indexHtml.indexOf('id="btn-save-layout"');
  const resetIdx = indexHtml.indexOf('id="btn-reset-layout"');
  assert.ok(saveIdx > 0 && resetIdx > saveIdx, "btn-save-layout must appear left of btn-reset-layout");

  const posted = [];
  const sb = makeSandbox({
    authToken: "tok-harness",
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["ov-rail-overseers", "aside"],
      ["ov-rail-solvers", "aside"],
      ["btn-save-layout", "button"],
      ["btn-reset-layout", "button"],
    ],
    fetchImpl: async (url, opts = {}) => {
      if (String(url).includes("/api/ui-prefs") && opts.method === "POST") {
        const body = JSON.parse(opts.body || "{}");
        posted.push(body);
        return { ok: true, status: 200, json: async () => ({ ok: true, ui_prefs: body }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  const liveLayout = {
    mode: "free",
    windows: {
      health: { x: 516, y: 596, w: 1480, h: null, z: 21 },
      solvers: { x: 516, y: 1146, w: 1480, h: null, z: 27 },
    },
  };
  sb.exports.state.overviewLayout = liveLayout;
  sb.exports.state.railLeftW = 360;
  sb.exports.state.railRightW = 420;
  const snap = sb.exports.saveOverviewLayout({ persist: true });
  assert.equal(snap.rail_left_w, 360);
  assert.equal(snap.rail_right_w, 420);
  assert.equal(snap.overview_layout.windows.health.y, 596);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(sb.document.getElementById("btn-save-layout").classList.contains("is-saved"), true);
  assert.equal(sb.document.getElementById("btn-save-layout").textContent, "Saved ✓");

  // Mutate layout, then first Reset restores saved layout
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: { health: { x: 100, y: 200, w: 900, h: null, z: 5 } },
  };
  sb.exports.state.railLeftW = 500;
  const firstReset = sb.exports.resetOverviewLayout({ persist: true });
  assert.equal(firstReset, "saved");
  assert.equal(sb.exports.state.overviewLayout.windows.health.x, 516);
  assert.equal(sb.exports.state.railLeftW, 360);

  // Second Reset (when current already matches saved) resets to built-in default {}
  const secondReset = sb.exports.resetOverviewLayout({ persist: true });
  assert.equal(secondReset, "default");
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.overviewLayout)), {});
  assert.equal(sb.exports.state.railLeftW, null);

  // Server hydration restores saved_overview_layout cleanly
  sb.exports.applyServerUiPrefs({
    saved_overview_layout: {
      overview_layout: liveLayout,
      rail_left_w: 380,
      rail_left_gap: 0,
      rail_left_h: null,
      rail_right_w: 410,
      rail_right_gap: 0,
      rail_right_h: null,
    },
  });
  assert.equal(sb.exports.state.savedOverviewLayout.rail_left_w, 380);
  assert.equal(sb.exports.state.savedOverviewLayout.rail_right_w, 410);
});

test("Prompts page shows all-auto banner and collapses CLI prompts; mixed mode isolates manual items and expands details on jump", async () => {
  const prefill = [
    ["prompts-uninit-card", "div"],
    ["prompts-live-content", "article"],
    ["prompts-all-auto-banner", "div"],
    ["prompts-all-auto-title", "strong"],
    ["prompts-all-auto-desc", "span"],
    ["btn-prompts-all-auto-start", "button"],
    ["btn-prompts-goto-overview", "button"],
    ["prompts-launch-guide", "div"],
    ["prompts-guide-folder-title", "strong"],
    ["prompts-guide-folder-desc", "p"],
    ["prompts-launch-steps", "div"],
    ["prompts-guide-overseer-title", "strong"],
    ["prompts-guide-overseer-text", "p"],
    ["prompts-guide-solvers-text", "p"],
    ["prompts-dir-path", "div"],
    ["prompts-workspace-path", "code"],
    ["btn-prompts-copy-ws", "button"],
    ["prompts-card-subtitle", "p"],
    ["prompt-overseer-card", "div"],
    ["prompts-overseer-badge", "span"],
    ["prompts-overseer-desc", "p"],
    ["btn-copy-overseer", "button"],
    ["btn-toggle-overseer-preview", "button"],
    ["overseer-prompt-preview", "pre"],
    ["prompts-overseer-by-harness", "div"],
    ["prompts-auto-launch-bar", "div"],
    ["prompts-auto-status", "span"],
    ["prompts-auto-desc", "p"],
    ["btn-prompts-start-solvers", "button"],
    ["btn-prompts-stop-solvers", "button"],
    ["prompts-solvers-header", "div"],
    ["prompts-solvers-heading", "span"],
    ["prompts-solvers-subtext", "span"],
    ["prompts-solver-grid", "div"],
    ["prompts-cli-reference-details", "details"],
    ["prompts-cli-reference-summary", "summary"],
    ["prompts-cli-overseer-grid", "div"],
    ["prompts-cli-solver-grid", "div"],
  ];
  const sb = makeSandbox({ prefillElements: prefill });
  sb.exports.state.overview = {
    initialized: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", configured_workers: 1, running_count: 1, worker_names: ["a"] },
      { name: "antigravity", harness: "antigravity", mode: "cli_dispatch", configured_workers: 1, running_count: 0, worker_names: ["y"] },
    ],
    audit: {
      workers: [
        { worker: "a", pool: "default", harness: "codex", running: true },
        { worker: "y", pool: "antigravity", harness: "antigravity", running: false },
      ],
      daemons: [],
    },
  };
  sb.exports.state.prompts = {
    out_dir: "ws/prompts/ready",
    aggressiveness: "balanced",
    overseer: { exists: true, content: "combined" },
    overseer_by_harness: {
      codex: { exists: true, name: "overseer-codex.md", workers: ["a"], content: "ov codex" },
      antigravity: { exists: true, name: "overseer-antigravity.md", workers: ["y"], content: "ov agy" },
    },
    solvers: [
      { worker: "a", pool: "default", harness: "codex", exists: true, content: "solve a" },
      { worker: "y", pool: "antigravity", harness: "antigravity", exists: true, content: "solve y" },
    ],
  };
  const cliDet = sb.document.getElementById("prompts-cli-reference-details");
  cliDet.open = false;

  // All-auto mode: banner visible, combined overseer hidden, manual grid empty, CLI templates collapsed
  sb.exports.renderPrompts(sb.exports.state.prompts);
  assert.equal(sb.document.getElementById("prompts-all-auto-banner").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("prompt-overseer-card").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("prompts-launch-steps").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("prompts-solver-grid").innerHTML, "");
  assert.equal(cliDet.classList.contains("hidden"), false);
  assert.equal(cliDet.open, false);
  assert.match(sb.document.getElementById("prompts-cli-reference-summary").textContent, /2 CLI solvers/);
  assert.match(sb.document.getElementById("prompts-cli-solver-grid").innerHTML, /solver-y\.md/);

  // Mixed mode (codex CLI + generic-mcp manual): manual only at top, combined hidden, CLI collapsed
  sb.exports.state.overview.pools.push({
    name: "mcp",
    harness: "generic-mcp",
    mode: "mcp_attached",
    configured_workers: 1,
    running_count: 0,
    worker_names: ["z"],
  });
  sb.exports.state.prompts.overseer_by_harness["generic-mcp"] = {
    exists: true,
    name: "overseer-generic-mcp.md",
    workers: ["z"],
    content: "ov mcp",
  };
  sb.exports.state.prompts.solvers.push({
    worker: "z",
    pool: "mcp",
    harness: "generic-mcp",
    exists: true,
    content: "solve z",
  });
  sb.exports.renderPrompts(sb.exports.state.prompts);
  assert.equal(sb.document.getElementById("prompts-all-auto-banner").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("prompt-overseer-card").classList.contains("hidden"), true);
  assert.match(sb.document.getElementById("prompts-overseer-by-harness").innerHTML, /overseer-generic-mcp\.md/);
  assert.doesNotMatch(sb.document.getElementById("prompts-overseer-by-harness").innerHTML, /overseer-codex\.md/);
  assert.match(sb.document.getElementById("prompts-solver-grid").innerHTML, /solver-z\.md/);
  assert.doesNotMatch(sb.document.getElementById("prompts-solver-grid").innerHTML, /solver-a\.md/);
  assert.match(sb.document.getElementById("prompts-cli-solver-grid").innerHTML, /solver-a\.md/);
  assert.match(sb.document.getElementById("prompts-cli-reference-summary").textContent, /Automatic CLI Pools/);
  assert.equal(sb.document.getElementById("prompts-launch-steps").classList.contains("hidden"), false);
});

test("Settings Antigravity Overseer model and effort pair populates and serializes independently", () => {
  const prefill = [
    ["set-ov-model-codex", "select"],
    ["set-ov-effort-codex", "select"],
    ["set-ov-model-claude", "select"],
    ["set-ov-effort-claude", "select"],
    ["set-ov-model-antigravity", "select"],
    ["set-ov-effort-antigravity", "select"],
    ["set-critic-model-claude", "select"],
    ["set-critic-effort-claude", "select"],
    ["set-critic-model-codex", "select"],
    ["set-critic-effort-codex", "select"],
    ["set-critic-model-antigravity", "select"],
    ["set-critic-effort-antigravity", "select"],
    ["set-pools-list", "div"],
  ];
  const sb = makeSandbox({ prefillElements: prefill });
  sb.exports.state.harnessModels = {
    antigravity: {
      harness: "antigravity",
      source: "agy-cli:models",
      effort_supported: true,
      supported_efforts: ["low", "medium", "high", "xhigh"],
      models: [
        { id: "gemini-4-neon", label: "Gemini Neon", efforts: ["low", "medium", "high", "xhigh"] },
        { id: "gemini-pro-orchestrator-neon", label: "Orchestrator (Neon)", efforts: [] },
      ],
    },
  };
  const cfgData = {
    config: {
      schema_version: 2,
      pools: [{ name: "default", harness: "antigravity", model: "gemini-4-neon", effort: "high", workers: 2, tier: "any" }],
      overseer: {
        models: { antigravity: "gemini-4-neon" },
        efforts: { antigravity: "xhigh" },
        critic_models: { antigravity: "gemini-4-neon" },
        critic_efforts: { antigravity: "high" },
      },
      backend: { provider: "local", fallback_local: true, nodes: [] },
      tools: {},
      resources: {},
      submission: {},
      discovery: {},
      hygiene: {},
    },
  };
  sb.exports.state.settings = cfgData;
  sb.exports.populateSettingsForm(cfgData);
  assert.equal(sb.document.getElementById("set-ov-model-antigravity").value, "gemini-4-neon");
  assert.equal(sb.document.getElementById("set-ov-effort-antigravity").value, "xhigh");
  assert.equal(sb.document.getElementById("set-critic-model-antigravity").value, "gemini-4-neon");
  assert.equal(sb.document.getElementById("set-critic-effort-antigravity").value, "high");
  const payload = sb.exports.readSettingsFormPayload();
  assert.equal(payload.overseer.models.antigravity, "gemini-4-neon");
  assert.equal(payload.overseer.efforts.antigravity, "xhigh");
  assert.equal(payload.overseer.critic_models.antigravity, "gemini-4-neon");
  assert.equal(payload.overseer.critic_efforts.antigravity, "high");
});

test("UNCONFIGURED_WORKER rows group under Unconfigured / Retired without default dropdowns and idle MCP shows Idle", () => {
  const sb = makeSandbox({
    prefillElements: [["ov-workers-tbody", "tbody"]],
    extraTestExports: ["renderOverview"],
  });
  sb.exports.renderOverview({
    has_config: true,
    initialized: true,
    pools: [
      {
        name: "default",
        harness: "codex",
        mode: "cli_dispatch",
        model: "gpt-6.3-astra",
        effort: "high",
        configured_workers: 1,
        running_count: 1,
        runtime_workers: [
          { worker: "a", pool: "default", harness: "codex", mode: "cli_dispatch", running: true },
        ],
      },
      {
        name: "mcp",
        harness: "generic-mcp",
        mode: "mcp_attached",
        configured_workers: 1,
        running_count: 0,
        runtime_workers: [],
      },
    ],
    audit: {
      fleet_flags: [],
      workers: [
        {
          worker: "a",
          pool: "default",
          harness: "codex",
          state: "ACTIVE",
          active_claims: [{ problem: "oeis-a000001", age_min: 2 }],
          flags: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 1 },
        },
        {
          worker: "b",
          pool: "mcp",
          harness: "generic-mcp",
          state: "IDLE",
          idle_min: 45,
          active_claims: [],
          flags: [],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 0 },
        },
        {
          worker: "m",
          pool: "",
          harness: "generic-mcp",
          state: "IDLE",
          idle_min: 100,
          active_claims: [],
          flags: ["UNCONFIGURED_WORKER"],
          window_stats: {},
          verified_solves_per_hour: { "1h": 0, total: 26 },
        },
      ],
    },
  });

  const html = sb.document.getElementById("ov-workers-tbody").innerHTML;
  // Unconfigured row gets its own group, no pool dropdowns, and Unconfigured AI App cell
  assert.match(html, /data-solver-group="__unconfigured__"/);
  assert.match(html, /Unconfigured \/ Retired/);
  const uncfgStart = html.indexOf('data-solver-group="__unconfigured__"');
  assert.ok(uncfgStart >= 0);
  const nextGroupAfterUncfg = html.indexOf("solver-group-row", uncfgStart + 1);
  const uncfgSection = nextGroupAfterUncfg >= 0 ? html.slice(uncfgStart, nextGroupAfterUncfg) : html.slice(uncfgStart);
  assert.doesNotMatch(uncfgSection, /solver-group-select/);
  assert.doesNotMatch(uncfgSection, /gpt-6\.3-astra/i);
  assert.doesNotMatch(uncfgSection, />\s*\d+\s+active\s*</);
  assert.match(uncfgSection, /<td class="solver-app-cell"><span class="muted">Unconfigured<\/span><\/td>/);
  assert.doesNotMatch(uncfgSection, /default\s*<\/span>\s*<span class="muted">&middot; Any AI App/i);

  // Idle generic-mcp group shows Idle, not active
  const mcpStart = html.indexOf('data-solver-group="generic-mcp"');
  assert.ok(mcpStart >= 0);
  const mcpEnd = html.indexOf("</tr>", mcpStart);
  const mcpHeader = mcpEnd >= 0 ? html.slice(mcpStart, mcpEnd) : html.slice(mcpStart);
  assert.match(mcpHeader, /<span class="badge-text">Idle<\/span>/);
  assert.doesNotMatch(mcpHeader, /active/);
});

test("renderOverview renders waiting-on-cap hero tiles and SITE_UPLOAD_CAP_BACKOFF flag", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-solves-total", "span"],
      ["ov-local-proofs-sub", "span"],
      ["ov-solves-1h", "span"],
      ["ov-checks-1h", "span"],
      ["ov-closing-rate-sub", "span"],
      ["ov-fleet-flags", "div"],
    ],
    extraTestExports: ["humanizeFleetFlag", "renderOverview"],
  });
  const capFlag = sb.exports.humanizeFleetFlag("SITE_UPLOAD_CAP_BACKOFF (32 locally verified waiting; retry in 10m)", {});
  assert.equal(capFlag && capFlag.text, "Site upload cap (100 MB)");
  assert.equal(capFlag && capFlag.cls, "badge-info");

  sb.exports.renderOverview({
    has_config: true,
    initialized: true,
    realtime_metrics: {
      closing_total: 812,
      direct_roots_total: 11,
      closed_steps_total: 801,
      queued_verified_total: 32,
      solves_per_hour: { "1h": 0.0, "4h": 0.0, "24h": 35.9 },
      closing_solves_per_hour: { "1h": 0.0, "4h": 0.0, "24h": 35.9 },
      effective_closing_1h: 2.0,
      effective_closing_4h: 5.0,
      effective_closing_24h: 37.5,
      checks_1h: 332,
      checks_pass_1h: 156,
      site_upload_backoff: { active: true, reason: "site_pending_cap", remaining_sec: 600 },
    },
    audit: {
      fleet_flags: ["SITE_UPLOAD_CAP_BACKOFF (32 locally verified waiting on LeftToSolve 100 MB cap; retry in 10m)"],
      workers: [],
    },
  });

  assert.match(sb.document.getElementById("ov-local-proofs-sub").textContent, /32 verified locally \(waiting to upload\)/);
  assert.match(sb.document.getElementById("ov-solves-1h").textContent, /2\.0\/hr/);
  assert.match(sb.document.getElementById("ov-closing-rate-sub").innerHTML, /waiting on site cap/);
  assert.match(sb.document.getElementById("ov-fleet-flags").innerHTML, /Site upload cap \(100 MB\)/);
});

test("Proofs, Background Services, Health & Blind Critic, Recent Activity, and Recent Uploads are separate windows with legacy free-canvas split migration", () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const extractCard = (id) => {
    const start = indexHtml.indexOf(`id="${id}"`);
    assert.ok(start > 0, `Missing #${id}`);
    const end = indexHtml.indexOf("</article>", start);
    assert.ok(end > start, `Missing closing </article> for #${id}`);
    return indexHtml.slice(start, end);
  };
  const pipelineCard = extractCard("ov-card-pipeline");
  const servicesCard = extractCard("ov-card-services");
  const healthCard = extractCard("ov-card-health");
  const activityCard = extractCard("ov-card-activity");
  const uploadsCard = extractCard("ov-card-uploads");

  assert.match(pipelineCard, />Proofs</);
  assert.match(pipelineCard, /id="ov-ho-done"/);
  assert.match(pipelineCard, /id="ov-site-receipts"/);
  assert.doesNotMatch(pipelineCard, /id="ov-daemon-list"/);

  assert.match(servicesCard, />Background Services</);
  assert.match(servicesCard, /id="ov-daemon-list"/);
  assert.match(servicesCard, /id="ov-refresher-age"/);

  assert.match(healthCard, />Health &amp; Blind Critic</);
  assert.match(healthCard, /id="ov-critic-strip"/);
  assert.match(healthCard, /id="ov-hygiene-status"/);
  assert.match(healthCard, /id="ov-fleet-flags"/);
  assert.doesNotMatch(healthCard, /id="ov-feed-list"/);
  assert.doesNotMatch(healthCard, /id="ov-results-list"/);

  assert.match(activityCard, />Recent Activity</);
  assert.match(activityCard, /id="ov-feed-list"/);

  assert.match(uploadsCard, />Recent Uploads</);
  assert.match(uploadsCard, /id="ov-results-list"/);

  const sb = makeSandbox({
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["btn-reset-layout", "button"],
    ],
  });
  const deck = sb.document.getElementById("ov-center-deck");
  for (const wid of ["pipeline", "services", "health", "activity", "uploads"]) {
    const el = sb.document.createElement("article");
    el.className = "card ov-win";
    el.setAttribute("data-win-id", wid);
    el.getBoundingClientRect = () => ({ left: 0, top: 0, width: 600, height: 200 });
    deck.appendChild(el);
  }
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: {
      pipeline: { x: 1259, y: 172, w: 735, h: 542, z: 59 },
      health: { x: 516, y: 726, w: 1480, h: 478, z: 74 },
    },
  };
  sb.exports.applyOverviewLayout({ persist: false });
  const w = sb.exports.state.overviewLayout.windows;
  assert.equal(w.pipeline.x, 1259);
  assert.equal(w.pipeline.y, 172);
  assert.equal(w.pipeline.w, 735);
  assert.equal(w.services.x, 1259);
  assert.equal(w.services.w, 735);
  assert.equal(w.services.y, w.pipeline.y + w.pipeline.h + 12);
  assert.equal(w.services.y + w.services.h, 714);

  assert.equal(w.health.x, 516);
  assert.equal(w.health.y, 726);
  assert.equal(w.health.w, 1480);
  assert.equal(w.activity.x, 516);
  assert.equal(w.activity.y, w.health.y + w.health.h + 12);
  assert.equal(w.activity.y + w.activity.h, 1204);
  assert.equal(w.uploads.y, w.activity.y);
  assert.equal(w.uploads.h, w.activity.h);
  assert.equal(w.uploads.x, w.activity.x + w.activity.w + 12);
  assert.equal(w.uploads.x + w.uploads.w, 1996);
});

test("Harness View dropdown scopes Overview windows, metrics, feeds, and persists selection", async () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const hvIdx = indexHtml.indexOf('id="harness-view-wrap"');
  const stIdx = indexHtml.indexOf('id="topbar-status"');
  assert.ok(hvIdx > 0 && stIdx > hvIdx, "harness-view-wrap must appear before topbar-status");
  assert.match(indexHtml, /id="btn-harness-view"/);
  assert.match(indexHtml, /id="harness-view-menu"/);
  assert.match(indexHtml, /id="ov-hero-internal-title"/);

  const posted = [];
  const sb = makeSandbox({
    authToken: "tok-harness",
    prefillElements: [
      ["harness-view-wrap", "div"],
      ["btn-harness-view", "button"],
      ["harness-view-dot", "span"],
      ["harness-view-label", "span"],
      ["harness-view-menu", "div"],
      ["ov-live-content", "div"],
      ["ov-hero-internal", "article"],
      ["ov-hero-internal-title", "h2"],
      ["ov-hero-external", "article"],
      ["ov-card-services", "article"],
      ["ov-card-pools", "article"],
      ["ov-pools-list", "div"],
      ["ov-rt-sub", "span"],
      ["ov-solves-total", "span"],
      ["ov-local-proofs-sub", "span"],
      ["ov-solves-1h", "span"],
      ["ov-checks-1h", "span"],
      ["ov-closing-rate-sub", "span"],
      ["ov-local-active", "span"],
      ["ov-local-queue-sub", "span"],
      ["ov-quality-val", "span"],
      ["ov-quality-sec", "span"],
      ["ov-quality-sub", "span"],
      ["ov-slots-text", "span"],
      ["ov-slot-pips", "div"],
      ["ov-slot-chips", "div"],
      ["ov-slot-queue", "span"],
      ["ov-ho-done", "span"],
      ["ov-ho-pending", "span"],
      ["ov-ho-proc", "span"],
      ["ov-ho-raced", "span"],
      ["ov-ho-failed", "span"],
      ["ov-site-receipts", "span"],
      ["ov-site-rejected", "span"],
      ["ov-batch-queue", "span"],
      ["ov-workers-tbody", "tbody"],
      ["ov-fleet-flags", "div"],
      ["ov-critic-strip", "div"],
      ["ov-feed-list", "div"],
      ["ov-results-list", "div"],
      ["ov-overseer-feeds-list", "div"],
      ["ov-solver-feeds-list", "div"],
      ["ov-overseer-feed-count", "span"],
      ["ov-solver-feed-count", "span"],
      ["ov-live-status-banner", "div"],
      ["ov-live-status-title", "strong"],
      ["ov-live-status-detail", "span"],
    ],
    fetchImpl: async (url, opts = {}) => {
      if (String(url).includes("/api/ui-prefs") && opts.method === "POST") {
        const body = JSON.parse(opts.body || "{}");
        posted.push(body);
        return { ok: true, status: 200, json: async () => ({ ok: true, ui_prefs: body }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });

  const ovData = {
    has_config: true,
    initialized: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: 2, worker_names: ["a", "b"], running_count: 2 },
      { name: "antigravity", harness: "antigravity", mode: "cli_dispatch", workers: 1, worker_names: ["y"], running_count: 1 },
    ],
    overseers_runtime: {
      overseers: [
        { harness: "codex", running: true, model: "gpt-6.3-astra", effort: "xhigh" },
        { harness: "antigravity", running: true, model: "gemini-4-carbon", effort: "high" },
      ],
    },
    compile_gate: {
      active_count: 2,
      max_slots: 10,
      source: "remote",
      active_slots: [
        { worker: "a", label: "solver-a: Alpha.lean", age_sec: 12 },
        { worker: "y", label: "solver-y: Beta.lean", age_sec: 9 },
      ],
      waiting_tickets: [],
    },
    verified_solves_per_hour: {
      fleet: { closing_total: 90, direct_roots_total: 6, closed_steps_total: 84, queued_verified_total: 5, closing_1h: 6, closing_4h: 8, closing_24h: 12 },
      by_harness: {
        codex: { total: 70, closing_total: 50, direct_roots_total: 4, closed_steps_total: 46, queued_verified_total: 3, unclosed_partial_total: 10, closing_1h: 4.5, closing_4h: 5.5, closing_24h: 7.0, effective_closing_1h: 7.5, effective_closing_4h: 6.2, effective_closing_24h: 7.1 },
        antigravity: { total: 20, closing_total: 40, direct_roots_total: 2, closed_steps_total: 38, queued_verified_total: 2, unclosed_partial_total: 0, closing_1h: 1.5, closing_4h: 2.5, closing_24h: 5.0, effective_closing_1h: 2.5, effective_closing_4h: 2.7, effective_closing_24h: 5.1 },
      },
    },
    realtime_metrics: {
      closing_total: 90,
      direct_roots_total: 6,
      closed_steps_total: 84,
      queued_verified_total: 5,
      solves_per_hour: { "1h": 6, "4h": 8, "24h": 12 },
      closing_solves_per_hour: { "1h": 6, "4h": 8, "24h": 12 },
      active_solvers_count: 3,
      configured_workers_count: 3,
      active_claims_count: 3,
      local_queue_count: 5,
      checks_1h: 100,
      checks_pass_1h: 55,
      rescue_summary: {
        open: 12,
        cap: 150,
        hydrated_6h: 4,
        closed_6h: 1,
        by_harness: {
          codex: { open: 9, created_6h: 3, hydrated_6h: 3, closed_6h: 1 },
          antigravity: { open: 3, created_6h: 1, hydrated_6h: 1, closed_6h: 0 },
        },
      },
      conversion_6h: {
        claims: 20,
        solves: 5,
        conversion_rate: 0.25,
        by_harness: {
          codex: { claims: 10, solves: 4, conversion_rate: 0.4, rescues: { created: 3, hydrated: 3, solves: 1 } },
          antigravity: { claims: 10, solves: 1, conversion_rate: 0.1, rescues: { created: 1, hydrated: 1, solves: 0 } },
        },
      },
    },
    audit: {
      daemons: { running_count: 9, expected_count: 9, daemons: [] },
      submitter: {
        handoff: {
          done: 200,
          pending: 1,
          processing: 2,
          raced: 8,
          failed: 3,
          by_harness: {
            codex: { done: 150, done_proofs: 210, pending: 1, processing: 1, raced: 6, failed: 2 },
            antigravity: { done: 50, done_proofs: 60, pending: 0, processing: 1, raced: 2, failed: 1 },
          },
        },
        batch: { site_receipts: 120, site_proof_receipts: 120, site_rejected: 0, queue: 5, sending: 2 },
      },
      fleet_flags: ["LOW_CONVERSION_COLLAPSE (x)", "SITE_UPLOAD_CAP_BACKOFF (5 waiting)"],
      step_back_critic: {
        health: "RED",
        majority_harness: "codex",
        harness_counts: { codex: 6, antigravity: 0 },
        pathology: "Open-tail split",
        summary: "Codex sample summary",
        ts: "2027-01-01T00:00:00Z",
        ts_epoch: Math.floor(Date.now() / 1000) - 60,
        metrics: { weighted_bad_submit_rate: 0.6 },
        window_mix: { closed_roots: 1, closed_leaves_and_subtrees: 5, unclosed_reductions: 0 },
        bundles: [{ id: "b1", problem: "p1", label: "bad", reason: "r" }],
        rescues: [],
        recommended_adjustments: [],
        runner: { harness: "claude-code", model: "claude-fable-5-2", effort: "xhigh" },
      },
      workers: [
        { worker: "a", harness: "codex", pool: "default", state: "WORKING", active_claims: [{ problem: "CodexProb", age_min: 3 }], flags: ["HIGH_COMPILE_RETRY_BURN (9 failed compiles)"], window_stats: { checks_1h: 40, checks_pass_1h: 22 } },
        { worker: "b", harness: "codex", pool: "default", state: "WORKING", active_claims: [{ problem: "CodexProb2", age_min: 4 }], flags: ["NO_AUTO_FLAGS"], window_stats: { checks_1h: 30, checks_pass_1h: 18 } },
        { worker: "y", harness: "antigravity", pool: "antigravity", state: "WORKING", active_claims: [{ problem: "AgyProb", age_min: 5 }], flags: ["NO_AUTO_FLAGS"], window_stats: { checks_1h: 30, checks_pass_1h: 15 } },
      ],
    },
    feed: [
      { kind: "claim", worker: "a", problem: "CodexProb", ts: "2027-01-01T00:00:00Z" },
      { kind: "claim", worker: "y", problem: "AgyProb", ts: "2027-01-01T00:00:01Z" },
    ],
    feed_by_harness: {
      codex: [{ kind: "claim", worker: "a", problem: "CodexProb", ts: "2027-01-01T00:00:00Z" }],
      antigravity: [{ kind: "claim", worker: "y", problem: "AgyProb", ts: "2027-01-01T00:00:01Z" }],
    },
    recent_results: [
      { event: "submit_ok", worker: "solver-a", problem: "CodexProb", ts: "2027-01-01T00:00:00Z" },
      { event: "submit_ok", worker: "solver-y", problem: "AgyProb", ts: "2027-01-01T00:00:01Z" },
    ],
    recent_results_by_harness: {
      codex: [{ event: "submit_ok", worker: "solver-a", problem: "CodexProb", ts: "2027-01-01T00:00:00Z" }],
      antigravity: [{ event: "submit_ok", worker: "solver-y", problem: "AgyProb", ts: "2027-01-01T00:00:01Z" }],
    },
    feeds: {
      overseers: [
        { id: "overseer:codex", harness: "codex", label: "Codex Overseer", events: [] },
        { id: "overseer:antigravity", harness: "antigravity", label: "Antigravity (agy) Overseer", events: [] },
      ],
      solvers: [
        { id: "solver:a", harness: "codex", worker: "a", label: "solver-a", events: [] },
        { id: "solver:y", harness: "antigravity", worker: "y", label: "solver-y", events: [] },
      ],
    },
  };

  sb.exports.state.overview = ovData;
  sb.exports.renderOverview(ovData);
  const menuHtml = sb.document.getElementById("harness-view-menu").innerHTML;
  assert.match(menuHtml, /data-harness="all"/);
  assert.match(menuHtml, /data-harness="codex"/);
  assert.match(menuHtml, /data-harness="antigravity"/);
  assert.doesNotMatch(menuHtml, /data-harness="claude-code"/);
  assert.equal(sb.document.getElementById("ov-hero-external").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("ov-card-services").classList.contains("hidden"), false);

  // Switch to codex
  sb.exports.setOverviewHarnessView("codex", { persist: true });
  assert.equal(posted.some((p) => p.overview_harness_view === "codex"), true);
  assert.equal(sb.document.getElementById("ov-live-content").classList.contains("is-harness-filtered"), true);
  assert.equal(sb.document.getElementById("ov-hero-external").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-card-services").classList.contains("hidden"), true);
  assert.equal(sb.document.getElementById("ov-card-pools").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("ov-hero-internal-title").textContent, "Codex Fleet");
  assert.equal(sb.document.getElementById("ov-solves-total").textContent, "50");
  assert.match(sb.document.getElementById("ov-local-proofs-sub").textContent, /4 direct roots · 46 closed steps/);
  assert.equal(sb.document.getElementById("ov-checks-1h").textContent, "70 checks/hr");
  assert.equal(sb.document.getElementById("ov-local-active").textContent, "2 / 2 active");
  assert.match(sb.document.getElementById("ov-local-queue-sub").textContent, /9\/150 rescues/);
  assert.equal(sb.document.getElementById("ov-ho-done").textContent, "150");
  assert.match(sb.document.getElementById("ov-slots-text").textContent, /1 \/ 10 active \(remote · Codex\)/);
  assert.match(sb.document.getElementById("ov-slot-chips").innerHTML, /Alpha\.lean/);
  assert.doesNotMatch(sb.document.getElementById("ov-slot-chips").innerHTML, /Beta\.lean/);
  assert.match(sb.document.getElementById("ov-workers-tbody").innerHTML, /solver-a/);
  assert.doesNotMatch(sb.document.getElementById("ov-workers-tbody").innerHTML, /solver-y/);
  assert.match(sb.document.getElementById("ov-feed-list").innerHTML, /CodexProb/);
  assert.doesNotMatch(sb.document.getElementById("ov-feed-list").innerHTML, /AgyProb/);
  assert.match(sb.document.getElementById("ov-results-list").innerHTML, /CodexProb/);
  assert.doesNotMatch(sb.document.getElementById("ov-results-list").innerHTML, /AgyProb/);
  assert.match(sb.document.getElementById("ov-critic-strip").innerHTML, /Blind Critic: RED/);
  assert.match(sb.document.getElementById("ov-overseer-feeds-list").innerHTML, /overseer:codex/);
  assert.doesNotMatch(sb.document.getElementById("ov-overseer-feeds-list").innerHTML, /overseer:antigravity/);
  assert.match(sb.document.getElementById("ov-solver-feeds-list").innerHTML, /solver:a/);
  assert.doesNotMatch(sb.document.getElementById("ov-solver-feeds-list").innerHTML, /solver:y/);

  // Switch to antigravity: Critic strip shows no-sample notice instead of Codex verdict
  sb.exports.setOverviewHarnessView("antigravity", { persist: false });
  assert.match(sb.document.getElementById("ov-critic-strip").innerHTML, /Blind Critic: No Antigravity \(agy\) sample/);
  assert.equal(sb.document.getElementById("ov-quality-val").textContent, "10.0%");

  // Switch back to all: restores full fleet windows and original data intact
  sb.exports.setOverviewHarnessView("all", { persist: false });
  assert.equal(sb.document.getElementById("ov-hero-external").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("ov-card-services").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("ov-solves-total").textContent, "90");
  assert.equal(sb.document.getElementById("ov-rt-sub").textContent, "Closed-only pipeline");

  // Removed harness automatically falls back to "all"
  sb.exports.state.overviewHarnessView = "claude-code";
  sb.exports.renderOverview(ovData);
  assert.equal(sb.document.getElementById("harness-view-label").textContent, "Harness View: All");
  assert.equal(sb.document.getElementById("ov-hero-external").classList.contains("hidden"), false);
});

test("Save Layout preserves exact compact window coords against stale server strips and saves per-harness layouts independently", async () => {
  const posted = [];
  const sb = makeSandbox({
    authToken: "tok-layouts",
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["ov-rail-overseers", "aside"],
      ["ov-rail-solvers", "aside"],
      ["btn-save-layout", "button"],
      ["btn-reset-layout", "button"],
      ["harness-view-wrap", "div"],
      ["btn-harness-view", "button"],
      ["harness-view-dot", "span"],
      ["harness-view-label", "span"],
      ["harness-view-menu", "div"],
      ["ov-hero-internal", "article"],
      ["ov-hero-external", "article"],
      ["ov-card-services", "article"],
      ["ov-card-pools", "article"],
      ["ov-pools-list", "div"],
    ],
    fetchImpl: async (url, opts = {}) => {
      if (String(url).includes("/api/ui-prefs") && opts.method === "POST") {
        const body = JSON.parse(opts.body || "{}");
        posted.push(body);
        return { ok: true, status: 200, json: async () => ({ ok: true, ui_prefs: body }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  const deck = sb.document.getElementById("ov-center-deck");
  for (const wid of ["pipeline", "services", "health", "activity", "uploads", "pools", "solvers"]) {
    const el = sb.document.createElement("article");
    el.className = "card ov-win";
    el.setAttribute("data-win-id", wid);
    el.getBoundingClientRect = () => ({ left: 0, top: 0, width: 400, height: 220 });
    deck.appendChild(el);
  }
  const ovData = {
    has_config: true,
    initialized: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: 2, worker_names: ["a", "b"], running_count: 2 },
      { name: "antigravity", harness: "antigravity", mode: "cli_dispatch", workers: 1, worker_names: ["y"], running_count: 1 },
    ],
    audit: { workers: [] },
    feeds: { overseers: [], solvers: [] },
  };
  sb.exports.state.overview = ovData;

  // 1. Compact custom layout with all 5 split windows saved cleanly without shrinking pipeline/health
  const layoutAll = {
    mode: "free",
    windows: {
      pipeline: { x: 1028, y: 0, w: 280, h: 353, z: 6 },
      services: { x: 1028, y: 365, w: 280, h: 280, z: 7 },
      health: { x: 1320, y: 0, w: 366, h: 353, z: 23 },
      activity: { x: 1320, y: 365, w: 366, h: 210, z: 24 },
      uploads: { x: 1320, y: 587, w: 366, h: 210, z: 25 },
    },
  };
  sb.exports.state.overviewLayout = JSON.parse(JSON.stringify(layoutAll));
  sb.exports.saveOverviewLayout({ persist: true });
  assert.equal(sb.exports.state.overviewLayout.windows.pipeline.h, 353);
  assert.equal(sb.exports.state.overviewLayout.windows.health.h, 353);
  assert.equal(sb.exports.state.savedOverviewLayout.overview_layout.windows.services.y, 365);

  // 2. Stale pre-restart server omitting services/activity/uploads preserves local split windows & never chops pipeline/health
  sb.exports.applyServerUiPrefs({
    overview_layout: {
      mode: "free",
      windows: {
        pipeline: { x: 1028, y: 0, w: 280, h: 353, z: 6 },
        health: { x: 1320, y: 0, w: 366, h: 353, z: 23 },
      },
    },
    saved_overview_layout: {
      overview_layout: {
        mode: "free",
        windows: {
          pipeline: { x: 1028, y: 0, w: 280, h: 353, z: 6 },
          health: { x: 1320, y: 0, w: 366, h: 353, z: 23 },
        },
      },
      rail_left_w: null, rail_left_gap: 0, rail_left_h: null,
      rail_right_w: null, rail_right_gap: 0, rail_right_h: null,
    },
  });
  assert.equal(sb.exports.state.overviewLayout.windows.pipeline.h, 353);
  assert.equal(sb.exports.state.overviewLayout.windows.health.h, 353);
  assert.equal(sb.exports.state.overviewLayout.windows.services.y, 365);
  assert.equal(sb.exports.state.overviewLayout.windows.activity.y, 365);
  assert.equal(sb.exports.state.overviewLayout.windows.uploads.y, 587);

  // Compact missing-split-window applyOverviewLayout must NEVER chop pipeline/health
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: {
      pipeline: { x: 1028, y: 0, w: 280, h: 353, z: 6 },
      health: { x: 1320, y: 0, w: 366, h: 353, z: 23 },
    },
  };
  sb.exports.applyOverviewLayout({ persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.pipeline.h, 353);
  assert.equal(sb.exports.state.overviewLayout.windows.health.h, 353);

  // Reset to {} still clears cleanly; restore layoutAll for per-harness independence check
  sb.exports.applyServerUiPrefs({ overview_layout: {} });
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.overviewLayout)), {});
  sb.exports.state.overviewLayout = JSON.parse(JSON.stringify(layoutAll));
  sb.exports.saveOverviewLayout({ persist: true });

  // 3. Per-harness independent layout saves & resets
  sb.exports.setOverviewHarnessView("codex", { persist: true });
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: { pools: { x: 10, y: 20, w: 600, h: 240, z: 2 } },
  };
  sb.exports.saveOverviewLayout({ persist: true });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(sb.exports.state.savedOverviewLayoutsByHarness.codex.overview_layout.windows.pools.x, 10);
  assert.equal(posted.some((p) => p.saved_overview_layouts_by_harness && p.saved_overview_layouts_by_harness.codex), true);

  sb.exports.setOverviewHarnessView("antigravity", { persist: true });
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: { solvers: { x: 44, y: 88, w: 920, h: 500, z: 3 } },
  };
  sb.exports.saveOverviewLayout({ persist: true });

  // Switching back restores each view's exact layout without cross-contamination
  sb.exports.setOverviewHarnessView("codex", { persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.pools.x, 10);
  assert.equal(sb.exports.state.overviewLayout.windows.pools.y, 20);
  assert.notEqual(sb.exports.state.overviewLayout.windows.solvers.x, 44);
  assert.notEqual(sb.exports.state.overviewLayout.windows.solvers.w, 920);

  sb.exports.setOverviewHarnessView("all", { persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.pipeline.h, 353);
  assert.equal(sb.exports.state.overviewLayout.windows.health.h, 353);

  sb.exports.setOverviewHarnessView("antigravity", { persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.x, 44);

  // Resetting codex restores codex saved B on click 1, clears ONLY codex on click 2
  sb.exports.setOverviewHarnessView("codex", { persist: false });
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: { pools: { x: 300, y: 400, w: 600, h: 240, z: 2 } },
  };
  assert.equal(sb.exports.resetOverviewLayout({ persist: true }), "saved");
  assert.equal(sb.exports.state.overviewLayout.windows.pools.x, 10);
  assert.equal(sb.exports.resetOverviewLayout({ persist: true }), "default");
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.overviewLayout)), {});

  // All & antigravity saved layouts remain completely intact
  sb.exports.setOverviewHarnessView("all", { persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.pipeline.h, 353);
  sb.exports.setOverviewHarnessView("antigravity", { persist: false });
  assert.equal(sb.exports.state.overviewLayout.windows.solvers.x, 44);
});

test("Solving Pulse visual window renders 4h SVG bars, radial gauge, harness compare/funnel, rescue/pipeline bars, and warning noise is suppressed", () => {
  const indexHtml = fs.readFileSync(path.join(path.dirname(APP_JS_PATH), "index.html"), "utf8");
  const start = indexHtml.indexOf('id="ov-card-progress"');
  assert.ok(start > 0, "Missing #ov-card-progress");
  const end = indexHtml.indexOf("</article>", start);
  const progressCard = indexHtml.slice(start, end);
  assert.match(progressCard, /data-win-id="progress"/);
  assert.match(progressCard, /data-collapse-win="progress"/);
  for (const dir of ["n", "nw", "ne", "w", "e", "s", "sw", "se"]) {
    assert.match(progressCard, new RegExp(`data-win-resize="progress" data-resize-dir="${dir}"`));
  }
  for (const subId of ["ov-pulse-timeline", "ov-pulse-efficiency", "ov-pulse-momentum", "ov-progress-summary"]) {
    assert.match(progressCard, new RegExp(`id="${subId}"`));
  }

  const sb = makeSandbox({
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-center-deck", "div"],
      ["ov-progress-title", "h2"],
      ["ov-progress-summary", "span"],
      ["ov-pulse-timeline", "div"],
      ["ov-pulse-efficiency", "div"],
      ["ov-pulse-momentum", "div"],
      ["ov-fleet-flags", "div"],
      ["ov-critic-strip", "div"],
      ["harness-view-wrap", "div"],
      ["btn-harness-view", "button"],
      ["harness-view-dot", "span"],
      ["harness-view-label", "span"],
      ["harness-view-menu", "div"],
    ],
    extraTestExports: ["humanizeFleetFlag", "humanizeWorkerFlag", "renderOverview"],
  });

  // Actionable critic/rescue/handoff flags surface warning/error badges while pure internal coaching/noise flags stay suppressed
  const criticRed = sb.exports.humanizeFleetFlag("CRITIC_VERDICT_RED (pathology=x; weighted_bad=62%)", {});
  assert.deepEqual(
    JSON.parse(JSON.stringify(criticRed)),
    { text: "Blind critic flagged issues", cls: "badge-err", raw: "CRITIC_VERDICT_RED (pathology=x; weighted_bad=62%)" }
  );
  const rescueBloat = sb.exports.humanizeFleetFlag("RESCUE_BLOAT (open=149; noise=50%)", {});
  assert.deepEqual(
    JSON.parse(JSON.stringify(rescueBloat)),
    { text: "High open rescue count", cls: "badge-warn", raw: "RESCUE_BLOAT (open=149; noise=50%)" }
  );
  const handoffFail = sb.exports.humanizeFleetFlag("HANDOFF_FAILURES (2)", {});
  assert.deepEqual(
    JSON.parse(JSON.stringify(handoffFail)),
    { text: "Handoff failures", cls: "badge-err", raw: "HANDOFF_FAILURES (2)" }
  );
  for (const suppressed of [
    "CRITIC_VERDICT_YELLOW (pathology=x; weighted_bad=35%)",
    "BACKLOG_PRESSURE (pending=25, oldest=12m)",
    "WEDGE_GRIDLOCK_DUE (gridlocked)",
  ]) {
    assert.equal(sb.exports.humanizeFleetFlag(suppressed, {}), null, `Should suppress ${suppressed}`);
  }
  assert.equal(sb.exports.humanizeWorkerFlag("CLAIM_SHOPPING_CHURN (5 <30s releases)"), null);

  // Actionable fleet flags remain visible
  for (const kept of ["QUEUE_CORRUPT", "SUBMITTER_OFFLINE (submitter-2)", "REPEATED_SEND_FAILURES (4)", "BACKEND_LOAD_ERROR (boom)", "LOCK_COLLISION (p)"]) {
    const out = sb.exports.humanizeFleetFlag(kept, { allServicesStopped: false });
    assert.ok(out && out.text, `Should keep actionable flag ${kept}`);
  }

  // _preserveLocalSplitWindows preserves progress window across stale server saves
  sb.exports.state.overviewLayout = {
    mode: "free",
    windows: {
      progress: { x: 10, y: 120, w: 980, h: 190, z: 4 },
      pipeline: { x: 10, y: 320, w: 480, h: 200, z: 5 },
    },
  };
  sb.exports.applyServerUiPrefs({
    overview_layout: {
      mode: "free",
      windows: { pipeline: { x: 10, y: 320, w: 480, h: 200, z: 5 } },
    },
  });
  assert.equal(sb.exports.state.overviewLayout.windows.progress.w, 980);
  assert.equal(sb.exports.state.overviewLayout.windows.progress.y, 120);

  const nowEp = Math.floor(Date.now() / 1000);
  const mkBuckets = (passVal, failVal, closedVal, rescueVal) =>
    Array.from({ length: 16 }, (_, i) => ({
      start_epoch: nowEp - (16 - i) * 900,
      end_epoch: nowEp - (15 - i) * 900,
      pass: i === 15 ? passVal : 5,
      fail: i === 15 ? failVal : 5,
      claims: 3,
      rescues: i === 14 ? rescueVal : 0,
      closed_uploaded: i === 15 ? closedVal : 0,
      closed_queued: 0,
      closed: i === 15 ? closedVal : 0,
    }));

  const ovData = {
    has_config: true,
    initialized: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: 2, worker_names: ["a", "b"], running_count: 2 },
      { name: "antigravity", harness: "antigravity", mode: "cli_dispatch", workers: 2, worker_names: ["y", "z"], running_count: 2 },
    ],
    audit: {
      checks_1h: 60,
      checks_pass_1h: 30,
      fleet_flags: [
        "CRITIC_VERDICT_RED (pathology=x; weighted_bad=62%)",
        "RESCUE_BLOAT (open=149; noise=50%)",
        "HANDOFF_FAILURES (2)",
      ],
      step_back_critic: {
        health: "RED",
        majority_harness: "codex",
        pathology: "Threshold splits",
        summary: "Summary",
        metrics: { weighted_bad_submit_rate: 0.62 },
        window_mix: { closed_roots: 1, closed_leaves_and_subtrees: 5, unclosed_reductions: 0 },
        bundles: [],
        rescues: [],
        recommended_adjustments: [],
        runner: { harness: "claude-code", model: "claude-fable-5-2", effort: "xhigh" },
      },
      step_back_trigger: { due: true, delta_bundles: 50, delta_rescues: 10, active_since_last_sec: 7200 },
      workers: [
        { worker: "a", harness: "codex", pool: "default", state: "WORKING", active_claims: [], flags: ["CLAIM_SHOPPING_CHURN (4)"] },
        { worker: "y", harness: "antigravity", pool: "antigravity", state: "WORKING", active_claims: [], flags: ["NO_AUTO_FLAGS"] },
      ],
      incremental_progress: {
        checks_1h: 60,
        checks_pass_1h: 30,
        checks_pass_pct: 50,
        site_upload_backoff: { active: true, reason: "site_pending_cap", remaining_sec: 300 },
        verified_waiting_upload: { total: 32, count_1h: 3, count_4h: 21, count_24h: 32 },
        rescue_totals: { open: 149, cap: 150, multi_attempt: 45, total_proven_lemmas: 1960, hydrated_6h: 66, closed_6h: 0 },
        buckets_4h: mkBuckets(12, 8, 3, 2),
        funnel_4h: { claims: 48, checks_pass: 87, checks_fail: 83, checks_total: 170, pass_pct: 51, rescues: 2, closed_uploaded: 3, closed_queued: 2, closed: 5 },
        rescue_maturity: { open: 149, cap: 150, multi_with_lemmas: 45, single_with_lemmas: 60, raw_open: 44, proven_lemmas: 1960, hydrated_6h: 66, closed_6h: 0 },
        by_harness: {
          codex: {
            buckets_4h: mkBuckets(10, 4, 2, 2),
            funnel_4h: { claims: 30, checks_pass: 70, checks_fail: 50, checks_total: 120, pass_pct: 58, rescues: 2, closed_uploaded: 2, closed_queued: 1, closed: 3 },
            rescue_maturity: { open: 67, cap: 150, multi_with_lemmas: 25, single_with_lemmas: 20, raw_open: 22, proven_lemmas: 900, hydrated_6h: 30, closed_6h: 0 },
            verified_waiting_upload: { total: 20, count_1h: 2, count_4h: 12 },
          },
          antigravity: {
            buckets_4h: mkBuckets(2, 8, 1, 0),
            funnel_4h: { claims: 18, checks_pass: 17, checks_fail: 33, checks_total: 50, pass_pct: 34, rescues: 0, closed_uploaded: 1, closed_queued: 1, closed: 2 },
            rescue_maturity: { open: 0, cap: 150, multi_with_lemmas: 0, single_with_lemmas: 0, raw_open: 0, proven_lemmas: 0, hydrated_6h: 0, closed_6h: 0 },
            verified_waiting_upload: { total: 12, count_1h: 1, count_4h: 9 },
          },
        },
      },
    },
  };

  // All Harnesses view: 16-bucket chart, radial gauge, harness compare bars, rescue & pipeline bars, no duplicate alarm pills
  sb.exports.state.overview = ovData;
  sb.exports.renderOverview(ovData);
  const tlHtml = sb.document.getElementById("ov-pulse-timeline").innerHTML;
  const effHtml = sb.document.getElementById("ov-pulse-efficiency").innerHTML;
  const momHtml = sb.document.getElementById("ov-pulse-momentum").innerHTML;
  assert.equal((tlHtml.match(/data-bucket-idx=/g) || []).length, 16);
  assert.match(tlHtml, /pulse-marker-closed/);
  assert.match(tlHtml, /pulse-marker-rescue/);
  assert.match(effHtml, /data-pulse-gauge="pass-rate"/);
  assert.match(effHtml, /data-pulse-view="compare"/);
  assert.match(effHtml, /Codex/);
  assert.match(effHtml, /AGY/);
  assert.match(momHtml, /data-pulse-bar="rescue-maturity"/);
  assert.match(momHtml, /data-pulse-bar="verified-pipeline"/);
  assert.match(momHtml, /100 MB cap/);
  assert.match(momHtml, /1,960 lemmas/);
  const pulseFlagsHtml = sb.document.getElementById("ov-fleet-flags").innerHTML;
  assert.match(pulseFlagsHtml, /Blind critic flagged issues/);
  assert.match(pulseFlagsHtml, /High open rescue count/);
  assert.match(pulseFlagsHtml, /Handoff failures/);
  assert.match(pulseFlagsHtml, /badge-err/);
  assert.match(pulseFlagsHtml, /badge-warn/);
  assert.doesNotMatch(sb.document.getElementById("ov-critic-strip").innerHTML, /Rescue bloat|Due now/);

  // Single-harness view switches Efficiency right panel to 4-stage visual funnel
  sb.exports.setOverviewHarnessView("codex", { persist: false });
  const effCodex = sb.document.getElementById("ov-pulse-efficiency").innerHTML;
  const momCodex = sb.document.getElementById("ov-pulse-momentum").innerHTML;
  assert.match(effCodex, /data-pulse-view="funnel"/);
  assert.match(effCodex, /58%/);
  assert.match(momCodex, /67\/150/);
  assert.match(momCodex, /900 lemmas/);
});

test("Solver Graph bridge calls app.js api('GET', ...) with real fetch method and renders problem graph", async () => {
  const sgPath = path.resolve(__dirname, "..", "lts_fleet", "web", "solver_graph.js");
  const sgSource = fs.readFileSync(sgPath, "utf8");
  const fetched = [];
  const sb = makeSandbox({
    authToken: "tok-sg",
    extraTestExports: ["initSolverGraphBridge"],
    prefillElements: [
      ["topbar-solver-graph-wrap", "div"],
      ["btn-topbar-solver-graph", "button"],
      ["sg-topbar-count", "span"],
      ["panel-solver-graph", "section"],
      ["sg-category-select", "select"],
      ["sg-problem-search", "input"],
      ["sg-problem-select", "select"],
      ["sg-btn-zoom-out", "button"],
      ["sg-btn-fit", "button"],
      ["sg-btn-zoom-in", "button"],
      ["sg-btn-refresh", "button"],
      ["sg-btn-back-overview", "button"],
      ["sg-problem-ribbon", "div"],
      ["sg-stage", "div"],
      ["sg-svg", "svg"],
      ["sg-defs", "defs"],
      ["sg-viewport", "g"],
      ["sg-edges", "g"],
      ["sg-nodes", "g"],
      ["sg-empty", "div"],
      ["sg-tooltip", "div"],
      ["sg-contrib-bar", "div"],
    ],
    fetchImpl: async (url, opts = {}) => {
      fetched.push({ url: String(url), method: String(opts.method || "") });
      if (String(url) === "/api/solver-graph/index") {
        return jsonResponse(200, {
          ok: true,
          total_problems: 1,
          categories: [{ key: "oeis", label: "OEIS", count: 1 }],
          problems: [
            {
              root_id: "oeis-a266214",
              title: "OEIS A266214",
              category: "oeis",
              category_label: "OEIS",
              local_total: 2,
              local_proofs: 2,
              local_rescues: 0,
              local_queued: 0,
            },
          ],
        });
      }
      if (String(url).startsWith("/api/solver-graph/problem?root=oeis-a266214")) {
        return jsonResponse(200, {
          ok: true,
          root_id: "oeis-a266214",
          problem: { id: "oeis-a266214", title: "OEIS A266214", category: "oeis", category_label: "OEIS", solved: false },
          upstream_status: "live",
          contributors: [{ key: "local:a", label: "solver-a", handle: "owner", is_local_fleet: true, is_own_account: true, harness: "codex", count: 1 }],
          nodes: [{ id: "oeis-a266214", parent_id: null, short_label: "oeis-a266214", kind: "root", depth: 0, status: "proved_local", is_local_fleet: true, is_own_account: true, author: { handle: "owner" }, local: { worker: "a", worker_label: "solver-a", harness: "codex", local_status: "accepted" } }],
          edges: [],
        });
      }
      return jsonResponse(200, { ok: true });
    },
  });

  const svg = sb.document.getElementById("sg-svg");
  const defs = sb.document.getElementById("sg-defs");
  const viewport = sb.document.getElementById("sg-viewport");
  const edges = sb.document.getElementById("sg-edges");
  const nodes = sb.document.getElementById("sg-nodes");
  svg.appendChild(defs);
  svg.appendChild(viewport);
  viewport.appendChild(edges);
  viewport.appendChild(nodes);

  vm.runInContext(sgSource, sb.ctx, { filename: sgPath });
  sb.exports.initSolverGraphBridge();

  sb.document.getElementById("btn-topbar-solver-graph").dispatchEvent({ type: "click" });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.equal(fetched[0].url, "/api/solver-graph/index");
  assert.equal(fetched[0].method, "GET");
  assert.equal(fetched[1].url, "/api/solver-graph/problem?root=oeis-a266214");
  assert.equal(fetched[1].method, "GET");
  assert.match(sb.document.getElementById("sg-topbar-count").textContent, /1/);
  assert.match(sb.document.getElementById("sg-problem-select").innerHTML, /oeis-a266214/);
  assert.doesNotMatch(sb.toastTexts().join(" "), /not a valid HTTP method/i);
});

test("Layout save/reload lifecycle commits reflowed y, isolates hidden harness windows, deep-merges pending maps, catches stale backend drops, and dismisses stale banner", async () => {
  const all13Wins = [
    "hero-internal",
    "hero-external",
    "progress",
    "resources",
    "pools",
    "pipeline",
    "services",
    "health",
    "activity",
    "uploads",
    "solvers",
  ];
  const makeDeck = (doc) => {
    const deck = doc.getElementById("ov-center-deck");
    all13Wins.forEach((wid, idx) => {
      const idMap = {
        "hero-internal": "ov-hero-internal",
        "hero-external": "ov-hero-external",
        progress: "ov-card-progress",
        resources: "ov-card-resources",
        pools: "ov-card-pools",
        pipeline: "ov-card-pipeline",
        services: "ov-card-services",
        health: "ov-card-health",
        activity: "ov-card-activity",
        uploads: "ov-card-uploads",
        solvers: "ov-card-solvers",
      };
      const el = doc.ensureElement(idMap[wid], "article");
      el.className = "card ov-win";
      el.setAttribute("data-win-id", wid);
      el.getBoundingClientRect = () => ({ left: 100 + idx * 10, top: 20 + idx * 20, width: 420, height: 210 });
      deck.appendChild(el);
    });
  };
  const prefill = [
    ["ov-live-content", "div"],
    ["ov-center-deck", "div"],
    ["ov-rail-overseers", "aside"],
    ["ov-rail-solvers", "aside"],
    ["btn-save-layout", "button"],
    ["btn-reset-layout", "button"],
    ["server-stale-banner", "div"],
    ["btn-dismiss-stale-banner", "button"],
    ["harness-view-wrap", "div"],
    ["btn-harness-view", "button"],
    ["harness-view-dot", "span"],
    ["harness-view-label", "span"],
    ["harness-view-menu", "div"],
    ["ov-pools-list", "div"],
  ];
  const ovData = {
    has_config: true,
    initialized: true,
    server_code_stale: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: 2, worker_names: ["a", "b"], running_count: 2 },
      { name: "antigravity", harness: "antigravity", mode: "cli_dispatch", workers: 1, worker_names: ["y"], running_count: 1 },
    ],
    audit: { workers: [] },
    feeds: { overseers: [], solvers: [] },
  };
  const serverPrefs = {};
  let stripKeysMode = false;

  const mkFetch = () => async (url, opts = {}) => {
    if (String(url).includes("/api/ui-prefs") && opts.method === "POST") {
      const body = JSON.parse(opts.body || "{}");
      if (stripKeysMode && body.saved_overview_layout && body.saved_overview_layout.overview_layout) {
        const stripped = JSON.parse(JSON.stringify(body));
        delete stripped.saved_overview_layout.overview_layout.windows.services;
        delete stripped.saved_overview_layout.overview_layout.windows.progress;
        return jsonResponse(200, { ok: true, ui_prefs: stripped });
      }
      for (const [k, v] of Object.entries(body)) {
        if (k === "_replace_overview_layout") continue;
        if (k === "overview_layouts_by_harness" || k === "saved_overview_layouts_by_harness") {
          serverPrefs[k] = Object.assign({}, serverPrefs[k] || {}, v);
        } else {
          serverPrefs[k] = v;
        }
      }
      return jsonResponse(200, { ok: true, ui_prefs: JSON.parse(JSON.stringify(serverPrefs)) });
    }
    return jsonResponse(200, { ok: true });
  };

  // Session 1: arrange all 13 windows in "all" view with reflowed y offset, save, switch to codex, save codex
  const sb1 = makeSandbox({
    authToken: "tok-e2e",
    prefillElements: prefill,
    fetchImpl: mkFetch(),
  });
  makeDeck(sb1.document);
  sb1.exports.bindEvents();
  sb1.exports.state.overview = ovData;
  sb1.exports.renderOverview(ovData);

  // Stale banner shows then dismisses until server_code_stale clears
  assert.equal(sb1.document.getElementById("server-stale-banner").classList.contains("hidden"), false);
  sb1.document.getElementById("btn-dismiss-stale-banner").dispatchEvent({ type: "click" });
  assert.equal(sb1.document.getElementById("server-stale-banner").classList.contains("hidden"), true);
  sb1.exports.renderOverview(ovData);
  assert.equal(sb1.document.getElementById("server-stale-banner").classList.contains("hidden"), true);
  sb1.exports.renderOverview({ ...ovData, server_code_stale: false });
  assert.equal(sb1.exports.state.dismissedStaleBanner, false);
  sb1.exports.renderOverview({ ...ovData, server_code_stale: true });
  assert.equal(sb1.document.getElementById("server-stale-banner").classList.contains("hidden"), false);

  const winsAll = {};
  all13Wins.forEach((wid, idx) => {
    winsAll[wid] = { x: idx * 20, y: idx * 30, w: 420, h: 200, z: idx + 1 };
  });
  winsAll["rail-overseers"] = { x: 0, y: 0, w: 320, h: 600, z: 20 };
  winsAll["rail-solvers"] = { x: 1100, y: 0, w: 340, h: 620, z: 21 };
  sb1.exports.state.overviewLayout = { mode: "free", windows: winsAll };
  sb1.exports.state._freeCanvasYMap = { pools: 555 }; // simulate reflowed on-screen position
  sb1.exports.saveOverviewLayout({ persist: true });
  assert.equal(sb1.document.getElementById("btn-save-layout").textContent, "Saving…");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(sb1.document.getElementById("btn-save-layout").textContent, "Saved ✓");
  assert.equal(serverPrefs.saved_overview_layout.overview_layout.windows.pools.y, 555);
  assert.equal(Object.keys(serverPrefs.saved_overview_layout.overview_layout.windows).length, 13);

  // Switch to codex: hero-external and services must be hidden BEFORE syncActiveLayoutViewSlot
  sb1.exports.setOverviewHarnessView("codex", { persist: true });
  await new Promise((r) => setImmediate(r));
  assert.equal(sb1.document.getElementById("ov-hero-external").classList.contains("hidden"), true);
  assert.equal(sb1.document.getElementById("ov-card-services").classList.contains("hidden"), true);
  sb1.exports.state.overviewLayout = {
    mode: "free",
    windows: { pools: { x: 15, y: 25, w: 500, h: 260, z: 2 } },
  };
  sb1.exports.state._freeCanvasYMap = null;
  sb1.exports.saveOverviewLayout({ persist: true });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  const savedCodexWins = serverPrefs.saved_overview_layouts_by_harness.codex.overview_layout.windows;
  assert.equal(savedCodexWins.pools.x, 15);
  assert.equal(savedCodexWins["hero-external"], undefined);
  assert.equal(savedCodexWins.services, undefined);

  // Pending harness map updates deep-merge instead of clobbering sibling harnesses
  const p1 = sb1.exports.saveUiPrefsToServer({ overview_layouts_by_harness: { codex: { overview_layout: { mode: "free", windows: { pools: { x: 15, y: 25, w: 500, h: 260, z: 2 } } }, rail_left_w: null, rail_left_gap: 0, rail_left_h: null, rail_right_w: null, rail_right_gap: 0, rail_right_h: null } } });
  const p2 = sb1.exports.saveUiPrefsToServer({ overview_layouts_by_harness: { antigravity: { overview_layout: { mode: "free", windows: { solvers: { x: 80, y: 90, w: 600, h: 300, z: 3 } } }, rail_left_w: null, rail_left_gap: 0, rail_left_h: null, rail_right_w: null, rail_right_gap: 0, rail_right_h: null } } }, { immediate: true });
  await Promise.all([p1, p2]);
  assert.equal(Boolean(serverPrefs.overview_layouts_by_harness.codex), true);
  assert.equal(Boolean(serverPrefs.overview_layouts_by_harness.antigravity), true);

  // Session 2: fresh blank localStorage, bootstrap arrives BEFORE renderOverview with overview_harness_view="codex"
  const sb2 = makeSandbox({
    authToken: "tok-e2e-2",
    prefillElements: prefill,
    fetchImpl: mkFetch(),
  });
  makeDeck(sb2.document);
  sb2.document.getElementById("ov-live-content").classList.add("hidden");
  sb2.exports.applyServerUiPrefs(JSON.parse(JSON.stringify(serverPrefs)), { respectLocalDirty: true });
  assert.equal(sb2.exports.state.activeLayoutViewKey, "codex");
  assert.equal(sb2.exports.state.overviewLayout.windows.pools.x, 15);
  sb2.exports.state.overview = ovData;
  sb2.exports.renderOverview(ovData);
  assert.equal(sb2.document.getElementById("ov-live-content").classList.contains("hidden"), false);
  assert.equal(sb2.exports.state.overviewLayout.windows.pools.x, 15);

  // Switching back to "all" restores all 13 windows with exact reflowed y=555
  sb2.exports.setOverviewHarnessView("all", { persist: false });
  assert.equal(sb2.exports.state.overviewLayout.windows.pools.y, 555);
  for (const wid of [...all13Wins, "rail-overseers", "rail-solvers"]) {
    assert.ok(sb2.exports.state.overviewLayout.windows[wid], `Missing restored window ${wid} in all view`);
  }

  // Stale backend dropping services/progress MUST show Save Failed + error toast instead of Saved ✓
  stripKeysMode = true;
  sb2.exports.saveOverviewLayout({ persist: true });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(sb2.document.getElementById("btn-save-layout").textContent, "Save Failed");
  assert.equal(sb2.document.getElementById("btn-save-layout").classList.contains("is-saved"), false);
  assert.match(sb2.toastTexts().join(" "), /quit.*relaunch LeftToSolve Fleet/i);
});

test("Settings preserves remote backend.options, honors live #set-backend-fallback toggle, and auto-opens #set-backend-nodes-wrap on local -> ssh", async () => {
  const prefill = [
    ["set-local-pace-field", "div"],
    ["set-local-res-slots-field", "div"],
    ["set-local-res-reserve-field", "div"],
    ["set-local-elan-field", "div"],
    ["set-remote-only-note", "p"],
    ["set-backend-fallback", "input"],
    ["set-backend-fallback-wrap", "div"],
    ["set-backend-nodes-wrap", "details"],
    ["set-backend-nodes-json", "textarea"],
    ["set-backend-health-out", "span"],
    ["btn-test-backend", "button"],
    ["set-sub-mode", "select"],
    ["set-sub-ssh-field", "div"],
  ];
  const postedBackends = [];
  const sb = makeSandbox({
    authToken: "tok-be-opts",
    prefillElements: prefill,
    extraTestExports: ["populateSettingsForm"],
    fetchImpl: async (url, opts = {}) => {
      if (String(url).includes("/api/wizard/test-backend") && opts.method === "POST") {
        const body = JSON.parse(opts.body || "{}");
        postedBackends.push(body.backend);
        return jsonResponse(200, { ok: true, summary: "Healthy", nodes: [] });
      }
      return jsonResponse(200, { ok: true });
    },
  });

  const provSel = sb.document.getElementById("set-backend-provider");
  for (const val of ["local", "ssh", "http", "hybrid"]) {
    const opt = sb.document.createElement("option");
    opt.value = val;
    opt.textContent = val;
    provSel.appendChild(opt);
  }

  // 1) HTTP backend with options + fallback_local=false: live #set-backend-fallback toggle takes precedence and strips stale options.fallback_local
  const httpSettings = {
    has_config: true,
    config_version: "ver-http-1",
    uses_local_compute: false,
    config: {
      schema_version: 2,
      pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
      backend: {
        provider: "http",
        fallback_local: false,
        nodes: [],
        options: {
          url: "http://127.0.0.1:8790",
          has_token: true,
          fallback_local: false,
          custom_timeout: 45,
        },
      },
    },
  };
  sb.exports.state.settings = httpSettings;
  sb.exports.populateSettingsForm(httpSettings);
  assert.equal(sb.exports.isSettingsRemoteOnly(), true);
  assert.equal(sb.document.getElementById("set-backend-fallback").checked, false);

  // Flip #set-backend-fallback live to true -> isSettingsRemoteOnly updates immediately, payload & testBackendHealth preserve options and drop stale options.fallback_local
  sb.document.getElementById("set-backend-fallback").checked = true;
  sb.exports.syncLocalOnlyControlsVisibility();
  assert.equal(sb.exports.isSettingsRemoteOnly(), false);
  assert.equal(sb.document.getElementById("set-local-pace-field").classList.contains("hidden"), false);

  const httpPayload = sb.exports.readSettingsFormPayload();
  assert.ok(httpPayload);
  assert.equal(httpPayload.backend.provider, "http");
  assert.equal(httpPayload.backend.fallback_local, true);
  assert.deepEqual(JSON.parse(JSON.stringify(httpPayload.backend.options)), {
    url: "http://127.0.0.1:8790",
    token: "[REDACTED]",
    custom_timeout: 45,
  });

  await sb.exports.testBackendHealth();
  assert.equal(postedBackends.length, 1);
  assert.equal(postedBackends[0].fallback_local, true);
  assert.deepEqual(postedBackends[0].options, {
    url: "http://127.0.0.1:8790",
    token: "[REDACTED]",
    custom_timeout: 45,
  });

  // 2) SSH and Hybrid preserve backend.options across readSettingsFormPayload and testBackendHealth
  for (const [prov, optsObj, nodesArr] of [
    ["ssh", { host: "worker@example.com", remote_fc_dir: "/opt/fc", connect_timeout_sec: 15 }, []],
    [
      "hybrid",
      { slot_wait_timeout_sec: 120 },
      [
        { id: "local", transport: "local", tags: ["default"] },
        { id: "r1", transport: "ssh", host: "worker@example.com" },
      ],
    ],
  ]) {
    const st = {
      has_config: true,
      config_version: `ver-${prov}`,
      uses_local_compute: prov === "hybrid",
      config: {
        schema_version: 2,
        pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
        backend: { provider: prov, fallback_local: true, nodes: nodesArr, options: optsObj },
      },
    };
    sb.exports.state.settings = st;
    sb.exports.populateSettingsForm(st);
    const pl = sb.exports.readSettingsFormPayload();
    assert.ok(pl);
    assert.deepEqual(JSON.parse(JSON.stringify(pl.backend.options)), optsObj);
    await sb.exports.testBackendHealth();
    assert.deepEqual(postedBackends[postedBackends.length - 1].options, optsObj);
  }

  // 3) Switching local -> ssh with empty nodes auto-opens #set-backend-nodes-wrap and shows SSH node hint
  const localSettings = {
    has_config: true,
    config_version: "ver-local-1",
    uses_local_compute: true,
    config: {
      schema_version: 2,
      pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
      backend: { provider: "local", fallback_local: true, nodes: [], options: {} },
    },
  };
  sb.exports.state.settings = localSettings;
  sb.exports.populateSettingsForm(localSettings);
  const nodesWrap = sb.document.getElementById("set-backend-nodes-wrap");
  assert.equal(nodesWrap.open, false);

  provSel.value = "ssh";
  sb.document.getElementById("set-backend-nodes-json").value = "[]";
  sb.exports.syncLocalOnlyControlsVisibility();
  assert.equal(nodesWrap.classList.contains("hidden"), false);
  assert.equal(nodesWrap.open, true);
  const hintEl = sb.document.getElementById("set-backend-nodes-hint");
  assert.ok(hintEl);
  assert.equal(hintEl.classList.contains("hidden"), false);
  assert.match(hintEl.textContent, /"transport":"ssh"/);
});

test("Settings preserves backend.nodes on default local saves and clears nodes when switching ssh -> local", async () => {
  const prefill = [
    ["set-backend-fallback", "input"],
    ["set-backend-fallback-wrap", "div"],
    ["set-backend-nodes-wrap", "details"],
    ["set-backend-nodes-json", "textarea"],
    ["set-backend-health-out", "span"],
    ["btn-test-backend", "button"],
  ];
  const postedBackends = [];
  const sb = makeSandbox({
    authToken: "tok-local-nodes",
    prefillElements: prefill,
    extraTestExports: ["populateSettingsForm"],
    fetchImpl: async (url, opts = {}) => {
      if (String(url).includes("/api/wizard/test-backend") && opts.method === "POST") {
        postedBackends.push(JSON.parse(opts.body || "{}").backend);
        return jsonResponse(200, { ok: true, summary: "Healthy", nodes: [] });
      }
      return jsonResponse(200, { ok: true });
    },
  });

  const provSel = sb.document.getElementById("set-backend-provider");
  for (const val of ["local", "ssh"]) {
    const opt = sb.document.createElement("option");
    opt.value = val;
    opt.textContent = val;
    provSel.appendChild(opt);
  }

  // Default local workspace with explicit single local node preserves backend.nodes (never resets to [])
  const defaultLocalNodes = [{ id: "local", transport: "local", tags: ["default"] }];
  const localSettings = {
    has_config: true,
    config_version: "ver-loc-nodes",
    uses_local_compute: true,
    config: {
      schema_version: 2,
      pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
      backend: {
        provider: "local",
        fallback_local: true,
        nodes: defaultLocalNodes,
        options: {},
      },
    },
  };
  sb.exports.state.settings = localSettings;
  sb.exports.populateSettingsForm(localSettings);

  const localPayload = sb.exports.readSettingsFormPayload();
  assert.ok(localPayload);
  assert.equal(localPayload.backend.provider, "local");
  assert.deepEqual(JSON.parse(JSON.stringify(localPayload.backend.nodes)), defaultLocalNodes);

  await sb.exports.testBackendHealth();
  assert.equal(postedBackends.length, 1);
  assert.deepEqual(postedBackends[0].nodes, defaultLocalNodes);

  // Switching ssh -> local clears remote nodes to [] and resets options to {}
  const sshSettings = {
    has_config: true,
    config_version: "ver-ssh-to-local",
    uses_local_compute: false,
    config: {
      schema_version: 2,
      pools: [{ name: "default", harness: "codex", workers: 2, tier: "any" }],
      backend: {
        provider: "ssh",
        fallback_local: false,
        nodes: [{ id: "remote-1", transport: "ssh", host: "worker@example.com" }],
        options: { host: "worker@example.com" },
      },
    },
  };
  sb.exports.state.settings = sshSettings;
  sb.exports.populateSettingsForm(sshSettings);
  provSel.value = "local";
  sb.exports.syncLocalOnlyControlsVisibility();

  const switchedPayload = sb.exports.readSettingsFormPayload();
  assert.ok(switchedPayload);
  assert.equal(switchedPayload.backend.provider, "local");
  assert.equal(switchedPayload.backend.fallback_local, true);
  assert.deepEqual(JSON.parse(JSON.stringify(switchedPayload.backend.nodes)), []);
  assert.deepEqual(JSON.parse(JSON.stringify(switchedPayload.backend.options)), {});

  await sb.exports.testBackendHealth();
  assert.equal(postedBackends.length, 2);
  assert.equal(postedBackends[1].provider, "local");
  assert.deepEqual(postedBackends[1].nodes, []);
  assert.deepEqual(postedBackends[1].options, {});
});

test("top-level data.hygiene auth_waiting_pools and suppressed_workers (dict and array shapes) drive topbar, banner, and restart exclusion", () => {
  const prefill = [
    ["app-version", "span"],
    ["topbar-workspace", "span"],
    ["footer-config-path", "span"],
    ["topbar-status", "span"],
    ["btn-daemons-toggle", "button"],
    ["btn-fleet-stop-all", "button"],
    ["btn-pause-toggle", "button"],
    ["main-tabbar", "nav"],
    ["wizard-needed-dot", "span"],
    ["topbar-speed", "div"],
    ["ov-live-status-banner", "div"],
    ["ov-live-status-title", "strong"],
    ["ov-live-status-detail", "span"],
    ["btn-banner-clear-cooldown", "button"],
  ];
  const sb = makeSandbox({
    prefillElements: prefill,
    extraTestExports: ["renderTopbar", "renderOverview"],
  });
  sb.document.getElementById("btn-daemons-toggle").dataset = {};
  sb.document.getElementById("btn-pause-toggle").dataset = {};

  const makePayload = ({ suppressedWorkers, authWaitingPools, extraRunningPool = true }) => ({
    version: "1.0.0",
    workspace_root: "/tmp/ws-hyg",
    has_config: true,
    initialized: true,
    hygiene: {
      running: true,
      auth_waiting_pools: authWaitingPools,
      suppressed_workers: suppressedWorkers,
    },
    pools: [
      ...(extraRunningPool
        ? [
            {
              name: "codex",
              harness: "codex",
              mode: "cli_dispatch",
              workers: [
                { worker: "a", mode: "cli_dispatch", running: true, stale: false },
                { worker: "b", mode: "cli_dispatch", running: false, stale: true },
                { worker: "c", mode: "cli_dispatch", running: false, stale: true },
              ],
              running_count: 1,
            },
          ]
        : []),
      {
        name: "antigravity",
        harness: "antigravity",
        mode: "cli_dispatch",
        workers: [
          { worker: "y", mode: "cli_dispatch", running: false, stale: true },
        ],
        running_count: 0,
      },
    ],
    audit: {
      daemons: {
        all_running: true,
        running_count: 3,
        expected_count: 3,
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: [],
    },
  });

  // 1) Dict/object shape for suppressed_workers: worker b is suppressed -> excluded from restarting N (causes Partial instead of restarting 2), while auth_waiting_pools shows sign-in needed + banner
  const dictPayload = makePayload({
    authWaitingPools: { antigravity: { harness: "antigravity", reason: "token_expired" } },
    suppressedWorkers: { "codex:b": { reason: "crash_loop", count: 5 } },
  });
  sb.exports.renderTopbar(dictPayload);
  sb.exports.renderOverview(dictPayload);
  const statusEl = sb.document.getElementById("topbar-status");
  assert.match(statusEl.innerHTML, /Partial/);
  assert.match(statusEl.innerHTML, /sign-in needed/);
  assert.equal(statusEl.classList.contains("status-warn"), true);
  assert.doesNotMatch(statusEl.innerHTML, /restarting 2/);
  const banner = sb.document.getElementById("ov-live-status-banner");
  assert.equal(banner.classList.contains("hidden"), false);
  assert.match(banner.className, /banner-warn/);
  assert.match(sb.document.getElementById("ov-live-status-title").textContent, /Waiting for Antigravity \(agy\) sign-in/);

  // 2) Array shape for suppressed_workers: suppressing b leaves only c restarting -> still Partial (not Running with restarting 2)
  const arrPayload = makePayload({
    authWaitingPools: { antigravity: { harness: "antigravity", reason: "token_expired" } },
    suppressedWorkers: ["codex:b"],
  });
  sb.exports.renderTopbar(arrPayload);
  assert.match(statusEl.innerHTML, /Partial/);
  assert.match(statusEl.innerHTML, /sign-in needed/);
  assert.doesNotMatch(statusEl.innerHTML, /restarting 2/);

  // 3) When no workers are suppressed (empty dict / empty array), both stale codex workers count as restarting 2 and antigravity counts as sign-in needed -> Running (... · restarting 2 · sign-in needed) with status-warn
  const unsuppressedDict = makePayload({
    authWaitingPools: { antigravity: { harness: "antigravity", reason: "token_expired" } },
    suppressedWorkers: { "codex:b": false },
  });
  sb.exports.renderTopbar(unsuppressedDict);
  assert.match(statusEl.innerHTML, /Running/);
  assert.match(statusEl.innerHTML, /restarting 2/);
  assert.match(statusEl.innerHTML, /sign-in needed/);
  assert.equal(statusEl.classList.contains("status-warn"), true);

  // 4) When only antigravity pool exists and is auth-waiting with 0 running solvers, topbar warns with sign-in needed
  const onlyAuthWait = makePayload({
    authWaitingPools: { antigravity: { harness: "antigravity", reason: "token_expired" } },
    suppressedWorkers: [],
    extraRunningPool: false,
  });
  sb.exports.renderTopbar(onlyAuthWait);
  assert.match(statusEl.innerHTML, /sign-in needed/);
  assert.equal(statusEl.classList.contains("status-warn"), true);
});

test("Harness View preserves fleet-wide blockers and never shows green All checks healthy while warnings exist", () => {
  const sb = makeSandbox({
    prefillElements: [
      ["ov-live-content", "div"],
      ["ov-fleet-flags", "div"],
      ["harness-view-wrap", "div"],
      ["btn-harness-view", "button"],
      ["harness-view-dot", "span"],
      ["harness-view-label", "span"],
      ["harness-view-menu", "div"],
    ],
    extraTestExports: ["renderOverview", "setOverviewHarnessView"],
  });

  const baseData = (fleetFlags, workers = []) => ({
    has_config: true,
    initialized: true,
    pools: [
      { name: "default", harness: "codex", mode: "cli_dispatch", workers: 1, worker_names: ["a"], running_count: 1 },
      { name: "agy", harness: "antigravity", mode: "cli_dispatch", workers: 1, worker_names: ["y"], running_count: 1 },
    ],
    audit: {
      fleet_flags: fleetFlags,
      daemons: {
        all_running: true,
        running_count: 3,
        expected_count: 3,
        daemons: [
          { name: "refresher", running: true },
          { name: "submitter", running: true },
          { name: "hygiene", running: true },
        ],
      },
      workers: workers.length
        ? workers
        : [
            { worker: "a", harness: "codex", pool: "default", state: "WORKING", active_claims: [], flags: ["NO_AUTO_FLAGS"] },
            { worker: "y", harness: "antigravity", pool: "agy", state: "WORKING", active_claims: [], flags: ["NO_AUTO_FLAGS"] },
          ],
    },
  });

  // Switch to Codex Harness View with fleet-wide blockers
  const blockerData = baseData([
    "QUEUE_CORRUPT",
    "LOCK_COLLISION (oeis-a1)",
    "REPEATED_SEND_FAILURES (3)",
    "BACKEND_LOAD_ERROR (boom)",
    "BACKEND_PLUGIN_UNTRUSTED",
    "SUBMITTER_OFFLINE_WITH_PENDING",
    "OFFLINE_SUBMITTER_UNSENT",
    "STALE_PROCESSING",
  ]);
  sb.exports.state.overview = blockerData;
  sb.exports.setOverviewHarnessView("codex", { persist: false });
  const blockerHtml = sb.document.getElementById("ov-fleet-flags").innerHTML;
  assert.match(blockerHtml, /Problem list needs rebuild/);
  assert.match(blockerHtml, /Duplicate solver claim/);
  assert.match(blockerHtml, /Repeated upload failures/);
  assert.match(blockerHtml, /Compute backend error/);
  assert.match(blockerHtml, /Compute backend plugin untrusted/);
  assert.match(blockerHtml, /Proof Submitter stopped with proofs waiting/);
  assert.match(blockerHtml, /Unsent proofs waiting for Proof Submitter/);
  assert.match(blockerHtml, /Proof check stuck in queue/);
  assert.doesNotMatch(blockerHtml, /All Codex checks healthy/);

  // Non-blocker fleet warnings (including suppressed warnings) must NOT render green "All Codex checks healthy"
  for (const warnFlags of [["QUEUE_STALE"], ["CRITIC_VERDICT_RED (x)"], ["CRITIC_VERDICT_YELLOW (x)"], ["BACKLOG_PRESSURE (pending=20)"]]) {
    const warnData = baseData(warnFlags);
    sb.exports.state.overview = warnData;
    sb.exports.renderOverview(warnData);
    const html = sb.document.getElementById("ov-fleet-flags").innerHTML;
    assert.doesNotMatch(html, /All Codex checks healthy/, `Must not show green healthy for ${warnFlags.join(",")}`);
    assert.match(html, /No Codex worker flags/);
    assert.doesNotMatch(html, /badge-ok/);
  }

  // All Harnesses view shows "Fleet warnings active" (badge-warn) when only suppressed warnings exist
  const suppressedOnly = baseData(["BACKLOG_PRESSURE (pending=25)"]);
  sb.exports.state.overview = suppressedOnly;
  sb.exports.setOverviewHarnessView("all", { persist: false });
  const allWarnHtml = sb.document.getElementById("ov-fleet-flags").innerHTML;
  assert.match(allWarnHtml, /Fleet warnings active/);
  assert.match(allWarnHtml, /badge-warn/);
  assert.doesNotMatch(allWarnHtml, /All checks healthy/);

  // Clean state in Harness View renders green "All Codex checks healthy"
  const cleanData = baseData(["NO_AUTO_FLAGS"]);
  sb.exports.state.overview = cleanData;
  sb.exports.setOverviewHarnessView("codex", { persist: false });
  const cleanHtml = sb.document.getElementById("ov-fleet-flags").innerHTML;
  assert.match(cleanHtml, /All Codex checks healthy/);
  assert.match(cleanHtml, /badge-ok/);
});

test("workspace-scoped GET routes and /api/shutdown send X-LTS-Workspace, loaders guard against silent overwrite, and inbox state stays per-workspace", async () => {
  const requests = [];
  let mismatchMode = false;
  const sb = makeSandbox({
    authToken: "tok-ws-scope",
    extraTestExports: [
      "api",
      "loadPrompts",
      "loadWizardData",
      "loadSettings",
      "loadViewedInboxIdsForCurrentWorkspace",
      "markInboxViewed",
      "getUnviewedInboxCount",
      "viewedInboxStorageKey",
    ],
    fetchImpl: async (url, opts = {}) => {
      requests.push({
        method: String(opts.method || "GET").toUpperCase(),
        url: String(url),
        headers: Object.assign({}, opts.headers || {}),
      });
      if (mismatchMode && (String(url).startsWith("/api/prompts") || String(url).startsWith("/api/doctor") || String(url).startsWith("/api/settings"))) {
        return jsonResponse(200, {
          ok: true,
          workspace_root: "/tmp/ws-other",
          has_config: true,
          config_version: "v-other",
          config: {},
        });
      }
      if (String(url).startsWith("/api/overview")) {
        return jsonResponse(200, {
          ok: true,
          workspace_root: mismatchMode ? "/tmp/ws-other" : "/tmp/ws-alpha",
          initialized: true,
          has_config: true,
          audit: { workers: [], daemons: { daemons: [] } },
          pools: [],
        });
      }
      return jsonResponse(200, { ok: true, workspace_root: "/tmp/ws-alpha" });
    },
  });

  const wsAlpha = "/tmp/ws-alpha";
  sb.exports.state.workspaceRoot = wsAlpha;
  const expectedHeader = encodeURIComponent(wsAlpha);

  // 1) All 12 workspace-scoped GET routes send X-LTS-Workspace
  const scopedGetRoutes = [
    "/api/prompts",
    "/api/settings",
    "/api/doctor",
    "/api/daemons/log?name=hygiene",
    "/api/feeds/transcript?id=solver:a",
    "/api/overseer/inbox?worker=a",
    "/api/wizard/provision?since=0",
    "/api/harnesses",
    "/api/harnesses/models",
    "/api/backend/health",
    "/api/pools/status",
    "/api/dev/health",
  ];
  for (const route of scopedGetRoutes) {
    await sb.exports.api("GET", route);
    const req = requests[requests.length - 1];
    assert.equal(req.headers["X-LTS-Workspace"], expectedHeader, `GET ${route} must send X-LTS-Workspace`);
  }

  // POST /api/shutdown sends X-LTS-Workspace; GET /api/overview does NOT
  await sb.exports.api("POST", "/api/shutdown", {});
  assert.equal(requests[requests.length - 1].headers["X-LTS-Workspace"], expectedHeader);
  await sb.exports.api("GET", "/api/overview?window_minutes=20");
  assert.equal(requests[requests.length - 1].headers["X-LTS-Workspace"], undefined);

  // 2) loadPrompts, loadWizardData, and loadSettings do NOT silently overwrite state.workspaceRoot without resetting workspace UI
  mismatchMode = true;
  for (const [label, loaderFn] of [
    ["loadPrompts", () => sb.exports.loadPrompts(false)],
    ["loadWizardData", () => sb.exports.loadWizardData()],
    ["loadSettings", () => sb.exports.loadSettings(true)],
  ]) {
    sb.exports.state.workspaceRoot = wsAlpha;
    sb.exports.state.activeTab = "overview";
    sb.exports.state.prompts = { sentinel: "old" };
    sb.exports.state.doctor = { sentinel: "old" };
    sb.exports.state.settings = { sentinel: "old" };
    sb.exports.state.viewedInboxWorkerCounts = { a: 4 };
    const epochBefore = sb.exports.state.workspaceEpoch;
    await loaderFn();
    await flushMicrotasks();
    assert.ok(
      sb.exports.state.workspaceEpoch > epochBefore,
      `${label} must trigger workspace UI reset instead of silently overwriting workspaceRoot`
    );
    assert.equal(sb.exports.state.workspaceRoot, "/tmp/ws-other");
    assert.equal(sb.exports.state.prompts, null, `${label} must not keep stale prompts across mismatch`);
    assert.equal(sb.exports.state.doctor, null, `${label} must not keep stale doctor across mismatch`);
    assert.equal(sb.exports.state.settings, null, `${label} must not keep stale settings across mismatch`);
    assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.viewedInboxWorkerCounts)), {});
  }
  assert.match(sb.toastTexts().join(" "), /Active workspace changed to \/tmp\/ws-other/);

  // 3) lts_viewed_inbox_ids + state.viewedInboxWorkerCounts stay isolated per workspace
  sb.exports.state.workspaceRoot = "/tmp/ws-one";
  sb.exports.loadViewedInboxIdsForCurrentWorkspace();
  sb.exports.markInboxViewed("a", [{ id: "m-one", acked: false }]);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m-one"] }), 0);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1 }), 0);
  const keyOne = sb.exports.viewedInboxStorageKey("/tmp/ws-one");
  const keyTwo = sb.exports.viewedInboxStorageKey("/tmp/ws-two");
  assert.notEqual(keyOne, "lts_viewed_inbox_ids");
  assert.notEqual(keyOne, keyTwo);
  assert.ok(sb.window.localStorage.getItem(keyOne));
  assert.equal(sb.window.localStorage.getItem("lts_viewed_inbox_ids"), null);

  // Switch to second workspace -> viewed counts and viewed IDs are isolated
  sb.exports.resetWorkspaceUiState();
  sb.exports.state.workspaceRoot = "/tmp/ws-two";
  sb.exports.loadViewedInboxIdsForCurrentWorkspace();
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.viewedInboxWorkerCounts)), {});
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m-one"] }), 1);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1 }), 1);

  sb.exports.markInboxViewed("a", [{ id: "m-two", acked: false }]);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m-two"] }), 0);

  // Switch back to first workspace -> m-one still viewed, m-two unviewed
  sb.exports.resetWorkspaceUiState();
  sb.exports.state.workspaceRoot = "/tmp/ws-one";
  sb.exports.loadViewedInboxIdsForCurrentWorkspace();
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m-one"] }), 0);
  assert.equal(sb.exports.getUnviewedInboxCount({ worker: "a", unread_inbox: 1, unread_inbox_ids: ["m-two"] }), 1);
});

test("pre-auth localStorage overview cache is never hydrated before auth, clears on session expiry/stop, and preserves Cached Syncing indicator", async () => {
  const cachedPayload = JSON.stringify({
    ts: Date.now(),
    data: {
      initialized: true,
      has_config: true,
      workspace_root: "/tmp/ws-cached",
      audit: { host: {}, submitter: { handoff: {}, batch: {} }, refresher: {}, workers: [], daemons: { daemons: [] } },
      pools: [],
    },
  });

  // 1) init() with pending bootstrap exchange must NOT hydrate cached overview before auth resolves
  let resolveExchange = null;
  const sbPreAuth = makeSandbox({
    hash: "#bootstrap=nonce-pending",
    prefillElements: [["ov-banners-bar", "div"]],
    extraTestExports: ["init"],
    fetchImpl: async (url) => {
      if (String(url) === "/api/auth/exchange") {
        return await new Promise((resolve) => {
          resolveExchange = resolve;
        });
      }
      return jsonResponse(200, { ok: true, workspace_root: "/tmp/ws-cached", initialized: true });
    },
  });
  sbPreAuth.window.localStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbPreAuth.window.sessionStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbPreAuth.document.getElementById("ov-live-content").classList.add("hidden");

  const initPending = sbPreAuth.exports.init();
  await flushMicrotasks();
  assert.equal(sbPreAuth.exports.state.overview, null, "Must not hydrate cached overview before auth completes");
  assert.equal(sbPreAuth.document.getElementById("ov-live-content").classList.contains("hidden"), true);
  // Reject auth exchange -> handleSessionExpired clears BOTH sessionStorage and localStorage
  resolveExchange(jsonResponse(401, { ok: false, error: "Invalid bootstrap" }));
  await initPending;
  assert.equal(sbPreAuth.exports.state.overview, null);
  assert.equal(sbPreAuth.window.localStorage.getItem("lts_overview_cache_v1"), null);
  assert.equal(sbPreAuth.window.sessionStorage.getItem("lts_overview_cache_v1"), null);

  // 2) init() with no auth token clears BOTH caches without hydrating
  const sbNoAuth = makeSandbox({ extraTestExports: ["init"] });
  sbNoAuth.window.localStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbNoAuth.window.sessionStorage.setItem("lts_overview_cache_v1", cachedPayload);
  await sbNoAuth.exports.init();
  assert.equal(sbNoAuth.exports.state.overview, null);
  assert.equal(sbNoAuth.window.localStorage.getItem("lts_overview_cache_v1"), null);
  assert.equal(sbNoAuth.window.sessionStorage.getItem("lts_overview_cache_v1"), null);

  // 3) tryHydrateCachedOverview keeps "Cached · Syncing..." intact, and handleSessionExpired/applyServerStoppedState clear BOTH storages
  const sbAuth = makeSandbox({
    authToken: "tok-cache-ok",
    prefillElements: [
      ["ov-banners-bar", "div"],
      ["btn-quit-gui", "button"],
      ["btn-refresh-now", "button"],
    ],
    extraTestExports: ["handleSessionExpired", "applyServerStoppedState"],
  });
  sbAuth.window.localStorage.setItem("lts_overview_cache_v1", cachedPayload);
  assert.equal(sbAuth.exports.tryHydrateCachedOverview("/tmp/ws-cached"), true);
  assert.equal(sbAuth.document.getElementById("sync-indicator").textContent, "Cached · Syncing...");
  assert.equal(sbAuth.document.getElementById("sync-indicator").classList.contains("is-cached"), true);
  assert.equal(sbAuth.document.getElementById("ov-live-content").getAttribute("data-cached-snapshot"), "true");

  sbAuth.window.localStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbAuth.window.sessionStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbAuth.exports.handleSessionExpired();
  assert.equal(sbAuth.window.localStorage.getItem("lts_overview_cache_v1"), null);
  assert.equal(sbAuth.window.sessionStorage.getItem("lts_overview_cache_v1"), null);

  sbAuth.window.localStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbAuth.window.sessionStorage.setItem("lts_overview_cache_v1", cachedPayload);
  sbAuth.exports.applyServerStoppedState({ broadcast: false, showToast: false });
  assert.equal(sbAuth.window.localStorage.getItem("lts_overview_cache_v1"), null);
  assert.equal(sbAuth.window.sessionStorage.getItem("lts_overview_cache_v1"), null);
});

test("disabled effort dropdowns preserve saved pool, Overseer, and Blind Critic efforts when catalog reports effort_supported false", () => {
  const prefill = [
    ["set-handle", "input"],
    ["set-ov-model-codex", "select"],
    ["set-ov-effort-codex", "select"],
    ["set-ov-model-claude", "select"],
    ["set-ov-effort-claude", "select"],
    ["set-ov-model-antigravity", "select"],
    ["set-ov-effort-antigravity", "select"],
    ["set-critic-model-claude", "select"],
    ["set-critic-effort-claude", "select"],
    ["set-critic-model-codex", "select"],
    ["set-critic-effort-codex", "select"],
    ["set-critic-model-antigravity", "select"],
    ["set-critic-effort-antigravity", "select"],
    ["set-pools-list", "div"],
  ];
  const sb = makeSandbox({ prefillElements: prefill });
  sb.exports.state.harnessModels = {
    antigravity: {
      harness: "antigravity",
      source: "agy-cli:models",
      effort_supported: false,
      supported_efforts: [],
      models: [{ id: "gemini-4-neon", label: "Gemini Neon", efforts: [] }],
    },
  };

  const cfgData = {
    has_config: true,
    config_version: "ver-eff-keep",
    config: {
      schema_version: 2,
      github_handle: "before-handle",
      pools: [
        {
          name: "agy",
          harness: "antigravity",
          model: "gemini-4-neon",
          effort: "high",
          workers: 2,
          tier: "any",
          on_quota_hit: "cooldown_and_shift",
          node_affinity: "any",
        },
        {
          name: "gem",
          harness: "gemini-cli",
          model: "default",
          effort: "high",
          workers: 1,
          tier: "any",
          on_quota_hit: "cooldown_and_shift",
          node_affinity: "any",
        },
      ],
      overseer: {
        models: { antigravity: "gemini-4-neon" },
        efforts: { antigravity: "xhigh" },
        critic_models: { antigravity: "gemini-4-neon" },
        critic_efforts: { antigravity: "max" },
      },
      backend: { provider: "local", fallback_local: true, nodes: [] },
      tools: {},
      resources: {},
      submission: {},
      discovery: {},
      hygiene: {},
    },
  };

  sb.exports.state.settings = cfgData;
  sb.exports.populateSettingsForm(cfgData);

  const ovEffEl = sb.document.getElementById("set-ov-effort-antigravity");
  const criticEffEl = sb.document.getElementById("set-critic-effort-antigravity");
  assert.equal(ovEffEl.disabled, true);
  assert.equal(ovEffEl.value, "xhigh");
  assert.equal(ovEffEl.getAttribute("data-effort-clamped"), null);
  assert.equal(criticEffEl.disabled, true);
  assert.equal(criticEffEl.value, "max");
  assert.equal(criticEffEl.getAttribute("data-effort-clamped"), null);

  // Rendered pool markup keeps the saved effort selected while disabled
  const poolsBox = sb.document.getElementById("set-pools-list");
  assert.match(poolsBox.innerHTML, /id="set-pool-0-effort"[^>]*disabled/);
  assert.match(poolsBox.innerHTML, /<option value="high" selected>/);

  // Populate live DOM pool rows with disabled effort selects (even if browser value fell back to "default")
  poolsBox.innerHTML = "";
  addPoolRow(sb.document, poolsBox, 0, {
    name: "agy",
    harness: "antigravity",
    model: "gemini-4-neon",
    effort: "default",
    workers: 2,
    tier: "any",
    on_quota_hit: "cooldown_and_shift",
    node_affinity: "any",
  });
  addPoolRow(sb.document, poolsBox, 1, {
    name: "gem",
    harness: "gemini-cli",
    model: "default",
    effort: "high",
    workers: 1,
    tier: "any",
    on_quota_hit: "cooldown_and_shift",
    node_affinity: "any",
  });
  poolsBox.querySelectorAll('[data-pool-key="effort"]').forEach((el) => {
    el.disabled = true;
  });

  // Edit an unrelated Settings field and serialize payload
  sb.document.getElementById("set-handle").value = "after-handle";
  const payload = sb.exports.readSettingsFormPayload();
  assert.ok(payload);
  assert.equal(payload.github_handle, "after-handle");
  assert.equal(payload.pools[0].effort, "high", "Antigravity pool effort must be preserved");
  assert.equal(payload.pools[1].effort, "default", "Inherently unsupported harness effort still coerces to default");
  assert.equal(payload.overseer.efforts.antigravity, "xhigh", "Antigravity Overseer effort must be preserved");
  assert.equal(payload.overseer.critic_efforts.antigravity, "max", "Antigravity Blind Critic effort must be preserved");
});

test("cross-workspace provisioning defers concurrent refreshOverview and 409 mismatch until pollProvisionJob switches cleanly", async () => {
  const prefill = [
    ["wiz-doc-summary", "span"],
    ["wiz-step-1", "section"],
    ["wiz-step-2", "section"],
    ["wiz-step-3", "section"],
    ["wiz-step-4", "section"],
    ["wiz-step-5", "section"],
  ];
  const oldWs = "/tmp/ws-old";
  const newWs = "/tmp/ws-new";
  let provCallCount = 0;

  const sb = makeSandbox({
    authToken: "tok-prov-race",
    prefillElements: prefill,
    extraTestExports: ["api", "refreshOverview", "loadSettings"],
    fetchImpl: async (url, opts = {}) => {
      const u = String(url);
      const wsHdr = opts.headers && opts.headers["X-LTS-Workspace"] ? decodeURIComponent(opts.headers["X-LTS-Workspace"]) : "";
      if (u.startsWith("/api/overview")) {
        return jsonResponse(200, {
          ok: true,
          workspace_root: newWs,
          initialized: true,
          has_config: true,
          ts: "2027-01-02T12:00:00Z",
          audit: { workers: [], daemons: { daemons: [] } },
          pools: [],
        });
      }
      if (u.startsWith("/api/settings")) {
        if (wsHdr && wsHdr !== newWs) {
          return jsonResponse(409, {
            ok: false,
            code: "workspace_mismatch",
            active_workspace: newWs,
            error: "Active workspace changed in another tab",
          });
        }
        return jsonResponse(200, { ok: true, workspace_root: newWs, has_config: true, config_version: "v-new", config: {} });
      }
      if (u.startsWith("/api/wizard/provision")) {
        provCallCount += 1;
        if (wsHdr !== newWs) {
          return jsonResponse(409, {
            ok: false,
            code: "workspace_mismatch",
            active_workspace: newWs,
            error: "Workspace switched to target",
          });
        }
        return jsonResponse(200, {
          ok: true,
          id: "job-cross-1",
          status: "done",
          workspace_root: newWs,
          logs: ["[done] workspace switched"],
          total_lines: 2,
          stages: [{ id: "init", label: "Init", status: "done", elapsed_sec: 1.2 }],
          result: { warnings: [], mcp_registrations: [] },
        });
      }
      if (u.startsWith("/api/doctor") || u.startsWith("/api/prompts") || u.startsWith("/api/harnesses")) {
        return jsonResponse(200, { ok: true, workspace_root: newWs, has_config: true, harnesses: [] });
      }
      return jsonResponse(200, { ok: true, workspace_root: newWs });
    },
  });

  // Intercept cross-tab broadcastSync messages written to localStorage
  const broadcasts = [];
  const origSetItem = sb.window.localStorage.setItem.bind(sb.window.localStorage);
  sb.window.localStorage.setItem = (k, v) => {
    if (String(k).startsWith("lts-fleet-sync-")) {
      try {
        broadcasts.push(JSON.parse(String(v)));
      } catch (_e) {}
    }
    return origSetItem(k, v);
  };

  sb.exports.state.workspaceRoot = oldWs;
  sb.exports.state.activeTab = "wizard";
  sb.exports.state.wizardStep = 4;
  sb.exports.state.provJobId = "job-cross-1";
  sb.exports.state.provTargetWorkspace = newWs;
  sb.exports.state.overview = { workspace_root: oldWs, initialized: true };
  sb.exports.state.viewedInboxWorkerCounts = { a: 2 };
  sb.document.getElementById("wiz-prov-log").textContent = "Starting setup...";
  sb.document.getElementById("wiz-prov-log-details").classList.remove("hidden");
  sb.document.getElementById("wiz-prov-done-banner").classList.add("hidden");

  const epochBefore = sb.exports.state.workspaceEpoch;
  sb.exports.pollProvisionJob(650);
  assert.ok(sb.exports.state.provTimer !== null, "pollProvisionJob timer should be armed");

  // 1) Background refreshOverview resolving with provTargetWorkspace must defer instead of resetting or aborting pollProvisionJob
  const ovRes = await sb.exports.refreshOverview({ silent: true, force: true });
  assert.equal(ovRes, false);
  assert.equal(sb.exports.state.workspaceEpoch, epochBefore);
  assert.equal(sb.exports.state.workspaceRoot, oldWs);
  assert.equal(sb.exports.state.provJobId, "job-cross-1");
  assert.equal(sb.exports.state.provTargetWorkspace, newWs);
  assert.ok(sb.exports.state.provTimer !== null, "provTimer must remain intact after background refreshOverview");
  assert.equal(sb.toastTexts().length, 0);

  // 2) Concurrent workspace-scoped GET hitting 409 workspace_mismatch for provTargetWorkspace must defer silently without other-tab toast or reset
  const loadSetRes = await sb.exports.loadSettings(true);
  assert.equal(loadSetRes, false);
  assert.equal(sb.exports.state.workspaceEpoch, epochBefore);
  assert.equal(sb.exports.state.workspaceRoot, oldWs);
  assert.equal(sb.exports.state.provJobId, "job-cross-1");
  assert.equal(sb.exports.state.provTargetWorkspace, newWs);
  assert.ok(sb.exports.state.provTimer !== null, "provTimer must remain intact after concurrent 409");
  assert.equal(sb.toastTexts().length, 0, "No spurious other-tab toast during active cross-workspace provisioning");

  // 3) Now pollProvisionJob fires: retries with workspaceHeaderOverride, resets workspace UI, preserves Step 4 completion banner, and broadcasts workspace_switch
  await sb.clock.advance(700);
  await flushMicrotasks(12);

  assert.equal(provCallCount, 2, "pollProvisionJob should retry once with provTargetWorkspace header after 409");
  assert.ok(sb.exports.state.workspaceEpoch > epochBefore, "pollProvisionJob must reset workspace UI on target switch");
  assert.equal(sb.exports.state.workspaceRoot, newWs);
  assert.equal(sb.exports.state.provJobId, "");
  assert.equal(sb.exports.state.provTargetWorkspace, "");
  assert.equal(sb.exports.state.wizardStep, 4);
  assert.equal(sb.exports.state.wizardProvisionDone, true);
  assert.deepEqual(JSON.parse(JSON.stringify(sb.exports.state.viewedInboxWorkerCounts)), {});
  assert.equal(sb.document.getElementById("wiz-prov-done-banner").classList.contains("hidden"), false);
  assert.equal(sb.document.getElementById("wiz-prov-progress").classList.contains("hidden"), false);
  assert.match(sb.document.getElementById("wiz-prov-log").textContent, /Starting setup\.\.\./);
  assert.match(sb.document.getElementById("wiz-prov-log").textContent, /\[done\] workspace switched/);
  assert.ok(
    broadcasts.some((m) => m && m.kind === "workspace_switch" && m.workspace_root === newWs),
    "Expected workspace_switch cross-tab broadcast for target workspace"
  );
});
