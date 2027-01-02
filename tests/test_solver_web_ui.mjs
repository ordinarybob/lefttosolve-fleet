import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "..", "lts_fleet", "web");
const INDEX_HTML_PATH = path.join(WEB_DIR, "index.html");
const SOLVER_WEB_JS_PATH = path.join(WEB_DIR, "solver_web.js");
const SOLVER_GRAPH_JS_PATH = path.join(WEB_DIR, "solver_graph.js");

function matchesSimpleSelector(el, selector) {
  if (!el || el.nodeType !== 1) return false;
  const sel = String(selector || "").trim();
  if (!sel) return false;
  if (sel.includes(",")) {
    return sel.split(",").some((part) => matchesSimpleSelector(el, part.trim()));
  }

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
    if (this._el._className) this._el._attrs.set("class", this._el._className);
    else this._el._attrs.delete("class");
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

function parseMiniHtml(doc, html) {
  const root = doc.createElement("div");
  const stack = [root];
  const tokenRe = /<(\/)?([a-zA-Z0-9_-]+)([^>]*)>|([^<]+)/g;
  const voidTags = new Set(["input", "br", "hr", "img", "meta", "link"]);
  let m;
  while ((m = tokenRe.exec(String(html || ""))) !== null) {
    if (m[4] !== undefined) {
      const parent = stack[stack.length - 1];
      parent.textContent += m[4]
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&amp;/g, "&");
      continue;
    }
    const isClose = Boolean(m[1]);
    const tag = m[2].toLowerCase();
    const rawAttrs = m[3] || "";
    if (isClose) {
      for (let i = stack.length - 1; i >= 1; i--) {
        if (stack[i].tagName.toLowerCase() === tag) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const el = doc.createElement(tag);
    const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>/]+)))?/g;
    let am;
    while ((am = attrRe.exec(rawAttrs)) !== null) {
      const k = am[1];
      if (!k || k === "/") continue;
      const v = am[2] ?? am[3] ?? am[4] ?? "";
      el.setAttribute(k, v);
    }
    stack[stack.length - 1].appendChild(el);
    const selfClosing = rawAttrs.trim().endsWith("/") || voidTags.has(tag);
    if (!selfClosing) {
      stack.push(el);
    }
  }
  return root._children.slice();
}

function createMockCanvas2dContext() {
  const ops = [];
  const makeGradient = () => ({ addColorStop() {} });
  const ctx = {
    ops,
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    lineCap: "butt",
    font: "",
    textAlign: "left",
    textBaseline: "alphabetic",
    setTransform() {},
    clearRect() {
      ops.push("clearRect");
    },
    createRadialGradient: makeGradient,
    fillRect() {
      ops.push("fillRect");
    },
    save() {},
    restore() {},
    beginPath() {},
    closePath() {},
    moveTo() {},
    lineTo() {},
    quadraticCurveTo() {},
    arc(x, y, r) {
      ops.push({ op: "arc", x, y, r });
    },
    fill() {},
    stroke() {},
    setLineDash() {},
    measureText(str) {
      return { width: String(str ?? "").length * 6 };
    },
    fillText(text, x, y) {
      ops.push({ op: "fillText", text: String(text ?? ""), x, y });
    },
  };
  return ctx;
}

class MockElement {
  constructor(tagName = "div", id = "", namespaceURI = "http://www.w3.org/1999/xhtml") {
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this.namespaceURI = namespaceURI;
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
    this.title = "";
    this.width = 800;
    this.height = 520;
    this.clientWidth = 800;
    this.clientHeight = 520;
    this.offsetWidth = 800;
    this.offsetHeight = 520;
    this.isConnected = true;
    this.options = [];
    this._rect = { left: 0, top: 0, right: 800, bottom: 520, width: 800, height: 520 };
    this._ctx2d = this.tagName === "CANVAS" ? createMockCanvas2dContext() : null;
    if (this._id) this._attrs.set("id", this._id);
  }
  get id() {
    return this._id;
  }
  set id(val) {
    this._id = String(val || "");
    if (this._id) this._attrs.set("id", this._id);
    else this._attrs.delete("id");
    if (this.ownerDocument && this._id) this.ownerDocument._register(this);
  }
  get className() {
    return this._className;
  }
  set className(val) {
    this._className = String(val || "");
    if (this._className) this._attrs.set("class", this._className);
    else this._attrs.delete("class");
  }
  get innerHTML() {
    return this._innerHTML;
  }
  set innerHTML(val) {
    this._innerHTML = String(val ?? "");
    this._children = [];
    if (this.tagName === "SELECT") this.options = [];
    if (this._innerHTML && this.ownerDocument && this._innerHTML.includes("<")) {
      for (const ch of parseMiniHtml(this.ownerDocument, this._innerHTML)) {
        this.appendChild(ch);
      }
    }
  }
  get children() {
    return this._children.slice();
  }
  get firstElementChild() {
    return this._children[0] || null;
  }
  getContext(type) {
    if (type === "2d" && this.tagName === "CANVAS") return this._ctx2d;
    return null;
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
  }
  removeAttribute(name) {
    const key = String(name);
    this._attrs.delete(key);
    if (key === "class") this._className = "";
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
      if (this.options.length === 1 && !this.value) this.value = child.value;
    }
    if (this.ownerDocument) this.ownerDocument._registerTree(child);
    return child;
  }
  replaceChildren(...nodes) {
    this._children = [];
    if (this.tagName === "SELECT") this.options = [];
    for (const n of nodes) {
      if (n) this.appendChild(n);
    }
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
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSimpleSelector(cur, selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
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
    const arr = this._listeners.get(String(type));
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx !== -1) arr.splice(idx, 1);
  }
  dispatchEvent(ev) {
    const event = {
      type: ev.type,
      target: ev.target || this,
      currentTarget: this,
      key: ev.key || "",
      clientX: ev.clientX ?? 0,
      clientY: ev.clientY ?? 0,
      pointerId: ev.pointerId,
      pointerType: ev.pointerType,
      buttons: ev.buttons,
      deltaY: ev.deltaY ?? 0,
      button: ev.button ?? 0,
      bubbles: ev.bubbles !== false,
      defaultPrevented: false,
      _stopped: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        this._stopped = true;
      },
    };
    let cur = this;
    while (cur) {
      event.currentTarget = cur;
      const fns = cur._listeners.get(event.type) || [];
      for (const fn of fns.slice()) fn(event);
      if (!event.bubbles || event._stopped) break;
      cur = cur.parentElement || (cur === this.ownerDocument?.body ? this.ownerDocument : null);
    }
    return event;
  }
  getBoundingClientRect() {
    return { ...this._rect };
  }
}

function makeSandbox({ loadSolverGraph = false, reducedMotion = true, apiImpl = null } = {}) {
  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const documentElement = new MockElement("html");
  documentElement.setAttribute("data-theme", "dark");
  const body = new MockElement("body");

  const document = {
    documentElement,
    body,
    activeElement: body,
    visibilityState: "visible",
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
    createElementNS(ns, tag) {
      const el = new MockElement(tag, "", ns);
      el.ownerDocument = document;
      return el;
    },
    ensureElement(id, tag = "div", parent = body) {
      if (byId.has(id)) return byId.get(id);
      const el = new MockElement(tag, id);
      parent.appendChild(el);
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
        key: ev.key || "",
        target: ev.target || body,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      };
      const fns = docListeners.get(event.type) || [];
      for (const fn of fns.slice()) fn(event);
      return event;
    },
  };

  documentElement.ownerDocument = document;
  body.ownerDocument = document;
  documentElement.appendChild(body);

  // Build Solver Graph + Solver Web DOM matching index.html
  const shell = document.ensureElement("sg-shell", "div");
  const stage = document.ensureElement("sg-stage", "div", shell);
  document.ensureElement("topbar-solver-graph-wrap", "div");
  document.ensureElement("btn-topbar-solver-graph", "button");
  document.ensureElement("sg-topbar-count", "span");
  document.ensureElement("panel-solver-graph", "section");
  document.ensureElement("sg-category-select", "select", shell);
  document.ensureElement("sg-problem-search", "input", shell);
  document.ensureElement("sg-problem-select", "select", shell);
  document.ensureElement("sg-btn-zoom-out", "button", shell);
  document.ensureElement("sg-btn-fit", "button", shell);
  document.ensureElement("sg-btn-zoom-in", "button", shell);
  document.ensureElement("sg-btn-refresh", "button", shell);
  document.ensureElement("sg-btn-back-overview", "button", shell);
  document.ensureElement("sg-btn-mode-web", "button", shell);
  document.ensureElement("sg-btn-mode-simple", "button", shell);
  document.ensureElement("sg-problem-ribbon", "div", shell);
  document.ensureElement("sg-contrib-bar", "div", shell);

  const svg = document.ensureElement("sg-svg", "svg", stage);
  const defs = document.ensureElement("sg-defs", "defs", svg);
  const viewport = document.ensureElement("sg-viewport", "g", svg);
  document.ensureElement("sg-edges", "g", viewport);
  document.ensureElement("sg-nodes", "g", viewport);
  document.ensureElement("sg-empty", "div", stage);
  const svgTooltip = document.ensureElement("sg-tooltip", "div", stage);
  svgTooltip.classList.add("hidden");

  const webLayer = document.ensureElement("sg-web-layer", "div", stage);
  const canvas = document.ensureElement("sg-web-canvas", "canvas", webLayer);
  document.ensureElement("sg-web-status", "div", webLayer);
  document.ensureElement("sg-web-tooltip", "div", webLayer);
  const webFilter = document.ensureElement("sg-web-filter", "div", webLayer);
  document.ensureElement("sg-web-search", "input", webFilter);
  const chips = document.ensureElement("sg-web-chips", "div", webFilter);
  for (const [val, label] of [
    ["all", "All"],
    ["worked", "Mine"],
    ["upstream", "Upstream"],
    ["catalog", "Catalog"],
  ]) {
    const chip = document.createElement("button");
    chip.className = "sg-web-chip";
    chip.setAttribute("data-web-filter", val);
    chip.setAttribute("aria-pressed", val === "all" ? "true" : "false");
    chip.textContent = label;
    chips.appendChild(chip);
  }
  document.ensureElement("sg-web-crumbs", "nav", shell);
  document.ensureElement("sg-web-hud-card", "div", shell);

  let rafSeq = 1;
  let rafQueue = new Map();
  let fakeNow = 1000;

  function flushFrames(maxFrames = 12, stepMs = 16) {
    let ran = 0;
    while (rafQueue.size > 0 && ran < maxFrames) {
      const batch = Array.from(rafQueue.entries());
      rafQueue.clear();
      fakeNow += stepMs;
      for (const [, cb] of batch) {
        cb(fakeNow);
      }
      ran++;
    }
    return ran;
  }

  const window = {
    innerWidth: 1440,
    innerHeight: 900,
    devicePixelRatio: 1,
    matchMedia(query) {
      const isReduce = String(query || "").includes("prefers-reduced-motion");
      return { matches: isReduce ? reducedMotion : false };
    },
    requestAnimationFrame(cb) {
      const id = rafSeq++;
      rafQueue.set(id, cb);
      return id;
    },
    cancelAnimationFrame(id) {
      rafQueue.delete(id);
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
    Element: MockElement,
    HTMLElement: MockElement,
    SVGElement: MockElement,
    console,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Map,
    Set,
    WeakSet,
    JSON,
    RegExp,
    Error,
    Promise,
    Date,
    performance: { now: () => fakeNow },
    URLSearchParams,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => window.requestAnimationFrame(cb),
    cancelAnimationFrame: (id) => window.cancelAnimationFrame(id),
    __LTS_NODE_TEST_HARNESS__: true,
  };
  contextObj.globalThis = contextObj;

  const ctx = vm.createContext(contextObj);
  vm.runInContext(fs.readFileSync(SOLVER_WEB_JS_PATH, "utf8"), ctx, { filename: SOLVER_WEB_JS_PATH });
  if (loadSolverGraph) {
    vm.runInContext(fs.readFileSync(SOLVER_GRAPH_JS_PATH, "utf8"), ctx, {
      filename: SOLVER_GRAPH_JS_PATH,
    });
  }

  const sw = window.LtsSolverWeb;
  const sg = window.LtsSolverGraph || null;
  assert.ok(sw, "Expected window.LtsSolverWeb to be exported");
  if (loadSolverGraph) {
    assert.ok(sg, "Expected window.LtsSolverGraph to be exported");
  }

  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  const fmtNumber = (n) => (Number.isFinite(Number(n)) ? String(n) : "0");
  const fmtSec = (s) => `${s}s`;
  const harnessLabel = (h) =>
    ({ codex: "Codex", "claude-code": "Claude Code", antigravity: "Antigravity" }[h] || String(h || "Other"));

  const apiCalls = [];
  const api = async (method, reqPath, body = null, opts = {}) => {
    apiCalls.push({ method, path: reqPath, body, opts });
    if (typeof apiImpl === "function") return apiImpl(method, reqPath, body, opts);
    return { ok: true, status: 200, data: { ok: true, level: "categories", nodes: [] } };
  };

  return {
    sw,
    sg,
    document,
    window,
    canvas,
    api,
    apiCalls,
    esc,
    fmtNumber,
    fmtSec,
    harnessLabel,
    flushFrames,
  };
}

async function flushMicrotasks(turns = 6) {
  for (let i = 0; i < turns; i++) {
    await Promise.resolve();
  }
}

function plain(val) {
  return JSON.parse(JSON.stringify(val));
}

test("index.html wires Solver Web elements & scripts and solver_web.js has zero inline style= attributes", () => {
  const html = fs.readFileSync(INDEX_HTML_PATH, "utf8");
  for (const id of [
    "sg-web-layer",
    "sg-web-canvas",
    "sg-web-status",
    "sg-web-tooltip",
    "sg-web-filter",
    "sg-web-search",
    "sg-web-chips",
    "sg-web-crumbs",
    "sg-web-hud-card",
    "sg-btn-mode-web",
    "sg-btn-mode-simple",
  ]) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `Missing #${id} in index.html`);
  }

  const swIdx = html.indexOf('<script src="/static/solver_web.js"></script>');
  const sgIdx = html.indexOf('<script src="/static/solver_graph.js"></script>');
  assert.ok(swIdx !== -1, "Missing solver_web.js script tag");
  assert.ok(sgIdx !== -1 && swIdx < sgIdx, "solver_web.js must load before solver_graph.js");

  const src = fs.readFileSync(SOLVER_WEB_JS_PATH, "utf8");
  assert.equal(/\bstyle\s*=\s*["'`]/i.test(src), false, "Inline HTML style= attribute found in solver_web.js");
});

test("computeClusterPositions is deterministic, finite, and well-spread across all levels, empty, and single-node", () => {
  const { sw } = makeSandbox();

  // Empty inputs
  assert.deepEqual(plain(sw.computeClusterPositions([], "categories")), []);
  assert.deepEqual(plain(sw.computeClusterPositions([], "fields")), []);
  assert.deepEqual(plain(sw.computeClusterPositions([], "problems")), []);

  // Single-node inputs
  for (const [level, node] of [
    ["categories", { key: "oeis", label: "OEIS", total: 100, worked: 5 }],
    ["fields", { key: "Number Theory", label: "Number Theory", total: 50, worked: 2 }],
    ["problems", { id: "oeis-a1", status: "worked", local_proofs: 1, fame: 10 }],
  ]) {
    const pos = sw.computeClusterPositions([node], level);
    assert.equal(pos.length, 1);
    assert.ok(Number.isFinite(pos[0].x) && Number.isFinite(pos[0].y) && Number.isFinite(pos[0].z));
    assert.ok(Number.isFinite(pos[0].r) && pos[0].r > 0);
  }

  // Categories determinism & non-overlap
  const cats = Array.from({ length: 10 }, (_, i) => ({
    key: `cat-${i}`,
    label: `Category ${i}`,
    total: 500 + i * 300,
    worked: i < 4 ? i + 1 : 0,
  }));
  const cPos1 = plain(sw.computeClusterPositions(cats, "categories"));
  const cPos2 = plain(sw.computeClusterPositions(cats, "categories"));
  assert.deepEqual(cPos1, cPos2, "categories layout must be deterministic");
  assert.equal(cPos1.length, cats.length);
  for (let i = 0; i < cPos1.length; i++) {
    for (let j = i + 1; j < cPos1.length; j++) {
      const dist = Math.hypot(
        cPos1[i].x - cPos1[j].x,
        cPos1[i].y - cPos1[j].y,
        cPos1[i].z - cPos1[j].z
      );
      assert.ok(dist > cPos1[i].r + cPos1[j].r, `Categories ${i} & ${j} overlap (dist=${dist})`);
    }
  }

  // Fields determinism & non-overlap
  const fields = Array.from({ length: 12 }, (_, i) => ({
    key: `Field ${i}`,
    label: `Field ${i}`,
    total: 200 + i * 80,
    worked: i % 3 === 0 ? 3 : 0,
  }));
  const fPos1 = plain(sw.computeClusterPositions(fields, "fields"));
  const fPos2 = plain(sw.computeClusterPositions(fields, "fields"));
  assert.deepEqual(fPos1, fPos2, "fields layout must be deterministic");
  for (let i = 0; i < fPos1.length; i++) {
    for (let j = i + 1; j < fPos1.length; j++) {
      const dist = Math.hypot(
        fPos1[i].x - fPos1[j].x,
        fPos1[i].y - fPos1[j].y,
        fPos1[i].z - fPos1[j].z
      );
      assert.ok(dist > fPos1[i].r + fPos1[j].r, `Fields ${i} & ${j} overlap (dist=${dist})`);
    }
  }

  // Problems concentric shells & determinism
  const problems = [
    ...Array.from({ length: 6 }, (_, i) => ({ id: `w-${i}`, status: "worked", local_proofs: 1, fame: 20 })),
    ...Array.from({ length: 8 }, (_, i) => ({ id: `u-${i}`, status: "upstream", upstream_reduced: true })),
    ...Array.from({ length: 12 }, (_, i) => ({ id: `c-${i}`, status: "catalog" })),
  ];
  const pPos1 = plain(sw.computeClusterPositions(problems, "problems"));
  const pPos2 = plain(sw.computeClusterPositions(problems, "problems"));
  assert.deepEqual(pPos1, pPos2, "problems layout must be deterministic");
  const meanRad = (slice) =>
    slice.reduce((acc, p) => acc + Math.hypot(p.x, p.y, p.z), 0) / slice.length;
  const workedR = meanRad(pPos1.slice(0, 6));
  const upstreamR = meanRad(pPos1.slice(6, 14));
  const catalogR = meanRad(pPos1.slice(14));
  assert.ok(workedR < upstreamR && upstreamR < catalogR, `Expected shell order worked < upstream < catalog (${workedR}, ${upstreamR}, ${catalogR})`);
  for (let i = 0; i < pPos1.length; i++) {
    assert.ok(Number.isFinite(pPos1[i].x) && Number.isFinite(pPos1[i].y) && Number.isFinite(pPos1[i].z));
    for (let j = i + 1; j < pPos1.length; j++) {
      const dist = Math.hypot(
        pPos1[i].x - pPos1[j].x,
        pPos1[i].y - pPos1[j].y,
        pPos1[i].z - pPos1[j].z
      );
      assert.ok(dist > 1.0, `Problems ${i} & ${j} collapsed at same position`);
    }
  }
});

test("project3D centers origin, scales with perspective, and culls behind-camera points", () => {
  const { sw } = makeSandbox();
  const cam = { yaw: 0, pitch: 0, distance: 640, fov: 560, zoomBoost: 1, tx: 0, ty: 0, tz: 0 };

  const origin = sw.project3D({ x: 0, y: 0, z: 0 }, cam, 800, 500);
  assert.equal(origin.visible, true);
  assert.equal(origin.sx, 400);
  assert.equal(origin.sy, 250);
  assert.ok(origin.scale > 0);

  const near = sw.project3D({ x: 50, y: 0, z: -200 }, cam, 800, 500);
  const far = sw.project3D({ x: 50, y: 0, z: 200 }, cam, 800, 500);
  assert.equal(near.visible, true);
  assert.equal(far.visible, true);
  assert.ok(near.scale > far.scale, "Closer point must have larger perspective scale");
  assert.ok(near.sx - 400 > far.sx - 400, "Closer point must project farther from center");

  const behind = sw.project3D({ x: 0, y: 0, z: -640 }, cam, 800, 500);
  assert.equal(behind.visible, false);
  assert.equal(behind.scale, 0);

  const barelyBehind = sw.project3D({ x: 0, y: 0, z: -629 }, cam, 800, 500);
  assert.equal(barelyBehind.visible, false);
  assert.equal(barelyBehind.scale, 0);
});

test("filterVisibleNodes filters by status and case-insensitive substring on id/title/label/key", () => {
  const { sw } = makeSandbox();
  const nodes = [
    { id: "oeis-a1", title: "Prime Gaps", status: "worked", local_status: "proved" },
    { id: "mo-42", title: "Lattice Pack", status: "upstream", upstream_reduced: true },
    { id: "erdos-7", title: "Unit Distances", status: "catalog" },
    { key: "Number Theory", label: "Number Theory", worked: 3 }, // inferred worked
    { key: "Topology", label: "Algebraic Topology", upstream_reduced: 2 }, // inferred upstream
  ];

  assert.deepEqual(plain(sw.filterVisibleNodes(null, "all", "")), []);
  assert.equal(sw.filterVisibleNodes(nodes, "all", "").length, 5);
  assert.deepEqual(
    plain(sw.filterVisibleNodes(nodes, "worked", "").map((n) => n.id || n.key)),
    ["oeis-a1", "Number Theory"]
  );
  assert.deepEqual(
    plain(sw.filterVisibleNodes(nodes, "upstream", "").map((n) => n.id || n.key)),
    ["mo-42", "Topology"]
  );
  assert.deepEqual(
    plain(sw.filterVisibleNodes(nodes, "catalog", "").map((n) => n.id || n.key)),
    ["erdos-7"]
  );

  // Case-insensitive substring matching across id, title, label, key
  assert.deepEqual(plain(sw.filterVisibleNodes(nodes, "all", "  OEIS-A  ").map((n) => n.id)), ["oeis-a1"]);
  assert.deepEqual(plain(sw.filterVisibleNodes(nodes, "all", "lattice").map((n) => n.id)), ["mo-42"]);
  assert.deepEqual(plain(sw.filterVisibleNodes(nodes, "all", "ALGEBRAIC").map((n) => n.key)), ["Topology"]);
  assert.deepEqual(plain(sw.filterVisibleNodes(nodes, "all", "number ").map((n) => n.key)), ["Number Theory"]);
  assert.deepEqual(plain(sw.filterVisibleNodes(nodes, "worked", "lattice")), []);
});

test("lifecycle: init/activate/loadLevel/stepBack caching/refresh bypass/stale reqSeq/error/resetWorkspaceState", async () => {
  const pending = new Map();
  let nextMode = "normal";

  const sb = makeSandbox({
    reducedMotion: true,
    apiImpl(_method, reqPath) {
      if (nextMode === "error") {
        return Promise.resolve({
          ok: false,
          status: 500,
          data: { ok: false, error: "Catalog unavailable" },
        });
      }
      if (nextMode === "defer") {
        return new Promise((resolve) => {
          pending.set(reqPath, resolve);
        });
      }
      if (reqPath === "/api/solver-graph/web") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "categories",
            catalog_total: 100,
            total_worked: 4,
            upstream_roots_count: 2,
            nodes: [{ key: "oeis", label: "OEIS", total: 100, worked: 4, proved: 2, field_count: 3 }],
          },
        });
      }
      if (reqPath === "/api/solver-graph/web?category=oeis") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "fields",
            category: "oeis",
            category_label: "OEIS",
            total_in_category: 100,
            worked_in_category: 4,
            nodes: [{ key: "Number Theory", label: "Number Theory", total: 60, worked: 3 }],
          },
        });
      }
      if (reqPath.startsWith("/api/solver-graph/web?category=oeis&field=Number%20Theory")) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "problems",
            category: "oeis",
            category_label: "OEIS",
            field: "Number Theory",
            total_in_slice: 60,
            worked_count: 1,
            truncated: false,
            nodes: [{ id: "oeis-a1", title: "Prime gap", status: "worked", local_status: "proved", local_proofs: 1 }],
          },
        });
      }
      return Promise.resolve({ ok: true, status: 200, data: { ok: true, level: "categories", nodes: [] } });
    },
  });

  sb.sw.init({
    api: sb.api,
    esc: sb.esc,
    fmtNumber: sb.fmtNumber,
    harnessLabel: sb.harnessLabel,
  });

  // Activate loads Layer 1
  sb.sw.activate();
  await flushMicrotasks();
  assert.equal(sb.apiCalls.length, 1);
  assert.equal(sb.apiCalls[0].path, "/api/solver-graph/web");
  assert.equal(sb.sw.getState().level, "categories");
  assert.equal(sb.sw.getState().nodeCount, 1);

  // Drill into Layer 2 -> Layer 3
  await sb.sw.loadLevel({ category: "oeis" });
  assert.equal(sb.apiCalls.length, 2);
  assert.equal(sb.apiCalls[1].path, "/api/solver-graph/web?category=oeis");
  assert.equal(sb.sw.getState().level, "fields");

  await sb.sw.loadLevel({ category: "oeis", field: "Number Theory" });
  assert.equal(sb.apiCalls.length, 3);
  assert.equal(sb.apiCalls[2].path, "/api/solver-graph/web?category=oeis&field=Number%20Theory&cap=500");
  assert.equal(sb.sw.getState().level, "problems");

  // stepBack from Layer 3 -> Layer 2 -> Layer 1 uses cache (zero new API calls!)
  assert.equal(sb.sw.stepBack(), true);
  await flushMicrotasks();
  assert.equal(sb.sw.getState().level, "fields");
  assert.equal(sb.apiCalls.length, 3, "stepBack to Layer 2 must hit cache");

  assert.equal(sb.sw.stepBack(), true);
  await flushMicrotasks();
  assert.equal(sb.sw.getState().level, "categories");
  assert.equal(sb.apiCalls.length, 3, "stepBack to Layer 1 must hit cache");

  assert.equal(sb.sw.stepBack(), false, "stepBack at Layer 1 returns false");

  // refresh bypasses cache for current slice
  await sb.sw.refresh();
  assert.equal(sb.apiCalls.length, 4, "refresh must bypass cache");
  assert.equal(sb.apiCalls[3].path, "/api/solver-graph/web");

  // Stale reqSeq cancellation: slow oeis request must NOT overwrite newer mo response
  nextMode = "defer";
  const pSlow = sb.sw.loadLevel({ category: "oeis", skipCache: true });
  const pFast = sb.sw.loadLevel({ category: "mo", skipCache: true });
  assert.equal(sb.sw.getState().loading, true);

  pending.get("/api/solver-graph/web?category=mo")({
    ok: true,
    status: 200,
    data: {
      ok: true,
      level: "fields",
      category: "mo",
      category_label: "MathOverflow",
      total_in_category: 10,
      worked_in_category: 1,
      nodes: [{ key: "Geometry", label: "Geometry", total: 10, worked: 1 }],
    },
  });
  await pFast;
  assert.equal(sb.sw.getState().category, "mo");
  assert.equal(sb.sw.getState().loading, false);

  pending.get("/api/solver-graph/web?category=oeis")({
    ok: true,
    status: 200,
    data: {
      ok: true,
      level: "fields",
      category: "oeis",
      category_label: "OEIS",
      total_in_category: 99,
      worked_in_category: 9,
      nodes: [{ key: "Stale", label: "Stale", total: 99, worked: 9 }],
    },
  });
  await pSlow;
  assert.equal(sb.sw.getState().category, "mo", "Stale response must be ignored");

  // Error envelope handling (ok: false)
  nextMode = "error";
  await sb.sw.loadLevel({ category: "erdos", skipCache: true });
  assert.equal(sb.sw.getState().loading, false);
  assert.equal(sb.sw.getState().error, "Catalog unavailable");
  assert.match(sb.document.getElementById("sg-web-status").textContent, /Catalog unavailable/);

  // resetWorkspaceState clears state/cache and reloads Layer 1 when active
  nextMode = "normal";
  const callsBeforeReset = sb.apiCalls.length;
  sb.sw.resetWorkspaceState();
  await flushMicrotasks();
  assert.equal(sb.sw.getState().level, "categories");
  assert.equal(sb.sw.getState().category, "");
  assert.equal(sb.sw.getState().field, "");
  assert.equal(sb.sw.getState().error, "");
  assert.equal(sb.apiCalls.length, callsBeforeReset + 1);
  assert.equal(sb.apiCalls[sb.apiCalls.length - 1].path, "/api/solver-graph/web");
});

test("integrated solver_graph.js + solver_web.js wiring, mode switching, onOpenProblem, and Escape behavior", async () => {
  const sb = makeSandbox({
    loadSolverGraph: true,
    reducedMotion: true,
    apiImpl(_method, reqPath) {
      if (reqPath === "/api/solver-graph/web") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "categories",
            catalog_total: 10,
            total_worked: 1,
            nodes: [{ key: "oeis", label: "OEIS", total: 10, worked: 1, field_count: 1 }],
          },
        });
      }
      if (reqPath === "/api/solver-graph/web?category=oeis") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "fields",
            category: "oeis",
            category_label: "OEIS",
            total_in_category: 10,
            worked_in_category: 1,
            nodes: [{ key: "NT", label: "NT", total: 10, worked: 1 }],
          },
        });
      }
      if (reqPath.startsWith("/api/solver-graph/web?category=oeis&field=NT")) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "problems",
            category: "oeis",
            category_label: "OEIS",
            field: "NT",
            total_in_slice: 1,
            worked_count: 1,
            truncated: false,
            nodes: [{ id: "oeis-a42", title: "Answer", status: "worked", local_status: "proved", local_proofs: 1 }],
          },
        });
      }
      if (reqPath === "/api/solver-graph/index") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            total_problems: 1,
            categories: [{ key: "oeis", label: "OEIS", count: 1 }],
            problems: [{ root_id: "oeis-a42", category: "oeis", category_label: "OEIS" }],
          },
        });
      }
      if (reqPath.startsWith("/api/solver-graph/problem?root=oeis-a42")) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            root_id: "oeis-a42",
            problem: { id: "oeis-a42", title: "Answer", status: "proved_local" },
            nodes: [{ id: "oeis-a42", is_root: true, label: "oeis-a42", status: "proved_local" }],
            edges: [],
            contributors: [],
            summary: { total_nodes: 1, local_nodes: 1 },
          },
        });
      }
      return Promise.resolve({ ok: true, status: 200, data: { ok: true } });
    },
  });

  sb.sg.init({
    api: sb.api,
    esc: sb.esc,
    fmtNumber: sb.fmtNumber,
    fmtSec: sb.fmtSec,
    harnessLabel: sb.harnessLabel,
    switchTab() {},
    getActiveTab: () => "solver-graph",
    showToast() {},
  });

  // Default viewMode === "web"
  assert.equal(sb.sg.getState().viewMode, "web");
  assert.equal(sb.document.getElementById("sg-shell").classList.contains("is-web-mode"), true);
  assert.equal(sb.document.getElementById("sg-web-layer").classList.contains("hidden"), false);

  // Activate Web View and verify Escape steps back from Layer 2 -> Layer 1
  sb.sw.activate();
  await flushMicrotasks();
  await sb.sw.loadLevel({ category: "oeis" });
  assert.equal(sb.sw.getState().level, "fields");
  sb.document.dispatchEvent({ type: "keydown", key: "Escape" });
  await flushMicrotasks();
  assert.equal(sb.sw.getState().level, "categories", "Escape in Web View must step back");

  // Drill into Layer 3, render, click node to pin, verify Escape unpins first without stepping back
  await sb.sw.loadLevel({ category: "oeis", field: "NT" });
  sb.flushFrames(6);
  const singlePos = sb.sw.computeClusterPositions(
    [{ id: "oeis-a42", title: "Answer", status: "worked", local_status: "proved", local_proofs: 1 }],
    "problems"
  )[0];
  const proj = sb.sw.project3D(
    singlePos,
    { yaw: 0.36, pitch: 0.2, distance: 640, fov: 560, zoomBoost: 1, tx: 0, ty: 0, tz: 0 },
    800,
    520
  );
  sb.canvas.dispatchEvent({ type: "click", clientX: proj.sx, clientY: proj.sy });
  const tip = sb.document.getElementById("sg-web-tooltip");
  assert.equal(tip.hidden, false, "Clicking node should pin Web View tooltip");

  sb.document.dispatchEvent({ type: "keydown", key: "Escape" });
  await flushMicrotasks();
  assert.equal(tip.hidden, true, "Escape with pinned Web tooltip should unpin tooltip");
  assert.equal(sb.sw.getState().level, "problems", "First Escape should NOT step back while unpinning");

  // Double-clicking the Layer 3 node invokes onOpenProblem("oeis-a42") -> switches to Simple View and loads problem
  sb.canvas.dispatchEvent({ type: "dblclick", clientX: proj.sx, clientY: proj.sy });
  await flushMicrotasks(10);
  assert.equal(sb.sg.getState().viewMode, "simple");
  assert.equal(sb.sw.getState().active, false);
  assert.equal(sb.document.getElementById("sg-web-layer").classList.contains("hidden"), true);
  assert.ok(
    sb.apiCalls.some((c) => c.path.startsWith("/api/solver-graph/problem?root=oeis-a42")),
    "onOpenProblem should trigger /api/solver-graph/problem?root=oeis-a42"
  );

  // Pin SVG node in Simple View, verify Escape unpins SVG tooltip without calling Web View stepBack
  const svgNode = sb.document.getElementById("sg-nodes").querySelector(".sg-node");
  assert.ok(svgNode, "Expected rendered SVG node in Simple View");
  const svgTip = sb.document.getElementById("sg-tooltip");
  svgNode.dispatchEvent({ type: "click", target: svgNode });
  assert.equal(svgTip.classList.contains("hidden"), false, "Clicking SVG node should show tooltip");
  assert.equal(svgTip.classList.contains("is-pinned"), true, "Clicking SVG node should pin tooltip");
  sb.document.dispatchEvent({ type: "keydown", key: "Escape" });
  assert.equal(svgTip.classList.contains("hidden"), true, "Escape should hide Simple View tooltip");
  assert.equal(svgTip.classList.contains("is-pinned"), false, "Escape should unpin Simple View tooltip");
  assert.equal(sb.sw.getState().level, "problems", "Escape in Simple View must not step back Web View");

  // Clicking Simple View / Web View mode buttons toggles cleanly
  sb.document.getElementById("sg-btn-mode-web").dispatchEvent({ type: "click" });
  assert.equal(sb.sg.getState().viewMode, "web");
  assert.equal(sb.sw.getState().active, true);
  sb.document.getElementById("sg-btn-mode-simple").dispatchEvent({ type: "click" });
  assert.equal(sb.sg.getState().viewMode, "simple");
  assert.equal(sb.sw.getState().active, false);
});

test("tooltip HTML and breadcrumbs strictly escape XSS payloads", async () => {
  const xssTitle = '<script>alert(1)</script><img src=x onerror=alert(2)>';
  const xssId = 'oeis-xss"><svg onload=alert(3)>';
  const xssCatLabel = '<b>BadCat</b>';
  const xssField = '<i>BadField</i>';

  const node = {
    id: xssId,
    title: xssTitle,
    status: "worked",
    local_status: "proved",
    local_proofs: 1,
    workers: ['<script>w()</script>'],
  };

  const sb = makeSandbox({
    reducedMotion: true,
    apiImpl(_method, reqPath) {
      if (reqPath === "/api/solver-graph/web") {
        return Promise.resolve({ ok: true, status: 200, data: { ok: true, level: "categories", nodes: [] } });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        data: {
          ok: true,
          level: "problems",
          category: "oeis",
          category_label: xssCatLabel,
          field: xssField,
          total_in_slice: 1,
          worked_count: 1,
          truncated: false,
          nodes: [node],
        },
      });
    },
  });

  sb.sw.init({
    api: sb.api,
    esc: sb.esc,
    fmtNumber: sb.fmtNumber,
    harnessLabel: sb.harnessLabel,
  });
  sb.sw.activate();
  await flushMicrotasks();
  await sb.sw.loadLevel({ category: "oeis", field: xssField });
  sb.flushFrames(6);

  // Breadcrumb HTML must escape category_label & field
  const crumbsHtml = sb.document.getElementById("sg-web-crumbs").innerHTML;
  assert.equal(crumbsHtml.includes("<b>BadCat</b>"), false);
  assert.equal(crumbsHtml.includes("<i>BadField</i>"), false);
  assert.ok(crumbsHtml.includes("&lt;b&gt;BadCat&lt;/b&gt;"));
  assert.ok(crumbsHtml.includes("&lt;i&gt;BadField&lt;/i&gt;"));

  // Click exact projected coordinate to pin tooltip
  const singlePos = sb.sw.computeClusterPositions([node], "problems")[0];
  const proj = sb.sw.project3D(
    singlePos,
    { yaw: 0.36, pitch: 0.2, distance: 640, fov: 560, zoomBoost: 1, tx: 0, ty: 0, tz: 0 },
    800,
    520
  );
  sb.canvas.dispatchEvent({ type: "click", clientX: proj.sx, clientY: proj.sy });

  const tip = sb.document.getElementById("sg-web-tooltip");
  assert.equal(tip.hidden, false);
  const html = tip.innerHTML;
  assert.equal(/<script\b/i.test(html), false, `Unescaped <script> in tooltip: ${html}`);
  assert.equal(/<img\b/i.test(html), false, `Unescaped <img> in tooltip: ${html}`);
  assert.equal(/<svg\b/i.test(html), false, `Unescaped <svg> in tooltip: ${html}`);
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(html.includes("&lt;img src=x onerror=alert(2)&gt;"));
  assert.ok(html.includes("&lt;svg onload=alert(3)&gt;"));
  assert.ok(html.includes("&lt;script&gt;w()&lt;/script&gt;"));
});

test("solver_graph shows restart-required banner when solver_web.js failed to load from a stale backend", () => {
  const sb = makeSandbox({ loadSolverGraph: true });
  // Simulate old backend returning 404 for /static/solver_web.js
  delete sb.window.LtsSolverWeb;
  sb.sg.init({
    api: () => Promise.resolve({ ok: true, status: 200, data: { ok: true, categories: [], problems: [] } }),
    esc: sb.esc,
    fmtNumber: sb.fmtNumber,
    harnessLabel: sb.harnessLabel,
    getActiveTab: () => "solver-graph",
    switchTab: () => {},
  });
  const statusEl = sb.document.getElementById("sg-web-status");
  assert.equal(statusEl.classList.contains("hidden"), false);
  assert.equal(statusEl.classList.contains("is-error"), true);
  assert.match(statusEl.textContent, /Restart required to load Web View/i);
  assert.match(statusEl.textContent, /Quit/i);

  sb.sg.setViewMode("simple", { skipAutoLoad: true });
  assert.equal(statusEl.classList.contains("hidden"), true);
  assert.equal(statusEl.classList.contains("is-error"), false);
});

test("3D Web View drag >20px avoids #sg-stage pointer capture/pan bleed and clears drag on lostpointercapture, blur, and mouse buttons===0", async () => {
  const sb = makeSandbox({
    loadSolverGraph: true,
    reducedMotion: true,
    apiImpl(_method, reqPath) {
      if (reqPath === "/api/solver-graph/web") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            ok: true,
            level: "categories",
            catalog_total: 10,
            total_worked: 1,
            nodes: [{ key: "oeis", label: "OEIS", total: 10, worked: 1, field_count: 1 }],
          },
        });
      }
      return Promise.resolve({ ok: true, status: 200, data: { ok: true } });
    },
  });

  sb.sg.init({
    api: sb.api,
    esc: sb.esc,
    fmtNumber: sb.fmtNumber,
    fmtSec: sb.fmtSec,
    harnessLabel: sb.harnessLabel,
    switchTab() {},
    getActiveTab: () => "solver-graph",
    showToast() {},
  });

  const stage = sb.document.getElementById("sg-stage");
  const canvas = sb.canvas;
  const stageCaptures = [];
  const stageReleases = [];
  const canvasCaptures = [];
  const canvasReleases = [];
  stage.setPointerCapture = (pid) => stageCaptures.push(pid);
  stage.releasePointerCapture = (pid) => stageReleases.push(pid);
  canvas.setPointerCapture = (pid) => canvasCaptures.push(pid);
  canvas.releasePointerCapture = (pid) => canvasReleases.push(pid);

  sb.sw.activate();
  await flushMicrotasks();
  sb.flushFrames(4);
  assert.equal(sb.sg.getState().viewMode, "web");
  assert.equal(sb.sg.getState().panX, 0);
  assert.equal(sb.sg.getState().panY, 0);

  // 1) Drag >20px on 3D canvas: #sg-stage must NOT steal pointer capture or pan Simple View
  canvas.dispatchEvent({ type: "pointerdown", pointerId: 11, pointerType: "mouse", button: 0, buttons: 1, clientX: 200, clientY: 200 });
  canvas.dispatchEvent({ type: "pointermove", pointerId: 11, pointerType: "mouse", buttons: 1, clientX: 245, clientY: 230 });
  assert.deepEqual(canvasCaptures, [11]);
  assert.deepEqual(stageCaptures, [], "#sg-stage must not steal pointer capture during 3D Web View drag");
  assert.equal(canvas.style.cursor, "grabbing");
  assert.equal(stage.classList.contains("is-panning"), false);
  assert.equal(sb.sg.getState().panX, 0);
  assert.equal(sb.sg.getState().panY, 0);

  // Verify Simple View hasUserTransformed stayed false (switching to Simple View still allows fit)
  assert.equal(sb.document.getElementById("sg-viewport").getAttribute("transform"), null);

  // 2) lostpointercapture cleanly clears drag state (without trying to release already-lost capture)
  canvas.dispatchEvent({ type: "lostpointercapture", pointerId: 11 });
  assert.equal(canvasReleases.length, 0);
  assert.notEqual(canvas.style.cursor, "grabbing");
  canvas.dispatchEvent({ type: "pointermove", pointerId: 11, pointerType: "mouse", buttons: 1, clientX: 300, clientY: 290 });
  assert.notEqual(canvas.style.cursor, "grabbing", "Drag state must remain cleared after lostpointercapture");

  // 3) window blur cleanly clears drag state and releases capture
  canvas.dispatchEvent({ type: "pointerdown", pointerId: 12, pointerType: "mouse", button: 0, buttons: 1, clientX: 150, clientY: 150 });
  canvas.dispatchEvent({ type: "pointermove", pointerId: 12, pointerType: "mouse", buttons: 1, clientX: 195, clientY: 185 });
  assert.equal(canvas.style.cursor, "grabbing");
  sb.window.dispatchEvent({ type: "blur" });
  assert.deepEqual(canvasReleases, [12]);
  assert.notEqual(canvas.style.cursor, "grabbing");
  canvas.dispatchEvent({ type: "pointermove", pointerId: 12, pointerType: "mouse", buttons: 1, clientX: 260, clientY: 240 });
  assert.notEqual(canvas.style.cursor, "grabbing", "Drag state must remain cleared after window blur");

  // 4) mouse pointermove with buttons === 0 cleanly clears drag state and releases capture
  canvas.dispatchEvent({ type: "pointerdown", pointerId: 13, pointerType: "mouse", button: 0, buttons: 1, clientX: 120, clientY: 120 });
  canvas.dispatchEvent({ type: "pointermove", pointerId: 13, pointerType: "mouse", buttons: 1, clientX: 165, clientY: 155 });
  assert.equal(canvas.style.cursor, "grabbing");
  canvas.dispatchEvent({ type: "pointermove", pointerId: 13, pointerType: "mouse", buttons: 0, clientX: 190, clientY: 170 });
  assert.deepEqual(canvasReleases, [12, 13]);
  assert.notEqual(canvas.style.cursor, "grabbing");
  canvas.dispatchEvent({ type: "pointermove", pointerId: 13, pointerType: "mouse", buttons: 1, clientX: 250, clientY: 210 });
  assert.notEqual(canvas.style.cursor, "grabbing", "Drag state must remain cleared after mouse buttons===0");

  // 5) Simple View #sg-stage pan drag also clears cleanly on lostpointercapture, window blur, and mouse buttons===0
  sb.sg.setViewMode("simple", { skipAutoLoad: true });
  stage.dispatchEvent({ type: "pointerdown", pointerId: 21, pointerType: "mouse", button: 0, buttons: 1, clientX: 100, clientY: 100 });
  stage.dispatchEvent({ type: "pointermove", pointerId: 21, pointerType: "mouse", buttons: 1, clientX: 140, clientY: 130 });
  assert.equal(stage.classList.contains("is-panning"), true);
  assert.equal(sb.sg.getState().panX, 40);
  stage.dispatchEvent({ type: "lostpointercapture", pointerId: 21 });
  assert.equal(stage.classList.contains("is-panning"), false);
  stage.dispatchEvent({ type: "pointermove", pointerId: 21, pointerType: "mouse", buttons: 1, clientX: 220, clientY: 210 });
  assert.equal(sb.sg.getState().panX, 40, "Simple View pan must stop after lostpointercapture");

  stage.dispatchEvent({ type: "pointerdown", pointerId: 22, pointerType: "mouse", button: 0, buttons: 1, clientX: 100, clientY: 100 });
  stage.dispatchEvent({ type: "pointermove", pointerId: 22, pointerType: "mouse", buttons: 1, clientX: 130, clientY: 120 });
  assert.equal(stage.classList.contains("is-panning"), true);
  sb.window.dispatchEvent({ type: "blur" });
  assert.equal(stage.classList.contains("is-panning"), false);
  const panAfterBlur = sb.sg.getState().panX;
  stage.dispatchEvent({ type: "pointermove", pointerId: 22, pointerType: "mouse", buttons: 1, clientX: 250, clientY: 240 });
  assert.equal(sb.sg.getState().panX, panAfterBlur, "Simple View pan must stop after window blur");

  stage.dispatchEvent({ type: "pointerdown", pointerId: 23, pointerType: "mouse", button: 0, buttons: 1, clientX: 100, clientY: 100 });
  stage.dispatchEvent({ type: "pointermove", pointerId: 23, pointerType: "mouse", buttons: 1, clientX: 125, clientY: 115 });
  assert.equal(stage.classList.contains("is-panning"), true);
  const panBeforeRelease = sb.sg.getState().panX;
  stage.dispatchEvent({ type: "pointermove", pointerId: 23, pointerType: "mouse", buttons: 0, clientX: 200, clientY: 180 });
  assert.equal(stage.classList.contains("is-panning"), false);
  assert.equal(sb.sg.getState().panX, panBeforeRelease, "Simple View pan must stop when mouse buttons===0");
  assert.deepEqual(stageReleases, [22, 23]);
});
