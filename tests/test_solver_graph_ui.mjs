import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "..", "lts_fleet", "web");
const INDEX_HTML_PATH = path.join(WEB_DIR, "index.html");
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

function toDataAttrKey(prop) {
  return "data-" + String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
}

function toDatasetProp(attrName) {
  return attrName
    .slice(5)
    .replace(/-([a-z])/g, (_m, ch) => ch.toUpperCase());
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
      parent.textContent += m[4].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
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
    this.clientWidth = 900;
    this.clientHeight = 540;
    this.offsetWidth = 900;
    this.offsetHeight = 540;
    this.isConnected = true;
    this.options = [];
    this._rect = { left: 0, top: 0, right: 900, bottom: 540, width: 900, height: 540 };
    if (this._id) this._attrs.set("id", this._id);
    this.dataset = new Proxy(this, {
      get(target, prop) {
        if (typeof prop !== "string") return undefined;
        const val = target._attrs.get(toDataAttrKey(prop));
        return val === undefined ? undefined : val;
      },
      set(target, prop, val) {
        if (typeof prop !== "string") return false;
        target.setAttribute(toDataAttrKey(prop), String(val));
        return true;
      },
      deleteProperty(target, prop) {
        if (typeof prop !== "string") return false;
        target.removeAttribute(toDataAttrKey(prop));
        return true;
      },
      ownKeys(target) {
        const keys = [];
        for (const k of target._attrs.keys()) {
          if (k.startsWith("data-")) keys.push(toDatasetProp(k));
        }
        return keys;
      },
      getOwnPropertyDescriptor(target, prop) {
        if (typeof prop !== "string") return undefined;
        const attr = toDataAttrKey(prop);
        if (!target._attrs.has(attr)) return undefined;
        return { configurable: true, enumerable: true, value: target._attrs.get(attr) };
      },
    });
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
      if (this.options.length === 1 && !this.value) {
        this.value = child.value;
      }
    }
    if (this.ownerDocument) {
      this.ownerDocument._registerTree(child);
    }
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
      clientX: ev.clientX ?? 100,
      clientY: ev.clientY ?? 100,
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

function makeSolverGraphSandbox({ apiImpl = null, getActiveTab = null, solverWeb = null } = {}) {
  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const documentElement = new MockElement("html");
  const body = new MockElement("body");

  const document = {
    documentElement,
    body,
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
  };

  documentElement.ownerDocument = document;
  body.ownerDocument = document;
  documentElement.appendChild(body);

  // Build exact Solver Graph DOM hierarchy matching index.html
  const sgIds = [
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
  ];
  for (const [id, tag] of sgIds) {
    document.ensureElement(id, tag);
  }
  const svg = document.getElementById("sg-svg");
  const defs = document.getElementById("sg-defs");
  const viewport = document.getElementById("sg-viewport");
  const edges = document.getElementById("sg-edges");
  const nodes = document.getElementById("sg-nodes");
  svg.appendChild(defs);
  svg.appendChild(viewport);
  viewport.appendChild(edges);
  viewport.appendChild(nodes);

  const window = {
    innerWidth: 1440,
    innerHeight: 900,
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
  if (solverWeb) {
    window.LtsSolverWeb = solverWeb;
  }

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
    JSON,
    RegExp,
    Error,
    Promise,
    Date,
    URLSearchParams,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => {
      if (typeof cb === "function") cb(0);
      return 1;
    },
    cancelAnimationFrame: () => {},
    __LTS_NODE_TEST_HARNESS__: true,
  };
  contextObj.globalThis = contextObj;

  const source = fs.readFileSync(SOLVER_GRAPH_JS_PATH, "utf8");
  const ctx = vm.createContext(contextObj);
  vm.runInContext(source, ctx, { filename: SOLVER_GRAPH_JS_PATH });

  const sg = window.LtsSolverGraph;
  assert.ok(sg, "Expected window.LtsSolverGraph to be defined by solver_graph.js");

  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  const fmtNumber = (n) => (Number.isFinite(Number(n)) ? String(n) : "—");
  const fmtSec = (sec) => {
    const v = Number(sec);
    if (!Number.isFinite(v) || v <= 0) return "—";
    if (v < 60) return `${v.toFixed(1)}s`;
    return `${Math.round(v / 60)}m`;
  };
  const harnessLabel = (h) => ({ codex: "Codex", "claude-code": "Claude Code", antigravity: "Antigravity" }[h] || String(h || "Other"));

  const apiCalls = [];
  const switchedTabs = [];
  const toasts = [];
  const api = async (method, reqPath, body = null, opts = {}) => {
    apiCalls.push({ method, path: reqPath, body, opts });
    if (typeof apiImpl === "function") {
      return apiImpl(method, reqPath, body, opts);
    }
    return { ok: true };
  };

  if (typeof sg.init === "function") {
    sg.init({
      api,
      esc,
      fmtNumber,
      fmtSec,
      harnessLabel,
      switchTab: (tab) => switchedTabs.push(tab),
      getActiveTab: typeof getActiveTab === "function" ? getActiveTab : () => "solver-graph",
      showToast: (msg, kind) => toasts.push({ msg, kind }),
    });
  }

  return {
    sg,
    document,
    window,
    apiCalls,
    switchedTabs,
    toasts,
  };
}

function extractPositions(layoutRes) {
  const pos = new Map();
  if (!layoutRes) return pos;
  const raw =
    layoutRes.positions instanceof Map
      ? layoutRes.positions
      : layoutRes.positions && typeof layoutRes.positions === "object"
        ? layoutRes.positions
        : layoutRes instanceof Map
          ? layoutRes
          : layoutRes;
  if (raw instanceof Map) {
    for (const [k, v] of raw.entries()) {
      if (v && typeof v.x === "number" && typeof v.y === "number") pos.set(String(k), v);
    }
  } else if (Array.isArray(raw.nodes)) {
    for (const n of raw.nodes) {
      if (n && n.id && typeof n.x === "number" && typeof n.y === "number") pos.set(String(n.id), n);
    }
  } else if (typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v.x === "number" && typeof v.y === "number") pos.set(String(k), v);
    }
  }
  return pos;
}

test("index.html contains all Solver Graph IDs and loads solver_graph.js before app.js", () => {
  const html = fs.readFileSync(INDEX_HTML_PATH, "utf8");
  const requiredIds = [
    "topbar-solver-graph-wrap",
    "btn-topbar-solver-graph",
    "sg-topbar-count",
    "panel-solver-graph",
    "sg-category-select",
    "sg-problem-search",
    "sg-problem-select",
    "sg-btn-zoom-out",
    "sg-btn-fit",
    "sg-btn-zoom-in",
    "sg-btn-refresh",
    "sg-btn-back-overview",
    "sg-problem-ribbon",
    "sg-stage",
    "sg-svg",
    "sg-defs",
    "sg-viewport",
    "sg-edges",
    "sg-nodes",
    "sg-empty",
    "sg-tooltip",
    "sg-contrib-bar",
  ];
  for (const id of requiredIds) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `Missing #${id} in index.html`);
  }

  const sgScriptIdx = html.indexOf('<script src="/static/solver_graph.js"></script>');
  const appScriptIdx = html.indexOf('<script src="/static/app.js"></script>');
  assert.ok(sgScriptIdx !== -1, "Missing <script src=\"/static/solver_graph.js\"></script>");
  assert.ok(appScriptIdx !== -1, "Missing <script src=\"/static/app.js\"></script>");
  assert.ok(sgScriptIdx < appScriptIdx, "solver_graph.js must be loaded before app.js");
});

test("solver_graph.js contains zero inline style attributes", () => {
  const src = fs.readFileSync(SOLVER_GRAPH_JS_PATH, "utf8");
  assert.equal(/\bstyle\s*=\s*["'`]/i.test(src), false, "Inline style= attribute found in solver_graph.js");
});

test("computeTreeLayout produces non-overlapping centered tree positions and handles cycles safely", () => {
  const { sg } = makeSolverGraphSandbox();
  assert.equal(typeof sg.computeTreeLayout, "function");

  const nodes = [
    { id: "oeis-a1", parent_id: null },
    { id: "oeis-a1.R1", parent_id: "oeis-a1" },
    { id: "oeis-a1.R2", parent_id: "oeis-a1" },
    { id: "oeis-a1.R1.H1", parent_id: "oeis-a1.R1" },
    { id: "oeis-a1.R1.H2", parent_id: "oeis-a1.R1" },
    { id: "oeis-a1.R2.H1", parent_id: "oeis-a1.R2" },
  ];
  const edges = [
    { from: "oeis-a1", to: "oeis-a1.R1", source: "oeis-a1", target: "oeis-a1.R1" },
    { from: "oeis-a1", to: "oeis-a1.R2", source: "oeis-a1", target: "oeis-a1.R2" },
    { from: "oeis-a1.R1", to: "oeis-a1.R1.H1", source: "oeis-a1.R1", target: "oeis-a1.R1.H1" },
    { from: "oeis-a1.R1", to: "oeis-a1.R1.H2", source: "oeis-a1.R1", target: "oeis-a1.R1.H2" },
    { from: "oeis-a1.R2", to: "oeis-a1.R2.H1", source: "oeis-a1.R2", target: "oeis-a1.R2.H1" },
  ];

  const pos = extractPositions(sg.computeTreeLayout(nodes, edges));
  assert.equal(pos.size, nodes.length);
  for (const n of nodes) {
    const p = pos.get(n.id);
    assert.ok(p && Number.isFinite(p.x) && Number.isFinite(p.y), `Invalid coordinates for ${n.id}`);
  }

  // Root strictly above children, children strictly above grandchildren
  const rootPos = pos.get("oeis-a1");
  const r1Pos = pos.get("oeis-a1.R1");
  const r2Pos = pos.get("oeis-a1.R2");
  const h1Pos = pos.get("oeis-a1.R1.H1");
  assert.ok(rootPos.y < r1Pos.y && rootPos.y < r2Pos.y, "Root must sit above children");
  assert.ok(r1Pos.y < h1Pos.y, "Children must sit above grandchildren");

  // Root horizontally centered between left and right children
  const minChildX = Math.min(r1Pos.x, r2Pos.x);
  const maxChildX = Math.max(r1Pos.x, r2Pos.x);
  assert.ok(rootPos.x >= minChildX && rootPos.x <= maxChildX, "Root x must be centered over children");
  assert.ok(Math.abs(rootPos.x - (minChildX + maxChildX) / 2) <= 80, "Root x should be near midpoint of children");

  // Zero overlapping node positions
  const vals = Array.from(pos.values());
  for (let i = 0; i < vals.length; i++) {
    for (let j = i + 1; j < vals.length; j++) {
      const dx = Math.abs(vals[i].x - vals[j].x);
      const dy = Math.abs(vals[i].y - vals[j].y);
      assert.ok(dx > 20 || dy > 20, `Nodes ${i} and ${j} overlap at (${vals[i].x},${vals[i].y}) vs (${vals[j].x},${vals[j].y})`);
    }
  }

  // Cycle safety: must terminate cleanly and yield finite coordinates
  const cycleNodes = [
    { id: "c-root", parent_id: "c-2" },
    { id: "c-1", parent_id: "c-root" },
    { id: "c-2", parent_id: "c-1" },
  ];
  const cycleEdges = [
    { from: "c-root", to: "c-1", source: "c-root", target: "c-1" },
    { from: "c-1", to: "c-2", source: "c-1", target: "c-2" },
    { from: "c-2", to: "c-root", source: "c-2", target: "c-root" },
  ];
  const cyclePos = extractPositions(sg.computeTreeLayout(cycleNodes, cycleEdges));
  assert.equal(cyclePos.size, 3);
  for (const cn of cycleNodes) {
    const cp = cyclePos.get(cn.id);
    assert.ok(cp && Number.isFinite(cp.x) && Number.isFinite(cp.y));
  }
});

test("formatNodeTooltipHtml escapes XSS payloads and renders local solver and upstream metadata", () => {
  const { sg } = makeSolverGraphSandbox();
  assert.equal(typeof sg.formatNodeTooltipHtml, "function");

  const xssHtml = sg.formatNodeTooltipHtml({
    id: '<script>alert("id")</script>',
    short_label: '<script>alert("id")</script>',
    status: "proved_local",
    statement: '<img src=x onerror="alert(1)">',
    is_local_fleet: true,
    is_own_account: true,
    local: {
      worker: "z",
      worker_label: "solver-z",
      harness: "codex",
      local_status: "accepted",
      duration_sec: 42.5,
      checks_total: 5,
      checks_pass: 4,
      checks_fail: 1,
      proven_lemmas: 3,
      proof_bytes: 2048,
      rescue_note: '<svg onload=alert(2)>note',
    },
    author: { handle: '"><script>alert(3)</script>', agent: "", model: "", polarity: "proof" },
  });

  // Verify raw HTML tags are completely escaped (no unescaped tags or attributes outside wrapper markup)
  assert.equal(/<script\b|<img\b|<svg\b/i.test(xssHtml), false);
  assert.match(xssHtml, /&lt;script&gt;/);
  assert.match(xssHtml, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.match(xssHtml, /&lt;svg onload=alert\(2\)&gt;note/);
  assert.match(xssHtml, /solver-z/);
  assert.match(xssHtml, /Codex/i);
  assert.match(xssHtml, /42\.5s|42s|43s/);
  assert.match(xssHtml, /4\s*\/\s*5/);
  assert.match(xssHtml, /3/);
  assert.match(xssHtml, /2(\.0)?\s*(KB|KiB)/i);

  const upHtml = sg.formatNodeTooltipHtml({
    id: "oeis-a1.R2",
    short_label: "R2",
    status: "proved_upstream",
    is_local_fleet: false,
    author: {
      handle: "eitan654",
      model: "gpt-6.3",
      polarity: "prove",
    },
    statement: "Upstream lemma statement",
  });
  assert.match(upHtml, /@eitan654/);
  assert.match(upHtml, /gpt-6\.3/);
  assert.match(upHtml, /prove/i);
});

test("loadIndex, filtering, loadProblem SVG/chips rendering, stale-response guard, and resetWorkspaceState", async () => {
  const indexPayload = {
    ok: true,
    total_problems: 3,
    categories: [
      { key: "oeis", label: "OEIS", count: 2 },
      { key: "mo", label: "MathOverflow", count: 1 },
    ],
    problems: [
      { root_id: "oeis-a1", category: "oeis", category_label: "OEIS", local_proofs: 1, local_rescues: 1, local_total: 2, last_ts_epoch: 2000 },
      { root_id: "oeis-a2", category: "oeis", category_label: "OEIS", local_proofs: 1, local_rescues: 0, local_total: 1, last_ts_epoch: 1500 },
      { root_id: "mo-47942", category: "mo", category_label: "MathOverflow", local_proofs: 0, local_rescues: 1, local_total: 1, last_ts_epoch: 1000 },
    ],
  };

  const graphA1 = {
    ok: true,
    root_id: "oeis-a1",
    problem: { id: "oeis-a1", title: "A1", category: "oeis", category_label: "OEIS", solved: false, url: "https://lefttosolve.com/p/oeis-a1" },
    upstream_status: "live",
    contributors: [
      { key: "local:z", label: "solver-z", handle: "testuser", is_local_fleet: true, is_own_account: true, harness: "codex", count: 2 },
      { key: "local:a", label: "solver-a", handle: "testuser", is_local_fleet: true, is_own_account: true, harness: "claude-code", count: 1 },
      { key: "gh:eitan654", label: "@eitan654", handle: "eitan654", is_local_fleet: false, is_own_account: false, harness: "", count: 1 },
    ],
    nodes: [
      { id: "oeis-a1", parent_id: null, short_label: "oeis-a1", kind: "root", depth: 0, status: "reduced_local", is_local_fleet: true, is_own_account: true, author: { handle: "testuser", agent: "", model: "", polarity: "" }, local: { worker: "z", worker_label: "solver-z", harness: "codex", local_status: "accepted" } },
      { id: "oeis-a1.R1", parent_id: "oeis-a1", short_label: "R1", kind: "reduction", depth: 1, status: "proved_local", is_local_fleet: true, is_own_account: true, author: { handle: "testuser", agent: "", model: "", polarity: "" }, local: { worker: "z", worker_label: "solver-z", harness: "codex", local_status: "accepted" } },
      { id: "oeis-a1.R1.H1", parent_id: "oeis-a1.R1", short_label: "H1", kind: "step", depth: 2, status: "rescue_local", is_local_fleet: true, is_own_account: true, author: { handle: "testuser", agent: "", model: "", polarity: "" }, local: { worker: "a", worker_label: "solver-a", harness: "claude-code", local_status: "rescue", rescue_note: "partial", proven_lemmas: 2 } },
      { id: "oeis-a1.R2", parent_id: "oeis-a1", short_label: "R2", kind: "reduction", depth: 1, status: "proved_upstream", is_local_fleet: false, is_own_account: false, author: { handle: "eitan654", agent: "", model: "gpt-6", polarity: "prove" }, local: null },
    ],
    edges: [
      { source: "oeis-a1", target: "oeis-a1.R1", proved: true, is_local: true, kind: "reduction" },
      { source: "oeis-a1.R1", target: "oeis-a1.R1.H1", proved: false, is_local: true, kind: "rescue" },
      { source: "oeis-a1", target: "oeis-a1.R2", proved: true, is_local: false, kind: "reduction" },
    ],
  };

  const graphA2 = {
    ok: true,
    root_id: "oeis-a2",
    problem: { id: "oeis-a2", title: "A2", category: "oeis", category_label: "OEIS", solved: true, url: "https://lefttosolve.com/p/oeis-a2" },
    upstream_status: "live",
    contributors: [{ key: "local:a", label: "solver-a", handle: "testuser", is_local_fleet: true, is_own_account: true, harness: "codex", count: 1 }],
    nodes: [{ id: "oeis-a2", parent_id: null, short_label: "oeis-a2", kind: "root", depth: 0, status: "proved_local", is_local_fleet: true, is_own_account: true, author: { handle: "testuser" }, local: { worker: "a", worker_label: "solver-a", harness: "codex", local_status: "accepted" } }],
    edges: [],
  };

  let deferredA1 = null;
  let holdA1 = false;

  const sb = makeSolverGraphSandbox({
    apiImpl: async (method, reqPath) => {
      assert.equal(method, "GET");
      if (reqPath.startsWith("/api/solver-graph/index")) {
        return { status: 200, ok: true, data: indexPayload };
      }
      if (reqPath.startsWith("/api/solver-graph/problem")) {
        if (reqPath.includes("root=oeis-a1")) {
          if (holdA1) {
            return await new Promise((resolve) => {
              deferredA1 = resolve;
            });
          }
          return { status: 200, ok: true, data: graphA1 };
        }
        if (reqPath.includes("root=oeis-a2")) {
          return { status: 200, ok: true, data: graphA2 };
        }
      }
      return { status: 200, ok: true, data: { ok: true } };
    },
  });

  const { sg, document } = sb;

  // 1. loadIndex populates topbar count, categories, and problem selector
  await sg.loadIndex({ silent: false, autoSelect: true });
  assert.match(document.getElementById("sg-topbar-count").textContent, /3/);

  const catSelect = document.getElementById("sg-category-select");
  const probSelect = document.getElementById("sg-problem-select");
  const searchInput = document.getElementById("sg-problem-search");
  assert.equal(probSelect.options.length, 3);

  // 2. Category filtering
  const moOpt = catSelect.options.find((o) => String(o.value).includes("MathOverflow") || String(o.textContent).includes("MathOverflow"));
  assert.ok(moOpt, "Expected MathOverflow category option");
  catSelect.value = moOpt.value;
  catSelect.dispatchEvent({ type: "change" });
  assert.equal(probSelect.options.length, 1);
  assert.equal(probSelect.options[0].value, "mo-47942");

  // Reset category to All
  catSelect.value = catSelect.options[0].value;
  catSelect.dispatchEvent({ type: "change" });
  assert.equal(probSelect.options.length, 3);

  // 3. Search filtering
  searchInput.value = "a2";
  searchInput.dispatchEvent({ type: "input" });
  assert.equal(probSelect.options.length, 1);
  assert.equal(probSelect.options[0].value, "oeis-a2");

  searchInput.value = "";
  searchInput.dispatchEvent({ type: "input" });
  assert.equal(probSelect.options.length, 3);

  // 4. loadProblem renders SVG nodes, edges, and contributor chips
  await sg.loadProblem("oeis-a1");
  const nodesGroup = document.getElementById("sg-nodes");
  const edgesGroup = document.getElementById("sg-edges");
  const contribBar = document.getElementById("sg-contrib-bar");

  const renderedNodes = nodesGroup.querySelectorAll(".sg-node");
  assert.equal(renderedNodes.length, 4);
  assert.ok(nodesGroup.querySelector(".sg-node.is-local"), "Expected .sg-node.is-local");
  assert.ok(nodesGroup.querySelector(".sg-node.is-upstream"), "Expected .sg-node.is-upstream");
  assert.ok(nodesGroup.querySelector(".sg-node.is-rescue"), "Expected .sg-node.is-rescue");
  assert.ok(edgesGroup.querySelector(".sg-edge"), "Expected .sg-edge");
  assert.ok(edgesGroup.querySelector(".sg-edge-flow"), "Expected .sg-edge-flow on local/active edges");

  const chips = contribBar.querySelectorAll(".sg-contrib-chip");
  assert.ok(chips.length >= 2, `Expected multiple contributor chips, got ${chips.length}`);

  // Clicking a contributor chip toggles dimming/highlighting
  const targetChip = chips.find((c) => /eitan654/i.test(c.textContent) || /eitan654/i.test(c.getAttribute("data-contrib") || "")) || chips[0];
  targetChip.dispatchEvent({ type: "click" });
  assert.ok(targetChip.classList.contains("is-active"), "Clicked contributor chip should become .is-active");
  assert.ok(nodesGroup.querySelector(".sg-node.is-dimmed"), "Non-matching nodes should be .is-dimmed when contributor chip active");
  assert.ok(
    nodesGroup.querySelector(".sg-node.is-highlighted") || nodesGroup.querySelector(".sg-node:not(.is-dimmed)"),
    "Matching nodes should remain visible/highlighted"
  );

  // Second click clears contributor filter
  targetChip.dispatchEvent({ type: "click" });
  assert.equal(targetChip.classList.contains("is-active"), false);
  assert.equal(nodesGroup.querySelectorAll(".sg-node.is-dimmed").length, 0);

  // 5. Stale-response guard (reqSeq): slow a1 resolves AFTER fast a2, must NOT overwrite a2
  holdA1 = true;
  const pSlowA1 = sg.loadProblem("oeis-a1");
  const pFastA2 = sg.loadProblem("oeis-a2");
  await pFastA2;
  assert.equal(sg.getState().currentRootId, "oeis-a2");
  assert.equal(nodesGroup.querySelectorAll(".sg-node").length, 1);

  assert.ok(typeof deferredA1 === "function", "Expected deferred resolver for slow oeis-a1 request");
  deferredA1(graphA1);
  await pSlowA1;
  assert.equal(sg.getState().currentRootId, "oeis-a2", "Stale oeis-a1 response must be ignored");
  assert.equal(nodesGroup.querySelectorAll(".sg-node").length, 1);

  // 6. resetWorkspaceState clears rendered graph, chips, and state
  sg.resetWorkspaceState();
  const afterReset = sg.getState();
  assert.equal(afterReset.currentRootId || "", "");
  assert.equal(nodesGroup.querySelectorAll(".sg-node").length, 0);
  assert.equal(edgesGroup.querySelectorAll(".sg-edge").length, 0);
  assert.equal(contribBar.querySelectorAll(".sg-contrib-chip").length, 0);
});

test("raced local proof credits upstream winner, renders XSS-escaped Local Attempt (Raced), and computeGraphCounts reads summary counts", async () => {
  const racedNode = {
    id: "oeis-a9.R1",
    parent_id: "oeis-a9",
    short_label: "R1",
    kind: "reduction",
    depth: 1,
    status: "proved_upstream",
    is_local_fleet: false,
    is_own_account: false,
    author: {
      handle: "winner42",
      agent: "codex-upstream",
      model: "gpt-6.5",
      polarity: "prove",
      points: 12,
    },
    local: {
      worker: "z",
      worker_label: 'solver-z"><script>alert(1)</script>',
      harness: "codex",
      local_status: "raced",
      duration_sec: 19,
      checks_pass: 3,
      checks_total: 4,
      proven_lemmas: 2,
      proof_bytes: 1536,
      rescue_note: '<img src=x onerror="alert(2)">raced local note',
    },
    statement: "Raced theorem statement",
  };

  // Also test a raced node where is_local_fleet is omitted so local_status === "raced" alone prevents local credit
  const racedInferredNode = {
    id: "oeis-a9.R2",
    parent_id: "oeis-a9",
    short_label: "R2",
    kind: "reduction",
    depth: 1,
    status: "proved_upstream",
    author: { handle: "otherwin", model: "claude-5", polarity: "prove" },
    local: { worker: "a", worker_label: "solver-a", harness: "claude-code", local_status: "raced" },
  };

  const graphPayload = {
    ok: true,
    root_id: "oeis-a9",
    problem: { id: "oeis-a9", title: "Raced Problem", category: "oeis", category_label: "OEIS", status: "proved_upstream" },
    upstream_status: "live",
    summary: {
      total_nodes: 9,
      proved_nodes: 7,
      local_nodes: 3,
      local_rescues: 2,
      contributor_count: 4,
    },
    nodes: [
      {
        id: "oeis-a9",
        parent_id: null,
        short_label: "oeis-a9",
        kind: "root",
        depth: 0,
        status: "proved_local",
        is_local_fleet: true,
        is_own_account: true,
        author: { handle: "owner" },
        local: { worker: "z", worker_label: "solver-z", harness: "codex", local_status: "accepted" },
      },
      racedNode,
      racedInferredNode,
    ],
    edges: [
      { source: "oeis-a9", target: "oeis-a9.R1" },
      { source: "oeis-a9", target: "oeis-a9.R2" },
    ],
  };

  const { sg, document } = makeSolverGraphSandbox({
    apiImpl: async (_method, reqPath) => {
      if (reqPath.startsWith("/api/solver-graph/problem")) {
        return { status: 200, ok: true, data: graphPayload };
      }
      return { status: 200, ok: true, data: { ok: true } };
    },
  });

  await sg.loadProblem("oeis-a9");

  // 1) Raced nodes are treated as non-local upstream winners (isLocalFleetNode === false)
  const r1El = document.getElementById("sg-nodes").querySelector('[data-node-id="oeis-a9.R1"]');
  const r2El = document.getElementById("sg-nodes").querySelector('[data-node-id="oeis-a9.R2"]');
  assert.ok(r1El && r2El);
  assert.equal(r1El.classList.contains("is-local"), false);
  assert.equal(r1El.classList.contains("is-local-fleet"), false);
  assert.equal(r1El.classList.contains("is-upstream"), true);
  assert.equal(r1El.getAttribute("data-contrib-key"), "user:winner42");
  assert.equal(r1El.querySelector(".sg-node-sub").textContent, "@winner42");

  assert.equal(r2El.classList.contains("is-local"), false);
  assert.equal(r2El.classList.contains("is-upstream"), true);
  assert.equal(r2El.getAttribute("data-contrib-key"), "user:otherwin");
  assert.equal(r2El.querySelector(".sg-node-sub").textContent, "@otherwin");

  // Contributor bar credits @winner42 (not solver-z) for R1, and filtering on @winner42 highlights R1
  const chips = document.getElementById("sg-contrib-bar").querySelectorAll(".sg-contrib-chip");
  const winnerChip = chips.find((c) => c.getAttribute("data-contrib-key") === "user:winner42");
  const localZChip = chips.find((c) => c.getAttribute("data-contrib-key") === "local:z");
  assert.ok(winnerChip, "Expected @winner42 contributor chip");
  assert.ok(localZChip, "Expected local:z contributor chip for accepted root");
  winnerChip.dispatchEvent({ type: "click" });
  assert.equal(r1El.classList.contains("is-highlighted"), true);
  assert.equal(r1El.classList.contains("is-dimmed"), false);
  localZChip.dispatchEvent({ type: "click" });
  assert.equal(r1El.classList.contains("is-dimmed"), true, "Filtering by local:z must dim raced node won by @winner42");

  // 2) Tooltip renders BOTH upstream winner and XSS-escaped "Local Attempt (Raced)" section
  const tipHtml = sg.formatNodeTooltipHtml(racedNode);
  assert.equal(/<script\b|<img\b|<svg\b/i.test(tipHtml), false, "Raced tooltip must escape all HTML tags");
  assert.match(tipHtml, /@winner42/);
  assert.match(tipHtml, /gpt-6\.5/);
  assert.match(tipHtml, /\+12/);
  assert.match(tipHtml, /sg-tt-raced/);
  assert.match(tipHtml, /Local Attempt \(Raced\)/);
  assert.match(tipHtml, /solver-z&quot;&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(tipHtml, /&lt;img src=x onerror=&quot;alert\(2\)&quot;&gt;raced local note/);

  // 3) computeGraphCounts reads summary.proved_nodes, summary.local_nodes, and summary.local_rescues into ribbon
  const ribbonHtml = document.getElementById("sg-problem-ribbon").innerHTML;
  assert.match(ribbonHtml, /<strong[^>]*>9<\/strong> nodes/);
  assert.match(ribbonHtml, /<strong[^>]*>7<\/strong> proved/);
  assert.match(ribbonHtml, /<strong[^>]*>3<\/strong> local/);
  assert.match(ribbonHtml, /<strong[^>]*>2<\/strong> rescues/);
  assert.match(ribbonHtml, /<strong[^>]*>4<\/strong> contributors/);
});

test("off-tab loadIndex and deactivate increment request sequences and prevent LtsSolverWeb activation or off-tab loadProblem", async () => {
  let activeTab = "solver-graph";
  let resolveIndex = null;
  let resolveProblem = null;
  let webActivateCalls = 0;
  let webDeactivateCalls = 0;

  const mockWeb = {
    init() {},
    activate() {
      webActivateCalls += 1;
    },
    deactivate() {
      webDeactivateCalls += 1;
    },
    resetWorkspaceState() {},
  };

  const sb = makeSolverGraphSandbox({
    getActiveTab: () => activeTab,
    solverWeb: mockWeb,
    apiImpl: async (_method, reqPath) => {
      if (reqPath.startsWith("/api/solver-graph/index")) {
        return await new Promise((resolve) => {
          resolveIndex = resolve;
        });
      }
      if (reqPath.startsWith("/api/solver-graph/problem")) {
        return await new Promise((resolve) => {
          resolveProblem = resolve;
        });
      }
      return { status: 200, ok: true, data: { ok: true } };
    },
  });

  const indexData = {
    ok: true,
    total_problems: 1,
    categories: [{ key: "oeis", label: "OEIS", count: 1 }],
    problems: [{ root_id: "oeis-a55", category: "oeis", category_label: "OEIS" }],
  };

  // 1) Start loadIndex while on solver-graph, then switch tab and call deactivate() before it resolves
  const pIdx = sb.sg.loadIndex({ silent: false, autoSelect: true });
  await Promise.resolve();
  activeTab = "overview";
  sb.sg.deactivate();
  assert.equal(webDeactivateCalls, 1);

  resolveIndex({ status: 200, ok: true, data: indexData });
  const resIdx = await pIdx;
  assert.equal(resIdx, null, "Stale loadIndex after deactivate() must be ignored");
  assert.equal(webActivateCalls, 0, "deactivate() must prevent LtsSolverWeb.activate()");
  assert.equal(
    sb.apiCalls.some((c) => c.path.startsWith("/api/solver-graph/problem")),
    false,
    "deactivate() must prevent off-tab loadProblem()"
  );

  // 2) Even without deactivate(), loadIndex resolving while off-tab must NOT activate Web View or auto-load Simple View problem
  sb.sg.setViewMode("simple", { skipAutoLoad: true });
  const pOffTabSimple = sb.sg.loadIndex({ silent: true, autoSelect: true });
  await Promise.resolve();
  resolveIndex({ status: 200, ok: true, data: indexData });
  await pOffTabSimple;
  assert.equal(webActivateCalls, 0);
  assert.equal(
    sb.apiCalls.some((c) => c.path.startsWith("/api/solver-graph/problem")),
    false,
    "Off-tab loadIndex in Simple View must not auto-trigger loadProblem()"
  );

  // 3) In-flight loadProblem cancelled by deactivate() must not render stale graph or stay loading
  activeTab = "solver-graph";
  const pProb = sb.sg.loadProblem("oeis-a55");
  await Promise.resolve();
  assert.equal(sb.sg.getState().loading, true);
  activeTab = "overview";
  sb.sg.deactivate();
  assert.equal(sb.sg.getState().loading, false);
  resolveProblem({
    status: 200,
    ok: true,
    data: {
      ok: true,
      root_id: "oeis-a55",
      problem: { id: "oeis-a55", title: "Stale" },
      nodes: [{ id: "oeis-a55", parent_id: null, short_label: "oeis-a55", status: "proved_local" }],
      edges: [],
    },
  });
  const resProb = await pProb;
  assert.equal(resProb, null);
  assert.equal(sb.document.getElementById("sg-nodes").querySelectorAll(".sg-node").length, 0);
});
