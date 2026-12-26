(() => {
  "use strict";

  const state = {
    activeTab: "overview",
    wizardStep: 1,
    overview: null,
    doctor: null,
    prompts: null,
    settings: null,
    settingsDirty: false,
    wizardSpeed: "balanced",
    provTimer: null,
    provCursor: 0,
    pollTimer: null,
    currentLogDaemon: "",
  };

  // ---------- Helpers ----------

  function getCookie(name) {
    const parts = (document.cookie || "").split(";");
    for (const part of parts) {
      const idx = part.indexOf("=");
      if (idx === -1) continue;
      if (part.slice(0, idx).trim() === name) {
        return decodeURIComponent(part.slice(idx + 1).trim());
      }
    }
    return "";
  }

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

  function toast(msg, kind = "info") {
    const stack = $("toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  async function api(method, path, body = null) {
    const token = getCookie("lts_token");
    const opts = {
      method,
      headers: {
        "X-LTS-Token": token,
      },
      credentials: "same-origin",
    };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch (_e) {
      data = { ok: false, error: `HTTP ${resp.status}` };
    }
    if (!resp.ok && data && !data.errors) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return { status: resp.status, ok: resp.ok, data };
  }

  async function copyText(text, label) {
    if (!text) {
      toast(`No content available to copy for ${label}.`, "warn");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      toast(`Copied ${label} to clipboard.`, "ok");
    } catch (_e) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        toast(`Copied ${label} to clipboard.`, "ok");
      } catch (_err) {
        toast("Clipboard copy blocked by browser.", "warn");
      } finally {
        ta.remove();
      }
    }
  }

  function fmtSec(sec) {
    if (sec === null || sec === undefined) return "n/a";
    const s = Math.round(Number(sec));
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

  // ---------- Theme ----------

  function initTheme() {
    const saved = localStorage.getItem("lts_theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme = saved || (prefersDark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
    $("btn-theme-toggle").textContent = theme === "dark" ? "Light" : "Dark";
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("lts_theme", next);
    $("btn-theme-toggle").textContent = next === "dark" ? "Light" : "Dark";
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
    if (tab === "overview") refreshOverview();
    if (tab === "wizard") loadWizardData();
    if (tab === "prompts") loadPrompts(false);
    if (tab === "settings") loadSettings(true);
  }

  // ---------- Top Bar & Overview ----------

  async function refreshOverview() {
    try {
      const { data } = await api("GET", "/api/overview?window_minutes=20");
      state.overview = data;
      renderTopbar(data);
      renderOverview(data);
      $("sync-indicator").textContent = `Updated ${fmtTimeShort(data.ts)}`;
    } catch (err) {
      $("sync-indicator").textContent = "Disconnected";
      toast(`Status refresh failed: ${err.message}`, "err");
    }
  }

  function renderTopbar(data) {
    $("app-version").textContent = `v${data.version}`;
    $("topbar-workspace").textContent = data.workspace_root;
    $("footer-config-path").textContent = data.config_path;

    const audit = data.audit;
    const d = audit.daemons || {};
    const statusEl = $("topbar-status");
    const daemonsBtn = $("btn-daemons-toggle");
    const pauseBtn = $("btn-pause-toggle");

    $("wizard-needed-dot").classList.toggle("hidden", Boolean(data.initialized));

    if (!data.initialized) {
      statusEl.textContent = "Setup Needed";
      statusEl.className = "status-pill status-warn";
    } else if (audit.paused) {
      statusEl.textContent = `Paused (${audit.paused})`;
      statusEl.className = "status-pill status-warn";
    } else if (d.running_count > 0 && d.all_running) {
      statusEl.textContent = `Running (${d.running_count}/${d.expected_count} daemons)`;
      statusEl.className = "status-pill status-ok";
    } else if (d.running_count > 0) {
      statusEl.textContent = `Partial (${d.running_count}/${d.expected_count} daemons)`;
      statusEl.className = "status-pill status-warn";
    } else {
      statusEl.textContent = "Daemons Stopped";
      statusEl.className = "status-pill status-muted";
    }

    const anyRunning = (d.running_count || 0) > 0;
    daemonsBtn.textContent = anyRunning ? "Stop Daemons" : "Start Daemons";
    daemonsBtn.className = anyRunning ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm";
    daemonsBtn.disabled = !data.has_config;

    const isPaused = Boolean(audit.paused);
    pauseBtn.textContent = isPaused ? "Resume Fleet" : "Pause Fleet";
    pauseBtn.disabled = !data.has_config;

    const mode = (audit.host && audit.host.aggressiveness) || "balanced";
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.speed === mode);
    });
  }

  function renderOverview(data) {
    const audit = data.audit;
    const host = audit.host;
    const budget = data.budget;
    const gate = data.compile_gate;
    const sub = audit.submitter;
    const ref = audit.refresher;

    $("overview-setup-banner").classList.toggle("hidden", Boolean(data.initialized));
    const pausedBanner = $("overview-paused-banner");
    pausedBanner.classList.toggle("hidden", !audit.paused);
    if (audit.paused) {
      $("paused-banner-title").textContent = `Fleet is Paused (${audit.paused})`;
    }

    // Card 1: Compile-Slot Gate
    $("ov-mode-badge").textContent = host.aggressiveness;
    $("ov-ram-text").textContent = `${host.ram_used_gb.toFixed(1)} / ${host.ram_total_gb.toFixed(1)} GiB (${host.ram_used_pct}%)`;
    const fill = $("ov-ram-fill");
    const pct = Math.max(0, Math.min(100, Number(host.ram_used_pct || 0)));
    fill.style.width = `${pct}%`;
    fill.className = "ram-bar-fill" + (pct >= 88 ? " critical" : pct >= 75 ? " high" : "");

    const reservePct = host.ram_total_gb > 0 ? Math.max(0, Math.min(98, 100 * (1 - budget.ram_reserve_gb / host.ram_total_gb))) : 80;
    $("ov-ram-reserve-marker").style.left = `${reservePct.toFixed(1)}%`;
    $("ov-ram-avail").textContent = `Available: ${host.ram_avail_gb.toFixed(1)} GiB`;
    $("ov-ram-reserve").textContent = `Reserve floor: ${budget.ram_reserve_gb} GiB (+${budget.admit_floor_gb} GiB admit floor)`;

    const activeN = gate.active_count;
    const maxN = Math.max(1, gate.max_slots);
    $("ov-slots-text").textContent = `${activeN} / ${maxN} active`;
    const pipsEl = $("ov-slot-pips");
    pipsEl.innerHTML = "";
    for (let i = 0; i < maxN; i++) {
      const pip = document.createElement("div");
      pip.className = "slot-pip" + (i < activeN ? " active" : "");
      pipsEl.appendChild(pip);
    }
    const chipsEl = $("ov-slot-chips");
    if (gate.active_slots.length) {
      chipsEl.innerHTML = gate.active_slots
        .map((s) => `<span class="slot-chip mono">${esc(s.label)} (${s.age_sec}s)</span>`)
        .join("");
    } else {
      chipsEl.innerHTML = `<span class="small muted">Idle &mdash; next Lean compile admits immediately.</span>`;
    }

    const loadTxt = host.load_1m === null || host.load_1m === undefined ? "n/a" : String(host.load_1m);
    $("ov-cpu-text").textContent = `${host.cpus} cores (load ${loadTxt})`;
    $("ov-lean-budget").textContent = `-j ${budget.lean_threads} -M ${budget.lean_memory_mb}`;
    $("ov-slot-queue").textContent = `${gate.waiting_count} waiting`;
    $("ov-backend").textContent = audit.backend || "local";

    // Card 2: Submitter Pipeline & Daemons
    $("ov-sub-mode").textContent = `mode: ${data.submission_mode || "site"}`;
    $("ov-ho-done").textContent = String(sub.handoff.done || 0);
    $("ov-ho-pending").textContent = String(sub.handoff.pending || 0);
    $("ov-ho-proc").textContent = String(sub.handoff.processing || 0);
    $("ov-ho-raced").textContent = String(sub.handoff.raced || 0);
    $("ov-ho-failed").textContent = String(sub.handoff.failed || 0);

    $("ov-site-receipts").textContent = String(sub.batch.site_receipts || 0);
    $("ov-site-rejected").textContent = String(sub.batch.site_rejected || 0);
    $("ov-sent-prs").textContent = String(sub.batch.sent_prs || 0);
    $("ov-batch-queue").textContent = `${sub.batch.queue || 0} q / ${sub.batch.sending || 0} send`;
    $("ov-refresher-age").textContent = `Tree queue: ${fmtSec(ref.tree_age_sec)} | Root: ${fmtSec(ref.root_age_sec)}`;

    renderDaemonList($("ov-daemon-list"), (audit.daemons && audit.daemons.daemons) || [], sub.heartbeats || {});

    // Card 3: Workers Table
    const tbody = $("ov-workers-tbody");
    const workers = audit.workers || [];
    if (!workers.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No workers active yet. Complete the Setup Wizard to provision isolated worktrees.</td></tr>`;
    } else {
      tbody.innerHTML = workers
        .map((w) => {
          const idleTxt = w.idle_min === null || w.idle_min === undefined ? "new" : `${w.idle_min}m`;
          const claimsHtml = w.active_claims.length
            ? w.active_claims
                .map((c) => `<span class="mono">${esc(c.problem)}</span> <span class="muted small">(${c.age_min}m)</span>`)
                .join("<br>")
            : `<span class="muted">none</span>`;
          const st = w.window_stats || {};
          const actHtml = `<span class="mono small">comp ${st.compile || 0} (fail ${st.compile_fail || 0}) &middot; handoff ${st.handoff || 0}</span>`;
          const inboxHtml = w.unread_inbox > 0
            ? `<span class="badge badge-warn">${w.unread_inbox} unread</span>`
            : `<span class="muted small">0</span>`;
          const realFlags = (w.flags || []).filter((f) => f !== "NONE");
          const flagsHtml = realFlags.length
            ? realFlags.map((f) => `<span class="badge badge-warn">${esc(f)}</span>`).join(" ")
            : `<span class="badge badge-ok">OK</span>`;
          return `<tr>
            <td class="mono"><strong>solver-${esc(w.worker)}</strong></td>
            <td class="mono small">${esc(idleTxt)}</td>
            <td>${claimsHtml}</td>
            <td>${actHtml}</td>
            <td>${inboxHtml}</td>
            <td>${flagsHtml}</td>
            <td class="col-right">
              <button type="button" class="btn btn-secondary btn-xs js-copy-worker-prompt" data-worker="${esc(w.worker)}">Prompt</button>
              <button type="button" class="btn btn-ghost btn-xs js-nudge-worker" data-worker="${esc(w.worker)}">Nudge</button>
            </td>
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
          const label = r.kind === "send"
            ? `batch send (${r.submitter || "submitter"}) rc=${r.rc}`
            : `${r.event || r.status || "submit"}: ${r.problem || (r.items ? r.items.join(", ") : "")}`;
          return `<div class="feed-item">
            <div class="mono">${esc(label)}</div>
            <span class="feed-ts mono">${esc(fmtTimeShort(r.ts))}</span>
          </div>`;
        })
        .join("");
    }
  }

  function formatFeedEvent(ev) {
    const k = ev.kind || "";
    if (k === "nudge_sent") return `Nudged solver-${ev.target_worker || "?"} [${ev.severity || "warn"}]`;
    if (k === "race_check") return `Race check: active=${ev.active || 0}, raced=${ev.raced || 0}, clean=${ev.clean || 0}`;
    if (k === "handoff") return `Handed off ${ev.problem || ""} (${ev.bytes || 0} B)`;
    if (k === "raced_mid_flight") return `Raced mid-flight: ${ev.problem || ""}`;
    if (k === "daemon_start") return `Started daemon ${ev.daemon || ""} (pid ${ev.pid || ""})`;
    if (k === "daemon_stop") return `Stopped daemon ${ev.daemon || ""}`;
    if (k === "daemon_start_failed") return `Daemon failed to start: ${ev.daemon || ""} (rc=${ev.returncode})`;
    if (k === "pause") return `Paused fleet (${ev.flag || "PAUSED.flag"})`;
    if (k === "resume") return `Resumed fleet`;
    if (k === "prune_scratch") return `Pruned ${ev.files || 0} scratch files (${ev.reclaimed_mb || 0} MiB)`;
    if (k === "prune_artifacts") return `Pruned ${ev.files || 0} staged artifacts (${ev.reclaimed_mb || 0} MiB)`;
    return `${k}${ev.problem ? ": " + ev.problem : ""}`;
  }

  function renderDaemonList(container, daemons, heartbeats) {
    if (!daemons.length) {
      container.innerHTML = `<div class="daemon-row"><span class="muted">No daemons configured yet.</span></div>`;
      return;
    }
    container.innerHTML = daemons
      .map((d) => {
        const badge = d.running
          ? `<span class="badge badge-ok">UP (pid ${d.pid})</span>`
          : d.stale
            ? `<span class="badge badge-warn">STALE</span>`
            : `<span class="badge badge-muted">DOWN</span>`;
        const hb = heartbeats[d.name];
        const hbTxt = hb ? `<span class="muted small mono">${esc(hb.state || "idle")} &middot; hb ${fmtSec(hb.age_sec)}</span>` : "";
        return `<div class="daemon-row">
          <div class="daemon-left">
            <strong class="mono">${esc(d.name)}</strong>
            ${badge}
            ${hbTxt}
          </div>
          <button type="button" class="btn btn-ghost btn-xs js-open-log" data-daemon="${esc(d.name)}">Log</button>
        </div>`;
      })
      .join("");
  }

  // ---------- Overseer Inline Actions ----------

  async function runSpotCheck() {
    const box = $("ov-action-output");
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted">Running primary-artifact .lean spot-check across workers...</span>`;
    try {
      const { data } = await api("POST", "/api/overseer/spot-check", { recent_minutes: 45 });
      const rows = [];
      for (const [w, files] of Object.entries(data.workers || {})) {
        for (const f of files) {
          const iss = f.issues && f.issues.length
            ? `<span class="badge badge-err">${esc(f.issues.join("; "))}</span>`
            : `<span class="badge badge-ok">Clean</span>`;
          rows.push(`<div class="feed-item">
            <div class="mono"><strong>solver-${esc(w)}</strong> ${esc(f.area)}/${esc(f.name)} &middot; ${f.kib} KiB &middot; sorry=${f.sorry} ax=${f.axiom} nd=${f.native_decide}</div>
            <div>${iss}</div>
          </div>`);
        }
      }
      box.innerHTML = `<div class="subhead-row">
        <strong>Primary-Artifact Spot-Check (last ${data.recent_minutes}m): checked ${data.checked_files} file(s), flagged ${data.flagged_files}</strong>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>
      ${rows.length ? `<div class="feed-list">${rows.join("")}</div>` : `<div class="muted">No recently modified .lean files in the last ${data.recent_minutes} minutes.</div>`}`;
    } catch (err) {
      box.innerHTML = `<span class="badge badge-err">Spot-check error: ${esc(err.message)}</span>`;
    }
  }

  async function runRaceCheck() {
    const box = $("ov-action-output");
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted">Checking active claims against live LeftToSolve pending/taken APIs...</span>`;
    try {
      const { data } = await api("POST", "/api/overseer/race-check", { auto_nudge: true });
      const items = [];
      for (const r of data.raced || []) {
        items.push(`<div class="feed-item"><div class="mono"><span class="badge badge-err">RACED</span> solver-${esc(r.solver || "?")} ${esc(r.problem)} &mdash; ${esc(r.reason)}</div></div>`);
      }
      for (const u of data.unverified || []) {
        items.push(`<div class="feed-item"><div class="mono"><span class="badge badge-warn">UNVERIFIED</span> solver-${esc(u.solver || "?")} ${esc(u.problem)} &mdash; ${esc(u.reason)}</div></div>`);
      }
      for (const c of data.clean || []) {
        items.push(`<div class="feed-item"><div class="mono"><span class="badge badge-ok">CLEAN</span> solver-${esc(c.solver || "?")} ${esc(c.problem)} (${c.age_min}m)</div></div>`);
      }
      const apiBadge = data.api_ok
        ? `<span class="badge badge-ok">API OK</span>`
        : `<span class="badge badge-warn">API Error: ${esc(data.api_error)}</span>`;
      box.innerHTML = `<div class="subhead-row">
        <div><strong>Live Race Check:</strong> ${apiBadge} active=${data.active_locks}, raced=${(data.raced || []).length}, clean=${(data.clean || []).length}</div>
        <button type="button" class="btn btn-ghost btn-xs js-close-audit-box">Dismiss</button>
      </div>
      ${items.length ? `<div class="feed-list">${items.join("")}</div>` : `<div class="muted">No active worker claims right now.</div>`}`;
      refreshOverview();
    } catch (err) {
      box.innerHTML = `<span class="badge badge-err">Race-check error: ${esc(err.message)}</span>`;
    }
  }

  // ---------- Modals ----------

  function openModal(id) {
    $(id).classList.remove("hidden");
  }
  function closeModal(id) {
    $(id).classList.add("hidden");
  }

  function openNudgeModal(preselectWorker = "") {
    const sel = $("nudge-worker");
    const workers = (state.overview && state.overview.audit && state.overview.audit.workers || []).map((w) => w.worker);
    const list = workers.length ? workers : ["a"];
    sel.innerHTML = list.map((w) => `<option value="${esc(w)}">solver-${esc(w)}</option>`).join("");
    if (preselectWorker && list.includes(preselectWorker)) {
      sel.value = preselectWorker;
    }
    $("nudge-message").value = "";
    openModal("modal-nudge");
    $("nudge-message").focus();
  }

  async function openLogModal(daemonName) {
    state.currentLogDaemon = daemonName;
    $("modal-log-title").textContent = `Daemon Log — ${daemonName}`;
    $("modal-log-content").textContent = "Loading...";
    openModal("modal-log");
    await refreshLogModal();
  }

  async function refreshLogModal() {
    if (!state.currentLogDaemon) return;
    try {
      const { data } = await api("GET", `/api/daemons/log?name=${encodeURIComponent(state.currentLogDaemon)}&lines=150`);
      $("modal-log-path").textContent = data.log_path;
      $("modal-log-content").textContent = data.lines.length
        ? data.lines.join("\n")
        : "(Log file is empty or daemon has not been started yet.)";
    } catch (err) {
      $("modal-log-content").textContent = `Error reading log: ${err.message}`;
    }
  }

  // ---------- Prompts Tab ----------

  async function loadPrompts(regenerate = false) {
    try {
      const { data } = await api(regenerate ? "POST" : "GET", regenerate ? "/api/prompts/regenerate" : "/api/prompts");
      state.prompts = data;
      renderPrompts(data);
      if (regenerate) toast("Regenerated ready prompts in prompts/ready/.", "ok");
    } catch (err) {
      toast(`Could not load prompts: ${err.message}`, "err");
    }
  }

  function renderPrompts(data) {
    $("prompts-dir-path").textContent = `${data.out_dir}  (mode=${data.aggressiveness}, workers=${data.worker_count})`;
    $("overseer-prompt-preview").textContent = (data.overseer && data.overseer.content) || "(Not generated yet — click Regenerate Prompts.)";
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
          <pre class="code-box mono hidden mt-8" id="solver-preview-${esc(s.worker)}">${esc(s.content || "")}</pre>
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
      await copyText(state.prompts.overseer.content, "Built-In Active Overseer prompt");
      return;
    }
    let found = (state.prompts.solvers || []).find((s) => s.worker === key);
    if (!found || !found.content) {
      await loadPrompts(true);
      found = (state.prompts.solvers || []).find((s) => s.worker === key);
    }
    if (found) {
      await copyText(found.content, `solver-${key}.md`);
    } else {
      toast(`Prompt for solver-${key} not found.`, "warn");
    }
  }

  // ---------- Setup Wizard ----------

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
    if (s === 4) renderWizardSummary();
    if (s === 5) loadWizardStep5();
  }

  async function loadWizardData() {
    // Instantly hydrate Step 3 hardware & profiles from cached overview while full doctor probes run
    if (state.overview && state.overview.audit && state.overview.audit.host && !state.doctor) {
      const h = state.overview.audit.host;
      $("wiz-workspace").value = state.overview.workspace_root || "";
      $("wiz-hw-summary").innerHTML =
        `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${h.cpus} logical CPUs &middot; ` +
        `<strong>${h.ram_total_gb.toFixed(1)} GiB RAM</strong> (${h.ram_avail_gb.toFixed(1)} GiB available)`;
      state.wizardSpeed = h.aggressiveness || "balanced";
      renderWizardProfiles(state.overview.profiles || []);
      updateWizardLeaseNote();
    }
    try {
      const { data } = await api("GET", "/api/doctor");
      state.doctor = data;
      renderWizardDoctor(data);
    } catch (err) {
      toast(`Could not load diagnostics: ${err.message}`, "err");
    }
  }

  function renderWizardDoctor(doc) {
    $("wiz-workspace").value = doc.workspace_root || "";
    $("wiz-doc-summary").textContent = `${doc.errors} error(s), ${doc.warnings} warning(s)`;

    const list = $("wiz-check-list");
    list.innerHTML = (doc.checks || [])
      .map((c) => {
        const cls = c.status === "ok" ? "badge-ok" : c.status === "warn" ? "badge-warn" : "badge-err";
        const tag = c.status.toUpperCase();
        const hintHtml = c.hint ? `<div class="check-hint">${esc(c.hint)}</div>` : "";
        return `<div class="check-row">
          <span class="badge ${cls}">${tag}</span>
          <div>
            <div>${esc(c.message)}</div>
            ${hintHtml}
          </div>
        </div>`;
      })
      .join("");

    // Step 2 prefill
    if (!$("wiz-handle").value && doc.detected_gh_handle) {
      $("wiz-handle").value = doc.detected_gh_handle;
    }
    const sshInfo = doc.ssh_key_info || {};
    if (!$("wiz-ssh-path").value) {
      $("wiz-ssh-path").value = sshInfo.path || doc.default_ssh_key_path || "";
    }
    if (sshInfo.ok && sshInfo.public_key) {
      $("wiz-ssh-pub").textContent = sshInfo.public_key;
      $("wiz-ssh-pub-wrap").classList.remove("hidden");
    }

    // Step 3 hardware & profiles
    const h = doc.host;
    $("wiz-hw-summary").innerHTML =
      `<strong>Detected Host:</strong> ${esc(h.platform)} &middot; ${h.logical_cpus} logical CPUs &middot; ` +
      `<strong>${h.total_ram_gb.toFixed(1)} GiB RAM</strong> (${h.avail_ram_gb.toFixed(1)} GiB available)`;

    state.wizardSpeed = (doc.budget && doc.budget.aggressiveness) || "balanced";
    renderWizardProfiles(doc.profiles || []);
    if (!state.overview || !state.overview.has_config) {
      $("wiz-workers").value = String((doc.budget && doc.budget.recommended_workers) || 4);
      $("wiz-submitters").value = String((doc.budget && doc.budget.recommended_submitters) || 1);
    } else if (state.settings && state.settings.config) {
      $("wiz-workers").value = String(state.settings.config.worker_count || 4);
      $("wiz-submitters").value = String(state.settings.config.submitter_count || 1);
    }
    updateWizardLeaseNote();
  }

  function renderWizardProfiles(profiles) {
    const wrap = $("wiz-profile-cards");
    wrap.innerHTML = profiles
      .map((p) => {
        const sel = p.mode === state.wizardSpeed ? " selected" : "";
        return `<button type="button" class="profile-card${sel}" data-wmode="${esc(p.mode)}" data-recw="${p.recommended_workers}" data-recs="${p.recommended_submitters}">
          <h4>${esc(p.mode)}</h4>
          <div class="mono small">${p.max_concurrent_compiles} compile slot(s) &middot; -j ${p.lean_threads} -M ${p.lean_memory_mb}</div>
          <div class="mono small">Reserve ${p.ram_reserve_gb} GiB &middot; Rec: ${p.recommended_workers} solver(s)</div>
          <p>${esc(p.description)}</p>
        </button>`;
      })
      .join("");
  }

  function updateWizardLeaseNote() {
    const wc = Number($("wiz-workers").value || 4);
    $("wiz-lease-cap-note").classList.toggle("hidden", wc <= 10);
  }

  function renderWizardSummary() {
    const items = [
      ["Workspace", $("wiz-workspace").value || "(current)"],
      ["GitHub Handle", `@${$("wiz-handle").value.trim() || "(unset)"}`],
      ["Submission Mode", $("wiz-sub-mode").value],
      ["Speed Mode", state.wizardSpeed],
      ["Solvers", `${$("wiz-workers").value} worktree(s)`],
      ["Submitters", `${$("wiz-submitters").value} daemon(s)`],
    ];
    $("wiz-provision-summary").innerHTML = items
      .map(([k, v]) => `<div class="summary-item"><span class="kv-k">${esc(k)}</span><span class="kv-v mono">${esc(v)}</span></div>`)
      .join("");
  }

  async function startWizardProvision(extraParams = null) {
    const payload = extraParams || {
      workspace_dir: $("wiz-workspace").value.trim(),
      github_handle: $("wiz-handle").value.trim(),
      aggressiveness: state.wizardSpeed,
      worker_count: Number($("wiz-workers").value || 4),
      submitter_count: Number($("wiz-submitters").value || 1),
      submission_mode: $("wiz-sub-mode").value,
      ssh_key_path: $("wiz-ssh-path").value.trim(),
      skip_clone: $("wiz-skip-clone").checked,
      skip_cache: $("wiz-skip-cache").checked,
    };

    const btn = $("btn-wiz-provision");
    btn.disabled = true;
    $("wiz-prov-status").textContent = "Provisioning...";
    $("wiz-prov-status").className = "status-pill status-warn";
    $("wiz-prov-log").textContent = "";
    state.provCursor = 0;

    try {
      const { data } = await api("POST", "/api/wizard/provision", payload);
      appendProvLogs(data.logs || []);
      state.provCursor = data.total_lines || 0;
      pollProvisionJob();
    } catch (err) {
      btn.disabled = false;
      $("wiz-prov-status").textContent = "Error";
      $("wiz-prov-status").className = "status-pill status-err";
      $("wiz-prov-log").textContent = `ERROR: ${err.message}`;
      toast(`Provision failed: ${err.message}`, "err");
    }
  }

  function appendProvLogs(lines) {
    if (!lines.length) return;
    const el = $("wiz-prov-log");
    el.textContent += (el.textContent ? "\n" : "") + lines.join("\n");
    el.scrollTop = el.scrollHeight;
  }

  function pollProvisionJob() {
    if (state.provTimer) clearTimeout(state.provTimer);
    state.provTimer = setTimeout(async () => {
      try {
        const { data } = await api("GET", `/api/wizard/provision?since=${state.provCursor}`);
        appendProvLogs(data.logs || []);
        state.provCursor = data.total_lines || state.provCursor;
        if (data.status === "running") {
          pollProvisionJob();
          return;
        }
        $("btn-wiz-provision").disabled = false;
        if (data.status === "done") {
          $("wiz-prov-status").textContent = "Complete";
          $("wiz-prov-status").className = "status-pill status-ok";
          toast("Workspace provisioning complete!", "ok");
          await refreshOverview();
          await loadPrompts(false);
        } else if (data.status === "error") {
          $("wiz-prov-status").textContent = "Failed";
          $("wiz-prov-status").className = "status-pill status-err";
          toast(`Provisioning error: ${data.error}`, "err");
        }
      } catch (err) {
        $("btn-wiz-provision").disabled = false;
        toast(`Provision poll error: ${err.message}`, "err");
      }
    }, 650);
  }

  async function loadWizardStep5() {
    await refreshOverview();
    await loadPrompts(false);
    if (state.overview && state.overview.audit) {
      const audit = state.overview.audit;
      renderDaemonList($("wiz-daemon-summary"), (audit.daemons && audit.daemons.daemons) || [], (audit.submitter && audit.submitter.heartbeats) || {});
    }
    const wrap = $("wiz-solver-buttons");
    const solvers = (state.prompts && state.prompts.solvers) || [];
    wrap.innerHTML = solvers
      .map((s) => `<button type="button" class="btn btn-secondary btn-sm js-copy-solver" data-worker="${esc(s.worker)}">Copy solver-${esc(s.worker)}.md</button>`)
      .join("") || `<span class="small muted">Provision workspace in Step 4 first to generate ready prompts.</span>`;
  }

  // ---------- Settings Tab ----------

  async function loadSettings(force = false) {
    if (state.settingsDirty && !force) return;
    try {
      const { data } = await api("GET", "/api/settings");
      state.settings = data;
      populateSettingsForm(data);
      state.settingsDirty = false;
    } catch (err) {
      toast(`Could not load settings: ${err.message}`, "err");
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
    $("set-workers").value = c.worker_count || 4;
    $("set-submitters").value = c.submitter_count || 1;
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
    for (const [k, msg] of Object.entries(errors || {})) {
      const el = document.querySelector(`.field-error[data-err="${k}"]`);
      if (el) el.textContent = msg;
    }
  }

  function readSettingsFormPayload() {
    const errors = {};
    let argvParsed = [];
    const argvRaw = $("set-ov-argv").value.trim();
    if (argvRaw) {
      try {
        argvParsed = JSON.parse(argvRaw);
        if (!Array.isArray(argvParsed)) {
          errors["overseer.nudge_command_argv"] = "Must be a JSON array, e.g. [] or [\"python3\", \"notify.py\"].";
        }
      } catch (_e) {
        errors["overseer.nudge_command_argv"] = "Invalid JSON array syntax.";
      }
    }
    if (Object.keys(errors).length) {
      showFieldErrors(errors);
      return null;
    }
    return {
      github_handle: $("set-handle").value.trim(),
      aggressiveness: $("set-agg").value,
      worker_count: Number($("set-workers").value),
      worker_names: $("set-worker-names").value
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
      submitter_count: Number($("set-submitters").value),
      resources: {
        max_concurrent_compiles: $("set-res-slots").value.trim(),
        lean_threads: $("set-res-threads").value.trim(),
        lean_memory_mb: $("set-res-mem").value.trim(),
        ram_reserve_gb: $("set-res-reserve").value.trim(),
        compile_timeout_sec: Number($("set-res-ct").value),
        slot_wait_timeout_sec: Number($("set-res-swt").value),
        poll_interval_sec: Number($("set-res-poll").value),
      },
      submission: {
        mode: $("set-sub-mode").value,
        oma_sandbox: $("set-sub-sandbox").value,
        ssh_key_path: $("set-sub-ssh").value.trim(),
        flush_min_files: Number($("set-sub-fmin").value),
        flush_idle_sec: Number($("set-sub-fidle").value),
        send_watchdog_sec: Number($("set-sub-wd").value),
      },
      discovery: {
        refresh_interval_sec: Number($("set-disc-int").value),
        max_depth: Number($("set-disc-maxd").value),
        block_depth_gte: Number($("set-disc-block").value),
      },
      overseer: {
        claim_warn_minutes: Number($("set-ov-warn").value),
        claim_stale_minutes: Number($("set-ov-stale").value),
        idle_warn_minutes: Number($("set-ov-idle").value),
        max_proof_bytes: Number($("set-ov-bytes").value),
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

  function renderReloadImpact(impact) {
    const banner = $("settings-reload-banner");
    const textEl = $("settings-reload-text");
    const actEl = $("settings-reload-actions");
    const notes = [];
    if (impact.hot_reloaded && impact.hot_reloaded.length) {
      notes.push(`Hot-reloaded live (no restart needed): ${impact.hot_reloaded.join(", ")}.`);
    }
    if (impact.prompts_regenerated) {
      notes.push("Regenerated ready prompts in prompts/ready/.");
    }
    if (impact.needs_daemon_restart) {
      notes.push("Restart managed daemons to apply submission/discovery/submitter changes.");
    }
    if (impact.needs_worktree_provision) {
      const miss = [...(impact.missing_workers || []), ...(impact.missing_submitters || [])];
      notes.push(`Missing worktrees for: ${miss.join(", ")}.`);
    }
    if (!notes.length) {
      notes.push("Saved fleet.config.json cleanly (backup written to fleet.config.json.bak).");
    }
    banner.className = "banner " + (impact.needs_daemon_restart || impact.needs_worktree_provision ? "banner-warn" : "banner-ok");
    textEl.innerHTML = `<strong>Settings Saved.</strong> <span>${esc(notes.join(" "))}</span>`;
    actEl.innerHTML = "";
    if (impact.needs_daemon_restart) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Restart Daemons";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await api("POST", "/api/daemons/restart", {});
          toast("Restarted managed daemons with new config.", "ok");
          banner.classList.add("hidden");
          refreshOverview();
        } catch (err) {
          toast(`Daemon restart failed: ${err.message}`, "err");
        } finally {
          btn.disabled = false;
        }
      });
      actEl.appendChild(btn);
    }
    if (impact.needs_worktree_provision) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Provision Missing Worktrees";
      btn.addEventListener("click", () => {
        switchTab("wizard");
        setWizardStep(4);
        const cfg = state.settings.config;
        startWizardProvision({
          github_handle: cfg.github_handle,
          aggressiveness: cfg.aggressiveness,
          worker_count: cfg.worker_count,
          submitter_count: cfg.submitter_count,
          submission_mode: cfg.submission.mode,
          ssh_key_path: cfg.submission.ssh_key_path,
          skip_clone: false,
          skip_cache: true,
        });
      });
      actEl.appendChild(btn);
    }
  }

  // ---------- Event Wiring ----------

  function bindEvents() {
    $("btn-theme-toggle").addEventListener("click", toggleTheme);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btn-refresh-now").addEventListener("click", () => {
      if (state.activeTab === "overview") refreshOverview();
      else if (state.activeTab === "wizard") loadWizardData();
      else if (state.activeTab === "prompts") loadPrompts(false);
      else if (state.activeTab === "settings") loadSettings(true);
    });

    $("btn-goto-wizard").addEventListener("click", () => switchTab("wizard"));
    $("btn-ov-prompts").addEventListener("click", () => switchTab("prompts"));

    // Quick speed mode toggle
    document.querySelectorAll("#topbar-speed .seg-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const speed = btn.dataset.speed;
        try {
          const { ok, data } = await api("POST", "/api/fleet/speed", { aggressiveness: speed });
          if (ok && data.ok) {
            toast(`Switched speed mode to '${speed}' (hot-reloaded live).`, "ok");
            refreshOverview();
            if (!state.settingsDirty) loadSettings(true);
          }
        } catch (err) {
          toast(`Speed switch failed: ${err.message}`, "err");
        }
      });
    });

    // Daemons Start / Stop
    $("btn-daemons-toggle").addEventListener("click", async () => {
      const anyRunning = state.overview && state.overview.audit && state.overview.audit.daemons && state.overview.audit.daemons.running_count > 0;
      const btn = $("btn-daemons-toggle");
      btn.disabled = true;
      try {
        if (anyRunning) {
          await api("POST", "/api/daemons/down", { only: "all" });
          toast("Stopped managed background daemons.", "ok");
        } else {
          const { data } = await api("POST", "/api/daemons/up", { only: "all" });
          if (data.ok) toast("Started managed background daemons.", "ok");
          else toast("One or more daemons failed to start — check daemon logs.", "err");
        }
        await refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Pause / Resume
    const doPauseToggle = async () => {
      const paused = Boolean(state.overview && state.overview.audit && state.overview.audit.paused);
      try {
        if (paused) {
          const projectWide = state.overview.audit.paused === "PROJECT_PAUSED.flag";
          await api("POST", "/api/fleet/resume", { project_wide: projectWide });
          toast("Fleet resumed — workers may claim new targets.", "ok");
        } else {
          await api("POST", "/api/fleet/pause", { reason: "gui_owner_pause" });
          toast("Fleet paused — workers will finish in-flight work and drain.", "warn");
        }
        await refreshOverview();
      } catch (err) {
        toast(err.message, "err");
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
        const { data } = await api("POST", "/api/overseer/prune-scratch", { older_than_hours: 24 });
        toast(`Pruned ${data.files} scratch file(s), reclaimed ${data.reclaimed_mb} MiB.`, "ok");
        refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-prune-artifacts").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/overseer/prune-artifacts", { older_than_hours: 48 });
        toast(`Pruned ${data.files} staged artifact(s), reclaimed ${data.reclaimed_mb} MiB.`, "ok");
        refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Delegated clicks for dynamic elements
    document.addEventListener("click", (ev) => {
      const target = ev.target;
      if (!(target instanceof Element)) return;

      const closeBtn = target.closest(".modal-close");
      if (closeBtn) {
        closeModal(closeBtn.getAttribute("data-close"));
        return;
      }
      if (target.closest(".js-close-audit-box")) {
        $("ov-action-output").classList.add("hidden");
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
        if (pre) pre.classList.toggle("hidden");
        return;
      }
      const pCard = target.closest(".profile-card");
      if (pCard) {
        state.wizardSpeed = pCard.getAttribute("data-wmode") || "balanced";
        document.querySelectorAll(".profile-card").forEach((c) => {
          c.classList.toggle("selected", c === pCard);
        });
        $("wiz-workers").value = pCard.getAttribute("data-recw") || "4";
        $("wiz-submitters").value = pCard.getAttribute("data-recs") || "1";
        updateWizardLeaseNote();
      }
    });

    // Workspace switcher modal
    $("btn-switch-workspace").addEventListener("click", () => {
      $("ws-switch-path").value = (state.overview && state.overview.workspace_root) || "";
      $("ws-switch-create").checked = false;
      openModal("modal-workspace");
    });
    $("form-workspace").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const { data } = await api("POST", "/api/workspace/switch", {
          workspace_dir: $("ws-switch-path").value.trim(),
          create_dir: $("ws-switch-create").checked,
        });
        closeModal("modal-workspace");
        state.prompts = null;
        state.settingsDirty = false;
        toast(`Switched workspace to ${data.workspace_root}`, "ok");
        await refreshOverview();
        if (!data.initialized) switchTab("wizard");
        else if (state.activeTab === "settings") loadSettings(true);
        else if (state.activeTab === "prompts") loadPrompts(false);
        else if (state.activeTab === "wizard") loadWizardData();
      } catch (err) {
        toast(err.message, "err");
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
        refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("btn-log-refresh").addEventListener("click", refreshLogModal);

    // Prompts tab buttons
    $("btn-regen-prompts").addEventListener("click", () => loadPrompts(true));
    $("btn-copy-overseer").addEventListener("click", () => copyPromptByKey("overseer"));
    $("btn-toggle-overseer-preview").addEventListener("click", () => {
      $("overseer-prompt-preview").classList.toggle("hidden");
    });

    // Wizard navigation & actions
    document.querySelectorAll("#wiz-stepper .step").forEach((el) => {
      el.addEventListener("click", () => setWizardStep(Number(el.dataset.step)));
    });
    $("btn-wiz-prev").addEventListener("click", () => setWizardStep(state.wizardStep - 1));
    $("btn-wiz-next").addEventListener("click", () => {
      if (state.wizardStep === 5) switchTab("overview");
      else setWizardStep(state.wizardStep + 1);
    });
    $("btn-wiz-apply-ws").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/workspace/switch", {
          workspace_dir: $("wiz-workspace").value.trim(),
          create_dir: true,
        });
        toast(`Workspace set to ${data.workspace_root}`, "ok");
        await loadWizardData();
        await refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-wiz-recheck").addEventListener("click", loadWizardData);
    $("wiz-sub-mode").addEventListener("change", () => {
      $("wiz-ssh-box").classList.toggle("hidden", $("wiz-sub-mode").value !== "site");
    });
    $("btn-wiz-gen-ssh").addEventListener("click", async () => {
      try {
        const { ok, data } = await api("POST", "/api/wizard/ssh-key", {
          handle: $("wiz-handle").value.trim(),
          key_path: $("wiz-ssh-path").value.trim(),
        });
        if (!ok || !data.ok) {
          toast(data.error || "Could not generate SSH key.", "err");
          return;
        }
        $("wiz-ssh-path").value = data.path;
        if (data.public_key) {
          $("wiz-ssh-pub").textContent = data.public_key;
          $("wiz-ssh-pub-wrap").classList.remove("hidden");
        }
        toast(data.created ? "Generated new Ed25519 SSH key." : "Loaded existing SSH key.", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-wiz-copy-pub").addEventListener("click", () => {
      copyText($("wiz-ssh-pub").textContent.trim(), "SSH public key");
    });
    $("wiz-workers").addEventListener("input", updateWizardLeaseNote);
    $("btn-wiz-provision").addEventListener("click", () => startWizardProvision(null));
    $("btn-wiz-start-daemons").addEventListener("click", async () => {
      try {
        const { data } = await api("POST", "/api/daemons/up", { only: "all" });
        toast(data.ok ? "Background daemons started." : "Check daemon logs for startup errors.", data.ok ? "ok" : "err");
        await loadWizardStep5();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-wiz-final-doctor").addEventListener("click", async () => {
      try {
        const { data } = await api("GET", "/api/doctor");
        $("wiz-final-doctor-summary").textContent = `Doctor result: ${data.errors} error(s), ${data.warnings} warning(s).`;
        toast(`Doctor finished: ${data.errors} error(s), ${data.warnings} warning(s).`, data.errors === 0 ? "ok" : "warn");
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-wiz-copy-overseer").addEventListener("click", () => copyPromptByKey("overseer"));
    $("btn-wiz-goto-prompts").addEventListener("click", () => switchTab("prompts"));

    // Settings form
    $("settings-form").addEventListener("input", () => {
      state.settingsDirty = true;
    });
    $("btn-settings-reset").addEventListener("click", () => {
      if (state.settings) {
        populateSettingsForm(state.settings);
        state.settingsDirty = false;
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
        if (!ok || !data.ok) {
          showFieldErrors(data.errors || {});
          toast("Please fix the highlighted validation errors.", "err");
          return;
        }
        clearFieldErrors();
        state.settingsDirty = false;
        if (state.settings) state.settings.config = data.config;
        populateSettingsForm({ ...state.settings, config: data.config });
        renderReloadImpact(data.reload_impact || {});
        toast("Saved fleet.config.json.", "ok");
        await refreshOverview();
        state.prompts = null;
      } catch (err) {
        toast(`Save failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
  }

  // ---------- Bootstrap ----------

  async function init() {
    initTheme();
    bindEvents();
    try {
      const { data: boot } = await api("GET", "/api/bootstrap");
      await refreshOverview();
      if (!boot.initialized) {
        switchTab("wizard");
      }
    } catch (err) {
      toast(`Bootstrap failed: ${err.message}`, "err");
    }

    state.pollTimer = setInterval(() => {
      if (document.hidden) return;
      if (state.activeTab === "overview") {
        refreshOverview();
      }
    }, 5000);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
