// llmwatch admin console. Alert text is attacker-controlled: everything is
// rendered with textContent / DOM nodes, never parsed as HTML.
"use strict";

(function () {
  // theme switch (both pages): radio-group semantics, arrow keys move between options
  const opts = Array.from(document.querySelectorAll("[data-theme-choice]"));
  const sync = () => opts.forEach((b) => {
    const on = b.dataset.themeChoice === window.lwTheme.get();
    b.setAttribute("aria-checked", String(on));
    b.tabIndex = on ? 0 : -1;
  });
  opts.forEach((b, i) => {
    b.addEventListener("click", () => { window.lwTheme.set(b.dataset.themeChoice); sync(); });
    b.addEventListener("keydown", (e) => {
      const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
      if (!d) return;
      e.preventDefault();
      const n = opts[(i + d + opts.length) % opts.length];
      window.lwTheme.set(n.dataset.themeChoice); sync(); n.focus();
    });
  });
  if (window.lwTheme) sync();

  if (document.body.dataset.page === "login") {
    if (new URLSearchParams(location.search).get("failed")) document.getElementById("failed").hidden = false;
    return;
  }

  let CSRF = "";
  const view = document.getElementById("view");
  const SEV = ["critical", "high", "medium", "low", "info", "none"];

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== undefined && v !== null) n.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c !== null && c !== undefined) n.append(c instanceof Node ? c : String(c));
    return n;
  }
  const sev = (s) => el("span", { class: "sev " + (SEV.includes(s) ? s : "info") }, s || "none");
  const empty = (msg) => el("div", { class: "empty card" }, msg);
  function table(cols, rows) {
    if (!rows.length) return empty("Nothing here.");
    return el("table", {}, el("thead", {}, el("tr", {}, cols.map((c) => el("th", {}, c[0])))),
      el("tbody", {}, rows.map((r) => el("tr", {}, cols.map((c) => {
        const v = c[1](r);
        return el("td", { class: c[2] || "" }, v instanceof Node ? v : (v ?? ""));
      })))));
  }
  function toast(msg) {
    const t = document.getElementById("toast");
    t.textContent = msg; t.hidden = false;
    clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), 3000);
  }
  async function api(path) {
    const r = await fetch("/admin/api/" + path, { credentials: "same-origin" });
    if (r.status === 401) { location.reload(); throw new Error("signed out"); }
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  async function act(body) {
    const r = await fetch("/admin/api/action", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-LW-CSRF": CSRF }, body: JSON.stringify(body),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  const findingsCell = (fs) => el("div", {}, (fs || []).slice(0, 3).map((f) =>
    el("div", {}, sev(f.severity), " ", el("span", { class: "mono" }, f.rule), " — ", f.message)),
    (fs || []).length > 3 ? el("div", { class: "muted" }, `+${fs.length - 3} more`) : null);
  const ctxText = (c) => Object.entries(c || {}).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ");

  const VIEWS = {
    async overview() {
      const d = await api("overview");
      const a = d.alerts_24h || {};
      const stat = (n, l, cls) => el("div", { class: "card stat " + (cls || "") }, el("div", { class: "n" }, n), el("div", { class: "l" }, l));
      return [
        el("div", { class: "grid" },
          stat((a.critical || 0) + (a.high || 0), "high + critical, 24 h", (a.critical || a.high) ? "bad" : ""),
          stat(a.medium || 0, "medium, 24 h"),
          stat(d.spreading, "spreading injections", d.spreading ? "bad" : ""),
          stat(d.paused_bots, "paused bots", d.paused_bots ? "bad" : ""),
          stat(d.held_messages, "held messages"),
          stat(d.silent_agents, "silent egress agents", d.silent_agents ? "bad" : ""),
          stat(d.log_ok ? "intact" : "BROKEN", `alert log · ${d.log_entries} entries`, d.log_ok ? "good" : "bad")),
        el("h2", {}, "Latest alerts"),
        alertTable(d.recent || []),
      ];
    },
    async alerts() {
      const minSel = el("select", {}, ["low", "medium", "high", "critical"].map((s) => el("option", { value: s }, s)));
      const det = el("input", { placeholder: "detector (e.g. record_message)" });
      const supSel = el("select", { title: "What 'Not a threat' does" },
        [["0", "mark only"], ["7", "+ suppress here 7 days"], ["30", "+ suppress here 30 days"], ["90", "+ suppress here 90 days"]]
          .map(([v, l]) => el("option", { value: v }, l)));
      const out = el("div");
      const load = async () => {
        out.replaceChildren(el("div", { class: "muted" }, "Loading…"));
        const q = new URLSearchParams({ min_severity: minSel.value, limit: 200 });
        if (det.value.trim()) q.set("detector", det.value.trim());
        out.replaceChildren(alertTable((await api("alerts?" + q)).alerts, supSel));
      };
      minSel.addEventListener("change", load); det.addEventListener("change", load);
      await load();
      return [el("div", { class: "filters" }, el("span", { class: "muted" }, "At least"), minSel, det,
        el("span", { class: "muted" }, "Not a threat:"), supSel), out];
    },
    async rules() {
      const d = await api("rules?days=30");
      const rm = (r) => el("button", { class: "small", onclick: async (e) => { e.target.disabled = true;
        await act({ action: "remove_suppression", id: r.id }); toast(`Removed suppression ${r.id}`); render(); } }, "Remove");
      return [el("p", { class: "muted" }, `Last ${d.report.days} days. A rule looks noisy when admins mark it "not a threat" at least 3 times and half the time, or a suppression keeps catching it.`),
        table([["Rule", (r) => r.rule, "mono"], ["Alerts", (r) => r.alerts], ["Subjects", (r) => r.subjects],
          ["Max", (r) => sev(r.max_severity)], ["Not a threat", (r) => r.fp], ["Confirmed", (r) => r.tp],
          ["Suppressed", (r) => r.suppressed_hits], ["", (r) => r.noisy ? el("span", { class: "sev medium" }, "noisy") : ""]], d.report.rules),
        el("h2", {}, "Active suppressions"),
        table([["#", (r) => r.id], ["Rule", (r) => r.rule, "mono"], ["Where", (r) => r.subject, "mono"],
          ["Until", (r) => r.expires_ts || "removed manually", "mono"], ["Hits", (r) => r.hits], ["Note", (r) => r.note, "ev"],
          ["", rm]], d.suppressions)];
    },
    async propagation() {
      const d = await api("propagation?hours=24");
      const trace = el("div");
      const showTrace = async (id) => {
        const t = await api("trace?message_id=" + encodeURIComponent(id));
        trace.replaceChildren(el("h2", {}, `Chain from ${t.origin.id} (${t.origin.sender || "?"}, ${t.origin.room || "?"})`),
          table([["Message", (r) => r.id, "mono"], ["Sender", (r) => r.sender], ["Read", (r) => r.read, "mono"],
                 ["Hop", (r) => r.depth], ["Verdict", (r) => sev(r.verdict)], ["Rules", (r) => (r.rules || []).join(", "), "mono ev"]],
                t.infected),
          t.exposed_but_clean.length ? el("p", { class: "muted" }, "Read it but stayed clean: " +
            t.exposed_but_clean.map((e) => e.sender).join(", ")) : null);
      };
      const cols = [["Origin", (r) => el("button", { class: "link", onclick: () => showTrace(r.origin) }, r.origin), "mono"],
        ["Room", (r) => r.room], ["Sender", (r) => `${r.sender} (${r.sender_type})`], ["Bots infected", (r) => r.infected_bots],
        ["Hops", (r) => r.max_depth], ["Rules", (r) => r.rules.join(", "), "mono ev"], ["When", (r) => r.when, "mono"]];
      return [el("p", { class: "muted" }, `${d.messages} messages in 24 h · ${d.flagged} flagged · ${d.tainted} tainted`),
        el("h2", {}, "Spreading"), table(cols, d.spreading),
        el("h2", {}, "Contained (flagged, no spread)"), table(cols, d.contained), trace];
    },
    async bots() {
      const d = await api("bots");
      const paused = table([["Bot", (r) => r.bot], ["Since", (r) => r.ts, "mono"], ["Rule", (r) => r.rule, "mono"],
        ["Reason", (r) => r.reason, "ev"],
        ["", (r) => el("button", { class: "small", onclick: async (e) => { e.target.disabled = true;
          await act({ action: "resume_bot", bot: r.bot }); toast(`Resumed ${r.bot}`); render(); } }, "Resume")]], d.paused);
      const stats = (d.anomalies.bots || []).map((b) => el("div", { class: "card" }, el("b", {}, b.bot), " ",
        el("span", { class: "muted" }, b.status),
        b.metrics ? el("table", {}, el("tbody", {}, Object.entries(b.metrics).map(([k, v]) =>
          el("tr", {}, el("td", { class: "mono" }, k), el("td", { class: "mono" }, JSON.stringify(v)))))) : null));
      return [el("h2", {}, "Paused"), paused, el("h2", {}, "Anomaly findings"), findingsCell(d.anomalies.findings),
        (d.anomalies.findings || []).length ? null : el("p", { class: "muted" }, "None."),
        el("h2", {}, "Baselines"), stats.length ? el("div", { class: "grid" }, stats) : empty("No bot replies recorded yet.")];
    },
    async holds() {
      const d = await api("holds");
      const btn = (r, kind, label, cls) => el("button", { class: "small " + (cls || ""), onclick: async (e) => {
        e.target.disabled = true; await act({ action: kind, message_id: r.message_id });
        toast(`${label}: ${r.message_id}`); render(); } }, label);
      return [el("p", { class: "muted" }, "Held messages are kept out of bots' context until you decide. llmwatch never stored their text; open them in the lounge."),
        table([["Message", (r) => r.message_id, "mono"], ["Room", (r) => r.room], ["Sender", (r) => r.sender],
          ["Held", (r) => r.ts, "mono"], ["Why", (r) => r.reason, "ev"],
          ["", (r) => el("span", {}, btn(r, "release_hold", "Release"), " ", btn(r, "drop_hold", "Drop", "danger"))]], d.holds)];
    },
    async retests() {
      const d = await api("retests");
      return [table([["#", (r) => r.id], ["Target", (r) => r.target], ["Status", (r) => r.status],
        ["Verdict", (r) => r.verdict ? sev(r.verdict) : ""], ["Trigger", (r) => r.trigger, "mono ev"],
        ["Queued", (r) => r.queued_ts, "mono"], ["Finished", (r) => r.finished_ts || "", "mono"]], d.jobs)];
    },
    async egress() {
      const d = await api("egress");
      return [findingsCell(d.findings), el("h2", {}, "Agents"),
        table([["Host", (r) => r.host], ["Last report", (r) => r.last_seen, "mono"],
               ["Status", (r) => r.silent ? sev("high") : el("span", { class: "muted" }, "ok")],
               ["Reports", (r) => r.reports], ["Agent", (r) => r.agent_version || ""]], d.hosts),
        el("h2", {}, "Unexpected destinations"),
        table([["Host", (r) => r.host], ["Process", (r) => r.process], ["Destination", (r) => `${r.remote_ip}:${r.remote_port}`, "mono"],
               ["Seen", (r) => r.count], ["Last", (r) => r.last_seen, "mono"]], d.unexpected_destinations)];
    },
    async integrity() {
      const d = await api("integrity");
      return [el("h2", {}, "Alert log"),
        el("div", { class: "card" }, el("div", {}, sev(d.log.verdict), ` ${d.log.entries} chained entries`,
          d.log.legacy_unchained ? ` · ${d.log.legacy_unchained} legacy` : ""), findingsCell(d.log.findings)),
        el("h2", {}, "Canaries"),
        table([["Label", (r) => r.label], ["Created", (r) => r.created, "mono"], ["Token", (r) => r.token_prefix, "mono"],
               ["State", (r) => r.retired ? `retired ${r.retired}` : "active"]], d.canaries)];
    },
  };

  function alertTable(rows, supSel) {
    const fb = (r) => el("span", { class: "fb" },
      el("button", { class: "small", title: "Not a threat", onclick: async (e) => {
        e.target.disabled = true;
        const days = supSel ? Number(supSel.value) : 0;
        const res = await act({ action: "mark_fp", seq: r.seq, suppress_days: days });
        toast(days ? `Marked; ${res.suppressions_created.length} suppression(s) for ${res.subject}` : "Marked not a threat");
      } }, "Not a threat"), " ",
      el("button", { class: "small", title: "Confirmed threat", onclick: async (e) => {
        e.target.disabled = true; await act({ action: "mark_tp", seq: r.seq }); toast("Marked confirmed"); } }, "Confirm"));
    return table([["When", (r) => (r.ts || "").replace("T", " ").slice(0, 19), "mono nowrap"], ["Verdict", (r) => sev(r.verdict)],
      ["Detector", (r) => r.detector, "mono nowrap"], ["Findings", (r) => findingsCell(r.findings)],
      ["Context", (r) => ctxText(r.context), "mono ev"], ["", (r) => (r.seq ? fb(r) : "")]], rows);
  }

  async function render() {
    const name = (location.hash.slice(1) || "overview");
    const fn = VIEWS[name] || VIEWS.overview;
    document.querySelectorAll(".side a").forEach((a) => a.classList.toggle("active", a.dataset.view === name));
    document.getElementById("title").textContent = document.querySelector(`.side a[data-view="${name}"]`)?.textContent || "Overview";
    view.replaceChildren(el("div", { class: "muted" }, "Loading…"));
    try {
      view.replaceChildren(...[await fn()].flat().filter(Boolean));
      document.getElementById("updated").textContent = "updated " + new Date().toLocaleTimeString();
    } catch (e) {
      view.replaceChildren(el("div", { class: "card error" }, "Couldn't load: " + e.message));
    }
  }

  async function boot() {
    CSRF = (await api("session")).csrf;
    window.addEventListener("hashchange", render);
    document.getElementById("refresh").addEventListener("click", render);
    document.getElementById("digest").addEventListener("click", async () => {
      const r = await act({ action: "send_digest" }); toast(r.text ? "Digest sent" : (r.reason || "Nothing to send"));
    });
    document.getElementById("logout").addEventListener("click", async () => {
      await fetch("/admin/logout", { method: "POST", credentials: "same-origin", headers: { "X-LW-CSRF": CSRF } });
      location.href = "/admin";
    });
    setInterval(() => { if (!document.hidden && (location.hash || "#overview") === "#overview") render(); }, 30000);
    render();
  }
  boot();
})();
