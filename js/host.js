/* ===================================================================
   BIOSENTINEL X — host.js
   The HOST INTROSPECTION deck: four live, clickable panels driven by
   real backend telemetry — running processes, autostart persistence,
   resolved DNS, and host security events (Event Log / behaviour).
   Every row opens the universal Inspector with full detail.
   =================================================================== */
(function (BX) {
  "use strict";
  const { bus } = BX;
  BX.Host = { mount };

  function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
  function setCount(sel, n, bad) {
    const e = BX.$(sel); if (!e) return;
    e.textContent = n; e.classList.toggle("bad", !!bad);
  }
  function row(cls, main, sub) {
    const r = BX.el("div", "hrow" + (cls ? " " + cls : ""));
    r.innerHTML = `<span class="hr-main">${esc(main)}</span><span class="hr-sub">${esc(sub)}</span>`;
    return r;
  }
  function muted(body, msg) { body.innerHTML = `<div class="hrow muted">${esc(msg)}</div>`; }

  function mount() {
    processes(); persistence(); dns(); events();
  }

  /* ---- running processes (census + behaviour flags) ---- */
  function processes() {
    const body = BX.$("#proc-list"); if (!body) return;
    bus.on("processes", (list) => {
      list = list || [];
      body.innerHTML = "";
      let bad = 0;
      list.forEach((p) => {
        if (p.suspicious) bad++;
        const r = row(p.suspicious ? "bad" : "", p.name, p.memMb + " MB · pid " + p.pid);
        r.addEventListener("click", () => BX.Inspector.show("PROCESS · " + p.name, [
          { label: "PID", value: p.pid },
          { label: "Memory", value: p.memMb + " MB" },
          { label: "User", value: p.user },
          { label: "Image path", value: p.path },
          { label: "Parent", value: p.parent + (p.parentPid ? " (pid " + p.parentPid + ")" : "") },
          { label: "Assessment", value: p.suspicious ? "SUSPICIOUS" : "Normal", cls: p.suspicious ? "bad" : "ok" },
          { label: "Reason", value: p.reason, cls: "bad" }
        ], p.pid > 4 ? [{ label: "⊗ KILL PROCESS", kind: "danger", onClick: () => kill(p.pid) }] : []));
        body.appendChild(r);
      });
      if (!list.length) muted(body, "reading process table…");
      setCount("#proc-count", list.length, bad > 0);
    });
  }

  /* ---- autostart persistence (Run keys + scheduled tasks) ---- */
  function persistence() {
    const body = BX.$("#persist-list"); if (!body) return;
    bus.on("persistence", (list) => {
      list = list || [];
      list.sort((a, b) => (b.isNew ? 1 : 0) - (a.isNew ? 1 : 0));
      body.innerHTML = "";
      let fresh = 0;
      list.slice(0, 80).forEach((p) => {
        if (p.isNew) fresh++;
        const r = row(p.isNew ? "bad" : "", (p.isNew ? "✦ " : "") + shortName(p.name), p.type.toUpperCase() + " · " + snippet(p.command));
        r.addEventListener("click", () => BX.Inspector.show("AUTOSTART · " + shortName(p.name), [
          { label: "Type", value: p.type === "run" ? "Registry Run key" : "Scheduled task" },
          { label: "Name", value: p.name },
          { label: "Command", value: p.command },
          { label: "State", value: p.isNew ? "NEWLY APPEARED since monitoring began" : "Pre-existing", cls: p.isNew ? "bad" : "ok" }
        ]));
        body.appendChild(r);
      });
      if (!list.length) muted(body, "no autostart entries found");
      setCount("#persist-count", list.length, fresh > 0);
    });
  }

  /* ---- resolved DNS cache ---- */
  function dns() {
    const body = BX.$("#dns-list"); if (!body) return;
    bus.on("dns", (list) => {
      list = list || [];
      list.sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0));
      body.innerHTML = "";
      let sus = 0;
      list.slice(0, 80).forEach((d) => {
        if (d.suspicious) sus++;
        const r = row(d.suspicious ? "bad" : "", (d.suspicious ? "⚠ " : "") + d.name, d.suspicious ? "suspicious" : "resolved");
        r.addEventListener("click", () => BX.Inspector.show("DNS · " + d.name, [
          { label: "Domain", value: d.name },
          { label: "Assessment", value: d.suspicious ? "SUSPICIOUS" : "Benign", cls: d.suspicious ? "bad" : "ok" },
          { label: "Reason", value: d.reason || "Resolved from this host's DNS cache.", cls: d.suspicious ? "bad" : "" }
        ]));
        body.appendChild(r);
      });
      if (!list.length) muted(body, "DNS cache empty");
      setCount("#dns-count", list.length, sus > 0);
    });
  }

  /* ---- host security events (Event Log + behaviour) ---- */
  function events() {
    const body = BX.$("#sec-list"); if (!body) return;
    let count = 0;
    muted(body, "monitoring — no security events yet (sign-ins need admin)");
    bus.on("secalert", (a) => {
      if (!a) return;
      count++;
      const ph = body.querySelector(".muted"); if (ph) ph.remove();
      const sev = a.severity || 0;
      if (sev >= 7) bus.emit("alert", { kind: "threat", text: a.title });
      const cls = sev >= 7 ? "bad" : sev >= 4 ? "warn" : "";
      const r = row(cls, a.title, kindLabel(a.kind) + " · sev " + sev + "/10");
      r.addEventListener("click", () => BX.Inspector.show(a.title, rowsFor(a),
        actionsFor(a)));
      body.insertBefore(r, body.firstChild);
      while (body.children.length > 60) body.removeChild(body.lastChild);
      setCount("#sec-count", count, sev >= 7);
    });
  }

  function rowsFor(a) {
    const x = a.extra || {};
    const rows = [
      { label: "Category", value: kindLabel(a.kind) },
      { label: "Severity", value: (a.severity || 0) + "/10", cls: (a.severity || 0) >= 7 ? "bad" : "" },
      { label: "Detail", value: a.detail }
    ];
    if (x.pid) rows.push({ label: "PID", value: x.pid });
    if (x.path) rows.push({ label: "Path", value: x.path });
    if (x.parent) rows.push({ label: "Parent", value: x.parent });
    if (x.id) rows.push({ label: "Event ID", value: x.id });
    if (x.log) rows.push({ label: "Log", value: x.log });
    if (x.kind) rows.push({ label: "Persistence type", value: x.kind });
    if (a.ts) rows.push({ label: "When", value: new Date(a.ts).toLocaleString() });
    return rows;
  }
  function actionsFor(a) {
    const x = a.extra || {};
    if (a.kind === "process" && x.pid && x.pid > 4)
      return [{ label: "⊗ KILL PROCESS", kind: "danger", onClick: () => kill(x.pid) }];
    return [];
  }

  function kindLabel(k) {
    return { event: "EVENT LOG", process: "PROCESS", persistence: "PERSISTENCE", dns: "DNS" }[k] || (k || "").toUpperCase();
  }
  function shortName(n) { const i = n.lastIndexOf("\\"); return i >= 0 ? n.slice(i + 1) : n; }
  function snippet(s) { s = s || ""; return s.length > 46 ? s.slice(0, 46) + "…" : s; }

  function kill(pid) {
    if (BX.Live && BX.Live.connected()) { BX.Live.send({ action: "kill", pid: pid }); bus.emit("alert", { kind: "info", text: "KILL request sent · pid " + pid }); }
    else bus.emit("alert", { kind: "info", text: "Kill requires the live backend" });
  }
})(window.BX);
