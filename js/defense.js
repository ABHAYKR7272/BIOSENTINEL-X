/* ===================================================================
   BIOSENTINEL X — defense.js
   Two SOC-grade panels driven by the real backend:
     • DEFENSE POSTURE — a 0-100 security score gauge (Windows Defender,
       firewall, UAC, BitLocker, patch age…) with an explainable breakdown.
     • ATT&CK COVERAGE — the live MITRE ATT&CK techniques observed on this
       host, ranked by hit count with a heat bar.
   Both open the universal Inspector for full detail.
   =================================================================== */
(function (BX) {
  "use strict";
  const { bus, $, el } = BX;
  BX.Defense = { mount };

  function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
  function gradeColor(score) {
    return score >= 85 ? "var(--bio)" : score >= 65 ? "var(--amber)" : "var(--threat)";
  }

  function mount() {
    bus.on("posture", renderPosture);
    bus.on("attck", renderAttck);
    const pb = $("#posture-body");
    if (pb) { pb.style.cursor = "pointer"; pb.addEventListener("click", openPosture); }
  }

  /* ---- DEFENSE POSTURE ---- */
  let lastPosture = null;
  function renderPosture(p) {
    lastPosture = p;
    const body = $("#posture-body"); if (!body || !p) return;
    const score = p.score | 0, grade = p.grade || "--", col = gradeColor(score);
    const items = p.items || [];
    const fails = items.filter(it => it.known && !it.ok);
    const oks = items.filter(it => it.known && it.ok).length;

    body.innerHTML = "";
    const gauge = el("div", "posture-gauge");
    gauge.style.background = `conic-gradient(${col} ${score * 3.6}deg, rgba(255,255,255,.06) ${score * 3.6}deg)`;
    gauge.innerHTML = `<div class="pg-inner"><b style="color:${col}">${score}</b><span>GRADE ${grade}</span></div>`;
    gauge.title = "Security posture score (click for breakdown)";
    body.appendChild(gauge);

    const sum = el("div", "posture-sum");
    sum.innerHTML = `<span class="ps-ok">${oks} strong</span><span class="ps-bad">${fails.length} weak</span>`;
    body.appendChild(sum);

    (fails.length ? fails : items.filter(it => it.known).slice(0, 2)).slice(0, 2).forEach(it => {
      const r = el("div", "hrow" + (it.ok ? "" : " bad"));
      r.innerHTML = `<span class="hr-main">${it.ok ? "✓ " : "✗ "}${esc(it.label)}</span><span class="hr-sub">${esc(it.note)}</span>`;
      body.appendChild(r);
    });

    const tag = $("#posture-grade");
    if (tag) { tag.textContent = score + " · " + grade; tag.style.color = col; }
  }
  function openPosture() {
    if (!lastPosture) return;
    const rows = [{ label: "Overall score", value: (lastPosture.score | 0) + " / 100  (grade " + lastPosture.grade + ")",
      cls: (lastPosture.score | 0) >= 65 ? "ok" : "bad" }];
    (lastPosture.items || []).forEach(it => rows.push({
      label: it.label, value: (!it.known ? "— unknown" : (it.ok ? "OK — " : "WEAK — ") + it.note),
      cls: !it.known ? "" : (it.ok ? "ok" : "bad")
    }));
    if (!lastPosture.defenderPresent) rows.push({ label: "Note", value: "Microsoft Defender not detected (a third-party AV may be active)." });
    BX.Inspector.show("DEFENSE POSTURE · " + (lastPosture.score | 0) + "/100", rows, []);
  }

  /* ---- MITRE ATT&CK COVERAGE ---- */
  let lastAttck = [];
  function renderAttck(list) {
    lastAttck = (list || []).slice().sort((a, b) => (b.count || 0) - (a.count || 0));
    const body = $("#attck-body"); if (!body) return;
    body.innerHTML = "";
    if (!lastAttck.length) {
      body.innerHTML = `<div class="hrow muted">no adversary techniques observed yet</div>`;
      const c = $("#attck-count"); if (c) c.textContent = "0";
      return;
    }
    const max = Math.max(1, ...lastAttck.map(t => t.count || 0));
    lastAttck.forEach(t => {
      const r = el("div", "arow");
      r.innerHTML =
        `<i class="a-heat" style="width:${((t.count || 0) / max * 100).toFixed(0)}%"></i>` +
        `<div class="a-top"><span class="a-id">${esc(t.id)}</span><span class="a-name">${esc(t.name)}</span></div>` +
        `<div class="a-bot"><span class="a-tac">${esc(t.tactic)}</span><span class="a-cnt">${t.count || 0}×</span></div>`;
      r.addEventListener("click", () => BX.Inspector.show("ATT&CK · " + t.id, [
        { label: "Technique", value: t.id + " — " + t.name },
        { label: "Tactic", value: t.tactic },
        { label: "Observations", value: (t.count || 0) + " on this host" },
        { label: "Reference", value: "MITRE ATT&CK " + t.id + " (attack.mitre.org/techniques/" + t.id + ")" }
      ], []));
      body.appendChild(r);
    });
    const c = $("#attck-count"); if (c) c.textContent = String(lastAttck.length);
  }
})(window.BX);
