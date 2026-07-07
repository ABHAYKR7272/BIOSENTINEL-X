/* ===================================================================
   BIOSENTINEL X — hive.js   →   GLOBAL ENDPOINT MAP
   Honest rebuild of the old "hive mind". This host sits at the centre;
   every distinct region it actually talks to becomes a node on the ring.
   Each observed connection pulses out to its region and the node grows
   with the real number of endpoints seen there. REACH = how many
   distinct regions this machine has reached. All real, all live —
   no fictional "allied nodes", no invented epidemic R₀.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus } = BX;
  const TAU = M.TAU;

  BX.Hive = { mount };

  function mount() {
    const canvas = BX.$("#hive-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    let homeCode = (BX.Engine && BX.Engine.HOME && BX.Engine.HOME.code) || "HOST";
    const home = { home: true, code: homeCode, flash: 1, count: 0 };
    bus.on("home", (h) => { if (h && h.code) { homeCode = h.code; home.code = h.code; } });
    const nodes = [home];
    const byCode = new Map();
    const pulses = [];
    let ringRot = 0, reach = 0, total = 0;

    function ensureNode(code, country) {
      if (!code || code === homeCode || code === "LAN") return home; // local stays at centre
      let n = byCode.get(code);
      if (!n) {
        n = { code, country: country || code, a: 0, flash: 0, count: 0 };
        byCode.set(code, n); nodes.push(n); relayout();
      }
      return n;
    }
    function relayout() {
      const ring = Math.max(1, nodes.length - 1); let i = 0;
      for (const n of nodes) { if (n.home) continue; n.a = (i / ring) * TAU; i++; }
    }

    bus.on("hive:share", (d) => {
      if (!d) return;
      const n = ensureNode(d.code, d.country);
      n.count++; total++;
      if (typeof d.reach === "number" && d.reach) reach = d.reach;
      const el = BX.$("#hive-r0"); if (el) el.textContent = "REACH " + (reach || byCode.size);
      home.flash = 1;
      if (!n.home) pulses.push({ to: n, t: 0, col: (d.severity > 0.5) ? C.threat : C.bio });
      if (pulses.length > 120) pulses.splice(0, 60);
    });

    function nodePos(n, rad) {
      if (n.home) return { x: W / 2, y: H / 2 };
      return { x: W / 2 + Math.cos(n.a + ringRot) * rad, y: H / 2 + Math.sin(n.a + ringRot) * rad };
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);
      ringRot += dt * 0.04;
      const rad = Math.min(W, H) * 0.36;
      const hp = nodePos(home, rad);

      // links: home → every region
      for (const n of nodes) {
        if (n.home) continue; const p = nodePos(n, rad);
        ctx.strokeStyle = C.rgba(C.bio, 0.06); ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(hp.x, hp.y); ctx.lineTo(p.x, p.y); ctx.stroke();
      }

      // travelling connection pulses
      for (let i = pulses.length - 1; i >= 0; i--) {
        const p = pulses[i]; p.t += dt * 1.5;
        const tp = nodePos(p.to, rad);
        const t = M.clamp(p.t, 0, 1);
        const x = M.lerp(hp.x, tp.x, t), y = M.lerp(hp.y, tp.y, t);
        ctx.strokeStyle = C.rgba(p.col, 0.5 * (1 - t)); ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.moveTo(hp.x, hp.y); ctx.lineTo(x, y); ctx.stroke();
        ctx.fillStyle = C.rgba(p.col, 0.3);
        ctx.beginPath(); ctx.arc(x, y, 5, 0, TAU); ctx.fill();
        ctx.fillStyle = C.rgba(p.col, 1);
        ctx.beginPath(); ctx.arc(x, y, 2, 0, TAU); ctx.fill();
        if (t >= 1) { p.to.flash = 1; pulses.splice(i, 1); }
      }

      // region nodes (size ∝ real endpoint count)
      for (const n of nodes) {
        const p = nodePos(n, rad); n.flash *= (1 - dt * 1.4);
        const col = n.home ? C.bio : C.lerp(C.quantum, C.bio, n.flash);
        const baseR = n.home ? 7 : 3.5 + Math.min(3.5, Math.log2(1 + n.count));
        ctx.fillStyle = C.rgba(col, 0.12 + n.flash * 0.3);
        ctx.beginPath(); ctx.arc(p.x, p.y, baseR + 6 + n.flash * 8, 0, TAU); ctx.fill();
        ctx.fillStyle = C.rgba(col, 0.95);
        ctx.beginPath(); ctx.arc(p.x, p.y, baseR + n.flash * 2, 0, TAU); ctx.fill();
        if (n.home) {
          ctx.strokeStyle = C.rgba(C.bio, 0.5 + 0.3 * Math.sin(now * 2));
          ctx.lineWidth = 1.4; ctx.beginPath(); ctx.arc(p.x, p.y, 13, 0, TAU); ctx.stroke();
        }
        ctx.fillStyle = C.rgba(C.white, n.home ? 0.9 : 0.45 + n.flash * 0.5);
        ctx.font = (n.home ? "8px" : "7px") + " ui-monospace,monospace"; ctx.textAlign = "center";
        ctx.fillText(n.code, p.x, p.y - baseR - 5);
      }
      ctx.textAlign = "left";

      // legend
      ctx.fillStyle = "rgba(138,155,180,0.5)"; ctx.font = "8px ui-monospace,monospace";
      ctx.fillText(`${byCode.size} regions · ${total} endpoints`, 6, H - 6);
      if (nodes.length === 1) {
        ctx.fillStyle = C.rgba(C.bio, 0.4); ctx.font = "10px ui-monospace,monospace";
        ctx.textAlign = "center"; ctx.fillText("◌ mapping endpoints…", W / 2, H / 2 + 26); ctx.textAlign = "left";
      }
    });
  }
})(window.BX);
