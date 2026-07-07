/* ===================================================================
   BIOSENTINEL X — evolution.js
   The Evolution Phylogeny. Every attack family radiates from a central
   GENESIS as an organic dendrite; each detected mutation / strain grows
   a new branch in real time. You watch threats literally evolve — the
   tree of attacks, alive and spreading like coral.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus, rng } = BX;
  const TAU = M.TAU;

  BX.Evolution = { mount };

  // stable angle + palette per family
  const FAM_ORDER = ["port_scan", "brute_force", "ddos", "sql_injection", "cmd_injection", "xmas_scan", "zero_day", "apt"];
  const COL = { bio: C.bio, quantum: C.quantum, amber: C.amber, threat: C.threat, plasma: C.plasma };

  function mount() {
    const canvas = BX.$("#evo-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    const families = new Map();   // key -> {angle, color, nodes:[]}
    let totalNodes = 0, rot = 0, lastStrain = "—";

    function famAngle(key) {
      let i = FAM_ORDER.indexOf(key); if (i < 0) i = families.size;
      return (i / FAM_ORDER.length) * TAU - Math.PI / 2;
    }
    function ensureFamily(key, colName, label) {
      if (families.has(key)) return families.get(key);
      const fam = {
        key, label, angle: famAngle(key), color: COL[colName] || C.plasma,
        nodes: [{ angle: famAngle(key), rf: 0.13, grow: 0, parent: null, label, pulse: 1, depth: 1 }]
      };
      families.set(key, fam); totalNodes++;
      return fam;
    }
    function addChild(fam, label, sim) {
      // branch from a recent node in this family
      const pool = fam.nodes.slice(-4);
      const parent = pool[rng.int(0, pool.length - 1)] || fam.nodes[0];
      const spread = 0.34;
      const node = {
        angle: parent.angle + rng.range(-spread, spread),
        rf: Math.min(0.46, parent.rf + 0.065),
        grow: 0, parent, pulse: 1, depth: parent.depth + 1, label, sim
      };
      fam.nodes.push(node); totalNodes++;
      // prune
      if (fam.nodes.length > 16) fam.nodes.splice(1, 1);
      if (totalNodes > 90) { const f = [...families.values()].sort((a, b) => b.nodes.length - a.nodes.length)[0]; if (f && f.nodes.length > 2) { f.nodes.splice(1, 1); totalNodes--; } }
      updateHUD();
    }

    bus.on("threat", t => {
      const fam = ensureFamily(t.profile, t.color, t.label);
      if (!t.known && (t.mutation === "minor" || t.mutation === "major" || t.mutation === "strain" || (t.mutation === "novel" && rng.chance(0.5)))) {
        addChild(fam, t.label, t.confidence);
        if (t.mutation === "strain") lastStrain = t.label;
      } else {
        // pulse an existing node
        const n = rng.pick(fam.nodes); n.pulse = 1;
      }
    });
    bus.on("mutation", m => {
      // find family by child label
      for (const fam of families.values()) {
        if (fam.label === m.child || fam.label === m.parent) { addChild(fam, m.child, m.sim); lastStrain = m.child; break; }
      }
    });

    function updateHUD() {
      const c = BX.$("#evo-count"); if (c) c.textContent = totalNodes + " STRAINS";
      const h = BX.$("#evo-hud"); if (h) h.innerHTML = `<div>FAMILIES <b>${families.size}</b></div><div>LATEST <b>${lastStrain}</b></div>`;
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);
      rot += dt * 0.04;
      const cx = W / 2, cy = H / 2, R = Math.min(W, H);
      const breath = 1 + Math.sin(now * 0.6) * 0.02;

      const pos = n => ({ x: cx + Math.cos(n.angle + rot) * n.rf * R * breath, y: cy + Math.sin(n.angle + rot) * n.rf * R * breath });

      for (const fam of families.values()) {
        for (const n of fam.nodes) {
          n.grow = Math.min(1, n.grow + dt * 1.6);
          n.pulse *= (1 - dt * 1.3);
          const p = pos(n);
          // edge from parent (drawn as it grows)
          if (n.parent) {
            const pp = pos(n.parent);
            const ex = M.lerp(pp.x, p.x, n.grow), ey = M.lerp(pp.y, p.y, n.grow);
            ctx.strokeStyle = C.rgba(fam.color, 0.18 + n.pulse * 0.5);
            ctx.lineWidth = 1 + (1 - n.rf / 0.46) * 1.2;
            ctx.beginPath(); ctx.moveTo(pp.x, pp.y); ctx.lineTo(ex, ey); ctx.stroke();
          } else {
            // root tether to genesis
            ctx.strokeStyle = C.rgba(fam.color, 0.2);
            ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(M.lerp(cx, p.x, n.grow), M.lerp(cy, p.y, n.grow)); ctx.stroke();
          }
          if (n.grow > 0.5) {
            const r = (n.parent ? 2.2 : 3) + n.pulse * 3;
            if (n.pulse > 0.05) {
              ctx.fillStyle = C.rgba(fam.color, n.pulse * 0.3);
              ctx.beginPath(); ctx.arc(p.x, p.y, r * 2.4, 0, TAU); ctx.fill();
            }
            ctx.fillStyle = C.rgba(C.lerp(fam.color, C.white, n.pulse * 0.6), 0.55 + n.grow * 0.4);
            ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, TAU); ctx.fill();
          }
        }
        // family label at outermost root
        const root = fam.nodes[0]; const rp = pos(root);
        ctx.fillStyle = C.rgba(fam.color, 0.6); ctx.font = "7px ui-monospace,monospace";
        ctx.textAlign = "center"; ctx.fillText(fam.label.split(" ")[0].toUpperCase(), rp.x, rp.y - 7);
        ctx.textAlign = "left";
      }

      // GENESIS core
      const gp = 0.5 + 0.5 * Math.sin(now * 1.5);
      ctx.fillStyle = C.rgba(C.plasma, 0.25 + gp * 0.15);
      ctx.beginPath(); ctx.arc(cx, cy, 9 + gp * 3, 0, TAU); ctx.fill();
      ctx.fillStyle = C.rgba(C.white, 0.5 + gp * 0.4);
      ctx.beginPath(); ctx.arc(cx, cy, 3 + gp * 1.5, 0, TAU); ctx.fill();
      if (totalNodes <= 1) { ctx.fillStyle = C.rgba(C.plasma, 0.5); ctx.font = "8px ui-monospace,monospace"; ctx.textAlign = "center"; ctx.fillText("GENESIS", cx, cy + 18); ctx.textAlign = "left"; }
    });

    updateHUD();
  }
})(window.BX);
