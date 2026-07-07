/* ===================================================================
   BIOSENTINEL X — maze.js
   The Infinite Honeypot Maze ("The Trap That Has No Exit"). A recursive-
   backtracker maze the trapped attacker wanders. Behind it, shrunken
   rotated copies of itself recede to infinity — every time the attacker
   descends a layer the world zooms inward and re-weaves. They never
   reach an edge, because there is no edge.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus, rng } = BX;
  const TAU = M.TAU;

  BX.Maze = { mount };

  function buildMaze(cols, rows, r) {
    const cells = Array.from({ length: cols * rows }, () => ({ N: 1, E: 1, S: 1, W: 1, v: 0 }));
    const idx = (c, r2) => r2 * cols + c;
    const stack = [{ c: 0, r: 0 }];
    cells[0].v = 1;
    while (stack.length) {
      const cur = stack[stack.length - 1];
      const nb = [];
      if (cur.r > 0 && !cells[idx(cur.c, cur.r - 1)].v) nb.push(["N", cur.c, cur.r - 1]);
      if (cur.c < cols - 1 && !cells[idx(cur.c + 1, cur.r)].v) nb.push(["E", cur.c + 1, cur.r]);
      if (cur.r < rows - 1 && !cells[idx(cur.c, cur.r + 1)].v) nb.push(["S", cur.c, cur.r + 1]);
      if (cur.c > 0 && !cells[idx(cur.c - 1, cur.r)].v) nb.push(["W", cur.c - 1, cur.r]);
      if (!nb.length) { stack.pop(); continue; }
      const [dir, nc, nr] = nb[Math.floor(r.next() * nb.length)];
      const opp = { N: "S", E: "W", S: "N", W: "E" }[dir];
      cells[idx(cur.c, cur.r)][dir] = 0; cells[idx(nc, nr)][opp] = 0;
      cells[idx(nc, nr)].v = 1; stack.push({ c: nc, r: nr });
    }
    return { cells, cols, rows };
  }

  function mount() {
    const canvas = BX.$("#maze-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    const COLS = 9, ROWS = 9;
    let maze = buildMaze(COLS, ROWS, BX.RNG(1));
    let pos = { c: 0, r: 0 }, target = { c: 0, r: 0 }, lerpT = 1;
    let trail = [];
    let zoom = 1, zoomTarget = 1, active = false, depth = 0, os = "—", skill = 0, lastAct = "idle";
    let regenFlash = 0;

    function neighbours(c, r) {
      const cell = maze.cells[r * COLS + c]; const out = [];
      if (!cell.N) out.push({ c, r: r - 1 }); if (!cell.E) out.push({ c: c + 1, r });
      if (!cell.S) out.push({ c, r: r + 1 }); if (!cell.W) out.push({ c: c - 1, r });
      return out;
    }
    function wander() {
      const nb = neighbours(pos.c, pos.r);
      if (nb.length) { target = rng.pick(nb); lerpT = 0; }
    }

    bus.on("honeypot:engage", hp => { active = true; os = hp.os; depth = hp.depth; skill = 0; pos = { c: 0, r: 0 }; target = { c: 0, r: 0 }; trail = []; maze = buildMaze(COLS, ROWS, BX.RNG((Date.now() & 1023) + 1)); wander(); });
    bus.on("honeypot:action", a => {
      lastAct = a.act; skill = a.skill;
      if (a.depth > depth) { depth = a.depth; regenFlash = 1; zoomTarget *= 1.18; maze = buildMaze(COLS, ROWS, BX.RNG((a.depth * 97 + 7) & 1023)); pos = { c: 0, r: 0 }; target = { c: 0, r: 0 }; }
      wander();
      updateHUD();
    });
    bus.on("honeypot:eject", () => { active = false; lastAct = "ejected — profile harvested"; updateHUD(); });

    function updateHUD() {
      const el = BX.$("#maze-hud"); const dEl = BX.$("#maze-depth");
      if (dEl) dEl.textContent = "DEPTH " + depth;
      if (!el) return;
      el.innerHTML = active
        ? `<div>INTRUDER <b>TRAPPED</b></div><div>LAYER <b>${depth}</b> · ${os}</div>
           <div>SKILL <b>${"▮".repeat(Math.round(skill * 5)).padEnd(5, "▯")}</b></div>
           <div style="color:var(--text-mute)">$ ${lastAct}</div>`
        : `<div><b>TRAP ARMED</b></div><div style="color:var(--text-mute)">awaiting intruder…</div>`;
    }
    updateHUD();

    function drawMaze(scale, alpha, rotate) {
      const m = Math.min(W, H);
      const size = m * 0.78 * scale;
      const cs = size / COLS;
      ctx.save();
      ctx.translate(W / 2, H / 2);
      ctx.rotate(rotate);
      ctx.translate(-size / 2, -size / 2);
      ctx.strokeStyle = C.rgba(C.amber, alpha);
      ctx.lineWidth = Math.max(0.5, 1.3 * scale);
      ctx.beginPath();
      for (let r = 0; r < ROWS; r++) for (let c = 0; c < COLS; c++) {
        const cell = maze.cells[r * COLS + c]; const x = c * cs, y = r * cs;
        if (cell.N) { ctx.moveTo(x, y); ctx.lineTo(x + cs, y); }
        if (cell.W) { ctx.moveTo(x, y); ctx.lineTo(x, y + cs); }
        if (cell.E && c === COLS - 1) { ctx.moveTo(x + cs, y); ctx.lineTo(x + cs, y + cs); }
        if (cell.S && r === ROWS - 1) { ctx.moveTo(x, y + cs); ctx.lineTo(x + cs, y + cs); }
      }
      ctx.stroke();
      ctx.restore();
      return { cs, size };
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);
      zoom = M.lerp(zoom, zoomTarget, 0.04);
      regenFlash *= (1 - dt * 2);

      // recursive ghost mazes receding to infinity
      const pulse = 1 + Math.sin(now * 0.5) * 0.02;
      drawMaze(zoom * 0.28 * pulse, 0.06, now * 0.05);
      drawMaze(zoom * 0.52 * pulse, 0.12, -now * 0.03);
      const front = drawMaze(zoom * pulse, 0.5 + regenFlash * 0.5, 0);

      // attacker
      if (active) {
        lerpT = Math.min(1, lerpT + dt * 2.2);
        if (lerpT >= 1) { pos = target; if (rng.chance(0.9)) wander(); }
        const m = Math.min(W, H), size = m * 0.78 * zoom * pulse, cs = size / COLS;
        const ox = W / 2 - size / 2, oy = H / 2 - size / 2;
        const cx = ox + (M.lerp(pos.c, target.c, lerpT) + 0.5) * cs;
        const cy = oy + (M.lerp(pos.r, target.r, lerpT) + 0.5) * cs;
        trail.push({ x: cx, y: cy, life: 1 });
        if (trail.length > 30) trail.shift();
        for (let i = 0; i < trail.length; i++) {
          const t = trail[i]; t.life -= dt * 0.5;
          ctx.fillStyle = C.rgba(C.threat, Math.max(0, t.life) * 0.5);
          ctx.beginPath(); ctx.arc(t.x, t.y, 1.4, 0, TAU); ctx.fill();
        }
        ctx.fillStyle = C.rgba(C.threat, 0.3);
        ctx.beginPath(); ctx.arc(cx, cy, 8.5, 0, TAU); ctx.fill();
        ctx.fillStyle = C.rgba(C.threat, 1);
        ctx.beginPath(); ctx.arc(cx, cy, 3.4, 0, TAU); ctx.fill();
        // "no exit" vignette pull
        ctx.strokeStyle = C.rgba(C.threat, 0.1 + 0.1 * Math.sin(now * 3));
        ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, 8 + Math.sin(now * 4) * 3, 0, TAU); ctx.stroke();
      } else {
        ctx.fillStyle = C.rgba(C.amber, 0.4); ctx.font = "10px ui-monospace,monospace";
        ctx.textAlign = "center"; ctx.fillText("◌ TRAP ARMED", W / 2, H / 2); ctx.textAlign = "left";
      }
    });
  }
})(window.BX);
