/* ===================================================================
   BIOSENTINEL X — neural.js
   The Consciousness Monitor. A drifting neural web; every genuine
   "thought" emitted by the engine ignites an epicenter and a wave of
   activation ripples outward along synapses — you literally watch the
   system think before the words surface in the monologue below.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus, rng } = BX;
  const TAU = M.TAU;

  BX.Neural = { mount };

  function mount() {
    const canvas = BX.$("#neural-canvas");
    const stream = BX.$("#thoughtstream");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); place(); }).observe(canvas);

    const NN = 46;
    const neurons = [];
    for (let i = 0; i < NN; i++) {
      neurons.push({
        bx: rng.range(0.08, 0.92), by: rng.range(0.05, 0.95),
        x: 0, y: 0, ph: rng.range(0, TAU), amp: rng.range(0.004, 0.014),
        fire: 0, base: rng.range(0.1, 0.3)
      });
    }
    const edges = [];
    function place() {
      for (const n of neurons) { n.x = n.bx * W; n.y = n.by * H; }
    }
    place();
    // connect near neighbours
    for (let i = 0; i < NN; i++) for (let j = i + 1; j < NN; j++) {
      const d = M.dist(neurons[i].bx, neurons[i].by, neurons[j].bx, neurons[j].by);
      if (d < 0.26) edges.push([i, j, d]);
    }

    const waves = [];   // {cx, cy, r, max, hot}
    let lastThought = 0;

    bus.on("thought", (t) => {
      const src = rng.int(0, NN - 1);
      waves.push({ cx: neurons[src].bx, cy: neurons[src].by, r: 0, max: 1.3, hot: 1 });
      if (waves.length > 6) waves.shift();
      addThoughtLine(t);
      lastThought = performance.now();
    });

    bus.on("vitals", v => {
      const lvlEl = BX.$("#conscious-level");
      if (lvlEl) lvlEl.textContent = "LV." + v.level;
    });

    function addThoughtLine(t) {
      if (!stream) return;
      const line = BX.el("div", "thought",
        `<span class="ts">${BX.fmt.time()}›</span><b>I</b> ${t}`);
      stream.appendChild(line);
      while (stream.children.length > 7) stream.removeChild(stream.firstChild);
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);

      // drift
      for (const n of neurons) {
        n.ph += dt * 0.6;
        n.x = (n.bx + Math.cos(n.ph) * n.amp) * W;
        n.y = (n.by + Math.sin(n.ph * 1.3) * n.amp) * H;
        n.fire *= (1 - dt * 1.6);
      }

      // grow waves & ignite neurons crossing the wavefront
      for (let i = waves.length - 1; i >= 0; i--) {
        const wv = waves[i]; wv.r += dt * 1.2; wv.hot *= (1 - dt * 0.8);
        for (const n of neurons) {
          const d = M.dist(n.bx, n.by, wv.cx, wv.cy);
          if (Math.abs(d - wv.r) < 0.06) n.fire = Math.min(1, n.fire + wv.hot);
        }
        if (wv.r > wv.max) waves.splice(i, 1);
      }

      // edges
      for (const [a, b] of edges) {
        const na = neurons[a], nb = neurons[b];
        const heat = Math.max(na.fire, nb.fire);
        const al = 0.04 + heat * 0.7;
        ctx.strokeStyle = C.rgba(C.plasma, al);
        ctx.lineWidth = 0.6 + heat * 1.6;
        ctx.beginPath(); ctx.moveTo(na.x, na.y); ctx.lineTo(nb.x, nb.y); ctx.stroke();
        // travelling spark along hot edges
        if (heat > 0.25) {
          const t = (now * 0.8 + a * 0.3) % 1;
          const sx = M.lerp(na.x, nb.x, t), sy = M.lerp(na.y, nb.y, t);
          ctx.fillStyle = C.rgba(C.plasma_2 || C.plasma, heat);
          ctx.beginPath(); ctx.arc(sx, sy, 1.4, 0, TAU); ctx.fill();
        }
      }
      // neurons (glow via halo disc instead of shadowBlur)
      for (const n of neurons) {
        const glow = n.base + n.fire;
        const r = 1.6 + n.fire * 2.4;
        if (n.fire > 0.05) {
          ctx.fillStyle = C.rgba(C.plasma, n.fire * 0.3);
          ctx.beginPath(); ctx.arc(n.x, n.y, r * 2.8, 0, TAU); ctx.fill();
        }
        ctx.fillStyle = C.rgba(C.lerp(C.plasma, C.white, n.fire * 0.6), Math.min(1, glow));
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, TAU); ctx.fill();
      }

      // idle shimmer if it hasn't thought in a while
      if (now * 1000 - lastThought > 3000 && rng.chance(0.01)) {
        const k = rng.int(0, NN - 1); neurons[k].fire = 0.6;
      }
    });
  }
})(window.BX);
