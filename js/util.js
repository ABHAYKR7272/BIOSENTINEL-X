/* ===================================================================
   BIOSENTINEL X — util.js
   Global namespace, event bus, math, RNG, noise, color, DOM helpers.
   Everything hangs off the single global `BX`.
   =================================================================== */
(function (global) {
  "use strict";

  const BX = global.BX || (global.BX = {});

  /* ---------------------------------------------------------------- */
  /*  EVENT BUS  — the spine the simulation + UI talk over.            */
  /*  Swapping the sim core for a real WebSocket later = re-emit here. */
  /* ---------------------------------------------------------------- */
  const listeners = new Map();
  BX.bus = {
    on(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
      return () => listeners.get(type).delete(fn);
    },
    off(type, fn) { if (listeners.has(type)) listeners.get(type).delete(fn); },
    emit(type, payload) {
      const set = listeners.get(type);
      if (set) for (const fn of set) { try { fn(payload); } catch (e) { console.error("[bus]", type, e); } }
      const star = listeners.get("*");
      if (star) for (const fn of star) { try { fn(type, payload); } catch (e) {} }
    }
  };

  /* ---------------------------------------------------------------- */
  /*  MATH                                                             */
  /* ---------------------------------------------------------------- */
  const M = BX.math = {
    TAU: Math.PI * 2,
    clamp: (v, a, b) => v < a ? a : v > b ? b : v,
    lerp: (a, b, t) => a + (b - a) * t,
    map: (v, a, b, c, d) => c + (d - c) * ((v - a) / (b - a)),
    smooth: t => t * t * (3 - 2 * t),
    smoother: t => t * t * t * (t * (t * 6 - 15) + 10),
    mix: (a, b, t) => a + (b - a) * t,
    dist: (x1, y1, x2, y2) => Math.hypot(x2 - x1, y2 - y1),
    deg: r => r * 180 / Math.PI,
    rad: d => d * Math.PI / 180,
    /** critically-damped spring step toward target */
    spring(cur, target, vel, stiffness, damping, dt) {
      const f = -stiffness * (cur - target);
      const d = -damping * vel;
      const a = f + d;
      vel += a * dt;
      cur += vel * dt;
      return [cur, vel];
    }
  };

  BX.ease = {
    inOut: t => t < .5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2,
    out: t => 1 - Math.pow(1 - t, 3),
    in: t => t * t * t,
    elastic: t => t === 0 ? 0 : t === 1 ? 1 :
      Math.pow(2, -10 * t) * Math.sin((t * 10 - .75) * (M.TAU / 3)) + 1,
    back: t => 1 + 2.7 * Math.pow(t - 1, 3) + 1.7 * Math.pow(t - 1, 2)
  };

  /* ---------------------------------------------------------------- */
  /*  RNG  — Mulberry32, seedable & deterministic for reproducible sims */
  /* ---------------------------------------------------------------- */
  function mulberry32(seed) {
    let a = seed >>> 0;
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  BX.RNG = function (seed) {
    const r = mulberry32(seed == null ? (Date.now() & 0xffffffff) : seed);
    return {
      next: r,
      range: (a, b) => a + (b - a) * r(),
      int: (a, b) => Math.floor(a + (b - a + 1) * r()),
      chance: p => r() < p,
      pick: arr => arr[Math.floor(r() * arr.length)],
      sign: () => r() < .5 ? -1 : 1,
      /** gaussian via Box-Muller */
      gauss: (mean = 0, sd = 1) => {
        let u = 0, v = 0;
        while (u === 0) u = r(); while (v === 0) v = r();
        return mean + sd * Math.sqrt(-2 * Math.log(u)) * Math.cos(M.TAU * v);
      },
      shuffle: arr => { for (let i = arr.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; }
    };
  };
  BX.rng = BX.RNG(); // shared non-deterministic instance

  /* ---------------------------------------------------------------- */
  /*  VALUE NOISE  — cheap organic motion (1D + 2D)                    */
  /* ---------------------------------------------------------------- */
  BX.makeNoise = function (seed = 1337) {
    const r = mulberry32(seed);
    const perm = new Uint8Array(512);
    const p = new Uint8Array(256);
    for (let i = 0; i < 256; i++) p[i] = i;
    for (let i = 255; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [p[i], p[j]] = [p[j], p[i]]; }
    for (let i = 0; i < 512; i++) perm[i] = p[i & 255];
    const fade = M.smoother;
    const grad = (h, x) => (h & 1 ? -x : x) * (1 + (h >> 1 & 3) * .25);
    return {
      n1(x) {
        const xi = Math.floor(x) & 255, xf = x - Math.floor(x);
        const u = fade(xf);
        return M.lerp(grad(perm[xi], xf), grad(perm[xi + 1], xf - 1), u);
      },
      n2(x, y) {
        const xi = Math.floor(x) & 255, yi = Math.floor(y) & 255;
        const xf = x - Math.floor(x), yf = y - Math.floor(y);
        const u = fade(xf), v = fade(yf);
        const aa = perm[perm[xi] + yi], ab = perm[perm[xi] + yi + 1];
        const ba = perm[perm[xi + 1] + yi], bb = perm[perm[xi + 1] + yi + 1];
        const x1 = M.lerp(grad(aa, xf), grad(ba, xf - 1), u);
        const x2 = M.lerp(grad(ab, xf), grad(bb, xf - 1), u);
        return M.lerp(x1, x2, v);
      }
    };
  };

  /* ---------------------------------------------------------------- */
  /*  COLOR                                                            */
  /* ---------------------------------------------------------------- */
  const C = BX.color = {
    bio: [0, 255, 159], quantum: [0, 229, 255], plasma: [177, 75, 255],
    amber: [255, 176, 32], threat: [255, 43, 94], white: [240, 248, 255],
    rgba: (c, a = 1) => `rgba(${c[0]|0},${c[1]|0},${c[2]|0},${a})`,
    lerp: (a, b, t) => [M.lerp(a[0], b[0], t), M.lerp(a[1], b[1], t), M.lerp(a[2], b[2], t)],
    /** map 0..1 severity to a palette stop (bio→quantum→amber→threat) */
    sev(t) {
      t = M.clamp(t, 0, 1);
      if (t < .33) return C.lerp(C.bio, C.quantum, t / .33);
      if (t < .66) return C.lerp(C.quantum, C.amber, (t - .33) / .33);
      return C.lerp(C.amber, C.threat, (t - .66) / .34);
    },
    hsl: (h, s, l, a = 1) => `hsla(${h},${s}%,${l}%,${a})`
  };

  /* ---------------------------------------------------------------- */
  /*  DOM                                                              */
  /* ---------------------------------------------------------------- */
  BX.$  = sel => document.querySelector(sel);
  BX.$$ = sel => Array.from(document.querySelectorAll(sel));
  BX.el = (tag, cls, html) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  };

  /* ---------------------------------------------------------------- */
  /*  HiDPI canvas — returns ctx, keeps backing store crisp on resize  */
  /* ---------------------------------------------------------------- */
  BX.fitCanvas = function (canvas, onResize) {
    const ctx = canvas.getContext("2d");
    function resize() {
      const r = canvas.getBoundingClientRect();
      // 1.5 is visually indistinguishable from 2 at these panel sizes but
      // renders ~44% fewer pixels — a large, permanent GPU/CPU saving.
      const dpr = Math.min(global.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.round(r.width * dpr));
      canvas.height = Math.max(1, Math.round(r.height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (onResize) onResize(r.width, r.height);
    }
    resize();
    let raf; const ro = new ResizeObserver(() => { cancelAnimationFrame(raf); raf = requestAnimationFrame(resize); });
    ro.observe(canvas);
    return { ctx, resize, w: () => canvas.getBoundingClientRect().width, h: () => canvas.getBoundingClientRect().height };
  };

  /* ---------------------------------------------------------------- */
  /*  FORMAT                                                           */
  /* ---------------------------------------------------------------- */
  BX.fmt = {
    pad: (n, w = 2) => String(n).padStart(w, "0"),
    time(d = new Date()) { return `${BX.fmt.pad(d.getHours())}:${BX.fmt.pad(d.getMinutes())}:${BX.fmt.pad(d.getSeconds())}`; },
    clock(secs) { const h = (secs / 3600) | 0, m = ((secs % 3600) / 60) | 0, s = secs % 60; return `${BX.fmt.pad(h)}:${BX.fmt.pad(m)}:${BX.fmt.pad(s)}`; },
    n(x) { return x >= 1e6 ? (x / 1e6).toFixed(1) + "M" : x >= 1e3 ? (x / 1e3).toFixed(1) + "k" : String(x | 0); },
    bytes(b) { const u = ["b", "Kb", "Mb", "Gb"]; let i = 0; while (b >= 1024 && i < 3) { b /= 1024; i++; } return b.toFixed(b < 10 && i ? 1 : 0) + " " + u[i] + "/s"; }
  };

  let idc = 0;
  BX.uid = (p = "id") => `${p}-${(idc++).toString(36)}-${(Math.random() * 1e6 | 0).toString(36)}`;

  /* ---------------------------------------------------------------- */
  /*  RAF TICKER  — single shared loop; modules subscribe a frame fn.  */
  /* ---------------------------------------------------------------- */
  const frameFns = new Set();
  let last = performance.now(), running = false;
  // ---- adaptive quality governor ----
  // Every animation is time-based (driven by dt), so skipping a frame and
  // handing the next one a combined dt is invisible except for render rate.
  // When the machine sustains slow frames (>24ms) we render every other RAF
  // (≈30fps) so the CPU/GPU cools down instead of thrashing; the moment
  // frames are fast again we return to full rate. Zero lag, zero heat.
  let slowScore = 0, skipToggle = false, carryDt = 0;
  BX.perf = { degraded: false };
  function loop(now) {
    if (running) requestAnimationFrame(loop);
    const raw = (now - last) / 1000; last = now;
    if (raw > 0.024) slowScore = Math.min(slowScore + 1, 240);
    else slowScore = Math.max(slowScore - 2, 0);
    BX.perf.degraded = slowScore > 90;
    if (BX.perf.degraded) {
      skipToggle = !skipToggle;
      if (skipToggle) { carryDt += raw; return; }
    }
    const dt = Math.min(0.05, raw + carryDt); carryDt = 0;
    for (const fn of frameFns) { try { fn(dt, now / 1000); } catch (e) { console.error("[frame]", e); } }
  }
  function startLoop() {
    if (!running && frameFns.size && !document.hidden) { running = true; last = performance.now(); requestAnimationFrame(loop); }
  }
  BX.onFrame = fn => { frameFns.add(fn); startLoop(); return () => frameFns.delete(fn); };
  // Pause every canvas/animation loop while the tab is hidden — no wasted CPU/GPU/battery,
  // and the clamped dt means there is zero "catch-up" lurch when you return.
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) running = false;     // loop's `if (running)` stops re-scheduling
    else startLoop();
  });

  console.log("%c BIOSENTINEL X %c util online ", "background:#00ff9f;color:#03050a;font-weight:700", "color:#00e5ff");
})(window);
