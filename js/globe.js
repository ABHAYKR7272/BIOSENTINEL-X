/* ===================================================================
   BIOSENTINEL X — globe.js
   A holographic Earth rendered with a hand-rolled 3D→2D projection on
   a 2D canvas (no WebGL, no textures, no CDN). Fibonacci dot-sphere
   with procedural "continents", great-circle attack arcs with comet
   heads, defended hive-node shields, and an impact shockwave on hit.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus } = BX;
  const TAU = M.TAU;

  BX.Globe = { mount };

  function mount() {
    const canvas = BX.$("#globe-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas);
    const ctx = fit.ctx;
    const noise = BX.makeNoise(7);

    let W = fit.w(), H = fit.h();
    fit.resize();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    // ---- build dot-sphere via Fibonacci lattice ----
    const N = 1300, dots = [];
    const golden = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < N; i++) {
      const y = 1 - (i / (N - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const th = golden * i;
      const x = Math.cos(th) * r, z = Math.sin(th) * r;
      // procedural landmass: noise threshold over the sphere
      const land = noise.n2(x * 1.6 + 4, z * 1.6 + (y * 1.2)) + noise.n2(x * 3 + y, z * 3) * 0.4;
      dots.push({ x, y, z, land: land > 0.12 });
    }

    // ---- markers: this host + the REAL remote regions it connects to ----
    const markers = [{ ...BX.Engine.HOME, home: true }];
    const seenCodes = new Set();

    const arcs = [];          // active connection / threat arcs
    const shocks = [];        // impact shockwaves at home
    let rot = 0, tilt = -0.42;

    bus.on("globe:arc", a => {
      if (arcs.length > 60) arcs.shift();
      arcs.push({
        from: latLng(a.from.lat, a.from.lng),
        to: latLng(a.to.lat, a.to.lng),
        sev: a.severity, action: a.action, t: 0,
        speed: 0.5 + a.severity * 0.7,
        color: a.action === "honeypot" ? C.amber : a.action === "monitor" ? C.quantum : C.threat,
        done: false, label: a.label
      });
    });

    function latLng(lat, lng) {
      const phi = M.rad(90 - lat), theta = M.rad(lng + 90);
      return { x: Math.sin(phi) * Math.cos(theta), y: Math.cos(phi), z: Math.sin(phi) * Math.sin(theta) };
    }
    function rotateY(p, a) { const c = Math.cos(a), s = Math.sin(a); return { x: p.x * c - p.z * s, y: p.y, z: p.x * s + p.z * c }; }
    function rotateX(p, a) { const c = Math.cos(a), s = Math.sin(a); return { x: p.x, y: p.y * c - p.z * s, z: p.y * s + p.z * c }; }
    function project(p) {
      let q = rotateY(p, rot); q = rotateX(q, tilt);
      const R = Math.min(W, H) * 0.40;
      const persp = 1 / (2.4 - q.z);                  // mild perspective
      return { sx: W / 2 + q.x * R * persp * 2.4, sy: H / 2 + q.y * R * persp * 2.4, z: q.z, scale: persp * 2.4 };
    }
    // slerp on unit sphere
    function slerp(a, b, t) {
      let dot = M.clamp(a.x * b.x + a.y * b.y + a.z * b.z, -1, 1);
      const om = Math.acos(dot), so = Math.sin(om) || 1e-6;
      const k0 = Math.sin((1 - t) * om) / so, k1 = Math.sin(t * om) / so;
      return { x: a.x * k0 + b.x * k1, y: a.y * k0 + b.y * k1, z: a.z * k0 + b.z * k1 };
    }

    BX.onFrame((dt) => {
      if (W < 4 || H < 4) return;
      rot += dt * 0.12;
      ctx.clearRect(0, 0, W, H);

      // ---- atmosphere glow ----
      const R = Math.min(W, H) * 0.40;
      const cx = W / 2, cy = H / 2;
      const atm = ctx.createRadialGradient(cx, cy, R * 0.7, cx, cy, R * 1.5);
      atm.addColorStop(0, "rgba(0,229,255,0.10)");
      atm.addColorStop(0.5, "rgba(0,120,180,0.06)");
      atm.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = atm; ctx.beginPath(); ctx.arc(cx, cy, R * 1.5, 0, TAU); ctx.fill();

      // ---- dots ----
      for (const d of dots) {
        const p = project(d);
        const front = p.z > -0.1;
        const a = front ? M.map(p.z, -0.1, 1, 0.12, 0.9) : 0.06;
        const col = d.land ? C.bio : C.quantum;
        ctx.fillStyle = C.rgba(col, a * (d.land ? 1 : 0.5));
        const s = (d.land ? 1.5 : 1.0) * p.scale;
        ctx.fillRect(p.sx - s / 2, p.sy - s / 2, s, s);
      }

      // ---- markers + shields ----
      for (const m of markers) {
        const v = latLng(m.lat, m.lng), p = project(v);
        if (p.z < -0.05) continue;
        const col = m.home ? C.bio : C.quantum;
        // pulsing shield ring
        const pulse = 0.5 + 0.5 * Math.sin(performance.now() / 600 + m.lat);
        ctx.strokeStyle = C.rgba(col, 0.3 + pulse * 0.4);
        ctx.lineWidth = m.home ? 2 : 1;
        ctx.beginPath(); ctx.arc(p.sx, p.sy, (m.home ? 9 : 5) + pulse * 4, 0, TAU); ctx.stroke();
        ctx.fillStyle = C.rgba(col, 0.9);
        ctx.beginPath(); ctx.arc(p.sx, p.sy, m.home ? 3 : 2, 0, TAU); ctx.fill();
        if (m.home) {
          ctx.fillStyle = C.rgba(C.bio, 0.9);
          ctx.font = "9px ui-monospace, monospace";
          ctx.fillText("◆ BIOSENTINEL CORE", p.sx + 12, p.sy + 3);
        } else {
          ctx.fillStyle = C.rgba(C.quantum, 0.75);
          ctx.font = "7px ui-monospace, monospace";
          ctx.fillText(m.code || "", p.sx + 6, p.sy + 2);
        }
      }

      // ---- attack arcs ----
      const home = latLng(BX.Engine.HOME.lat, BX.Engine.HOME.lng);
      for (let i = arcs.length - 1; i >= 0; i--) {
        const arc = arcs[i];
        arc.t += dt * arc.speed;
        const segs = 48, lift = 0.35 + arc.sev * 0.35;
        ctx.lineWidth = 1.2 + arc.sev * 1.5;
        // draw trailing portion of the arc up to head
        const head = M.clamp(arc.t, 0, 1);
        let prev = null;
        for (let s = 0; s <= segs; s++) {
          const tt = s / segs;
          if (tt > head) break;
          const sp = slerp(arc.from, arc.to, tt);
          const h = 1 + Math.sin(tt * Math.PI) * lift;
          const p = project({ x: sp.x * h, y: sp.y * h, z: sp.z * h });
          if (prev) {
            const aa = (p.z > -0.2 ? 1 : 0.2) * (0.2 + 0.8 * tt);
            ctx.strokeStyle = C.rgba(arc.color, aa);
            ctx.beginPath(); ctx.moveTo(prev.sx, prev.sy); ctx.lineTo(p.sx, p.sy); ctx.stroke();
          }
          prev = p;
        }
        // comet head (halo = translucent outer disc — shadowBlur is ~10x costlier)
        if (prev && head < 1) {
          const hr = 2.5 + arc.sev * 2;
          ctx.fillStyle = C.rgba(arc.color, 0.25);
          ctx.beginPath(); ctx.arc(prev.sx, prev.sy, hr * 2.6, 0, TAU); ctx.fill();
          ctx.fillStyle = C.rgba(arc.color, 1);
          ctx.beginPath(); ctx.arc(prev.sx, prev.sy, hr, 0, TAU); ctx.fill();
        }
        // impact
        if (arc.t >= 1 && !arc.done) {
          arc.done = true;
          const hp = project(home);
          shocks.push({ x: hp.sx, y: hp.sy, r: 0, max: 26 + arc.sev * 30, color: arc.color });
        }
        if (arc.t > 1.4) arcs.splice(i, 1);
      }

      // ---- shockwaves ----
      for (let i = shocks.length - 1; i >= 0; i--) {
        const sh = shocks[i]; sh.r += dt * 70;
        const a = 1 - sh.r / sh.max;
        if (a <= 0) { shocks.splice(i, 1); continue; }
        ctx.strokeStyle = C.rgba(sh.color, a);
        ctx.lineWidth = 2 * a; ctx.beginPath(); ctx.arc(sh.x, sh.y, sh.r, 0, TAU); ctx.stroke();
      }

      // ---- rim light (holographic equator silhouette) ----
      ctx.strokeStyle = "rgba(0,229,255,0.22)"; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.stroke();
    });

    // live counters + real region discovery
    bus.on("globe:arc", a => {
      const live = BX.$("#globe-attacks"); if (live) live.textContent = `${arcs.length} ACTIVE`;
      const fc = a && a.from && a.from.code;
      if (fc && fc !== "LAN" && fc !== BX.Engine.HOME.code && !seenCodes.has(fc)) {
        seenCodes.add(fc);
        markers.push({ lat: a.from.lat, lng: a.from.lng, code: fc, city: a.from.city });
        const ne = BX.$("#globe-nodes"); if (ne) ne.textContent = `${seenCodes.size} REGIONS`;
      }
    });
    const nodesEl = BX.$("#globe-nodes"); if (nodesEl) nodesEl.textContent = `0 REGIONS`;
    const ro = BX.$("#globe-readout");
    function setReadout(h) {
      if (!ro) return;
      const city = (h.city || "").toUpperCase();
      const country = h.country || "";
      ro.innerHTML =
        `<span>CORE <b>${city}${country ? ", " + country : ""}</b></span>` +
        (h.ip ? `<span>PUBLIC IP <b>${h.ip}</b></span>` : "") +
        (h.isp ? `<span>NETWORK <b>${h.isp}</b></span>` : "") +
        `<span>PROJECTION <b>ORTHO-HOLO</b></span>`;
    }
    setReadout(BX.Engine.HOME);
    // the backend resolves this host's REAL public-IP location and emits "home";
    // move the core marker there and show the true city / IP / ISP.
    bus.on("home", (h) => {
      if (!h) return;
      Object.assign(markers[0], { lat: h.lat, lng: h.lng, city: h.city, country: h.country, code: h.code });
      setReadout(h);
    });
  }
})(window.BX);
