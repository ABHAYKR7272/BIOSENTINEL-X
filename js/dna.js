/* ===================================================================
   BIOSENTINEL X — dna.js
   The Quantum DNA Stream. Every packet becomes a rotating double-helix
   rising through the panel. While unobserved it exists in QUANTUM
   SUPERPOSITION — three ghosted, interfering copies (safe / malicious /
   mutation). At the "observation line" the wavefunction COLLAPSES:
   the ghosts snap into one strand with a chromatic particle burst.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus, rng } = BX;
  const TAU = M.TAU;

  BX.DNA = { mount };

  function segColor(seg) {
    if (/SQL|CMD|RST|THREAT|BURST|FLOOD|SUS-PORT|CTRL|MULTI-FLAG|CORRELATED|HIGH-FREQ/.test(seg)) return C.threat;
    if (/SCAN|HALF|XMAS|FIN|RAPID|NULL|LARGE|REP|HIGH-PORT|NEW-IP|UNRESOLVED|MULTI-PORT|CALLBACK|REGULAR|INBOUND|AUTH|REPEAT|LISTEN|RDP|VNC|SMB|SSH/.test(seg)) return C.amber;
    if (/HTTPS|HTTP|DNS|WEB|EXT|NTP|ESTA/.test(seg)) return C.quantum;
    return C.bio;
  }

  function mount() {
    const canvas = BX.$("#dna-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    const helixes = [];
    const bursts = [];
    let lane = 0, rate = 0;

    bus.on("packet", ({ dna, quantum }) => {
      rate++;
      // 14 concurrent helixes keeps the panel visually full; beyond that the
      // extra strands are invisible clutter that only costs draw calls.
      if (helixes.length > 14) helixes.shift();
      const lanes = 6;
      lane = (lane + 1) % lanes;
      helixes.push({
        x: (lane + 0.5) / lanes,           // 0..1 normalized
        y: 1.05,                            // start just below
        v: 0.05 + rng.range(0, 0.04) + (dna.danger / 10) * 0.05,
        phase: rng.range(0, TAU),
        spin: 1.5 + rng.range(0, 1.5),
        segs: dna.segments,
        states: quantum.states,
        collapsed: false, collapseY: 0.45 + rng.range(-0.05, 0.05),
        verdict: quantum.verdict, finalCol: dna.color === "bio" ? C.bio : dna.color === "amber" ? C.amber : dna.color === "plasma" ? C.plasma : C.threat,
        danger: dna.danger, label: dna.label, seq: dna.sequence,
        life: 1
      });
      updateDecode(dna, quantum);
    });

    function updateDecode(dna, quantum) {
      const box = BX.$("#dna-decode"); if (!box) return;
      const rows = dna.segments.slice(0, 6).map(s => {
        const meaning = BX.Engine.SEG_MEANING[s] || s.replace(/-$/, "").replace(/-/g, " ").toLowerCase();
        const cls = /SQL|CMD|RST|THREAT|FLOOD/.test(s) ? "mal" : /SCAN|HALF|XMAS|FIN|HIGH|RAPID|NULL|LARGE|REP|NEW/.test(s) ? "susp" : "safe";
        return `<div class="dna-seg ${cls}">${s.replace(/-$/, "")} · ${meaning}</div>`;
      }).join("");
      box.innerHTML = rows +
        `<div class="dna-seg ${quantum.verdict.name === "SAFE" ? "safe" : quantum.verdict.name === "MUTATION" ? "susp" : "mal"}">▣ COLLAPSE → ${quantum.verdict.name} ${(quantum.verdict.p*100|0)}%</div>`;
      const rEl = BX.$("#dna-rate"); if (rEl) rEl.textContent = BX.fmt.bytes(BX.state.bandwidth);
    }

    function drawStrand(cx, cyTop, h, amp, phase, turns, colFn, alpha, w) {
      const pts = 20;
      let pa = null, pb = null;
      for (let i = 0; i <= pts; i++) {
        const t = i / pts;
        const y = cyTop + t * h;
        const ang = phase + t * turns * TAU;
        const xa = cx + Math.cos(ang) * amp;
        const xb = cx + Math.cos(ang + Math.PI) * amp;
        const za = Math.sin(ang);                       // depth for size/alpha
        const col = colFn(t);
        // rungs
        if (i % 2 === 0) {
          ctx.strokeStyle = C.rgba(col, alpha * 0.25);
          ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(xa, y); ctx.lineTo(xb, y); ctx.stroke();
        }
        // backbone nodes
        const ra = 1.4 + (za + 1) * 0.9, rb = 1.4 + (-za + 1) * 0.9;
        ctx.fillStyle = C.rgba(col, alpha * (0.5 + (za + 1) * 0.25));
        ctx.beginPath(); ctx.arc(xa, y, ra, 0, TAU); ctx.fill();
        ctx.fillStyle = C.rgba(col, alpha * (0.5 + (-za + 1) * 0.25));
        ctx.beginPath(); ctx.arc(xb, y, rb, 0, TAU); ctx.fill();
        // strand lines
        if (pa) { ctx.strokeStyle = C.rgba(col, alpha * 0.6); ctx.lineWidth = w; ctx.beginPath(); ctx.moveTo(pa.x, pa.y); ctx.lineTo(xa, y); ctx.stroke(); }
        if (pb) { ctx.beginPath(); ctx.moveTo(pb.x, pb.y); ctx.lineTo(xb, y); ctx.stroke(); }
        pa = { x: xa, y }; pb = { x: xb, y };
      }
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);

      // observation line
      const obsY = H * 0.45;
      ctx.strokeStyle = "rgba(0,229,255,0.18)"; ctx.lineWidth = 1;
      ctx.setLineDash([4, 6]); ctx.beginPath(); ctx.moveTo(0, obsY); ctx.lineTo(W, obsY); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = "rgba(0,229,255,0.4)"; ctx.font = "8px ui-monospace,monospace";
      ctx.fillText("OBSERVATION", 6, obsY - 4);

      for (let i = helixes.length - 1; i >= 0; i--) {
        const hx = helixes[i];
        hx.y -= hx.v * dt * 3.2;
        hx.phase += hx.spin * dt;
        const cx = hx.x * W;
        const topY = hx.y * H;
        const h = H * 0.34;
        const amp = Math.min(W, H) * 0.04;

        if (!hx.collapsed && hx.y * H <= obsY) {
          hx.collapsed = true;
          // collapse burst
          const col = hx.finalCol;
          for (let k = 0; k < 16; k++) {
            const a = rng.range(0, TAU), sp = rng.range(20, 90);
            bursts.push({ x: cx, y: obsY, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, col });
          }
          if (hx.danger >= 7) BX.fx && BX.fx.flash && BX.fx.flash();
        }

        if (!hx.collapsed) {
          // SUPERPOSITION: three interfering ghost strands
          const jitter = Math.sin(now * 8 + i) * 4;
          hx.states.forEach((st, si) => {
            const off = (si - 1) * (amp * 1.3) + jitter * (si - 1);
            const col = st.color === "bio" ? C.bio : st.color === "threat" ? C.threat : C.plasma;
            drawStrand(cx + off, topY, h, amp * 0.8, hx.phase + si, hx.spin,
              () => col, 0.18 + st.p * 0.4, 1);
          });
        } else {
          // collapsed single strand in final color
          drawStrand(cx, topY, h, amp, hx.phase, hx.spin,
            t => segColor(hx.segs[Math.floor(t * hx.segs.length) % hx.segs.length] || ""), 0.95 * hx.life, 1.4);
        }

        if (hx.y < -0.4) helixes.splice(i, 1);
      }

      // bursts
      for (let i = bursts.length - 1; i >= 0; i--) {
        const b = bursts[i];
        b.x += b.vx * dt; b.y += b.vy * dt; b.vy += 30 * dt; b.life -= dt * 1.6;
        if (b.life <= 0) { bursts.splice(i, 1); continue; }
        ctx.fillStyle = C.rgba(b.col, b.life);
        ctx.beginPath(); ctx.arc(b.x, b.y, 1.6 * b.life + 0.4, 0, TAU); ctx.fill();
      }
    });
  }
})(window.BX);
