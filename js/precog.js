/* ===================================================================
   BIOSENTINEL X — precog.js
   The Precognition Engine. Each predicted future attack is a probability
   wave; together they form an interference field — a literal picture of
   the futures the system considers likely. A scanning "now→+24h" head
   sweeps the field. Below, the ranked forecast with live probability bars.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus } = BX;
  const TAU = M.TAU;

  BX.Precog = { mount };
  const COL = { bio: C.bio, quantum: C.quantum, amber: C.amber, threat: C.threat, plasma: C.plasma };

  function mount() {
    const canvas = BX.$("#precog-canvas");
    if (!canvas) return;
    const fit = BX.fitCanvas(canvas); const ctx = fit.ctx;
    let W = fit.w(), H = fit.h();
    new ResizeObserver(() => { W = fit.w(); H = fit.h(); }).observe(canvas);

    let preds = [];
    let acc = 0;

    bus.on("prediction", p => {
      preds = p.map((x, i) => ({
        ...x, col: COL[x.color] || C.quantum,
        freq: 1.4 + i * 0.7, phase: i * 0.9, amp: x.probability
      }));
      renderList();
      // real confidence = mean forecast probability across the active set
      const mean = preds.length ? preds.reduce((s, x) => s + x.probability, 0) / preds.length : 0;
      const a = BX.$("#precog-acc"); if (a) a.textContent = preds.length ? "CONF " + Math.round(mean * 100) + "%" : "CONF --";
    });

    function renderList() {
      const box = BX.$("#precog-list"); if (!box) return;
      box.innerHTML = preds.slice(0, 4).map(p => {
        const pct = (p.probability * 100) | 0;
        return `<div class="precog-item" title="${p.reason}">
          <span class="pi-name">${p.label}</span>
          <span class="pi-bar"><i style="width:${pct}%;background:linear-gradient(90deg,${C.rgba(C.quantum)},${C.rgba(p.col)})"></i></span>
          <span class="pi-pct" style="color:${C.rgba(p.col)}">${pct}%</span>
        </div>`;
      }).join("");
    }

    BX.onFrame((dt, now) => {
      if (W < 4 || H < 4) return;
      ctx.clearRect(0, 0, W, H);
      const midY = H * 0.42, fieldH = H * 0.34;

      // future grid ticks
      ctx.strokeStyle = "rgba(120,160,190,0.07)"; ctx.lineWidth = 1;
      for (let i = 0; i <= 6; i++) {
        const x = (i / 6) * W; ctx.beginPath(); ctx.moveTo(x, 4); ctx.lineTo(x, H * 0.78); ctx.stroke();
      }
      ctx.fillStyle = "rgba(138,155,180,0.5)"; ctx.font = "8px ui-monospace,monospace";
      ctx.fillText("NOW", 4, H * 0.82); ctx.fillText("+12h", W * 0.46, H * 0.82); ctx.fillText("+24h", W - 26, H * 0.82);

      if (preds.length) {
        // each prediction wave
        for (const p of preds) {
          ctx.beginPath();
          for (let x = 0; x <= W; x += 3) {
            const t = x / W;
            const y = midY + Math.sin(t * p.freq * TAU + now * 1.1 + p.phase) * fieldH * p.amp;
            x === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
          }
          ctx.strokeStyle = C.rgba(p.col, 0.18 + p.amp * 0.4);
          ctx.lineWidth = 1 + p.amp * 1.5; ctx.stroke();
        }
        // summed interference (the "destined" curve), bright
        ctx.beginPath();
        for (let x = 0; x <= W; x += 2) {
          const t = x / W; let y = 0;
          for (const p of preds) y += Math.sin(t * p.freq * TAU + now * 1.1 + p.phase) * p.amp;
          y = midY + (y / preds.length) * fieldH * 1.6;
          x === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        }
        ctx.strokeStyle = C.rgba(C.quantum, 0.25); ctx.lineWidth = 4; ctx.stroke();
        ctx.strokeStyle = C.rgba(C.white, 0.7); ctx.lineWidth = 1.4; ctx.stroke();
      }

      // scanning precognition head
      const sx = ((now * 0.18) % 1) * W;
      const g = ctx.createLinearGradient(sx - 30, 0, sx, 0);
      g.addColorStop(0, "rgba(0,229,255,0)"); g.addColorStop(1, "rgba(0,229,255,0.25)");
      ctx.fillStyle = g; ctx.fillRect(sx - 30, 0, 30, H * 0.78);
      ctx.strokeStyle = C.rgba(C.quantum, 0.8); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(sx, 0); ctx.lineTo(sx, H * 0.78); ctx.stroke();
    });
  }
})(window.BX);
