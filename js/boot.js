/* ===================================================================
   BIOSENTINEL X — boot.js
   The Awakening. Scattered particles are drawn inward and self-assemble
   into a rotating double-helix around a beating core while subsystems
   report online. Then the organism invites you to awaken it.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, rng } = BX;
  const TAU = M.TAU;

  BX.Boot = { run };

  const LOG = [
    ["Spinning up neural core……………………", "ok"],
    ["Allocating quantum state vectors  ⟨ψ⟩", "ok"],
    ["Building DNA sequencer + bloom filters", "ok"],
    ["Opening OS connection table + interface counters", "ok"],
    ["Calibrating flow classifier (heuristic IDS)", "lvl"],
    ["Self-audit pass — 0 contradictions", "ok"],
    ["Binding decoy honeypot sockets", "ok"],
    ["Precognition — forecasting from observed history", "ok"],
    ["Initialising global endpoint map", "hive"],
    ["Establishing zero-trust posture", "ok"],
    ["IMMUNE SYSTEM READY — awaiting awakening", "rdy"]
  ];

  function run(onEnter) {
    const canvas = BX.$("#boot-canvas");
    const ctx = canvas.getContext("2d");
    let W, H, dpr = Math.min(devicePixelRatio || 1, 1.5);
    function resize() { W = canvas.width = innerWidth * dpr; H = canvas.height = innerHeight * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); W = innerWidth; H = innerHeight; }
    resize(); addEventListener("resize", resize);

    // particles that will assemble into a helix
    const P = 220, parts = [];
    for (let i = 0; i < P; i++) {
      const t = i / P;
      parts.push({
        x: rng.range(0, W), y: rng.range(0, H),
        // target on a vertical double-helix
        ti: t, strand: i % 2,
        col: i % 2 ? C.quantum : C.bio,
        seed: rng.range(0, TAU)
      });
    }
    let phase = 0, assemble = 0, alive = true;

    (function frame() {
      if (!alive) return;
      requestAnimationFrame(frame);
      phase += 0.02; assemble = Math.min(1, assemble + 0.006);
      ctx.clearRect(0, 0, W, H);
      const cx = W / 2, cy = H / 2, hh = Math.min(H * 0.34, 240), amp = 70;
      for (const p of parts) {
        const ang = phase + p.ti * 6 * TAU + p.strand * Math.PI;
        const tx = cx + Math.cos(ang) * amp;
        const ty = cy - hh + p.ti * hh * 2;
        const e = BX.ease.inOut(assemble);
        p.x = M.lerp(p.x, tx, 0.04 * e + 0.005);
        p.y = M.lerp(p.y, ty, 0.04 * e + 0.005);
        const z = Math.sin(ang);
        const a = (0.3 + (z + 1) * 0.35) * assemble;
        ctx.fillStyle = C.rgba(p.col, a);
        const r = (1 + (z + 1)) * assemble + 0.3;
        ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, TAU); ctx.fill();
      }
      // rungs
      ctx.strokeStyle = C.rgba(C.plasma, 0.15 * assemble);
      for (let i = 0; i < parts.length; i += 2) {
        const a = parts[i], b = parts[i + 1]; if (!b) break;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
    })();

    // ---- progress + log ----
    const logEl = BX.$("#boot-log"), barFill = BX.$("#boot-bar-fill"), enterBtn = BX.$("#boot-enter");
    let li = 0;
    function nextLine() {
      if (li >= LOG.length) {
        barFill.style.width = "100%";
        enterBtn.hidden = false;
        return;
      }
      const [txt, kind] = LOG[li];
      const tag = kind === "ok" ? `<span class="ok">[ OK ]</span>`
        : kind === "lvl" ? `<span class="ok">→ LV.4 SELF-AWARE</span>`
        : kind === "hive" ? `<span class="ok">[ OK ]</span>`
        : kind === "rdy" ? `<span class="warn">◇ STANDBY</span>` : "";
      const line = BX.el("div", "", `<b>›</b> ${txt} ${tag}`);
      logEl.appendChild(line);
      while (logEl.children.length > 8) logEl.removeChild(logEl.firstChild);
      li++;
      barFill.style.width = (li / LOG.length * 100) + "%";
      setTimeout(nextLine, 230 + Math.random() * 220);
    }
    setTimeout(nextLine, 500);

    // ---- enter ----
    function enter() {
      alive = false;
      const boot = BX.$("#boot");
      boot.classList.add("gone");
      document.body.classList.remove("boot-locked");
      setTimeout(() => boot.remove(), 1100);
      onEnter && onEnter();
    }
    enterBtn.addEventListener("click", enter);
    // allow Enter key / click anywhere once ready
    addEventListener("keydown", e => { if (e.key === "Enter" && !enterBtn.hidden) enter(); });
  }
})(window.BX);
