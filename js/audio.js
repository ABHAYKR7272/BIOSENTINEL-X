/* ===================================================================
   BIOSENTINEL X — audio.js
   A fully synthesized soundscape — zero audio files. A living ambient
   drone (detuned oscillators + filter LFO), a faint heartbeat synced to
   the organism's pulse, and reactive SFX for threats, alerts, honeypot
   capture, mutations and hive sync. Born on the AWAKEN gesture so the
   browser permits it. Mute toggle in the top bar.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, bus } = BX;

  let ctx = null, master = null, drone = null, started = false, muted = true; // off until user enables
  let lastThreat = 0, lastHive = 0, beatWrap = 0;

  BX.Audio = { mount, start: ensure, toggle };

  function mount() {
    // inject mute button into the top bar
    const right = BX.$(".topbar-right");
    if (right) {
      const btn = BX.el("button", "icon-btn", `<svg viewBox="0 0 24 24"><path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M22 9l-6 6M16 9l6 6"/></svg>`);
      btn.id = "btn-sound"; btn.title = "Enable synthesized soundscape"; btn.style.color = "var(--text-mute)";
      btn.addEventListener("click", toggle);
      right.insertBefore(btn, BX.$("#btn-settings"));
    }
    // reactive SFX
    bus.on("threat", t => { if (t.danger >= 6) threatBlip(t.danger); });
    bus.on("alert", a => alertTone(a.kind));
    bus.on("honeypot:engage", () => sweep(420, 110, 0.55, "sawtooth", 0.12));
    bus.on("mutation", () => shimmer());
    bus.on("hive:share", () => { const now = performance.now(); if (now - lastHive > 400) { lastHive = now; pluck(880, 0.06); } });
    bus.on("mode", () => sweep(330, 520, 0.18, "sine", 0.08));
    // heartbeat synced to organism pulse
    BX.onFrame((dt) => {
      if (!ctx || muted) return;
      beatWrap += dt * (BX.state.heart || 62) / 60;
      if (beatWrap >= 1) { beatWrap -= 1; thump(); }
    });
  }

  function ensure() {
    if (started) { if (ctx && ctx.state === "suspended") ctx.resume(); return; }
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    ctx = new AC();
    master = ctx.createGain(); master.gain.value = muted ? 0 : 0.32; master.connect(ctx.destination);
    startDrone();
    started = true;
  }

  function startDrone() {
    drone = ctx.createGain(); drone.gain.value = 0.0; drone.connect(master);
    const lp = ctx.createBiquadFilter(); lp.type = "lowpass"; lp.frequency.value = 240; lp.Q.value = 6; lp.connect(drone);
    [55, 55.4, 82.5].forEach((f, i) => {
      const o = ctx.createOscillator(); o.type = i === 2 ? "sine" : "sawtooth"; o.frequency.value = f;
      const g = ctx.createGain(); g.gain.value = i === 2 ? 0.4 : 0.5; o.connect(g); g.connect(lp); o.start();
    });
    // filter LFO for slow movement
    const lfo = ctx.createOscillator(); lfo.frequency.value = 0.07;
    const lfoG = ctx.createGain(); lfoG.gain.value = 120; lfo.connect(lfoG); lfoG.connect(lp.frequency); lfo.start();
    // shimmer pad
    const sh = ctx.createOscillator(); sh.type = "triangle"; sh.frequency.value = 220;
    const shg = ctx.createGain(); shg.gain.value = 0.0; sh.connect(shg); shg.connect(master); sh.start();
    const trem = ctx.createOscillator(); trem.frequency.value = 0.5; const tg = ctx.createGain(); tg.gain.value = 0.012;
    trem.connect(tg); tg.connect(shg.gain); trem.start();
    // fade drone in
    drone.gain.linearRampToValueAtTime(0.16, ctx.currentTime + 3);
  }

  /* ---- SFX primitives ---- */
  function env(node, peak, attack, release) {
    const t = ctx.currentTime, g = node.gain;
    g.cancelScheduledValues(t); g.setValueAtTime(0.0001, t);
    g.exponentialRampToValueAtTime(peak, t + attack);
    g.exponentialRampToValueAtTime(0.0001, t + attack + release);
  }
  function voice(type, freq) {
    const o = ctx.createOscillator(); o.type = type; o.frequency.value = freq;
    const g = ctx.createGain(); g.gain.value = 0.0001; o.connect(g); g.connect(master);
    return { o, g };
  }
  function pluck(freq, peak) {
    if (!ctx || muted) return;
    const { o, g } = voice("triangle", freq); env(g, peak, 0.005, 0.25);
    o.start(); o.stop(ctx.currentTime + 0.35);
  }
  function sweep(f0, f1, dur, type, peak) {
    if (!ctx || muted) return;
    const { o, g } = voice(type, f0); const t = ctx.currentTime;
    o.frequency.setValueAtTime(f0, t); o.frequency.exponentialRampToValueAtTime(Math.max(40, f1), t + dur);
    env(g, peak, 0.01, dur); o.start(); o.stop(t + dur + 0.05);
  }
  function threatBlip(danger) {
    if (!ctx || muted) return;
    const now = performance.now(); if (now - lastThreat < 110) return; lastThreat = now;
    const f = M.map(danger, 6, 10, 300, 150);     // higher danger = lower/heavier
    const { o, g } = voice("square", f);
    const lp = ctx.createBiquadFilter(); lp.type = "lowpass"; lp.frequency.value = 1200;
    o.disconnect(); o.connect(lp); lp.connect(g);
    env(g, M.map(danger, 6, 10, 0.05, 0.13), 0.005, 0.12);
    o.start(); o.stop(ctx.currentTime + 0.2);
  }
  function alertTone(kind) {
    if (!ctx || muted) return;
    if (kind === "threat") { sweep(520, 360, 0.18, "sawtooth", 0.12); setTimeout(() => sweep(360, 300, 0.16, "sawtooth", 0.1), 120); }
    else if (kind === "bio") { pluck(523, 0.1); setTimeout(() => pluck(784, 0.09), 110); }
    else { pluck(660, 0.08); }
  }
  function shimmer() {
    if (!ctx || muted) return;
    [880, 1320, 1760].forEach((f, i) => setTimeout(() => pluck(f, 0.035), i * 45));
  }
  function thump() {
    const { o, g } = voice("sine", 70); const t = ctx.currentTime;
    o.frequency.setValueAtTime(95, t); o.frequency.exponentialRampToValueAtTime(45, t + 0.12);
    g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.05, t + 0.01); g.gain.exponentialRampToValueAtTime(0.0001, t + 0.18);
    o.start(); o.stop(t + 0.22);
  }

  function toggle() {
    ensure(); muted = !muted;
    if (master) master.gain.linearRampToValueAtTime(muted ? 0 : 0.32, ctx.currentTime + 0.2);
    const btn = BX.$("#btn-sound");
    if (btn) {
      btn.style.color = muted ? "var(--text-mute)" : "var(--quantum)";
      btn.innerHTML = muted
        ? `<svg viewBox="0 0 24 24"><path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M22 9l-6 6M16 9l6 6"/></svg>`
        : `<svg viewBox="0 0 24 24"><path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M16 9c1.5 1.5 1.5 4.5 0 6"/></svg>`;
    }
    if (!muted) bus.emit("alert", { kind: "info", text: "AUDIO SYNTHESIS ENABLED" });
  }
})(window.BX);
