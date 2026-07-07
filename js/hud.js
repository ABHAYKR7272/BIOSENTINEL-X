/* ===================================================================
   BIOSENTINEL X — hud.js
   Everything that isn't a hero visualization: heartbeat EKG, organism
   vitals gauges, live threat feed, stat counters, scrolling ticker,
   alert toasts, mode switch, settings drawer, cursor glow, starfield.
   =================================================================== */
(function (BX) {
  "use strict";
  const { math: M, color: C, bus, rng } = BX;
  const TAU = M.TAU;

  BX.HUD = { mount };

  function mount() {
    clock(); ekg(); vitals(); topVitals(); feed(); stats(); ticker();
    alerts(); modeSwitch(); settings(); cursorGlow(); starfield(); quantumState(); uptime();
  }

  /* ---- clock ---- */
  function clock() {
    const el = BX.$("#clock");
    setInterval(() => { if (el) el.textContent = BX.fmt.time() + " UTC"; }, 1000);
    if (el) el.textContent = BX.fmt.time() + " UTC";
  }

  /* ---- uptime ---- */
  function uptime() {
    bus.on("uptime", s => { const el = BX.$("#uptime"); if (el) el.textContent = "UPTIME " + BX.fmt.clock(s); });
  }

  /* ---- EKG heartbeat ---- */
  function ekg() {
    const canvas = BX.$("#ekg"); if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const dpr = Math.min(devicePixelRatio || 1, 1.5);
    canvas.width = 240 * dpr; canvas.height = 34 * dpr; ctx.scale(dpr, dpr);
    const W = 240, H = 34, buf = new Array(W).fill(H / 2);
    let beat = 0;
    const wave = p => {            // synthesized PQRST
      const g = (c, w, a) => a * Math.exp(-((p - c) ** 2) / (2 * w * w));
      return -g(.16, .018, .12) + g(.27, .008, .15) - g(.30, .012, .85) + g(.33, .01, .28) - g(.55, .04, .22);
    };
    BX.onFrame((dt) => {
      const bpm = BX.state.heart || 62;
      beat += dt * bpm / 60;
      const p = beat % 1;
      const v = H / 2 - wave(p) * H * 1.4;
      buf.push(v); buf.shift();
      ctx.clearRect(0, 0, W, H);
      const col = C.sev(BX.state.threat);
      ctx.beginPath();
      for (let x = 0; x < W; x++) x === 0 ? ctx.moveTo(x, buf[x]) : ctx.lineTo(x, buf[x]);
      ctx.strokeStyle = C.rgba(col, 0.22); ctx.lineWidth = 3.5; ctx.stroke();  // soft glow pass
      ctx.strokeStyle = C.rgba(col, 0.9); ctx.lineWidth = 1.4; ctx.stroke();
      // bpm label
      ctx.fillStyle = C.rgba(col, 0.7); ctx.font = "9px ui-monospace,monospace";
      ctx.fillText((bpm | 0) + " BPM", W - 46, 11);
    });
  }

  /* ---- left-rail vitals gauges ---- */
  function vitals() {
    const body = BX.$("#vitals-body"); if (!body) return;
    body.innerHTML = `
      <div class="gauge-ring">
        <svg viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="50" class="g-track"/>
          <circle cx="60" cy="60" r="50" class="g-fill" id="g-health"/>
        </svg>
        <div class="gauge-center"><b id="g-health-v">100</b><small>INTEGRITY</small></div>
      </div>
      <div class="bars">
        ${bar("CPU", "g-cpu", "amber")}
        ${bar("MEMORY", "g-ram", "plasma")}
        ${bar("NET LOAD", "g-load", "quantum")}
        ${bar("THREAT", "g-threat", "threat")}
        ${bar("IMMUNITY", "g-immun", "bio")}
      </div>
      <div class="mini-stats">
        <div><b id="m-mem">0</b><small>DNA MEMORY</small></div>
        <div><b id="m-atk">0</b><small>ATTACKERS</small></div>
        <div><b id="m-proc">0</b><small>PROCESSES</small></div>
      </div>`;
    injectVitalCSS();
    const ring = BX.$("#g-health"); const circ = 2 * Math.PI * 50; if (ring) { ring.style.strokeDasharray = circ; ring.style.strokeDashoffset = 0; }

    bus.on("vitals", v => {
      const set = (id, frac) => { const e = BX.$("#" + id + " i"); if (e) e.style.width = (M.clamp(frac || 0, 0, 1) * 100) + "%"; };
      const val = (id, txt) => { const e = BX.$("#" + id + "-v"); if (e) e.textContent = txt; };
      if (typeof v.cpu === "number")    { set("g-cpu", v.cpu);    val("g-cpu", (v.cpu * 100 | 0) + "%"); }
      if (typeof v.memPct === "number") { set("g-ram", v.memPct); val("g-ram", (v.memPct * 100 | 0) + "%"); }
      set("g-load", v.load);     val("g-load", (v.load * 100 | 0) + "%");
      set("g-threat", v.threat); val("g-threat", (v.threat * 100 | 0) + "%");
      set("g-immun", v.health);  val("g-immun", (v.health * 100 | 0) + "%");
      const hv = BX.$("#g-health-v"); if (hv) hv.textContent = (v.health * 100 | 0);
      if (ring) { ring.style.strokeDashoffset = circ * (1 - v.health); ring.style.stroke = C.rgba(C.sev(1 - v.health)); }
      const mm = BX.$("#m-mem"); if (mm) mm.textContent = BX.fmt.n(v.mem);
      const ma = BX.$("#m-atk"); if (ma) ma.textContent = v.attackers;
      const mp = BX.$("#m-proc"); if (mp && typeof v.procCount === "number") mp.textContent = v.procCount;
    });
  }
  const bar = (label, id, col) => `<div class="vbar"><label>${label}<b id="${id}-v"></b></label><div class="vbar-track" id="${id}"><i class="c-${col}"></i></div></div>`;

  function injectVitalCSS() {
    if (BX.$("#vital-css")) return;
    const s = BX.el("style"); s.id = "vital-css";
    s.textContent = `
    .vitals-body{display:flex;flex-direction:column;gap:14px;padding:14px;height:100%;overflow:hidden}
    .gauge-ring{position:relative;width:120px;height:120px;margin:0 auto}
    .gauge-ring svg{transform:rotate(-90deg)}
    .g-track{fill:none;stroke:rgba(255,255,255,.06);stroke-width:6}
    .g-fill{fill:none;stroke:var(--bio);stroke-width:6;stroke-linecap:round;transition:stroke-dashoffset .6s var(--ease),stroke .6s;filter:drop-shadow(0 0 6px currentColor)}
    .gauge-center{position:absolute;inset:0;display:grid;place-content:center;text-align:center}
    .gauge-center b{font-family:var(--font-mono);font-size:26px;color:var(--text-hi);line-height:1}
    .gauge-center small{font-family:var(--font-mono);font-size:8px;letter-spacing:.2em;color:var(--text-mute)}
    .bars{display:flex;flex-direction:column;gap:9px}
    .vbar label{display:block;font-size:8.5px;letter-spacing:.2em;color:var(--text-mute);margin-bottom:3px}
    .vbar-track{height:6px;border-radius:6px;background:rgba(255,255,255,.06);overflow:hidden}
    .vbar-track i{display:block;height:100%;width:10%;border-radius:6px;transition:width .5s var(--ease)}
    .vbar-track i.c-bio{background:linear-gradient(90deg,#0fb,#0f9);box-shadow:var(--glow-bio)}
    .vbar-track i.c-quantum{background:linear-gradient(90deg,#0cf,#0ef);box-shadow:var(--glow-quantum)}
    .vbar-track i.c-threat{background:linear-gradient(90deg,#f93,#f25);box-shadow:var(--glow-threat)}
    .mini-stats{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:auto}
    .mini-stats div{text-align:center;padding:8px;border:1px solid var(--line);border-radius:8px;background:rgba(0,0,0,.2)}
    .mini-stats b{display:block;font-family:var(--font-mono);font-size:18px;color:var(--quantum)}
    .mini-stats small{font-size:7.5px;letter-spacing:.15em;color:var(--text-mute)}
    @media (max-height:820px){
      .vitals-body{gap:10px;padding:10px}
      .gauge-ring{width:92px;height:92px}
      .gauge-center b{font-size:20px}
      .bars{gap:7px}
      .mini-stats div{padding:5px}
      .mini-stats b{font-size:15px}
    }`;
    document.head.appendChild(s);
  }

  /* ---- top-bar consciousness + threat text ---- */
  function topVitals() {
    bus.on("vitals", v => {
      const c = BX.$("#v-conscious");
      if (c) c.textContent = ["DORMANT", "REACTIVE", "PREDICTIVE", "INTENTIONAL", "SELF-AWARE"][v.level] || "SELF-AWARE";
      const t = BX.$("#v-threat");
      if (t) {
        const lvl = v.threat < .25 ? ["NOMINAL", ""] : v.threat < .55 ? ["GUARDED", "elevated"] : v.threat < .8 ? ["ELEVATED", "elevated"] : ["CRITICAL", "critical"];
        t.textContent = lvl[0]; t.dataset.state = lvl[1];
        document.body.classList.toggle("shake", v.threat > 0.82);
      }
    });
  }

  /* ---- live threat feed ---- */
  function feed() {
    const body = BX.$("#feed-body"); const cEl = BX.$("#feed-count"); if (!body) return;
    let count = 0;
    function doBlock(ip, card) {
      if (BX.Live && BX.Live.connected()) BX.Live.send({ action: "block", ip: ip });
      else if (BX.Engine.blockIP) BX.Engine.blockIP(ip);
      if (card) card.classList.add("blocked");
    }
    bus.on("threat", t => {
      count++; if (cEl) cEl.textContent = count;
      const listen = t.direction === "listen";
      const geo = t.geo || {};
      // headline: a listener is identified by its owning process + service;
      // a flow by its resolved hostname (or IP). The raw IP is kept on hover.
      const who = listen
        ? `${t.process || "service"}${t.service ? " ▸ " + t.service : ""}`
        : (t.host || t.ip);
      const where = listen ? "local service" : (geo.country || "");
      const proc = (!listen && t.process) ? " · " + t.process : "";
      const tail = t.known ? "· KNOWN" : t.mutation === "strain" ? "· STRAIN"
                 : (t.mutation === "major" || t.mutation === "minor") ? "· MUT" : "";
      const card = BX.el("div", "threat-card" + (t.blocked ? " blocked" : ""));
      card.style.setProperty("--sev", C.rgba(C.sev(t.danger / 10)));
      card.innerHTML = `
        <div class="tc-top">
          <span class="tc-ip" title="${t.ip}">${who}</span>
          <span class="tc-act ${t.action}">${(t.action || "").toUpperCase()}</span>
        </div>
        <div class="tc-dna">${t.dna}</div>
        <div class="tc-meta">
          <span>${where} · ${t.label}${proc}</span>
          <span>DGR ${t.danger}/10 ${tail}</span>
        </div>`;
      card.style.cursor = "pointer"; card.title = "click for full detail";
      card.addEventListener("click", () => {
        const g = t.geo || {};
        const rows = [
          { label: "Endpoint", value: t.host || t.ip },
          { label: "IP address", value: t.ip },
          { label: "Classification", value: t.label + " (" + t.profile + ")", cls: t.danger >= 7 ? "bad" : "" },
          { label: "Danger", value: t.danger + "/10", cls: t.danger >= 7 ? "bad" : t.danger >= 4 ? "warn" : "ok" },
          { label: "Confidence", value: ((t.confidence || 0) * 100 | 0) + "%" },
          { label: "Direction", value: t.direction },
          { label: "Service", value: t.service },
          { label: "Process", value: t.process },
          { label: "Country", value: g.country },
          { label: "Decision", value: (t.action || "").toUpperCase() },
          { label: "State", value: t.known ? "known signature" : t.mutation },
          { label: "DNA strand", value: t.dna }
        ];
        const actions = [];
        if (!listen) actions.push({ label: "⊘ BLOCK ENDPOINT", kind: "danger", onClick: () => doBlock(t.ip, card) });
        BX.Inspector.show("THREAT · " + (t.host || t.ip), rows, actions);
      });
      body.insertBefore(card, body.firstChild);
      while (body.children.length > 22) body.removeChild(body.lastChild);
    });
  }

  /* ---- bottom stat counters (animated) ---- */
  function stats() {
    const map = { blocked: "#st-blocked", attackers: "#st-attackers", mutations: "#st-mutations", predictions: "#st-predictions" };
    const cur = { blocked: 0, attackers: 0, mutations: 0, predictions: 0 };
    bus.on("stats", s => {
      for (const k in map) {
        const target = s[k] || 0;
        cur[k] = M.lerp(cur[k], target, 0.2);
        const el = BX.$(map[k] + " b"); if (el) el.textContent = BX.fmt.n(Math.round(cur[k]));
      }
    });
  }

  /* ---- ticker ---- */
  function ticker() {
    const track = BX.$("#ticker-track"); if (!track) return;
    const msgs = [
      "HOST TELEMETRY <b>LIVE</b>", "FLOW CLASSIFIER <b>ONLINE</b>",
      "ENDPOINT MAP <b>TRACKING</b>", "PRECOGNITION <b>FORECASTING</b>",
      "DECOY HONEYPOT <b>ARMED</b>", "EVOLUTION ENGINE <b>LEARNING</b>",
      "ALL DSA SUBSYSTEMS <b>NOMINAL</b>", "ZERO-TRUST POSTURE <b>ENFORCED</b>"
    ];
    const html = msgs.map(m => `<span>◇ ${m}</span>`).join("");
    track.innerHTML = html + html;
    bus.on("mutation", m => prepend(track, `⟳ MUTATION <b>${m.child}</b> ← ${m.parent} (${(m.sim * 100) | 0}%)`));
    bus.on("alert", a => prepend(track, `▲ <b>${a.text}</b>`));
  }
  function prepend(track, msg) {
    const s = BX.el("span", "", "◇ " + msg); track.insertBefore(s, track.firstChild);
    while (track.children.length > 40) track.removeChild(track.lastChild);
  }

  /* ---- alert toasts ---- */
  function alerts() {
    const box = BX.$("#alerts"); if (!box) return;
    bus.on("alert", a => {
      const el = BX.el("div", "alert " + (a.kind || ""), a.text);
      box.appendChild(el);
      setTimeout(() => el.remove(), 4800);
      while (box.children.length > 4) box.removeChild(box.firstChild);
    });
  }

  /* ---- mode switch ---- */
  function modeSwitch() {
    BX.$$("#mode-switch .mode").forEach(btn => btn.addEventListener("click", () => {
      BX.$$("#mode-switch .mode").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      BX.Engine.setMode(btn.dataset.mode);
    }));
  }

  /* ---- settings drawer ---- */
  function settings() {
    const btn = BX.$("#btn-settings"), drawer = BX.$("#settings-drawer"); if (!drawer) return;
    drawer.innerHTML = `
      <div class="drawer-in glass">
        <div class="drawer-head"><h2><i class="dot quantum"></i>SYSTEM CONTROL</h2>
          <button class="icon-btn" id="drawer-close"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
        <label class="dl">DEMO THREAT INTENSITY <b id="int-v">5</b></label>
        <input type="range" min="1" max="10" value="5" id="int-slider" class="slider"/>
        <label class="dl">INJECT ATTACK SCENARIO <span style="color:var(--text-mute)">· DEMO ONLY</span></label>
        <div class="scenario-grid" id="scenario-grid"></div>
        <label class="dl">SUBSYSTEMS</label>
        <div class="subs" id="subs"></div>
      </div>`;
    injectDrawerCSS();
    const grid = BX.$("#scenario-grid");
    [["port_scan", "PORT SCAN"], ["brute_force", "BRUTE FORCE"],
     ["ddos", "DDoS FLOOD"], ["apt", "APT CHAIN"]].forEach(([k, lbl]) => {
      const b = BX.el("button", "scn", lbl);
      b.addEventListener("click", () => {
        if (BX.Live && BX.Live.connected()) {
          bus.emit("alert", { kind: "info", text: "ATTACK INJECTION IS DEMO-ONLY — SWITCH TO DEMO MODE" });
          return;
        }
        BX.Engine._inject ? BX.Engine._inject(k) : burst(k);
      });
      grid.appendChild(b);
    });
    BX.$("#subs").innerHTML = ["Quantum Classifier", "Consciousness", "Precognition", "Decoy Honeypot",
      "Evolution", "Endpoint Map", "Neural Graph", "Synaptic Memory"]
      .map(n => `<span class="sub-ok">● ${n}</span>`).join("");

    const slider = BX.$("#int-slider"), iv = BX.$("#int-v");
    slider.addEventListener("input", () => { iv.textContent = slider.value; BX.Engine.setIntensity(+slider.value); });
    btn.addEventListener("click", () => drawer.hidden = !drawer.hidden);
    BX.$("#drawer-close").addEventListener("click", () => drawer.hidden = true);

    function burst(k) {        // fallback: emulate an attack scenario from UI
      bus.emit("alert", { kind: "threat", text: (BX.Engine.PROFILES[k].label || k).toUpperCase() + " — MANUAL INJECT" });
      const geo = rng.pick(BX.Engine.GEO);
      for (let i = 0; i < 8; i++) setTimeout(() => bus.emit("globe:arc",
        { from: geo, to: BX.Engine.HOME, severity: 0.8, action: "block", label: k }), i * 90);
    }
  }
  function injectDrawerCSS() {
    if (BX.$("#drawer-css")) return;
    const s = BX.el("style"); s.id = "drawer-css";
    s.textContent = `
    .drawer{position:fixed;top:70px;right:12px;z-index:700;width:300px}
    .drawer-in{padding:16px;border-radius:14px;display:flex;flex-direction:column;gap:10px}
    .drawer-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px}
    .drawer-head h2{font-size:11px}
    .dl{font-family:var(--font-mono);font-size:9px;letter-spacing:.18em;color:var(--text-mute);margin-top:6px;display:flex;justify-content:space-between}
    .dl b{color:var(--quantum)}
    .slider{-webkit-appearance:none;width:100%;height:4px;border-radius:4px;background:rgba(255,255,255,.1);outline:none}
    .slider::-webkit-slider-thumb{-webkit-appearance:none;width:14px;height:14px;border-radius:50%;background:var(--quantum);box-shadow:var(--glow-quantum);cursor:pointer}
    .scenario-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}
    .scn{font-family:var(--font-mono);font-size:9px;letter-spacing:.08em;padding:8px;border:1px solid var(--line);border-radius:7px;color:var(--text-dim);transition:all .2s}
    .scn:hover{color:var(--threat);border-color:var(--threat);box-shadow:var(--glow-threat);transform:translateY(-1px)}
    .subs{display:flex;flex-wrap:wrap;gap:5px}
    .sub-ok{font-family:var(--font-mono);font-size:8px;color:var(--bio);border:1px solid rgba(0,255,159,.2);border-radius:100px;padding:3px 7px}`;
    document.head.appendChild(s);
  }

  /* ---- cursor glow ---- */
  function cursorGlow() {
    const g = BX.$("#cursor-glow"); if (!g) return;
    let x = innerWidth / 2, y = innerHeight / 2, tx = x, ty = y;
    addEventListener("pointermove", e => { tx = e.clientX; ty = e.clientY; });
    BX.onFrame(() => { x = M.lerp(x, tx, 0.12); y = M.lerp(y, ty, 0.12); g.style.transform = `translate(${x}px,${y}px) translate(-50%,-50%)`; });
  }

  /* ---- quantum state readout ---- */
  function quantumState() {
    const el = BX.$("#quantum-state"); if (!el) return;
    bus.on("packet", ({ quantum }) => {
      el.innerHTML = `&#8739;&#968;&#10217; ${quantum.states.map(s => (s.p * 100 | 0) + "%").join("·")} → <b>${quantum.collapsed.name}</b>`;
    });
  }

  /* ---- ambient starfield ---- */
  function starfield() {
    const canvas = BX.$("#fx-starfield"); if (!canvas) return;
    const ctx = canvas.getContext("2d"); let W, H, stars = [], shoot = null;
    function resize() {
      // a dim full-screen starfield gains nothing above 1x — huge pixel saving
      const dpr = Math.min(devicePixelRatio || 1, 1);
      W = canvas.width = innerWidth * dpr; H = canvas.height = innerHeight * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0); W = innerWidth; H = innerHeight;
      stars = Array.from({ length: 160 }, () => ({ x: Math.random() * W, y: Math.random() * H, z: Math.random(), tw: Math.random() * TAU }));
    }
    resize(); addEventListener("resize", resize);
    BX.onFrame((dt, now) => {
      ctx.clearRect(0, 0, W, H);
      for (const s of stars) {
        s.tw += dt * (1 + s.z);
        const a = (0.2 + s.z * 0.6) * (0.6 + 0.4 * Math.sin(s.tw));
        ctx.fillStyle = C.rgba(s.z > 0.7 ? C.quantum : C.white, a);
        const r = s.z * 1.4 + 0.2; ctx.fillRect(s.x, s.y, r, r);
      }
      if (!shoot && Math.random() < 0.004) shoot = { x: Math.random() * W, y: Math.random() * H * 0.5, vx: 260, vy: 120, life: 1 };
      if (shoot) {
        shoot.x += shoot.vx * dt; shoot.y += shoot.vy * dt; shoot.life -= dt * 0.8;
        ctx.strokeStyle = C.rgba(C.quantum, shoot.life); ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.moveTo(shoot.x, shoot.y); ctx.lineTo(shoot.x - shoot.vx * 0.06, shoot.y - shoot.vy * 0.06); ctx.stroke();
        if (shoot.life <= 0) shoot = null;
      }
    });
  }
})(window.BX);
