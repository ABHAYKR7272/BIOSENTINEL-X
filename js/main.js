/* ===================================================================
   BIOSENTINEL X — main.js
   Orchestrator. Mounts every subsystem, runs the awakening sequence,
   then reveals the command center and starts the Living Core.
   =================================================================== */
(function (BX) {
  "use strict";
  const { bus } = BX;

  /* tiny global FX bus used by visualizations (e.g. collapse flash) */
  const flashEl = BX.el("div");
  flashEl.style.cssText = "position:fixed;inset:0;z-index:60;pointer-events:none;background:radial-gradient(circle at 50% 50%,rgba(255,255,255,.18),transparent 60%);opacity:0;transition:opacity .5s";
  document.body.appendChild(flashEl);
  let flashT = null;
  BX.fx = {
    flash() {
      flashEl.style.transition = "opacity .04s"; flashEl.style.opacity = "1";
      clearTimeout(flashT);
      flashT = setTimeout(() => { flashEl.style.transition = "opacity .5s"; flashEl.style.opacity = "0"; }, 40);
    }
  };

  function mountAll() {
    // hero visualizations + host deck + hud + audio
    [BX.Globe, BX.DNA, BX.Neural, BX.Precog, BX.Maze, BX.Evolution, BX.Hive, BX.Host, BX.Defense, BX.HUD, BX.Audio].forEach(m => {
      try { m && m.mount && m.mount(); } catch (e) { console.error("[mount]", e); }
    });
  }

  let demoFallbackT = null;

  function setActiveMode(mode) {
    BX.$$("#mode-switch .mode").forEach(b => b.classList.toggle("active", b.dataset.mode === mode));
  }

  function reveal() {
    const app = BX.$("#app");
    app.classList.add("revealed");
    BX.Engine.ensureLoop();              // sim clock ready (paused) for instant DEMO toggling

    // DEFAULT TO LIVE — the dashboard is normally served BY the Java core, so
    // the real host-telemetry link comes up immediately on the same origin.
    setActiveMode("live");
    BX.Engine.setMode("live");

    // If no backend answers shortly (e.g. index.html opened directly via
    // file://), fall back to the clearly-labelled OFFLINE DEMO so the screen
    // is never dead.
    demoFallbackT = setTimeout(() => {
      if (!(BX.Live && BX.Live.connected()))
        startDemo("NO LIVE CORE ON :8765 — RUNNING OFFLINE DEMO · launch biosentinel-x.jar for real host data");
    }, 5000);
  }

  // offline synthetic mode (honest demo — not real capture)
  function startDemo(msg) {
    clearTimeout(demoFallbackT);
    BX.Live && BX.Live.disconnect();
    setActiveMode("sim");
    BX.Engine.setMode("sim");            // running = true
    BX.Engine.start();                   // idempotent loop + awaken
    if (msg) bus.emit("alert", { kind: "info", text: msg });
    setTimeout(() => BX.Engine._inject("port_scan"), 800);
    setTimeout(() => BX.Engine._inject("apt"), 3600);
  }

  // LIVE ↔ DEMO: connect/disconnect the real C++ backend bridge
  bus.on("mode", (mode) => {
    clearTimeout(demoFallbackT);
    if (mode === "live") { BX.Live && BX.Live.connect(); }
    else { BX.Live && BX.Live.disconnect(); }
  });

  // When the live core connects (even AFTER the 5s demo fallback already fired),
  // it wins: cancel the fallback and stop the synthetic sim so demo-only labels
  // (e.g. "SQL Injection", "Zero-Day") can never leak into a LIVE session.
  bus.on("live:up", () => {
    clearTimeout(demoFallbackT);
    setActiveMode("live");
    try { BX.Engine.setMode("live"); } catch (e) {}
  });

  function start() {
    mountAll();
    // keep the shared HOME anchor in sync with the backend's real-location event
    bus.on("home", (h) => { try { if (h) Object.assign(BX.Engine.HOME, h); } catch (e) {} });
    // brand helix easter-egg: click the mark → consciousness muses
    const mark = BX.$("#brand-mark");
    if (mark) mark.addEventListener("click", () =>
      bus.emit("thought", "Someone touched my shell. I felt it. Curious — who observes the observer?"));

    // export a real incident report (backend writes a styled HTML file)
    const exportBtn = BX.$("#btn-export");
    if (exportBtn) exportBtn.addEventListener("click", () => {
      if (BX.Live && BX.Live.connected()) {
        BX.Live.send({ action: "export" });
        bus.emit("alert", { kind: "info", text: "GENERATING INCIDENT REPORT…" });
      } else {
        bus.emit("alert", { kind: "info", text: "EXPORT NEEDS THE LIVE BACKEND" });
      }
    });

    BX.Boot.run(reveal);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();

  // expose for console tinkering
  BX.bus.on("*", (t) => { /* hook point for debugging / future WS bridge */ });
  console.log("%c BIOSENTINEL X %c command center mounted — awaiting awakening ",
    "background:#00ff9f;color:#03050a;font-weight:700", "color:#00e5ff");
})(window.BX);
