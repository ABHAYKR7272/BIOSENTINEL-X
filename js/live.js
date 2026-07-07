/* ===================================================================
   BIOSENTINEL X — live.js
   The bridge to the real C++ backend. In LIVE mode it opens a WebSocket
   to the BIOSENTINEL X engine and re-emits every {type,data} envelope
   onto the same BX.bus the visualizations already listen to — so the
   entire dashboard runs on real backend data with zero viz changes.
   =================================================================== */
(function (BX) {
  "use strict";
  const { bus } = BX;
  let ws = null, want = false, retry = null, url = null;

  function endpoint() {
    const host = location.hostname || "localhost";
    // the backend serves the dashboard AND the WebSocket on the SAME origin/port,
    // so follow the page's port (falls back to 8765 for file:// use).
    const port = location.port || "8765";
    const proto = location.protocol === "https:" ? "wss" : "ws";
    // the backend injects a per-session token into the served page; send it so the
    // server can reject cross-site / unauthorized WebSocket opens (kill/block control).
    const tok = (typeof window.__BSX_TOKEN__ === "string") ? window.__BSX_TOKEN__ : "";
    const q = tok ? ("?token=" + encodeURIComponent(tok)) : "";
    return `${proto}://${host}:${port}/ws${q}`;
  }

  function connect() {
    want = true; url = endpoint();
    // never stack sockets: if one is already connecting/open, keep it; and a
    // dead one must be fully detached so it can't keep emitting onto the bus
    if (ws && ws.readyState <= 1) return;
    if (ws) { try { ws.onmessage = ws.onclose = ws.onerror = null; ws.close(); } catch (_) {} ws = null; }
    try { ws = new WebSocket(url); } catch (e) { scheduleRetry(); return; }
    bus.emit("thought", "Reaching for the BIOSENTINEL X core over the hive link…");

    ws.onopen = () => {
      bus.emit("live:up");          // tell main.js to stop any demo sim — LIVE always wins
      bus.emit("alert", { kind: "bio", text: "LIVE LINK ESTABLISHED — CORE STREAMING" });
      bus.emit("thought", "Live link established. I am now perceiving real backend cognition.");
    };
    ws.onmessage = (e) => {
      let m; try { m = JSON.parse(e.data); } catch (_) { return; }
      if (!m || !m.type) return;
      // mirror live vitals into BX.state so canvases that read it directly
      // (EKG heart/threat, DNA bandwidth readout) animate on real backend data
      if (m.type === "vitals" && m.data && BX.state) {
        const v = m.data;
        for (const k of ["heart", "threat", "load", "health", "bandwidth"])
          if (typeof v[k] === "number") BX.state[k] = v[k];
      }
      bus.emit(m.type, m.data);                     // straight onto the shared bus
    };
    ws.onclose = () => { if (want) scheduleRetry(); };
    ws.onerror = () => { try { ws.close(); } catch (_) {} };
  }

  function scheduleRetry() {
    if (!want) return;
    clearTimeout(retry);
    bus.emit("alert", { kind: "info", text: "LIVE CORE UNREACHABLE — RETRYING (start biosentinel-x.jar)" });
    retry = setTimeout(connect, 3000);
  }

  function disconnect() {
    want = false; clearTimeout(retry);
    if (ws) { try { ws.onmessage = ws.onclose = ws.onerror = null; ws.close(); } catch (_) {} ws = null; }
  }

  // send a user command to the backend (block ip, inject scenario, intensity)
  function send(obj) {
    if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj));
  }

  BX.Live = { connect, disconnect, send, connected: () => !!ws && ws.readyState === 1 };
})(window.BX);
