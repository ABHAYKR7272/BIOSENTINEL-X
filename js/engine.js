/* ===================================================================
   BIOSENTINEL X — engine.js   "THE LIVING CORE"
   A faithful behavioural simulation of the C++ backend engines:
     DNA Sequencer · Quantum Layer · Neural Graph · Synaptic Memory
     Evolution Engine · Consciousness · Precognition · Phantom Matrix
     Hive Mind.
   It generates traffic, sequences it into DNA, runs it through quantum
   superposition + a conscious decision, learns, predicts, and shares
   globally — emitting events on BX.bus that the UI renders.
   Replace this module with a WebSocket feed and the UI is unchanged.
   =================================================================== */
(function (BX) {
  "use strict";
  const { bus, math: M, rng } = BX;

  /* ================================================================ */
  /*  WORLD GEOGRAPHY                                                  */
  /* ================================================================ */
  const HOME = { city: "New Delhi", country: "India", code: "IN", lat: 28.6, lng: 77.2 };
  const GEO = [
    { city: "Moscow", country: "Russia", code: "RU", lat: 55.7, lng: 37.6 },
    { city: "Beijing", country: "China", code: "CN", lat: 39.9, lng: 116.4 },
    { city: "Pyongyang", country: "North Korea", code: "KP", lat: 39.0, lng: 125.7 },
    { city: "Tehran", country: "Iran", code: "IR", lat: 35.7, lng: 51.4 },
    { city: "Kyiv", country: "Ukraine", code: "UA", lat: 50.5, lng: 30.5 },
    { city: "Lagos", country: "Nigeria", code: "NG", lat: 6.5, lng: 3.4 },
    { city: "São Paulo", country: "Brazil", code: "BR", lat: -23.5, lng: -46.6 },
    { city: "Hanoi", country: "Vietnam", code: "VN", lat: 21.0, lng: 105.8 },
    { city: "Jakarta", country: "Indonesia", code: "ID", lat: -6.2, lng: 106.8 },
    { city: "Bucharest", country: "Romania", code: "RO", lat: 44.4, lng: 26.1 },
    { city: "Amsterdam", country: "Netherlands", code: "NL", lat: 52.4, lng: 4.9 },
    { city: "Frankfurt", country: "Germany", code: "DE", lat: 50.1, lng: 8.7 },
    { city: "London", country: "UK", code: "GB", lat: 51.5, lng: -0.1 },
    { city: "New York", country: "USA", code: "US", lat: 40.7, lng: -74.0 },
    { city: "Ashburn", country: "USA", code: "US", lat: 39.0, lng: -77.5 },
    { city: "Singapore", country: "Singapore", code: "SG", lat: 1.35, lng: 103.8 },
    { city: "Tokyo", country: "Japan", code: "JP", lat: 35.7, lng: 139.7 },
    { city: "Seoul", country: "South Korea", code: "KR", lat: 37.6, lng: 127.0 },
    { city: "Sydney", country: "Australia", code: "AU", lat: -33.9, lng: 151.2 },
    { city: "Cape Town", country: "South Africa", code: "ZA", lat: -33.9, lng: 18.4 }
  ];
  // Hive allies (friendly BIOSENTINEL X nodes) — a subset acts as defended nodes
  const HIVE_NODES = [HOME, GEO[10], GEO[12], GEO[13], GEO[15], GEO[16], GEO[18], GEO[6]];

  /* ================================================================ */
  /*  ATTACK PROFILES  — drives DNA composition + danger              */
  /* ================================================================ */
  const PROFILES = {
    normal:        { label: "Benign Traffic", dna: ["INT-", "WEB-", "HUMAN-TIME-"], danger: [0, 1], color: "bio" },
    port_scan:     { label: "Port Scan",       dna: ["EXT-", "SCAN-SEQ-", "HALF-OPEN-", "BOT-TIME-"], danger: [4, 6], color: "amber" },
    brute_force:   { label: "SSH Brute Force", dna: ["EXT-", "SSH-", "RAPID-PORT-", "BOT-TIME-"], danger: [5, 7], color: "amber" },
    ddos:          { label: "DDoS Flood",      dna: ["EXT-", "HIGH-FREQ-", "BURST-", "RST-FLOOD-"], danger: [7, 9], color: "threat" },
    sql_injection: { label: "SQL Injection",   dna: ["EXT-", "WEB-", "SQL-INJ-", "HUMAN-TIME-"], danger: [6, 8], color: "threat" },
    cmd_injection: { label: "Command Inject",  dna: ["EXT-", "WEB-", "CMD-INJ-", "LARGE-PAY-"], danger: [7, 9], color: "threat" },
    xmas_scan:     { label: "XMAS Scan",       dna: ["EXT-", "XMAS-", "FIN-SCAN-", "NULL-PAY-"], danger: [3, 5], color: "amber" },
    zero_day:      { label: "Zero-Day",        dna: ["EXT-", "NEW-IP-", "HIGH-PORT-", "REP-PAY-"], danger: [8, 10], color: "plasma" },
    apt:           { label: "APT — Multi-Stage", dna: ["EXT-", "THREAT-IP-", "CMD-INJ-", "BURST-"], danger: [9, 10], color: "threat" }
  };
  const ATTACK_KEYS = Object.keys(PROFILES).filter(k => k !== "normal");

  // Human-readable meaning for each DNA segment (for the decode panel)
  const SEG_MEANING = {
    "INT-": "internal origin", "EXT-": "external origin", "NEW-IP-": "never-seen source",
    "HIGH-FREQ-": "100+ pkt/min", "THREAT-IP-": "known malicious range",
    "SSH-": "port 22 probe", "WEB-": "port 80/443", "HIGH-PORT-": "ephemeral >10k",
    "SCAN-SEQ-": "sequential ports", "RAPID-PORT-": "rapid multi-port",
    "NULL-PAY-": "empty payload", "LARGE-PAY-": "oversized payload", "REP-PAY-": "repeated payload",
    "SQL-INJ-": "SQL keywords", "CMD-INJ-": "shell commands",
    "BOT-TIME-": "regular interval", "BURST-": "burst pattern", "HUMAN-TIME-": "human cadence",
    "HALF-OPEN-": "SYN no ACK", "RST-FLOOD-": "RST flood", "FIN-SCAN-": "FIN scan", "XMAS-": "FIN+URG+PSH",
    // ---- real-telemetry segment meanings (LIVE mode) ----
    "OUT-": "outbound", "INBOUND-": "inbound to host", "LISTEN-": "listening service",
    "HTTPS-": "TLS web · 443", "HTTP-": "web · 80", "DNS-": "name lookup · 53",
    "SSH-": "SSH · 22", "RDP-": "remote desktop · 3389", "VNC-": "VNC · 5900",
    "SMB-": "file share · 445", "NETBIOS-": "NetBIOS", "MS-RPC-": "RPC", "NTP-": "time · 123",
    "ESTA-": "established", "SYN_SENT-": "connecting", "LISN-": "listening", "LAN-": "local network",
    "SUS-PORT-": "suspicious port", "CTRL-CHAN-": "control channel", "REGULAR-": "regular interval",
    "CALLBACK-": "callback", "MULTI-PORT-": "many ports", "UNRESOLVED-": "no reverse-DNS",
    "OPEN-SVC-": "open service", "MULTI-FLAG-": "multi-signal", "CORRELATED-": "correlated"
  };
  const NUCLEO = "ACGT";

  /* ================================================================ */
  /*  STATE                                                            */
  /* ================================================================ */
  const S = {
    running: false, mode: "sim", intensity: 5,
    uptime: 0, heart: 62, targetHeart: 62, beatPhase: 0,
    health: 1, load: 0.1, threat: 0,                     // 0..1 vitals
    consciousLevel: 4,
    counters: { blocked: 0, attackers: 0, mutations: 0, predictions: 0, packets: 0, honeypotHits: 0 },
    bandwidth: 0,
    seenDNA: new Set(),                                  // synaptic memory (bloom-ish)
    memory: new Map(),                                   // dna -> attack record
    blockedIPs: new Set(),
    attackers: new Map(),                                // ip -> {profile, geo, lastSeen, count}
    honeypot: null,                                      // current engaged attacker session
    predictions: [],
    evolution: { roots: [], byType: new Map() },         // phylogeny
    hiveThreats: []
  };
  BX.state = S;

  /* ================================================================ */
  /*  DNA SEQUENCER                                                    */
  /* ================================================================ */
  function randomIP(external = true) {
    if (!external) return `10.0.${rng.int(0,255)}.${rng.int(1,254)}`;
    return `${rng.int(11,223)}.${rng.int(0,255)}.${rng.int(0,255)}.${rng.int(1,254)}`;
  }
  function baseHelix(len) {
    let s = ""; for (let i = 0; i < len; i++) s += NUCLEO[rng.int(0, 3)]; return s;
  }
  function sequence(profileKey, geo, ip) {
    const p = PROFILES[profileKey];
    const segs = p.dna.slice();
    // zero-day mutates: inject a novel synthetic segment
    if (profileKey === "zero_day" && rng.chance(0.6)) segs.splice(2, 0, "X" + baseHelix(2) + "-");
    const danger = profileKey === "normal" ? rng.int(0,1) : rng.int(p.danger[0], p.danger[1]);
    const mal = profileKey === "normal" ? rng.range(0, 0.18) : M.clamp(danger / 10 + rng.range(-0.08, 0.08), 0, 1);
    const seq = baseHelix(4) + "-" + segs.join("") + baseHelix(3);
    return {
      id: BX.uid("dna"),
      profile: profileKey, label: p.label, color: p.color,
      segments: segs, sequence: seq,
      malicious: mal, danger,
      ip, geo, ts: Date.now()
    };
  }

  /* ================================================================ */
  /*  QUANTUM LAYER — Schrödinger's Firewall                           */
  /*  Build a superposition of {safe, malicious, mutation-carrier}     */
  /*  then collapse on observation to the highest-probability state.   */
  /* ================================================================ */
  function superpose(dna) {
    const mal = dna.malicious;
    let pMal = mal, pSafe = (1 - mal) * 0.9, pMut = M.clamp(0.12 + (dna.profile === "zero_day" ? 0.3 : 0), 0, 0.5) * mal;
    const sum = pMal + pSafe + pMut || 1;
    pMal /= sum; pSafe /= sum; pMut /= sum;
    const states = [
      { name: "SAFE", p: pSafe, color: "bio" },
      { name: "MALICIOUS", p: pMal, color: "threat" },
      { name: "MUTATION", p: pMut, color: "plasma" }
    ];
    // collapse
    const r = rng.next(); let acc = 0, collapsed = states[0];
    for (const st of states) { acc += st.p; if (r <= acc) { collapsed = st; break; } }
    // highest-probability still wins the "verdict" (deterministic firewall ruling)
    const verdict = states.slice().sort((a, b) => b.p - a.p)[0];
    return { states, collapsed, verdict };
  }

  /* ================================================================ */
  /*  EVOLUTION ENGINE — mutation + strain detection                   */
  /* ================================================================ */
  function similarity(a, b) {
    // crude longest-common-subsequence ratio over segment arrays
    const m = a.length, n = b.length, dp = Array.from({ length: m + 1 }, () => new Int16Array(n + 1));
    for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++)
      dp[i][j] = a[i-1] === b[j-1] ? dp[i-1][j-1] + 1 : Math.max(dp[i-1][j], dp[i][j-1]);
    return dp[m][n] / Math.max(m, n);
  }
  function analyzeMutation(dna) {
    let best = null, bestSim = 0;
    for (const rec of S.memory.values()) {
      if (rec.profile !== dna.profile && rng.chance(0.5)) continue;
      const sim = similarity(dna.segments, rec.segments);
      if (sim > bestSim) { bestSim = sim; best = rec; }
    }
    if (!best) return { type: "novel", sim: 0, parent: null };
    if (bestSim >= 0.999) return { type: "known", sim: bestSim, parent: best };
    if (bestSim >= 0.70) {
      S.counters.mutations++;
      const changed = dna.segments.filter(s => !best.segments.includes(s));
      registerEvolution(best, dna, bestSim);
      bus.emit("mutation", { parent: best.label, child: dna.label, sim: bestSim, changed });
      return { type: bestSim > 0.88 ? "minor" : "major", sim: bestSim, parent: best, changed };
    }
    return { type: "strain", sim: bestSim, parent: best };
  }
  function registerEvolution(parent, dna, sim) {
    const node = { id: dna.id, label: dna.label, profile: dna.profile, sim, ts: dna.ts, children: [] };
    if (!S.evolution.byType.has(dna.profile)) {
      S.evolution.byType.set(dna.profile, node); S.evolution.roots.push(node);
    } else {
      const root = S.evolution.byType.get(dna.profile);
      (root.children.length < 8 ? root : rng.pick([root, ...root.children])).children.push(node);
    }
    bus.emit("evolution", S.evolution);
  }

  /* ================================================================ */
  /*  CONSCIOUSNESS — decisions with reasons + an inner monologue       */
  /* ================================================================ */
  const DECISIONS = ["block", "honeypot", "isolate", "monitor"];
  function decide(dna, quantum, mutation) {
    const d = dna.danger, conf = M.clamp(dna.malicious * 0.7 + (quantum.verdict.p) * 0.3, 0, 1);
    let action, reason;
    if (S.blockedIPs.has(dna.ip)) { action = "block"; reason = `Source ${dna.ip} already on permanent blocklist.`; }
    else if (dna.profile === "zero_day" || mutation.type === "strain") {
      action = "honeypot";
      reason = `Unrecognised ${mutation.type === "strain" ? "strain" : "signature"} (sim ${(mutation.sim*100|0)}%). Routing to Phantom Matrix to harvest its technique rather than blind-blocking.`;
    } else if (d >= 8) { action = "block"; reason = `Danger ${d}/10, verdict ${quantum.verdict.name} @ ${(quantum.verdict.p*100|0)}%. Immediate block — no tolerance.`; }
    else if (d >= 5) { action = rng.chance(0.45) ? "honeypot" : "block"; reason = `Danger ${d}/10. ${action === "honeypot" ? "Deceiving rather than alerting the attacker." : "Severing the connection."}`; }
    else if (d >= 2) { action = "monitor"; reason = `Low danger ${d}/10. Watching — confidence ${(conf*100|0)}% not high enough to act.`; }
    else { action = "monitor"; reason = `Benign cadence detected. Trust preserved.`; }

    // Level-4 self-awareness: occasionally doubt & override itself
    let doubt = null;
    if (rng.chance(0.16) && action !== "block") {
      doubt = `Re-evaluating prior choice — a similar packet 3 cycles ago slipped through. Hardening to BLOCK.`;
      action = "block";
    }
    return { action, reason, confidence: conf, doubt, level: S.consciousLevel };
  }

  const THOUGHTS_IDLE = [
    "All synapses nominal. Trust gradients stable across the mesh.",
    "Rotating defense strategies — unpredictability is itself a defense.",
    "Auditing my own decision tree… 0 contradictions found.",
    "I am aware that I am watching. The watching changes what I see.",
    "Pre-arming filters for the futures I consider most probable.",
    "Memory consolidation pass complete. No false negatives detected.",
    "Curious: attack cadence resembles a pattern I have not named yet."
  ];
  function think(t) { bus.emit("thought", t); pushThought(t); }
  const thoughtLog = [];
  function pushThought(t) { thoughtLog.push({ t, ts: Date.now() }); if (thoughtLog.length > 60) thoughtLog.shift(); }

  /* ================================================================ */
  /*  PRECOGNITION — extrapolate the next wave                         */
  /* ================================================================ */
  function repredict() {
    const counts = {};
    for (const rec of S.memory.values()) counts[rec.profile] = (counts[rec.profile] || 0) + rec.count;
    const total = Object.values(counts).reduce((a, b) => a + b, 0) || 1;
    const preds = ATTACK_KEYS.map(k => {
      const base = (counts[k] || 0) / total;
      const trend = base * (0.6 + rng.range(0, 0.8)) + (k === "zero_day" ? 0.05 : 0);
      const prob = M.clamp(trend + rng.range(-0.05, 0.12), 0.02, 0.97);
      return {
        type: k, label: PROFILES[k].label, color: PROFILES[k].color,
        probability: prob,
        eta: `${rng.int(1, 24)}h`,
        reason: `${PROFILES[k].label} frequency trending ${base > 0.15 ? "up" : "flat"}; extrapolated from ${counts[k]||0} priors.`
      };
    }).sort((a, b) => b.probability - a.probability).slice(0, 6);
    S.predictions = preds;
    S.counters.predictions = preds.length;
    bus.emit("prediction", preds);
  }

  /* ================================================================ */
  /*  PHANTOM MATRIX — infinite honeypot descent                       */
  /* ================================================================ */
  const PHANTOM_OS = ["LINUX·UBUNTU", "DEBIAN", "WIN·SERVER", "FREEBSD", "MACOS"];
  const PHANTOM_ACTIONS = ["ls -la /", "cat /etc/passwd", "sudo -l", "wget payload.sh", "cd /var/www",
    "mysql -u root", "nc -lvp 4444", "find / -perm -4000", "cat shadow", "ssh admin@db", "curl c2.host"];
  function engageHoneypot(dna) {
    S.counters.honeypotHits++;
    S.honeypot = { ip: dna.ip, geo: dna.geo, depth: 0, os: rng.pick(PHANTOM_OS), actions: [], skill: 0, started: Date.now() };
    bus.emit("honeypot:engage", S.honeypot);
    think(`Phantom Matrix engaged for ${dna.ip}. Generating fake ${S.honeypot.os} layer 1. The maze has no exit.`);
  }
  function stepHoneypot() {
    if (!S.honeypot) return;
    const hp = S.honeypot;
    if (rng.chance(0.5)) {
      const act = rng.pick(PHANTOM_ACTIONS);
      hp.depth += rng.chance(0.55) ? 1 : 0;
      hp.skill = M.clamp(hp.skill + (/passwd|shadow|4000|c2|payload/.test(act) ? 0.12 : 0.04), 0, 1);
      hp.actions.push({ act, depth: hp.depth, os: hp.os });
      if (hp.actions.length > 40) hp.actions.shift();
      bus.emit("honeypot:action", { ip: hp.ip, act, depth: hp.depth, os: hp.os, skill: hp.skill });
    }
    if (hp.depth > 18 || rng.chance(0.02)) {       // attacker "gives up" / we eject
      bus.emit("honeypot:eject", { ip: hp.ip, depth: hp.depth, actions: hp.actions.length, skill: hp.skill });
      think(`Attacker ${hp.ip} exhausted after ${hp.actions.length} actions across ${hp.depth} fake layers. Full technique profile harvested.`);
      S.honeypot = null;
    }
  }

  /* ================================================================ */
  /*  HIVE MIND — global propagation + R0                              */
  /* ================================================================ */
  function shareWithHive(dna, action) {
    const threat = {
      id: dna.id, dna: dna.sequence, label: dna.label, origin: dna.geo, severity: dna.danger / 10,
      reporting: [HOME.code], ts: Date.now()
    };
    S.hiveThreats.push(threat); if (S.hiveThreats.length > 40) S.hiveThreats.shift();
    // epidemic spread: each tick more allied nodes "learn" the signature
    const r0 = (2.4 + dna.danger / 10 * 2.2).toFixed(1);
    bus.emit("hive:share", { threat, r0, nodes: HIVE_NODES, home: HOME });
    return r0;
  }

  /* ================================================================ */
  /*  PACKET PIPELINE — mirrors main.cpp set_packet_handler            */
  /* ================================================================ */
  function processPacket(profileKey) {
    const isAtk = profileKey !== "normal";
    const geo = isAtk ? rng.pick(GEO) : HOME;
    const ip = profileKey === "normal" && rng.chance(0.5) ? randomIP(false) : randomIP(true);
    const dna = sequence(profileKey, geo, ip);
    S.counters.packets++;
    S.bandwidth = M.lerp(S.bandwidth, 200 + S.intensity * 600 + (isAtk ? 800 : 0), 0.2);

    const quantum = superpose(dna);
    bus.emit("packet", { dna, quantum });               // DNA stream + quantum viz

    if (!isAtk && rng.chance(0.85)) {                    // most benign traffic: just flows
      return;
    }

    // 1) synaptic memory — seen before?
    const known = S.seenDNA.has(dna.sequence);
    // 2) mutation analysis
    const mutation = analyzeMutation(dna);
    // 3) conscious decision
    const decision = decide(dna, quantum, mutation);
    const blocked = decision.action === "block" || decision.action === "isolate";

    // 4) execute
    if (decision.action === "honeypot" && !S.honeypot) engageHoneypot(dna);
    if (blocked) { S.counters.blocked++; S.blockedIPs.add(dna.ip); }

    // 5) learn
    const rec = S.memory.get(dna.sequence) || { ...dna, count: 0 };
    rec.count++; rec.lastSeen = Date.now(); S.memory.set(dna.sequence, rec);
    S.seenDNA.add(dna.sequence);
    if (!S.attackers.has(dna.ip)) S.attackers.set(dna.ip, { profile: profileKey, geo, count: 0, first: Date.now() });
    S.attackers.get(dna.ip).count++;
    S.counters.attackers = S.attackers.size;

    // 6) share globally
    const r0 = shareWithHive(dna, decision.action);

    // 7) broadcast the threat + reasoning + globe arc
    if (isAtk) {
      bus.emit("threat", {
        ip: dna.ip, label: dna.label, profile: profileKey, color: dna.color,
        danger: dna.danger, action: decision.action, blocked, known,
        geo, dna: dna.sequence, ts: dna.ts, confidence: decision.confidence,
        mutation: mutation.type
      });
      bus.emit("globe:arc", {
        from: geo, to: HOME, severity: dna.danger / 10,
        action: decision.action, label: dna.label
      });
      think((decision.doubt ? decision.doubt + " " : "") + decision.reason);
    }

    // vitals respond to danger
    S.threat = M.lerp(S.threat, M.clamp(S.threat + dna.danger / 28, 0, 1), 0.5);
    S.targetHeart = 60 + S.threat * 64;
  }

  /* ================================================================ */
  /*  TRAFFIC GENERATOR — scenario weighting by intensity              */
  /* ================================================================ */
  let burst = null;
  function spawnScenario() {
    // chance of launching a coordinated multi-packet attack scenario
    const atkChance = 0.06 + S.intensity * 0.05;
    if (!burst && rng.chance(atkChance)) {
      // DEMO only emits categories the REAL backend can also genuinely detect from
      // connection telemetry — no payload-content fiction (SQL/cmd injection, XMAS, zero-day).
      const key = rng.chance(0.5) ? rng.pick(["port_scan", "brute_force"])
                                  : rng.pick(["ddos", "apt"]);
      const n = key === "ddos" ? rng.int(12, 30) : key === "apt" ? rng.int(5, 9) : rng.int(3, 8);
      burst = { key, left: n };
      if (PROFILES[key].danger[1] >= 8)
        bus.emit("alert", { kind: "threat", text: `${PROFILES[key].label.toUpperCase()} DETECTED — ${n} VECTORS` });
    }
  }
  function tickTraffic(dt) {
    spawnScenario();
    if (burst) {
      processPacket(burst.key);
      if (--burst.left <= 0) burst = null;
    } else {
      // ambient benign traffic + occasional lone probe
      processPacket(rng.chance(0.82) ? "normal" : rng.pick(ATTACK_KEYS));
    }
  }

  /* ================================================================ */
  /*  VITALS + HEARTBEAT  (drives the EKG + breathing rate)            */
  /* ================================================================ */
  let breathAcc = 0;
  function tickVitals(dt) {
    S.threat = M.lerp(S.threat, S.threat * 0.96, 1);        // decay calm
    S.load = M.clamp(0.08 + S.bandwidth / 6000 + (S.honeypot ? 0.15 : 0), 0, 1);
    S.health = M.clamp(1 - S.threat * 0.4 - (S.counters.attackers > 30 ? 0.1 : 0), 0.4, 1);
    S.heart = M.lerp(S.heart, S.targetHeart, 0.04);
    S.targetHeart = M.lerp(S.targetHeart, 60, 0.01);
    // breathing speed follows heart rate (throttled — a per-frame style write
    // forced a style recalc every frame; the brand-mark glow only needs ~1Hz)
    breathAcc += dt;
    if (breathAcc >= 1) {
      breathAcc = 0;
      const breath = M.map(S.heart, 60, 130, 5, 2.2);
      document.documentElement.style.setProperty("--breath", breath.toFixed(2) + "s");
    }
    bus.emit("vitals", {
      health: S.health, load: S.load, threat: S.threat, heart: S.heart,
      mem: S.memory.size, attackers: S.counters.attackers, level: S.consciousLevel
    });
  }

  /* ================================================================ */
  /*  SLOW CADENCES                                                    */
  /* ================================================================ */
  let predClock = 0, thoughtClock = 0, hpClock = 0, secClock = 0;
  function slowTick(dt) {
    predClock += dt; thoughtClock += dt; hpClock += dt; secClock += dt;
    if (secClock >= 1) { secClock = 0; S.uptime++; bus.emit("uptime", S.uptime); }
    if (predClock >= 4) { predClock = 0; repredict(); }
    if (hpClock >= 0.7) { hpClock = 0; stepHoneypot(); }
    if (thoughtClock >= 5 + rng.range(0, 4)) { thoughtClock = 0; if (!S.honeypot) think(rng.pick(THOUGHTS_IDLE)); }
  }

  /* ================================================================ */
  /*  MASTER CLOCK                                                     */
  /* ================================================================ */
  let acc = 0;
  function frame(dt) {
    if (!S.running) return;
    tickVitals(dt);
    slowTick(dt);
    // packet rate scales with intensity (≈ 3..40 pkt/s)
    const rate = 3 + S.intensity * 4;
    acc += dt * rate;
    let guard = 0;
    while (acc >= 1 && guard++ < 60) { tickTraffic(dt); acc -= 1; }
    bus.emit("stats", S.counters);
  }

  /* ================================================================ */
  /*  PUBLIC API                                                       */
  /* ================================================================ */
  BX.Engine = {
    /** register the sim master clock exactly once; it no-ops while paused */
    ensureLoop() { if (!S._looped) { S._looped = true; BX.onFrame(frame); } },
    start() {
      this.ensureLoop();
      if (S.running) return;
      S.running = true;
      repredict();
      think("Neural core online. I am awake. Beginning continuous immune surveillance.");
      bus.emit("alert", { kind: "bio", text: "ORGANISM AWAKENED — IMMUNE SURVEILLANCE ACTIVE" });
    },
    setMode(mode) {
      S.mode = mode;
      S.running = (mode !== "live");      // pause internal sim in LIVE; the WS bridge drives the bus
      bus.emit("mode", mode);
      think(mode === "live"
        ? "Switching to LIVE — yielding cognition to the C++ core over the hive link."
        : "Returned to SIMULATION. Replaying the threat landscape internally.");
    },
    setIntensity(v) { S.intensity = M.clamp(v, 1, 10); think(`Threat intensity dial set to ${S.intensity}/10. Adjusting vigilance.`); },
    /** operator-triggered attack scenario — drives the full pipeline */
    _inject(key) {
      if (!PROFILES[key]) return;
      const n = key === "ddos" ? rng.int(14, 28) : key === "apt" ? rng.int(5, 9) : rng.int(4, 9);
      burst = { key, left: n };
      if (PROFILES[key].danger[1] >= 8) bus.emit("alert", { kind: "threat", text: `${PROFILES[key].label.toUpperCase()} — MANUAL INJECT (${n} VECTORS)` });
      think(`Operator injected a ${PROFILES[key].label} scenario. Engaging full immune response.`);
    },
    blockIP(ip) { S.blockedIPs.add(ip); S.counters.blocked++; bus.emit("alert", { kind: "threat", text: `MANUAL BLOCK · ${ip}` }); think(`Operator override: ${ip} permanently severed.`); },
    sendToHoneypot(ip) { engageHoneypot({ ip, geo: rng.pick(GEO) }); },
    getThoughts: () => thoughtLog,
    GEO, HOME, HIVE_NODES, PROFILES, SEG_MEANING
  };

})(window.BX);
