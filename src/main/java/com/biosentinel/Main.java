package com.biosentinel;

import com.biosentinel.core.Json;
import com.biosentinel.model.Attck;
import com.biosentinel.engine.Anomaly;
import com.biosentinel.engine.Consciousness;
import com.biosentinel.engine.DnaSequencer;
import com.biosentinel.engine.EvolutionEngine;
import com.biosentinel.engine.NeuralGraph;
import com.biosentinel.engine.Precognition;
import com.biosentinel.engine.SynapticMemory;
import com.biosentinel.model.Flow;
import com.biosentinel.model.Geo;
import com.biosentinel.model.MutationReport;
import com.biosentinel.model.PacketDNA;
import com.biosentinel.model.Prediction;
import com.biosentinel.model.QuantumState;
import com.biosentinel.model.Verdict;
import com.biosentinel.model.World;
import com.biosentinel.net.Classifier;
import com.biosentinel.net.GeoIP;
import com.biosentinel.net.Honeypot;
import com.biosentinel.net.HostLocation;
import com.biosentinel.net.NetMonitor;
import com.biosentinel.net.ReverseDns;
import com.biosentinel.net.ThreatIntel;
import com.biosentinel.server.WebSocketServer;
import com.biosentinel.store.IncidentLog;
import com.biosentinel.store.MemoryStore;
import com.biosentinel.sys.DnsCacheMonitor;
import com.biosentinel.sys.EventLogMonitor;
import com.biosentinel.sys.PersistenceScanner;
import com.biosentinel.sys.PostureMonitor;
import com.biosentinel.sys.Responder;
import com.biosentinel.sys.SystemMonitor;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * BIOSENTINEL X — orchestrator (Java backend).
 *
 * <p>Watches THIS machine's own real network activity via the OS — real TCP
 * flows ({@code netstat}), real bandwidth, real process owners, real reverse-DNS
 * + allocation geo — classifies every flow with genuine heuristics, sequences it
 * into DNA, learns/evolves/predicts, traps real probes in a real decoy honeypot,
 * monitors host metabolism, processes, the Event Log, autostart persistence and
 * the DNS cache, and streams the {type,data} event envelopes the dashboard
 * renders. One process serves the dashboard AND the live data on one port.
 *
 * <p>Everything is real telemetry — there is no synthetic data path.
 */
public final class Main {
    /* ---- shared state ---- */
    private WebSocketServer server;
    private final SynapticMemory memory = new SynapticMemory();
    private final DnaSequencer sequencer = new DnaSequencer();
    private final EvolutionEngine evolution = new EvolutionEngine(memory);
    private final NeuralGraph neural = new NeuralGraph();
    private final Consciousness mind = new Consciousness();
    private final Precognition precog = new Precognition(memory);
    private final Anomaly anomaly = new Anomaly();   // EWMA/z-score behavioural baselining

    private final NetMonitor netmon = new NetMonitor();
    private final GeoIP geoip = new GeoIP();
    private final ReverseDns rdns = new ReverseDns();
    private final Classifier clf = new Classifier();
    private final Honeypot pot = new Honeypot();
    private ThreatIntel intel;   // public-blocklist cross-reference (assigned once the data dir is known)

    private final SystemMonitor sysmon = new SystemMonitor();
    private final EventLogMonitor evlog = new EventLogMonitor();
    private final PersistenceScanner persist = new PersistenceScanner();
    private final DnsCacheMonitor dnscache = new DnsCacheMonitor();
    private final PostureMonitor posture = new PostureMonitor();

    private Responder responder;
    private MemoryStore memStore;
    private IncidentLog incidents;

    private final Set<String> attackerIps = ConcurrentHashMap.newKeySet();
    private final Set<String> blockedIps = ConcurrentHashMap.newKeySet();
    private final Map<String, Attck.Technique> seenTech = new ConcurrentHashMap<>();   // ATT&CK id -> technique
    private final Map<String, Long> techCount = new ConcurrentHashMap<>();              // ATT&CK id -> hit count
    private final Map<String, Long> lastAnomaly = new ConcurrentHashMap<>();            // per-process anomaly cooldown
    private final AtomicLong cBlocked = new AtomicLong(), cAttackers = new AtomicLong(),
        cMutations = new AtomicLong(), cPredictions = new AtomicLong(),
        cPackets = new AtomicLong(), cHoneypot = new AtomicLong(), uptime = new AtomicLong();

    private volatile double bandwidth = 0;
    private final Object vlock = new Object();
    private double vThreat = 0, vLoad = 0.1, vHealth = 1, heart = 62;
    private volatile SystemMonitor.HostVitals lastHost;
    private volatile String lastPostureJson = "";   // cached so a freshly-connected dashboard shows it instantly

    private boolean useHoneypot = true, enforce = false, withEvents = true, withHost = true;
    private boolean trace = false;
    private boolean securityNoteSent = false;
    private int refreshIdx = 0;

    // real host location (resolved from public IP)
    private volatile String publicIp = "", isp = "", region = "";
    private boolean locReported = false;

    private ScheduledExecutorService netExec;    // single-thread: serializes all classifier/netmon access
    private ScheduledExecutorService sysExec;    // host + SIEM collectors (may block on OS commands)
    private ScheduledExecutorService beatExec;   // dedicated 1s heartbeat: vitals/stats/predictions — NEVER
                                                 // shares a thread with blocking collectors, so the dashboard
                                                 // stream can't be starved by a slow PowerShell run

    public static void main(String[] args) { new Main().run(args); }

    private void run(String[] args) {
        trace = System.getenv("BSX_TRACE") != null;
        System.setProperty("java.net.useSystemProxies", "true");   // honour a corporate proxy if present
        int port = 8765, pollMs = 900;
        String web = ".", data = "bsx-data", bind = "127.0.0.1";
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--port"        -> { if (i + 1 < args.length) port = parseInt(args[++i], 8765); }
                case "--web"         -> { if (i + 1 < args.length) web = args[++i]; }
                case "--poll"        -> { if (i + 1 < args.length) pollMs = parseInt(args[++i], 900); }
                case "--data"        -> { if (i + 1 < args.length) data = args[++i]; }
                case "--bind"        -> { if (i + 1 < args.length) bind = args[++i]; }
                case "--listen-all"  -> bind = "0.0.0.0";
                case "--enforce"     -> enforce = true;
                case "--no-honeypot" -> useHoneypot = false;
                case "--no-events"   -> withEvents = false;
                case "--no-host"     -> withHost = false;
                default -> { /* ignore unknown */ }
            }
        }

        responder = new Responder(enforce);
        memStore = new MemoryStore(data);
        incidents = new IncidentLog(data);

        intel = new ThreatIntel(data);
        int intelN = intel.loadCache();      // instant, offline; a live sync follows shortly after boot
        clf.setIntel(intel);

        int restored = memStore.load(memory);
        blockedIps.addAll(memStore.loadBlocked());

        String sessionToken = genToken();
        server = new WebSocketServer(bind, port, web, sessionToken);
        server.setCommandHandler(this::onCommand);
        server.setConnectHandler(() -> { if (netExec != null) netExec.submit(safe(this::replayOnConnect)); });
        if (!server.start()) { System.err.println("[FATAL] could not bind port " + port); return; }

        rdns.start();
        if (useHoneypot) pot.start();

        StringBuilder hp = new StringBuilder();
        for (int p : pot.ports()) hp.append(hp.length() == 0 ? "" : ",").append(p);

        System.out.println("""

  BIOSENTINEL X  ::  LIVING CYBER-IMMUNE SYSTEM  (Java)
  ------------------------------------------------------""");
        System.out.println("  Mode                  : LIVE - real host network + system telemetry");
        System.out.println("  Dashboard + WebSocket : http://" + (bind.equals("0.0.0.0") ? "localhost" : bind) + ":" + port);
        System.out.println("  Bind / exposure       : " + bind + (bind.equals("127.0.0.1")
            ? " (localhost only - safe default)"
            : " (REACHABLE on the network - only use on a trusted LAN)"));
        System.out.println("  Control auth          : ON - kill/block require the session token (served into the dashboard automatically)");
        System.out.println("  Web root              : " + web);
        System.out.println("  Source                : OS connection table + interface counters + Event Log (no driver)");
        System.out.println("  Honeypot decoys       : " + (hp.length() == 0 ? "(none bound)" : hp));
        System.out.println("  Enforcement           : " + (enforce ? "ON (real Windows Firewall block rules)" : "OFF (watch-list only; pass --enforce)"));
        System.out.println("  Immune memory         : " + restored + " strands restored, " + blockedIps.size() + " blocklist entries");
        System.out.println("  Threat intelligence   : " + intelN + " cached indicators (auto-refreshing from free public feeds)");
        System.out.println("  Press Ctrl+C to stop.\n");

        emit("alert", Json.obj().str("kind", "bio").str("text", "ORGANISM AWAKENED - WATCHING REAL HOST NETWORK").done());
        emitThought("Live host telemetry online. I am now perceiving this machine's real network, processes, and system events — every connection, owner, and remote endpoint.");

        Runtime.getRuntime().addShutdownHook(new Thread(this::shutdown));

        netExec = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "bsx-net"));
        sysExec = Executors.newScheduledThreadPool(2, r -> daemon(r, "bsx-sys"));
        beatExec = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "bsx-beat"));

        // --- network / classifier pipeline (all on the single netExec thread) ---
        netExec.scheduleWithFixedDelay(safe(this::netPoll), 200, pollMs, TimeUnit.MILLISECONDS);
        netExec.scheduleWithFixedDelay(safe(this::drainHoneypot), 500, 500, TimeUnit.MILLISECONDS);
        netExec.scheduleWithFixedDelay(safe(this::refreshEndpoints), 2500, 4000, TimeUnit.MILLISECONDS);
        netExec.scheduleWithFixedDelay(safe(this::idleReflection), 8000, 8000, TimeUnit.MILLISECONDS);

        // --- dashboard heartbeat: vitals / stats / predictions (dedicated thread) ---
        beatExec.scheduleWithFixedDelay(safe(this::tickVitals), 1000, 1000, TimeUnit.MILLISECONDS);
        beatExec.scheduleWithFixedDelay(safe(this::tickPredictions), 3000, 4000, TimeUnit.MILLISECONDS);
        beatExec.scheduleWithFixedDelay(safe(() -> memStore.save(memory, blockedIps)), 30000, 30000, TimeUnit.MILLISECONDS);

        // --- host + SIEM collectors (each spawns an OS tool — kept at relaxed
        //     cadences so the backend stays feather-light on CPU; these datasets
        //     change slowly, the dashboard still feels perfectly live) ---
        if (withHost) {
            sysExec.scheduleWithFixedDelay(safe(this::tickCensus), 1500, 10000, TimeUnit.MILLISECONDS);
            sysExec.scheduleWithFixedDelay(safe(this::tickSuspicious), 5000, 20000, TimeUnit.MILLISECONDS);
        }
        if (withEvents) {
            sysExec.scheduleWithFixedDelay(safe(this::tickDns), 4000, 30000, TimeUnit.MILLISECONDS);
            sysExec.scheduleWithFixedDelay(safe(this::tickPersistence), 6000, 60000, TimeUnit.MILLISECONDS);
            sysExec.scheduleWithFixedDelay(safe(this::tickEventLog), 8000, 30000, TimeUnit.MILLISECONDS);
            sysExec.scheduleWithFixedDelay(safe(this::tickPosture), 8000, 300000, TimeUnit.MILLISECONDS);   // posture changes slowly → every 5 min
        }
        // anchor the globe to this host's REAL public-IP location, refreshed hourly
        sysExec.scheduleWithFixedDelay(safe(this::resolveLocation), 0, 3600, TimeUnit.SECONDS);
        // sync the free public threat-intel blocklists (first sync shortly after boot, then hourly)
        sysExec.scheduleWithFixedDelay(safe(this::syncIntel), 2, 3600, TimeUnit.SECONDS);

        // keep the main thread alive
        try { Thread.currentThread().join(); } catch (InterruptedException ignored) { }
    }

    /* ==========================  network pipeline  ========================== */
    private void netPoll() {
        bandwidth = netmon.bandwidthBps();
        List<Flow> flows = netmon.poll();
        final int MAXPP = 80;
        if (flows.size() > MAXPP)
            emit("alert", Json.obj().str("kind", "info").str("text",
                "Sampling " + MAXPP + " of " + flows.size() + " new connections this tick").done());
        int n = 0;
        long now = System.currentTimeMillis();
        for (Flow f : flows) { if (n++ >= MAXPP) break; processFlow(f, now); }

        // behavioural anomaly: a per-process burst of new external connections this tick
        Map<String, Integer> perProc = new java.util.HashMap<>();
        for (Flow f : flows)
            if (!f.listening && !f.remotePrivate && f.process != null && !f.process.isEmpty())
                perProc.merge(f.process, 1, Integer::sum);
        for (Map.Entry<String, Integer> e : perProc.entrySet()) {
            Anomaly.Signal sig = anomaly.observe(e.getKey(), e.getValue());
            if (sig != null && now - lastAnomaly.getOrDefault(e.getKey(), 0L) > 60_000) {
                lastAnomaly.put(e.getKey(), now);
                String note = e.getKey() + " opened " + (int) sig.value() + " new external connections in one tick "
                    + "(baseline ~" + String.format(java.util.Locale.ROOT, "%.1f", sig.mean())
                    + ", z=" + String.format(java.util.Locale.ROOT, "%.1f", sig.z()) + ").";
                secAlert("anomaly", 6, "Behavioural anomaly: " + e.getKey(), note, Json.obj().done());
                mind.think("Behavioural anomaly - " + note);
                recordTech("anomaly");
                raiseThreat(0.12);
            }
        }
    }

    private void processFlow(Flow f, long t) {
        String sourceIp = f.listening ? f.localIp : f.remoteIp;
        int destPort = f.listening ? f.localPort : f.remotePort;
        Geo g = geoip.lookup(sourceIp);
        String host = rdns.lookup(sourceIp);

        Verdict v = clf.classify(f, g, host, t, true);
        PacketDNA d = sequencer.sequenceReal(sourceIp, destPort, f.process, g, t, v.profile, v.danger, v.malicious, v.segments);
        cPackets.incrementAndGet();
        emit("packet", Json.obj().raw("dna", dnaJson(d)).raw("quantum", quantumJson(d)).done());

        boolean external = !f.remotePrivate && !f.listening;
        boolean flagged = v.danger >= 2 || f.listening || !v.profile.equals("normal");

        boolean already = blockedIps.contains(sourceIp);
        String act;
        if (already) act = "block";
        else if (f.listening) act = "monitor";
        else if (v.danger >= 8) act = "block";
        else if (v.danger >= 5) act = "isolate";
        else act = "monitor";
        boolean blocked = act.equals("block") || act.equals("isolate");

        boolean known = memory.hasSeenBefore(d.sequence) || already;
        MutationReport mut = evolution.analyze(d);
        if (blocked) { cBlocked.incrementAndGet(); if (blockedIps.add(sourceIp) && enforce) responder.firewallBlock(sourceIp); }
        neural.processConnection(sourceIp, "CORE", v.danger);
        memory.memorize(d, blocked);
        boolean isMut = mut.type.equals("minor") || mut.type.equals("major") || mut.type.equals("strain");
        if (isMut) cMutations.incrementAndGet();
        if (flagged && external && attackerIps.add(sourceIp)) cAttackers.incrementAndGet();

        if (external)
            emit("hive:share", Json.obj().str("code", g.code()).str("country", g.country()).str("label", v.service)
                .num("severity", v.danger / 10.0).num("reach", clf.distinctCountries()).num("total", clf.distinctRemotes()).done());

        if (flagged) {
            mind.think(v.reason);
            Attck.Technique tq = Attck.forKey(d.profile);
            recordTech(d.profile);
            emit("threat", Json.obj().str("ip", sourceIp).str("label", d.label).str("profile", d.profile)
                .str("color", d.color).num("danger", d.dangerLevel).str("action", act)
                .bool("blocked", blocked).bool("known", known).raw("geo", g.json())
                .str("dna", d.sequence).num("ts", d.timestamp).num("confidence", v.malicious)
                .str("mutation", mut.type).str("process", f.process)
                .str("host", host).str("service", v.service)
                .str("attckId", tq.id()).str("attckName", tq.name()).str("tactic", tq.tactic())
                .str("direction", v.direction).done());
            emitThought(v.reason);
            incidents.add(new IncidentLog.Incident(t, sourceIp, d.label, d.profile, d.dangerLevel,
                act, g.country(), f.process, v.service, v.reason));
            if (!f.listening) raiseThreat(d.dangerLevel / 28.0);
            if (isMut)
                emit("mutation", Json.obj().str("parent", mut.parentLabel).str("child", d.label).num("sim", mut.similarity).done());
        }
        if (external)
            emit("globe:arc", Json.obj().raw("from", g.json()).raw("to", World.HOME.json())
                .num("severity", d.dangerLevel / 10.0).str("action", flagged ? act : "monitor").str("label", d.profile).done());
    }

    private void refreshEndpoints() {
        List<Flow> cur = netmon.currentExternal(200);
        if (cur.isEmpty()) return;
        long t = System.currentTimeMillis();
        for (int i = 0; i < 6; i++) {
            Flow f = cur.get((refreshIdx++ % cur.size()));
            Geo g = geoip.lookup(f.remoteIp);
            String host = rdns.lookup(f.remoteIp);
            Verdict v = clf.classify(f, g, host, t, false);
            PacketDNA d = sequencer.sequenceReal(f.remoteIp, f.remotePort, f.process, g, t, v.profile, v.danger, v.malicious, v.segments);
            emit("packet", Json.obj().raw("dna", dnaJson(d)).raw("quantum", quantumJson(d)).done());
            emit("globe:arc", Json.obj().raw("from", g.json()).raw("to", World.HOME.json())
                .num("severity", d.dangerLevel / 10.0).str("action", v.danger >= 5 ? "isolate" : "monitor").str("label", d.profile).done());
            emit("hive:share", Json.obj().str("code", g.code()).str("country", g.country()).str("label", v.service)
                .num("severity", v.danger / 10.0).num("reach", clf.distinctCountries()).num("total", clf.distinctRemotes()).done());
        }
    }

    private void replayOnConnect() {
        if (!publicIp.isEmpty()) emitHome();          // tell a freshly-connected dashboard the real location
        if (!lastPostureJson.isEmpty()) emit("posture", lastPostureJson);
        emitAttck();
        long t = System.currentTimeMillis();
        for (Flow f : netmon.currentListeners(64)) {
            Geo g = geoip.lookup(f.localIp);
            Verdict v = clf.classify(f, g, "", t, false);
            PacketDNA d = sequencer.sequenceReal(f.localIp, f.localPort, f.process, g, t, v.profile, v.danger, v.malicious, v.segments);
            Attck.Technique tq = Attck.forKey(d.profile);
            emit("threat", Json.obj().str("ip", f.localIp).str("label", d.label).str("profile", d.profile)
                .str("color", d.color).num("danger", d.dangerLevel).str("action", "monitor")
                .bool("blocked", false).bool("known", true).raw("geo", g.json())
                .str("dna", d.sequence).num("ts", d.timestamp).num("confidence", v.malicious)
                .str("mutation", "known").str("process", f.process)
                .str("host", "").str("service", v.service)
                .str("attckId", tq.id()).str("attckName", tq.name()).str("tactic", tq.tactic())
                .str("direction", "listen").done());
        }
        refreshEndpoints();
        // populate the new panels immediately for a freshly-connected dashboard
        if (sysExec != null) {
            if (withHost) { sysExec.submit(safe(this::tickCensus)); }
            if (withEvents) { sysExec.submit(safe(this::tickPersistence)); sysExec.submit(safe(this::tickDns)); sysExec.submit(safe(this::tickPosture)); }
        }
    }

    private void drainHoneypot() {
        for (Honeypot.Event e : pot.drain()) {
            switch (e.kind()) {
                case "engage" -> {
                    cHoneypot.incrementAndGet();
                    Geo g = geoip.lookup(e.ip());
                    emit("honeypot:engage", Json.obj().str("ip", e.ip()).str("os", e.service()).num("depth", 0).raw("geo", g.json()).done());
                    emit("alert", Json.obj().str("kind", "threat").str("text", "HONEYPOT HIT - " + e.ip() + " probed " + e.service()).done());
                    emitThought("Real probe on decoy " + e.service() + " from " + e.ip() + " [" + g.country() + "]. Recording technique; nothing real is exposed.");
                    responder.notify("Honeypot triggered", e.ip() + " probed decoy " + e.service());
                }
                case "action" -> emit("honeypot:action", Json.obj().str("ip", e.ip()).str("act", e.act())
                        .num("depth", e.depth()).str("os", e.service()).num("skill", e.skill()).done());
                case "eject" -> {
                    emit("honeypot:eject", Json.obj().str("ip", e.ip()).num("depth", e.depth())
                        .num("actions", e.actions()).num("skill", e.skill()).done());
                    emitThought("Prober " + e.ip() + " left after " + e.actions() + " actions on " + e.service() + ". Full probe profile harvested.");
                }
                default -> { }
            }
        }
    }

    private void recordTech(String key) {
        Attck.Technique t = Attck.forKey(key);
        seenTech.putIfAbsent(t.id(), t);
        techCount.merge(t.id(), 1L, Long::sum);
    }
    private void emitAttck() {
        Json.Arr arr = Json.arr();
        for (Map.Entry<String, Attck.Technique> e : seenTech.entrySet()) {
            Attck.Technique t = e.getValue();
            arr.push(Json.obj().str("id", t.id()).str("name", t.name()).str("tactic", t.tactic())
                .num("count", techCount.getOrDefault(e.getKey(), 0L)).done());
        }
        emit("attck", arr.done());
    }

    private void syncIntel() {
        int n = intel.refresh();
        if (n > 0) {
            emit("alert", Json.obj().str("kind", "bio").str("text",
                "THREAT INTEL SYNCED - " + n + " known-bad indicators").done());
            emitThought("Threat-intel sync complete: " + n + " known-bad indicators from free public feeds " +
                "(abuse.ch Feodo/SSLBL, CINS Army, Spamhaus DROP, blocklist.de, Tor). Cross-referencing every external endpoint now.");
        }
    }

    private void idleReflection() {
        emitThought("Watching " + clf.distinctRemotes() + " remote endpoints across " + clf.distinctCountries() +
            " regions; " + cAttackers.get() + " flagged, " + cBlocked.get() + " blocked. Trust gradients stable.");
    }

    /* ==========================  vitals / predictions  ========================== */
    private void tickVitals() {
        SystemMonitor.HostVitals hv = sysmon.vitals();
        lastHost = hv;
        if (withHost) emit("host", hv.json());

        double th, ld, he, hl;
        synchronized (vlock) {
            vThreat *= 0.96;
            vLoad = clamp01(0.05 + bandwidth / 2.0e6 + hv.sysCpu() * 0.5 + netmon.activeListeners() * 0.01);
            vHealth = Math.max(0.4, 1 - vThreat * 0.4);
            heart += ((60 + vThreat * 64) - heart) * 0.3;
            th = vThreat; ld = vLoad; he = vHealth; hl = heart;
        }
        emit("uptime", Json.num(uptime.incrementAndGet()));
        emit("vitals", Json.obj().num("health", he)
            .num("load", ld).num("threat", th).num("heart", hl).num("bandwidth", bandwidth)
            .num("mem", memory.size()).num("attackers", cAttackers.get()).num("level", mind.level())
            .num("cpu", hv.sysCpu()).num("memPct", hv.memPct())
            .num("memUsedMb", hv.memUsedMb()).num("memTotalMb", hv.memTotalMb()).num("procCount", hv.procCount()).done());
        emit("stats", Json.obj().num("blocked", cBlocked.get()).num("attackers", cAttackers.get())
            .num("mutations", cMutations.get()).num("predictions", cPredictions.get())
            .num("packets", cPackets.get()).num("honeypotHits", cHoneypot.get()).done());
    }

    private void tickPredictions() {
        List<Prediction> preds = precog.predict();
        cPredictions.set(preds.size());
        Json.Arr arr = Json.arr();
        for (Prediction p : preds)
            arr.push(Json.obj().str("type", p.type()).str("label", p.label()).str("color", p.color())
                .num("probability", p.probability()).str("eta", p.eta()).str("reason", p.reason()).done());
        emit("prediction", arr.done());
        emitAttck();
    }

    /* ==========================  host + SIEM collectors  ========================== */
    private void tickCensus() {
        List<SystemMonitor.ProcInfo> procs = sysmon.census(14);
        Json.Arr arr = Json.arr();
        for (SystemMonitor.ProcInfo p : procs) arr.push(p.json());
        emit("processes", arr.done());
    }

    private void tickSuspicious() {
        for (SystemMonitor.ProcInfo p : sysmon.scanSuspicious()) {
            secAlert("process", 7, p.name() + " — suspicious process", p.reason(),
                Json.obj().num("pid", p.pid()).str("path", p.path()).str("parent", p.parentName()).done());
            mind.think(p.reason());
            raiseThreat(0.18);
            String r = p.reason() == null ? "" : p.reason().toLowerCase(java.util.Locale.ROOT);
            recordTech(r.contains("lolbin") || r.contains("encoded") || r.contains("proxy") || r.contains("fileless")
                ? "lolbin" : "suspicious_proc");
        }
    }

    private void tickEventLog() {
        List<EventLogMonitor.Event> events = evlog.poll();
        if (!securityNoteSent && evlog.securityChecked() && !evlog.securityAvailable()) {
            securityNoteSent = true;
            emit("alert", Json.obj().str("kind", "info").str("text",
                "Security event log needs admin — sign-in monitoring limited. Run elevated for full SIEM.").done());
        }
        for (EventLogMonitor.Event e : events) {
            secAlert("event", e.severity(), e.title(), e.detail(),
                Json.obj().num("id", e.id()).str("log", e.log()).done());
            String tk = switch (e.id()) { case 1102 -> "evt_logclear"; case 7045 -> "evt_service"; case 4625 -> "evt_bruteforce"; default -> ""; };
            if (!tk.isEmpty()) recordTech(tk);
            if (e.severity() >= 6) { mind.think("Event Log: " + e.title() + " — " + e.detail()); raiseThreat(e.severity() / 40.0); }
        }
    }

    private void tickPersistence() {
        List<PersistenceScanner.Entry> entries = persist.scan();
        Json.Arr arr = Json.arr();
        for (PersistenceScanner.Entry e : entries) {
            arr.push(Json.obj().str("type", e.type()).str("name", e.name()).str("command", e.command()).bool("isNew", e.isNew()).done());
            if (e.isNew()) {
                secAlert("persistence", 7, "New autostart: " + e.name(), e.command(),
                    Json.obj().str("kind", e.type()).done());
                mind.think("New persistence entry appeared: " + e.name() + " → " + e.command());
                raiseThreat(0.2);
                recordTech("persistence");
            }
        }
        emit("persistence", arr.done());
    }

    private void tickDns() {
        List<DnsCacheMonitor.Domain> domains = dnscache.scan(140);
        Json.Arr arr = Json.arr();
        for (DnsCacheMonitor.Domain dnm : domains) {
            arr.push(Json.obj().str("name", dnm.name()).bool("suspicious", dnm.suspicious()).str("reason", dnm.reason()).bool("isNew", dnm.isNew()).done());
            if (dnm.suspicious() && dnm.isNew()) {
                secAlert("dns", 6, "Suspicious domain resolved: " + dnm.name(), dnm.reason(), Json.obj().done());
                mind.think("Suspicious DNS resolution: " + dnm.name() + " — " + dnm.reason());
                recordTech("dns_dga");
            }
        }
        emit("dns", arr.done());
    }

    private void tickPosture() {
        PostureMonitor.Posture p = posture.scan();
        if (p == null) return;
        lastPostureJson = p.json();
        emit("posture", lastPostureJson);
        if (p.score() < 70) {
            mind.think("Security posture is grade " + p.grade() + " (" + p.score() +
                "/100) - weak controls detected; review the posture panel.");
            raiseThreat(0.08);
        }
    }

    /* ==========================  real host location  ========================== */
    private void resolveLocation() {
        HostLocation.Loc loc = HostLocation.resolve();
        if (loc == null) {
            if (!locReported) emitThought("Could not resolve my public location yet; keeping the default anchor.");
            return;
        }
        World.setHome(loc.geo());
        publicIp = loc.ip(); isp = loc.isp(); region = loc.region();
        emitHome();
        if (!locReported) {
            locReported = true;
            emitThought("I am located in " + loc.geo().city() +
                (region.isEmpty() ? "" : ", " + region) + ", " + loc.geo().country() +
                " (public IP " + publicIp + " - " + isp + "). Anchoring the globe to my true position.");
            emit("alert", Json.obj().str("kind", "bio").str("text",
                "LOCATION LOCKED - " + loc.geo().city() + ", " + loc.geo().country()).done());
        }
        if (netExec != null) netExec.submit(safe(this::refreshEndpoints));   // re-center arcs on the real home
    }

    private void emitHome() {
        Geo g = World.HOME;
        emit("home", Json.obj().str("city", g.city()).str("country", g.country()).str("code", g.code())
            .num("lat", g.lat()).num("lng", g.lng())
            .str("ip", publicIp).str("isp", isp).str("region", region).done());
    }

    /* ==========================  commands  ========================== */
    private void onCommand(String msg) {
        String action = strField(msg, "action");
        if (action.isEmpty()) return;
        if (!commandRateOk()) {
            emit("alert", Json.obj().str("kind", "info").str("text", "Command rate-limited - slow down.").done());
            return;
        }
        incidents.audit(action, summarizeCmd(msg));
        switch (action) {
            case "block" -> {
                String ip = strField(msg, "ip");
                if (!ip.isEmpty() && blockedIps.add(ip)) {
                    cBlocked.incrementAndGet();
                    boolean fw = enforce && responder.firewallBlock(ip);
                    emit("alert", Json.obj().str("kind", "bio").str("text",
                        "BLOCKED " + ip + (fw ? " (firewall rule added)" : " (watch-list)")).done());
                    responder.notify("Endpoint blocked", ip);
                }
            }
            case "kill" -> {
                long pid = parseLong(strField(msg, "pid"), 0);
                boolean ok = pid > 0 && responder.killProcess(pid);
                emit("alert", Json.obj().str("kind", ok ? "bio" : "info").str("text",
                    ok ? ("Terminated process " + pid) : ("Could not terminate process " + pid + " (may need admin)")).done());
            }
            case "export" -> {
                String path = incidents.exportHtml();
                emit("alert", Json.obj().str("kind", "bio").str("text",
                    path.isEmpty() ? "Export failed" : ("Incident report written: " + path)).done());
            }
            default -> { /* unknown command */ }
        }
    }

    /* ==========================  helpers  ========================== */
    private void emit(String type, String rawData) {
        if (server != null) server.broadcast(Json.obj().str("type", type).raw("data", rawData).done());
    }
    private void emitThought(String text) { emit("thought", Json.esc(text)); }
    private void secAlert(String kind, int severity, String title, String detail, String extra) {
        emit("secalert", Json.obj().str("kind", kind).num("severity", severity)
            .str("title", title).str("detail", detail).num("ts", System.currentTimeMillis())
            .raw("extra", extra).done());
    }
    private void raiseThreat(double amt) { synchronized (vlock) { vThreat = Math.min(1.0, vThreat + amt); } }

    private String dnaJson(PacketDNA d) {
        Json.Arr segs = Json.arr();
        for (String s : d.segments) segs.push(Json.esc(s));
        return Json.obj().str("id", d.dnaId).str("sequence", d.sequence).str("profile", d.profile)
            .str("label", d.label).str("color", d.color).raw("segments", segs.done())
            .num("malicious", d.maliciousProbability).num("danger", d.dangerLevel)
            .str("ip", d.sourceIp).raw("geo", d.geo.json()).num("ts", d.timestamp).done();
    }
    private String quantumJson(PacketDNA d) {
        Json.Arr st = Json.arr();
        for (QuantumState s : d.states) st.push(s.json());
        return Json.obj().raw("states", st.done()).raw("collapsed", d.collapsed.json()).raw("verdict", d.verdict.json()).done();
    }

    private Runnable safe(Runnable r) {
        return () -> { try { r.run(); } catch (Throwable t) { if (trace) t.printStackTrace(); } };
    }
    private static java.lang.Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name); t.setDaemon(true); return t;
    }
    private static double clamp01(double v) { return v < 0 ? 0 : Math.min(v, 1); }
    private static int parseInt(String s, int def) { try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; } }
    private static long parseLong(String s, long def) { try { return Long.parseLong(s.trim()); } catch (Exception e) { return def; } }

    /** Allow at most 20 control commands per 10s window (cheap abuse / runaway guard). */
    private final java.util.ArrayDeque<Long> cmdTimes = new java.util.ArrayDeque<>();
    private synchronized boolean commandRateOk() {
        long now = System.currentTimeMillis();
        while (!cmdTimes.isEmpty() && now - cmdTimes.peekFirst() > 10_000) cmdTimes.pollFirst();
        if (cmdTimes.size() >= 20) return false;
        cmdTimes.addLast(now);
        return true;
    }
    private static String genToken() {
        byte[] b = new byte[24];
        new java.security.SecureRandom().nextBytes(b);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
    private static String summarizeCmd(String msg) {
        String ip = strField(msg, "ip"), pid = strField(msg, "pid");
        StringBuilder s = new StringBuilder();
        if (!ip.isEmpty()) s.append("ip=").append(ip);
        if (!pid.isEmpty()) s.append(s.length() > 0 ? " " : "").append("pid=").append(pid);
        return s.toString();
    }

    /** Extract a JSON string/number field value by key from a flat command object. */
    private static String strField(String msg, String key) {
        String pat = "\"" + key + "\"";
        int p = msg.indexOf(pat);
        if (p < 0) return "";
        p = msg.indexOf(':', p + pat.length());
        if (p < 0) return "";
        int i = p + 1;
        while (i < msg.length() && Character.isWhitespace(msg.charAt(i))) i++;
        if (i < msg.length() && msg.charAt(i) == '"') {
            int e = msg.indexOf('"', i + 1);
            return e < 0 ? "" : msg.substring(i + 1, e);
        }
        int e = i;
        while (e < msg.length() && ",}".indexOf(msg.charAt(e)) < 0) e++;
        return msg.substring(i, e).trim();
    }

    private void shutdown() {
        try {
            memStore.save(memory, blockedIps);
            if (netExec != null) netExec.shutdownNow();
            if (sysExec != null) sysExec.shutdownNow();
            if (beatExec != null) beatExec.shutdownNow();
            pot.stop(); rdns.stop();
            if (responder != null) responder.shutdown();
            if (server != null) server.stop();
        } catch (Exception ignored) { }
        System.out.println("\n[BIOSENTINEL X] shutting down. Flagged: " + cAttackers.get()
            + " | blocked: " + cBlocked.get() + " | honeypot hits: " + cHoneypot.get()
            + " | DNA memorized: " + memory.size());
    }
}
