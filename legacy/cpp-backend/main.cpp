/* ===================================================================
   BIOSENTINEL X — main.cpp   (backend orchestrator)

   DEFAULT (LIVE): watches THIS machine's own real network activity via
   the OS — real TCP flows (GetExtendedTcpTable), real bandwidth
   (GetIfTable2), real process owners, real reverse-DNS + allocation-based
   geo — classifies every flow with genuine heuristics, sequences it into
   DNA, learns/evolves/predicts, traps real probes in a real decoy
   honeypot, and streams the {type,data} event envelopes the dashboard
   renders. One binary serves the dashboard AND the live data on one port.

   --sim : ignore the network and replay a synthetic attack stream
           (offline demo — no real capture). Everything downstream is
           identical; only the SOURCE changes.

   Build (MinGW):  see backend/README.md
   Run:            biosentinel_x.exe --web .
   =================================================================== */
#include "net/win_includes.hpp"          // winsock2 first — establishes include order for the whole TU

#include "core/types.hpp"
#include "core/rng.hpp"
#include "core/json.hpp"
#include "engine/dna_sequencer.hpp"
#include "engine/synaptic_memory.hpp"
#include "engine/neural_graph.hpp"
#include "engine/evolution_engine.hpp"
#include "engine/consciousness.hpp"
#include "engine/precognition.hpp"
#include "phantom/phantom_matrix.hpp"
#include "hive/hive_mind.hpp"
#include "simulation/attack_simulator.hpp"
#include "net/geoip.hpp"
#include "net/reverse_dns.hpp"
#include "net/win_net.hpp"
#include "net/classifier.hpp"
#include "net/honeypot.hpp"
#include "server/ws_server.hpp"

#include <chrono>
#include <thread>
#include <iostream>
#include <unordered_set>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstdio>
#include <algorithm>
#include <string>

using namespace bsx;
using namespace bsx::json;

static std::atomic<bool> g_run{true};
static void on_sigint(int) { g_run = false; }

static bool g_trace = false;
#define TR(x) do { if (g_trace) { std::fprintf(stderr, "[TR] %s\n", x); std::fflush(stderr); } } while (0)

/* ---- JSON serializers matching the dashboard's bus payloads ---- */
static std::string geo_json(const Geo& g) {
    return J().str("city", g.city).str("country", g.country).str("code", g.code)
              .num("lat", g.lat).num("lng", g.lng).done();
}
static std::string state_json(const QuantumState& s) {
    return J().str("name", s.name).num("p", s.p).str("color", s.color).done();
}
static std::string dna_json(const PacketDNA& d) {
    A segs; for (auto& s : d.segments) segs.push(esc(s));
    return J().str("id", d.dna_id).str("sequence", d.sequence).str("profile", d.profile)
              .str("label", d.label).str("color", d.color).raw("segments", segs.done())
              .num("malicious", d.malicious_probability).num("danger", d.danger_level)
              .str("ip", d.source_ip).raw("geo", geo_json(d.geo)).num("ts", (double)d.timestamp).done();
}
static std::string quantum_json(const PacketDNA& d) {
    A st; for (auto& s : d.states) st.push(state_json(s));
    return J().raw("states", st.done()).raw("collapsed", state_json(d.collapsed)).raw("verdict", state_json(d.verdict)).done();
}
static std::string envelope(const std::string& type, const std::string& data_raw) {
    return J().str("type", type).raw("data", data_raw).done();
}

/* ---- optional REAL enforcement: add a Windows Firewall block rule ----
   Guarded: only external, well-formed IPv4 addresses; never private/LAN.
   Requires elevation; silently no-ops without it. Undo with:
     netsh advfirewall firewall delete rule name="BIOSENTINEL_X <ip>"        */
static void firewall_block(const std::string& ip) {
#if defined(_WIN32)
    uint32_t v = GeoIP::parse(ip);
    if (v == 0 || GeoIP::is_private(v)) return;                 // refuse LAN/loopback/invalid
    for (int dir = 0; dir < 2; ++dir) {
        std::string cmd = "netsh advfirewall firewall add rule name=\"BIOSENTINEL_X " + ip +
            "\" dir=" + (dir ? "in" : "out") + " action=block remoteip=" + ip;
        std::wstring w(cmd.begin(), cmd.end());
        STARTUPINFOW si{}; si.cb = sizeof si; PROCESS_INFORMATION pi{};
        std::vector<wchar_t> buf(w.begin(), w.end()); buf.push_back(0);
        if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        }
    }
#else
    (void)ip;
#endif
}

int main(int argc, char** argv) {
    std::signal(SIGINT, on_sigint);
    g_trace = (std::getenv("BSX_TRACE") != nullptr);

    int port = 8765, intensity = 5, poll_ms = 900;
    std::string web = ".";
    bool sim_mode = false, use_honeypot = true, enforce = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if      (a == "--port"      && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (a == "--intensity" && i + 1 < argc) intensity = std::atoi(argv[++i]);
        else if (a == "--web"       && i + 1 < argc) web = argv[++i];
        else if (a == "--poll"      && i + 1 < argc) poll_ms = std::atoi(argv[++i]);
        else if (a == "--sim")        sim_mode = true;
        else if (a == "--no-honeypot")use_honeypot = false;
        else if (a == "--enforce")    enforce = true;
    }

    // ---- subsystems ----
    DNASequencer        sequencer;
    SynapticMemory      memory;
    NeuralGraph         neural;
    EvolutionEngine     evolution(&memory);
    ConsciousnessEngine mind;
    PrecognitionEngine  precog(&memory);
    PhantomMatrix       phantom;              // fake-OS maze — used only in --sim
    HiveMind            hive;
    AttackSimulator     sim;  sim.set_intensity(intensity);

    // ---- live telemetry layer ----
    NetMonitor      netmon;
    GeoIP           geoip;
    ReverseDNS      rdns;
    ThreatClassifier clf;
    Honeypot        pot;

    if (!sim_mode && !netmon.available()) {
        std::cerr << "[WARN] live telemetry unavailable on this platform — falling back to --sim.\n";
        sim_mode = true;
    }

    WebSocketServer server(port, web);

    struct { long long blocked = 0, attackers = 0, mutations = 0, predictions = 0, packets = 0, honeypotHits = 0; } ctr;
    std::unordered_set<std::string> attacker_ips, blocked_ips;
    std::atomic<bool> need_replay{false};       // set when a dashboard connects -> replay current findings
    double v_threat = 0, v_load = 0.1, v_health = 1, heart = 62, bandwidth = 0;
    long long uptime = 0;

    server.set_command_handler([&](const std::string& msg) {
        auto field = [&](const std::string& k) -> std::string {
            size_t p = msg.find("\"" + k + "\""); if (p == std::string::npos) return "";
            p = msg.find(':', p); if (p == std::string::npos) return "";
            size_t q = msg.find('"', p); if (q == std::string::npos) return "";
            size_t e = msg.find('"', q + 1); return msg.substr(q + 1, e - q - 1);
        };
        std::string action = field("action");
        if (action == "block") {
            std::string ip = field("ip");
            if (!ip.empty()) { blocked_ips.insert(ip); ++ctr.blocked; if (enforce) firewall_block(ip); }
        } else if (action == "intensity") { std::string v = field("value"); if (!v.empty()) sim.set_intensity(std::atoi(v.c_str())); }
        else if (action == "inject" && sim_mode) { std::string t = field("type"); if (!t.empty()) sim.inject(t, t == "ddos" ? 24 : 8); }
    });
    server.set_connect_handler([&]{ need_replay = true; });

    if (!server.start()) { std::cerr << "[FATAL] could not bind port " << port << "\n"; return 1; }

    if (!sim_mode) { rdns.start(); if (use_honeypot) pot.start(); }

    std::string hp_ports;
    for (int p : pot.ports()) hp_ports += (hp_ports.empty() ? "" : ",") + std::to_string(p);

    std::cout <<
    "\n  BIOSENTINEL X  ::  LIVING CYBER-IMMUNE SYSTEM\n"
    "  ------------------------------------------------\n"
    "  Mode                  : " << (sim_mode ? "SIMULATION (offline demo)" : "LIVE — real host network telemetry") << "\n"
    "  Dashboard + WebSocket : http://localhost:" << port << "\n"
    "  Web root              : " << web << "\n";
    if (!sim_mode) {
        std::cout <<
    "  Source                : OS connection table + interface counters (no admin, no capture driver)\n"
    "  Honeypot decoys       : " << (hp_ports.empty() ? std::string("(none bound)") : hp_ports) << "\n"
    "  Enforcement           : " << (enforce ? "ON (real Windows Firewall block rules)" : "OFF (watch-list only; pass --enforce to block)") << "\n";
    }
    std::cout <<
    "  Press Ctrl+C to stop.\n\n";

    auto emit = [&](const std::string& type, const std::string& data) { server.broadcast(envelope(type, data)); };
    auto now_ms = [] { return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count(); };

    RNG rng(2025);
    double pkt_acc = 0;
    long long last = now_ms(), last_sec = last, last_pred = last, last_hp = last, last_poll = 0, last_idea = last, last_refresh = 0;
    size_t refresh_idx = 0;

    emit("alert", J().str("kind", "bio").str("text",
        sim_mode ? "ORGANISM AWAKENED - OFFLINE SIMULATION"
                 : "ORGANISM AWAKENED - WATCHING REAL HOST NETWORK").done());
    if (!sim_mode)
        emit("thought", esc("Live host telemetry online. I am now perceiving this machine's real network — every connection, process, and remote endpoint."));

    /* ===========================  LIVE pipeline  =========================== */
    auto process_flow = [&](const Flow& f, long long t) {
        RawPacket pkt; pkt.live = true; pkt.timestamp = t;
        pkt.process = f.process; pkt.pid = f.pid; pkt.state = f.state;
        pkt.is_listen = f.listening; pkt.is_private = f.remote_private; pkt.protocol = f.proto;
        // the "other party" the dashboard plots: remote for a flow, ourselves for a listener
        pkt.source_ip   = f.listening ? f.local_ip : f.remote_ip;
        pkt.dest_port   = f.listening ? f.local_port : f.remote_port;
        pkt.source_port = f.listening ? 0 : f.local_port;
        Geo g = geoip.lookup(pkt.source_ip); pkt.geo = g;
        std::string host = rdns.lookup(pkt.source_ip); pkt.remote_host = host;

        Verdict v = clf.classify(f, g, host, t);
        pkt.direction = v.direction;
        PacketDNA d = sequencer.sequence_real(pkt, v.profile, v.danger, v.malicious, v.segments);
        ++ctr.packets;
        emit("packet", J().raw("dna", dna_json(d)).raw("quantum", quantum_json(d)).done());

        const bool external = !f.remote_private && !f.listening;
        const bool flagged  = (v.danger >= 2) || f.listening || v.profile != "normal";

        // decision (real semantics — no fake honeypot routing for observed flows)
        std::string act;
        bool already = blocked_ips.count(pkt.source_ip) > 0;
        if (already)             act = "block";
        else if (f.listening)    act = "monitor";          // our own exposed service: advise, don't sever
        else if (v.danger >= 8)  act = "block";
        else if (v.danger >= 5)  act = "isolate";
        else                     act = "monitor";
        bool blocked = (act == "block" || act == "isolate");

        bool known = memory.has_seen_before(d.sequence) || already;
        MutationReport mut = evolution.analyze(d);
        if (blocked) { ++ctr.blocked; blocked_ips.insert(pkt.source_ip); if (enforce) firewall_block(pkt.source_ip); }
        neural.process_connection(pkt.source_ip, "CORE", v.danger);
        memory.memorize(d, blocked);
        if (mut.type == "minor" || mut.type == "major" || mut.type == "strain") ++ctr.mutations;
        if (flagged && external && attacker_ips.insert(pkt.source_ip).second) ++ctr.attackers;

        // real global endpoint map (replaces the fictional hive R0): which
        // countries this host actually talks to, and how widely.
        if (external) {
            emit("hive:share", J()
                .str("code", g.code).str("country", g.country).str("label", v.service)
                .num("severity", v.danger / 10.0)
                .num("reach", (double)clf.distinct_countries())
                .num("total", (double)clf.distinct_remotes()).done());
        }

        if (flagged) {
            mind.think(v.reason);
            emit("threat", J().str("ip", pkt.source_ip).str("label", d.label).str("profile", d.profile)
                .str("color", d.color).num("danger", d.danger_level).str("action", act)
                .boolean("blocked", blocked).boolean("known", (bool)known).raw("geo", geo_json(g))
                .str("dna", d.sequence).num("ts", (double)d.timestamp).num("confidence", v.malicious)
                .str("mutation", mut.type).str("process", f.process)
                .str("host", host).str("service", v.service).str("direction", v.direction).done());
            emit("thought", esc(v.reason));
            // exposed listeners are attack-SURFACE (static inventory), not an
            // active threat — only live external flows raise the threat level.
            if (!f.listening) v_threat = std::min(1.0, v_threat + d.danger_level / 28.0);
            if (mut.type == "minor" || mut.type == "major" || mut.type == "strain")
                emit("mutation", J().str("parent", mut.parent_label).str("child", d.label).num("sim", mut.similarity).done());
        }
        // globe arc for every external endpoint (benign = calm "monitor" cyan)
        if (external)
            emit("globe:arc", J().raw("from", geo_json(g)).raw("to", geo_json(HOME()))
                .num("severity", d.danger_level / 10.0).str("action", flagged ? act : "monitor").str("label", d.profile).done());
    };

    /* ===========================  MAIN LOOP  =========================== */
    while (g_run) {
        long long t = now_ms(); double dt = (t - last) / 1000.0; last = t;
        if (dt > 0.1) dt = 0.1;

        if (sim_mode) {
            // ---- offline synthetic stream (original behaviour) ----
            double rate = 3 + intensity * 4;
            pkt_acc += dt * rate; int guard = 0;
            while (pkt_acc >= 1 && guard++ < 80) {
                pkt_acc -= 1;
                RawPacket pkt = sim.tick(t);
                PacketDNA d = sequencer.sequence(pkt);
                ++ctr.packets;
                emit("packet", J().raw("dna", dna_json(d)).raw("quantum", quantum_json(d)).done());
                bool isAtk = d.profile != "normal";
                if (!isAtk && rng.chance(0.85)) continue;
                bool known = memory.has_seen_before(d.sequence) || blocked_ips.count(d.source_ip);
                MutationReport mut = evolution.analyze(d);
                Decision dec = mind.decide(d, mut, neural);
                bool blocked = (dec.action == "block" || dec.action == "isolate");
                if (dec.action == "honeypot" && !phantom.active()) {
                    phantom.engage(d.source_ip); ++ctr.honeypotHits;
                    emit("honeypot:engage", J().str("ip", d.source_ip).str("os", phantom.os()).num("depth", 0).raw("geo", geo_json(d.geo)).done());
                }
                if (blocked) { ++ctr.blocked; blocked_ips.insert(d.source_ip); }
                neural.process_connection(d.source_ip, "CORE", d.danger_level);
                memory.memorize(d, blocked);
                if (mut.type == "minor" || mut.type == "major" || mut.type == "strain") ++ctr.mutations;
                if (isAtk && attacker_ips.insert(d.source_ip).second) ++ctr.attackers;
                hive.share(d);
                if (isAtk) {
                    emit("threat", J().str("ip", d.source_ip).str("label", d.label).str("profile", d.profile)
                        .str("color", d.color).num("danger", d.danger_level).str("action", dec.action)
                        .boolean("blocked", blocked).boolean("known", (bool)known).raw("geo", geo_json(d.geo))
                        .str("dna", d.sequence).num("ts", (double)d.timestamp).num("confidence", dec.confidence)
                        .str("mutation", mut.type).done());
                    emit("globe:arc", J().raw("from", geo_json(d.geo)).raw("to", geo_json(HOME()))
                        .num("severity", d.danger_level / 10.0).str("action", dec.action).str("label", d.profile).done());
                    emit("thought", esc((dec.doubt ? std::string("[doubt] ") : std::string()) + dec.reason));
                    emit("hive:share", J().str("code", d.geo.code).str("country", d.geo.country).str("label", d.label)
                        .num("severity", d.danger_level / 10.0).num("reach", 0).num("total", 0).done());
                    if (mut.type == "minor" || mut.type == "major" || mut.type == "strain")
                        emit("mutation", J().str("parent", mut.parent_label).str("child", d.label).num("sim", mut.similarity).done());
                    v_threat = std::min(1.0, v_threat + d.danger_level / 28.0);
                }
            }
            bandwidth = 200 + intensity * 600 + (v_threat * 1200);
            // fake honeypot descent
            if (t - last_hp > 700) {
                last_hp = t; AttackerAction a;
                if (phantom.step(a))
                    emit("honeypot:action", J().str("ip", phantom.ip()).str("act", a.act).num("depth", a.depth).str("os", a.os).num("skill", a.skill).done());
                if (!phantom.active() && phantom.actions_recorded() > 0)
                    emit("honeypot:eject", J().str("ip", phantom.ip()).num("depth", phantom.depth()).num("actions", phantom.actions_recorded()).num("skill", phantom.skill()).done());
            }
        } else {
            // ---- REAL host telemetry ----
            // a newly-connected dashboard: replay the host's real exposed
            // services so its threat feed is populated immediately, then force
            // an endpoint refresh to repopulate the globe + endpoint map.
            if (need_replay.exchange(false)) {
                for (const Flow& f : netmon.current_listeners(64)) {
                    Geo g = geoip.lookup(f.local_ip);
                    Verdict v = clf.classify(f, g, "", t, /*stateful=*/false);
                    RawPacket pkt; pkt.live = true; pkt.timestamp = t; pkt.process = f.process;
                    pkt.is_listen = true; pkt.state = f.state; pkt.source_ip = f.local_ip;
                    pkt.dest_port = f.local_port; pkt.geo = g; pkt.direction = "listen";
                    PacketDNA d = sequencer.sequence_real(pkt, v.profile, v.danger, v.malicious, v.segments);
                    emit("threat", J().str("ip", f.local_ip).str("label", d.label).str("profile", d.profile)
                        .str("color", d.color).num("danger", d.danger_level).str("action", "monitor")
                        .boolean("blocked", false).boolean("known", true).raw("geo", geo_json(g))
                        .str("dna", d.sequence).num("ts", (double)d.timestamp).num("confidence", v.malicious)
                        .str("mutation", "known").str("process", f.process)
                        .str("host", "").str("service", v.service).str("direction", "listen").done());
                }
                last_refresh = 0;
            }
            if (t - last_poll >= poll_ms) {
                last_poll = t;
                bandwidth = netmon.bandwidth_bps();
                std::vector<Flow> flows = netmon.poll();
                const size_t MAXPP = 80;
                if (flows.size() > MAXPP) {
                    emit("alert", J().str("kind", "info").str("text",
                        "Sampling " + std::to_string(MAXPP) + " of " + std::to_string(flows.size()) + " new connections this tick").done());
                }
                size_t n = 0; for (const Flow& f : flows) { if (n++ >= MAXPP) break; TR("flow"); process_flow(f, t); }
            }
            // drain REAL honeypot probe sessions into the maze visualization
            for (const HoneypotEvent& e : pot.drain()) {
                if (e.kind == "engage") {
                    ++ctr.honeypotHits;
                    Geo g = geoip.lookup(e.ip);
                    emit("honeypot:engage", J().str("ip", e.ip).str("os", e.service).num("depth", 0).raw("geo", geo_json(g)).done());
                    emit("alert", J().str("kind", "threat").str("text", "HONEYPOT HIT - " + e.ip + " probed " + e.service).done());
                    emit("thought", esc("Real probe on decoy " + e.service + " from " + e.ip + " [" + g.country + "]. Recording technique; nothing real is exposed."));
                } else if (e.kind == "action") {
                    emit("honeypot:action", J().str("ip", e.ip).str("act", e.act).num("depth", e.depth).str("os", e.service).num("skill", e.skill).done());
                } else if (e.kind == "eject") {
                    emit("honeypot:eject", J().str("ip", e.ip).num("depth", e.depth).num("actions", e.actions).num("skill", e.skill).done());
                    emit("thought", esc("Prober " + e.ip + " left after " + std::to_string(e.actions) + " actions on " + e.service + ". Full probe profile harvested."));
                }
            }
            // keep the visualization populated with the host's REAL current
            // endpoints — and catch up dashboards that connect after the
            // initial burst. Already-counted flows: viz only, no re-counting,
            // stateless classify so beacon/flood counters never inflate.
            if (t - last_refresh >= 2500) {
                last_refresh = t;
                std::vector<Flow> cur = netmon.current_external(200);
                for (int i = 0; i < 6 && !cur.empty(); ++i) {
                    const Flow& f = cur[(refresh_idx++) % cur.size()];
                    RawPacket pkt; pkt.live = true; pkt.timestamp = t; pkt.process = f.process;
                    pkt.is_private = f.remote_private; pkt.protocol = f.proto; pkt.state = f.state;
                    pkt.source_ip = f.remote_ip; pkt.dest_port = f.remote_port; pkt.source_port = f.local_port;
                    Geo g = geoip.lookup(pkt.source_ip); pkt.geo = g;
                    std::string host = rdns.lookup(pkt.source_ip); pkt.remote_host = host;
                    Verdict v = clf.classify(f, g, host, t, /*stateful=*/false);
                    pkt.direction = v.direction;
                    PacketDNA d = sequencer.sequence_real(pkt, v.profile, v.danger, v.malicious, v.segments);
                    emit("packet", J().raw("dna", dna_json(d)).raw("quantum", quantum_json(d)).done());
                    emit("globe:arc", J().raw("from", geo_json(g)).raw("to", geo_json(HOME()))
                        .num("severity", d.danger_level / 10.0).str("action", v.danger >= 5 ? "isolate" : "monitor").str("label", d.profile).done());
                    emit("hive:share", J().str("code", g.code).str("country", g.country).str("label", v.service)
                        .num("severity", v.danger / 10.0).num("reach", (double)clf.distinct_countries()).num("total", (double)clf.distinct_remotes()).done());
                }
            }
            // periodic real-status reflection so the consciousness panel breathes when quiet
            if (t - last_idea > 8000) {
                last_idea = t;
                emit("thought", esc("Watching " + std::to_string(clf.distinct_remotes()) + " remote endpoints across " +
                    std::to_string(clf.distinct_countries()) + " regions; " + std::to_string((long long)ctr.attackers) +
                    " flagged, " + std::to_string((long long)ctr.blocked) + " blocked. Trust gradients stable."));
            }
        }

        // ---- predictions (real history in LIVE, synthetic in --sim) ----
        if (t - last_pred > 4000) {
            last_pred = t;
            auto preds = precog.predict(); ctr.predictions = (long long)preds.size();
            A arr; for (auto& p : preds)
                arr.push(J().str("type", p.type).str("label", p.label).str("color", p.color)
                    .num("probability", p.probability).str("eta", p.eta).str("reason", p.reason).done());
            emit("prediction", arr.done());
        }

        // ---- 1 Hz vitals / stats / uptime ----
        if (t - last_sec >= 1000) {
            last_sec = t; ++uptime;
            v_threat *= 0.96;
            v_load = std::min(1.0, 0.05 + bandwidth / 2.0e6 + (sim_mode ? 0.0 : netmon.active_listeners() * 0.01) + (phantom.active() ? 0.15 : 0));
            v_health = std::max(0.4, 1 - v_threat * 0.4);
            heart += ((60 + v_threat * 64) - heart) * 0.3;
            emit("uptime", num((double)uptime));
            emit("vitals", J().num("health", v_health).num("load", v_load).num("threat", v_threat)
                .num("heart", heart).num("bandwidth", bandwidth)
                .num("mem", (double)memory.size()).num("attackers", (double)ctr.attackers).num("level", mind.level()).done());
            emit("stats", J().num("blocked", (double)ctr.blocked).num("attackers", (double)ctr.attackers)
                .num("mutations", (double)ctr.mutations).num("predictions", (double)ctr.predictions)
                .num("packets", (double)ctr.packets).num("honeypotHits", (double)ctr.honeypotHits).done());
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }

    std::cout << "\n[BIOSENTINEL X] shutting down. Flagged: " << ctr.attackers
              << " | blocked: " << ctr.blocked << " | honeypot hits: " << ctr.honeypotHits
              << " | DNA memorized: " << memory.size() << "\n";
    if (!sim_mode) { pot.stop(); rdns.stop(); }
    server.stop();
    return 0;
}
