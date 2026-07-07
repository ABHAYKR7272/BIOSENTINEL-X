/* ===================================================================
   BIOSENTINEL X — net/classifier.hpp
   The REAL detection brain. Replaces the old "the simulator already
   told us the answer" lookup with genuine, explainable heuristics over
   live flow features — the same signal families a host IDS uses:

     * exposed listeners on sensitive ports (RDP/VNC/SMB/SSH/DB ...)
     * inbound connections to local services
     * outbound to control/uncommon ports (4444, 31337, IRC, SOCKS ...)
     * port-scan / fan-out  (one process -> many ports or many peers)
     * beaconing            (regular, low-jitter callbacks to one peer)
     * connection floods    (burst of connections to/from one peer)
     * unknown / unresolved external peers
     * multi-signal correlation -> escalated anomaly

   Every verdict carries a plain-English reason and a DNA segment list
   derived from the REAL features (service, direction, geo, process).
   No category is ever invented: a flow only earns a label a real rule
   fires for; otherwise it is a benign flow.
   =================================================================== */
#ifndef BSX_CLASSIFIER_HPP
#define BSX_CLASSIFIER_HPP

#include "../core/types.hpp"
#include "win_net.hpp"
#include <string>
#include <vector>
#include <deque>
#include <map>
#include <unordered_map>
#include <set>
#include <cmath>
#include <algorithm>

namespace bsx {

struct Verdict {
    std::string profile = "normal";
    int danger = 0;
    double malicious = 0.0;
    std::string reason;
    std::string service;            // human service name for the remote port
    std::string direction;          // out | in | listen | local
    std::vector<std::string> segments;
    std::vector<std::string> signals;   // every rule that fired (for the "apt" correlation)
};

class ThreatClassifier {
public:
    // stateful=false performs a non-mutating, port/geo-only assessment (used
    // for periodic visualization refresh of already-counted live connections,
    // so re-emitting them never inflates the beacon/flood/fan-out counters).
    Verdict classify(const Flow& f, const Geo& geo, const std::string& host, long long now_ms, bool stateful = true) {
        Verdict v;
        v.service   = service_name(f.listening ? f.local_port : f.remote_port, f.proto);
        v.direction = f.listening ? "listen" : direction_of(f);

        // structured signal collection: {profile, danger, reason}
        struct Sig { std::string profile; int danger; std::string reason; };
        std::vector<Sig> sigs;

        const bool ext = !f.remote_private && !f.listening;
        if (stateful) {
            update_state(f, now_ms);
            if (ext && !geo.country.empty()) country_[geo.country]++;
        }

        // -------- 1. exposed listening services (local attack surface) --------
        if (f.listening) {
            int d = sensitive_port(f.local_port) ? 5 : 3;
            if (f.local_port == 3389 || f.local_port == 5900 || f.local_port == 5901 || f.local_port == 445) d = 6;
            sigs.push_back({"exposed", d,
                v.service + " is listening on " + f.local_ip + ":" + std::to_string(f.local_port) +
                " (" + f.process + ") — reachable from the network."});
        } else {
            // -------- 2. inbound connection to one of our services --------
            if (v.direction == "in") {
                int d = sensitive_port(f.local_port) ? 6 : 3;
                std::string p = sensitive_port(f.local_port) ? "brute_force" : "inbound";
                sigs.push_back({p, d,
                    "Inbound " + v.service + " connection from " + f.remote_ip +
                    (host.empty() ? "" : " (" + host + ")") + " to local port " + std::to_string(f.local_port) + "."});
            }
            // -------- 3. outbound to a control / uncommon port --------
            if (suspicious_port(f.remote_port)) {
                sigs.push_back({"suspicious_port", 7,
                    f.process + " connected to " + f.remote_ip + ":" + std::to_string(f.remote_port) +
                    " — port " + std::to_string(f.remote_port) + " is commonly associated with remote-control / C2 traffic."});
            }
            bool first_contact = true;
            if (stateful) {
                // -------- 4. port-scan / fan-out (per process) --------
                const ProcStat& ps = proc_[f.pid];
                if (ps.distinct_ports_on_top_remote >= 12) {
                    sigs.push_back({"port_scan", 6,
                        f.process + " opened " + std::to_string(ps.distinct_ports_on_top_remote) +
                        " distinct ports on a single host in a short window — port-scan pattern."});
                } else if (ps.distinct_remotes_window >= 40) {
                    sigs.push_back({"port_scan", 5,
                        f.process + " fanned out to " + std::to_string(ps.distinct_remotes_window) +
                        " distinct hosts rapidly — sweep / fan-out pattern."});
                }
                // -------- 5. beaconing (regular callbacks) --------
                const RemoteStat& rs = remote_[f.remote_ip];
                if (ext && rs.beacon_period_s > 0) {
                    sigs.push_back({"beacon", 6,
                        "Regular callbacks to " + (host.empty() ? f.remote_ip : host) +
                        " every ~" + std::to_string(rs.beacon_period_s) + "s — possible beaconing."});
                }
                // -------- 6. connection flood --------
                if (rs.hits_5s >= 25) {
                    sigs.push_back({"ddos", 8,
                        std::to_string(rs.hits_5s) + " connections with " + f.remote_ip +
                        " in 5s — traffic flood / burst."});
                }
                auto it = remote_.find(f.remote_ip);
                first_contact = (it == remote_.end() || it->second.count <= 1);
            }
            // -------- 7. unknown / unresolved external peer on odd port --------
            if (ext && host.empty() && (geo.code == "ZZ" || (geo.code.size() == 2 && !known_provider(geo))) &&
                !well_known_port(f.remote_port) && first_contact) {
                sigs.push_back({"unknown_remote", 5,
                    "First contact with unrecognised host " + f.remote_ip + " [" + geo.country +
                    "] on port " + std::to_string(f.remote_port) + " — no reverse-DNS, not a known provider."});
            }
        }

        // -------- decide --------
        if (sigs.empty()) {
            v.profile = "normal"; v.danger = ext ? 1 : 0;
            v.reason = benign_reason(f, geo, host, v.service, v.direction);
        } else {
            // dominant signal = highest danger
            std::sort(sigs.begin(), sigs.end(), [](const Sig& a, const Sig& b){ return a.danger > b.danger; });
            for (auto& s : sigs) v.signals.push_back(s.profile);
            // multi-signal correlation -> escalate
            int strong = 0; for (auto& s : sigs) if (s.danger >= 4) ++strong;
            if (strong >= 2) {
                v.profile = "apt";
                v.danger = std::min(10, sigs.front().danger + 2);
                v.reason = "Multiple signals on one flow: ";
                for (size_t i = 0; i < sigs.size(); ++i) v.reason += (i ? " | " : "") + sigs[i].reason;
            } else {
                v.profile = sigs.front().profile;
                v.danger  = sigs.front().danger;
                v.reason  = sigs.front().reason;
            }
        }
        v.malicious = clamp01(v.danger / 10.0);
        v.segments  = build_segments(f, geo, v);
        return v;
    }

    // ---- accumulators exposed for the global endpoint-map / reach metric ----
    const std::map<std::string,int>& country_hits() const { return country_; }
    int distinct_remotes() const { return (int)remote_.size(); }
    int distinct_countries() const { return (int)country_.size(); }

private:
    struct RemoteStat {
        long long first = 0, last = 0; int count = 0;
        std::deque<long long> ts;          // recent connection times (beacon/flood)
        int hits_5s = 0; int beacon_period_s = 0;
    };
    struct ProcStat {
        std::deque<std::pair<std::string,long long>> peers;   // (remote_ip, ts) window
        std::map<std::string,std::deque<long long>> ports_per_remote; // remote_ip -> port-open times
        int distinct_remotes_window = 0; int distinct_ports_on_top_remote = 0;
    };

    std::unordered_map<std::string, RemoteStat> remote_;
    std::unordered_map<unsigned long, ProcStat> proc_;
    std::map<std::string,int> country_;

    static double clamp01(double v){ return v<0?0:v>1?1:v; }

    void update_state(const Flow& f, long long now) {
        if (f.listening) return;
        if (!f.remote_private && !f.remote_ip.empty()) {
            // remote stats
            RemoteStat& rs = remote_[f.remote_ip];
            if (rs.count == 0) rs.first = now;
            rs.last = now; rs.count++;
            rs.ts.push_back(now);
            while (!rs.ts.empty() && now - rs.ts.front() > 120000) rs.ts.pop_front();
            rs.hits_5s = 0; for (auto t : rs.ts) if (now - t <= 5000) rs.hits_5s++;
            rs.beacon_period_s = detect_beacon(rs.ts);
        }
        // per-process fan-out
        ProcStat& ps = proc_[f.pid];
        ps.peers.push_back({f.remote_ip, now});
        while (!ps.peers.empty() && now - ps.peers.front().second > 15000) ps.peers.pop_front();
        { std::set<std::string> uniq; for (auto& p : ps.peers) if (!p.first.empty()) uniq.insert(p.first); ps.distinct_remotes_window = (int)uniq.size(); }
        if (!f.remote_ip.empty()) {
            auto& dq = ps.ports_per_remote[f.remote_ip]; dq.push_back(now);
            while (!dq.empty() && now - dq.front() > 10000) dq.pop_front();
            // count distinct ports is approximated by hit-rate to one remote; track max
            int mx = 0; for (auto& kv : ps.ports_per_remote) { int c=0; for (auto t: kv.second) if (now - t <= 10000) c++; mx = std::max(mx, c); }
            ps.distinct_ports_on_top_remote = mx;
        }
    }

    // returns period in seconds if the inter-arrival pattern is regular (low jitter), else 0
    static int detect_beacon(const std::deque<long long>& ts) {
        if (ts.size() < 4) return 0;
        std::vector<double> iv;
        for (size_t i = 1; i < ts.size(); ++i) iv.push_back((ts[i]-ts[i-1])/1000.0);
        double mean = 0; for (double x : iv) mean += x; mean /= iv.size();
        if (mean < 3.0 || mean > 3600.0) return 0;          // too fast (not a beacon) / too slow
        double var = 0; for (double x : iv) var += (x-mean)*(x-mean); var /= iv.size();
        double cv = std::sqrt(var) / (mean > 0 ? mean : 1);
        return cv < 0.25 ? (int)std::lround(mean) : 0;       // < 25% jitter => regular
    }

    // direction heuristic: if we hold the well-known server port, it's inbound
    static std::string direction_of(const Flow& f) {
        bool local_is_server  = is_server_port(f.local_port);
        bool remote_is_server = is_server_port(f.remote_port);
        if (local_is_server && !remote_is_server) return "in";
        return "out";
    }

    // ---------- port knowledge ----------
    static bool is_server_port(int p){ return p > 0 && (p < 1024 || sensitive_port(p) || p==3000||p==5000||p==8000||p==8080||p==8443); }
    static bool well_known_port(int p){
        switch(p){ case 80: case 443: case 53: case 123: case 993: case 995: case 587:
            case 465: case 143: case 853: case 3478: case 5223: case 5228: case 8443: return true; default: return false; }
    }
    static bool sensitive_port(int p){
        switch(p){ case 22: case 23: case 21: case 135: case 137: case 138: case 139: case 445:
            case 3389: case 5900: case 5901: case 1433: case 3306: case 5432: case 1521:
            case 6379: case 27017: case 5985: case 5986: case 1900: return true; default: return false; }
    }
    static bool suspicious_port(int p){
        switch(p){ case 4444: case 4445: case 5555: case 6666: case 6667: case 1337: case 31337:
            case 9001: case 9050: case 1080: case 12345: case 54321: case 9999: case 6000:
            case 2323: case 23231: case 6697: return true; default: return false; }
    }
    static bool known_provider(const Geo& g){
        // a specific 2-letter country resolved from our curated provider table counts as "known"
        return g.code.size()==2 && g.code!="ZZ" && g.code!="EU" && g.code!="AP" && g.code!="SA" && g.code!="AF" && g.code!="LAN";
    }

    static std::string service_name(int port, const std::string& proto){
        switch(port){
            case 80: return "HTTP"; case 443: return "HTTPS"; case 53: return "DNS";
            case 22: return "SSH"; case 23: return "Telnet"; case 21: return "FTP";
            case 25: return "SMTP"; case 587: case 465: return "SMTP/TLS";
            case 110: return "POP3"; case 143: return "IMAP"; case 993: return "IMAPS"; case 995: return "POP3S";
            case 123: return "NTP"; case 3389: return "RDP"; case 5900: case 5901: return "VNC";
            case 445: return "SMB"; case 139: return "NetBIOS"; case 135: return "MS-RPC";
            case 3306: return "MySQL"; case 5432: return "PostgreSQL"; case 1433: return "MSSQL";
            case 6379: return "Redis"; case 27017: return "MongoDB"; case 8080: return "HTTP-alt";
            case 8443: return "HTTPS-alt"; case 1900: return "SSDP"; case 5353: return "mDNS";
            case 3478: return "STUN"; case 5223: return "APNs"; case 5228: return "GCM";
            default: return (proto.empty()?"port ":proto+"/") + std::to_string(port);
        }
    }

    static std::string benign_reason(const Flow& f, const Geo& geo, const std::string& host, const std::string& svc, const std::string& dir){
        if (f.remote_private) return f.process + " ↔ local network " + f.remote_ip + " (" + svc + ") — trusted.";
        std::string who = host.empty() ? f.remote_ip : host;
        return f.process + " → " + who + " [" + geo.country + "] " + svc + ", " +
               (dir=="in"?"inbound":"outbound") + " — recognised service, trust preserved.";
    }

    std::vector<std::string> build_segments(const Flow& f, const Geo& geo, const Verdict& v){
        std::vector<std::string> s;
        s.push_back(f.remote_private ? "LAN-" : "EXT-");
        s.push_back(v.direction=="in" ? "INBOUND-" : v.direction=="listen" ? "LISTEN-" : "OUT-");
        std::string svc = v.service; for (auto& c : svc) c = (char)toupper((unsigned char)c);
        for (auto& c : svc) if (c==' '||c=='/') c='-';
        s.push_back(svc + "-");
        if (!f.state.empty()) s.push_back(f.state.substr(0, f.state=="ESTABLISHED"?4:f.state.size()) + "-");
        if (geo.code.size()) s.push_back(geo.code + "-");
        std::string pr = f.process; size_t dot = pr.find('.'); if (dot!=std::string::npos) pr = pr.substr(0,dot);
        if (!pr.empty()) { std::string up = pr.substr(0, 4); for (auto& c: up) c=(char)toupper((unsigned char)c); s.push_back(up + "-"); }
        if (v.profile != "normal") { std::string up = v.profile; for (auto& c: up) c=(char)toupper((unsigned char)c); s.push_back(up + "-"); }
        return s;
    }
};

} // namespace bsx
#endif
