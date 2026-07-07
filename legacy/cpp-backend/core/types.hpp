/* ===================================================================
   BIOSENTINEL X — core/types.hpp
   Shared data model + world geography + attack profiles. Mirrors the
   JS Living Core so the C++ backend can drive the same dashboard.
   =================================================================== */
#ifndef BSX_TYPES_HPP
#define BSX_TYPES_HPP

#include <string>
#include <vector>

namespace bsx {

struct Geo { std::string city, country, code; double lat = 0, lng = 0; };

struct RawPacket {
    std::string source_ip, dest_ip, protocol, flags;
    int source_port = 0, dest_port = 0, payload_size = 0, ttl = 64;
    long long timestamp = 0;
    bool is_fragmented = false;
    std::string profile;          // (--sim only) simulator tags the intended attack family
    Geo geo;                      // geo of the REMOTE end (source_ip)

    // ---- real-telemetry fields (populated by the live NetMonitor; empty in --sim) ----
    unsigned long pid = 0;        // owning process id of the local endpoint
    std::string process;          // owning process image name e.g. "chrome.exe"
    std::string state;            // TCP state: ESTABLISHED / LISTEN / SYN_SENT / TIME_WAIT ...
    std::string direction;        // "out" | "in" | "listen" | "local"
    std::string remote_host;      // reverse-DNS hostname of source_ip, if resolved
    bool is_private = false;      // remote endpoint is RFC1918 / loopback / link-local
    bool is_listen = false;       // this is a listening socket (local attack surface)
    bool live = false;            // true => produced from a real OS flow, not the simulator
};

struct QuantumState { std::string name; double p; std::string color; };

struct PacketDNA {
    std::string dna_id, sequence, profile, label, color, source_ip;
    std::vector<std::string> segments;
    double malicious_probability = 0;
    int danger_level = 0;
    long long timestamp = 0;
    Geo geo;
    // quantum
    std::vector<QuantumState> states;
    QuantumState collapsed, verdict;
};

struct MutationReport { std::string type; double similarity = 0; std::string parent_label; std::vector<std::string> changed; };

struct Decision { std::string action, reason; double confidence = 0; int level = 4; bool doubt = false; };

struct Prediction { std::string type, label, color, eta, reason; double probability = 0; };

struct AttackerAction { std::string act, os; int depth = 0; double skill = 0; };

struct HiveNode { std::string node_id, city, code; double lat = 0, lng = 0; bool core = false; };

// ---- world ----
inline const Geo& HOME() { static Geo h{"New Delhi", "India", "IN", 28.6, 77.2}; return h; }

inline const std::vector<Geo>& GEO() {
    static std::vector<Geo> g = {
        {"Moscow","Russia","RU",55.7,37.6},{"Beijing","China","CN",39.9,116.4},
        {"Pyongyang","North Korea","KP",39.0,125.7},{"Tehran","Iran","IR",35.7,51.4},
        {"Kyiv","Ukraine","UA",50.5,30.5},{"Lagos","Nigeria","NG",6.5,3.4},
        {"Sao Paulo","Brazil","BR",-23.5,-46.6},{"Hanoi","Vietnam","VN",21.0,105.8},
        {"Jakarta","Indonesia","ID",-6.2,106.8},{"Bucharest","Romania","RO",44.4,26.1},
        {"Amsterdam","Netherlands","NL",52.4,4.9},{"Frankfurt","Germany","DE",50.1,8.7},
        {"London","UK","GB",51.5,-0.1},{"New York","USA","US",40.7,-74.0},
        {"Singapore","Singapore","SG",1.35,103.8},{"Tokyo","Japan","JP",35.7,139.7},
        {"Seoul","South Korea","KR",37.6,127.0},{"Sydney","Australia","AU",-33.9,151.2}
    };
    return g;
}

struct Profile { std::string key, label, color; std::vector<std::string> dna; int dmin, dmax; };

// Detection categories. The LIVE classifier only ever emits the categories it
// can genuinely derive from connection telemetry (normal, port_scan, brute_force,
// ddos, suspicious_port, exposed, beacon, inbound, unknown_remote, apt). The
// payload-content families (sql_injection, cmd_injection, xmas_scan) require deep
// packet inspection and are therefore only produced by the offline --sim demo.
inline const std::vector<Profile>& PROFILES() {
    static std::vector<Profile> p = {
        {"normal","Benign Flow","bio",{"INT-","WEB-","HUMAN-TIME-"},0,1},
        {"port_scan","Port Scan / Fan-out","amber",{"EXT-","SCAN-SEQ-","MULTI-PORT-"},4,6},
        {"brute_force","Auth Service Probe","amber",{"EXT-","AUTH-","REPEAT-HIT-"},5,7},
        {"ddos","Traffic Flood","threat",{"EXT-","HIGH-FREQ-","BURST-"},7,9},
        {"suspicious_port","Suspicious Port","threat",{"EXT-","SUS-PORT-","CTRL-CHAN-"},6,8},
        {"exposed","Exposed Listener","amber",{"INT-","LISTEN-","OPEN-SVC-"},3,5},
        {"beacon","Beaconing Pattern","plasma",{"EXT-","REGULAR-","CALLBACK-"},5,7},
        {"inbound","Inbound Connection","quantum",{"EXT-","INBOUND-","TO-LOCAL-"},2,5},
        {"unknown_remote","Unknown Remote","plasma",{"EXT-","NEW-IP-","UNRESOLVED-"},4,7},
        {"apt","Multi-Signal Anomaly","threat",{"EXT-","MULTI-FLAG-","CORRELATED-"},8,10},
        // payload-DPI families — offline --sim demo only (cannot be derived from flow telemetry)
        {"sql_injection","SQL Injection (demo)","threat",{"EXT-","WEB-","SQL-INJ-"},6,8},
        {"cmd_injection","Command Inject (demo)","threat",{"EXT-","WEB-","CMD-INJ-"},7,9},
        {"xmas_scan","XMAS Scan (demo)","amber",{"EXT-","XMAS-","FIN-SCAN-"},3,5},
        {"zero_day","Zero-Day (demo)","plasma",{"EXT-","NEW-IP-","HIGH-PORT-"},8,10}
    };
    return p;
}

inline const Profile* find_profile(const std::string& key) {
    for (auto& p : PROFILES()) if (p.key == key) return &p;
    return nullptr;
}

} // namespace bsx
#endif
