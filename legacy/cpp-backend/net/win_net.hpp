/* ===================================================================
   BIOSENTINEL X — net/win_net.hpp
   The REAL packet source. Polls the operating system's live network
   state — no Npcap, no admin, no external libraries:

     * GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)  -> every TCP flow
       with its owning process id and connection state
     * GetIfTable2()                                  -> real bytes in/out
       across all up, non-loopback interfaces -> true bandwidth
     * QueryFullProcessImageNameW()                   -> process names

   Successive snapshots are diffed; flows seen for the first time become
   "observed flow" events (the real analogue of a captured packet).
   This is exactly how host network monitors (GlassWire, Little Snitch,
   netstat -b) work — it watches THIS machine's own connections, which
   is a legitimate defensive activity.
   =================================================================== */
#ifndef BSX_WIN_NET_HPP
#define BSX_WIN_NET_HPP

#include "win_includes.hpp"
#include "geoip.hpp"
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>

namespace bsx {

struct Flow {
    std::string proto = "TCP";
    std::string local_ip; int local_port = 0;
    std::string remote_ip; int remote_port = 0;
    std::string state;                 // ESTABLISHED / SYN_SENT / LISTEN / ...
    unsigned long pid = 0;
    std::string process;
    bool listening = false;            // a LISTEN socket (local attack surface)
    bool remote_private = false;       // remote is RFC1918 / loopback / link-local

    std::string key() const {
        return proto + "|" + std::to_string(local_port) + "|" + remote_ip + "|" +
               std::to_string(remote_port) + "|" + std::to_string(pid);
    }
};

class NetMonitor {
public:
    NetMonitor() : last_in_(0), last_out_(0), last_tick_(0), bw_bps_(0), primed_(false) {}

    bool available() const {
#if defined(_WIN32)
        return true;
#else
        return false;
#endif
    }

    // Return flows observed for the FIRST time since the previous call:
    //  - new outbound/inbound TCP connections (with a real remote endpoint)
    //  - newly-appeared listening sockets on non-loopback addresses
    std::vector<Flow> poll() {
        std::vector<Flow> fresh;
#if defined(_WIN32)
        std::vector<Flow> cur = read_tcp();
        std::unordered_set<std::string> cur_keys;
        cur_keys.reserve(cur.size() * 2);
        for (auto& f : cur) {
            cur_keys.insert(f.key());
            if (seen_.find(f.key()) == seen_.end()) {
                f.process = proc_name(f.pid);
                fresh.push_back(f);
            }
        }
        // prune keys that have disappeared so a reused tuple counts as new again later
        for (auto it = seen_.begin(); it != seen_.end();) {
            if (cur_keys.find(*it) == cur_keys.end()) it = seen_.erase(it); else ++it;
        }
        for (auto& k : cur_keys) seen_.insert(k);
#endif
        return fresh;
    }

    // A fresh snapshot of currently-active EXTERNAL/LAN flows (NOT diffed, NOT
    // mutating the "seen" set). Used to keep the visualization populated with
    // the host's real current endpoints and to catch up dashboards that
    // connect after the initial burst.
    std::vector<Flow> current_external(size_t max = 200) {
        std::vector<Flow> out;
#if defined(_WIN32)
        std::vector<Flow> cur = read_tcp();
        for (Flow& f : cur) {
            if (f.listening || f.remote_private) continue;
            f.process = proc_name(f.pid);
            out.push_back(f);
            if (out.size() >= max) break;
        }
#endif
        return out;
    }

    // Current non-loopback LISTENING sockets (local attack surface). Fresh
    // read, non-mutating — used to replay exposed services to new dashboards.
    std::vector<Flow> current_listeners(size_t max = 64) {
        std::vector<Flow> out;
#if defined(_WIN32)
        std::vector<Flow> cur = read_tcp();
        for (Flow& f : cur) {
            if (!f.listening) continue;
            f.process = proc_name(f.pid);
            out.push_back(f);
            if (out.size() >= max) break;
        }
#endif
        return out;
    }

    // Real bandwidth across all operational, non-loopback interfaces (bytes/sec).
    double bandwidth_bps() {
#if defined(_WIN32)
        PMIB_IF_TABLE2 t = nullptr;
        if (GetIfTable2(&t) != NO_ERROR || !t) return bw_bps_;
        unsigned long long in = 0, out = 0;
        for (ULONG i = 0; i < t->NumEntries; ++i) {
            const MIB_IF_ROW2& r = t->Table[i];
            if (r.Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (r.OperStatus != IfOperStatusUp) continue;
            in += r.InOctets; out += r.OutOctets;
        }
        FreeMibTable(t);
        unsigned long long tick = GetTickCount64();
        if (primed_ && tick > last_tick_) {
            double dt = (tick - last_tick_) / 1000.0;
            unsigned long long d_in  = (in  >= last_in_)  ? in  - last_in_  : 0;
            unsigned long long d_out = (out >= last_out_) ? out - last_out_ : 0;
            if (dt > 0) bw_bps_ = (double)(d_in + d_out) / dt;
        }
        last_in_ = in; last_out_ = out; last_tick_ = tick; primed_ = true;
#endif
        return bw_bps_;
    }

    int active_listeners() const { return listener_count_; }

private:
    std::unordered_set<std::string> seen_;
    std::unordered_map<unsigned long, std::string> proc_cache_;
    unsigned long long last_in_, last_out_, last_tick_;
    double bw_bps_;
    bool primed_;
    int listener_count_ = 0;

#if defined(_WIN32)
    static std::string fmt_addr(DWORD a) {
        const unsigned char* p = reinterpret_cast<const unsigned char*>(&a);   // network byte order = dotted order
        return std::to_string(p[0]) + "." + std::to_string(p[1]) + "." +
               std::to_string(p[2]) + "." + std::to_string(p[3]);
    }
    static int fmt_port(DWORD p) { return (int)ntohs((u_short)(p & 0xFFFF)); }

    static const char* state_name(DWORD s) {
        switch (s) {
            case 1:  return "CLOSED";      case 2:  return "LISTEN";
            case 3:  return "SYN_SENT";    case 4:  return "SYN_RCVD";
            case 5:  return "ESTABLISHED"; case 6:  return "FIN_WAIT1";
            case 7:  return "FIN_WAIT2";   case 8:  return "CLOSE_WAIT";
            case 9:  return "CLOSING";     case 10: return "LAST_ACK";
            case 11: return "TIME_WAIT";   case 12: return "DELETE_TCB";
            default: return "UNKNOWN";
        }
    }

    std::vector<Flow> read_tcp() {
        std::vector<Flow> out;
        std::vector<char> buf;
        DWORD sz = 0;
        GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        DWORD rc = ERROR_INSUFFICIENT_BUFFER;
        for (int attempt = 0; attempt < 6 && rc == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
            buf.resize(sz ? sz : 4096);
            rc = GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        }
        if (rc != NO_ERROR) return out;

        auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        int listeners = 0;
        out.reserve(table->dwNumEntries);
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const MIB_TCPROW_OWNER_PID& r = table->table[i];
            DWORD st = r.dwState;
            // ignore teardown churn — these are not meaningful "new flows"
            if (st == 11 /*TIME_WAIT*/ || st == 12 /*DELETE_TCB*/ || st == 1 /*CLOSED*/) continue;

            Flow f;
            f.proto      = "TCP";
            f.local_ip   = fmt_addr(r.dwLocalAddr);
            f.local_port = fmt_port(r.dwLocalPort);
            f.pid        = r.dwOwningPid;
            f.state      = state_name(st);

            if (st == 2 /*LISTEN*/) {
                f.listening = true;
                // only non-loopback listeners are real attack surface
                if (f.local_ip == "127.0.0.1") continue;
                ++listeners;
                out.push_back(f);
                continue;
            }
            f.remote_ip   = fmt_addr(r.dwRemoteAddr);
            f.remote_port = fmt_port(r.dwRemotePort);
            if (f.remote_ip == "0.0.0.0" || f.remote_port == 0) continue;   // not a real peer yet
            if (f.remote_ip.rfind("127.", 0) == 0) continue;                // loopback IPC — not network traffic
            f.remote_private = GeoIP::is_private(GeoIP::parse(f.remote_ip));
            out.push_back(f);
        }
        listener_count_ = listeners;
        return out;
    }

    std::string proc_name(unsigned long pid) {
        if (pid == 0) return "System Idle";
        if (pid == 4) return "System";
        auto it = proc_cache_.find(pid);
        if (it != proc_cache_.end()) return it->second;

        std::string name;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (h) {
            WCHAR wbuf[MAX_PATH]; DWORD n = MAX_PATH;
            if (QueryFullProcessImageNameW(h, 0, wbuf, &n) && n > 0) {
                std::wstring w(wbuf, n);
                size_t slash = w.find_last_of(L"\\/");
                std::wstring base = (slash == std::wstring::npos) ? w : w.substr(slash + 1);
                int len = WideCharToMultiByte(CP_UTF8, 0, base.c_str(), (int)base.size(), nullptr, 0, nullptr, nullptr);
                if (len > 0) { name.resize(len); WideCharToMultiByte(CP_UTF8, 0, base.c_str(), (int)base.size(), &name[0], len, nullptr, nullptr); }
            }
            CloseHandle(h);
        }
        if (name.empty()) name = "pid " + std::to_string(pid);
        if (proc_cache_.size() < 4096) proc_cache_[pid] = name;
        return name;
    }
#endif
};

} // namespace bsx
#endif
