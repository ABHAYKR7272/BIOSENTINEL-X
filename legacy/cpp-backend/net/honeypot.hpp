/* ===================================================================
   BIOSENTINEL X — net/honeypot.hpp
   A REAL low-interaction honeypot. It binds genuine TCP listening
   sockets on a handful of decoy ports, presents a believable banner,
   and records what actually connects: the real source IP, how many
   bytes/lines it sends, and any "juicy" tokens in the probe. Nothing is
   fabricated — if nothing connects, nothing is reported.

   This replaces the old "infinite fake-OS maze" fiction. The maze
   visualization is now driven by real probe sessions: each line the
   prober sends advances the "depth", juicy tokens raise the "skill".

   All decoy ports are > 1024 so no administrator rights are needed, and
   binds that collide with a real service are skipped gracefully.
   =================================================================== */
#ifndef BSX_HONEYPOT_HPP
#define BSX_HONEYPOT_HPP

#include "win_includes.hpp"
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <algorithm>

namespace bsx {

struct HoneypotEvent {
    std::string kind;            // "engage" | "action" | "eject"
    std::string ip;              // real remote IP of the prober
    int decoy_port = 0;
    std::string service;         // decoy service label, e.g. "SSH-decoy:2222"
    std::string act;             // the line/command actually received (sanitized)
    int depth = 0;
    int actions = 0;
    double skill = 0.0;
};

class Honeypot {
public:
    Honeypot() : running_(false), started_wsa_(false), hits_(0), active_handlers_(0) {}
    ~Honeypot() { stop(); }

#if defined(_WIN32)
    void start(const std::vector<int>& ports = {2222, 2323, 8081, 4444, 5555, 3333}) {
        if (running_.exchange(true)) return;
        WSADATA w; if (WSAStartup(MAKEWORD(2,2), &w) == 0) started_wsa_ = true;
        for (int p : ports) {
            SOCKET s = ::socket(AF_INET, SOCK_STREAM, 0);
            if (s == INVALID_SOCKET) continue;
            BOOL yes = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof yes);
            sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY); a.sin_port = htons((u_short)p);
            if (::bind(s, (sockaddr*)&a, sizeof a) != 0) { closesocket(s); continue; }   // port busy -> skip
            if (::listen(s, 8) != 0) { closesocket(s); continue; }
            listens_.push_back({s, p});
        }
        if (listens_.empty()) { running_ = false; if (started_wsa_) { WSACleanup(); started_wsa_ = false; } return; }
        acceptor_ = std::thread([this]{ accept_loop(); });
    }

    void stop() {
        if (!running_.exchange(false)) return;
        for (auto& l : listens_) closesocket(l.sock);          // unblocks select/accept
        if (acceptor_.joinable()) acceptor_.join();
        { std::lock_guard<std::mutex> lk(hmtx_); for (auto& t : handlers_) if (t.joinable()) t.join(); handlers_.clear(); }
        listens_.clear();
        if (started_wsa_) { WSACleanup(); started_wsa_ = false; }
    }
#else
    void start(const std::vector<int>& = {}) {}
    void stop() {}
#endif

    std::vector<HoneypotEvent> drain() {
        std::vector<HoneypotEvent> out;
        std::lock_guard<std::mutex> lk(omtx_);
        out.swap(outbox_);
        return out;
    }
    int hits() const { return hits_.load(); }
    std::vector<int> ports() const { std::vector<int> p; for (auto& l : listens_) p.push_back(l.port); return p; }

private:
#if defined(_WIN32)
    struct Listen { SOCKET sock; int port; };
    std::vector<Listen> listens_;
    std::thread acceptor_;
    std::vector<std::thread> handlers_;
    std::mutex hmtx_;

    void accept_loop() {
        while (running_) {
            fd_set rd; FD_ZERO(&rd); SOCKET mx = 0;
            for (auto& l : listens_) { FD_SET(l.sock, &rd); mx = std::max(mx, l.sock); }
            timeval tv{0, 400000};                              // 0.4s tick so stop() is responsive
            int r = select((int)mx + 1, &rd, nullptr, nullptr, &tv);
            if (!running_) break;
            if (r <= 0) continue;
            for (auto& l : listens_) {
                if (!FD_ISSET(l.sock, &rd)) continue;
                sockaddr_in cli{}; int len = sizeof cli;
                SOCKET c = ::accept(l.sock, (sockaddr*)&cli, &len);
                if (c == INVALID_SOCKET) continue;
                char ipbuf[64] = {0}; InetNtopA(AF_INET, &cli.sin_addr, ipbuf, sizeof ipbuf);
                std::string ip = ipbuf; int port = l.port;
                if (active_handlers_.load() > 32) { closesocket(c); continue; }   // backpressure
                active_handlers_++;
                std::lock_guard<std::mutex> lk(hmtx_);
                // reap finished handlers
                handlers_.erase(std::remove_if(handlers_.begin(), handlers_.end(),
                    [](std::thread& t){ if (t.joinable()) return false; return true; }), handlers_.end());
                handlers_.emplace_back([this, c, ip, port]{ handle(c, ip, port); active_handlers_--; });
            }
        }
    }

    void handle(SOCKET c, std::string ip, int port) {
        ++hits_;
        std::string svc = decoy_label(port);
        push({"engage", ip, port, svc, "", 0, 0, 0.0});

        DWORD to = 25000; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof to);
        std::string banner = decoy_banner(port);
        if (!banner.empty()) ::send(c, banner.data(), (int)banner.size(), 0);

        int depth = 0, actions = 0; long long bytes = 0; double skill = 0.0;
        char buf[4096]; std::string line;
        while (running_) {
            int n = ::recv(c, buf, sizeof buf, 0);
            if (n <= 0) break;
            bytes += n;
            for (int i = 0; i < n; ++i) {
                char ch = buf[i];
                if (ch == '\n' || line.size() > 200) { emit_line(ip, port, svc, line, ++depth, ++actions, skill, bytes); line.clear(); }
                else if (ch != '\r' && (unsigned char)ch >= 0x20) line += ch;
            }
            skill = clamp01(bytes / 600.0);
            if (depth >= 40 || bytes > 65536) break;            // session cap
        }
        if (!line.empty()) emit_line(ip, port, svc, line, ++depth, ++actions, skill, bytes);
        push({"eject", ip, port, svc, "", depth, actions, clamp01(bytes / 600.0)});
        closesocket(c);
    }

    void emit_line(const std::string& ip, int port, const std::string& svc, const std::string& raw,
                   int depth, int actions, double& skill, long long bytes) {
        std::string act = raw.empty() ? "(empty probe)" : raw.substr(0, 80);
        bool juicy = contains_any(raw, {"passwd","shadow","root","admin","/bin/","busybox","wget","curl",
                                        "GET /","POST /","cmd","powershell","union select","../","system("});
        skill = clamp01(skill + (juicy ? 0.15 : 0.05));
        push({"action", ip, port, svc, act, depth, actions, skill});
    }

    static std::string decoy_label(int p) {
        switch (p) { case 2222: return "SSH-decoy:2222"; case 2323: return "Telnet-decoy:2323";
            case 8081: return "HTTP-decoy:8081"; case 4444: return "C2-decoy:4444";
            case 5555: return "ADB-decoy:5555"; case 3333: return "RPC-decoy:3333";
            default: return "decoy:" + std::to_string(p); }
    }
    static std::string decoy_banner(int p) {
        switch (p) {
            case 2222: return "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n";
            case 2323: return "\r\nUbuntu 20.04.3 LTS\r\nlogin: ";
            case 8081: return "HTTP/1.1 401 Unauthorized\r\nServer: nginx/1.18.0\r\nWWW-Authenticate: Basic realm=\"admin\"\r\n\r\n";
            default:   return "";
        }
    }
    static bool contains_any(const std::string& hay, std::initializer_list<const char*> needles) {
        std::string h = hay; for (auto& ch : h) ch = (char)tolower((unsigned char)ch);
        for (auto n : needles) { std::string s = n; for (auto& ch : s) ch = (char)tolower((unsigned char)ch); if (h.find(s) != std::string::npos) return true; }
        return false;
    }
#endif

    static double clamp01(double v){ return v<0?0:v>1?1:v; }
    void push(const HoneypotEvent& e) { std::lock_guard<std::mutex> lk(omtx_); if (outbox_.size() < 512) outbox_.push_back(e); }

    std::atomic<bool> running_;
    bool started_wsa_;
    std::atomic<int> hits_;
    std::atomic<int> active_handlers_;
    std::mutex omtx_;
    std::vector<HoneypotEvent> outbox_;
};

} // namespace bsx
#endif
