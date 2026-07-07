/* ===================================================================
   BIOSENTINEL X — net/reverse_dns.hpp
   Non-blocking reverse-DNS (PTR) resolver. The main immune loop must
   never stall on the network, so name resolution runs on a background
   worker with a bounded de-duplicated queue and a permanent cache.
   lookup() returns instantly: the cached hostname if known, otherwise
   "" plus a queued async resolve whose result lands on a later call.
   =================================================================== */
#ifndef BSX_REVERSE_DNS_HPP
#define BSX_REVERSE_DNS_HPP

#include "win_includes.hpp"
#include <string>
#include <unordered_map>
#include <deque>
#include <unordered_set>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>

namespace bsx {

class ReverseDNS {
public:
    ReverseDNS() : running_(false), started_wsa_(false) {}
    ~ReverseDNS() { stop(); }

    void start() {
        if (running_.exchange(true)) return;
#if defined(_WIN32)
        WSADATA w; if (WSAStartup(MAKEWORD(2, 2), &w) == 0) started_wsa_ = true;
#endif
        worker_ = std::thread([this] { loop(); });
    }

    void stop() {
        if (!running_.exchange(false)) return;
        cv_.notify_all();
        if (worker_.joinable()) worker_.join();
#if defined(_WIN32)
        if (started_wsa_) { WSACleanup(); started_wsa_ = false; }
#endif
    }

    // Instant: returns cached PTR name, or "" while it resolves in the background.
    std::string lookup(const std::string& ip) {
        if (ip.empty()) return "";
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = cache_.find(ip);
            if (it != cache_.end()) return it->second == kNone ? "" : it->second;
            if (queued_.insert(ip).second) { pending_.push_back(ip); cv_.notify_one(); }
        }
        return "";
    }

private:
    static constexpr const char* kNone = "\x01";        // sentinel: resolved, but no PTR record

    void loop() {
#if defined(_WIN32)
        while (running_) {
            std::string ip;
            {
                std::unique_lock<std::mutex> lk(mtx_);
                cv_.wait(lk, [this] { return !running_ || !pending_.empty(); });
                if (!running_) return;
                ip = pending_.front(); pending_.pop_front();
            }
            std::string name = resolve(ip);
            {
                std::lock_guard<std::mutex> lk(mtx_);
                cache_[ip] = name.empty() ? kNone : name;
                queued_.erase(ip);
            }
        }
#endif
    }

#if defined(_WIN32)
    static std::string resolve(const std::string& ip) {
        sockaddr_in sa{}; sa.sin_family = AF_INET;
        if (InetPtonA(AF_INET, ip.c_str(), &sa.sin_addr) != 1) return "";
        char host[NI_MAXHOST] = {0};
        int rc = getnameinfo(reinterpret_cast<sockaddr*>(&sa), sizeof(sa),
                             host, sizeof(host), nullptr, 0, NI_NAMEREQD);
        if (rc != 0) return "";
        std::string h(host);
        if (h == ip) return "";                         // some stacks echo the IP back
        return h;
    }
#endif

    std::atomic<bool> running_;
    bool started_wsa_;
    std::thread worker_;
    std::mutex mtx_;
    std::condition_variable cv_;
    std::deque<std::string> pending_;
    std::unordered_set<std::string> queued_;
    std::unordered_map<std::string, std::string> cache_;
};

} // namespace bsx
#endif
