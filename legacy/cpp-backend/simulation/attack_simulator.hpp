/* ===================================================================
   BIOSENTINEL X — simulation/attack_simulator.hpp
   Generates a realistic stream of benign + malicious packets, including
   coordinated burst scenarios (DDoS, APT, scans). Lets the system run
   and self-defend with no real network capture (safe, no root/Npcap).
   =================================================================== */
#ifndef BSX_ATTACK_SIMULATOR_HPP
#define BSX_ATTACK_SIMULATOR_HPP

#include "../core/types.hpp"
#include "../core/rng.hpp"
#include <string>
#include <vector>

namespace bsx {

class AttackSimulator {
public:
    AttackSimulator() : rng_(0xBADC0DE), burst_left_(0), intensity_(5) {}

    void set_intensity(int v) { intensity_ = v < 1 ? 1 : v > 10 ? 10 : v; }
    void inject(const std::string& key, int n) { burst_key_ = key; burst_left_ = n; }

    // one packet per call; manages bursts + ambient benign traffic
    RawPacket tick(long long now_ms) {
        maybe_start_burst();
        std::string key;
        if (burst_left_ > 0) { key = burst_key_; --burst_left_; }
        else key = rng_.chance(0.82) ? "normal" : pick_attack();
        return make_packet(key, now_ms);
    }

private:
    RNG rng_; int burst_left_; std::string burst_key_; int intensity_;

    static const std::vector<std::string>& attack_keys() {
        static std::vector<std::string> k = {"port_scan","brute_force","ddos","sql_injection","cmd_injection","xmas_scan","zero_day","apt"};
        return k;
    }
    std::string pick_attack() { return rng_.pick(attack_keys()); }

    void maybe_start_burst() {
        if (burst_left_ > 0) return;
        double atk = 0.06 + intensity_ * 0.05;
        if (rng_.chance(atk)) {
            std::string k = rng_.chance(0.5)
                ? rng_.pick(std::vector<std::string>{"port_scan","brute_force","sql_injection","xmas_scan"})
                : rng_.pick(std::vector<std::string>{"ddos","zero_day","apt","cmd_injection"});
            burst_key_ = k;
            burst_left_ = (k == "ddos") ? rng_.rint(12, 30) : (k == "apt") ? rng_.rint(5, 9) : rng_.rint(3, 8);
        }
    }
    std::string ip(bool external) {
        if (!external) return "10.0." + std::to_string(rng_.rint(0, 255)) + "." + std::to_string(rng_.rint(1, 254));
        return std::to_string(rng_.rint(11, 223)) + "." + std::to_string(rng_.rint(0, 255)) + "." +
               std::to_string(rng_.rint(0, 255)) + "." + std::to_string(rng_.rint(1, 254));
    }
    RawPacket make_packet(const std::string& key, long long now) {
        bool atk = key != "normal";
        RawPacket p; p.profile = key; p.timestamp = now;
        p.geo = atk ? rng_.pick(GEO()) : HOME();
        p.source_ip = (key == "normal" && rng_.chance(0.5)) ? ip(false) : ip(true);
        p.dest_ip = "10.0.0.1"; p.dest_port = rng_.pick(std::vector<int>{22, 80, 443, 3306, 8080, rng_.rint(10000, 65000)});
        p.source_port = rng_.rint(1024, 65000); p.protocol = "TCP";
        p.payload_size = rng_.rint(0, atk ? 4096 : 1400); p.ttl = rng_.rint(48, 128);
        return p;
    }
};

} // namespace bsx
#endif
