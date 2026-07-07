/* ===================================================================
   BIOSENTINEL X — phantom/phantom_matrix.hpp
   The infinite honeypot. A CustomStack tracks the attacker's layer
   depth; a DoublyLinkedList records every action for replay/analysis.
   The maze has no exit — we harvest technique until they give up.
   =================================================================== */
#ifndef BSX_PHANTOM_MATRIX_HPP
#define BSX_PHANTOM_MATRIX_HPP

#include "../core/types.hpp"
#include "../core/rng.hpp"
#include "../core/stack.hpp"
#include "../core/linked_list.hpp"
#include <string>
#include <vector>

namespace bsx {

class PhantomMatrix {
public:
    PhantomMatrix() : rng_(31337), active_(false), depth_(0), skill_(0), hits_(0) {}

    void engage(const std::string& ip) {
        static const std::vector<std::string> os = {"LINUX-UBUNTU", "DEBIAN", "WIN-SERVER", "FREEBSD", "MACOS"};
        active_ = true; ip_ = ip; depth_ = 0; skill_ = 0; os_ = rng_.pick(os);
        layers_.clear(); log_.clear(); ++hits_;
    }
    bool active() const { return active_; }
    const std::string& ip() const { return ip_; }
    const std::string& os() const { return os_; }
    int depth() const { return depth_; }
    double skill() const { return skill_; }
    int hits() const { return hits_; }

    // advance the attacker; returns true and fills `out` if an action occurred
    bool step(AttackerAction& out) {
        if (!active_) return false;
        static const std::vector<std::string> acts = {
            "ls -la /", "cat /etc/passwd", "sudo -l", "wget payload.sh", "cd /var/www",
            "mysql -u root", "nc -lvp 4444", "find / -perm -4000", "cat shadow", "ssh admin@db", "curl c2.host"};
        bool acted = false;
        if (rng_.chance(0.5)) {
            std::string a = rng_.pick(acts);
            if (rng_.chance(0.55)) ++depth_;
            bool juicy = a.find("passwd") != std::string::npos || a.find("shadow") != std::string::npos ||
                         a.find("4000") != std::string::npos || a.find("c2") != std::string::npos || a.find("payload") != std::string::npos;
            skill_ = clamp01(skill_ + (juicy ? 0.12 : 0.04));
            out.act = a; out.depth = depth_; out.os = os_; out.skill = skill_;
            log_.push_back(out);
            layers_.push("layer-" + std::to_string(depth_));
            acted = true;
        }
        if (depth_ > 18 || rng_.chance(0.02)) active_ = false;   // attacker exhausted / ejected
        return acted;
    }
    int actions_recorded() const { return (int)log_.size(); }

private:
    RNG rng_; bool active_; std::string ip_, os_; int depth_; double skill_; int hits_;
    CustomStack<std::string> layers_;
    DoublyLinkedList<AttackerAction> log_;
    static double clamp01(double v) { return v < 0 ? 0 : v > 1 ? 1 : v; }
};

} // namespace bsx
#endif
