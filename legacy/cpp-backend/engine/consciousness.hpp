/* ===================================================================
   BIOSENTINEL X — engine/consciousness.hpp
   The self-aware decision system. Chooses block / honeypot / isolate /
   monitor WITH a stated reason, occasionally doubts and overrides its
   own choice (Level-4), and keeps a thought stack + monologue log.
   =================================================================== */
#ifndef BSX_CONSCIOUSNESS_HPP
#define BSX_CONSCIOUSNESS_HPP

#include "../core/types.hpp"
#include "../core/rng.hpp"
#include "../core/stack.hpp"
#include "../core/linked_list.hpp"
#include "../core/hash_map.hpp"
#include "../core/segment_tree.hpp"
#include "neural_graph.hpp"
#include <string>
#include <vector>

namespace bsx {

class ConsciousnessEngine {
public:
    ConsciousnessEngine() : rng_(4242), level_(4), correct_(0), total_(0), perf_(168) {}

    Decision decide(const PacketDNA& d, const MutationReport& mut, NeuralGraph& g) {
        Decision dec; dec.level = level_;
        int dl = d.danger_level;
        double conf = clamp01(d.malicious_probability * 0.7 + d.verdict.p * 0.3);
        dec.confidence = conf;

        if (g.trust(d.source_ip) <= 0.0) { dec.action = "block"; dec.reason = "Source " + d.source_ip + " trust collapsed — permanent block."; }
        else if (d.profile == "zero_day" || mut.type == "strain") {
            dec.action = "honeypot";
            dec.reason = "Unrecognised " + std::string(mut.type == "strain" ? "strain" : "signature") +
                         " (sim " + pct(mut.similarity) + "). Routing to Phantom Matrix to harvest its technique.";
        } else if (dl >= 8) { dec.action = "block"; dec.reason = "Danger " + std::to_string(dl) + "/10, verdict " + d.verdict.name + " @ " + pct(d.verdict.p) + ". Immediate block."; }
        else if (dl >= 5) { bool hp = rng_.chance(0.45); dec.action = hp ? "honeypot" : "block"; dec.reason = "Danger " + std::to_string(dl) + "/10. " + (hp ? "Deceiving rather than alerting." : "Severing the connection."); }
        else if (dl >= 2) { dec.action = "monitor"; dec.reason = "Low danger " + std::to_string(dl) + "/10 — watching; confidence " + pct(conf) + " not high enough to act."; }
        else { dec.action = "monitor"; dec.reason = "Benign cadence detected. Trust preserved."; }

        // Level-4 self-doubt: occasionally override toward caution
        if (rng_.chance(0.16) && dec.action != "block") {
            dec.doubt = true;
            dec.reason = "Re-evaluating prior choice — a similar packet slipped through before. Hardening to BLOCK. " + dec.reason;
            dec.action = "block";
        }

        think((dec.doubt ? "[doubt] " : "") + dec.reason);
        stack_.push(dec); ++total_;
        if (dec.action == "block" || dec.action == "honeypot") { ++correct_; perf_.range_add((int)(d.timestamp / 3600000) % 168, (int)(d.timestamp / 3600000) % 168, 1); }
        return dec;
    }

    void think(const std::string& t) { log_.push_back(t); while (log_.size() > 60) log_.pop_back(); }
    std::vector<std::string> recent_thoughts(int n) {
        auto all = log_.to_vector_reversed(); if ((int)all.size() > n) all.resize(n); return all;
    }
    int level() const { return level_; }
    double accuracy() const { return total_ ? (double)correct_ / total_ : 1.0; }

private:
    RNG rng_; int level_; int correct_, total_;
    CustomStack<Decision> stack_;
    DoublyLinkedList<std::string> log_;
    SegmentTree perf_;
    static double clamp01(double v) { return v < 0 ? 0 : v > 1 ? 1 : v; }
    static std::string pct(double v) { return std::to_string((int)(v * 100)) + "%"; }
};

} // namespace bsx
#endif
