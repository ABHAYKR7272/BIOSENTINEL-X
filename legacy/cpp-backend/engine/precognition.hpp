/* ===================================================================
   BIOSENTINEL X — engine/precognition.hpp
   Future-attack predictor. Counts attack-family trends from synaptic
   memory, extrapolates probabilities for the next horizon, and keeps an
   hourly histogram in a SegmentTree for time-window queries.
   =================================================================== */
#ifndef BSX_PRECOGNITION_HPP
#define BSX_PRECOGNITION_HPP

#include "../core/types.hpp"
#include "../core/rng.hpp"
#include "../core/segment_tree.hpp"
#include "synaptic_memory.hpp"
#include <vector>
#include <string>
#include <algorithm>
#include <map>

namespace bsx {

class PrecognitionEngine {
public:
    explicit PrecognitionEngine(SynapticMemory* mem) : memory_(mem), rng_(7), hourly_(24) {}

    // Deterministic forecast from REAL observed history: the likelihood the
    // next flagged event belongs to each family is its observed frequency
    // share, lightly boosted by recency; ETA scales inversely with how often
    // we have actually seen it. No random numbers — only the real record set.
    std::vector<Prediction> predict() {
        std::map<std::string, int> counts; int total = 0;
        long long newest = 0;
        std::map<std::string, long long> last_of;
        for (auto& r : memory_->all()) {
            if (r.type == "normal") continue;                 // benign is not a "future attack"
            counts[r.type] += r.count; total += r.count;
            if (r.last_seen > last_of[r.type]) last_of[r.type] = r.last_seen;
            if (r.last_seen > newest) newest = r.last_seen;
        }
        std::vector<Prediction> preds;
        if (total == 0) return preds;                          // nothing observed yet -> predict nothing

        for (auto& p : PROFILES()) {
            if (p.key == "normal") continue;
            int c = counts[p.key];
            if (c == 0) continue;                              // only forecast families we have actually seen
            double share = (double)c / total;
            // recency boost: families seen recently are more likely to recur soon
            double recency = newest > 0 ? clamp((double)last_of[p.key] / (double)newest, 0.0, 1.0) : 0.0;
            double prob = clamp(0.10 + share * 0.8 + recency * 0.10, 0.02, 0.97);
            Prediction pr; pr.type = p.key; pr.label = p.label; pr.color = p.color;
            pr.probability = prob;
            pr.eta = c >= 12 ? "<1h" : c >= 5 ? "~6h" : c >= 2 ? "~12h" : "~24h";
            pr.reason = p.label + ": observed " + std::to_string(c) + "x (" +
                        std::to_string((int)(share * 100)) + "% of flagged history)" +
                        (recency > 0.8 ? ", active now." : ".");
            preds.push_back(pr);
        }
        std::sort(preds.begin(), preds.end(), [](const Prediction& a, const Prediction& b) { return a.probability > b.probability; });
        if (preds.size() > 6) preds.resize(6);
        return preds;
    }

    void record_hour(int hour) { if (hour >= 0 && hour < 24) hourly_.range_add(hour, hour, 1); }
    long long attacks_in_window(int h0, int h1) { return hourly_.query_sum(h0, h1); }

private:
    SynapticMemory* memory_; RNG rng_; SegmentTree hourly_;
    static double clamp(double v, double a, double b) { return v < a ? a : v > b ? b : v; }
};

} // namespace bsx
#endif
