/* ===================================================================
   BIOSENTINEL X — engine/evolution_engine.hpp
   Mutation + strain detection. LCS similarity over DNA segments plus a
   suffix-array longest-common-substring to pinpoint exactly which part
   of the strand mutated. Tracks the attack phylogeny.
   =================================================================== */
#ifndef BSX_EVOLUTION_ENGINE_HPP
#define BSX_EVOLUTION_ENGINE_HPP

#include "../core/types.hpp"
#include "../core/suffix_array.hpp"
#include "synaptic_memory.hpp"
#include <vector>
#include <string>
#include <algorithm>

namespace bsx {

class EvolutionEngine {
public:
    explicit EvolutionEngine(SynapticMemory* mem) : memory_(mem), mutations_(0) {}

    MutationReport analyze(const PacketDNA& d) {
        MutationReport r; double best = 0; const MemRecord* bestRec = nullptr;
        // NOTE: bind the snapshot to a local so pointers into it stay valid
        // for the whole function (all() returns a fresh vector by value).
        const std::vector<MemRecord> records = memory_->all();
        for (const auto& rec : records) {
            double s = similarity(d.segments, split(rec.dna));
            if (s > best) { best = s; bestRec = &rec; }
        }
        r.similarity = best;
        if (!bestRec) { r.type = "novel"; return r; }
        r.parent_label = bestRec->label;
        if (best >= 0.999) { r.type = "known"; }
        else if (best >= MUTATION_THRESHOLD) {
            r.type = best > 0.88 ? "minor" : "major"; ++mutations_;
            // pinpoint changed region via longest common substring
            std::string lcs = SuffixArray::longest_common_substring(d.sequence, bestRec->dna);
            r.changed.push_back(lcs.empty() ? "unknown" : ("diverges after \"" + lcs + "\""));
        } else if (best < NEW_STRAIN_THRESHOLD) { r.type = "strain"; }
        else { r.type = "major"; }
        return r;
    }

    int mutation_count() const { return mutations_; }

    // crude segment LCS ratio (mirrors the dashboard's similarity metric)
    static double similarity(const std::vector<std::string>& a, const std::vector<std::string>& b) {
        int m = (int)a.size(), n = (int)b.size();
        if (!m || !n) return 0;
        std::vector<std::vector<int>> dp(m + 1, std::vector<int>(n + 1, 0));
        for (int i = 1; i <= m; ++i) for (int j = 1; j <= n; ++j)
            dp[i][j] = (a[i - 1] == b[j - 1]) ? dp[i - 1][j - 1] + 1 : std::max(dp[i - 1][j], dp[i][j - 1]);
        return (double)dp[m][n] / std::max(m, n);
    }

private:
    SynapticMemory* memory_; int mutations_;
    static constexpr double MUTATION_THRESHOLD = 0.70;
    static constexpr double NEW_STRAIN_THRESHOLD = 0.30;

    // split a dna sequence string back into coarse segments by '-'
    static std::vector<std::string> split(const std::string& s) {
        std::vector<std::string> out; std::string cur;
        for (char c : s) { cur += c; if (c == '-') { out.push_back(cur); cur.clear(); } }
        if (!cur.empty()) out.push_back(cur);
        return out;
    }
};

} // namespace bsx
#endif
