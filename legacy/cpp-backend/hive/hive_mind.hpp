/* ===================================================================
   BIOSENTINEL X — hive/hive_mind.hpp
   Global hive mind. Shares attack DNA with allied nodes, computes an
   epidemic R0 for how fast immunity spreads, and votes on global danger
   via a MaxHeap consensus. Shared signatures live in a global Trie.
   =================================================================== */
#ifndef BSX_HIVE_MIND_HPP
#define BSX_HIVE_MIND_HPP

#include "../core/types.hpp"
#include "../core/heap.hpp"
#include "../core/trie.hpp"
#include <string>
#include <vector>

namespace bsx {

class HiveMind {
public:
    HiveMind() {
        nodes_ = {
            {"BSX-CORE-IN", "New Delhi", "IN", 28.6, 77.2, true},
            {"BSX-NL-01", "Amsterdam", "NL", 52.4, 4.9, false},
            {"BSX-GB-01", "London", "GB", 51.5, -0.1, false},
            {"BSX-US-01", "New York", "US", 40.7, -74.0, false},
            {"BSX-SG-01", "Singapore", "SG", 1.35, 103.8, false},
            {"BSX-JP-01", "Tokyo", "JP", 35.7, 139.7, false},
            {"BSX-AU-01", "Sydney", "AU", -33.9, 151.2, false},
            {"BSX-NG-01", "Lagos", "NG", 6.5, 3.4, false}
        };
        shared_ = 0;
    }

    // returns the epidemic R0 for this shared threat
    double share(const PacketDNA& d) {
        ++shared_;
        AttackData ad; ad.attack_id = d.dna_id; ad.attack_type = d.profile; ad.danger_level = d.danger_level; ad.dna_sequence = d.sequence;
        global_trie_.insert(d.sequence, ad);
        consensus_.insert({(double)d.danger_level, d.dna_id});
        return 2.4 + (d.danger_level / 10.0) * 2.2;
    }
    double global_danger() const { return consensus_.empty() ? 0 : consensus_.peek().first; }
    const std::vector<HiveNode>& nodes() const { return nodes_; }
    int total_nodes() const { return (int)nodes_.size(); }
    int shared() const { return shared_; }

private:
    std::vector<HiveNode> nodes_;
    MaxHeap<std::pair<double, std::string>> consensus_;
    Trie global_trie_;
    int shared_;
};

} // namespace bsx
#endif
