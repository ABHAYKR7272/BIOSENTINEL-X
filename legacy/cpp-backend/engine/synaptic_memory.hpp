/* ===================================================================
   BIOSENTINEL X — engine/synaptic_memory.hpp
   The immune memory: BloomFilter (O(1) "seen before?") + HashMap (full
   records) + LRUCache (recent 1000) + Trie (prefix recall). Remembers
   every attack permanently.
   =================================================================== */
#ifndef BSX_SYNAPTIC_MEMORY_HPP
#define BSX_SYNAPTIC_MEMORY_HPP

#include "../core/types.hpp"
#include "../core/bloom_filter.hpp"
#include "../core/hash_map.hpp"
#include "../core/trie.hpp"
#include "../core/heap.hpp"
#include <string>
#include <vector>

namespace bsx {

struct MemRecord {
    std::string dna, type, label, source_ip;
    int danger = 0, count = 0;
    long long first_seen = 0, last_seen = 0;
    bool blocked = false;
};

class SynapticMemory {
public:
    SynapticMemory() : seen_(1 << 18, 5), recent_(1000) {}

    bool has_seen_before(const std::string& dna) const { return seen_.might_contain(dna); }

    void memorize(const PacketDNA& d, bool blocked) {
        bool isNew = !seen_.might_contain(d.sequence);
        seen_.insert(d.sequence);
        MemRecord* rec = memory_.find(d.sequence);
        if (rec) { rec->count++; rec->last_seen = d.timestamp; rec->blocked = blocked; }
        else {
            MemRecord m; m.dna = d.sequence; m.type = d.profile; m.label = d.label;
            m.danger = d.danger_level; m.count = 1; m.first_seen = m.last_seen = d.timestamp;
            m.source_ip = d.source_ip; m.blocked = blocked;
            memory_.insert(d.sequence, m);
            AttackData ad; ad.attack_id = d.dna_id; ad.attack_type = d.profile;
            ad.danger_level = d.danger_level; ad.dna_sequence = d.sequence; ad.occurrence_count = 1;
            trie_.insert(d.sequence, ad);
        }
        recent_.put(d.sequence, *memory_.find(d.sequence));
        (void)isNew;
    }

    const MemRecord* recall_exact(const std::string& dna) const { return memory_.find(dna); }
    size_t size() const { return memory_.size(); }

    std::vector<MemRecord> top_threats(int n) {
        MaxHeap<std::pair<int, std::string>> h;       // (danger, dna)
        for (auto& k : memory_.keys()) { const MemRecord* r = memory_.find(k); h.insert({r->danger, k}); }
        std::vector<MemRecord> out;
        for (int i = 0; i < n && !h.empty(); ++i) { auto [d, key] = h.extract_top(); (void)d; out.push_back(*memory_.find(key)); }
        return out;
    }
    std::vector<MemRecord> recent(int /*n*/) { return recent_.values(); }

    // iterate all records (for precognition trend counting)
    std::vector<MemRecord> all() { std::vector<MemRecord> out; for (auto& k : memory_.keys()) out.push_back(*memory_.find(k)); return out; }

private:
    BloomFilter seen_;
    HashMap<std::string, MemRecord> memory_;
    LRUCache<std::string, MemRecord> recent_;
    Trie trie_;
};

} // namespace bsx
#endif
