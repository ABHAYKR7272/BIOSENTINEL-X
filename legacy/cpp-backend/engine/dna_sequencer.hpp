/* ===================================================================
   BIOSENTINEL X — engine/dna_sequencer.hpp
   Packet → DNA sequencing + the Quantum Layer (Schrödinger's Firewall).
   Encodes each packet into a DNA strand and builds a superposition of
   SAFE / MALICIOUS / MUTATION states that collapses on observation.
   =================================================================== */
#ifndef BSX_DNA_SEQUENCER_HPP
#define BSX_DNA_SEQUENCER_HPP

#include "../core/types.hpp"
#include "../core/rng.hpp"
#include <algorithm>

namespace bsx {

class DNASequencer {
public:
    explicit DNASequencer(uint32_t seed = 9001) : rng_(seed), counter_(0) {}

    PacketDNA sequence(const RawPacket& pkt) {
        const Profile* p = find_profile(pkt.profile.empty() ? "normal" : pkt.profile);
        if (!p) p = find_profile("normal");

        PacketDNA d;
        d.dna_id = "dna-" + std::to_string(counter_++);
        d.profile = p->key; d.label = p->label; d.color = p->color;
        d.source_ip = pkt.source_ip; d.geo = pkt.geo; d.timestamp = pkt.timestamp;
        d.segments = p->dna;
        if (p->key == "zero_day" && rng_.chance(0.6))
            d.segments.insert(d.segments.begin() + 2, "X" + helix(2) + "-");

        d.danger_level = (p->key == "normal") ? rng_.rint(0, 1) : rng_.rint(p->dmin, p->dmax);
        d.malicious_probability = (p->key == "normal")
            ? rng_.range(0, 0.18)
            : clamp01(d.danger_level / 10.0 + rng_.range(-0.08, 0.08));

        std::string joined; for (auto& s : d.segments) joined += s;
        d.sequence = helix(4) + "-" + joined + helix(3);

        superpose(d);
        return d;
    }

    // REAL path: build a DNA strand deterministically from observed flow
    // features + the live classifier's verdict (no randomness — the same
    // flow always sequences to the same strand, which is what makes the
    // evolution/mutation analysis meaningful on real data).
    PacketDNA sequence_real(const RawPacket& pkt, const std::string& profileKey,
                            int danger, double mal, const std::vector<std::string>& segs) {
        const Profile* p = find_profile(profileKey);
        if (!p) p = find_profile("normal");

        PacketDNA d;
        d.dna_id = "dna-" + std::to_string(counter_++);
        d.profile = p->key; d.label = p->label; d.color = p->color;
        d.source_ip = pkt.source_ip; d.geo = pkt.geo; d.timestamp = pkt.timestamp;
        d.segments = segs.empty() ? p->dna : segs;
        d.danger_level = danger;
        d.malicious_probability = clamp01(mal);

        uint32_t h = fnv1a(pkt.source_ip + ":" + std::to_string(pkt.dest_port) + "|" + pkt.process + "|" + p->key);
        std::string joined; for (auto& s : d.segments) joined += s;
        d.sequence = helix_h(h, 4) + "-" + joined + helix_h(h * 2654435761u + 1u, 3);

        superpose_real(d);
        return d;
    }

private:
    RNG rng_; long long counter_;

    static double clamp01(double v) { return v < 0 ? 0 : v > 1 ? 1 : v; }
    std::string helix(int n) { static const char* N = "ACGT"; std::string s; for (int i = 0; i < n; ++i) s += N[rng_.rint(0, 3)]; return s; }

    static uint32_t fnv1a(const std::string& s) {
        uint32_t h = 2166136261u; for (unsigned char c : s) { h ^= c; h *= 16777619u; } return h;
    }
    static std::string helix_h(uint32_t seed, int n) {
        static const char* N = "ACGT"; std::string s;
        for (int i = 0; i < n; ++i) { seed = seed * 1664525u + 1013904223u; s += N[(seed >> 24) & 3]; }
        return s;
    }
    // Probability distribution over SAFE / MALICIOUS / ANOMALY, collapsed
    // deterministically onto the verdict (the highest-probability state).
    void superpose_real(PacketDNA& d) {
        double mal = d.malicious_probability;
        double pMut = clamp01(0.08 + (d.profile == "unknown_remote" || d.profile == "apt" || d.profile == "beacon" ? 0.30 : 0.0)) * (0.3 + mal);
        double pMal = mal, pSafe = (1 - mal) * 0.9;
        double sum = pMal + pSafe + pMut; if (sum <= 0) sum = 1;
        pMal /= sum; pSafe /= sum; pMut /= sum;
        d.states = { {"SAFE", pSafe, "bio"}, {"MALICIOUS", pMal, "threat"}, {"MUTATION", pMut, "plasma"} };
        d.verdict = d.states[0];
        for (auto& st : d.states) if (st.p > d.verdict.p) d.verdict = st;
        d.collapsed = d.verdict;                       // deterministic observation
    }

    void superpose(PacketDNA& d) {
        double mal = d.malicious_probability;
        double pMal = mal, pSafe = (1 - mal) * 0.9;
        double pMut = clamp01(0.12 + (d.profile == "zero_day" ? 0.3 : 0)) * mal;
        double sum = pMal + pSafe + pMut; if (sum <= 0) sum = 1;
        pMal /= sum; pSafe /= sum; pMut /= sum;
        d.states = { {"SAFE", pSafe, "bio"}, {"MALICIOUS", pMal, "threat"}, {"MUTATION", pMut, "plasma"} };
        // collapse
        double r = rng_.next(), acc = 0; d.collapsed = d.states[0];
        for (auto& st : d.states) { acc += st.p; if (r <= acc) { d.collapsed = st; break; } }
        // verdict = highest probability
        d.verdict = d.states[0];
        for (auto& st : d.states) if (st.p > d.verdict.p) d.verdict = st;
    }
};

} // namespace bsx
#endif
