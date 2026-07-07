/* ===================================================================
   BIOSENTINEL X — core/suffix_array.hpp
   Suffix array (prefix doubling, O(n log n)) + Kasai LCP. Used by the
   Evolution Engine to find exactly which DNA segments mutated between
   two attack strains (longest common substring).
   =================================================================== */
#ifndef BSX_SUFFIX_ARRAY_HPP
#define BSX_SUFFIX_ARRAY_HPP

#include <string>
#include <vector>
#include <algorithm>
#include <numeric>

namespace bsx {

class SuffixArray {
public:
    SuffixArray() {}
    explicit SuffixArray(const std::string& text) { build(text); }

    void build(const std::string& text) {
        s_ = text; int n = (int)s_.size();
        sa_.assign(n, 0); rank_.assign(n, 0);
        if (n == 0) return;
        std::vector<int> tmp(n);
        for (int i = 0; i < n; ++i) { sa_[i] = i; rank_[i] = (unsigned char)s_[i]; }
        for (int k = 1; k < n; k <<= 1) {
            auto cmp = [&](int a, int b) {
                if (rank_[a] != rank_[b]) return rank_[a] < rank_[b];
                int ra = a + k < n ? rank_[a + k] : -1;
                int rb = b + k < n ? rank_[b + k] : -1;
                return ra < rb;
            };
            std::sort(sa_.begin(), sa_.end(), cmp);
            tmp[sa_[0]] = 0;
            for (int i = 1; i < n; ++i) tmp[sa_[i]] = tmp[sa_[i - 1]] + (cmp(sa_[i - 1], sa_[i]) ? 1 : 0);
            rank_ = tmp;
            if (rank_[sa_[n - 1]] == n - 1) break;
        }
        build_lcp();
    }

    // all start positions where pattern occurs (unsorted)
    std::vector<int> search(const std::string& pat) const {
        std::vector<int> res; int n = (int)s_.size(), m = (int)pat.size();
        if (m == 0 || n == 0) return res;
        int lo = 0, hi = n;                          // lower bound
        while (lo < hi) { int mid = (lo + hi) / 2; if (s_.compare(sa_[mid], m, pat) < 0) lo = mid + 1; else hi = mid; }
        int start = lo; hi = n;
        while (lo < hi) { int mid = (lo + hi) / 2; if (s_.compare(sa_[mid], m, pat) <= 0) lo = mid + 1; else hi = mid; }
        for (int i = start; i < lo; ++i) res.push_back(sa_[i]);
        return res;
    }

    const std::vector<int>& array() const { return sa_; }
    const std::vector<int>& lcp() const { return lcp_; }

    // longest common substring of two strings (independent helper)
    static std::string longest_common_substring(const std::string& a, const std::string& b) {
        if (a.empty() || b.empty()) return "";
        std::string s = a + '\x01' + b;
        SuffixArray sa(s); int n = (int)s.size(), split = (int)a.size();
        int best = 0, bestPos = 0;
        for (int i = 1; i < n; ++i) {
            int x = sa.sa_[i - 1], y = sa.sa_[i];
            bool diff = (x < split) != (y < split);   // suffixes from different halves
            if (diff && sa.lcp_[i] > best) { best = sa.lcp_[i]; bestPos = x; }
        }
        return s.substr(bestPos, best);
    }

private:
    std::string s_;
    std::vector<int> sa_, rank_, lcp_;

    void build_lcp() {                                // Kasai's algorithm
        int n = (int)s_.size(); lcp_.assign(n, 0);
        std::vector<int> inv(n, 0);
        for (int i = 0; i < n; ++i) inv[sa_[i]] = i;
        int k = 0;
        for (int i = 0; i < n; ++i) {
            if (inv[i] == 0) { k = 0; continue; }
            int j = sa_[inv[i] - 1];
            while (i + k < n && j + k < n && s_[i + k] == s_[j + k]) ++k;
            lcp_[inv[i]] = k; if (k) --k;
        }
    }
};

} // namespace bsx
#endif
