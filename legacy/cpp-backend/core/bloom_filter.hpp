/* ===================================================================
   BIOSENTINEL X — core/bloom_filter.hpp
   Bloom filter from scratch with five distinct hash functions. Answers
   "have I seen this attack DNA before?" in O(1) with no false negatives.
   =================================================================== */
#ifndef BSX_BLOOM_FILTER_HPP
#define BSX_BLOOM_FILTER_HPP

#include <vector>
#include <string>
#include <cstdint>
#include <cmath>

namespace bsx {

class BloomFilter {
public:
    explicit BloomFilter(size_t bits = 1 << 16, int num_hashes = 5)
        : bits_(bits ? bits : 1), k_(num_hashes < 1 ? 1 : num_hashes),
          words_((bits_ + 63) / 64, 0ULL), inserted_(0) {}

    void insert(const std::string& s) {
        for (int i = 0; i < k_; ++i) set_bit(nth_hash(s, i) % bits_);
        ++inserted_;
    }
    bool might_contain(const std::string& s) const {
        for (int i = 0; i < k_; ++i) if (!get_bit(nth_hash(s, i) % bits_)) return false;
        return true;
    }
    // theoretical false-positive probability (1 - e^{-kn/m})^k
    double false_positive_rate() const {
        double m = (double)bits_, n = (double)inserted_, k = (double)k_;
        return std::pow(1.0 - std::exp(-k * n / m), k);
    }
    double fill_ratio() const {
        size_t set = 0; for (uint64_t w : words_) set += popcount(w);
        return (double)set / (double)bits_;
    }
    void clear() { std::fill(words_.begin(), words_.end(), 0ULL); inserted_ = 0; }
    size_t inserted() const { return inserted_; }

    /* --- five distinct hash functions --- */
    static uint64_t fnv1a(const std::string& s) {
        uint64_t h = 1469598103934665603ULL;
        for (unsigned char c : s) { h ^= c; h *= 1099511628211ULL; } return h;
    }
    static uint64_t murmur(const std::string& s) {            // simplified MurmurHash3 finalizer mix
        uint64_t h = 0xC6A4A7935BD1E995ULL ^ (s.size() * 0x9E3779B97F4A7C15ULL);
        for (unsigned char c : s) { h ^= c; h *= 0xC6A4A7935BD1E995ULL; h ^= h >> 47; }
        h ^= h >> 33; h *= 0xFF51AFD7ED558CCDULL; h ^= h >> 33; return h;
    }
    static uint64_t djb2(const std::string& s) {
        uint64_t h = 5381; for (unsigned char c : s) h = ((h << 5) + h) + c; return h;
    }
    static uint64_t sdbm(const std::string& s) {
        uint64_t h = 0; for (unsigned char c : s) h = c + (h << 6) + (h << 16) - h; return h;
    }
    static uint64_t jenkins(const std::string& s) {
        uint64_t h = 0; for (unsigned char c : s) { h += c; h += h << 10; h ^= h >> 6; }
        h += h << 3; h ^= h >> 11; h += h << 15; return h;
    }

private:
    size_t bits_; int k_; std::vector<uint64_t> words_; size_t inserted_;

    // double hashing: g_i(x) = fnv1a + i*murmur + i*i*djb2 (+ others seeded)
    uint64_t nth_hash(const std::string& s, int i) const {
        switch (i % 5) {
            case 0: return fnv1a(s);
            case 1: return murmur(s);
            case 2: return djb2(s);
            case 3: return sdbm(s);
            default: return jenkins(s) + (uint64_t)i * 0x9E3779B1u;
        }
    }
    void set_bit(size_t i) { words_[i >> 6] |= (1ULL << (i & 63)); }
    bool get_bit(size_t i) const { return (words_[i >> 6] >> (i & 63)) & 1ULL; }
    static int popcount(uint64_t x) { int c = 0; while (x) { x &= x - 1; ++c; } return c; }
};

} // namespace bsx
#endif
