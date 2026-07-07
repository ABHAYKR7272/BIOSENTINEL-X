/* ===================================================================
   BIOSENTINEL X — core/rng.hpp
   Small deterministic PRNG (mulberry32) + helpers. Mirrors the JS core
   so simulated traffic feels identical across backend and dashboard.
   =================================================================== */
#ifndef BSX_RNG_HPP
#define BSX_RNG_HPP

#include <cstdint>
#include <vector>
#include <string>
#include <cmath>

namespace bsx {

class RNG {
public:
    explicit RNG(uint32_t seed = 0x1337C0DE) : a_(seed) {}
    double next() {
        a_ += 0x6D2B79F5u;
        uint32_t t = a_;
        t = (t ^ (t >> 15)) * (1u | t);
        t ^= t + (t ^ (t >> 7)) * (61u | t);
        return ((t ^ (t >> 14)) >> 0) / 4294967296.0;
    }
    double range(double a, double b) { return a + (b - a) * next(); }
    int rint(int a, int b) { return a + (int)(next() * (b - a + 1)); }
    bool chance(double p) { return next() < p; }
    template <typename T> const T& pick(const std::vector<T>& v) { return v[(size_t)(next() * v.size()) % v.size()]; }
private:
    uint32_t a_;
};

} // namespace bsx
#endif
