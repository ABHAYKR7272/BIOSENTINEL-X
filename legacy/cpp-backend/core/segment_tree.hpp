/* ===================================================================
   BIOSENTINEL X — core/segment_tree.hpp
   Segment tree with lazy propagation supporting range-add updates and
   range sum / min / max queries in O(log n). Powers time-window attack
   intensity and the consciousness self-audit performance tracker.
   =================================================================== */
#ifndef BSX_SEGMENT_TREE_HPP
#define BSX_SEGMENT_TREE_HPP

#include <vector>
#include <algorithm>
#include <climits>

namespace bsx {

class SegmentTree {
public:
    explicit SegmentTree(const std::vector<long long>& data)
        : n_((int)data.size()), sum_(4 * std::max(1, n_)), mn_(4 * std::max(1, n_)),
          mx_(4 * std::max(1, n_)), lazy_(4 * std::max(1, n_), 0) {
        if (n_ > 0) build(1, 0, n_ - 1, data);
    }
    explicit SegmentTree(int n) : SegmentTree(std::vector<long long>(std::max(0, n), 0)) {}

    void range_add(int l, int r, long long delta) { if (n_ && l <= r) update(1, 0, n_ - 1, l, r, delta); }
    void point_set(int i, long long val) { long long cur = query_sum(i, i); range_add(i, i, val - cur); }

    long long query_sum(int l, int r) { return n_ ? qsum(1, 0, n_ - 1, l, r) : 0; }
    long long range_min(int l, int r) { return n_ ? qmin(1, 0, n_ - 1, l, r) : 0; }
    long long range_max(int l, int r) { return n_ ? qmax(1, 0, n_ - 1, l, r) : 0; }
    int size() const { return n_; }

private:
    int n_;
    std::vector<long long> sum_, mn_, mx_, lazy_;

    void build(int node, int lo, int hi, const std::vector<long long>& a) {
        if (lo == hi) { sum_[node] = mn_[node] = mx_[node] = a[lo]; return; }
        int mid = (lo + hi) / 2;
        build(2 * node, lo, mid, a); build(2 * node + 1, mid + 1, hi, a);
        pull(node);
    }
    void pull(int node) {
        sum_[node] = sum_[2 * node] + sum_[2 * node + 1];
        mn_[node] = std::min(mn_[2 * node], mn_[2 * node + 1]);
        mx_[node] = std::max(mx_[2 * node], mx_[2 * node + 1]);
    }
    void apply(int node, int lo, int hi, long long d) {
        sum_[node] += d * (hi - lo + 1); mn_[node] += d; mx_[node] += d; lazy_[node] += d;
    }
    void push(int node, int lo, int hi) {
        if (lazy_[node]) {
            int mid = (lo + hi) / 2;
            apply(2 * node, lo, mid, lazy_[node]);
            apply(2 * node + 1, mid + 1, hi, lazy_[node]);
            lazy_[node] = 0;
        }
    }
    void update(int node, int lo, int hi, int l, int r, long long d) {
        if (r < lo || hi < l) return;
        if (l <= lo && hi <= r) { apply(node, lo, hi, d); return; }
        push(node, lo, hi); int mid = (lo + hi) / 2;
        update(2 * node, lo, mid, l, r, d); update(2 * node + 1, mid + 1, hi, l, r, d);
        pull(node);
    }
    long long qsum(int node, int lo, int hi, int l, int r) {
        if (r < lo || hi < l) return 0;
        if (l <= lo && hi <= r) return sum_[node];
        push(node, lo, hi); int mid = (lo + hi) / 2;
        return qsum(2 * node, lo, mid, l, r) + qsum(2 * node + 1, mid + 1, hi, l, r);
    }
    long long qmin(int node, int lo, int hi, int l, int r) {
        if (r < lo || hi < l) return LLONG_MAX;
        if (l <= lo && hi <= r) return mn_[node];
        push(node, lo, hi); int mid = (lo + hi) / 2;
        return std::min(qmin(2 * node, lo, mid, l, r), qmin(2 * node + 1, mid + 1, hi, l, r));
    }
    long long qmax(int node, int lo, int hi, int l, int r) {
        if (r < lo || hi < l) return LLONG_MIN;
        if (l <= lo && hi <= r) return mx_[node];
        push(node, lo, hi); int mid = (lo + hi) / 2;
        return std::max(qmax(2 * node, lo, mid, l, r), qmax(2 * node + 1, mid + 1, hi, l, r));
    }
};

} // namespace bsx
#endif
