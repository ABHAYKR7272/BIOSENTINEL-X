/* ===================================================================
   BIOSENTINEL X — core/heap.hpp
   Array-based binary heaps (Min + Max) from scratch. Backs the priority
   queue, crisis triage, consensus voting and top-threat selection.
   =================================================================== */
#ifndef BSX_HEAP_HPP
#define BSX_HEAP_HPP

#include <vector>
#include <utility>

namespace bsx {

template <typename T, bool IsMax>
class Heap {
public:
    Heap() {}
    explicit Heap(const std::vector<T>& data) : a_(data) { build_heap(); }

    void insert(const T& v) { a_.push_back(v); sift_up(a_.size() - 1); }

    const T& peek() const { return a_.front(); }   // caller ensures non-empty

    T extract_top() {
        T top = a_.front();
        a_.front() = a_.back(); a_.pop_back();
        if (!a_.empty()) sift_down(0);
        return top;
    }

    void build_heap() { for (int i = (int)a_.size() / 2 - 1; i >= 0; --i) sift_down(i); }

    // Sorted ascending for Max-heap, descending for Min-heap (classic heapsort).
    std::vector<T> heap_sort() {
        std::vector<T> out = a_; Heap<T, IsMax> tmp(out);
        std::vector<T> res; res.reserve(out.size());
        while (!tmp.empty()) res.push_back(tmp.extract_top());
        return res;
    }

    bool empty() const { return a_.empty(); }
    size_t size() const { return a_.size(); }
    const std::vector<T>& data() const { return a_; }
    void clear() { a_.clear(); }

private:
    std::vector<T> a_;

    // returns true if a should be ABOVE b in the heap
    static bool prio(const T& a, const T& b) { return IsMax ? (b < a) : (a < b); }

    void sift_up(size_t i) {
        while (i > 0) {
            size_t p = (i - 1) / 2;
            if (prio(a_[i], a_[p])) { std::swap(a_[i], a_[p]); i = p; } else break;
        }
    }
    void sift_down(size_t i) {
        size_t n = a_.size();
        for (;;) {
            size_t l = 2 * i + 1, r = 2 * i + 2, best = i;
            if (l < n && prio(a_[l], a_[best])) best = l;
            if (r < n && prio(a_[r], a_[best])) best = r;
            if (best == i) break;
            std::swap(a_[i], a_[best]); i = best;
        }
    }
};

template <typename T> using MaxHeap = Heap<T, true>;
template <typename T> using MinHeap = Heap<T, false>;

} // namespace bsx
#endif
