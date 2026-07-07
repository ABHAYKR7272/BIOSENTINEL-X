/* ===================================================================
   BIOSENTINEL X — core/queue.hpp
   CircularQueue (fixed-ring) + PriorityQueue (on our MaxHeap). The
   priority queue triages threats: most dangerous handled first.
   =================================================================== */
#ifndef BSX_QUEUE_HPP
#define BSX_QUEUE_HPP

#include "heap.hpp"
#include <vector>
#include <utility>

namespace bsx {

/* ------------------------- Circular Queue ------------------------- */
template <typename T>
class CircularQueue {
public:
    explicit CircularQueue(size_t cap) : buf_(cap), cap_(cap), head_(0), tail_(0), count_(0) {}

    bool enqueue(const T& v) {
        if (is_full()) return false;
        buf_[tail_] = v; tail_ = (tail_ + 1) % cap_; ++count_; return true;
    }
    bool dequeue(T& out) {
        if (is_empty()) return false;
        out = buf_[head_]; head_ = (head_ + 1) % cap_; --count_; return true;
    }
    const T& peek_front() const { return buf_[head_]; }
    bool is_full() const { return count_ == cap_; }
    bool is_empty() const { return count_ == 0; }
    size_t size() const { return count_; }

private:
    std::vector<T> buf_; size_t cap_, head_, tail_, count_;
};

/* ------------------------- Priority Queue ------------------------- */
// Higher `priority` value dequeues first. Insertion order breaks ties
// deterministically via a monotonic sequence number.
template <typename T>
class PriorityQueue {
    struct Item {
        int priority; long long seq; T value;
        // ordered so MaxHeap pops the highest priority (then earliest seq)
        bool operator<(const Item& o) const {
            if (priority != o.priority) return priority < o.priority;
            return seq > o.seq;
        }
    };
public:
    PriorityQueue() : seq_(0) {}
    void enqueue(const T& v, int priority) { heap_.insert(Item{priority, seq_++, v}); }
    bool dequeue(T& out) { if (heap_.empty()) return false; out = heap_.extract_top().value; return true; }
    bool peek(T& out) const { if (heap_.empty()) return false; out = heap_.peek().value; return true; }
    bool empty() const { return heap_.empty(); }
    size_t size() const { return heap_.size(); }

private:
    MaxHeap<Item> heap_; long long seq_;
};

} // namespace bsx
#endif
