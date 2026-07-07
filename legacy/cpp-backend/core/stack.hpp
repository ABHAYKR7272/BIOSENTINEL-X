/* ===================================================================
   BIOSENTINEL X — core/stack.hpp
   Custom stack on top of our SinglyLinkedList. Drives the consciousness
   "thought stack", attack-execution traces and honeypot layer depth.
   =================================================================== */
#ifndef BSX_STACK_HPP
#define BSX_STACK_HPP

#include "linked_list.hpp"
#include <vector>

namespace bsx {

template <typename T>
class CustomStack {
public:
    void push(const T& v) { list_.push_front(v); }
    bool pop() { return list_.pop_front(); }
    const T& peek() const { return list_.head()->data; }      // caller ensures non-empty
    bool empty() const { return list_.empty(); }
    size_t size() const { return list_.size(); }
    void clear() { list_.clear(); }
    // top-of-stack first
    std::vector<T> to_vector() const { return list_.to_vector(); }

private:
    SinglyLinkedList<T> list_;
};

} // namespace bsx
#endif
