/* ===================================================================
   BIOSENTINEL X — core/linked_list.hpp
   Singly, Doubly and Circular linked lists — all from scratch, all
   templated. Used for packet chains, attacker behaviour logs, defense
   rotation and the LRU cache backbone.
   =================================================================== */
#ifndef BSX_LINKED_LIST_HPP
#define BSX_LINKED_LIST_HPP

#include <vector>
#include <cstddef>

namespace bsx {

/* ----------------------------- Singly ----------------------------- */
template <typename T>
class SinglyLinkedList {
public:
    struct Node { T data; Node* next; Node(const T& d) : data(d), next(nullptr) {} };

    SinglyLinkedList() : head_(nullptr), tail_(nullptr), size_(0) {}
    ~SinglyLinkedList() { clear(); }
    SinglyLinkedList(const SinglyLinkedList& o) : head_(nullptr), tail_(nullptr), size_(0) {
        for (Node* c = o.head_; c; c = c->next) push_back(c->data);
    }
    SinglyLinkedList& operator=(const SinglyLinkedList& o) {
        if (this != &o) { clear(); for (Node* c = o.head_; c; c = c->next) push_back(c->data); }
        return *this;
    }

    void push_front(const T& d) {
        Node* n = new Node(d); n->next = head_; head_ = n;
        if (!tail_) tail_ = n; ++size_;
    }
    void push_back(const T& d) {
        Node* n = new Node(d);
        if (!tail_) head_ = tail_ = n; else { tail_->next = n; tail_ = n; }
        ++size_;
    }
    bool pop_front() {
        if (!head_) return false;
        Node* t = head_; head_ = head_->next; if (!head_) tail_ = nullptr;
        delete t; --size_; return true;
    }
    int search(const T& d) const {
        int i = 0; for (Node* c = head_; c; c = c->next, ++i) if (c->data == d) return i;
        return -1;
    }
    void reverse() {
        Node* prev = nullptr; Node* cur = head_; tail_ = head_;
        while (cur) { Node* nx = cur->next; cur->next = prev; prev = cur; cur = nx; }
        head_ = prev;
    }
    std::vector<T> to_vector() const {
        std::vector<T> v; v.reserve(size_);
        for (Node* c = head_; c; c = c->next) v.push_back(c->data);
        return v;
    }
    void clear() { while (head_) { Node* t = head_; head_ = head_->next; delete t; } tail_ = nullptr; size_ = 0; }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    Node* head() const { return head_; }

private:
    Node* head_; Node* tail_; size_t size_;
};

/* ----------------------------- Doubly ----------------------------- */
template <typename T>
class DoublyLinkedList {
public:
    struct Node { T data; Node* prev; Node* next; Node(const T& d) : data(d), prev(nullptr), next(nullptr) {} };

    DoublyLinkedList() : head_(nullptr), tail_(nullptr), size_(0) {}
    ~DoublyLinkedList() { clear(); }
    DoublyLinkedList(const DoublyLinkedList& o) : head_(nullptr), tail_(nullptr), size_(0) {
        for (Node* c = o.head_; c; c = c->next) push_back(c->data);
    }
    DoublyLinkedList& operator=(const DoublyLinkedList& o) {
        if (this != &o) { clear(); for (Node* c = o.head_; c; c = c->next) push_back(c->data); }
        return *this;
    }

    void push_front(const T& d) {
        Node* n = new Node(d); n->next = head_;
        if (head_) head_->prev = n; head_ = n; if (!tail_) tail_ = n; ++size_;
    }
    void push_back(const T& d) {
        Node* n = new Node(d); n->prev = tail_;
        if (tail_) tail_->next = n; tail_ = n; if (!head_) head_ = n; ++size_;
    }
    bool pop_back() {
        if (!tail_) return false;
        Node* t = tail_; tail_ = tail_->prev; if (tail_) tail_->next = nullptr; else head_ = nullptr;
        delete t; --size_; return true;
    }
    // nth node from the end (1-based); nullptr if out of range
    Node* find_from_end(int n) const {
        if (n <= 0) return nullptr; Node* c = tail_;
        for (int i = 1; i < n && c; ++i) c = c->prev; return c;
    }
    std::vector<T> to_vector() const {
        std::vector<T> v; v.reserve(size_);
        for (Node* c = head_; c; c = c->next) v.push_back(c->data); return v;
    }
    std::vector<T> to_vector_reversed() const {
        std::vector<T> v; v.reserve(size_);
        for (Node* c = tail_; c; c = c->prev) v.push_back(c->data); return v;
    }
    void clear() { while (head_) { Node* t = head_; head_ = head_->next; delete t; } tail_ = nullptr; size_ = 0; }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    Node* head() const { return head_; }
    Node* tail() const { return tail_; }

private:
    Node* head_; Node* tail_; size_t size_;
};

/* ---------------------------- Circular ---------------------------- */
template <typename T>
class CircularLinkedList {
public:
    struct Node { T data; Node* next; Node(const T& d) : data(d), next(nullptr) {} };

    CircularLinkedList() : tail_(nullptr), size_(0) {}
    ~CircularLinkedList() { clear(); }

    void push_back(const T& d) {
        Node* n = new Node(d);
        if (!tail_) { n->next = n; tail_ = n; }
        else { n->next = tail_->next; tail_->next = n; tail_ = n; }
        ++size_;
    }
    // rotate the logical head forward by k
    void rotate(int k) {
        if (!tail_ || size_ < 2) return;
        k %= (int)size_; for (int i = 0; i < k; ++i) tail_ = tail_->next;
    }
    std::vector<T> to_vector() const {
        std::vector<T> v; if (!tail_) return v;
        Node* c = tail_->next; do { v.push_back(c->data); c = c->next; } while (c != tail_->next);
        return v;
    }
    // advance and return the current front value (for round-robin rotation)
    const T& next_cycle() { tail_ = tail_->next; return tail_->data; }
    void clear() {
        if (!tail_) return; Node* c = tail_->next;
        while (c != tail_) { Node* t = c; c = c->next; delete t; }
        delete tail_; tail_ = nullptr; size_ = 0;
    }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    Node* tail() const { return tail_; }

private:
    Node* tail_; size_t size_;
};

} // namespace bsx
#endif
