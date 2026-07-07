/* ===================================================================
   BIOSENTINEL X — core/hash_map.hpp
   HashMap<K,V> with separate chaining + dynamic resizing (load factor
   0.75) and a custom polynomial rolling hash for strings. Plus an
   LRUCache built from an intrusive doubly-linked list + the hash map —
   the "recent attacks" memory.
   =================================================================== */
#ifndef BSX_HASH_MAP_HPP
#define BSX_HASH_MAP_HPP

#include <vector>
#include <string>
#include <cstdint>

namespace bsx {

struct DefaultHash {
    size_t operator()(const std::string& s) const {        // polynomial rolling hash
        uint64_t h = 1469598103934665603ULL;               // FNV offset basis
        for (unsigned char c : s) { h = (h * 131u) + c; h ^= (h >> 23); }
        return (size_t)h;
    }
    size_t operator()(int x) const { return mix((uint64_t)(uint32_t)x); }
    size_t operator()(long long x) const { return mix((uint64_t)x); }
    static size_t mix(uint64_t z) {                          // splitmix64
        z += 0x9E3779B97F4A7C15ULL;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return (size_t)(z ^ (z >> 31));
    }
};

template <typename K, typename V, typename Hasher = DefaultHash>
class HashMap {
    struct Entry { K key; V value; };
public:
    HashMap() : buckets_(16), size_(0) {}

    void insert(const K& key, const V& value) {        // upsert
        if ((double)(size_ + 1) / buckets_.size() > 0.75) rehash(buckets_.size() * 2);
        auto& b = buckets_[idx(key)];
        for (auto& e : b) if (e.key == key) { e.value = value; return; }
        b.push_back(Entry{key, value}); ++size_;
    }
    V* find(const K& key) {
        auto& b = buckets_[idx(key)];
        for (auto& e : b) if (e.key == key) return &e.value;
        return nullptr;
    }
    const V* find(const K& key) const {
        const auto& b = buckets_[idx(key)];
        for (const auto& e : b) if (e.key == key) return &e.value;
        return nullptr;
    }
    bool contains(const K& key) const { return find(key) != nullptr; }
    // get-or-create
    V& operator[](const K& key) {
        if ((double)(size_ + 1) / buckets_.size() > 0.75) rehash(buckets_.size() * 2);
        auto& b = buckets_[idx(key)];
        for (auto& e : b) if (e.key == key) return e.value;
        b.push_back(Entry{key, V{}}); ++size_; return b.back().value;
    }
    bool remove(const K& key) {
        auto& b = buckets_[idx(key)];
        for (size_t i = 0; i < b.size(); ++i) if (b[i].key == key) { b[i] = b.back(); b.pop_back(); --size_; return true; }
        return false;
    }
    std::vector<K> keys() const {
        std::vector<K> ks; ks.reserve(size_);
        for (const auto& b : buckets_) for (const auto& e : b) ks.push_back(e.key);
        return ks;
    }
    size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    void clear() { buckets_.assign(16, {}); size_ = 0; }

private:
    std::vector<std::vector<Entry>> buckets_; size_t size_; Hasher hash_;
    size_t idx(const K& k) const { return hash_(k) % buckets_.size(); }
    void rehash(size_t n) {
        std::vector<std::vector<Entry>> nb(n);
        for (auto& b : buckets_) for (auto& e : b) nb[hash_(e.key) % n].push_back(e);
        buckets_.swap(nb);
    }
};

/* ----------------------------- LRU Cache -------------------------- */
template <typename K, typename V, typename Hasher = DefaultHash>
class LRUCache {
    struct Node { K key; V value; Node* prev; Node* next; };
public:
    explicit LRUCache(size_t capacity) : cap_(capacity ? capacity : 1), head_(nullptr), tail_(nullptr) {}
    ~LRUCache() { Node* c = head_; while (c) { Node* t = c; c = c->next; delete t; } }

    V* get(const K& key) {
        Node** slot = map_.find(key);
        if (!slot) return nullptr;
        Node* n = *slot; move_to_front(n); return &n->value;
    }
    void put(const K& key, const V& value) {
        Node** slot = map_.find(key);
        if (slot) { (*slot)->value = value; move_to_front(*slot); return; }
        Node* n = new Node{key, value, nullptr, nullptr};
        push_front(n); map_.insert(key, n);
        if (map_.size() > cap_) evict();
    }
    size_t size() const { return map_.size(); }
    // most-recent first
    std::vector<V> values() const { std::vector<V> v; for (Node* c = head_; c; c = c->next) v.push_back(c->value); return v; }

private:
    size_t cap_; Node* head_; Node* tail_;
    HashMap<K, Node*, Hasher> map_;

    void detach(Node* n) {
        if (n->prev) n->prev->next = n->next; else head_ = n->next;
        if (n->next) n->next->prev = n->prev; else tail_ = n->prev;
    }
    void push_front(Node* n) {
        n->prev = nullptr; n->next = head_;
        if (head_) head_->prev = n; head_ = n; if (!tail_) tail_ = n;
    }
    void move_to_front(Node* n) { if (n == head_) return; detach(n); push_front(n); }
    void evict() {
        if (!tail_) return; Node* old = tail_;
        detach(old); map_.remove(old->key); delete old;
    }
};

} // namespace bsx
#endif
