/* ===================================================================
   BIOSENTINEL X — core/trie.hpp
   Prefix trie for attack-DNA pattern matching. O(m) lookup, prefix
   queries and autocomplete. Each terminal node carries AttackData.
   Children are kept in a small sorted vector (no STL maps needed).
   =================================================================== */
#ifndef BSX_TRIE_HPP
#define BSX_TRIE_HPP

#include <string>
#include <vector>

namespace bsx {

struct AttackData {
    std::string attack_id;
    std::string attack_type;
    int danger_level = 0;
    std::string first_seen;
    int occurrence_count = 0;
    std::string dna_sequence;
};

class Trie {
    struct Node {
        std::vector<std::pair<char, Node*>> children;   // sorted by char
        bool is_end = false;
        AttackData data;
        Node* child(char c) const {
            for (auto& p : children) if (p.first == c) return p.second;
            return nullptr;
        }
        Node* ensure(char c) {
            for (auto& p : children) if (p.first == c) return p.second;
            Node* n = new Node();
            // keep sorted insert
            size_t i = 0; while (i < children.size() && children[i].first < c) ++i;
            children.insert(children.begin() + i, {c, n});
            return n;
        }
    };
public:
    Trie() : root_(new Node()), count_(0) {}
    ~Trie() { destroy(root_); }

    void insert(const std::string& pattern, const AttackData& d) {
        Node* cur = root_;
        for (char c : pattern) cur = cur->ensure(c);
        if (!cur->is_end) ++count_;
        cur->is_end = true; cur->data = d;
    }
    bool search(const std::string& pattern) const {
        Node* n = walk(pattern); return n && n->is_end;
    }
    const AttackData* find(const std::string& pattern) const {
        Node* n = walk(pattern); return (n && n->is_end) ? &n->data : nullptr;
    }
    bool starts_with(const std::string& prefix) const { return walk(prefix) != nullptr; }

    // up to max_results stored patterns sharing the prefix
    std::vector<std::string> autocomplete(const std::string& prefix, int max_results) const {
        std::vector<std::string> out; Node* n = walk(prefix);
        if (n) collect(n, prefix, out, max_results);
        return out;
    }
    size_t count_words() const { return count_; }

private:
    Node* root_; size_t count_;

    Node* walk(const std::string& s) const {
        Node* cur = root_;
        for (char c : s) { cur = cur->child(c); if (!cur) return nullptr; }
        return cur;
    }
    void collect(Node* n, std::string pre, std::vector<std::string>& out, int max) const {
        if ((int)out.size() >= max) return;
        if (n->is_end) out.push_back(pre);
        for (auto& p : n->children) { if ((int)out.size() >= max) return; collect(p.second, pre + p.first, out, max); }
    }
    void destroy(Node* n) { if (!n) return; for (auto& p : n->children) destroy(p.second); delete n; }
};

} // namespace bsx
#endif
