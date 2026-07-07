/* ===================================================================
   BIOSENTINEL X — core/bst.hpp
   Self-balancing AVL tree from scratch. Keeps counter-attacks / defenses
   sorted by effectiveness with guaranteed O(log n) operations.
   =================================================================== */
#ifndef BSX_BST_HPP
#define BSX_BST_HPP

#include <vector>
#include <algorithm>

namespace bsx {

template <typename T>
class BST {
    struct Node {
        T data; Node* left; Node* right; int height; int subtree;  // subtree size
        Node(const T& d) : data(d), left(nullptr), right(nullptr), height(1), subtree(1) {}
    };
public:
    BST() : root_(nullptr) {}
    ~BST() { destroy(root_); }
    BST(const BST&) = delete; BST& operator=(const BST&) = delete;

    void insert(const T& v) { root_ = insert(root_, v); }
    bool search(const T& v) const {
        Node* c = root_;
        while (c) { if (v < c->data) c = c->left; else if (c->data < v) c = c->right; else return true; }
        return false;
    }
    void remove(const T& v) { root_ = erase(root_, v); }
    bool empty() const { return root_ == nullptr; }
    int size() const { return sz(root_); }
    int height() const { return h(root_); }

    std::vector<T> inorder() const { std::vector<T> o; inorder(root_, o); return o; }

    // 1-based k-th smallest
    bool kth_smallest(int k, T& out) const {
        Node* c = root_;
        while (c) {
            int ls = sz(c->left);
            if (k == ls + 1) { out = c->data; return true; }
            if (k <= ls) c = c->left; else { k -= ls + 1; c = c->right; }
        }
        return false;
    }
    std::vector<T> range_search(const T& lo, const T& hi) const {
        std::vector<T> o; range(root_, lo, hi, o); return o;
    }

private:
    Node* root_;

    static int h(Node* n) { return n ? n->height : 0; }
    static int sz(Node* n) { return n ? n->subtree : 0; }
    static void update(Node* n) { n->height = 1 + std::max(h(n->left), h(n->right)); n->subtree = 1 + sz(n->left) + sz(n->right); }
    static int balance(Node* n) { return n ? h(n->left) - h(n->right) : 0; }

    static Node* rotate_right(Node* y) { Node* x = y->left; y->left = x->right; x->right = y; update(y); update(x); return x; }
    static Node* rotate_left(Node* x) { Node* y = x->right; x->right = y->left; y->left = x; update(x); update(y); return y; }

    static Node* rebalance(Node* n) {
        update(n); int b = balance(n);
        if (b > 1) { if (balance(n->left) < 0) n->left = rotate_left(n->left); return rotate_right(n); }
        if (b < -1) { if (balance(n->right) > 0) n->right = rotate_right(n->right); return rotate_left(n); }
        return n;
    }
    Node* insert(Node* n, const T& v) {
        if (!n) return new Node(v);
        if (v < n->data) n->left = insert(n->left, v);
        else if (n->data < v) n->right = insert(n->right, v);
        else return n;                                  // no duplicates
        return rebalance(n);
    }
    static Node* min_node(Node* n) { while (n->left) n = n->left; return n; }
    Node* erase(Node* n, const T& v) {
        if (!n) return nullptr;
        if (v < n->data) n->left = erase(n->left, v);
        else if (n->data < v) n->right = erase(n->right, v);
        else {
            if (!n->left || !n->right) { Node* c = n->left ? n->left : n->right; delete n; return c; }
            Node* s = min_node(n->right); n->data = s->data; n->right = erase(n->right, s->data);
        }
        return rebalance(n);
    }
    void inorder(Node* n, std::vector<T>& o) const { if (!n) return; inorder(n->left, o); o.push_back(n->data); inorder(n->right, o); }
    void range(Node* n, const T& lo, const T& hi, std::vector<T>& o) const {
        if (!n) return;
        if (lo < n->data) range(n->left, lo, hi, o);
        if (!(n->data < lo) && !(hi < n->data)) o.push_back(n->data);
        if (n->data < hi) range(n->right, lo, hi, o);
    }
    void destroy(Node* n) { if (!n) return; destroy(n->left); destroy(n->right); delete n; }
};

} // namespace bsx
#endif
