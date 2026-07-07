/* ===================================================================
   BIOSENTINEL X — core/graph.hpp
   Weighted directed graph (adjacency list) + a full algorithm suite,
   all from scratch: BFS, DFS, Dijkstra, Bellman-Ford, Floyd-Warshall,
   topological sort, cycle detection, Tarjan SCC, Kruskal MST (with
   Union-Find). This is the network "brain": ripple analysis, safe
   routing, poisoned-route detection, attack clustering.
   =================================================================== */
#ifndef BSX_GRAPH_HPP
#define BSX_GRAPH_HPP

#include "heap.hpp"
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <algorithm>
#include <limits>
#include <functional>

namespace bsx {

class WeightedDirectedGraph {
public:
    struct Vertex { std::string id, label, ip_address; double trust_score = 1.0; bool is_compromised = false; };
    struct Edge { int to; double weight; std::string type; };

    static constexpr double INF = std::numeric_limits<double>::infinity();

    int add_vertex(const Vertex& v) {
        auto it = index_.find(v.id);
        if (it != index_.end()) { verts_[it->second] = v; return it->second; }
        int idx = (int)verts_.size();
        verts_.push_back(v); adj_.emplace_back(); index_[v.id] = idx; return idx;
    }
    void ensure(const std::string& id) { if (!index_.count(id)) { Vertex v; v.id = id; add_vertex(v); } }

    void add_edge(const std::string& from, const std::string& to, double w, const std::string& type = "") {
        ensure(from); ensure(to);
        adj_[index_[from]].push_back(Edge{index_[to], w, type});
    }
    std::vector<std::string> get_neighbors(const std::string& id) const {
        std::vector<std::string> out; auto it = index_.find(id); if (it == index_.end()) return out;
        for (auto& e : adj_[it->second]) out.push_back(verts_[e.to].id); return out;
    }
    bool has_vertex(const std::string& id) const { return index_.count(id) != 0; }
    size_t vertex_count() const { return verts_.size(); }
    Vertex* vertex(const std::string& id) { auto it = index_.find(id); return it == index_.end() ? nullptr : &verts_[it->second]; }

    /* ----------------------------- BFS ----------------------------- */
    std::vector<std::string> bfs(const std::string& start) const {
        std::vector<std::string> order; auto it = index_.find(start); if (it == index_.end()) return order;
        std::vector<char> seen(verts_.size(), 0); std::vector<int> q; q.push_back(it->second); seen[it->second] = 1;
        for (size_t h = 0; h < q.size(); ++h) {
            int u = q[h]; order.push_back(verts_[u].id);
            for (auto& e : adj_[u]) if (!seen[e.to]) { seen[e.to] = 1; q.push_back(e.to); }
        }
        return order;
    }
    /* ----------------------------- DFS ----------------------------- */
    std::vector<std::string> dfs(const std::string& start) const {
        std::vector<std::string> order; auto it = index_.find(start); if (it == index_.end()) return order;
        std::vector<char> seen(verts_.size(), 0);
        std::function<void(int)> go = [&](int u) {
            seen[u] = 1; order.push_back(verts_[u].id);
            for (auto& e : adj_[u]) if (!seen[e.to]) go(e.to);
        };
        go(it->second); return order;
    }
    /* --------------------------- Dijkstra -------------------------- */
    std::map<std::string, double> dijkstra(const std::string& src) const {
        std::map<std::string, double> out; auto it = index_.find(src); if (it == index_.end()) return out;
        std::vector<double> dist(verts_.size(), INF); dist[it->second] = 0;
        MinHeap<std::pair<double, int>> pq; pq.insert({0.0, it->second});
        while (!pq.empty()) {
            auto [d, u] = pq.extract_top();
            if (d > dist[u]) continue;
            for (auto& e : adj_[u]) { double nd = d + std::max(0.0, e.weight); if (nd < dist[e.to]) { dist[e.to] = nd; pq.insert({nd, e.to}); } }
        }
        for (size_t i = 0; i < verts_.size(); ++i) out[verts_[i].id] = dist[i];
        return out;
    }
    /* ------------------------- Bellman-Ford ------------------------ */
    std::map<std::string, double> bellman_ford(const std::string& src, bool& has_negative_cycle) const {
        std::map<std::string, double> out; has_negative_cycle = false;
        auto it = index_.find(src); if (it == index_.end()) return out;
        int n = (int)verts_.size(); std::vector<double> dist(n, INF); dist[it->second] = 0;
        for (int i = 0; i < n - 1; ++i)
            for (int u = 0; u < n; ++u) if (dist[u] != INF)
                for (auto& e : adj_[u]) if (dist[u] + e.weight < dist[e.to]) dist[e.to] = dist[u] + e.weight;
        for (int u = 0; u < n; ++u) if (dist[u] != INF)
            for (auto& e : adj_[u]) if (dist[u] + e.weight < dist[e.to]) has_negative_cycle = true;
        for (int i = 0; i < n; ++i) out[verts_[i].id] = dist[i];
        return out;
    }
    /* ------------------------ Floyd-Warshall ----------------------- */
    std::vector<std::vector<double>> floyd_warshall() const {
        int n = (int)verts_.size(); std::vector<std::vector<double>> d(n, std::vector<double>(n, INF));
        for (int i = 0; i < n; ++i) d[i][i] = 0;
        for (int u = 0; u < n; ++u) for (auto& e : adj_[u]) d[u][e.to] = std::min(d[u][e.to], e.weight);
        for (int k = 0; k < n; ++k) for (int i = 0; i < n; ++i) if (d[i][k] != INF)
            for (int j = 0; j < n; ++j) if (d[k][j] != INF && d[i][k] + d[k][j] < d[i][j]) d[i][j] = d[i][k] + d[k][j];
        return d;
    }
    /* ------------------------ Topological --------------------------- */
    std::vector<std::string> topological_sort() const {
        int n = (int)verts_.size(); std::vector<int> indeg(n, 0);
        for (int u = 0; u < n; ++u) for (auto& e : adj_[u]) ++indeg[e.to];
        std::vector<int> q; for (int i = 0; i < n; ++i) if (!indeg[i]) q.push_back(i);
        std::vector<std::string> order;
        for (size_t h = 0; h < q.size(); ++h) {
            int u = q[h]; order.push_back(verts_[u].id);
            for (auto& e : adj_[u]) if (--indeg[e.to] == 0) q.push_back(e.to);
        }
        if (order.size() != verts_.size()) return {};       // cycle => not a DAG
        return order;
    }
    bool detect_cycle() const {
        int n = (int)verts_.size(); std::vector<int> color(n, 0); bool cyc = false;
        std::function<void(int)> go = [&](int u) {
            color[u] = 1;
            for (auto& e : adj_[u]) { if (color[e.to] == 1) cyc = true; else if (color[e.to] == 0) go(e.to); }
            color[u] = 2;
        };
        for (int i = 0; i < n && !cyc; ++i) if (color[i] == 0) go(i);
        return cyc;
    }
    /* ------------------------ Tarjan SCC --------------------------- */
    std::vector<std::vector<std::string>> strongly_connected_components() const {
        int n = (int)verts_.size(); std::vector<int> idx(n, -1), low(n, 0); std::vector<char> on(n, 0);
        std::vector<int> stk; int counter = 0; std::vector<std::vector<std::string>> comps;
        std::function<void(int)> go = [&](int u) {
            idx[u] = low[u] = counter++; stk.push_back(u); on[u] = 1;
            for (auto& e : adj_[u]) {
                if (idx[e.to] == -1) { go(e.to); low[u] = std::min(low[u], low[e.to]); }
                else if (on[e.to]) low[u] = std::min(low[u], idx[e.to]);
            }
            if (low[u] == idx[u]) {
                std::vector<std::string> comp; int w;
                do { w = stk.back(); stk.pop_back(); on[w] = 0; comp.push_back(verts_[w].id); } while (w != u);
                comps.push_back(comp);
            }
        };
        for (int i = 0; i < n; ++i) if (idx[i] == -1) go(i);
        return comps;
    }
    /* ------------------------ Kruskal MST -------------------------- */
    struct MSTEdge { std::string from, to; double weight; };
    std::vector<MSTEdge> minimum_spanning_tree() const {
        struct E { int u, v; double w; };
        std::vector<E> edges;
        for (int u = 0; u < (int)verts_.size(); ++u) for (auto& e : adj_[u]) edges.push_back({u, e.to, e.weight});
        std::sort(edges.begin(), edges.end(), [](const E& a, const E& b) { return a.w < b.w; });
        UnionFind uf((int)verts_.size()); std::vector<MSTEdge> mst;
        for (auto& e : edges) if (uf.unite(e.u, e.v)) mst.push_back({verts_[e.u].id, verts_[e.v].id, e.w});
        return mst;
    }

    /* ----------------------- trust system -------------------------- */
    void update_trust_score(const std::string& id, double delta) {
        auto it = index_.find(id); if (it == index_.end()) return;
        Vertex& v = verts_[it->second]; v.trust_score = std::max(0.0, std::min(1.0, v.trust_score + delta));
    }
    double get_trust_score(const std::string& id) const { auto it = index_.find(id); return it == index_.end() ? 1.0 : verts_[it->second].trust_score; }
    void mark_compromised(const std::string& id) { auto it = index_.find(id); if (it != index_.end()) { verts_[it->second].is_compromised = true; verts_[it->second].trust_score = 0; } }
    void isolate_vertex(const std::string& id) { auto it = index_.find(id); if (it != index_.end()) adj_[it->second].clear(); }
    std::vector<std::string> low_trust_nodes(double threshold) const {
        std::vector<std::string> out; for (auto& v : verts_) if (v.trust_score < threshold) out.push_back(v.id); return out;
    }

private:
    struct UnionFind {
        std::vector<int> p, r;
        explicit UnionFind(int n) : p(n), r(n, 0) { for (int i = 0; i < n; ++i) p[i] = i; }
        int find(int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
        bool unite(int a, int b) { a = find(a); b = find(b); if (a == b) return false; if (r[a] < r[b]) std::swap(a, b); p[b] = a; if (r[a] == r[b]) ++r[a]; return true; }
    };
    std::vector<Vertex> verts_;
    std::vector<std::vector<Edge>> adj_;
    std::unordered_map<std::string, int> index_;
};

} // namespace bsx
#endif
