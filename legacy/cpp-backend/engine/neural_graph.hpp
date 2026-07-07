/* ===================================================================
   BIOSENTINEL X — engine/neural_graph.hpp
   The network brain. Wraps WeightedDirectedGraph: registers devices,
   updates trust per packet, and exposes the graph-algorithm suite for
   ripple analysis, safe routing and poisoned-route detection.
   =================================================================== */
#ifndef BSX_NEURAL_GRAPH_HPP
#define BSX_NEURAL_GRAPH_HPP

#include "../core/types.hpp"
#include "../core/graph.hpp"
#include <string>
#include <vector>
#include <map>

namespace bsx {

class NeuralGraph {
public:
    NeuralGraph() {
        WeightedDirectedGraph::Vertex core; core.id = "CORE"; core.label = "BIOSENTINEL CORE"; core.ip_address = "10.0.0.1";
        g_.add_vertex(core);
    }

    void process_connection(const std::string& src, const std::string& dst, double danger) {
        if (!g_.has_vertex(src)) { WeightedDirectedGraph::Vertex v; v.id = src; v.ip_address = src; v.trust_score = 1.0; g_.add_vertex(v); }
        g_.add_edge(src, dst.empty() ? "CORE" : dst, 1.0 + danger, "traffic");
        g_.update_trust_score(src, -danger / 40.0);          // erodes trust with danger
        if (g_.get_trust_score(src) < ISOLATE) g_.mark_compromised(src);
    }
    std::vector<std::string> affected_nodes(const std::string& attacker) const { return g_.bfs(attacker); }
    std::map<std::string, double> safest_routes(const std::string& src) const { return g_.dijkstra(src); }
    bool poisoned_routes() const { bool neg = false; if (g_.has_vertex("CORE")) g_.bellman_ford("CORE", neg); return neg; }
    std::vector<std::vector<std::string>> attack_clusters() const { return g_.strongly_connected_components(); }
    double trust(const std::string& ip) const { return g_.get_trust_score(ip); }
    size_t devices() const { return g_.vertex_count(); }
    WeightedDirectedGraph& graph() { return g_; }

private:
    mutable WeightedDirectedGraph g_;
    static constexpr double ISOLATE = 0.1;
};

} // namespace bsx
#endif
