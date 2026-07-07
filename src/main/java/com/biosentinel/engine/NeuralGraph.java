package com.biosentinel.engine;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The network brain: a trust graph over endpoints. Each connection erodes the
 * source's trust in proportion to its danger; once trust collapses below the
 * isolation threshold the node is marked compromised.
 */
public final class NeuralGraph {
    private static final double ISOLATE = 0.1;

    private final Map<String, Double> trust = new HashMap<>();
    private final Map<String, Set<String>> adj = new HashMap<>();
    private final Set<String> compromised = new HashSet<>();

    public NeuralGraph() { trust.put("CORE", 1.0); }

    public synchronized void processConnection(String src, String dst, double danger) {
        if (src == null || src.isEmpty()) return;
        trust.putIfAbsent(src, 1.0);
        adj.computeIfAbsent(src, k -> new HashSet<>()).add(dst == null || dst.isEmpty() ? "CORE" : dst);
        double t = trust.get(src) - danger / 40.0;
        trust.put(src, t);
        if (t < ISOLATE) compromised.add(src);
    }

    public synchronized double trust(String ip) { return trust.getOrDefault(ip, 1.0); }
    public synchronized int devices() { return trust.size(); }
    public synchronized int compromisedCount() { return compromised.size(); }
}
