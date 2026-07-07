package com.biosentinel.engine;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * The self-aware monologue. Keeps a bounded, most-recent-first stream of the
 * reasons behind the system's assessments — what the dashboard renders as the
 * organism's stream of consciousness.
 */
public final class Consciousness {
    private static final int LEVEL = 4;   // SELF-AWARE — fixed for real-telemetry operation
    private final Deque<String> log = new ArrayDeque<>();

    public synchronized void think(String t) {
        if (t == null || t.isEmpty()) return;
        log.addFirst(t);
        while (log.size() > 60) log.removeLast();
    }

    public synchronized List<String> recentThoughts(int n) {
        List<String> out = new ArrayList<>();
        for (String s : log) { out.add(s); if (out.size() >= n) break; }
        return out;
    }

    public int level() { return LEVEL; }
}
