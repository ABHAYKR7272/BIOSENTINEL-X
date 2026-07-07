package com.biosentinel.engine;

import java.util.HashMap;
import java.util.Map;

/**
 * Lightweight behavioural anomaly detector — real statistics, zero libraries.
 *
 * <p>For each key (e.g. a process) it maintains an exponentially-weighted moving
 * mean and variance of an observed metric (new outbound connections per poll).
 * Once it has enough history, a value far above the learned baseline
 * (z-score &gt;= threshold, and above an absolute floor so tiny baselines do not
 * over-fire) is reported as an anomaly. The baseline is updated AFTER the
 * decision, so a spike is measured against the behaviour that preceded it — the
 * same idea behind production UEBA, distilled to a few lines of arithmetic.
 */
public final class Anomaly {
    public record Signal(String key, double value, double mean, double std, double z) {}

    private static final class Stat { double mean = 0, var = 0; long n = 0; }

    private final Map<String, Stat> stats = new HashMap<>();
    private final double alpha;       // EWMA responsiveness (0..1)
    private final int minSamples;     // history needed before we judge
    private final double zThresh;     // standard deviations above baseline to flag
    private final double minAbs;      // absolute floor so quiet keys don't over-fire

    public Anomaly(double alpha, int minSamples, double zThresh, double minAbs) {
        this.alpha = alpha; this.minSamples = minSamples; this.zThresh = zThresh; this.minAbs = minAbs;
    }
    public Anomaly() { this(0.2, 15, 3.5, 10); }

    /** Observe a value for a key. Returns a Signal if anomalously high, else null. */
    public synchronized Signal observe(String key, double value) {
        if (key == null || key.isEmpty()) return null;
        Stat s = stats.computeIfAbsent(key, k -> new Stat());
        Signal sig = null;
        if (s.n >= minSamples && value >= minAbs) {
            double std = Math.sqrt(Math.max(0, s.var));
            double z = std > 1e-9 ? (value - s.mean) / std : (value > s.mean ? 99 : 0);
            if (z >= zThresh) sig = new Signal(key, value, s.mean, std, z);
        }
        // EWMA mean + variance update (after deciding)
        if (s.n == 0) { s.mean = value; s.var = 0; }
        else {
            double d = value - s.mean;
            s.mean += alpha * d;
            s.var = (1 - alpha) * (s.var + alpha * d * d);
        }
        s.n++;
        return sig;
    }

    public synchronized int trackedKeys() { return stats.size(); }
}
