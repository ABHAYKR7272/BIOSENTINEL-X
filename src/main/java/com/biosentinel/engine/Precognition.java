package com.biosentinel.engine;

import com.biosentinel.model.MemRecord;
import com.biosentinel.model.Prediction;
import com.biosentinel.model.Profile;
import com.biosentinel.model.World;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Future-attack predictor. A deterministic forecast from REAL observed history:
 * the likelihood the next flagged event belongs to each family is its observed
 * frequency share, lightly boosted by recency; ETA scales inversely with how
 * often we have actually seen it. No random numbers — only the real record set.
 */
public final class Precognition {
    private final SynapticMemory memory;

    public Precognition(SynapticMemory memory) { this.memory = memory; }

    public List<Prediction> predict() {
        Map<String, Integer> counts = new HashMap<>();
        Map<String, Long> lastOf = new HashMap<>();
        int total = 0; long newest = 0;
        for (MemRecord r : memory.all()) {
            if (r.type.equals("normal")) continue;            // benign isn't a "future attack"
            counts.merge(r.type, r.count, Integer::sum); total += r.count;
            lastOf.merge(r.type, r.lastSeen, Math::max);
            if (r.lastSeen > newest) newest = r.lastSeen;
        }
        List<Prediction> preds = new ArrayList<>();
        if (total == 0) return preds;                          // nothing observed -> predict nothing

        for (Profile p : World.PROFILES) {
            if (p.key().equals("normal")) continue;
            int c = counts.getOrDefault(p.key(), 0);
            if (c == 0) continue;                              // only forecast families actually seen
            double share = (double) c / total;
            double recency = newest > 0 ? clamp((double) lastOf.getOrDefault(p.key(), 0L) / (double) newest, 0, 1) : 0;
            double prob = clamp(0.10 + share * 0.8 + recency * 0.10, 0.02, 0.97);
            String eta = c >= 12 ? "<1h" : c >= 5 ? "~6h" : c >= 2 ? "~12h" : "~24h";
            String reason = p.label() + ": observed " + c + "x (" + (int) (share * 100) +
                "% of flagged history)" + (recency > 0.8 ? ", active now." : ".");
            preds.add(new Prediction(p.key(), p.label(), p.color(), prob, eta, reason));
        }
        preds.sort((a, b) -> Double.compare(b.probability(), a.probability()));
        return preds.size() > 6 ? new ArrayList<>(preds.subList(0, 6)) : preds;
    }

    private static double clamp(double v, double a, double b) { return v < a ? a : Math.min(v, b); }
}
