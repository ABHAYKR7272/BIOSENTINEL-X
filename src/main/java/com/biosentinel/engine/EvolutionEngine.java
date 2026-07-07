package com.biosentinel.engine;

import com.biosentinel.model.MemRecord;
import com.biosentinel.model.MutationReport;
import com.biosentinel.model.PacketDNA;

import java.util.ArrayList;
import java.util.List;

/**
 * Mutation + strain detection. An LCS ratio over DNA segments measures how close
 * a new strand is to its nearest ancestor in immune memory; a longest-common-
 * substring pinpoints exactly where the strand diverged.
 */
public final class EvolutionEngine {
    private static final double MUTATION_THRESHOLD = 0.70;
    private static final double NEW_STRAIN_THRESHOLD = 0.30;

    private final SynapticMemory memory;
    private int mutations = 0;

    public EvolutionEngine(SynapticMemory memory) { this.memory = memory; }

    public MutationReport analyze(PacketDNA d) {
        MutationReport r = new MutationReport();
        double best = 0; MemRecord bestRec = null;
        for (MemRecord rec : memory.all()) {
            double s = similarity(d.segments, split(rec.dna));
            if (s > best) { best = s; bestRec = rec; }
        }
        r.similarity = best;
        if (bestRec == null) { r.type = "novel"; return r; }
        r.parentLabel = bestRec.label;
        if (best >= 0.999) {
            r.type = "known";
        } else if (best >= MUTATION_THRESHOLD) {
            r.type = best > 0.88 ? "minor" : "major"; mutations++;
            String lcs = longestCommonSubstring(d.sequence, bestRec.dna);
            r.changed.add(lcs.isEmpty() ? "unknown" : "diverges after \"" + lcs + "\"");
        } else if (best < NEW_STRAIN_THRESHOLD) {
            r.type = "strain";
        } else {
            r.type = "major";
        }
        return r;
    }

    public int mutationCount() { return mutations; }

    /** Segment LCS ratio (mirrors the dashboard's similarity metric). */
    static double similarity(List<String> a, List<String> b) {
        int m = a.size(), n = b.size();
        if (m == 0 || n == 0) return 0;
        int[][] dp = new int[m + 1][n + 1];
        for (int i = 1; i <= m; i++)
            for (int j = 1; j <= n; j++)
                dp[i][j] = a.get(i - 1).equals(b.get(j - 1))
                    ? dp[i - 1][j - 1] + 1
                    : Math.max(dp[i - 1][j], dp[i][j - 1]);
        return (double) dp[m][n] / Math.max(m, n);
    }

    /** Longest common contiguous substring of two strings. */
    static String longestCommonSubstring(String a, String b) {
        int m = a.length(), n = b.length();
        if (m == 0 || n == 0) return "";
        int[][] dp = new int[m + 1][n + 1];
        int best = 0, end = 0;
        for (int i = 1; i <= m; i++)
            for (int j = 1; j <= n; j++)
                if (a.charAt(i - 1) == b.charAt(j - 1)) {
                    dp[i][j] = dp[i - 1][j - 1] + 1;
                    if (dp[i][j] > best) { best = dp[i][j]; end = i; }
                }
        return best == 0 ? "" : a.substring(end - best, end);
    }

    private static List<String> split(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i); cur.append(c);
            if (c == '-') { out.add(cur.toString()); cur.setLength(0); }
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }
}
