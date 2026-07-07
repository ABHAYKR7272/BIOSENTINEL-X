package com.biosentinel.engine;

import com.biosentinel.model.Geo;
import com.biosentinel.model.PacketDNA;
import com.biosentinel.model.Profile;
import com.biosentinel.model.QuantumState;
import com.biosentinel.model.World;

import java.util.ArrayList;
import java.util.List;

/**
 * Flow → DNA sequencing + the Quantum Layer (Schrödinger's Firewall). Encodes
 * each observed flow into a deterministic DNA strand (the same flow always
 * sequences identically — which is what makes evolution/mutation analysis
 * meaningful on real data) and a SAFE/MALICIOUS/MUTATION superposition that
 * collapses deterministically onto the highest-probability state.
 */
public final class DnaSequencer {
    private long counter = 0;

    public PacketDNA sequenceReal(String sourceIp, int destPort, String process, Geo geo, long ts,
                                  String profileKey, int danger, double mal, List<String> segs) {
        Profile p = World.profile(profileKey);
        PacketDNA d = new PacketDNA();
        d.dnaId = "dna-" + (counter++);
        d.profile = p.key(); d.label = p.label(); d.color = p.color();
        d.sourceIp = sourceIp; d.geo = geo; d.timestamp = ts;
        d.segments = (segs == null || segs.isEmpty()) ? new ArrayList<>(p.dna()) : segs;
        d.dangerLevel = danger;
        d.maliciousProbability = clamp01(mal);

        long h = fnv1a(sourceIp + ":" + destPort + "|" + (process == null ? "" : process) + "|" + p.key());
        StringBuilder joined = new StringBuilder();
        for (String s : d.segments) joined.append(s);
        d.sequence = helixH(h, 4) + "-" + joined + helixH(h * 2654435761L + 1L, 3);

        superpose(d);
        return d;
    }

    /* ------------------------------------------------------------------ */
    private static double clamp01(double v) { return v < 0 ? 0 : Math.min(v, 1); }

    private static long fnv1a(String s) {
        long h = 2166136261L;
        for (int i = 0; i < s.length(); i++) { h ^= (s.charAt(i) & 0xFF); h = (h * 16777619L) & 0xFFFFFFFFL; }
        return h;
    }
    private static String helixH(long seed, int n) {
        char[] base = {'A', 'C', 'G', 'T'};
        StringBuilder s = new StringBuilder(n);
        seed &= 0xFFFFFFFFL;
        for (int i = 0; i < n; i++) {
            seed = (seed * 1664525L + 1013904223L) & 0xFFFFFFFFL;
            s.append(base[(int) ((seed >> 24) & 3)]);
        }
        return s.toString();
    }

    /** Distribution over SAFE / MALICIOUS / MUTATION, collapsed onto the verdict. */
    private static void superpose(PacketDNA d) {
        double mal = d.maliciousProbability;
        boolean elevated = d.profile.equals("unknown_remote") || d.profile.equals("apt") || d.profile.equals("beacon");
        double pMut = clamp01(0.08 + (elevated ? 0.30 : 0.0)) * (0.3 + mal);
        double pMal = mal, pSafe = (1 - mal) * 0.9;
        double sum = pMal + pSafe + pMut; if (sum <= 0) sum = 1;
        pMal /= sum; pSafe /= sum; pMut /= sum;
        d.states = new ArrayList<>(List.of(
            new QuantumState("SAFE", pSafe, "bio"),
            new QuantumState("MALICIOUS", pMal, "threat"),
            new QuantumState("MUTATION", pMut, "plasma")));
        d.verdict = d.states.get(0);
        for (QuantumState st : d.states) if (st.p() > d.verdict.p()) d.verdict = st;
        d.collapsed = d.verdict;      // deterministic observation
    }
}
