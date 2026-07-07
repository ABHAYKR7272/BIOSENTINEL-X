package com.biosentinel.engine;

import com.biosentinel.model.MemRecord;
import com.biosentinel.model.PacketDNA;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The immune memory. Remembers every observed DNA strand permanently, with an
 * LRU window of the most recent 1000. Thread-safe (the collector, the prediction
 * timer and the on-disk persistence layer all touch it).
 */
public final class SynapticMemory {
    private final Map<String, MemRecord> memory = new LinkedHashMap<>();
    private final LinkedHashMap<String, MemRecord> recent =
        new LinkedHashMap<>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(Map.Entry<String, MemRecord> e) { return size() > 1000; }
        };

    public synchronized boolean hasSeenBefore(String dna) { return memory.containsKey(dna); }

    public synchronized void memorize(PacketDNA d, boolean blocked) {
        MemRecord rec = memory.get(d.sequence);
        if (rec != null) {
            rec.count++; rec.lastSeen = d.timestamp; rec.blocked = blocked;
        } else {
            rec = new MemRecord();
            rec.dna = d.sequence; rec.type = d.profile; rec.label = d.label; rec.danger = d.dangerLevel;
            rec.count = 1; rec.firstSeen = rec.lastSeen = d.timestamp; rec.sourceIp = d.sourceIp; rec.blocked = blocked;
            memory.put(d.sequence, rec);
        }
        recent.put(d.sequence, rec);
    }

    /** Insert a record loaded from disk (persistence), without bumping counts. */
    public synchronized void preload(MemRecord m) {
        memory.put(m.dna, m);
        recent.put(m.dna, m);
    }

    public synchronized MemRecord recallExact(String dna) { return memory.get(dna); }
    public synchronized int size() { return memory.size(); }
    public synchronized List<MemRecord> all() { return new ArrayList<>(memory.values()); }
    public synchronized List<MemRecord> recentRecords() { return new ArrayList<>(recent.values()); }

    public synchronized List<MemRecord> topThreats(int n) {
        List<MemRecord> list = new ArrayList<>(memory.values());
        list.sort((a, b) -> Integer.compare(b.danger, a.danger));
        return new ArrayList<>(list.subList(0, Math.min(n, list.size())));
    }
}
