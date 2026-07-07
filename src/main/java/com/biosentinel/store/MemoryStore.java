package com.biosentinel.store;

import com.biosentinel.engine.SynapticMemory;
import com.biosentinel.model.MemRecord;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Persistent immune memory. Learned DNA records and the blocklist are written to
 * disk (tab-separated, parser-free) and reloaded on startup, so the organism
 * genuinely remembers what it has seen across restarts.
 */
public final class MemoryStore {
    private final Path dir;
    private final Path memFile;
    private final Path blockFile;

    public MemoryStore(String dataDir) {
        dir = Paths.get(dataDir).toAbsolutePath();
        memFile = dir.resolve("memory.tsv");
        blockFile = dir.resolve("blocklist.txt");
        try { Files.createDirectories(dir); } catch (IOException ignored) { }
    }

    /** Load saved records into memory; returns how many were restored. */
    public int load(SynapticMemory mem) {
        int n = 0;
        if (!Files.isRegularFile(memFile)) return 0;
        try {
            for (String line : Files.readAllLines(memFile, StandardCharsets.UTF_8)) {
                String[] t = line.split("\t", -1);
                if (t.length < 9) continue;
                MemRecord m = new MemRecord();
                m.dna = t[0]; m.type = t[1]; m.label = t[2]; m.sourceIp = t[3];
                m.danger = parseInt(t[4]); m.count = parseInt(t[5]);
                m.firstSeen = parseLong(t[6]); m.lastSeen = parseLong(t[7]);
                m.blocked = Boolean.parseBoolean(t[8]);
                mem.preload(m); n++;
            }
        } catch (IOException ignored) { }
        return n;
    }

    public Set<String> loadBlocked() {
        Set<String> s = new LinkedHashSet<>();
        if (!Files.isRegularFile(blockFile)) return s;
        try { for (String l : Files.readAllLines(blockFile, StandardCharsets.UTF_8)) { l = l.trim(); if (!l.isEmpty()) s.add(l); } }
        catch (IOException ignored) { }
        return s;
    }

    public void save(SynapticMemory mem, Collection<String> blocked) {
        try {
            StringBuilder sb = new StringBuilder();
            for (MemRecord m : mem.all()) {
                sb.append(clean(m.dna)).append('\t').append(clean(m.type)).append('\t').append(clean(m.label)).append('\t')
                  .append(clean(m.sourceIp)).append('\t').append(m.danger).append('\t').append(m.count).append('\t')
                  .append(m.firstSeen).append('\t').append(m.lastSeen).append('\t').append(m.blocked).append('\n');
            }
            Files.writeString(memFile, sb.toString(), StandardCharsets.UTF_8);
            Files.writeString(blockFile, String.join("\n", blocked), StandardCharsets.UTF_8);
        } catch (IOException ignored) { }
    }

    private static String clean(String s) { return s == null ? "" : s.replace('\t', ' ').replace('\n', ' '); }
    private static int parseInt(String s) { try { return Integer.parseInt(s.trim()); } catch (Exception e) { return 0; } }
    private static long parseLong(String s) { try { return Long.parseLong(s.trim()); } catch (Exception e) { return 0; } }
}
