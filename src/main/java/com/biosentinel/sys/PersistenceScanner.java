package com.biosentinel.sys;

import com.biosentinel.core.Shell;
import com.biosentinel.net.NetMonitor;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Real persistence / ASEP inventory. Reads the classic auto-start hotspots —
 * the {@code Run}/{@code RunOnce} registry keys and non-Microsoft scheduled
 * tasks — and diffs across scans so a newly-added autostart entry (a hallmark of
 * an implant) is flagged the moment it appears. All read-only, no admin needed
 * for the per-user hive.
 */
public final class PersistenceScanner {
    public record Entry(String type, String name, String command, boolean isNew) {}

    private static final String[] RUN_KEYS = {
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
    };
    private static final String[] REG_TYPES = {"REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_DWORD", "REG_QWORD", "REG_BINARY"};

    private final Set<String> seen = new HashSet<>();
    private boolean primed = false;     // first scan establishes the baseline; nothing is "new" yet

    public List<Entry> scan() {
        List<Entry> out = new ArrayList<>();
        for (String key : RUN_KEYS) scanRunKey(key, out);
        scanTasks(out);
        primed = true;
        return out;
    }

    private void scanRunKey(String key, List<Entry> out) {
        String hive = key.startsWith("HKCU") ? "HKCU" : "HKLM";
        for (String raw : Shell.run(5000, "reg", "query", key)) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("HKEY")) continue;
            int typePos = -1, typeLen = 0;
            for (String t : REG_TYPES) {
                int p = line.indexOf(t);
                if (p > 0 && (typePos < 0 || p < typePos)) { typePos = p; typeLen = t.length(); }
            }
            if (typePos < 0) continue;
            String name = line.substring(0, typePos).strip();
            String cmd = line.substring(typePos + typeLen).strip();
            out.add(mark("run", hive + "\\" + name, cmd));
        }
    }

    private void scanTasks(List<Entry> out) {
        for (String line : Shell.run(8000, "schtasks", "/query", "/fo", "csv", "/nh")) {
            String[] c = NetMonitor.parseCsv(line);
            if (c.length < 1) continue;
            String name = c[0].trim();
            if (name.isEmpty() || name.equalsIgnoreCase("TaskName")) continue;
            if (name.startsWith("\\Microsoft\\")) continue;        // skip OS built-ins; persistence hides outside them
            String status = c.length >= 3 ? c[2].trim() : "";
            out.add(mark("task", name, status.isEmpty() ? "scheduled task" : "scheduled task · " + status));
        }
    }

    private Entry mark(String type, String name, String command) {
        String id = type + "|" + name + "|" + command;
        boolean isNew = !seen.contains(id);
        seen.add(id);
        // on the very first scan everything is pre-existing, not a fresh implant
        return new Entry(type, name, command, isNew && primed);
    }
}
