package com.biosentinel.net;

import com.biosentinel.core.Shell;
import com.biosentinel.model.Flow;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The REAL packet source. Polls the OS's live network state with no capture
 * driver and no admin — exactly how host monitors (GlassWire, netstat -b) work,
 * watching THIS machine's own connections (a legitimate defensive activity):
 *
 * <ul>
 *   <li>{@code netstat -ano -p TCP} -&gt; every TCP flow with owning PID + state</li>
 *   <li>{@code netstat -e}          -&gt; real bytes in/out -&gt; true bandwidth</li>
 *   <li>{@code tasklist} + {@link ProcessHandle} -&gt; owning process names</li>
 * </ul>
 *
 * Successive snapshots are diffed; flows seen for the first time become observed
 * "packets". Single-threaded: all methods are called from one collector thread.
 */
public final class NetMonitor {
    private final Set<String> seen = new HashSet<>();
    private final Map<Long, String> procMap = new HashMap<>();
    private long lastProcRefresh = 0;
    private long lastBytes = -1, lastTick = 0;
    private double bwBps = 0;
    private volatile int listenerCount = 0;   // read from the 1 Hz vitals thread

    public boolean available() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }

    /** Flows observed for the FIRST time since the previous call. */
    public List<Flow> poll() {
        List<Flow> fresh = new ArrayList<>();
        List<Flow> cur = readTcp();
        Set<String> curKeys = new HashSet<>(cur.size() * 2);
        for (Flow f : cur) {
            String k = f.key();
            curKeys.add(k);
            if (!seen.contains(k)) { f.process = procName(f.pid); fresh.add(f); }
        }
        seen.retainAll(curKeys);   // a reused tuple can count as new again later
        seen.addAll(curKeys);
        return fresh;
    }

    /** Fresh snapshot of currently-active EXTERNAL flows (non-mutating). */
    public List<Flow> currentExternal(int max) {
        List<Flow> out = new ArrayList<>();
        for (Flow f : readTcp()) {
            if (f.listening || f.remotePrivate) continue;
            f.process = procName(f.pid);
            out.add(f);
            if (out.size() >= max) break;
        }
        return out;
    }

    /** Current non-loopback LISTENING sockets (local attack surface). */
    public List<Flow> currentListeners(int max) {
        List<Flow> out = new ArrayList<>();
        for (Flow f : readTcp()) {
            if (!f.listening) continue;
            f.process = procName(f.pid);
            out.add(f);
            if (out.size() >= max) break;
        }
        return out;
    }

    public int activeListeners() { return listenerCount; }

    /** Real bandwidth across all interfaces (bytes/sec), diffed between calls. */
    public double bandwidthBps() {
        long bytes = readTotalBytes();
        long tick = System.currentTimeMillis();
        if (bytes >= 0) {
            if (lastBytes >= 0 && tick > lastTick) {
                double dt = (tick - lastTick) / 1000.0;
                long d = bytes >= lastBytes ? bytes - lastBytes : 0;
                if (dt > 0) bwBps = d / dt;
            }
            lastBytes = bytes; lastTick = tick;
        }
        return bwBps;
    }

    /* ------------------------------------------------------------------ */
    private List<Flow> readTcp() {
        List<Flow> out = new ArrayList<>();
        int listeners = 0;
        for (String raw : Shell.run(4000, "netstat", "-ano", "-p", "TCP")) {
            String line = raw.trim();
            if (!line.startsWith("TCP")) continue;
            String[] t = line.split("\\s+");
            if (t.length < 5) continue;
            String local = t[1], foreign = t[2], state = t[3];
            long pid;
            try { pid = Long.parseLong(t[4]); } catch (NumberFormatException e) { continue; }
            if (local.indexOf('[') >= 0 || local.contains("::")) continue;   // IPv6 — skip

            int lc = local.lastIndexOf(':'); if (lc < 0) continue;
            Flow f = new Flow();
            f.proto = "TCP"; f.pid = pid;
            f.localIp = local.substring(0, lc); f.localPort = parsePort(local.substring(lc + 1));

            if (state.equalsIgnoreCase("LISTENING")) {
                f.listening = true; f.state = "LISTEN";
                if (f.localIp.equals("127.0.0.1")) continue;     // loopback-only: not attack surface
                listeners++; out.add(f); continue;
            }
            if (state.equalsIgnoreCase("TIME_WAIT")) continue;   // teardown churn
            f.state = state;
            int fc = foreign.lastIndexOf(':'); if (fc < 0) continue;
            f.remoteIp = foreign.substring(0, fc); f.remotePort = parsePort(foreign.substring(fc + 1));
            if (f.remoteIp.equals("0.0.0.0") || f.remotePort == 0) continue; // no real peer yet
            if (f.remoteIp.startsWith("127.")) continue;                     // loopback IPC
            f.remotePrivate = GeoIP.isPrivate(GeoIP.parse(f.remoteIp));
            out.add(f);
        }
        listenerCount = listeners;
        return out;
    }

    private static int parsePort(String s) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return 0; }
    }

    private long readTotalBytes() {
        for (String raw : Shell.run(4000, "netstat", "-e")) {
            String line = raw.trim();
            if (line.toLowerCase().startsWith("bytes")) {
                String[] t = line.split("\\s+");
                try { if (t.length >= 3) return Long.parseLong(t[1]) + Long.parseLong(t[2]); }
                catch (NumberFormatException ignored) { }
            }
        }
        return -1;
    }

    private String procName(long pid) {
        if (pid == 0) return "System Idle";
        if (pid == 4) return "System";
        long now = System.currentTimeMillis();
        if (now - lastProcRefresh > 3000 || (procMap.isEmpty())) refreshProcs(now);
        String n = procMap.get(pid);
        if (n != null && !n.isEmpty()) return n;
        // fallback: ProcessHandle (works for own-user processes)
        try {
            Optional<ProcessHandle> ph = ProcessHandle.of(pid);
            if (ph.isPresent()) {
                Optional<String> cmd = ph.get().info().command();
                if (cmd.isPresent()) {
                    String full = cmd.get();
                    int slash = Math.max(full.lastIndexOf('\\'), full.lastIndexOf('/'));
                    return slash >= 0 ? full.substring(slash + 1) : full;
                }
            }
        } catch (Exception ignored) { }
        return "pid " + pid;
    }

    private void refreshProcs(long now) {
        lastProcRefresh = now;
        // tasklist /fo csv /nh:  "image","pid","session","#","mem K"
        for (String line : Shell.run(5000, "tasklist", "/fo", "csv", "/nh")) {
            String[] c = parseCsv(line);
            if (c.length < 2) continue;
            try { procMap.put(Long.parseLong(c[1].trim()), c[0].trim()); }
            catch (NumberFormatException ignored) { }
        }
    }

    /** Minimal CSV splitter for the quoted, comma-separated rows tasklist/schtasks emit. */
    public static String[] parseCsv(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '"') q = !q;
            else if (ch == ',' && !q) { out.add(cur.toString()); cur.setLength(0); }
            else cur.append(ch);
        }
        out.add(cur.toString());
        return out.toArray(new String[0]);
    }
}
