package com.biosentinel.net;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Non-blocking reverse-DNS (PTR) resolver. The immune loop must never stall on
 * the network, so name resolution runs on a background worker with a bounded,
 * de-duplicated queue and a permanent cache. {@link #lookup} returns instantly:
 * the cached hostname if known, otherwise "" plus a queued async resolve whose
 * result lands on a later call.
 */
public final class ReverseDns {
    private static final String NONE = "";   // sentinel: resolved, but no PTR record

    private final Map<String, String> cache = new HashMap<>();
    private final Set<String> queued = new HashSet<>();
    private final Deque<String> pending = new ArrayDeque<>();
    private final Object lock = new Object();
    private volatile boolean running = false;
    private Thread worker;

    public void start() {
        if (running) return;
        running = true;
        worker = new Thread(this::loop, "bsx-rdns");
        worker.setDaemon(true);
        worker.start();
    }

    public void stop() {
        running = false;
        synchronized (lock) { lock.notifyAll(); }
    }

    /** Instant: cached PTR name, or "" while it resolves in the background. */
    public String lookup(String ip) {
        if (ip == null || ip.isEmpty()) return "";
        synchronized (lock) {
            String hit = cache.get(ip);
            if (hit != null) return hit.equals(NONE) ? "" : hit;
            if (queued.add(ip)) { pending.addLast(ip); lock.notifyAll(); }
        }
        return "";
    }

    private void loop() {
        while (running) {
            String ip;
            synchronized (lock) {
                while (running && pending.isEmpty()) {
                    try { lock.wait(500); } catch (InterruptedException e) { return; }
                }
                if (!running) return;
                ip = pending.pollFirst();
                if (ip == null) continue;
            }
            String name = resolve(ip);
            synchronized (lock) {
                cache.put(ip, name.isEmpty() ? NONE : name);
                queued.remove(ip);
            }
        }
    }

    private static String resolve(String ip) {
        try {
            InetAddress addr = InetAddress.getByName(ip);   // literal IP -> no DNS here
            String host = addr.getCanonicalHostName();       // triggers the PTR lookup
            if (host == null || host.equals(ip)) return "";  // no PTR -> stack echoes the IP back
            return host;
        } catch (Exception e) {
            return "";
        }
    }
}
