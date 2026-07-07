package com.biosentinel.net;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A REAL low-interaction honeypot. Binds genuine TCP listening sockets on a
 * handful of decoy ports, presents a believable banner, and records what
 * actually connects: real source IP, bytes/lines sent, juicy tokens. Nothing is
 * fabricated — if nothing connects, nothing is reported.
 *
 * <p>All decoy ports are &gt; 1024 so no admin is needed; binds that collide with a
 * real service are skipped. Port of {@code net/honeypot.hpp} onto {@link ServerSocket}.
 */
public final class Honeypot {
    /** One real probe-session event, drained by the main loop into the maze viz. */
    public record Event(String kind, String ip, int decoyPort, String service,
                        String act, int depth, int actions, double skill) {}

    private static final int[] DEFAULT_PORTS = {2222, 2323, 8081, 4444, 5555, 3333};

    private final List<ServerSocket> listens = new ArrayList<>();
    private final List<Integer> boundPorts = new ArrayList<>();
    private final ConcurrentLinkedQueue<Event> outbox = new ConcurrentLinkedQueue<>();
    private final AtomicInteger hits = new AtomicInteger();
    private final AtomicInteger activeHandlers = new AtomicInteger();
    private volatile boolean running = false;
    private ExecutorService pool;

    public void start() { start(DEFAULT_PORTS); }

    public void start(int[] ports) {
        if (running) return;
        running = true;
        pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "bsx-honeypot"); t.setDaemon(true); return t;
        });
        for (int p : ports) {
            try {
                ServerSocket ss = new ServerSocket();
                ss.setReuseAddress(true);
                ss.bind(new InetSocketAddress("0.0.0.0", p), 8);
                listens.add(ss); boundPorts.add(p);
                final int port = p;
                pool.submit(() -> acceptLoop(ss, port));
            } catch (IOException busy) { /* port in use -> skip gracefully */ }
        }
        if (listens.isEmpty()) { running = false; if (pool != null) pool.shutdownNow(); }
    }

    public void stop() {
        if (!running) return;
        running = false;
        for (ServerSocket ss : listens) { try { ss.close(); } catch (IOException ignored) { } }
        listens.clear();
        if (pool != null) pool.shutdownNow();
    }

    public List<Event> drain() {
        List<Event> out = new ArrayList<>();
        Event e;
        while ((e = outbox.poll()) != null) out.add(e);
        return out;
    }

    public int hits() { return hits.get(); }
    public List<Integer> ports() { return boundPorts; }

    /* ------------------------------------------------------------------ */
    private void acceptLoop(ServerSocket ss, int port) {
        while (running && !ss.isClosed()) {
            try {
                Socket c = ss.accept();
                if (activeHandlers.get() > 32) { try { c.close(); } catch (IOException ignored) { } continue; }
                activeHandlers.incrementAndGet();
                pool.submit(() -> {
                    try { handle(c, port); }
                    finally { activeHandlers.decrementAndGet(); }
                });
            } catch (IOException e) {
                if (!running) break;
            }
        }
    }

    private void handle(Socket c, int port) {
        hits.incrementAndGet();
        String ip = "0.0.0.0";
        try {
            if (c.getRemoteSocketAddress() instanceof InetSocketAddress isa && isa.getAddress() != null)
                ip = isa.getAddress().getHostAddress();
        } catch (Exception ignored) { }
        String svc = decoyLabel(port);
        push(new Event("engage", ip, port, svc, "", 0, 0, 0.0));

        int depth = 0, actions = 0; long bytes = 0; double skill = 0;
        try {
            c.setSoTimeout(25000);
            String banner = decoyBanner(port);
            if (!banner.isEmpty()) c.getOutputStream().write(banner.getBytes(StandardCharsets.US_ASCII));
            InputStream in = c.getInputStream();
            byte[] buf = new byte[4096];
            StringBuilder line = new StringBuilder();
            int n;
            while (running && (n = in.read(buf)) > 0) {
                bytes += n;
                for (int i = 0; i < n; i++) {
                    int b = buf[i] & 0xFF;
                    if (b == '\n' || line.length() > 200) {
                        skill = emitLine(ip, port, svc, line.toString(), ++depth, ++actions, skill);
                        line.setLength(0);
                    } else if (b != '\r' && b >= 0x20) {
                        line.append((char) b);
                    }
                }
                skill = clamp01(bytes / 600.0);
                if (depth >= 40 || bytes > 65536) break;   // session cap
            }
            if (line.length() > 0) skill = emitLine(ip, port, svc, line.toString(), ++depth, ++actions, skill);
        } catch (IOException ignored) {
        } finally {
            push(new Event("eject", ip, port, svc, "", depth, actions, clamp01(bytes / 600.0)));
            try { c.close(); } catch (IOException ignored) { }
        }
    }

    private double emitLine(String ip, int port, String svc, String raw, int depth, int actions, double skill) {
        String act = raw.isEmpty() ? "(empty probe)" : raw.substring(0, Math.min(80, raw.length()));
        boolean juicy = containsAny(raw, "passwd", "shadow", "root", "admin", "/bin/", "busybox",
                "wget", "curl", "get /", "post /", "cmd", "powershell", "union select", "../", "system(");
        double ns = clamp01(skill + (juicy ? 0.15 : 0.05));
        push(new Event("action", ip, port, svc, act, depth, actions, ns));
        return ns;
    }

    private static String decoyLabel(int p) {
        return switch (p) {
            case 2222 -> "SSH-decoy:2222"; case 2323 -> "Telnet-decoy:2323";
            case 8081 -> "HTTP-decoy:8081"; case 4444 -> "C2-decoy:4444";
            case 5555 -> "ADB-decoy:5555"; case 3333 -> "RPC-decoy:3333";
            default -> "decoy:" + p;
        };
    }
    private static String decoyBanner(int p) {
        return switch (p) {
            case 2222 -> "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n";
            case 2323 -> "\r\nUbuntu 20.04.3 LTS\r\nlogin: ";
            case 8081 -> "HTTP/1.1 401 Unauthorized\r\nServer: nginx/1.18.0\r\nWWW-Authenticate: Basic realm=\"admin\"\r\n\r\n";
            default -> "";
        };
    }
    private static boolean containsAny(String hay, String... needles) {
        String h = hay.toLowerCase(Locale.ROOT);
        for (String n : needles) if (h.contains(n)) return true;
        return false;
    }
    private static double clamp01(double v) { return v < 0 ? 0 : Math.min(v, 1); }
    private void push(Event e) { outbox.add(e); }
}
