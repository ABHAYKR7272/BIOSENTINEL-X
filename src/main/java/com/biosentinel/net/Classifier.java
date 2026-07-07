package com.biosentinel.net;

import com.biosentinel.model.Flow;
import com.biosentinel.model.Geo;
import com.biosentinel.model.Verdict;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The REAL detection brain. Genuine, explainable heuristics over live flow
 * features — the same signal families a host IDS uses: exposed listeners,
 * inbound hits, control/uncommon ports, port-scan / fan-out, beaconing,
 * connection floods, unknown peers, and multi-signal correlation -&gt; APT.
 *
 * <p>Every verdict carries a plain-English reason and DNA segments derived from
 * the real features. No category is ever invented. Direct port of
 * {@code net/classifier.hpp}. Called from a single collector thread.
 */
public final class Classifier {

    private static final class RemoteStat {
        long first = 0, last = 0; int count = 0;
        final Deque<Long> ts = new ArrayDeque<>();   // recent connection times
        int hits5s = 0; int beaconPeriodS = 0;
    }
    private static final class ProcStat {
        final Deque<String[]> peers = new ArrayDeque<>();              // (remote_ip, ts) window, ts as string
        final Map<String, Deque<Long>> portsPerRemote = new HashMap<>();
        int distinctRemotesWindow = 0; int distinctPortsOnTopRemote = 0;
    }

    private final Map<String, RemoteStat> remote = new HashMap<>();
    private final Map<Long, ProcStat> proc = new HashMap<>();
    private final TreeMap<String, Integer> country = new TreeMap<>();

    private ThreatIntel intel;                          // optional public-blocklist cross-reference
    public void setIntel(ThreatIntel t) { this.intel = t; }

    public Verdict classify(Flow f, Geo geo, String host, long nowMs) { return classify(f, geo, host, nowMs, true); }

    /**
     * @param stateful when false, performs a non-mutating port/geo-only
     *     assessment (used for periodic viz refresh so re-emitting already
     *     counted connections never inflates beacon/flood/fan-out counters).
     */
    public Verdict classify(Flow f, Geo geo, String host, long nowMs, boolean stateful) {
        if (host == null) host = "";
        Verdict v = new Verdict();
        v.service = serviceName(f.listening ? f.localPort : f.remotePort, f.proto);
        v.direction = f.listening ? "listen" : directionOf(f);

        record Sig(String profile, int danger, String reason) {}
        List<Sig> sigs = new ArrayList<>();

        final boolean ext = !f.remotePrivate && !f.listening;
        if (stateful) {
            updateState(f, nowMs);
            if (ext && geo.country() != null && !geo.country().isEmpty())
                country.merge(geo.country(), 1, Integer::sum);
        }

        // 0. threat-intel: is this remote on a known public blocklist? (highest-confidence signal)
        if (ext && intel != null) {
            ThreatIntel.Hit ti = intel.lookupIp(f.remoteIp);
            if (ti != null)
                sigs.add(new Sig("threat_intel", 9,
                    "Remote " + f.remoteIp + (host.isEmpty() ? "" : " (" + host + ")") +
                    " is on a public threat-intel blocklist: " + ti.category() + " - listed by " + ti.source() + "."));
        }

        // 1. exposed listening services (local attack surface)
        if (f.listening) {
            int d = sensitivePort(f.localPort) ? 5 : 3;
            if (f.localPort == 3389 || f.localPort == 5900 || f.localPort == 5901 || f.localPort == 445) d = 6;
            sigs.add(new Sig("exposed", d,
                v.service + " is listening on " + f.localIp + ":" + f.localPort +
                " (" + f.process + ") — reachable from the network."));
        } else {
            // 2. inbound connection to one of our services
            if (v.direction.equals("in")) {
                int d = sensitivePort(f.localPort) ? 6 : 3;
                String p = sensitivePort(f.localPort) ? "brute_force" : "inbound";
                sigs.add(new Sig(p, d,
                    "Inbound " + v.service + " connection from " + f.remoteIp +
                    (host.isEmpty() ? "" : " (" + host + ")") + " to local port " + f.localPort + "."));
            }
            // 3. outbound to a control / uncommon port
            if (suspiciousPort(f.remotePort)) {
                sigs.add(new Sig("suspicious_port", 7,
                    f.process + " connected to " + f.remoteIp + ":" + f.remotePort +
                    " — port " + f.remotePort + " is commonly associated with remote-control / C2 traffic."));
            }
            boolean firstContact = true;
            if (stateful) {
                ProcStat ps = proc.computeIfAbsent(f.pid, k -> new ProcStat());
                // 4. port-scan / fan-out (per process)
                if (ps.distinctPortsOnTopRemote >= 12) {
                    sigs.add(new Sig("port_scan", 6,
                        f.process + " opened " + ps.distinctPortsOnTopRemote +
                        " distinct ports on a single host in a short window — port-scan pattern."));
                } else if (ps.distinctRemotesWindow >= 40) {
                    sigs.add(new Sig("port_scan", 5,
                        f.process + " fanned out to " + ps.distinctRemotesWindow +
                        " distinct hosts rapidly — sweep / fan-out pattern."));
                }
                // 5. beaconing (regular callbacks)
                RemoteStat rs = remote.computeIfAbsent(f.remoteIp, k -> new RemoteStat());
                if (ext && rs.beaconPeriodS > 0) {
                    sigs.add(new Sig("beacon", 6,
                        "Regular callbacks to " + (host.isEmpty() ? f.remoteIp : host) +
                        " every ~" + rs.beaconPeriodS + "s — possible beaconing."));
                }
                // 6. connection flood
                if (rs.hits5s >= 25) {
                    sigs.add(new Sig("ddos", 8,
                        rs.hits5s + " connections with " + f.remoteIp + " in 5s — traffic flood / burst."));
                }
                RemoteStat existing = remote.get(f.remoteIp);
                firstContact = (existing == null || existing.count <= 1);
            }
            // 7. unknown / unresolved external peer on an odd port
            if (ext && host.isEmpty() && (geo.code().equals("ZZ") || (geo.code().length() == 2 && !knownProvider(geo))) &&
                !wellKnownPort(f.remotePort) && firstContact) {
                sigs.add(new Sig("unknown_remote", 5,
                    "First contact with unrecognised host " + f.remoteIp + " [" + geo.country() +
                    "] on port " + f.remotePort + " — no reverse-DNS, not a known provider."));
            }
        }

        // decide
        if (sigs.isEmpty()) {
            v.profile = "normal"; v.danger = ext ? 1 : 0;
            v.reason = benignReason(f, geo, host, v.service, v.direction);
        } else {
            sigs.sort((a, b) -> Integer.compare(b.danger(), a.danger()));  // dominant = highest danger
            for (Sig s : sigs) v.signals.add(s.profile());
            int strong = 0; for (Sig s : sigs) if (s.danger() >= 4) strong++;
            if (strong >= 2) {
                v.profile = "apt";
                v.danger = Math.min(10, sigs.get(0).danger() + 2);
                StringBuilder r = new StringBuilder("Multiple signals on one flow: ");
                for (int i = 0; i < sigs.size(); i++) r.append(i > 0 ? " | " : "").append(sigs.get(i).reason());
                v.reason = r.toString();
            } else {
                v.profile = sigs.get(0).profile();
                v.danger = sigs.get(0).danger();
                v.reason = sigs.get(0).reason();
            }
        }
        v.malicious = clamp01(v.danger / 10.0);
        v.segments = buildSegments(f, geo, v);
        return v;
    }

    public int distinctRemotes() { return remote.size(); }
    public int distinctCountries() { return country.size(); }
    public Map<String, Integer> countryHits() { return country; }

    /* ------------------------------------------------------------------ */
    private static double clamp01(double v) { return v < 0 ? 0 : Math.min(v, 1); }

    private void updateState(Flow f, long now) {
        if (f.listening) return;
        if (!f.remotePrivate && f.remoteIp != null && !f.remoteIp.isEmpty()) {
            RemoteStat rs = remote.computeIfAbsent(f.remoteIp, k -> new RemoteStat());
            if (rs.count == 0) rs.first = now;
            rs.last = now; rs.count++;
            rs.ts.addLast(now);
            while (!rs.ts.isEmpty() && now - rs.ts.peekFirst() > 120000) rs.ts.pollFirst();
            rs.hits5s = 0; for (long t : rs.ts) if (now - t <= 5000) rs.hits5s++;
            rs.beaconPeriodS = detectBeacon(rs.ts);
        }
        ProcStat ps = proc.computeIfAbsent(f.pid, k -> new ProcStat());
        ps.peers.addLast(new String[]{ f.remoteIp, Long.toString(now) });
        while (!ps.peers.isEmpty() && now - Long.parseLong(ps.peers.peekFirst()[1]) > 15000) ps.peers.pollFirst();
        Set<String> uniq = new HashSet<>();
        for (String[] p : ps.peers) if (p[0] != null && !p[0].isEmpty()) uniq.add(p[0]);
        ps.distinctRemotesWindow = uniq.size();
        if (f.remoteIp != null && !f.remoteIp.isEmpty()) {
            Deque<Long> dq = ps.portsPerRemote.computeIfAbsent(f.remoteIp, k -> new ArrayDeque<>());
            dq.addLast(now);
            while (!dq.isEmpty() && now - dq.peekFirst() > 10000) dq.pollFirst();
            int mx = 0;
            for (Deque<Long> q : ps.portsPerRemote.values()) {
                int cnt = 0; for (long t : q) if (now - t <= 10000) cnt++;
                mx = Math.max(mx, cnt);
            }
            ps.distinctPortsOnTopRemote = mx;
        }
    }

    /** Returns period in seconds if inter-arrivals are regular (low jitter), else 0. */
    private static int detectBeacon(Deque<Long> ts) {
        if (ts.size() < 4) return 0;
        Long[] a = ts.toArray(new Long[0]);
        List<Double> iv = new ArrayList<>();
        for (int i = 1; i < a.length; i++) iv.add((a[i] - a[i - 1]) / 1000.0);
        double mean = 0; for (double x : iv) mean += x; mean /= iv.size();
        if (mean < 3.0 || mean > 3600.0) return 0;       // too fast / too slow to be a beacon
        double var = 0; for (double x : iv) var += (x - mean) * (x - mean); var /= iv.size();
        double cv = Math.sqrt(var) / (mean > 0 ? mean : 1);
        return cv < 0.25 ? (int) Math.round(mean) : 0;   // < 25% jitter => regular
    }

    private static String directionOf(Flow f) {
        boolean localServer = isServerPort(f.localPort);
        boolean remoteServer = isServerPort(f.remotePort);
        return (localServer && !remoteServer) ? "in" : "out";
    }

    private static boolean isServerPort(int p) {
        return p > 0 && (p < 1024 || sensitivePort(p) || p == 3000 || p == 5000 || p == 8000 || p == 8080 || p == 8443);
    }
    private static boolean wellKnownPort(int p) {
        return switch (p) {
            case 80, 443, 53, 123, 993, 995, 587, 465, 143, 853, 3478, 5223, 5228, 8443 -> true;
            default -> false;
        };
    }
    private static boolean sensitivePort(int p) {
        return switch (p) {
            case 22, 23, 21, 135, 137, 138, 139, 445, 3389, 5900, 5901, 1433, 3306,
                 5432, 1521, 6379, 27017, 5985, 5986, 1900 -> true;
            default -> false;
        };
    }
    private static boolean suspiciousPort(int p) {
        return switch (p) {
            case 4444, 4445, 5555, 6666, 6667, 1337, 31337, 9001, 9050, 1080,
                 12345, 54321, 9999, 6000, 2323, 23231, 6697 -> true;
            default -> false;
        };
    }
    private static boolean knownProvider(Geo g) {
        String c = g.code();
        return c.length() == 2 && !c.equals("ZZ") && !c.equals("EU") && !c.equals("AP")
            && !c.equals("SA") && !c.equals("AF") && !c.equals("LAN");
    }

    static String serviceName(int port, String proto) {
        return switch (port) {
            case 80 -> "HTTP"; case 443 -> "HTTPS"; case 53 -> "DNS";
            case 22 -> "SSH"; case 23 -> "Telnet"; case 21 -> "FTP";
            case 25 -> "SMTP"; case 587, 465 -> "SMTP/TLS";
            case 110 -> "POP3"; case 143 -> "IMAP"; case 993 -> "IMAPS"; case 995 -> "POP3S";
            case 123 -> "NTP"; case 3389 -> "RDP"; case 5900, 5901 -> "VNC";
            case 445 -> "SMB"; case 139 -> "NetBIOS"; case 135 -> "MS-RPC";
            case 3306 -> "MySQL"; case 5432 -> "PostgreSQL"; case 1433 -> "MSSQL";
            case 6379 -> "Redis"; case 27017 -> "MongoDB"; case 8080 -> "HTTP-alt";
            case 8443 -> "HTTPS-alt"; case 1900 -> "SSDP"; case 5353 -> "mDNS";
            case 3478 -> "STUN"; case 5223 -> "APNs"; case 5228 -> "GCM";
            default -> (proto == null || proto.isEmpty() ? "port " : proto + "/") + port;
        };
    }

    private static String benignReason(Flow f, Geo geo, String host, String svc, String dir) {
        if (f.remotePrivate) return f.process + " ↔ local network " + f.remoteIp + " (" + svc + ") — trusted.";
        String who = host.isEmpty() ? f.remoteIp : host;
        return f.process + " → " + who + " [" + geo.country() + "] " + svc + ", " +
               (dir.equals("in") ? "inbound" : "outbound") + " — recognised service, trust preserved.";
    }

    private static List<String> buildSegments(Flow f, Geo geo, Verdict v) {
        List<String> s = new ArrayList<>();
        s.add(f.remotePrivate ? "LAN-" : "EXT-");
        s.add(v.direction.equals("in") ? "INBOUND-" : v.direction.equals("listen") ? "LISTEN-" : "OUT-");
        String svc = v.service.toUpperCase(Locale.ROOT).replace(' ', '-').replace('/', '-');
        s.add(svc + "-");
        if (f.state != null && !f.state.isEmpty())
            s.add((f.state.equals("ESTABLISHED") ? "ESTA" : f.state) + "-");
        if (!geo.code().isEmpty()) s.add(geo.code() + "-");
        String pr = f.process == null ? "" : f.process;
        int dot = pr.indexOf('.'); if (dot >= 0) pr = pr.substring(0, dot);
        if (!pr.isEmpty()) s.add(pr.substring(0, Math.min(4, pr.length())).toUpperCase(Locale.ROOT) + "-");
        if (!v.profile.equals("normal")) s.add(v.profile.toUpperCase(Locale.ROOT) + "-");
        return s;
    }
}
