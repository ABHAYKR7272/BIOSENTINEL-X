package com.biosentinel.net;

import com.biosentinel.core.Shell;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Threat-intelligence cross-reference. Pulls several FREE, no-API-key public
 * blocklists (abuse.ch Feodo + SSLBL C2, CINS Army, blocklist.de, Spamhaus DROP,
 * Tor exit nodes), caches each to disk so it keeps working offline after the
 * first successful fetch, and lets the classifier ask "is this remote IP
 * known-bad, and which feed says so?".
 *
 * <p>Refreshed hourly off the hot path; a failed download silently falls back to
 * the last cached copy, so the immune loop never blocks or breaks on a network
 * hiccup. Snapshots are swapped atomically via volatile references.
 */
public final class ThreatIntel {
    /** A blocklist match: which feed flagged the address, and what kind of badness. */
    public record Hit(String source, String category) {}

    private record Feed(String url, String source, String category) {}
    private record CidrHit(long base, long mask, Hit hit) {}

    /** All free, no-key, plain-text feeds. Fetched server-side, so no CORS concerns. */
    private static final List<Feed> FEEDS = List.of(
        new Feed("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "abuse.ch Feodo", "C2 / Botnet"),
        new Feed("https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",     "abuse.ch SSLBL", "Malware C2 (TLS)"),
        new Feed("https://cinsscore.com/list/ci-badguys.txt",              "CINS Army",      "Malicious host"),
        new Feed("https://lists.blocklist.de/lists/all.txt",               "blocklist.de",   "Known attacker"),
        new Feed("https://www.spamhaus.org/drop/drop.txt",                 "Spamhaus DROP",  "Hijacked netblock"),
        new Feed("https://check.torproject.org/torbulkexitlist",           "Tor Project",    "Tor exit node")
    );

    private final Path cacheDir;
    private volatile Map<String, Hit> ipHits = Map.of();
    private volatile List<CidrHit> cidrHits = List.of();
    private volatile long lastRefresh = 0;

    public ThreatIntel(String dataDir) {
        cacheDir = Paths.get(dataDir).toAbsolutePath().resolve("intel");
        try { Files.createDirectories(cacheDir); } catch (Exception ignored) { }
    }

    public int size() { return ipHits.size() + cidrHits.size(); }
    public long lastRefresh() { return lastRefresh; }

    /** Load whatever is already cached on disk (instant, offline). Returns indicator count. */
    public int loadCache() { return rebuild(false); }

    /** Fetch every feed (HTTP, with curl fallback), cache it, and swap the snapshot in. */
    public int refresh() { return rebuild(true); }

    /** @return a hit if this external IP is on any list, else null (private/LAN never match). */
    public Hit lookupIp(String ip) {
        long v = GeoIP.parse(ip);
        if (v == 0 || GeoIP.isPrivate(v)) return null;
        Hit h = ipHits.get(ip);
        if (h != null) return h;
        for (CidrHit c : cidrHits) if ((v & c.mask()) == c.base()) return c.hit();
        return null;
    }

    /* ------------------------------------------------------------------ */
    private int rebuild(boolean fetch) {
        Map<String, Hit> ipB = new HashMap<>();
        List<CidrHit> cidrB = new ArrayList<>();
        for (Feed f : FEEDS) parse(f, fetch ? fetchAndCache(f) : readCache(f), ipB, cidrB);
        if (!ipB.isEmpty() || !cidrB.isEmpty()) {   // never wipe a good snapshot with an empty fetch
            ipHits = ipB; cidrHits = cidrB; lastRefresh = System.currentTimeMillis();
        }
        return ipB.size() + cidrB.size();
    }

    private void parse(Feed f, List<String> lines, Map<String, Hit> ipB, List<CidrHit> cidrB) {
        Hit hit = new Hit(f.source(), f.category());
        for (String raw : lines) {
            String line = raw;
            int h = line.indexOf('#'); if (h >= 0) line = line.substring(0, h);   // strip comments
            int s = line.indexOf(';'); if (s >= 0) line = line.substring(0, s);
            line = line.trim();
            if (line.isEmpty()) continue;
            int sp = line.indexOf(' '); if (sp > 0) line = line.substring(0, sp).trim();   // "ip  rest…"
            if (line.indexOf('/') >= 0) {
                long[] bm = parseCidr(line);
                if (bm != null) cidrB.add(new CidrHit(bm[0], bm[1], hit));
            } else {
                if (GeoIP.parse(line) != 0) ipB.put(line, hit);
            }
        }
    }

    private static long[] parseCidr(String cidr) {
        int slash = cidr.indexOf('/');
        if (slash <= 0) return null;
        long ip = GeoIP.parse(cidr.substring(0, slash));
        int bits;
        try { bits = Integer.parseInt(cidr.substring(slash + 1).trim()); } catch (Exception e) { return null; }
        if (ip == 0 || bits < 0 || bits > 32) return null;
        long mask = bits == 0 ? 0L : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
        return new long[]{ ip & mask, mask };
    }

    private Path cacheFile(Feed f) {
        StringBuilder s = new StringBuilder();
        for (char c : f.source().toLowerCase().toCharArray())
            s.append(Character.isLetterOrDigit(c) ? c : '_');
        return cacheDir.resolve(s + ".txt");
    }

    private List<String> readCache(Feed f) {
        try { Path p = cacheFile(f); if (Files.isRegularFile(p)) return Files.readAllLines(p, StandardCharsets.UTF_8); }
        catch (Exception ignored) { }
        return List.of();
    }

    private List<String> fetchAndCache(Feed f) {
        List<String> lines = fetchHttp(f.url());
        if (lines.isEmpty()) lines = fetchCurl(f.url());
        if (!lines.isEmpty()) {
            try { Files.write(cacheFile(f), lines, StandardCharsets.UTF_8); } catch (Exception ignored) { }
            return lines;
        }
        return readCache(f);     // network down → fall back to the last good cache
    }

    private static List<String> fetchHttp(String url) {
        try {
            HttpClient c = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8)).followRedirects(HttpClient.Redirect.NORMAL).build();
            HttpRequest r = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(20)).header("User-Agent", "BIOSENTINEL-X").GET().build();
            HttpResponse<String> resp = c.send(r, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank())
                return new ArrayList<>(List.of(resp.body().split("\\r?\\n")));
        } catch (Exception ignored) { }
        return List.of();
    }
    private static List<String> fetchCurl(String url) {
        return Shell.run(22000, "curl", "-s", "--max-time", "20", "-A", "BIOSENTINEL-X", url);
    }
}
