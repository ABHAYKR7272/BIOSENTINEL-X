package com.biosentinel.net;

import com.biosentinel.model.Geo;

import java.util.List;

/**
 * Offline, dependency-free IPv4 -&gt; location resolver. Country-level and
 * allocation-based — coarse, but never invented. Three real tiers:
 * <ol>
 *   <li>RFC-1918 / loopback / link-local / CGNAT -&gt; "Local Network"</li>
 *   <li>A curated table of REAL published provider/CDN ranges (Microsoft,
 *       Google, Cloudflare, AWS, Akamai, Apple, Meta, Fastly, ...)</li>
 *   <li>IANA /8 -&gt; Regional Internet Registry continent estimate.</li>
 * </ol>
 * Direct port of the original {@code net/geoip.hpp}.
 */
public final class GeoIP {
    private static final long U32 = 0xFFFFFFFFL;

    /** Parse "a.b.c.d" to a 0..2^32-1 value, or 0 on failure. */
    public static long parse(String ip) {
        if (ip == null) return 0;
        long[] o = {0, 0, 0, 0}; int idx = 0; long cur = 0; boolean any = false;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c >= '0' && c <= '9') { cur = cur * 10 + (c - '0'); any = true; if (cur > 255) return 0; }
            else if (c == '.') { if (idx > 2 || !any) return 0; o[idx++] = cur; cur = 0; any = false; }
            else break;                                 // stop at ':' (IPv6 zone) etc.
        }
        if (idx != 3 || !any) return 0;
        o[3] = cur;
        return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) & U32;
    }

    public static boolean isPrivate(long ip) {
        return inrange(ip, 10, 0, 0, 0, 8)        // 10/8
            || inrange(ip, 172, 16, 0, 0, 12)     // 172.16/12
            || inrange(ip, 192, 168, 0, 0, 16)    // 192.168/16
            || inrange(ip, 127, 0, 0, 0, 8)       // loopback
            || inrange(ip, 169, 254, 0, 0, 16)    // link-local
            || inrange(ip, 100, 64, 0, 0, 10)     // CGNAT
            || inrange(ip, 0, 0, 0, 0, 8)         // this-network
            || ip == 0;
    }

    public Geo lookup(String ipstr) {
        long ip = parse(ipstr);
        if (ip == 0)         return mk("Local", "Local Network", "LAN", 28.6, 77.2);
        if (isPrivate(ip))   return mk("LAN", "Local Network", "LAN", 28.6, 77.2);
        for (Cidr c : CIDRS) if ((ip & mask(c.bits)) == c.base) return geoFor(c.code, c.org);
        return geoFor(rirCountry((int) ((ip >> 24) & 0xFF)), "");
    }

    /* ------------------------------------------------------------------ */
    private record Cidr(long base, int bits, String code, String org) {}

    private static long ipv(int a, int b, int c, int d) {
        return (((long) a << 24) | ((long) b << 16) | ((long) c << 8) | d) & U32;
    }
    private static long mask(int bits) {
        return bits == 0 ? 0L : (bits >= 32 ? U32 : (U32 << (32 - bits)) & U32);
    }
    private static boolean inrange(long ip, int a, int b, int c, int d, int bits) {
        long base = ipv(a, b, c, d) & mask(bits);
        return (ip & mask(bits)) == base;
    }
    private static Cidr c(int a, int b, int cc, int d, int bits, String code, String org) {
        return new Cidr(ipv(a, b, cc, d) & mask(bits), bits, code, org);
    }

    /** Real, publicly-documented provider/CDN allocations (representative subset). */
    private static final List<Cidr> CIDRS = List.of(
        // Microsoft (Azure / Office / Edge / Windows telemetry)
        c(13, 64, 0, 0, 11, "US", "Microsoft"),  c(13, 104, 0, 0, 14, "US", "Microsoft"),
        c(20, 0, 0, 0, 6, "US", "Microsoft"),     c(40, 64, 0, 0, 10, "US", "Microsoft"),
        c(52, 96, 0, 0, 12, "US", "Microsoft"),   c(104, 40, 0, 0, 13, "US", "Microsoft"),
        c(131, 253, 0, 0, 16, "US", "Microsoft"), c(157, 55, 0, 0, 16, "US", "Microsoft"),
        c(204, 79, 196, 0, 24, "US", "Microsoft"),
        // Google (Search / GCP / DNS / YouTube)
        c(8, 8, 8, 0, 24, "US", "Google DNS"),    c(8, 8, 4, 0, 24, "US", "Google DNS"),
        c(142, 250, 0, 0, 15, "US", "Google"),    c(172, 217, 0, 0, 16, "US", "Google"),
        c(216, 58, 192, 0, 19, "US", "Google"),   c(34, 0, 0, 0, 9, "US", "Google Cloud"),
        c(35, 184, 0, 0, 13, "US", "Google Cloud"), c(74, 125, 0, 0, 16, "US", "Google"),
        // Cloudflare (global anycast; org US)
        c(104, 16, 0, 0, 13, "US", "Cloudflare"), c(172, 64, 0, 0, 13, "US", "Cloudflare"),
        c(1, 1, 1, 0, 24, "US", "Cloudflare DNS"), c(1, 0, 0, 0, 24, "US", "Cloudflare DNS"),
        // Amazon AWS / CloudFront
        c(52, 0, 0, 0, 11, "US", "Amazon AWS"),   c(54, 0, 0, 0, 8, "US", "Amazon AWS"),
        c(3, 0, 0, 0, 9, "US", "Amazon AWS"),     c(18, 32, 0, 0, 11, "US", "Amazon AWS"),
        c(99, 80, 0, 0, 12, "US", "Amazon AWS"),  c(13, 32, 0, 0, 15, "US", "Amazon CloudFront"),
        // Akamai
        c(23, 0, 0, 0, 12, "US", "Akamai"),       c(104, 64, 0, 0, 10, "US", "Akamai"),
        c(184, 24, 0, 0, 13, "US", "Akamai"),
        // Apple
        c(17, 0, 0, 0, 8, "US", "Apple"),
        // Meta / Facebook
        c(31, 13, 24, 0, 21, "US", "Meta"),       c(157, 240, 0, 0, 16, "US", "Meta"),
        c(69, 171, 224, 0, 19, "US", "Meta"),     c(179, 60, 192, 0, 22, "US", "Meta"),
        // Fastly
        c(151, 101, 0, 0, 16, "US", "Fastly"),
        // Quad9 / OpenDNS resolvers
        c(9, 9, 9, 0, 24, "US", "Quad9 DNS"),     c(208, 67, 222, 0, 24, "US", "OpenDNS")
    );

    /** IANA /8 -&gt; RIR (continent-level). Non-ARIN first octets; rest defaults to ARIN. */
    private static String rirCountry(int oct) {
        int[] apnic  = {1,14,27,36,39,42,43,49,58,59,60,61,101,103,106,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,150,153,163,171,175,180,182,183,202,203,210,211,218,219,220,221,222,223};
        int[] ripe   = {2,5,25,31,37,46,51,57,62,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,109,141,145,151,176,178,185,188,193,194,195,212,213,217};
        int[] afri   = {41,102,105,154,196,197};
        int[] lacnic = {177,179,181,186,187,189,190,191,200,201};
        for (int x : apnic)  if (x == oct) return "AP";
        for (int x : ripe)   if (x == oct) return "EU";
        for (int x : afri)   if (x == oct) return "AF";
        for (int x : lacnic) if (x == oct) return "SA";
        if (oct >= 224) return "ZZ";                 // multicast / reserved
        return "US";                                  // ARIN default (North America)
    }

    private static Geo mk(String city, String country, String code, double lat, double lng) {
        return new Geo(city, country, code, lat, lng);
    }

    /** Map a country/region code (+ optional org label) to a representative Geo. */
    private static Geo geoFor(String code, String org) {
        boolean hasOrg = org != null && !org.isEmpty();
        switch (code) {
            case "US": return mk(hasOrg ? org : "United States", "United States", "US", 37.1, -95.7);
            case "GB": return mk("United Kingdom", "United Kingdom", "GB", 54.0, -2.0);
            case "DE": return mk("Germany", "Germany", "DE", 51.2, 10.4);
            case "NL": return mk("Netherlands", "Netherlands", "NL", 52.1, 5.3);
            case "IE": return mk("Ireland", "Ireland", "IE", 53.4, -8.0);
            case "FR": return mk("France", "France", "FR", 46.2, 2.2);
            case "SG": return mk("Singapore", "Singapore", "SG", 1.35, 103.8);
            case "JP": return mk("Japan", "Japan", "JP", 36.2, 138.3);
            case "IN": return mk("India", "India", "IN", 22.0, 79.0);
            case "CN": return mk("China", "China", "CN", 35.0, 103.0);
            case "KR": return mk("South Korea", "South Korea", "KR", 36.5, 127.8);
            case "AU": return mk("Australia", "Australia", "AU", -25.0, 133.0);
            case "BR": return mk("Brazil", "Brazil", "BR", -10.0, -55.0);
            case "ZA": return mk("South Africa", "South Africa", "ZA", -29.0, 24.0);
            case "RU": return mk("Russia", "Russia", "RU", 61.5, 105.0);
            case "CA": return mk("Canada", "Canada", "CA", 56.0, -106.0);
            case "EU": return mk("Europe", "Europe (RIPE)", "EU", 50.1, 8.7);
            case "AP": return mk("Asia-Pacific", "Asia-Pacific (APNIC)", "AP", 1.35, 103.8);
            case "SA": return mk("Latin America", "Latin America (LACNIC)", "SA", -15.0, -60.0);
            case "AF": return mk("Africa", "Africa (AFRINIC)", "AF", 2.0, 21.0);
            default:   return mk("Unknown", "Unknown origin", "ZZ", 25.0, -40.0);
        }
    }
}
