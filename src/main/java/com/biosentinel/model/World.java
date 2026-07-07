package com.biosentinel.model;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * World constants: this host's home location and the detection-category table.
 *
 * <p>Only categories the LIVE classifier can genuinely derive from connection
 * telemetry appear here. The payload-content families (SQL/command injection,
 * XMAS scans) that the old offline simulator emitted were removed — this build
 * is real-telemetry only, so nothing it can never observe is ever advertised.
 */
public final class World {
    private World() {}

    /** Where the dashboard plots "us" — the protected core. Defaults to a
     *  placeholder and is replaced at runtime with this host's real public-IP
     *  location ({@code net.HostLocation}). Volatile: read from many threads. */
    public static volatile Geo HOME = new Geo("Locating…", "", "ZZ", 20.0, 78.0);
    public static void setHome(Geo g) { if (g != null) HOME = g; }

    public static final List<Profile> PROFILES = List.of(
        new Profile("normal",         "Benign Flow",          "bio",     List.of("INT-", "WEB-", "HUMAN-TIME-"),    0, 1),
        new Profile("port_scan",      "Port Scan / Fan-out",  "amber",   List.of("EXT-", "SCAN-SEQ-", "MULTI-PORT-"),4, 6),
        new Profile("brute_force",    "Auth Service Probe",   "amber",   List.of("EXT-", "AUTH-", "REPEAT-HIT-"),    5, 7),
        new Profile("ddos",           "Traffic Flood",        "threat",  List.of("EXT-", "HIGH-FREQ-", "BURST-"),    7, 9),
        new Profile("suspicious_port","Suspicious Port",      "threat",  List.of("EXT-", "SUS-PORT-", "CTRL-CHAN-"), 6, 8),
        new Profile("exposed",        "Exposed Listener",     "amber",   List.of("INT-", "LISTEN-", "OPEN-SVC-"),    3, 5),
        new Profile("beacon",         "Beaconing Pattern",    "plasma",  List.of("EXT-", "REGULAR-", "CALLBACK-"),   5, 7),
        new Profile("inbound",        "Inbound Connection",   "quantum", List.of("EXT-", "INBOUND-", "TO-LOCAL-"),   2, 5),
        new Profile("unknown_remote", "Unknown Remote",       "plasma",  List.of("EXT-", "NEW-IP-", "UNRESOLVED-"),  4, 7),
        new Profile("apt",            "Multi-Signal Anomaly", "threat",  List.of("EXT-", "MULTI-FLAG-", "CORRELATED-"),8, 10),
        new Profile("threat_intel",   "Known Bad (Intel)",    "threat",  List.of("EXT-", "INTEL-", "BLOCKLIST-"),    8, 10),
        new Profile("malware_persist","Persistence Implant",  "threat",  List.of("HOST-", "AUTORUN-", "IMPLANT-"),   7, 9),
        new Profile("suspicious_proc","Suspicious Process",   "threat",  List.of("HOST-", "SPAWN-", "ANOMALY-"),     6, 8)
    );

    private static final Map<String, Profile> BY_KEY = new LinkedHashMap<>();
    static { for (Profile p : PROFILES) BY_KEY.put(p.key(), p); }

    /** Look up a category by key, falling back to "normal". */
    public static Profile profile(String key) {
        Profile p = BY_KEY.get(key);
        return p != null ? p : BY_KEY.get("normal");
    }
}
