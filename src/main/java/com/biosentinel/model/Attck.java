package com.biosentinel.model;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * MITRE ATT&CK technique mapping. Every detection category the system can raise
 * is mapped to a real ATT&CK technique ID, name and tactic — the framework
 * security teams worldwide use to describe adversary behaviour. This gives every
 * verdict an industry-standard label and powers the live ATT&CK coverage matrix.
 *
 * <p>ATT&CK® is a free, openly published knowledge base by MITRE.
 */
public final class Attck {
    private Attck() {}

    public record Technique(String id, String name, String tactic) {}

    private static final Map<String, Technique> BY_KEY = new LinkedHashMap<>();
    private static void put(String key, String id, String name, String tactic) {
        BY_KEY.put(key, new Technique(id, name, tactic));
    }
    static {
        // network detection categories (Classifier verdict profiles)
        put("port_scan",       "T1046", "Network Service Discovery",        "Discovery");
        put("brute_force",     "T1110", "Brute Force",                      "Credential Access");
        put("ddos",            "T1498", "Network Denial of Service",        "Impact");
        put("suspicious_port", "T1571", "Non-Standard Port",                "Command & Control");
        put("exposed",         "T1133", "External Remote Services",         "Initial Access");
        put("beacon",          "T1071", "Application Layer Protocol",       "Command & Control");
        put("inbound",         "T1133", "External Remote Services",         "Initial Access");
        put("unknown_remote",  "T1071", "Application Layer Protocol",       "Command & Control");
        put("apt",             "T1071", "Application Layer Protocol",       "Command & Control");
        put("threat_intel",    "T1071", "Application Layer Protocol",       "Command & Control");
        // host detection categories
        put("malware_persist", "T1547", "Boot/Logon Autostart Execution",   "Persistence");
        put("persistence",     "T1547", "Boot/Logon Autostart Execution",   "Persistence");
        put("suspicious_proc", "T1059", "Command & Scripting Interpreter",  "Execution");
        put("lolbin",          "T1218", "System Binary Proxy Execution",    "Defense Evasion");
        put("dns_dga",         "T1568", "Dynamic Resolution",               "Command & Control");
        put("anomaly",         "T1071", "Application Layer Protocol",       "Command & Control");
        put("evt_logclear",    "T1070", "Indicator Removal",                "Defense Evasion");
        put("evt_service",     "T1543", "Create or Modify System Process",  "Persistence");
        put("evt_bruteforce",  "T1110", "Brute Force",                      "Credential Access");
    }
    private static final Technique UNKNOWN = new Technique("T0000", "Uncategorized Activity", "Other");

    /** Map a detection key (verdict profile or host-event key) to its ATT&CK technique. */
    public static Technique forKey(String key) {
        Technique t = key == null ? null : BY_KEY.get(key);
        return t != null ? t : UNKNOWN;
    }

    public static Collection<Technique> all() { return BY_KEY.values(); }
}
