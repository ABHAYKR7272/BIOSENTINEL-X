package com.biosentinel.sys;

import com.biosentinel.core.Shell;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Real DNS resolver-cache monitor. Reads {@code ipconfig /displaydns} to see
 * which domains this host actually resolved, and flags the suspicious ones:
 * abused TLDs and DGA-looking labels (long, low-vowel, high-entropy names that
 * malware uses for command-and-control rendezvous).
 */
public final class DnsCacheMonitor {
    public record Domain(String name, boolean suspicious, String reason, boolean isNew) {}

    private static final Set<String> BAD_TLDS = Set.of(
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "su", "ru", "cc", "pw",
        "rest", "fit", "loan", "men", "country", "kim", "science", "party", "review", "stream", "zip", "mov");

    private final Set<String> seen = new HashSet<>();

    public List<Domain> scan(int max) {
        List<Domain> out = new ArrayList<>();
        Set<String> added = new HashSet<>();
        for (String raw : Shell.run(6000, "ipconfig", "/displaydns")) {
            String line = raw.strip();
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String key = line.substring(0, colon).toLowerCase(Locale.ROOT);
            if (!key.contains("record name")) continue;
            String domain = line.substring(colon + 1).strip().toLowerCase(Locale.ROOT);
            if (domain.isEmpty() || domain.endsWith(".arpa") || domain.endsWith(".local")
                || !domain.contains(".") || added.contains(domain)) continue;
            added.add(domain);
            String reason = suspicion(domain);
            boolean isNew = seen.add(domain);
            out.add(new Domain(domain, !reason.isEmpty(), reason, isNew));
            if (out.size() >= max) break;
        }
        if (seen.size() > 6000) seen.clear();
        return out;
    }

    private static String suspicion(String domain) {
        int dot = domain.lastIndexOf('.');
        String tld = dot >= 0 ? domain.substring(dot + 1) : "";
        if (BAD_TLDS.contains(tld))
            return "Resolved on an abused TLD (." + tld + ") often used for throwaway C2 domains.";
        int firstDot = domain.indexOf('.');
        String label = firstDot > 0 ? domain.substring(0, firstDot) : domain;
        if (label.length() >= 14) {
            int vowels = 0, alnum = 0, digits = 0;
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if ("aeiou".indexOf(c) >= 0) vowels++;
                if (Character.isLetterOrDigit(c)) alnum++;
                if (Character.isDigit(c)) digits++;
            }
            double vowelRatio = (double) vowels / label.length();
            double digitRatio = (double) digits / label.length();
            if (alnum >= label.length() - 1 && (vowelRatio < 0.22 || digitRatio > 0.4))
                return "Long random-looking hostname (low vowel/high digit ratio) — possible DGA / algorithmic C2.";
        }
        return "";
    }
}
