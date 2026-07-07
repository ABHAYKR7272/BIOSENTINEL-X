package com.biosentinel.sys;

import com.biosentinel.core.Shell;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Real Windows Event Log SIEM. Reads the Security log for sign-in events
 * (4625 failed / 4624 success — requires admin; degrades gracefully without it)
 * and the System log for service-control events (7045 install / 7040 start-type
 * change) and security-log clears (1102) via {@code Get-WinEvent}. Only events
 * not seen on a previous poll are returned.
 */
public final class EventLogMonitor {
    public record Event(long ticks, int id, String log, String title, int severity, String detail) {}

    private final Set<String> seen = new HashSet<>();
    private boolean securityChecked = false;
    private boolean securityAvailable = false;

    public boolean securityAvailable() { return securityAvailable; }
    public boolean securityChecked() { return securityChecked; }

    /** Newly-appeared events since the last poll. */
    public List<Event> poll() {
        List<Event> out = new ArrayList<>();
        // Security log — sign-ins + log clears (needs admin)
        List<String> sec = query("Security", "4625,4624,1102", 20);
        securityChecked = true;
        securityAvailable = !sec.isEmpty();
        parse(sec, "Security", out);
        // System log — service control (usually readable without admin)
        parse(query("System", "7045,7040", 15), "System", out);
        // prune the seen set so it cannot grow without bound
        if (seen.size() > 4000) seen.clear();
        return out;
    }

    private List<String> query(String log, String ids, int max) {
        String script =
            "$ErrorActionPreference='SilentlyContinue';" +
            "Get-WinEvent -FilterHashtable @{LogName='" + log + "';Id=" + ids + "} -MaxEvents " + max +
            " | ForEach-Object { $m=($_.Message -replace '\\s+',' '); " +
            "if($m -and $m.Length -gt 160){$m=$m.Substring(0,160)}; " +
            "\"$($_.TimeCreated.Ticks)|~|$($_.Id)|~|$m\" }";
        return Shell.powershell(9000, script);
    }

    private void parse(List<String> lines, String log, List<Event> out) {
        for (String line : lines) {
            int a = line.indexOf("|~|");
            if (a < 0) continue;
            int b = line.indexOf("|~|", a + 3);
            if (b < 0) continue;
            long ticks; int id;
            try {
                ticks = Long.parseLong(line.substring(0, a).trim());
                id = Integer.parseInt(line.substring(a + 3, b).trim());
            } catch (NumberFormatException e) { continue; }
            String detail = line.substring(b + 3).trim();
            String key = ticks + ":" + id;
            if (!seen.add(key)) continue;             // already reported
            out.add(new Event(ticks, id, log, title(id), severity(id), detail));
        }
    }

    private static String title(int id) {
        return switch (id) {
            case 4625 -> "Failed sign-in attempt";
            case 4624 -> "Successful sign-in";
            case 1102 -> "Security audit log was cleared";
            case 7045 -> "New service installed";
            case 7040 -> "Service start-type changed";
            default -> "Event " + id;
        };
    }
    private static int severity(int id) {
        return switch (id) {
            case 1102 -> 9;     // log clearing = anti-forensics
            case 7045 -> 7;     // new service = persistence vector
            case 4625 -> 6;     // failed sign-in = brute-force signal
            case 7040 -> 4;
            case 4624 -> 2;
            default -> 3;
        };
    }
}
