package com.biosentinel.sys;

import com.biosentinel.core.Json;
import com.biosentinel.core.Shell;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Real Windows security-posture assessment. One read-only PowerShell sweep
 * (no admin needed for most of it) gathers the host's actual defensive state —
 * Microsoft Defender (real-time protection, signature age, behaviour monitor,
 * tamper protection, recorded threats, ASR rules, exclusions), the Windows
 * Firewall profiles, UAC, SmartScreen, BitLocker and patch age — and turns it
 * into an explainable 0-100 score with a letter grade. Every control carries a
 * weight and a plain-English note; nothing is invented, and unknown controls
 * (e.g. BitLocker without admin) are shown as neutral, never penalised.
 */
public final class PostureMonitor {
    public record Item(String label, boolean ok, boolean known, int weight, String note) {
        String json() {
            return Json.obj().str("label", label).bool("ok", ok).bool("known", known)
                .num("weight", weight).str("note", note).done();
        }
    }
    public record Posture(int score, String grade, boolean defenderPresent, List<Item> items) {
        public String json() {
            Json.Arr arr = Json.arr();
            for (Item it : items) arr.push(it.json());
            return Json.obj().num("score", score).str("grade", grade)
                .bool("defenderPresent", defenderPresent).raw("items", arr.done()).done();
        }
    }

    private static final String SCRIPT = String.join("\n",
        "$ErrorActionPreference='SilentlyContinue'",
        "function o($k,$v){ Write-Output \"$k|~|$v\" }",
        "$mp = Get-MpComputerStatus",
        "if($mp){",
        "  o 'defender' 'yes'",
        "  o 'rtp' $mp.RealTimeProtectionEnabled",
        "  o 'av' $mp.AntivirusEnabled",
        "  o 'bm' $mp.BehaviorMonitorEnabled",
        "  o 'tamper' $mp.IsTamperProtected",
        "  o 'sigAge' $mp.AntivirusSignatureAge",
        "  o 'quickAge' $mp.QuickScanAge",
        "}",
        "$pref = Get-MpPreference",
        "if($pref){",
        "  o 'pua' $pref.PUAProtection",
        "  o 'rtDisabled' $pref.DisableRealtimeMonitoring",
        "  o 'exclPath' (@($pref.ExclusionPath).Count)",
        "  o 'exclProc' (@($pref.ExclusionProcess).Count)",
        "  o 'asr' (@($pref.AttackSurfaceReductionRules_Ids).Count)",
        "}",
        "o 'threats' (@(Get-MpThreatDetection).Count)",
        "foreach($p in Get-NetFirewallProfile){ o ('fw_'+$p.Name) $p.Enabled }",
        "o 'uac' (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA",
        "o 'smartscreen' (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer').SmartScreenEnabled",
        "o 'bitlocker' (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus",
        "$hf = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1",
        "if($hf){ o 'lastPatch' ($hf.InstalledOn.ToString('yyyy-MM-dd')) }"
    );

    public Posture scan() {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) return null;
        Map<String, String> m = new HashMap<>();
        for (String line : Shell.powershell(20000, SCRIPT)) {
            int i = line.indexOf("|~|");
            if (i < 0) continue;
            m.put(line.substring(0, i).trim(), line.substring(i + 3).trim());
        }
        if (m.isEmpty()) return null;            // PowerShell unavailable → no posture

        boolean defender = m.containsKey("defender") || m.containsKey("rtp");
        List<Item> items = new ArrayList<>();
        int[] score = { 100 };

        // Defender core
        add(items, score, "Real-time protection", m.containsKey("rtp"),
            truthy(m.get("rtp")) && !truthy(m.get("rtDisabled")), 25,
            m.containsKey("rtp") ? (truthy(m.get("rtp")) ? "active" : "DISABLED - live shield is off") : "Defender not detected");
        add(items, score, "Antivirus engine", m.containsKey("av"), truthy(m.get("av")), 18,
            m.containsKey("av") ? (truthy(m.get("av")) ? "enabled" : "disabled") : "n/a");
        add(items, score, "Behaviour monitoring", m.containsKey("bm"), truthy(m.get("bm")), 8,
            m.containsKey("bm") ? (truthy(m.get("bm")) ? "on" : "off") : "n/a");
        add(items, score, "Tamper protection", m.containsKey("tamper"), truthy(m.get("tamper")), 6,
            m.containsKey("tamper") ? (truthy(m.get("tamper")) ? "on" : "off - settings exposed to malware") : "n/a");

        Integer sig = intOrNull(m.get("sigAge"));
        add(items, score, "Signature freshness", sig != null, sig != null && sig <= 3, 10,
            sig != null ? "definitions " + sig + " day(s) old" : "n/a");
        Integer quick = intOrNull(m.get("quickAge"));
        add(items, score, "Recent malware scan", quick != null, quick != null && quick <= 7, 6,
            quick != null ? "last quick scan " + quick + " day(s) ago" : "n/a");
        Integer threats = intOrNull(m.get("threats"));
        add(items, score, "Active threats", threats != null, threats != null && threats == 0, 15,
            threats != null ? (threats == 0 ? "none on record" : threats + " detection(s) on record") : "n/a");

        // ASR rules: having them is GOOD (inverted control)
        Integer asr = intOrNull(m.get("asr"));
        add(items, score, "Attack-surface-reduction rules", asr != null, asr != null && asr > 0, 4,
            asr != null ? asr + " rule(s) configured" : "n/a");
        // Defender exclusions: any present is a (minor) risk - classic attacker abuse
        Integer ep = intOrNull(m.get("exclPath")), epr = intOrNull(m.get("exclProc"));
        int excl = (ep == null ? 0 : ep) + (epr == null ? 0 : epr);
        boolean exclKnown = ep != null || epr != null;
        add(items, score, "Defender exclusions", exclKnown, excl == 0, 5,
            exclKnown ? excl + " path/process exclusion(s)" : "n/a");
        // PUA protection
        String pua = m.get("pua");
        boolean puaKnown = pua != null && !pua.isEmpty();
        boolean puaOk = puaKnown && !pua.equals("0") && !pua.equalsIgnoreCase("Disabled");
        add(items, score, "PUA / adware protection", puaKnown, puaOk, 3,
            puaKnown ? "mode: " + pua : "n/a");

        // Windows Firewall: all present profiles must be on
        boolean fwKnown = false, fwOk = true; StringBuilder off = new StringBuilder();
        for (String p : new String[]{ "Domain", "Private", "Public" }) {
            String v = m.get("fw_" + p);
            if (v != null) { fwKnown = true; if (!truthy(v)) { fwOk = false; off.append(off.length() > 0 ? "," : "").append(p); } }
        }
        add(items, score, "Windows Firewall", fwKnown, fwKnown && fwOk, 12,
            fwKnown ? (fwOk ? "all profiles on" : "OFF: " + off) : "n/a");

        // UAC
        boolean uacKnown = m.containsKey("uac");
        add(items, score, "User Account Control (UAC)", uacKnown, "1".equals(m.get("uac")), 10,
            uacKnown ? ("1".equals(m.get("uac")) ? "enabled" : "DISABLED") : "n/a");
        // SmartScreen
        String ss = m.get("smartscreen");
        boolean ssKnown = ss != null && !ss.isEmpty();
        boolean ssOk = ssKnown && !ss.equalsIgnoreCase("Off") && !ss.equals("0");
        add(items, score, "SmartScreen", ssKnown, ssOk, 5, ssKnown ? "mode: " + ss : "n/a");
        // BitLocker (often needs admin → neutral if unknown)
        String bl = m.get("bitlocker");
        boolean blKnown = bl != null && !bl.isEmpty() && !bl.equalsIgnoreCase("Unknown");
        boolean blOk = blKnown && (bl.equalsIgnoreCase("On") || bl.equals("1"));
        add(items, score, "BitLocker (system drive)", blKnown, blOk, 8,
            blKnown ? "protection " + bl : "unknown (may need admin)");
        // Patch hygiene
        Integer patchAge = daysSince(m.get("lastPatch"));
        add(items, score, "OS patch age", patchAge != null, patchAge != null && patchAge <= 45, 6,
            patchAge != null ? "last update " + patchAge + " day(s) ago" : "n/a");

        int s = Math.max(0, Math.min(100, score[0]));
        return new Posture(s, grade(s), defender, items);
    }

    /* ------------------------------------------------------------------ */
    private static void add(List<Item> items, int[] score, String label, boolean known, boolean ok, int weight, String note) {
        items.add(new Item(label, ok, known, weight, note));
        if (known && !ok) score[0] -= weight;
    }

    private static String grade(int s) {
        if (s >= 95) return "A+";
        if (s >= 85) return "A";
        if (s >= 75) return "B";
        if (s >= 65) return "C";
        if (s >= 50) return "D";
        return "F";
    }

    private static boolean truthy(String v) {
        if (v == null) return false;
        String t = v.trim();
        return t.equalsIgnoreCase("true") || t.equals("1") || t.equalsIgnoreCase("enabled") || t.equalsIgnoreCase("on") || t.equalsIgnoreCase("yes");
    }
    private static Integer intOrNull(String v) {
        if (v == null) return null;
        try { return Integer.parseInt(v.trim()); } catch (Exception e) { return null; }
    }
    private static Integer daysSince(String ymd) {
        if (ymd == null || ymd.isBlank()) return null;
        try {
            LocalDate d = LocalDate.parse(ymd.trim(), DateTimeFormatter.ofPattern("yyyy-MM-dd"));
            return (int) ChronoUnit.DAYS.between(d, LocalDate.now());
        } catch (Exception e) { return null; }
    }
}
