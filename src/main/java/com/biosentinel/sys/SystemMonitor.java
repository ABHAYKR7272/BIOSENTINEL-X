package com.biosentinel.sys;

import com.biosentinel.core.Json;
import com.biosentinel.core.Shell;
import com.biosentinel.net.NetMonitor;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Real host metabolism: live CPU / RAM via the JVM's OS bean, a process census
 * from {@code tasklist}, and behavioural process detection via {@link ProcessHandle}
 * (unsigned-looking binaries running from TEMP/Downloads, and Office apps that
 * spawn a shell — the classic macro/phishing chain). All real, no admin.
 */
public final class SystemMonitor {
    private final com.sun.management.OperatingSystemMXBean os =
        (com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();

    private static final Set<String> SHELLS = Set.of(
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "msbuild.exe", "installutil.exe");
    private static final Set<String> OFFICE = Set.of(
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe");
    private static final long SELF_PID = ProcessHandle.current().pid();   // skip our own helper processes

    public record HostVitals(double sysCpu, double procCpu, long memUsedMb, long memTotalMb, int procCount) {
        public double memPct() { return memTotalMb > 0 ? (double) memUsedMb / memTotalMb : 0; }
        public String json() {
            return Json.obj().num("cpu", sysCpu).num("procCpu", procCpu)
                .num("memUsedMb", memUsedMb).num("memTotalMb", memTotalMb)
                .num("memPct", memPct()).num("procCount", procCount).done();
        }
    }

    public record ProcInfo(long pid, String name, long memMb, long parentPid, String parentName,
                           String path, String user, boolean suspicious, String reason) {
        public String json() {
            return Json.obj().num("pid", pid).str("name", name).num("memMb", memMb)
                .num("parentPid", parentPid).str("parent", parentName).str("path", path)
                .str("user", user).bool("suspicious", suspicious).str("reason", reason).done();
        }
    }

    private int cachedProcCount = 0;
    private long lastCount = 0;

    public HostVitals vitals() {
        double sys = os.getCpuLoad();
        double proc = os.getProcessCpuLoad();
        if (sys < 0 || Double.isNaN(sys)) sys = 0;
        if (proc < 0 || Double.isNaN(proc)) proc = 0;
        long total = os.getTotalMemorySize() / (1024 * 1024);
        long free = os.getFreeMemorySize() / (1024 * 1024);
        long used = Math.max(0, total - free);
        long now = System.currentTimeMillis();
        if (now - lastCount > 4000 || cachedProcCount == 0) {
            try { cachedProcCount = (int) ProcessHandle.allProcesses().count(); } catch (Exception ignored) { }
            lastCount = now;
        }
        return new HostVitals(sys, proc, used, total, cachedProcCount);
    }

    /** Top {@code n} processes by memory, enriched with parent/path/suspicion. */
    public List<ProcInfo> census(int n) {
        record Row(long pid, String name, long memMb) {}
        List<Row> rows = new ArrayList<>();
        for (String line : Shell.run(5000, "tasklist", "/fo", "csv", "/nh")) {
            String[] c = NetMonitor.parseCsv(line);
            if (c.length < 5) continue;
            long pid; try { pid = Long.parseLong(c[1].trim()); } catch (NumberFormatException e) { continue; }
            rows.add(new Row(pid, c[0].trim(), memKb(c[4]) / 1024));
        }
        rows.sort((a, b) -> Long.compare(b.memMb(), a.memMb()));
        List<ProcInfo> out = new ArrayList<>();
        for (int i = 0; i < Math.min(n, rows.size()); i++) {
            Row r = rows.get(i);
            out.add(enrich(r.pid(), r.name(), r.memMb()));
        }
        return out;
    }

    /** Scan every process for behavioural red flags; returns only the flagged ones. */
    public List<ProcInfo> scanSuspicious() {
        List<ProcInfo> flagged = new ArrayList<>();
        try {
            ProcessHandle.allProcesses().forEach(h -> {
                try {
                    long ppid = h.parent().map(ProcessHandle::pid).orElse(0L);
                    if (ppid == SELF_PID) return;     // ignore the PowerShell/curl helpers WE spawn (they use -EncodedCommand)
                    ProcessHandle.Info info = h.info();
                    String path = info.command().orElse("");
                    String name = baseName(path);
                    if (name.isEmpty()) name = info.commandLine().map(SystemMonitor::baseName).orElse("");
                    if (name.isEmpty()) return;
                    String parentName = h.parent().flatMap(p -> p.info().command()).map(SystemMonitor::baseName).orElse("");
                    String reason = suspicion(name, path, parentName, info.commandLine().orElse(""));
                    if (!reason.isEmpty())
                        flagged.add(new ProcInfo(h.pid(), name, 0, ppid, parentName, path,
                            info.user().orElse(""), true, reason));
                } catch (Exception ignored) { }
            });
        } catch (Exception ignored) { }
        return flagged;
    }

    /* ------------------------------------------------------------------ */
    private ProcInfo enrich(long pid, String name, long memMb) {
        String path = "", user = "", parentName = "", cmd = ""; long ppid = 0;
        try {
            Optional<ProcessHandle> ph = ProcessHandle.of(pid);
            if (ph.isPresent()) {
                ProcessHandle h = ph.get();
                ProcessHandle.Info info = h.info();
                path = info.command().orElse("");
                cmd = info.commandLine().orElse("");
                user = info.user().orElse("");
                ppid = h.parent().map(ProcessHandle::pid).orElse(0L);
                parentName = h.parent().flatMap(p -> p.info().command()).map(SystemMonitor::baseName).orElse("");
            }
        } catch (Exception ignored) { }
        String reason = suspicion(name, path, parentName, cmd);
        return new ProcInfo(pid, name, memMb, ppid, parentName, path, user, !reason.isEmpty(), reason);
    }

    private static String suspicion(String name, String path, String parentName, String cmdLine) {
        String nm = name == null ? "" : name.toLowerCase(Locale.ROOT);
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        String par = parentName == null ? "" : parentName.toLowerCase(Locale.ROOT);
        if (OFFICE.contains(par) && SHELLS.contains(nm))
            return "Office app " + parentName + " spawned a shell (" + name + ") — classic macro / phishing chain.";
        String lol = lolbin(nm, cmdLine == null ? "" : cmdLine.toLowerCase(Locale.ROOT));
        if (!lol.isEmpty()) return lol;
        if (!p.isEmpty()) {
            if (p.contains("\\temp\\") || p.contains("\\appdata\\local\\temp"))
                return name + " is executing from a TEMP directory — uncommon for legitimate software.";
            if (p.contains("\\downloads\\"))
                return name + " is executing directly from the Downloads folder.";
            if (p.contains("\\users\\public\\") || p.contains("\\$recycle.bin") || p.contains("\\programdata\\") && SHELLS.contains(nm))
                return name + " is executing from an unusual location: " + path;
        }
        return "";
    }

    /** Living-off-the-land binary (LOLBin) abuse detected from the command line. "" if clean. */
    private static String lolbin(String nm, String cmd) {
        if (cmd.isEmpty()) return "";
        if (nm.equals("powershell.exe") || nm.equals("pwsh.exe")) {
            if (cmd.contains("-enc") || cmd.contains("encodedcommand") || cmd.contains("frombase64string")
                || cmd.contains("downloadstring") || cmd.contains("downloadfile") || cmd.contains("iex")
                || cmd.contains("invoke-expression") || cmd.contains("-w hidden") || cmd.contains("windowstyle hidden") || cmd.contains("-nop"))
                return "Encoded / obfuscated PowerShell command line — fileless-execution pattern (LOLBin abuse).";
        }
        if (nm.equals("mshta.exe") && (cmd.contains("http") || cmd.contains(".hta") || cmd.contains("javascript:") || cmd.contains("vbscript:")))
            return "mshta.exe executing remote/script content — LOLBin proxy-execution pattern.";
        if (nm.equals("regsvr32.exe") && (cmd.contains("/i:") || cmd.contains("scrobj") || cmd.contains("http")))
            return "regsvr32.exe scriptlet / remote execution — LOLBin proxy-execution pattern.";
        if (nm.equals("rundll32.exe") && (cmd.contains("javascript:") || cmd.contains("url.dll") || cmd.contains("http")))
            return "rundll32.exe proxy execution with script/remote payload — LOLBin pattern.";
        if (nm.equals("certutil.exe") && (cmd.contains("urlcache") || cmd.contains("-decode") || cmd.contains("-encode") || cmd.contains("split")))
            return "certutil.exe used to download / decode payloads — LOLBin abuse.";
        if (nm.equals("bitsadmin.exe") && cmd.contains("/transfer"))
            return "bitsadmin.exe transferring files — LOLBin download pattern.";
        return "";
    }

    private static String baseName(String full) {
        if (full == null || full.isEmpty()) return "";
        int slash = Math.max(full.lastIndexOf('\\'), full.lastIndexOf('/'));
        String b = slash >= 0 ? full.substring(slash + 1) : full;
        int sp = b.indexOf(' '); if (sp > 0 && b.toLowerCase(Locale.ROOT).contains(".exe"))
            b = b.substring(0, b.toLowerCase(Locale.ROOT).indexOf(".exe") + 4);
        return b;
    }

    private static long memKb(String s) {
        StringBuilder d = new StringBuilder();
        for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (c >= '0' && c <= '9') d.append(c); }
        try { return d.length() == 0 ? 0 : Long.parseLong(d.toString()); } catch (NumberFormatException e) { return 0; }
    }
}
