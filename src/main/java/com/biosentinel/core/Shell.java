package com.biosentinel.core;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs a short, bounded OS command and returns its stdout lines. Used to read
 * real host state (netstat, tasklist, ipconfig, reg, schtasks, wevtutil) without
 * any native code or third-party library. Never throws — returns what it got, or
 * an empty list, and force-kills anything that overruns its timeout so a slow
 * tool can never stall the immune loop.
 */
public final class Shell {
    private Shell() {}

    public static List<String> run(int timeoutMs, String... cmd) {
        List<String> out = Collections.synchronizedList(new ArrayList<>());
        Process p = null;
        try {
            p = new ProcessBuilder(cmd).redirectErrorStream(false).start();
            final Process fp = p;
            Thread reader = new Thread(() -> {
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(fp.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = r.readLine()) != null) out.add(line);
                } catch (Exception ignored) { }
            }, "bsx-shell-reader");
            reader.setDaemon(true);
            reader.start();
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) p.destroyForcibly();
            reader.join(400);
        } catch (Exception ignored) {
        } finally {
            if (p != null && p.isAlive()) p.destroyForcibly();
        }
        return new ArrayList<>(out);
    }

    /**
     * Run a PowerShell script and return its stdout lines. The script is passed
     * Base64-encoded (UTF-16LE) via {@code -EncodedCommand} so embedded quotes,
     * pipes and braces never collide with command-line parsing.
     */
    public static List<String> powershell(int timeoutMs, String script) {
        String b64 = Base64.getEncoder().encodeToString(script.getBytes(StandardCharsets.UTF_16LE));
        return run(timeoutMs, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", b64);
    }

    /** Fire-and-forget a command; returns true if it launched. */
    public static boolean spawn(String... cmd) {
        try {
            new ProcessBuilder(cmd).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                                   .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
