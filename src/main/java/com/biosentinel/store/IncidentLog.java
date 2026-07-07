package com.biosentinel.store;

import com.biosentinel.core.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Append-only incident log. Every flagged event is written to a JSON-lines file
 * (a real forensic artifact) and kept in a bounded in-memory ring for one-click
 * HTML report export.
 */
public final class IncidentLog {
    public record Incident(long ts, String ip, String label, String profile, int danger,
                           String action, String country, String process, String service, String reason) {
        String json() {
            return Json.obj().num("ts", ts).str("ip", ip).str("label", label).str("profile", profile)
                .num("danger", danger).str("action", action).str("country", country)
                .str("process", process).str("service", service).str("reason", reason).done();
        }
    }

    private final Path dir;
    private final Path jsonl;
    private final Deque<Incident> recent = new ArrayDeque<>();

    public IncidentLog(String dataDir) {
        dir = Paths.get(dataDir).toAbsolutePath();
        jsonl = dir.resolve("incidents.jsonl");
        try { Files.createDirectories(dir); } catch (IOException ignored) { }
    }

    public synchronized void add(Incident i) {
        recent.addFirst(i);
        while (recent.size() > 2000) recent.removeLast();
        try {
            Files.writeString(jsonl, i.json() + "\n", StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) { }
    }

    public synchronized int count() { return recent.size(); }

    /** Append a control-command audit line (what action, what target, when) — a real forensic trail. */
    public synchronized void audit(String action, String detail) {
        String line = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))
            + "\t" + safe(action) + "\t" + safe(detail) + "\n";
        try {
            Files.writeString(dir.resolve("audit.log"), line, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) { }
    }
    private static String safe(String s) { return s == null ? "" : s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' '); }

    /** Write a styled HTML incident report; returns its absolute path (or ""). */
    public synchronized String exportHtml() {
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        Path out = dir.resolve("report-" + stamp + ".html");
        DateTimeFormatter tf = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
          .append("<title>BIOSENTINEL X — Incident Report ").append(stamp).append("</title><style>")
          .append("body{background:#03050a;color:#cfe;font:14px/1.5 ui-monospace,Consolas,monospace;margin:0;padding:32px}")
          .append("h1{color:#00ff9f;font-size:20px;letter-spacing:.1em}small{color:#5a7}")
          .append("table{border-collapse:collapse;width:100%;margin-top:18px}")
          .append("th,td{border:1px solid #163;padding:7px 9px;text-align:left;font-size:12px}")
          .append("th{background:#08120e;color:#0fc;position:sticky;top:0}")
          .append("tr:nth-child(even){background:rgba(255,255,255,.02)}")
          .append(".d-hi{color:#ff2b5e;font-weight:700}.d-md{color:#ffb020}.d-lo{color:#0f9}")
          .append("</style></head><body>")
          .append("<h1>◇ BIOSENTINEL X — INCIDENT REPORT</h1>")
          .append("<small>Generated ").append(LocalDateTime.now().format(tf))
          .append(" · ").append(recent.size()).append(" incidents · real host network telemetry</small>")
          .append("<table><thead><tr><th>Time</th><th>Severity</th><th>Label</th><th>Endpoint</th>")
          .append("<th>Country</th><th>Process</th><th>Service</th><th>Action</th><th>Reason</th></tr></thead><tbody>");
        for (Incident i : recent) {
            String when = LocalDateTime.ofInstant(Instant.ofEpochMilli(i.ts()), ZoneId.systemDefault()).format(tf);
            String dc = i.danger() >= 7 ? "d-hi" : i.danger() >= 4 ? "d-md" : "d-lo";
            sb.append("<tr><td>").append(esc(when)).append("</td>")
              .append("<td class=\"").append(dc).append("\">").append(i.danger()).append("/10</td>")
              .append("<td>").append(esc(i.label())).append("</td>")
              .append("<td>").append(esc(i.ip())).append("</td>")
              .append("<td>").append(esc(i.country())).append("</td>")
              .append("<td>").append(esc(i.process())).append("</td>")
              .append("<td>").append(esc(i.service())).append("</td>")
              .append("<td>").append(esc(i.action())).append("</td>")
              .append("<td>").append(esc(i.reason())).append("</td></tr>");
        }
        sb.append("</tbody></table></body></html>");
        try { Files.writeString(out, sb.toString(), StandardCharsets.UTF_8); return out.toString(); }
        catch (IOException e) { return ""; }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
