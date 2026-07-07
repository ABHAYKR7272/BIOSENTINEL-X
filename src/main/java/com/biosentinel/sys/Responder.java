package com.biosentinel.sys;

import com.biosentinel.core.Shell;
import com.biosentinel.net.GeoIP;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.image.BufferedImage;

/**
 * Real, defensive response actions:
 * <ul>
 *   <li>{@link #killProcess} — terminate a process by PID ({@link ProcessHandle})</li>
 *   <li>{@link #firewallBlock} — add real Windows Firewall block rules (only with
 *       {@code --enforce}; never touches private/LAN addresses)</li>
 *   <li>{@link #notify} — a genuine Windows tray notification ({@link SystemTray})</li>
 * </ul>
 */
public final class Responder {
    private final boolean enforce;
    private TrayIcon tray;

    public Responder(boolean enforce) {
        this.enforce = enforce;
        initTray();
    }

    /** Terminate a process by PID. Returns true if the request was accepted. */
    public boolean killProcess(long pid) {
        if (pid <= 4) return false;                 // never target System / Idle
        try { return ProcessHandle.of(pid).map(ProcessHandle::destroyForcibly).orElse(false); }
        catch (Exception e) { return false; }
    }

    /** Add real firewall block rules for an external IP. No-op unless {@code --enforce}. */
    public boolean firewallBlock(String ip) {
        long v = GeoIP.parse(ip);
        if (v == 0 || GeoIP.isPrivate(v)) return false;   // refuse LAN / loopback / invalid
        if (!enforce) return false;                       // watch-list only by default
        String rule = "name=BIOSENTINEL_X_" + ip;
        boolean ok = Shell.spawn("netsh", "advfirewall", "firewall", "add", "rule", rule, "dir=out", "action=block", "remoteip=" + ip);
        ok &= Shell.spawn("netsh", "advfirewall", "firewall", "add", "rule", rule, "dir=in", "action=block", "remoteip=" + ip);
        return ok;
    }

    /** Show a real Windows notification balloon, if a tray is available. */
    public void notify(String title, String msg) {
        if (tray == null) return;
        try { tray.displayMessage(title, msg, TrayIcon.MessageType.WARNING); } catch (Exception ignored) { }
    }

    public void shutdown() {
        if (tray != null) try { SystemTray.getSystemTray().remove(tray); } catch (Exception ignored) { }
    }

    private void initTray() {
        try {
            if (Boolean.getBoolean("java.awt.headless") || !SystemTray.isSupported()) return;
            BufferedImage img = new BufferedImage(16, 16, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = img.createGraphics();
            g.setColor(new Color(0, 255, 159)); g.fillOval(2, 2, 12, 12);
            g.setColor(new Color(3, 5, 10));    g.fillOval(6, 6, 4, 4);
            g.dispose();
            tray = new TrayIcon(img, "BIOSENTINEL X — Cyber-Immune System");
            tray.setImageAutoSize(true);
            SystemTray.getSystemTray().add(tray);
        } catch (Throwable t) {
            tray = null;          // AWT unavailable — notifications silently disabled
        }
    }
}
