package com.biosentinel.model;

/**
 * One observed TCP flow from the OS connection table — the real analogue of a
 * "captured packet". Built incrementally by the {@code NetMonitor}, so this is a
 * plain mutable data holder.
 */
public final class Flow {
    public String proto = "TCP";
    public String localIp = "";  public int localPort = 0;
    public String remoteIp = ""; public int remotePort = 0;
    public String state = "";          // ESTABLISHED / LISTEN / SYN_SENT / TIME_WAIT ...
    public long pid = 0;
    public String process = "";
    public boolean listening = false;      // a LISTEN socket = local attack surface
    public boolean remotePrivate = false;  // remote is RFC1918 / loopback / link-local

    /** Stable identity used to diff snapshots between polls. */
    public String key() {
        return proto + "|" + localPort + "|" + remoteIp + "|" + remotePort + "|" + pid;
    }
}
