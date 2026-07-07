package com.biosentinel.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * A from-scratch HTTP + WebSocket server (RFC 6455) on raw {@link Socket}s — no
 * framework. One port (8765) serves the dashboard files over HTTP and upgrades
 * {@code /ws} connections to WebSocket, then broadcasts the live {type,data}
 * event stream the dashboard consumes. Pure JDK: {@link MessageDigest} for the
 * SHA-1 accept key, {@link Base64} for the handshake. Port of {@code server/ws_server.hpp}.
 */
public final class WebSocketServer {
    private static final String WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private final String bindHost;
    private final int port;
    private final Path webRoot;
    private final String token;                  // shared session secret; "" disables the check
    private final Set<String> allowedOrigins;    // exact browser Origins permitted to open /ws
    private final SecureRandom rng = new SecureRandom();
    private ServerSocket listen;
    private volatile boolean running = false;
    private Thread acceptThread;
    private ExecutorService pool;

    private final List<Client> clients = new ArrayList<>();
    private final Object clientsLock = new Object();

    private Consumer<String> onCmd;
    private Runnable onConn;

    private static final class Client {
        final Socket sock; final OutputStream out;
        // bounded outbound queue + dedicated writer thread: a stalled client can
        // never block broadcast() (which previously wrote inside the lock — one
        // frozen tab could freeze the stream for every dashboard).
        final java.util.concurrent.BlockingQueue<byte[]> outbox =
            new java.util.concurrent.ArrayBlockingQueue<>(512);
        volatile boolean dead = false;
        Client(Socket s, OutputStream o) { sock = s; out = o; }
    }

    public WebSocketServer(String bindHost, int port, String webRoot, String token) {
        this.bindHost = (bindHost == null || bindHost.isEmpty()) ? "127.0.0.1" : bindHost;
        this.port = port;
        this.webRoot = Paths.get(webRoot).toAbsolutePath().normalize();
        this.token = token == null ? "" : token;
        this.allowedOrigins = buildAllowedOrigins(this.bindHost, port);
    }

    /** Backward-compatible constructor: localhost-only, no token. */
    public WebSocketServer(int port, String webRoot) { this("127.0.0.1", port, webRoot, ""); }

    private static Set<String> buildAllowedOrigins(String bindHost, int port) {
        Set<String> s = new LinkedHashSet<>();
        for (String h : new String[]{ "localhost", "127.0.0.1", bindHost }) {
            if (h == null || h.isEmpty()) continue;
            s.add("http://" + h + ":" + port);
            s.add("https://" + h + ":" + port);
        }
        return s;
    }

    public void setCommandHandler(Consumer<String> fn) { onCmd = fn; }
    public void setConnectHandler(Runnable fn) { onConn = fn; }

    public boolean start() {
        try {
            listen = new ServerSocket();
            listen.setReuseAddress(true);
            listen.bind(new InetSocketAddress(bindHost, port), 64);
        } catch (IOException e) { return false; }
        running = true;
        pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "bsx-ws-client"); t.setDaemon(true); return t;
        });
        acceptThread = new Thread(this::acceptLoop, "bsx-ws-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        return true;
    }

    public void stop() {
        if (!running) return;
        running = false;
        try { if (listen != null) listen.close(); } catch (IOException ignored) { }
        synchronized (clientsLock) {
            for (Client c : clients) { try { c.sock.close(); } catch (IOException ignored) { } }
            clients.clear();
        }
        if (pool != null) pool.shutdownNow();
    }

    /** Broadcast a UTF-8 text message to all connected dashboards (never blocks). */
    public void broadcast(String msg) {
        byte[] frame = encodeFrame(msg);
        List<Client> snap;
        synchronized (clientsLock) { snap = new ArrayList<>(clients); }
        for (Client c : snap) {
            // a client whose queue is full is stalled (frozen tab / dead TCP peer):
            // drop it rather than let it back-pressure the live stream
            if (!c.dead && !c.outbox.offer(frame)) drop(c);
        }
    }

    private void drop(Client cl) {
        cl.dead = true;
        synchronized (clientsLock) { clients.remove(cl); }
        try { cl.sock.close(); } catch (IOException ignored) { }
    }

    private void writerLoop(Client cl) {
        try {
            while (running && !cl.dead) {
                byte[] f = cl.outbox.poll(500, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (f == null) continue;
                cl.out.write(f);
                cl.out.flush();
            }
        } catch (Exception ignored) {
        } finally { drop(cl); }
    }

    public int clientCount() { synchronized (clientsLock) { return clients.size(); } }

    /* ------------------------------------------------------------------ */
    private void acceptLoop() {
        while (running) {
            try {
                Socket c = listen.accept();
                pool.submit(() -> handleClient(c));
            } catch (IOException e) { if (!running) break; }
        }
    }

    private void handleClient(Socket c) {
        try {
            c.setTcpNoDelay(true);
            InputStream in = c.getInputStream();
            String req = recvRequest(in);
            if (req.isEmpty()) { c.close(); return; }
            if (ciContains(req, "upgrade: websocket")) {
                if (!checkWsAuth(req)) { sendStatus(c, "403 Forbidden"); c.close(); return; }
                if (!wsHandshake(c, req)) { c.close(); return; }
                Client cl = new Client(c, c.getOutputStream());
                synchronized (clientsLock) { clients.add(cl); }
                pool.submit(() -> writerLoop(cl));   // dedicated outbound writer
                if (onConn != null) { try { onConn.run(); } catch (Exception ignored) { } }
                wsReader(c, in, cl);                 // blocks until the socket closes
            } else {
                serveHttp(c, req);
                c.close();
            }
        } catch (IOException e) {
            try { c.close(); } catch (IOException ignored) { }
        }
    }

    private static String recvRequest(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[4096];
        while (true) {
            String s = buf.toString(StandardCharsets.ISO_8859_1);
            if (s.contains("\r\n\r\n")) break;
            int n = in.read(b);
            if (n <= 0) break;
            buf.write(b, 0, n);
            if (buf.size() > (1 << 20)) break;
        }
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    /* --------------------------- WebSocket -------------------------- */
    private boolean wsHandshake(Socket c, String req) throws IOException {
        String key = headerValue(req, "sec-websocket-key");
        if (key.isEmpty()) return false;
        String accept;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] hash = sha1.digest((key + WS_MAGIC).getBytes(StandardCharsets.US_ASCII));
            accept = Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) { return false; }
        String resp = "HTTP/1.1 101 Switching Protocols\r\n"
            + "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        OutputStream o = c.getOutputStream();
        o.write(resp.getBytes(StandardCharsets.US_ASCII));
        o.flush();
        return true;
    }

    private void wsReader(Socket c, InputStream in, Client cl) {
        try {
            while (running) {
                int b0 = in.read(), b1 = in.read();
                if (b0 < 0 || b1 < 0) break;
                boolean masked = (b1 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                long len = b1 & 0x7F;
                if (len == 126) {
                    int e0 = in.read(), e1 = in.read();
                    if ((e0 | e1) < 0) break;
                    len = ((long) (e0 & 0xFF) << 8) | (e1 & 0xFF);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) { int x = in.read(); if (x < 0) { len = -1; break; } len = (len << 8) | (x & 0xFF); }
                    if (len < 0) break;
                }
                byte[] mask = new byte[4];
                if (masked && !readAll(in, mask, 4)) break;
                if (len > (1 << 20)) break;                   // sanity cap
                byte[] payload = new byte[(int) len];
                if (len > 0 && !readAll(in, payload, (int) len)) break;
                if (masked) for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
                if (opcode == 0x8) break;                     // close
                if (opcode == 0x1 && onCmd != null) {
                    try { onCmd.accept(new String(payload, StandardCharsets.UTF_8)); } catch (Exception ignored) { }
                }
            }
        } catch (IOException ignored) {
        } finally {
            drop(cl);
        }
    }

    private static boolean readAll(InputStream in, byte[] b, int n) throws IOException {
        int got = 0;
        while (got < n) { int r = in.read(b, got, n - got); if (r <= 0) return false; got += r; }
        return true;
    }

    private static byte[] encodeFrame(String msg) {
        byte[] data = msg.getBytes(StandardCharsets.UTF_8);
        int n = data.length;
        ByteArrayOutputStream f = new ByteArrayOutputStream(n + 10);
        f.write(0x81);                                        // FIN + text
        if (n < 126) f.write(n);
        else if (n < 65536) { f.write(126); f.write((n >> 8) & 0xFF); f.write(n & 0xFF); }
        else { f.write(127); for (int i = 7; i >= 0; i--) f.write((int) (((long) n >> (i * 8)) & 0xFF)); }
        f.write(data, 0, data.length);
        return f.toByteArray();
    }

    /* ----------------------------- HTTP ----------------------------- */
    private void serveHttp(Socket c, String req) throws IOException {
        String path = "/";
        int sp = req.indexOf(' ');
        if (sp >= 0) { int sp2 = req.indexOf(' ', sp + 1); if (sp2 >= 0) path = req.substring(sp + 1, sp2); }
        int q = path.indexOf('?'); if (q >= 0) path = path.substring(0, q);
        if (path.equals("/")) path = "/index.html";
        if (path.contains("..")) { sendStatus(c, "403 Forbidden"); return; }

        Path file = webRoot.resolve(path.startsWith("/") ? path.substring(1) : path).normalize();
        if (!file.startsWith(webRoot) || !Files.isRegularFile(file)) { sendStatus(c, "404 Not Found"); return; }

        byte[] body = Files.readAllBytes(file);
        String ctype = mime(path);
        StringBuilder head = new StringBuilder("HTTP/1.1 200 OK\r\n");
        head.append("Content-Type: ").append(ctype).append("\r\n");
        // hardening headers on every response
        head.append("X-Content-Type-Options: nosniff\r\n")
            .append("Referrer-Policy: no-referrer\r\n")
            .append("X-Frame-Options: DENY\r\n");
        if (ctype.startsWith("text/html")) {
            // hand the session token to the page (live.js reads it → /ws?token=…), under a per-response nonce
            String nonce = randNonce();
            String inject = "<script nonce=\"" + nonce + "\">window.__BSX_TOKEN__=\"" + token + "\";</script>";
            String html = new String(body, StandardCharsets.UTF_8);
            int h = html.lastIndexOf("</head>");
            html = (h >= 0) ? html.substring(0, h) + inject + html.substring(h) : inject + html;
            body = html.getBytes(StandardCharsets.UTF_8);
            head.append("Content-Security-Policy: ").append(buildCsp(nonce)).append("\r\n");
        }
        head.append("Content-Length: ").append(body.length).append("\r\n")
            .append("Cache-Control: no-cache\r\nConnection: close\r\n\r\n");
        OutputStream o = c.getOutputStream();
        o.write(head.toString().getBytes(StandardCharsets.US_ASCII));
        o.write(body);
        o.flush();
    }

    private static void sendStatus(Socket c, String status) throws IOException {
        String resp = "HTTP/1.1 " + status + "\r\nContent-Length: " + status.length()
            + "\r\nConnection: close\r\n\r\n" + status;
        c.getOutputStream().write(resp.getBytes(StandardCharsets.US_ASCII));
        c.getOutputStream().flush();
    }

    private static String mime(String p) {
        String s = p.toLowerCase(Locale.ROOT);
        if (s.endsWith(".html")) return "text/html; charset=utf-8";
        if (s.endsWith(".css")) return "text/css";
        if (s.endsWith(".js")) return "application/javascript";
        if (s.endsWith(".json")) return "application/json";
        if (s.endsWith(".svg")) return "image/svg+xml";
        if (s.endsWith(".png")) return "image/png";
        if (s.endsWith(".ico")) return "image/x-icon";
        if (s.endsWith(".woff2")) return "font/woff2";
        return "text/plain";
    }

    /* --------------------------- helpers ---------------------------- */

    /** Reject cross-site WebSocket opens (foreign Origin) and bad tokens before the handshake. */
    private boolean checkWsAuth(String req) {
        String origin = headerValue(req, "origin");
        if (!origin.isEmpty() && !allowedOrigins.contains(origin.trim())) return false; // a foreign site
        if (!token.isEmpty() && !token.equals(queryParam(req, "token"))) return false;  // wrong/missing token
        return true;
    }

    /** Per-response CSP: scripts only from self + the nonce'd token line; ws only to this host; no framing. */
    private String buildCsp(String nonce) {
        StringBuilder ws = new StringBuilder();
        Set<String> hosts = new LinkedHashSet<>(List.of("localhost", "127.0.0.1"));
        if (bindHost != null && !bindHost.isEmpty()) hosts.add(bindHost);
        for (String h : hosts)
            ws.append(" ws://").append(h).append(':').append(port)
              .append(" wss://").append(h).append(':').append(port);
        return "default-src 'self'; "
             + "script-src 'self' 'nonce-" + nonce + "'; "
             + "style-src 'self' 'unsafe-inline'; "
             + "img-src 'self' data:; font-src 'self'; "
             + "connect-src 'self'" + ws + "; "
             + "object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
    }

    private String randNonce() {
        byte[] b = new byte[16]; rng.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Extract a query-string parameter from the request line (URL-decoded). */
    private static String queryParam(String req, String key) {
        int sp = req.indexOf(' '); if (sp < 0) return "";
        int sp2 = req.indexOf(' ', sp + 1); if (sp2 < 0) return "";
        String target = req.substring(sp + 1, sp2);
        int q = target.indexOf('?'); if (q < 0) return "";
        for (String pair : target.substring(q + 1).split("&")) {
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            if (k.equals(key)) {
                String v = eq >= 0 ? pair.substring(eq + 1) : "";
                try { return URLDecoder.decode(v, StandardCharsets.UTF_8); } catch (Exception e) { return v; }
            }
        }
        return "";
    }

    private static boolean ciContains(String hay, String needle) {
        return hay.toLowerCase(Locale.ROOT).contains(needle);
    }
    private static String headerValue(String req, String name) {
        String low = req.toLowerCase(Locale.ROOT);
        int p = low.indexOf(name + ":");
        if (p < 0) return "";
        p += name.length() + 1;
        int e = req.indexOf("\r\n", p);
        if (e < 0) e = req.length();
        return req.substring(p, e).trim();
    }
}
