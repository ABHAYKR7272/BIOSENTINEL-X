/* ===================================================================
   BIOSENTINEL X — server/ws_server.hpp
   A from-scratch HTTP + WebSocket server (RFC 6455) on raw sockets.
   No Boost, no crow, no libraries. One port (8765) serves the dashboard
   files over HTTP and upgrades /ws connections to WebSocket, then
   broadcasts the live {type,data} event stream the dashboard consumes.

   Windows: Winsock2 (link ws2_32).  Linux/macOS: BSD sockets.
   =================================================================== */
#ifndef BSX_WS_SERVER_HPP
#define BSX_WS_SERVER_HPP

#include "../core/sha1.hpp"
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <functional>
#include <fstream>
#include <sstream>
#include <cstring>
#include <cctype>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef SOCKET socket_t;
  #define BSX_INVALID INVALID_SOCKET
  #define BSX_CLOSE closesocket
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <unistd.h>
  #include <arpa/inet.h>
  typedef int socket_t;
  #define BSX_INVALID (-1)
  #define BSX_CLOSE ::close
#endif

namespace bsx {

class WebSocketServer {
public:
    WebSocketServer(int port, std::string web_root)
        : port_(port), web_root_(std::move(web_root)), listen_(BSX_INVALID), running_(false) {}
    ~WebSocketServer() { stop(); }

    void set_command_handler(std::function<void(const std::string&)> fn) { on_cmd_ = std::move(fn); }
    // called (on the client's thread) right after a dashboard finishes the
    // WebSocket handshake — lets the backend replay current state to it
    void set_connect_handler(std::function<void()> fn) { on_conn_ = std::move(fn); }

    bool start() {
#ifdef _WIN32
        WSADATA w; if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return false;
#endif
        listen_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_ == BSX_INVALID) return false;
        int yes = 1; setsockopt(listen_, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof yes);
        sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons((unsigned short)port_);
        if (::bind(listen_, (sockaddr*)&addr, sizeof addr) != 0) return false;
        if (::listen(listen_, 16) != 0) return false;
        running_ = true;
        accept_thread_ = std::thread([this] { accept_loop(); });
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (listen_ != BSX_INVALID) { BSX_CLOSE(listen_); listen_ = BSX_INVALID; }
        if (accept_thread_.joinable()) accept_thread_.join();
        std::lock_guard<std::mutex> lk(mtx_);
        for (socket_t c : clients_) BSX_CLOSE(c);
        clients_.clear();
#ifdef _WIN32
        WSACleanup();
#endif
    }

    // broadcast a UTF-8 text message to all connected dashboards
    void broadcast(const std::string& msg) {
        std::string frame = encode_frame(msg);
        std::lock_guard<std::mutex> lk(mtx_);
        for (size_t i = 0; i < clients_.size();) {
            if (::send(clients_[i], frame.data(), (int)frame.size(), 0) <= 0) {
                BSX_CLOSE(clients_[i]); clients_.erase(clients_.begin() + i);
            } else ++i;
        }
    }
    size_t client_count() { std::lock_guard<std::mutex> lk(mtx_); return clients_.size(); }

private:
    int port_; std::string web_root_; socket_t listen_;
    std::atomic<bool> running_; std::thread accept_thread_;
    std::vector<socket_t> clients_; std::mutex mtx_;
    std::function<void(const std::string&)> on_cmd_;
    std::function<void()> on_conn_;

    void accept_loop() {
        while (running_) {
            sockaddr_in cli{};
#ifdef _WIN32
            int len = sizeof cli;
#else
            socklen_t len = sizeof cli;
#endif
            socket_t c = ::accept(listen_, (sockaddr*)&cli, &len);
            if (c == BSX_INVALID) { if (!running_) break; continue; }
            std::thread([this, c] { handle_client(c); }).detach();
        }
    }

    static std::string recv_request(socket_t c) {
        std::string req; char buf[4096];
        while (req.find("\r\n\r\n") == std::string::npos) {
            int n = ::recv(c, buf, sizeof buf, 0);
            if (n <= 0) break; req.append(buf, n);
            if (req.size() > 1 << 20) break;
        }
        return req;
    }

    void handle_client(socket_t c) {
        std::string req = recv_request(c);
        if (req.empty()) { BSX_CLOSE(c); return; }
        if (ci_contains(req, "upgrade: websocket")) {
            if (!ws_handshake(c, req)) { BSX_CLOSE(c); return; }
            { std::lock_guard<std::mutex> lk(mtx_); clients_.push_back(c); }
            if (on_conn_) on_conn_();                       // request a state replay for this new dashboard
            ws_reader(c);                                   // blocks until close
        } else {
            serve_http(c, req); BSX_CLOSE(c);
        }
    }

    /* --------------------------- WebSocket -------------------------- */
    bool ws_handshake(socket_t c, const std::string& req) {
        std::string key = header_value(req, "sec-websocket-key");
        if (key.empty()) return false;
        std::string accept = Base64::encode(SHA1::hash(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
        std::string resp =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        return ::send(c, resp.data(), (int)resp.size(), 0) > 0;
    }

    void ws_reader(socket_t c) {
        std::vector<unsigned char> buf;
        for (;;) {
            unsigned char hdr[2];
            if (!recv_all(c, hdr, 2)) break;
            bool masked = hdr[1] & 0x80; int opcode = hdr[0] & 0x0F;
            unsigned long long len = hdr[1] & 0x7F;
            if (len == 126) { unsigned char e[2]; if (!recv_all(c, e, 2)) break; len = (e[0] << 8) | e[1]; }
            else if (len == 127) { unsigned char e[8]; if (!recv_all(c, e, 8)) break; len = 0; for (int i = 0; i < 8; ++i) len = (len << 8) | e[i]; }
            unsigned char mask[4] = {0, 0, 0, 0};
            if (masked && !recv_all(c, mask, 4)) break;
            std::string payload; payload.resize((size_t)len);
            if (len && !recv_all(c, (unsigned char*)&payload[0], (size_t)len)) break;
            if (masked) for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i & 3];
            if (opcode == 0x8) break;                       // close
            if (opcode == 0x1 && on_cmd_) on_cmd_(payload); // text → user command
        }
        { std::lock_guard<std::mutex> lk(mtx_);
          for (size_t i = 0; i < clients_.size(); ++i) if (clients_[i] == c) { clients_.erase(clients_.begin() + i); break; } }
        BSX_CLOSE(c);
    }

    static bool recv_all(socket_t c, unsigned char* p, size_t n) {
        size_t got = 0; while (got < n) { int r = ::recv(c, (char*)p + got, (int)(n - got), 0); if (r <= 0) return false; got += r; }
        return true;
    }
    static std::string encode_frame(const std::string& msg) {
        std::string f; f += (char)0x81;                     // FIN + text
        size_t n = msg.size();
        if (n < 126) f += (char)n;
        else if (n < 65536) { f += (char)126; f += (char)((n >> 8) & 0xFF); f += (char)(n & 0xFF); }
        else { f += (char)127; for (int i = 7; i >= 0; --i) f += (char)((n >> (i * 8)) & 0xFF); }
        f += msg; return f;
    }

    /* ----------------------------- HTTP ----------------------------- */
    void serve_http(socket_t c, const std::string& req) {
        std::string path = "/";
        size_t sp = req.find(' ');
        if (sp != std::string::npos) { size_t sp2 = req.find(' ', sp + 1); if (sp2 != std::string::npos) path = req.substr(sp + 1, sp2 - sp - 1); }
        size_t q = path.find('?'); if (q != std::string::npos) path = path.substr(0, q);
        if (path == "/") path = "/index.html";
        if (path.find("..") != std::string::npos) { send_status(c, "403 Forbidden"); return; }

        std::ifstream f(web_root_ + path, std::ios::binary);
        if (!f) { send_status(c, "404 Not Found"); return; }
        std::stringstream ss; ss << f.rdbuf(); std::string body = ss.str();
        std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: " + mime(path) +
            "\r\nContent-Length: " + std::to_string(body.size()) +
            "\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n" + body;
        ::send(c, resp.data(), (int)resp.size(), 0);
    }
    static void send_status(socket_t c, const std::string& status) {
        std::string resp = "HTTP/1.1 " + status + "\r\nContent-Length: " + std::to_string(status.size()) +
            "\r\nConnection: close\r\n\r\n" + status;
        ::send(c, resp.data(), (int)resp.size(), 0);
    }
    static std::string mime(const std::string& p) {
        auto ends = [&](const char* e) { size_t l = std::strlen(e); return p.size() >= l && p.compare(p.size() - l, l, e) == 0; };
        if (ends(".html")) return "text/html; charset=utf-8";
        if (ends(".css")) return "text/css";
        if (ends(".js")) return "application/javascript";
        if (ends(".json")) return "application/json";
        if (ends(".svg")) return "image/svg+xml";
        return "text/plain";
    }

    /* --------------------------- helpers ---------------------------- */
    static bool ci_contains(const std::string& hay, const std::string& needle) {
        std::string h = hay; for (char& c : h) c = (char)tolower((unsigned char)c);
        return h.find(needle) != std::string::npos;
    }
    static std::string header_value(const std::string& req, const std::string& name) {
        std::string low = req; for (char& c : low) c = (char)tolower((unsigned char)c);
        size_t p = low.find(name + ":"); if (p == std::string::npos) return "";
        p += name.size() + 1; size_t e = req.find("\r\n", p);
        std::string v = req.substr(p, e - p);
        size_t a = v.find_first_not_of(" \t"); size_t b = v.find_last_not_of(" \t\r\n");
        return (a == std::string::npos) ? "" : v.substr(a, b - a + 1);
    }
};

} // namespace bsx
#endif
