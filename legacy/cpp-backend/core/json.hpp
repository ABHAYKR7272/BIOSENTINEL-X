/* ===================================================================
   BIOSENTINEL X — core/json.hpp
   Minimal JSON *builder* (serialize-only) — enough to emit the exact
   {type,data} event envelopes the dashboard consumes. No parser needed.
   =================================================================== */
#ifndef BSX_JSON_HPP
#define BSX_JSON_HPP

#include <string>
#include <cstdio>

namespace bsx {
namespace json {

inline std::string esc(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if ((unsigned char)c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += c;
        }
    }
    o += "\""; return o;
}

inline std::string num(double d) {
    if (d == (long long)d && d < 1e15 && d > -1e15) return std::to_string((long long)d);
    char b[32]; std::snprintf(b, sizeof b, "%.4f", d); return b;
}

// fluent object builder: J().str("a","x").num("b",3).done()
class J {
public:
    J() : s_("{"), first_(true) {}
    J& str(const std::string& k, const std::string& v) { key(k); s_ += esc(v); return *this; }
    J& num(const std::string& k, double v) { key(k); s_ += json::num(v); return *this; }
    J& boolean(const std::string& k, bool v) { key(k); s_ += v ? "true" : "false"; return *this; }
    J& raw(const std::string& k, const std::string& rawjson) { key(k); s_ += rawjson; return *this; }
    std::string done() { return s_ + "}"; }
private:
    std::string s_; bool first_;
    void key(const std::string& k) { if (!first_) s_ += ","; first_ = false; s_ += esc(k) + ":"; }
};

// array builder
class A {
public:
    A() : s_("["), first_(true) {}
    A& push(const std::string& rawjson) { if (!first_) s_ += ","; first_ = false; s_ += rawjson; return *this; }
    std::string done() { return s_ + "]"; }
private:
    std::string s_; bool first_;
};

} // namespace json
} // namespace bsx
#endif
