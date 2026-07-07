/* ===================================================================
   BIOSENTINEL X — core/sha1.hpp
   SHA-1 from scratch (RFC 3174) + Base64. Needed only for the RFC 6455
   WebSocket opening handshake (Sec-WebSocket-Accept).
   =================================================================== */
#ifndef BSX_SHA1_HPP
#define BSX_SHA1_HPP

#include <string>
#include <cstdint>
#include <cstring>

namespace bsx {

class SHA1 {
public:
    // returns 20 raw bytes
    static std::string hash(const std::string& msg) {
        uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
        std::string data = msg;
        uint64_t ml = (uint64_t)data.size() * 8;
        data += (char)0x80;
        while (data.size() % 64 != 56) data += (char)0x00;
        for (int i = 7; i >= 0; --i) data += (char)((ml >> (i * 8)) & 0xFF);

        for (size_t off = 0; off < data.size(); off += 64) {
            uint32_t w[80];
            for (int i = 0; i < 16; ++i)
                w[i] = ((uint32_t)(unsigned char)data[off + i * 4] << 24) |
                       ((uint32_t)(unsigned char)data[off + i * 4 + 1] << 16) |
                       ((uint32_t)(unsigned char)data[off + i * 4 + 2] << 8) |
                       ((uint32_t)(unsigned char)data[off + i * 4 + 3]);
            for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
            for (int i = 0; i < 80; ++i) {
                uint32_t f, k;
                if (i < 20)      { f = (b & c) | ((~b) & d);          k = 0x5A827999u; }
                else if (i < 40) { f = b ^ c ^ d;                     k = 0x6ED9EBA1u; }
                else if (i < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8F1BBCDCu; }
                else             { f = b ^ c ^ d;                     k = 0xCA62C1D6u; }
                uint32_t t = rol(a, 5) + f + e + k + w[i];
                e = d; d = c; c = rol(b, 30); b = a; a = t;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
        }
        std::string out(20, '\0');
        for (int i = 0; i < 5; ++i) {
            out[i * 4]     = (char)((h[i] >> 24) & 0xFF);
            out[i * 4 + 1] = (char)((h[i] >> 16) & 0xFF);
            out[i * 4 + 2] = (char)((h[i] >> 8) & 0xFF);
            out[i * 4 + 3] = (char)(h[i] & 0xFF);
        }
        return out;
    }
private:
    static uint32_t rol(uint32_t v, int b) { return (v << b) | (v >> (32 - b)); }
};

class Base64 {
public:
    static std::string encode(const std::string& in) {
        static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out; int val = 0, bits = -6;
        for (unsigned char c : in) {
            val = (val << 8) + c; bits += 8;
            while (bits >= 0) { out += T[(val >> bits) & 0x3F]; bits -= 6; }
        }
        if (bits > -6) out += T[((val << 8) >> (bits + 8)) & 0x3F];
        while (out.size() % 4) out += '=';
        return out;
    }
};

} // namespace bsx
#endif
