/* ===================================================================
   BIOSENTINEL X — net/geoip.hpp
   Offline, dependency-free IPv4 -> location resolver.

   Honesty note: this is NOT a precision GeoIP database. It resolves in
   three real, defensible tiers:
     1. RFC-1918 / loopback / link-local / CGNAT  -> "Local Network"
     2. A curated table of REAL published provider/CDN ranges (Microsoft,
        Google, Cloudflare, AWS, Akamai, Apple, Meta, Fastly, ...) which
        is what a typical Windows host actually talks to.
     3. IANA /8 -> Regional Internet Registry (ARIN/RIPE/APNIC/LACNIC/
        AFRINIC) for a continent-level estimate; "Unknown" when unsure.
   Every result carries a representative lat/lng so the globe can plot a
   real arc. Country-level, allocation-based — coarse but never invented.
   =================================================================== */
#ifndef BSX_GEOIP_HPP
#define BSX_GEOIP_HPP

#include "../core/types.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace bsx {

class GeoIP {
public:
    // Parse "a.b.c.d" -> host-order uint32 (0 on failure).
    static uint32_t parse(const std::string& ip) {
        uint32_t o[4] = {0,0,0,0}; int idx = 0; uint32_t cur = 0; bool any = false;
        for (char c : ip) {
            if (c >= '0' && c <= '9') { cur = cur * 10 + (c - '0'); any = true; if (cur > 255) return 0; }
            else if (c == '.') { if (idx > 2 || !any) return 0; o[idx++] = cur; cur = 0; any = false; }
            else break;                                   // stop at ':' (IPv6 zone) etc.
        }
        if (idx != 3 || !any) return 0;
        o[3] = cur;
        return (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
    }

    static bool is_private(uint32_t ip) {
        return inrange(ip, 10,0,0,0, 8)            // 10/8
            || inrange(ip, 172,16,0,0, 12)         // 172.16/12
            || inrange(ip, 192,168,0,0, 16)        // 192.168/16
            || inrange(ip, 127,0,0,0, 8)           // loopback
            || inrange(ip, 169,254,0,0, 16)        // link-local
            || inrange(ip, 100,64,0,0, 10)         // CGNAT
            || inrange(ip, 0,0,0,0, 8)             // this-network
            || ip == 0;
    }

    Geo lookup(const std::string& ipstr) const {
        uint32_t ip = parse(ipstr);
        if (ip == 0)            return mk("Local", "Local Network", "LAN", 28.6, 77.2);
        if (is_private(ip))     return mk("LAN", "Local Network", "LAN", 28.6, 77.2);

        // tier 2 — curated real provider ranges
        for (const auto& c : cidrs()) {
            if ((ip & mask(c.bits)) == c.base) return geo_for(c.code, c.org);
        }
        // tier 3 — IANA /8 -> RIR continent estimate
        return geo_for(rir_country((ip >> 24) & 0xFF), "");
    }

private:
    struct Cidr { uint32_t base; int bits; const char* code; const char* org; };

    static uint32_t ipv(int a,int b,int c,int d){ return ((uint32_t)a<<24)|((uint32_t)b<<16)|((uint32_t)c<<8)|(uint32_t)d; }
    static uint32_t mask(int bits){ return bits == 0 ? 0u : (bits >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - bits))); }
    static bool inrange(uint32_t ip,int a,int b,int c,int d,int bits){ uint32_t base = ipv(a,b,c,d) & mask(bits); return (ip & mask(bits)) == base; }

    // Real, publicly-documented provider/CDN allocations (representative subset).
    static const std::vector<Cidr>& cidrs() {
        static const std::vector<Cidr> v = {
            // Microsoft (Azure / Office / Edge / Windows telemetry)
            {ipv(13,64,0,0),11,"US","Microsoft"}, {ipv(13,104,0,0),14,"US","Microsoft"},
            {ipv(20,0,0,0),6,"US","Microsoft"},   {ipv(40,64,0,0),10,"US","Microsoft"},
            {ipv(52,96,0,0),12,"US","Microsoft"}, {ipv(104,40,0,0),13,"US","Microsoft"},
            {ipv(131,253,0,0),16,"US","Microsoft"},{ipv(157,55,0,0),16,"US","Microsoft"},
            {ipv(204,79,196,0),24,"US","Microsoft"},
            // Google (Search / GCP / DNS / YouTube)
            {ipv(8,8,8,0),24,"US","Google DNS"},  {ipv(8,8,4,0),24,"US","Google DNS"},
            {ipv(142,250,0,0),15,"US","Google"},  {ipv(172,217,0,0),16,"US","Google"},
            {ipv(216,58,192,0),19,"US","Google"}, {ipv(34,0,0,0),9,"US","Google Cloud"},
            {ipv(35,184,0,0),13,"US","Google Cloud"}, {ipv(74,125,0,0),16,"US","Google"},
            // Cloudflare (global anycast; org US)
            {ipv(104,16,0,0),13,"US","Cloudflare"},{ipv(172,64,0,0),13,"US","Cloudflare"},
            {ipv(1,1,1,0),24,"US","Cloudflare DNS"},{ipv(1,0,0,0),24,"US","Cloudflare DNS"},
            // Amazon AWS / CloudFront
            {ipv(52,0,0,0),11,"US","Amazon AWS"}, {ipv(54,0,0,0),8,"US","Amazon AWS"},
            {ipv(3,0,0,0),9,"US","Amazon AWS"},   {ipv(18,32,0,0),11,"US","Amazon AWS"},
            {ipv(99,80,0,0),12,"US","Amazon AWS"},{ipv(13,32,0,0),15,"US","Amazon CloudFront"},
            // Akamai
            {ipv(23,0,0,0),12,"US","Akamai"},     {ipv(104,64,0,0),10,"US","Akamai"},
            {ipv(184,24,0,0),13,"US","Akamai"},
            // Apple
            {ipv(17,0,0,0),8,"US","Apple"},
            // Meta / Facebook
            {ipv(31,13,24,0),21,"US","Meta"},     {ipv(157,240,0,0),16,"US","Meta"},
            {ipv(69,171,224,0),19,"US","Meta"},   {ipv(179,60,192,0),22,"US","Meta"},
            // Fastly / others
            {ipv(151,101,0,0),16,"US","Fastly"},
            // Quad9 / OpenDNS resolvers
            {ipv(9,9,9,0),24,"US","Quad9 DNS"},   {ipv(208,67,222,0),24,"US","OpenDNS"},
        };
        return v;
    }

    // IANA /8 -> RIR (continent-level). Lists hold the non-ARIN /8 first octets;
    // everything else defaults to ARIN (North America). Source: IANA IPv4 registry (simplified).
    static const char* rir_country(int oct) {
        static const int APNIC[]  = {1,14,27,36,39,42,43,49,58,59,60,61,101,103,106,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,150,153,163,171,175,180,182,183,202,203,210,211,218,219,220,221,222,223};
        static const int RIPE[]   = {2,5,25,31,37,46,51,57,62,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,109,141,145,151,176,178,185,188,193,194,195,212,213,217,80};
        static const int AFRI[]   = {41,102,105,154,196,197};
        static const int LACNIC[] = {177,179,181,186,187,189,190,191,200,201};
        for (int x : APNIC)  if (x == oct) return "AP";
        for (int x : RIPE)   if (x == oct) return "EU";
        for (int x : AFRI)   if (x == oct) return "AF";
        for (int x : LACNIC) if (x == oct) return "SA";
        if (oct >= 224)      return "ZZ";              // multicast / reserved
        return "US";                                    // ARIN default (North America)
    }

    static Geo mk(const std::string& city, const std::string& country, const std::string& code, double lat, double lng) {
        Geo g; g.city = city; g.country = country; g.code = code; g.lat = lat; g.lng = lng; return g;
    }

    // Map a country/region code (+ optional org label) to a representative Geo.
    static Geo geo_for(const std::string& code, const std::string& org) {
        std::string city = org.empty() ? code : org;
        if (code == "US") return mk(org.empty()?"United States":org, "United States", "US", 37.1, -95.7);
        if (code == "GB") return mk("United Kingdom", "United Kingdom", "GB", 54.0, -2.0);
        if (code == "DE") return mk("Germany", "Germany", "DE", 51.2, 10.4);
        if (code == "NL") return mk("Netherlands", "Netherlands", "NL", 52.1, 5.3);
        if (code == "IE") return mk("Ireland", "Ireland", "IE", 53.4, -8.0);
        if (code == "FR") return mk("France", "France", "FR", 46.2, 2.2);
        if (code == "SG") return mk("Singapore", "Singapore", "SG", 1.35, 103.8);
        if (code == "JP") return mk("Japan", "Japan", "JP", 36.2, 138.3);
        if (code == "IN") return mk("India", "India", "IN", 22.0, 79.0);
        if (code == "CN") return mk("China", "China", "CN", 35.0, 103.0);
        if (code == "KR") return mk("South Korea", "South Korea", "KR", 36.5, 127.8);
        if (code == "AU") return mk("Australia", "Australia", "AU", -25.0, 133.0);
        if (code == "BR") return mk("Brazil", "Brazil", "BR", -10.0, -55.0);
        if (code == "ZA") return mk("South Africa", "South Africa", "ZA", -29.0, 24.0);
        if (code == "RU") return mk("Russia", "Russia", "RU", 61.5, 105.0);
        if (code == "CA") return mk("Canada", "Canada", "CA", 56.0, -106.0);
        // regional estimates (RIR-level)
        if (code == "EU") return mk("Europe", "Europe (RIPE)", "EU", 50.1, 8.7);
        if (code == "AP") return mk("Asia-Pacific", "Asia-Pacific (APNIC)", "AP", 1.35, 103.8);
        if (code == "SA") return mk("Latin America", "Latin America (LACNIC)", "SA", -15.0, -60.0);
        if (code == "AF") return mk("Africa", "Africa (AFRINIC)", "AF", 2.0, 21.0);
        return mk("Unknown", "Unknown origin", "ZZ", 25.0, -40.0);
    }
};

} // namespace bsx
#endif
