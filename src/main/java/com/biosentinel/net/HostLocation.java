package com.biosentinel.net;

import com.biosentinel.core.Shell;
import com.biosentinel.model.Geo;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

/**
 * Resolves this host's REAL location from its public IP (the actual position the
 * outside world sees this machine at), so the globe can be anchored to where the
 * host truly is instead of a hard-coded point. Uses a free, no-key endpoint over
 * the JDK HTTP client, with a {@code curl} fallback for proxied environments.
 * Approximate (ISP/city level) but real — never invented.
 */
public final class HostLocation {
    public record Loc(Geo geo, String ip, String isp, String region) {}

    private static final String URL =
        "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,query";

    public static Loc resolve() {
        String json = fetchHttp(URL);
        if (json == null || !json.contains("\"status\":\"success\"")) json = fetchCurl(URL);
        if (json == null || !json.contains("\"status\":\"success\"")) return null;

        double lat = num(json, "lat"), lon = num(json, "lon");
        if (lat == 0 && lon == 0) return null;
        String city = str(json, "city");
        String country = str(json, "country");
        String code = str(json, "countryCode");
        String region = str(json, "regionName");
        String isp = str(json, "isp"); if (isp.isEmpty()) isp = str(json, "org");
        String ip = str(json, "query");
        if (code.isEmpty()) code = "ZZ";
        if (city.isEmpty()) city = region.isEmpty() ? (country.isEmpty() ? "Host" : country) : region;
        return new Loc(new Geo(city, country, code, lat, lon), ip, isp, region);
    }

    private static String fetchHttp(String url) {
        try {
            HttpClient c = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(7)).build();
            HttpRequest r = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(8)).header("User-Agent", "BIOSENTINEL-X").GET().build();
            HttpResponse<String> resp = c.send(r, HttpResponse.BodyHandlers.ofString());
            return resp.statusCode() == 200 ? resp.body() : null;
        } catch (Exception e) { return null; }
    }
    private static String fetchCurl(String url) {
        List<String> out = Shell.run(12000, "curl", "-s", "--max-time", "10", url);
        return out.isEmpty() ? null : String.join("", out);
    }

    private static String str(String j, String key) {
        String pat = "\"" + key + "\":\"";
        int p = j.indexOf(pat); if (p < 0) return "";
        p += pat.length(); int e = j.indexOf('"', p);
        return e < 0 ? "" : j.substring(p, e);
    }
    private static double num(String j, String key) {
        String pat = "\"" + key + "\":";
        int p = j.indexOf(pat); if (p < 0) return 0;
        p += pat.length(); int e = p;
        while (e < j.length() && "-0123456789.".indexOf(j.charAt(e)) >= 0) e++;
        try { return Double.parseDouble(j.substring(p, e)); } catch (Exception ex) { return 0; }
    }
}
