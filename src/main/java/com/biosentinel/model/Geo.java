package com.biosentinel.model;

import com.biosentinel.core.Json;

/** A coarse, allocation-based geo location for an IP (country-level). */
public record Geo(String city, String country, String code, double lat, double lng) {
    public static Geo of(String city, String country, String code, double lat, double lng) {
        return new Geo(city, country, code, lat, lng);
    }
    /** Serialize to the exact shape the dashboard's globe/feed expect. */
    public String json() {
        return Json.obj()
            .str("city", city).str("country", country).str("code", code)
            .num("lat", lat).num("lng", lng).done();
    }
}
