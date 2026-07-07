package com.biosentinel.model;

import com.biosentinel.core.Json;

/** A permanent immune-memory record for one observed DNA strand. */
public final class MemRecord {
    public String dna = "", type = "", label = "", sourceIp = "";
    public int danger = 0, count = 0;
    public long firstSeen = 0, lastSeen = 0;
    public boolean blocked = false;

    public String json() {
        return Json.obj()
            .str("dna", dna).str("type", type).str("label", label).str("sourceIp", sourceIp)
            .num("danger", danger).num("count", count)
            .num("firstSeen", firstSeen).num("lastSeen", lastSeen)
            .bool("blocked", blocked).done();
    }
}
