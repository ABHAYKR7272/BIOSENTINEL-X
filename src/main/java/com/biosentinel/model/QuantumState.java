package com.biosentinel.model;

import com.biosentinel.core.Json;

/** One basis state in the packet's SAFE / MALICIOUS / MUTATION superposition. */
public record QuantumState(String name, double p, String color) {
    public String json() {
        return Json.obj().str("name", name).num("p", p).str("color", color).done();
    }
}
