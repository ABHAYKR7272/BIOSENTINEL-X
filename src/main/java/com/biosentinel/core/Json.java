package com.biosentinel.core;

import java.util.Locale;

/**
 * Minimal, serialize-only JSON builder — just enough to emit the exact
 * {@code {type,data}} event envelopes the dashboard consumes. No parser needed.
 * Mirrors the original C++ {@code core/json.hpp}.
 */
public final class Json {
    private Json() {}

    /** Escape and quote a string as a JSON string literal. */
    public static String esc(String s) {
        if (s == null) s = "";
        StringBuilder o = new StringBuilder(s.length() + 2);
        o.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"'  -> o.append("\\\"");
                case '\\' -> o.append("\\\\");
                case '\n' -> o.append("\\n");
                case '\r' -> o.append("\\r");
                case '\t' -> o.append("\\t");
                default   -> {
                    if (c < 0x20) o.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else o.append(c);
                }
            }
        }
        o.append('"');
        return o.toString();
    }

    /** Render a number compactly: integers without a decimal point, else 4 dp. */
    public static String num(double d) {
        if (d == Math.rint(d) && !Double.isInfinite(d) && Math.abs(d) < 1e15)
            return Long.toString((long) d);
        return String.format(Locale.ROOT, "%.4f", d);
    }

    public static Obj obj() { return new Obj(); }
    public static Arr arr() { return new Arr(); }

    /** Fluent object builder: {@code Json.obj().str("a","x").num("b",3).done()}. */
    public static final class Obj {
        private final StringBuilder s = new StringBuilder("{");
        private boolean first = true;
        private void key(String k) { if (!first) s.append(','); first = false; s.append(esc(k)).append(':'); }
        public Obj str(String k, String v)  { key(k); s.append(esc(v == null ? "" : v)); return this; }
        public Obj num(String k, double v)  { key(k); s.append(Json.num(v)); return this; }
        public Obj bool(String k, boolean v){ key(k); s.append(v ? "true" : "false"); return this; }
        public Obj raw(String k, String rawJson) { key(k); s.append(rawJson); return this; }
        public String done() { return s.append('}').toString(); }
    }

    /** Fluent array builder of pre-rendered JSON values. */
    public static final class Arr {
        private final StringBuilder s = new StringBuilder("[");
        private boolean first = true;
        public Arr push(String rawJson) { if (!first) s.append(','); first = false; s.append(rawJson); return this; }
        public String done() { return s.append(']').toString(); }
    }
}
