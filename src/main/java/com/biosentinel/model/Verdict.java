package com.biosentinel.model;

import java.util.ArrayList;
import java.util.List;

/** The classifier's explainable assessment of a single flow. */
public final class Verdict {
    public String profile = "normal";
    public int danger = 0;
    public double malicious = 0.0;
    public String reason = "";
    public String service = "";        // human service name for the remote port
    public String direction = "";      // out | in | listen | local
    public List<String> segments = new ArrayList<>();
    public List<String> signals = new ArrayList<>();  // every rule that fired (for "apt" correlation)
}
