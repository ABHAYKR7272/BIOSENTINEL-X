package com.biosentinel.model;

import java.util.ArrayList;
import java.util.List;

/** A flow encoded into a DNA strand plus its quantum superposition + collapse. */
public final class PacketDNA {
    public String dnaId = "", sequence = "", profile = "", label = "", color = "", sourceIp = "";
    public List<String> segments = new ArrayList<>();
    public double maliciousProbability = 0;
    public int dangerLevel = 0;
    public long timestamp = 0;
    public Geo geo;
    public List<QuantumState> states = new ArrayList<>();
    public QuantumState collapsed, verdict;
}
