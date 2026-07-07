package com.biosentinel.model;

import java.util.List;

/** A detection category: its label, palette colour, DNA segment template and danger band. */
public record Profile(String key, String label, String color, List<String> dna, int dmin, int dmax) {}
