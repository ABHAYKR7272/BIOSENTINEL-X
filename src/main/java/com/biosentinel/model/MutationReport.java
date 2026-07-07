package com.biosentinel.model;

import java.util.ArrayList;
import java.util.List;

/** Result of comparing a new strand against immune memory. */
public final class MutationReport {
    public String type = "novel";   // known | minor | major | strain | novel
    public double similarity = 0;
    public String parentLabel = "";
    public List<String> changed = new ArrayList<>();
}
