package com.biosentinel.model;

/** A forecast of a future attack family, derived from real observed history. */
public record Prediction(String type, String label, String color, double probability, String eta, String reason) {}
