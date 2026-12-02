package com.sentinel.detection;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Tunable thresholds for the windowed rules ({@code sentinel.detection.*}). */
@ConfigurationProperties("sentinel.detection")
public record DetectionProperties(WindowThreshold bruteForce, WindowThreshold requestFlood) {

    /** Fire when at least {@code threshold} matching events occur within {@code window}. */
    public record WindowThreshold(int threshold, Duration window) {
    }
}
