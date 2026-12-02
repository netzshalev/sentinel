package com.sentinel.detection.rules;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.detection.DetectionRule;
import com.sentinel.detection.EventHistory;
import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * Generic "too many events of type X from one IP within a time window" rule.
 *
 * <p>One class, configured several ways in {@code DetectionRulesConfig}: brute force (failed
 * logins) and request floods (HTTP requests) are the same logic with different parameters. This
 * composition approach avoids near-duplicate rule classes.
 *
 * <p>The window is measured back from the triggering event's own timestamp, not from "now". That
 * makes the result deterministic and correct for events that arrive late.
 */
public class IpThresholdRule implements DetectionRule {

    private final String id;
    private final EventType eventType;
    private final int threshold;
    private final Duration window;
    private final Severity severity;
    private final String title;

    public IpThresholdRule(String id, EventType eventType, int threshold, Duration window,
                           Severity severity, String title) {
        if (threshold < 1) {
            throw new IllegalArgumentException("threshold must be >= 1");
        }
        this.id = id;
        this.eventType = eventType;
        this.threshold = threshold;
        this.window = window;
        this.severity = severity;
        this.title = title;
    }

    @Override
    public String id() {
        return id;
    }

    @Override
    public Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history) {
        if (event.getType() != eventType) {
            return Optional.empty();
        }
        Instant windowStart = event.getOccurredAt().minus(window);
        long count = history.countFromIpSince(eventType, event.getSourceIp(), windowStart);
        if (count < threshold) {
            return Optional.empty();
        }
        String description = "%d %s events from %s within %s (threshold %d)"
                .formatted(count, eventType, event.getSourceIp(), window, threshold);
        return Optional.of(new AlertCandidate(id, severity, title, description, event.getSourceIp()));
    }
}
