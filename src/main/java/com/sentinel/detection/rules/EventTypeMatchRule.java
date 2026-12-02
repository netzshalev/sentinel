package com.sentinel.detection.rules;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.detection.DetectionRule;
import com.sentinel.detection.EventHistory;
import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * Raises an alert for every event of one type. For events that are alert-worthy by themselves,
 * such as an account lockout or refresh-token reuse.
 *
 * <p>{@code dedupKeyExtractor} decides how repeats are grouped (e.g. by username).
 */
public class EventTypeMatchRule implements DetectionRule {

    private final String id;
    private final EventType eventType;
    private final Severity severity;
    private final String title;
    private final Function<SecurityEvent, String> dedupKeyExtractor;

    public EventTypeMatchRule(String id, EventType eventType, Severity severity, String title,
                              Function<SecurityEvent, String> dedupKeyExtractor) {
        this.id = id;
        this.eventType = eventType;
        this.severity = severity;
        this.title = title;
        this.dedupKeyExtractor = dedupKeyExtractor;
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
        String description = "%s for user '%s' from %s: %s".formatted(
                eventType, Objects.toString(event.getUsername(), "-"), event.getSourceIp(),
                Objects.toString(event.getMessage(), ""));
        String dedupKey = Objects.toString(dedupKeyExtractor.apply(event), event.getSourceIp());
        return Optional.of(new AlertCandidate(id, severity, title, description, dedupKey));
    }
}
