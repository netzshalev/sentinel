package com.sentinel.detection;

import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.sentinel.alerts.AlertService;
import com.sentinel.events.SecurityEvent;

/**
 * Runs every registered {@link DetectionRule} against each new event and raises alerts.
 *
 * <p>The engine knows nothing about specific rules. Spring injects all {@code DetectionRule}
 * beans as a list (composition over inheritance), so adding a rule means adding a bean.
 */
@Component
public class DetectionEngine {

    private static final Logger log = LoggerFactory.getLogger(DetectionEngine.class);

    private final List<DetectionRule> rules;
    private final EventHistory history;
    private final AlertService alertService;

    public DetectionEngine(List<DetectionRule> rules, EventHistory history, AlertService alertService) {
        this.rules = List.copyOf(rules);
        this.history = history;
        this.alertService = alertService;
        log.info("Detection engine started with {} rules: {}",
                rules.size(), rules.stream().map(DetectionRule::id).toList());
    }

    public void evaluate(SecurityEvent event) {
        for (DetectionRule rule : rules) {
            evaluateSafely(rule, event).ifPresent(alertService::raise);
        }
    }

    /**
     * A bug in one rule must not stop the other rules or fail ingestion of the event itself, so
     * rule exceptions are logged and skipped.
     */
    private Optional<AlertCandidate> evaluateSafely(DetectionRule rule, SecurityEvent event) {
        try {
            return rule.evaluate(event, history);
        } catch (RuntimeException ex) {
            log.error("Detection rule '{}' failed on event {}", rule.id(), event.getId(), ex);
            return Optional.empty();
        }
    }
}
