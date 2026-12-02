package com.sentinel.detection;

import java.util.Optional;

import com.sentinel.events.SecurityEvent;

/**
 * A single detection rule. This is the main extension point of Sentinel.
 *
 * <p>Each rule looks at one newly stored event (plus whatever history it needs) and decides
 * whether it warrants an alert. To add a detection, implement this interface and register the
 * class as a Spring bean. The {@link DetectionEngine} picks it up automatically, and no existing
 * code changes (Open/Closed Principle).
 *
 * <p>Rules should be cheap and side-effect free. Turning a candidate into a stored alert
 * (including de-duplication) is the engine's job, not the rule's.
 */
public interface DetectionRule {

    /** Stable identifier, stored on alerts and used for de-duplication (e.g. "brute-force"). */
    String id();

    /**
     * @param event   the event that was just stored (already counted in {@code history})
     * @param history read access to past events
     * @return an alert candidate if the rule fires, otherwise empty
     */
    Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history);
}
