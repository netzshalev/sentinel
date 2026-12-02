package com.sentinel.events;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.sentinel.common.error.InvalidRequestException;
import com.sentinel.detection.DetectionEngine;

/**
 * Stores security events and immediately runs detection on each one.
 *
 * <p>v1 runs detection synchronously in the same transaction: simple, and an alert is visible
 * the moment the triggering event is. At higher volume the next step is to publish stored events
 * to a queue (e.g. Kafka) and run the {@link DetectionEngine} in a consumer, so ingestion never
 * waits on rule evaluation.
 */
@Service
public class EventIngestionService {

    /** Producers' clocks are never perfectly in sync, so allow a little future skew. */
    private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(1);

    private final SecurityEventRepository repository;
    private final DetectionEngine detectionEngine;
    private final Clock clock;

    public EventIngestionService(SecurityEventRepository repository, DetectionEngine detectionEngine, Clock clock) {
        this.repository = repository;
        this.detectionEngine = detectionEngine;
        this.clock = clock;
    }

    @Transactional
    public SecurityEvent record(NewSecurityEvent newEvent) {
        Instant now = clock.instant();
        if (newEvent.occurredAt().isAfter(now.plus(MAX_CLOCK_SKEW))) {
            // A future timestamp would sit inside every detection window until that time arrives.
            throw new InvalidRequestException("occurredAt must not be in the future");
        }
        SecurityEvent saved = repository.save(new SecurityEvent(newEvent, now));
        detectionEngine.evaluate(saved);
        return saved;
    }
}
