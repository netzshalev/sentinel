package com.sentinel.events;

import java.time.Instant;

/**
 * Command object for recording an event: the single entry point used both by external services
 * (via the ingestion API) and by Sentinel's own auth module.
 *
 * @param source     which system produced the event (the API client name, or "sentinel-auth")
 * @param sourceIp   IP address the activity came from
 * @param username   affected account, if any (may be null)
 * @param occurredAt when the activity happened, according to the producer
 */
public record NewSecurityEvent(
        EventType type,
        String source,
        String sourceIp,
        String username,
        String message,
        Instant occurredAt) {
}
