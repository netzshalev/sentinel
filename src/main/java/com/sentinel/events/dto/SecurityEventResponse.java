package com.sentinel.events.dto;

import java.time.Instant;

import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

public record SecurityEventResponse(
        Long id,
        EventType type,
        String source,
        String sourceIp,
        String username,
        String message,
        Instant occurredAt,
        Instant receivedAt) {

    public static SecurityEventResponse from(SecurityEvent event) {
        return new SecurityEventResponse(
                event.getId(),
                event.getType(),
                event.getSource(),
                event.getSourceIp(),
                event.getUsername(),
                event.getMessage(),
                event.getOccurredAt(),
                event.getReceivedAt());
    }
}
