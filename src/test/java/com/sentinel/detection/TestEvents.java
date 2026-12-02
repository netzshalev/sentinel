package com.sentinel.detection;

import java.time.Instant;

import com.sentinel.events.EventType;
import com.sentinel.events.NewSecurityEvent;
import com.sentinel.events.SecurityEvent;

/** Factory for in-memory (unsaved) events in unit tests. */
public final class TestEvents {

    public static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");

    private TestEvents() {
    }

    public static SecurityEvent event(EventType type, String ip, String username) {
        return new SecurityEvent(new NewSecurityEvent(type, "test", ip, username, "test event", NOW), NOW);
    }
}
