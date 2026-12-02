package com.sentinel.detection;

import java.time.Instant;

import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * Hand-written test double for {@link EventHistory}: each answer is a field the test sets.
 * Simpler to read than a Mockito mock for a three-method interface.
 */
public class StubEventHistory implements EventHistory {

    public long countFromIp;
    public boolean hasOtherEventForUser;
    public boolean hasOtherEventForUserFromIp;

    @Override
    public long countFromIpSince(EventType type, String sourceIp, Instant since) {
        return countFromIp;
    }

    @Override
    public boolean hasOtherEventForUser(EventType type, String username, SecurityEvent current) {
        return hasOtherEventForUser;
    }

    @Override
    public boolean hasOtherEventForUserFromIp(EventType type, String username, String sourceIp,
                                              SecurityEvent current) {
        return hasOtherEventForUserFromIp;
    }
}
