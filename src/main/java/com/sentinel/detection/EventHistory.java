package com.sentinel.detection;

import java.time.Instant;

import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * The questions rules may ask about past events.
 *
 * <p>Rules depend on this narrow interface instead of the JPA repository, so each rule can be
 * unit tested with a tiny in-memory fake and no database. It also documents exactly which queries
 * detection needs, which is useful when tuning indexes.
 */
public interface EventHistory {

    /** Events of {@code type} from {@code sourceIp} that occurred at or after {@code since}. */
    long countFromIpSince(EventType type, String sourceIp, Instant since);

    /** Whether {@code username} has any other event of {@code type} besides {@code current}. */
    boolean hasOtherEventForUser(EventType type, String username, SecurityEvent current);

    /** Whether {@code username} has any other event of {@code type} from {@code sourceIp} besides {@code current}. */
    boolean hasOtherEventForUserFromIp(EventType type, String username, String sourceIp, SecurityEvent current);
}
