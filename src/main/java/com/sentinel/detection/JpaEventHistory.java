package com.sentinel.detection;

import java.time.Instant;

import org.springframework.stereotype.Component;

import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;
import com.sentinel.events.SecurityEventRepository;

/** {@link EventHistory} backed by the security events table. */
@Component
class JpaEventHistory implements EventHistory {

    private final SecurityEventRepository repository;

    JpaEventHistory(SecurityEventRepository repository) {
        this.repository = repository;
    }

    @Override
    public long countFromIpSince(EventType type, String sourceIp, Instant since) {
        return repository.countByTypeAndSourceIpAndOccurredAtGreaterThanEqual(type, sourceIp, since);
    }

    @Override
    public boolean hasOtherEventForUser(EventType type, String username, SecurityEvent current) {
        return repository.existsByTypeAndUsernameAndIdNot(type, username, current.getId());
    }

    @Override
    public boolean hasOtherEventForUserFromIp(EventType type, String username, String sourceIp,
                                              SecurityEvent current) {
        return repository.existsByTypeAndUsernameAndSourceIpAndIdNot(type, username, sourceIp, current.getId());
    }
}
