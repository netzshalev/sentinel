package com.sentinel.events;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * An immutable record of something security-relevant that happened.
 *
 * <p>The indexes match the detection rules' queries (counting events of a type from one IP or for
 * one user within a time window), so rule evaluation stays fast as the table grows.
 */
@Entity
@Table(name = "security_events", indexes = {
        @Index(name = "idx_event_type_ip_time", columnList = "type, source_ip, occurred_at"),
        @Index(name = "idx_event_type_user", columnList = "type, username")
})
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private EventType type;

    @Column(nullable = false, length = 64)
    private String source;

    @Column(nullable = false, length = 45) // 45 = longest textual IPv6 address
    private String sourceIp;

    @Column(length = 64)
    private String username;

    @Column(length = 500)
    private String message;

    /** When it happened, according to the producer. Detection windows use this. */
    @Column(nullable = false)
    private Instant occurredAt;

    /** When Sentinel stored it. Useful for spotting delayed or replayed log shipping. */
    @Column(nullable = false)
    private Instant receivedAt;

    protected SecurityEvent() {
    }

    public SecurityEvent(NewSecurityEvent event, Instant receivedAt) {
        this.type = event.type();
        this.source = event.source();
        this.sourceIp = event.sourceIp();
        this.username = event.username();
        this.message = event.message();
        this.occurredAt = event.occurredAt();
        this.receivedAt = receivedAt;
    }

    public Long getId() {
        return id;
    }

    public EventType getType() {
        return type;
    }

    public String getSource() {
        return source;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getUsername() {
        return username;
    }

    public String getMessage() {
        return message;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public Instant getReceivedAt() {
        return receivedAt;
    }
}
