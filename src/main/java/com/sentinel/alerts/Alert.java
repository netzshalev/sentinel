package com.sentinel.alerts;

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
import jakarta.persistence.Version;

import com.sentinel.common.error.ConflictException;
import com.sentinel.detection.AlertCandidate;

/**
 * An alert raised by a detection rule and worked by analysts.
 *
 * <p>State changes go through methods ({@link #changeStatus}, {@link #assignTo}) rather than
 * setters, so the lifecycle rules in {@link AlertStatus} cannot be bypassed.
 */
@Entity
@Table(name = "alerts", indexes = {
        @Index(name = "idx_alert_rule_dedup_status", columnList = "rule_id, dedup_key, status")
})
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * Optimistic locking: if two analysts update the same alert at once, the second write fails
     * instead of silently overwriting the first.
     */
    @Version
    private long version;

    @Column(nullable = false, length = 64)
    private String ruleId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Severity severity;

    @Column(nullable = false, length = 200)
    private String title;

    @Column(nullable = false, length = 1000)
    private String description;

    @Column(nullable = false, length = 200)
    private String dedupKey;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private AlertStatus status;

    /** Username of the analyst working the alert; null when unassigned. */
    @Column(length = 64)
    private String assignee;

    /** How many times the rule fired for this alert (1 + de-duplicated repeats). */
    @Column(nullable = false)
    private int occurrences;

    @Column(nullable = false)
    private Instant firstSeenAt;

    @Column(nullable = false)
    private Instant lastSeenAt;

    private Instant resolvedAt;

    protected Alert() {
    }

    public Alert(AlertCandidate candidate, Instant now) {
        this.ruleId = candidate.ruleId();
        this.severity = candidate.severity();
        this.title = candidate.title();
        this.description = candidate.description();
        this.dedupKey = candidate.dedupKey();
        this.status = AlertStatus.OPEN;
        this.occurrences = 1;
        this.firstSeenAt = now;
        this.lastSeenAt = now;
    }

    /** The same rule fired again for the same key: count it and refresh the description. */
    public void registerOccurrence(AlertCandidate candidate, Instant now) {
        occurrences++;
        lastSeenAt = now;
        description = candidate.description();
    }

    public void changeStatus(AlertStatus target, Instant now) {
        if (!status.canTransitionTo(target)) {
            throw new ConflictException("Cannot change alert status from " + status + " to " + target);
        }
        status = target;
        if (target == AlertStatus.RESOLVED) {
            resolvedAt = now;
        }
    }

    public void assignTo(String username) {
        if (status == AlertStatus.RESOLVED) {
            throw new ConflictException("Cannot assign a resolved alert");
        }
        assignee = username;
    }

    public Long getId() {
        return id;
    }

    public String getRuleId() {
        return ruleId;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public String getDedupKey() {
        return dedupKey;
    }

    public AlertStatus getStatus() {
        return status;
    }

    public String getAssignee() {
        return assignee;
    }

    public int getOccurrences() {
        return occurrences;
    }

    public Instant getFirstSeenAt() {
        return firstSeenAt;
    }

    public Instant getLastSeenAt() {
        return lastSeenAt;
    }

    public Instant getResolvedAt() {
        return resolvedAt;
    }
}
