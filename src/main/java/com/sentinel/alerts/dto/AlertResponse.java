package com.sentinel.alerts.dto;

import java.time.Instant;

import com.sentinel.alerts.Alert;
import com.sentinel.alerts.AlertStatus;
import com.sentinel.alerts.Severity;

public record AlertResponse(
        Long id,
        String ruleId,
        Severity severity,
        String title,
        String description,
        AlertStatus status,
        String assignee,
        int occurrences,
        Instant firstSeenAt,
        Instant lastSeenAt,
        Instant resolvedAt) {

    public static AlertResponse from(Alert alert) {
        return new AlertResponse(
                alert.getId(),
                alert.getRuleId(),
                alert.getSeverity(),
                alert.getTitle(),
                alert.getDescription(),
                alert.getStatus(),
                alert.getAssignee(),
                alert.getOccurrences(),
                alert.getFirstSeenAt(),
                alert.getLastSeenAt(),
                alert.getResolvedAt());
    }
}
