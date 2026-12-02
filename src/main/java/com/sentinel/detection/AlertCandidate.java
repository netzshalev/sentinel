package com.sentinel.detection;

import com.sentinel.alerts.Severity;

/**
 * What a rule wants to raise. The {@code AlertService} turns it into a stored alert.
 *
 * @param dedupKey groups repeated triggers into one alert. For example, brute force uses the
 *                 source IP, so 50 failed logins from one IP give one alert with 50 occurrences
 *                 instead of 50 alerts.
 */
public record AlertCandidate(
        String ruleId,
        Severity severity,
        String title,
        String description,
        String dedupKey) {
}
