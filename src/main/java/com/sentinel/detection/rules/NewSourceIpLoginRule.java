package com.sentinel.detection.rules;

import java.util.Optional;

import org.springframework.stereotype.Component;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.detection.DetectionRule;
import com.sentinel.detection.EventHistory;
import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * Flags a successful login from an IP the user has never logged in from before.
 *
 * <p>The very first login of an account is not flagged, since every IP is new at that point.
 * Low severity: new IPs are common (travel, mobile networks), so this is context for an analyst,
 * especially when it follows failed logins, rather than proof of compromise.
 */
@Component
public class NewSourceIpLoginRule implements DetectionRule {

    public static final String ID = "new-source-ip-login";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history) {
        if (event.getType() != EventType.LOGIN_SUCCESS || event.getUsername() == null) {
            return Optional.empty();
        }
        String username = event.getUsername();
        boolean hasLoggedInBefore = history.hasOtherEventForUser(EventType.LOGIN_SUCCESS, username, event);
        if (!hasLoggedInBefore) {
            return Optional.empty();
        }
        boolean knownIp = history.hasOtherEventForUserFromIp(
                EventType.LOGIN_SUCCESS, username, event.getSourceIp(), event);
        if (knownIp) {
            return Optional.empty();
        }
        return Optional.of(new AlertCandidate(
                ID,
                Severity.LOW,
                "Login from new IP address",
                "User '%s' logged in from %s for the first time".formatted(username, event.getSourceIp()),
                username + "@" + event.getSourceIp()));
    }
}
