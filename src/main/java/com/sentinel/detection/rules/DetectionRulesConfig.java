package com.sentinel.detection.rules;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.DetectionProperties;
import com.sentinel.detection.DetectionRule;
import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

/**
 * Builds the configurable rules from the generic rule classes.
 *
 * <p>The full rule set is readable in one place, and thresholds come from application.yml so they
 * can be tuned per environment without code changes. Rules with their own logic
 * (e.g. {@link NewSourceIpLoginRule}) are plain {@code @Component}s instead.
 */
@Configuration
public class DetectionRulesConfig {

    @Bean
    public DetectionRule bruteForceRule(DetectionProperties properties) {
        DetectionProperties.WindowThreshold config = properties.bruteForce();
        return new IpThresholdRule("brute-force", EventType.LOGIN_FAILURE,
                config.threshold(), config.window(), Severity.HIGH,
                "Possible brute-force or password-spraying attack");
    }

    @Bean
    public DetectionRule requestFloodRule(DetectionProperties properties) {
        DetectionProperties.WindowThreshold config = properties.requestFlood();
        return new IpThresholdRule("request-flood", EventType.HTTP_REQUEST,
                config.threshold(), config.window(), Severity.MEDIUM,
                "Abnormal request volume from a single IP");
    }

    @Bean
    public DetectionRule accountLockedRule() {
        return new EventTypeMatchRule("account-locked", EventType.ACCOUNT_LOCKED, Severity.MEDIUM,
                "Account locked after repeated failed logins", SecurityEvent::getUsername);
    }

    @Bean
    public DetectionRule refreshTokenReuseRule() {
        return new EventTypeMatchRule("refresh-token-reuse", EventType.REFRESH_TOKEN_REUSE, Severity.CRITICAL,
                "Refresh token reuse: possible session theft", SecurityEvent::getUsername);
    }
}
