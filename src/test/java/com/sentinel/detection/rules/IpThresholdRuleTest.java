package com.sentinel.detection.rules;

import static com.sentinel.detection.TestEvents.event;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;

import org.junit.jupiter.api.Test;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.detection.StubEventHistory;
import com.sentinel.events.EventType;

class IpThresholdRuleTest {

    private final IpThresholdRule rule = new IpThresholdRule(
            "brute-force", EventType.LOGIN_FAILURE, 5, Duration.ofMinutes(5), Severity.HIGH, "Brute force");
    private final StubEventHistory history = new StubEventHistory();

    @Test
    void doesNotFireBelowThreshold() {
        history.countFromIp = 4;

        assertThat(rule.evaluate(event(EventType.LOGIN_FAILURE, "10.0.0.1", "alice"), history)).isEmpty();
    }

    @Test
    void firesAtThresholdWithIpAsDedupKey() {
        history.countFromIp = 5;

        AlertCandidate candidate = rule.evaluate(event(EventType.LOGIN_FAILURE, "10.0.0.1", "alice"), history)
                .orElseThrow();

        assertThat(candidate.ruleId()).isEqualTo("brute-force");
        assertThat(candidate.severity()).isEqualTo(Severity.HIGH);
        assertThat(candidate.dedupKey()).isEqualTo("10.0.0.1");
        assertThat(candidate.description()).contains("5 LOGIN_FAILURE events from 10.0.0.1");
    }

    @Test
    void ignoresOtherEventTypes() {
        history.countFromIp = 100;

        assertThat(rule.evaluate(event(EventType.LOGIN_SUCCESS, "10.0.0.1", "alice"), history)).isEmpty();
    }

    @Test
    void rejectsNonPositiveThreshold() {
        assertThatThrownBy(() -> new IpThresholdRule(
                "x", EventType.LOGIN_FAILURE, 0, Duration.ofMinutes(1), Severity.LOW, "x"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
