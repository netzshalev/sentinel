package com.sentinel.detection.rules;

import static com.sentinel.detection.TestEvents.event;
import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import com.sentinel.alerts.Severity;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.detection.StubEventHistory;
import com.sentinel.events.EventType;

class NewSourceIpLoginRuleTest {

    private final NewSourceIpLoginRule rule = new NewSourceIpLoginRule();
    private final StubEventHistory history = new StubEventHistory();

    @Test
    void firstEverLoginIsNotFlagged() {
        history.hasOtherEventForUser = false;

        assertThat(rule.evaluate(event(EventType.LOGIN_SUCCESS, "10.0.0.1", "alice"), history)).isEmpty();
    }

    @Test
    void loginFromKnownIpIsNotFlagged() {
        history.hasOtherEventForUser = true;
        history.hasOtherEventForUserFromIp = true;

        assertThat(rule.evaluate(event(EventType.LOGIN_SUCCESS, "10.0.0.1", "alice"), history)).isEmpty();
    }

    @Test
    void loginFromNewIpIsFlagged() {
        history.hasOtherEventForUser = true;
        history.hasOtherEventForUserFromIp = false;

        AlertCandidate candidate = rule.evaluate(event(EventType.LOGIN_SUCCESS, "203.0.113.9", "alice"), history)
                .orElseThrow();

        assertThat(candidate.severity()).isEqualTo(Severity.LOW);
        assertThat(candidate.dedupKey()).isEqualTo("alice@203.0.113.9");
    }

    @Test
    void ignoresFailedLogins() {
        history.hasOtherEventForUser = true;

        assertThat(rule.evaluate(event(EventType.LOGIN_FAILURE, "203.0.113.9", "alice"), history)).isEmpty();
    }
}
