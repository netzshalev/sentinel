package com.sentinel.detection;

import static com.sentinel.detection.TestEvents.event;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.sentinel.alerts.AlertService;
import com.sentinel.alerts.Severity;
import com.sentinel.events.EventType;
import com.sentinel.events.SecurityEvent;

class DetectionEngineTest {

    private final AlertService alertService = mock(AlertService.class);
    private final StubEventHistory history = new StubEventHistory();

    private static final AlertCandidate CANDIDATE =
            new AlertCandidate("always", Severity.LOW, "title", "description", "key");

    @Test
    void raisesAlertForEveryRuleThatFires() {
        DetectionRule fires = rule("always", (e, h) -> Optional.of(CANDIDATE));
        DetectionRule silent = rule("never", (e, h) -> Optional.empty());
        DetectionEngine engine = new DetectionEngine(List.of(fires, silent), history, alertService);

        engine.evaluate(event(EventType.LOGIN_FAILURE, "10.0.0.1", "alice"));

        verify(alertService).raise(CANDIDATE);
    }

    @Test
    void failingRuleDoesNotStopOtherRules() {
        DetectionRule broken = rule("broken", (e, h) -> {
            throw new IllegalStateException("bug in rule");
        });
        DetectionRule fires = rule("always", (e, h) -> Optional.of(CANDIDATE));
        DetectionEngine engine = new DetectionEngine(List.of(broken, fires), history, alertService);

        engine.evaluate(event(EventType.LOGIN_FAILURE, "10.0.0.1", "alice"));

        verify(alertService).raise(CANDIDATE);
    }

    @Test
    void noAlertWhenNoRuleFires() {
        DetectionEngine engine = new DetectionEngine(
                List.of(rule("never", (e, h) -> Optional.empty())), history, alertService);

        engine.evaluate(event(EventType.LOGIN_SUCCESS, "10.0.0.1", "alice"));

        verify(alertService, never()).raise(org.mockito.ArgumentMatchers.any());
    }

    /** Builds a rule from a lambda, keeping each test self-contained. */
    private static DetectionRule rule(String id, RuleLogic logic) {
        return new DetectionRule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history) {
                return logic.evaluate(event, history);
            }
        };
    }

    @FunctionalInterface
    private interface RuleLogic {
        Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history);
    }
}
