package com.sentinel.alerts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import com.sentinel.common.error.ConflictException;
import com.sentinel.detection.AlertCandidate;

class AlertTest {

    private static final Instant T0 = Instant.parse("2026-01-15T10:00:00Z");
    private static final AlertCandidate CANDIDATE =
            new AlertCandidate("brute-force", Severity.HIGH, "Brute force", "5 failures", "10.0.0.1");

    @Test
    void newAlertIsOpenWithOneOccurrence() {
        Alert alert = new Alert(CANDIDATE, T0);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.OPEN);
        assertThat(alert.getOccurrences()).isEqualTo(1);
    }

    @Test
    void repeatOccurrenceIncrementsCountAndUpdatesLastSeen() {
        Alert alert = new Alert(CANDIDATE, T0);
        AlertCandidate repeat = new AlertCandidate("brute-force", Severity.HIGH, "Brute force", "9 failures", "10.0.0.1");

        alert.registerOccurrence(repeat, T0.plusSeconds(30));

        assertThat(alert.getOccurrences()).isEqualTo(2);
        assertThat(alert.getLastSeenAt()).isEqualTo(T0.plusSeconds(30));
        assertThat(alert.getDescription()).isEqualTo("9 failures");
    }

    @Test
    void followsLifecycleToResolved() {
        Alert alert = new Alert(CANDIDATE, T0);

        alert.changeStatus(AlertStatus.ACKNOWLEDGED, T0);
        alert.changeStatus(AlertStatus.RESOLVED, T0.plusSeconds(60));

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.RESOLVED);
        assertThat(alert.getResolvedAt()).isEqualTo(T0.plusSeconds(60));
    }

    @Test
    void resolvedIsFinal() {
        Alert alert = new Alert(CANDIDATE, T0);
        alert.changeStatus(AlertStatus.RESOLVED, T0);

        assertThatThrownBy(() -> alert.changeStatus(AlertStatus.OPEN, T0))
                .isInstanceOf(ConflictException.class);
        assertThatThrownBy(() -> alert.assignTo("alice"))
                .isInstanceOf(ConflictException.class);
    }

    @Test
    void cannotGoBackFromAcknowledgedToOpen() {
        Alert alert = new Alert(CANDIDATE, T0);
        alert.changeStatus(AlertStatus.ACKNOWLEDGED, T0);

        assertThatThrownBy(() -> alert.changeStatus(AlertStatus.OPEN, T0))
                .isInstanceOf(ConflictException.class);
    }
}
