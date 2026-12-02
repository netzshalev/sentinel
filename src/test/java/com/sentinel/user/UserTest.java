package com.sentinel.user;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;

import org.junit.jupiter.api.Test;

class UserTest {

    private static final Instant T0 = Instant.parse("2026-01-15T10:00:00Z");
    private static final Duration LOCK = Duration.ofMinutes(15);

    private User newUser() {
        return new User("alice", "hash", EnumSet.of(Role.ANALYST), T0);
    }

    @Test
    void locksAfterMaxConsecutiveFailures() {
        User user = newUser();

        for (int i = 0; i < 4; i++) {
            assertThat(user.registerFailedLogin(T0, 5, LOCK)).isFalse();
        }
        assertThat(user.registerFailedLogin(T0, 5, LOCK)).isTrue();

        assertThat(user.isLocked(T0)).isTrue();
        assertThat(user.getLockedUntil()).isEqualTo(T0.plus(LOCK));
    }

    @Test
    void lockExpiresAfterDuration() {
        User user = newUser();
        for (int i = 0; i < 5; i++) {
            user.registerFailedLogin(T0, 5, LOCK);
        }

        assertThat(user.isLocked(T0.plus(LOCK).minusSeconds(1))).isTrue();
        assertThat(user.isLocked(T0.plus(LOCK))).isFalse();
    }

    @Test
    void successfulLoginResetsFailureCounter() {
        User user = newUser();
        user.registerFailedLogin(T0, 5, LOCK);
        user.registerFailedLogin(T0, 5, LOCK);

        user.registerSuccessfulLogin();

        assertThat(user.getFailedLoginAttempts()).isZero();
    }
}
