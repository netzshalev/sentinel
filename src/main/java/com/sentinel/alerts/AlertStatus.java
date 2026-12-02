package com.sentinel.alerts;

/**
 * Alert lifecycle: {@code OPEN -> ACKNOWLEDGED -> RESOLVED}, with {@code OPEN -> RESOLVED} also
 * allowed (e.g. a quick false positive). RESOLVED is final: if the activity happens again, a new
 * alert is raised rather than silently reopening an old one.
 */
public enum AlertStatus {
    OPEN,
    ACKNOWLEDGED,
    RESOLVED;

    public boolean canTransitionTo(AlertStatus target) {
        return switch (this) {
            case OPEN -> target == ACKNOWLEDGED || target == RESOLVED;
            case ACKNOWLEDGED -> target == RESOLVED;
            case RESOLVED -> false;
        };
    }

    /** Active alerts absorb repeat triggers (de-duplication); resolved ones do not. */
    public boolean isActive() {
        return this != RESOLVED;
    }
}
