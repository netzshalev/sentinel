package com.sentinel.common.error;

import java.time.Instant;

/** The account is temporarily locked after too many failed logins. HTTP 423 (Locked). */
public class AccountLockedException extends RuntimeException {

    private final Instant lockedUntil;

    public AccountLockedException(Instant lockedUntil) {
        super("Account is temporarily locked");
        this.lockedUntil = lockedUntil;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }
}
