package com.sentinel.user;

/**
 * Human user roles. Machine clients get {@code ROLE_INGEST} from their API key instead (see
 * {@code ApiKeyAuthenticationFilter}).
 */
public enum Role {
    /** Can view events and work alerts (acknowledge, resolve, assign to self). */
    ANALYST,
    /** Everything an analyst can do, plus user administration and assigning alerts to anyone. */
    ADMIN
}
