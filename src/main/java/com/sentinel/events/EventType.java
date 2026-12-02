package com.sentinel.events;

/** Kinds of security events Sentinel understands. Detection rules match on these. */
public enum EventType {
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    ACCOUNT_LOCKED,
    /** A refresh token was replayed after it had been used, which suggests it was stolen. */
    REFRESH_TOKEN_REUSE,
    /** A single HTTP request seen by a gateway; used for volume-based detection. */
    HTTP_REQUEST,
    FIREWALL_BLOCK
}
