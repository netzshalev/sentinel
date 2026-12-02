package com.sentinel.auth.dto;

/**
 * Tokens returned after login or refresh.
 *
 * @param accessToken  short-lived JWT, sent as {@code Authorization: Bearer <token>}
 * @param expiresIn    access token lifetime in seconds
 * @param refreshToken long-lived opaque token, single use (rotated on every refresh)
 */
public record TokenResponse(String accessToken, String tokenType, long expiresIn, String refreshToken) {

    public static TokenResponse bearer(String accessToken, long expiresIn, String refreshToken) {
        return new TokenResponse(accessToken, "Bearer", expiresIn, refreshToken);
    }
}
