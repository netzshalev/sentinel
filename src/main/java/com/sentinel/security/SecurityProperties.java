package com.sentinel.security;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Typed view of the {@code sentinel.security.*} settings in application.yml.
 *
 * @param jwt             access token signing and lifetime
 * @param refreshTokenTtl how long a refresh token stays valid
 * @param lockout         brute-force protection on the login endpoint
 * @param bootstrapAdmin  admin account created on first startup
 */
@ConfigurationProperties("sentinel.security")
public record SecurityProperties(
        Jwt jwt,
        Duration refreshTokenTtl,
        Lockout lockout,
        BootstrapAdmin bootstrapAdmin) {

    /** @param secret Base64-encoded HMAC key of at least 32 bytes (256 bits) */
    public record Jwt(String issuer, String secret, Duration accessTokenTtl) {
    }

    /** After {@code maxAttempts} consecutive failures the account is locked for {@code duration}. */
    public record Lockout(int maxAttempts, Duration duration) {
    }

    public record BootstrapAdmin(String username, String password) {
    }
}
