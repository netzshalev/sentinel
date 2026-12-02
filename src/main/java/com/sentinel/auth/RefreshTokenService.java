package com.sentinel.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.springframework.stereotype.Component;

import com.sentinel.common.error.AuthenticationFailedException;
import com.sentinel.events.EventIngestionService;
import com.sentinel.events.EventType;
import com.sentinel.events.NewSecurityEvent;
import com.sentinel.security.SecurityProperties;
import com.sentinel.user.User;

/**
 * Issues, rotates and revokes refresh tokens.
 *
 * <p><b>Transactions:</b> this class is deliberately <em>not</em> {@code @Transactional}. It always
 * runs inside the caller's transaction ({@link AuthService}). When reuse is detected, it revokes
 * tokens, records an event, <em>and then</em> throws. A {@code @Transactional} method here would
 * mark the transaction rollback-only on that exception and undo the revocations.
 */
@Component
public class RefreshTokenService {

    /** A freshly rotated token together with the user it belongs to. */
    public record Rotation(User user, String newRefreshToken) {
    }

    private final RefreshTokenRepository tokens;
    private final EventIngestionService events;
    private final Clock clock;
    private final Duration ttl;

    public RefreshTokenService(RefreshTokenRepository tokens, EventIngestionService events,
                               Clock clock, SecurityProperties properties) {
        this.tokens = tokens;
        this.events = events;
        this.clock = clock;
        this.ttl = properties.refreshTokenTtl();
    }

    /** Creates a new refresh token and returns its raw value (the only time it exists in plain text). */
    public String issue(User user) {
        Instant now = clock.instant();
        String rawToken = TokenHasher.newToken();
        tokens.save(new RefreshToken(TokenHasher.hash(rawToken), user, now, now.plus(ttl)));
        return rawToken;
    }

    /**
     * Exchanges a valid refresh token for a new one (the old one is revoked).
     *
     * <p>If a token that was <em>already revoked</em> is presented, either the legitimate client or
     * an attacker is replaying a used token, and we cannot tell which. The safe response, as in
     * the OAuth 2.0 security best practices, is to revoke every session of that user and raise a
     * security event.
     */
    public Rotation rotate(String rawToken, String clientIp) {
        Instant now = clock.instant();
        RefreshToken token = tokens.findByTokenHash(TokenHasher.hash(rawToken))
                .orElseThrow(RefreshTokenService::invalidToken);
        User user = token.getUser();

        if (token.isRevoked()) {
            tokens.revokeAllActive(user, now);
            events.record(new NewSecurityEvent(
                    EventType.REFRESH_TOKEN_REUSE, AuthService.EVENT_SOURCE, clientIp, user.getUsername(),
                    "Revoked refresh token was presented; all sessions revoked", now));
            throw invalidToken();
        }
        if (token.isExpired(now)) {
            throw invalidToken();
        }

        token.revoke(now);
        return new Rotation(user, issue(user));
    }

    /** Logout. Idempotent: unknown or already revoked tokens are ignored. */
    public void revoke(String rawToken) {
        tokens.findByTokenHash(TokenHasher.hash(rawToken)).ifPresent(token -> token.revoke(clock.instant()));
    }

    private static AuthenticationFailedException invalidToken() {
        return new AuthenticationFailedException("Invalid or expired refresh token");
    }
}
