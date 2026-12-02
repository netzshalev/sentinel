package com.sentinel.user;

import java.time.Instant;
import java.util.Set;

/** Public view of a user. Never exposes the password hash. */
public record UserResponse(
        Long id,
        String username,
        Set<Role> roles,
        boolean locked,
        Instant lockedUntil,
        Instant createdAt) {

    public static UserResponse from(User user, Instant now) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getRoles(),
                user.isLocked(now),
                user.getLockedUntil(),
                user.getCreatedAt());
    }
}
