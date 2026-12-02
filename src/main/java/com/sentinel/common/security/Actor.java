package com.sentinel.common.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

/**
 * The authenticated user performing an operation, reduced to what services need.
 *
 * <p>Services take an {@code Actor} instead of Spring Security's {@link Authentication}, which
 * keeps business logic free of framework types and easy to unit test.
 */
public record Actor(String username, boolean admin) {

    public static Actor from(Authentication authentication) {
        boolean isAdmin = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_ADMIN"::equals);
        return new Actor(authentication.getName(), isAdmin);
    }
}
