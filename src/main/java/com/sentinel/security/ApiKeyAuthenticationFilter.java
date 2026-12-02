package com.sentinel.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates machine clients on the ingestion endpoints using the {@code X-API-Key} header.
 *
 * <p>On a valid key the request is authenticated as the client (principal = client name) with
 * {@code ROLE_INGEST}. On a missing or invalid key the filter does nothing, and the security
 * chain's authorization rules reject the request with 401.
 *
 * <p>Not annotated with {@code @Component} on purpose: Spring Boot registers every Filter bean on
 * the servlet container for <em>all</em> requests. It is created in {@link SecurityConfig} and
 * added only to the ingestion filter chain.
 */
public class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-API-Key";

    /** Keys are kept only as SHA-256 digests in memory, paired with the client name. */
    private record RegisteredKey(String clientName, byte[] keyDigest) {
    }

    private final List<RegisteredKey> registeredKeys;

    public ApiKeyAuthenticationFilter(IngestionProperties properties) {
        this.registeredKeys = properties.clients().stream()
                .map(client -> new RegisteredKey(client.name(), sha256(client.apiKey())))
                .toList();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String presentedKey = request.getHeader(HEADER);
        if (presentedKey != null && !presentedKey.isBlank()) {
            findClient(presentedKey).ifPresent(clientName -> {
                var authentication = UsernamePasswordAuthenticationToken.authenticated(
                        clientName, null, List.of(new SimpleGrantedAuthority("ROLE_INGEST")));
                SecurityContextHolder.getContext().setAuthentication(authentication);
            });
        }
        chain.doFilter(request, response);
    }

    /**
     * Compares digests with {@link MessageDigest#isEqual}, which runs in constant time, so response
     * timing does not reveal how many leading characters of a guessed key were correct. Hashing
     * first also makes every comparison the same length.
     */
    private Optional<String> findClient(String presentedKey) {
        byte[] presentedDigest = sha256(presentedKey);
        return registeredKeys.stream()
                .filter(key -> MessageDigest.isEqual(key.keyDigest(), presentedDigest))
                .map(RegisteredKey::clientName)
                .findFirst();
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available on the JVM", e);
        }
    }
}
