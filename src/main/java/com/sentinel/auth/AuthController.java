package com.sentinel.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.sentinel.auth.dto.LoginRequest;
import com.sentinel.auth.dto.RefreshRequest;
import com.sentinel.auth.dto.RegisterRequest;
import com.sentinel.auth.dto.TokenResponse;
import com.sentinel.user.UserResponse;

/**
 * Public authentication endpoints.
 *
 * <p>The client IP is taken from the TCP connection ({@code getRemoteAddr}), not from the
 * {@code X-Forwarded-For} header. Any client can set that header to an arbitrary value, which
 * would let an attacker dodge IP-based detection. Behind a trusted reverse proxy, configure
 * Spring's {@code server.forward-headers-strategy} instead of reading the header by hand.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse register(@Valid @RequestBody RegisterRequest request) {
        return authService.register(request);
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        return authService.login(request, http.getRemoteAddr());
    }

    @PostMapping("/refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest request, HttpServletRequest http) {
        return authService.refresh(request, http.getRemoteAddr());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request);
    }
}
