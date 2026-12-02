package com.sentinel.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Self-registration. Creates an ANALYST account.
 *
 * <p>The password limit is 72 characters because BCrypt only uses the first 72 bytes; anything
 * longer would be silently truncated (or rejected by newer Spring Security versions).
 */
public record RegisterRequest(
        @NotBlank
        @Pattern(regexp = "[A-Za-z0-9._-]{3,64}",
                message = "must be 3-64 characters: letters, digits, '.', '_' or '-'")
        String username,

        @NotBlank
        @Size(min = 12, max = 72, message = "must be between 12 and 72 characters")
        String password) {
}
