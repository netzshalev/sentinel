package com.sentinel.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Used for both token refresh and logout. */
public record RefreshRequest(@NotBlank @Size(max = 128) String refreshToken) {
}
