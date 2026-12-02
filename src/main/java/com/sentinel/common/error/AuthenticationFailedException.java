package com.sentinel.common.error;

/**
 * Credentials or a token were rejected. HTTP 401.
 *
 * <p>The message is deliberately generic ("invalid username or password") so a caller cannot
 * tell whether the username exists.
 */
public class AuthenticationFailedException extends RuntimeException {

    public AuthenticationFailedException(String message) {
        super(message);
    }
}
