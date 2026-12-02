package com.sentinel.common.error;

/**
 * The caller is authenticated but not allowed to perform this specific operation, based on a
 * business rule rather than a URL-level role check (e.g. an analyst assigning an alert to someone
 * else). HTTP 403.
 */
public class ForbiddenOperationException extends RuntimeException {

    public ForbiddenOperationException(String message) {
        super(message);
    }
}
