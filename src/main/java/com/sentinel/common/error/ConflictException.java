package com.sentinel.common.error;

/** The request conflicts with the current state (duplicate username, illegal status change). HTTP 409. */
public class ConflictException extends RuntimeException {

    public ConflictException(String message) {
        super(message);
    }
}
