package com.sentinel.common.error;

/** The request is well-formed but semantically invalid (e.g. an event timestamp in the future). HTTP 400. */
public class InvalidRequestException extends RuntimeException {

    public InvalidRequestException(String message) {
        super(message);
    }
}
