package com.sentinel.events.dto;

import java.time.Instant;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import com.sentinel.events.EventType;

/**
 * Body of {@code POST /api/ingest/events}.
 *
 * <p>There is no {@code source} field on purpose: the source is the authenticated API client.
 *
 * @param occurredAt optional; defaults to the time Sentinel receives the event
 */
public record IngestEventRequest(
        @NotNull EventType type,

        // Loose check (IPv4/IPv6 characters only): it stops junk and injection payloads without a
        // full IP parser.
        @NotBlank @Size(max = 45) @Pattern(regexp = "[0-9A-Fa-f:.]+", message = "must be an IP address")
        String sourceIp,

        @Size(max = 64) String username,
        @Size(max = 500) String message,
        Instant occurredAt) {
}
