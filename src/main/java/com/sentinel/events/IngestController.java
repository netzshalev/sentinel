package com.sentinel.events;

import java.time.Clock;

import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.sentinel.events.dto.IngestEventRequest;
import com.sentinel.events.dto.SecurityEventResponse;

/**
 * Machine-to-machine endpoint where other services push security events.
 * Authenticated by API key (see {@code ApiKeyAuthenticationFilter}).
 */
@RestController
@RequestMapping("/api/ingest/events")
public class IngestController {

    private final EventIngestionService ingestionService;
    private final Clock clock;

    public IngestController(EventIngestionService ingestionService, Clock clock) {
        this.ingestionService = ingestionService;
        this.clock = clock;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public SecurityEventResponse ingest(@Valid @RequestBody IngestEventRequest request, Authentication client) {
        NewSecurityEvent event = new NewSecurityEvent(
                request.type(),
                client.getName(), // the authenticated API client, never a client-supplied value
                request.sourceIp(),
                request.username(),
                request.message(),
                request.occurredAt() != null ? request.occurredAt() : clock.instant());
        return SecurityEventResponse.from(ingestionService.record(event));
    }
}
