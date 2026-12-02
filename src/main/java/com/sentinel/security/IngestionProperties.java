package com.sentinel.security;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Services allowed to push events into Sentinel ({@code sentinel.ingestion.*}).
 *
 * <p>Each client authenticates with its own API key, and its {@code name} is stored as the
 * event's source. Because the source comes from the key and not from the request body, a client
 * cannot impersonate another service.
 */
@ConfigurationProperties("sentinel.ingestion")
public record IngestionProperties(List<Client> clients) {

    public IngestionProperties {
        clients = clients == null ? List.of() : List.copyOf(clients);
    }

    public record Client(String name, String apiKey) {
    }
}
