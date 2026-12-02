package com.sentinel;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Entry point for Sentinel: a security event ingestion, detection and alerting service.
 *
 * <p>The code is organised by feature (auth, user, events, detection, alerts) rather than by
 * technical layer, so each feature's controller, service, entities and DTOs live together.
 * {@link ConfigurationPropertiesScan} picks up every {@code @ConfigurationProperties} record.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class SentinelApplication {

    public static void main(String[] args) {
        SpringApplication.run(SentinelApplication.class, args);
    }
}
