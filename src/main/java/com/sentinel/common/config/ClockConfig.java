package com.sentinel.common.config;

import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Exposes a single {@link Clock} bean.
 *
 * <p>Every time-dependent component (token expiry, lockouts, detection windows) asks this clock
 * for "now" instead of calling {@code Instant.now()} directly, which makes them testable with a
 * fixed clock.
 */
@Configuration
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
