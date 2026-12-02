package com.sentinel.user;

import java.time.Clock;
import java.util.EnumSet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.sentinel.security.SecurityProperties;

/**
 * Creates the first admin account on startup, so a fresh install is usable.
 *
 * <p>Public registration only ever creates analysts; this is the only way an admin comes into
 * existence. It is idempotent: if the user already exists, nothing changes.
 */
@Component
public class AdminBootstrap implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrap.class);

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final SecurityProperties properties;
    private final Clock clock;

    public AdminBootstrap(UserRepository users, PasswordEncoder passwordEncoder,
                          SecurityProperties properties, Clock clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
        this.clock = clock;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        SecurityProperties.BootstrapAdmin admin = properties.bootstrapAdmin();
        if (admin == null || admin.username() == null || admin.password() == null) {
            return;
        }
        if (users.existsByUsername(admin.username())) {
            return;
        }
        users.save(new User(
                admin.username(),
                passwordEncoder.encode(admin.password()),
                EnumSet.of(Role.ADMIN),
                clock.instant()));
        log.info("Created bootstrap admin user '{}'", admin.username());
    }
}
