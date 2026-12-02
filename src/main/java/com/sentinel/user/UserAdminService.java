package com.sentinel.user;

import java.time.Clock;
import java.util.List;

import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.sentinel.common.error.NotFoundException;

/** User administration operations, available to admins only (enforced in SecurityConfig). */
@Service
public class UserAdminService {

    private final UserRepository users;
    private final Clock clock;

    public UserAdminService(UserRepository users, Clock clock) {
        this.users = users;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<UserResponse> listUsers() {
        return users.findAll(Sort.by("username")).stream()
                .map(user -> UserResponse.from(user, clock.instant()))
                .toList();
    }

    @Transactional
    public UserResponse unlock(Long userId) {
        User user = users.findById(userId)
                .orElseThrow(() -> new NotFoundException("User " + userId + " not found"));
        user.unlock();
        return UserResponse.from(user, clock.instant());
    }
}
