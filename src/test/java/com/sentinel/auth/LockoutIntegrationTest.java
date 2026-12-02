package com.sentinel.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;

import com.jayway.jsonpath.JsonPath;
import com.sentinel.support.IntegrationTestSupport;

/**
 * End-to-end check that the auth module and the detection engine work together: attacking the
 * login endpoint locks the account <em>and</em> raises alerts.
 */
class LockoutIntegrationTest extends IntegrationTestSupport {

    private static final String WRONG_PASSWORD = "definitely-wrong-password";

    @Test
    void fiveFailedLoginsLockTheAccountAndRaiseAlerts() throws Exception {
        String username = uniqueUsername("target");
        String attackerIp = uniqueIp();
        register(username);

        for (int attempt = 1; attempt <= 4; attempt++) {
            login(username, WRONG_PASSWORD, attackerIp).andExpect(status().isUnauthorized());
        }
        login(username, WRONG_PASSWORD, attackerIp)
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.lockedUntil").exists());

        // Even the correct password is refused while locked.
        login(username, PASSWORD, uniqueIp()).andExpect(status().isLocked());

        String admin = adminToken();
        Map<String, Object> bruteForce = findAlert(admin, "brute-force", mentioning(attackerIp));
        assertThat(bruteForce.get("severity")).isEqualTo("HIGH");
        findAlert(admin, "account-locked", username);
    }

    @Test
    void adminCanUnlockAnAccount() throws Exception {
        String username = uniqueUsername("locked");
        String ip = uniqueIp();
        register(username);
        for (int attempt = 1; attempt <= 5; attempt++) {
            login(username, WRONG_PASSWORD, ip);
        }
        login(username, PASSWORD, ip).andExpect(status().isLocked());

        String admin = adminToken();
        long userId = findUserId(admin, username);
        mvc.perform(post("/api/admin/users/{id}/unlock", userId)
                        .header(HttpHeaders.AUTHORIZATION, bearer(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.locked").value(false));

        login(username, PASSWORD, ip).andExpect(status().isOk());
    }

    private long findUserId(String adminToken, String username) throws Exception {
        String body = mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(adminToken)))
                .andReturn().getResponse().getContentAsString();
        List<Number> ids = JsonPath.read(body, "$[?(@.username == '" + username + "')].id");
        assertThat(ids).hasSize(1);
        return ids.getFirst().longValue();
    }
}
