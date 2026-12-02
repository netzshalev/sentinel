package com.sentinel.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import com.jayway.jsonpath.JsonPath;
import com.sentinel.support.IntegrationTestSupport;

class AuthFlowIntegrationTest extends IntegrationTestSupport {

    @Test
    void registeredAnalystCanLogInAndCallProtectedEndpoints() throws Exception {
        String username = uniqueUsername("alice");
        register(username);

        login(username, PASSWORD, uniqueIp())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());

        String token = accessToken(username, PASSWORD);
        mvc.perform(get("/api/alerts").header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isOk());
    }

    @Test
    void protectedEndpointsRequireAToken() throws Exception {
        mvc.perform(get("/api/alerts")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/alerts").header(HttpHeaders.AUTHORIZATION, bearer("not-a-jwt")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void analystCannotUseAdminEndpoints() throws Exception {
        String[] analyst = newAnalyst();

        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(analyst[1])))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanUseAdminEndpoints() throws Exception {
        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].passwordHash").doesNotExist());
    }

    @Test
    void duplicateUsernameIsRejected() throws Exception {
        String username = uniqueUsername("bob");
        register(username);

        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(credentials(username, PASSWORD)))
                .andExpect(status().isConflict());
    }

    @Test
    void shortPasswordIsRejectedWithFieldError() throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(credentials(uniqueUsername("carol"), "short")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void unknownUserAndWrongPasswordGiveTheSameAnswer() throws Exception {
        String username = uniqueUsername("dave");
        register(username);

        String unknownUser = login("no-such-user", PASSWORD, uniqueIp())
                .andExpect(status().isUnauthorized())
                .andReturn().getResponse().getContentAsString();
        String wrongPassword = login(username, "wrong-password-123", uniqueIp())
                .andExpect(status().isUnauthorized())
                .andReturn().getResponse().getContentAsString();

        assertThat(JsonPath.<String>read(unknownUser, "$.detail"))
                .isEqualTo(JsonPath.<String>read(wrongPassword, "$.detail"));
    }

    @Test
    void refreshRotatesTheRefreshToken() throws Exception {
        String username = uniqueUsername("erin");
        register(username);
        String firstRefresh = JsonPath.read(loginResponse(username, PASSWORD, uniqueIp()), "$.refreshToken");

        String refreshed = refresh(firstRefresh).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        String secondRefresh = JsonPath.read(refreshed, "$.refreshToken");
        assertThat(secondRefresh).isNotEqualTo(firstRefresh);
        refresh(secondRefresh).andExpect(status().isOk());
    }

    @Test
    void reusingARefreshTokenRevokesAllSessionsAndRaisesCriticalAlert() throws Exception {
        String username = uniqueUsername("frank");
        register(username);
        String stolen = JsonPath.read(loginResponse(username, PASSWORD, uniqueIp()), "$.refreshToken");

        // The legitimate client refreshes; the old token is now revoked.
        String current = JsonPath.read(refresh(stolen).andReturn().getResponse().getContentAsString(),
                "$.refreshToken");

        // An attacker replays the old token: rejected...
        refresh(stolen).andExpect(status().isUnauthorized());
        // ...and as a precaution the legitimate session is revoked too.
        refresh(current).andExpect(status().isUnauthorized());

        var alert = findAlert(adminToken(), "refresh-token-reuse", username);
        assertThat(alert.get("severity")).isEqualTo("CRITICAL");
    }

    @Test
    void logoutRevokesTheRefreshToken() throws Exception {
        String username = uniqueUsername("grace");
        register(username);
        String refreshToken = JsonPath.read(loginResponse(username, PASSWORD, uniqueIp()), "$.refreshToken");

        mvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshBody(refreshToken)))
                .andExpect(status().isNoContent());

        refresh(refreshToken).andExpect(status().isUnauthorized());
    }

    private org.springframework.test.web.servlet.ResultActions refresh(String refreshToken) throws Exception {
        return mvc.perform(post("/api/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content(refreshBody(refreshToken)));
    }

    private static String refreshBody(String refreshToken) {
        return """
                {"refreshToken":"%s"}""".formatted(refreshToken);
    }
}
