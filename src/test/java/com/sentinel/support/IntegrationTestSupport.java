package com.sentinel.support;

import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.jayway.jsonpath.JsonPath;
import com.sentinel.security.ApiKeyAuthenticationFilter;

/**
 * Base class for full-stack tests: the real application context, security filters and an H2
 * database, driven through MockMvc.
 *
 * <p>All integration tests share one Spring context and database (Spring caches the context),
 * so every test uses unique usernames and IP addresses instead of relying on a clean database.
 */
@SpringBootTest
public abstract class IntegrationTestSupport {

    // Must match the defaults in application.yml.
    protected static final String ADMIN_USERNAME = "admin";
    protected static final String ADMIN_PASSWORD = "change-me-admin-password";
    protected static final String API_KEY = "dev-only-demo-api-key-change-me";
    protected static final String PASSWORD = "correct-horse-battery";

    private static final AtomicInteger IP_COUNTER = new AtomicInteger(1);

    @Autowired
    private WebApplicationContext context;

    protected MockMvc mvc;

    @BeforeEach
    void setUpMockMvc() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(springSecurity())
                .build();
    }

    // ---- test data helpers -------------------------------------------------------------------

    protected static String uniqueUsername(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    /** A different IP for every call, so IP-based detection never leaks between tests. */
    protected static String uniqueIp() {
        int n = IP_COUNTER.getAndIncrement();
        return "10.%d.%d.%d".formatted((n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF);
    }

    /**
     * How an IP appears inside alert descriptions (" 10.0.0.5 "). The surrounding spaces stop
     * 10.0.0.5 from also matching 10.0.0.50.
     */
    protected static String mentioning(String ip) {
        return " " + ip + " ";
    }

    /** Makes a MockMvc request appear to come from {@code ip}. */
    protected static RequestPostProcessor fromIp(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    protected static String bearer(String accessToken) {
        return "Bearer " + accessToken;
    }

    protected static String credentials(String username, String password) {
        return """
                {"username":"%s","password":"%s"}""".formatted(username, password);
    }

    // ---- auth helpers --------------------------------------------------------------------------

    protected void register(String username) throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(credentials(username, PASSWORD)))
                .andExpect(status().isCreated());
    }

    protected ResultActions login(String username, String password, String ip) throws Exception {
        return mvc.perform(post("/api/auth/login")
                .with(fromIp(ip))
                .contentType(MediaType.APPLICATION_JSON)
                .content(credentials(username, password)));
    }

    /** Logs in and returns the full token response body. */
    protected String loginResponse(String username, String password, String ip) throws Exception {
        return login(username, password, ip)
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    protected String accessToken(String username, String password) throws Exception {
        return JsonPath.read(loginResponse(username, password, "127.0.0.1"), "$.accessToken");
    }

    protected String adminToken() throws Exception {
        return accessToken(ADMIN_USERNAME, ADMIN_PASSWORD);
    }

    /** Registers a fresh analyst and returns {username, accessToken}. */
    protected String[] newAnalyst() throws Exception {
        String username = uniqueUsername("analyst");
        register(username);
        return new String[] {username, accessToken(username, PASSWORD)};
    }

    // ---- ingestion and alert helpers -----------------------------------------------------------

    protected ResultActions ingest(String json) throws Exception {
        return mvc.perform(post("/api/ingest/events")
                .header(ApiKeyAuthenticationFilter.HEADER, API_KEY)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json));
    }

    protected void ingestLoginFailures(String ip, int count) throws Exception {
        for (int i = 0; i < count; i++) {
            ingest("""
                    {"type":"LOGIN_FAILURE","sourceIp":"%s","username":"victim"}""".formatted(ip))
                    .andExpect(status().isCreated());
        }
    }

    /** All alerts (first 500) as parsed JSON maps. */
    protected List<Map<String, Object>> allAlerts(String token) throws Exception {
        String body = mvc.perform(get("/api/alerts").param("size", "500")
                        .header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.content");
    }

    /** The single alert of {@code ruleId} whose description mentions {@code text}. */
    protected Map<String, Object> findAlert(String token, String ruleId, String text) throws Exception {
        List<Map<String, Object>> matches = allAlerts(token).stream()
                .filter(alert -> ruleId.equals(alert.get("ruleId")))
                .filter(alert -> String.valueOf(alert.get("description")).contains(text))
                .toList();
        if (matches.size() != 1) {
            throw new AssertionError("Expected exactly one '" + ruleId + "' alert mentioning '" + text
                    + "' but found " + matches.size());
        }
        return matches.getFirst();
    }
}
