package com.sentinel.events;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import com.sentinel.security.ApiKeyAuthenticationFilter;
import com.sentinel.support.IntegrationTestSupport;

class IngestionIntegrationTest extends IntegrationTestSupport {

    private static final String EVENT = """
            {"type":"FIREWALL_BLOCK","sourceIp":"198.51.100.7","message":"blocked port scan"}""";

    @Test
    void validApiKeyStoresEventWithClientNameAsSource() throws Exception {
        ingest(EVENT)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.source").value("demo-web-gateway"))
                .andExpect(jsonPath("$.type").value("FIREWALL_BLOCK"))
                .andExpect(jsonPath("$.occurredAt").exists());
    }

    @Test
    void missingOrWrongApiKeyIsRejected() throws Exception {
        mvc.perform(post("/api/ingest/events").contentType(MediaType.APPLICATION_JSON).content(EVENT))
                .andExpect(status().isUnauthorized());

        mvc.perform(post("/api/ingest/events")
                        .header(ApiKeyAuthenticationFilter.HEADER, "wrong-key")
                        .contentType(MediaType.APPLICATION_JSON).content(EVENT))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userJwtCannotBeUsedToIngest() throws Exception {
        mvc.perform(post("/api/ingest/events")
                        .header(HttpHeaders.AUTHORIZATION, bearer(adminToken()))
                        .contentType(MediaType.APPLICATION_JSON).content(EVENT))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void invalidPayloadsAreRejected() throws Exception {
        ingest("""
                {"type":"LOGIN_FAILURE","sourceIp":"<script>"}""")
                .andExpect(status().isBadRequest());

        ingest("""
                {"type":"LOGIN_FAILURE","sourceIp":"10.9.9.9","occurredAt":"2099-01-01T00:00:00Z"}""")
                .andExpect(status().isBadRequest());
    }

    @Test
    void repeatedFailuresFromOneIpProduceOneDeduplicatedAlert() throws Exception {
        String ip = uniqueIp();

        ingestLoginFailures(ip, 4);
        assertThat(allAlerts(adminToken()))
                .noneMatch(alert -> String.valueOf(alert.get("description")).contains(mentioning(ip)));

        ingestLoginFailures(ip, 1); // 5th failure reaches the threshold
        assertThat(findAlert(adminToken(), "brute-force", mentioning(ip)).get("occurrences")).isEqualTo(1);

        ingestLoginFailures(ip, 2); // still the same attack: merged, not new alerts
        Map<String, Object> alert = findAlert(adminToken(), "brute-force", mentioning(ip));
        assertThat(alert.get("occurrences")).isEqualTo(3);
    }

    @Test
    void analystsCanSearchEventsByIp() throws Exception {
        String ip = uniqueIp();
        ingestLoginFailures(ip, 2);
        String[] analyst = newAnalyst();

        mvc.perform(get("/api/events")
                        .param("sourceIp", ip)
                        .header(HttpHeaders.AUTHORIZATION, bearer(analyst[1])))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.content[0].type").value("LOGIN_FAILURE"));
    }
}
