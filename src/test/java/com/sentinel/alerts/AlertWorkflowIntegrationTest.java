package com.sentinel.alerts;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;

import com.sentinel.support.IntegrationTestSupport;

class AlertWorkflowIntegrationTest extends IntegrationTestSupport {

    @Test
    void analystTriagesAnAlertFromOpenToResolved() throws Exception {
        long alertId = newBruteForceAlert();
        String[] analyst = newAnalyst();
        String username = analyst[0];
        String token = analyst[1];

        // Empty body = assign to myself.
        mvc.perform(post("/api/alerts/{id}/assign", alertId).header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignee").value(username));

        changeStatus(alertId, "ACKNOWLEDGED", token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));

        changeStatus(alertId, "RESOLVED", token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"))
                .andExpect(jsonPath("$.resolvedAt").exists());

        // Resolved is final.
        changeStatus(alertId, "OPEN", token).andExpect(status().isConflict());
    }

    @Test
    void analystCannotAssignAlertsToOthersButAdminCan() throws Exception {
        long alertId = newBruteForceAlert();
        String[] analyst = newAnalyst();

        mvc.perform(post("/api/alerts/{id}/assign", alertId)
                        .header(HttpHeaders.AUTHORIZATION, bearer(analyst[1]))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assignee\":\"" + ADMIN_USERNAME + "\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/alerts/{id}/assign", alertId)
                        .header(HttpHeaders.AUTHORIZATION, bearer(adminToken()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"assignee\":\"" + analyst[0] + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignee").value(analyst[0]));
    }

    @Test
    void unknownAlertReturns404() throws Exception {
        mvc.perform(get("/api/alerts/{id}", 999_999).header(HttpHeaders.AUTHORIZATION, bearer(adminToken())))
                .andExpect(status().isNotFound());
    }

    @Test
    void alertsCanBeFilteredBySeverity() throws Exception {
        newBruteForceAlert();

        mvc.perform(get("/api/alerts")
                        .param("severity", "HIGH")
                        .header(HttpHeaders.AUTHORIZATION, bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[*].severity").value(
                        org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.is("HIGH"))));
    }

    /** Triggers the brute-force rule from a fresh IP and returns the resulting alert's id. */
    private long newBruteForceAlert() throws Exception {
        String ip = uniqueIp();
        ingestLoginFailures(ip, 5);
        return ((Number) findAlert(adminToken(), "brute-force", mentioning(ip)).get("id")).longValue();
    }

    private ResultActions changeStatus(long alertId, String status, String token) throws Exception {
        return mvc.perform(post("/api/alerts/{id}/status", alertId)
                .header(HttpHeaders.AUTHORIZATION, bearer(token))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"" + status + "\"}"));
    }
}
