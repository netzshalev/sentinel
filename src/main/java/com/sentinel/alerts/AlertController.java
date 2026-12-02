package com.sentinel.alerts;

import jakarta.validation.Valid;

import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.sentinel.alerts.dto.AlertResponse;
import com.sentinel.alerts.dto.AssignAlertRequest;
import com.sentinel.alerts.dto.ChangeStatusRequest;
import com.sentinel.common.security.Actor;
import com.sentinel.common.web.PageResponse;

/** Alert triage API for analysts and admins. */
@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    public PageResponse<AlertResponse> search(
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) Severity severity,
            @RequestParam(required = false) String assignee,
            @PageableDefault(size = 50, sort = "lastSeenAt", direction = Sort.Direction.DESC) Pageable pageable) {
        return PageResponse.from(alertService.search(status, severity, assignee, pageable), AlertResponse::from);
    }

    @GetMapping("/{id}")
    public AlertResponse get(@PathVariable Long id) {
        return AlertResponse.from(alertService.get(id));
    }

    @PostMapping("/{id}/status")
    public AlertResponse changeStatus(@PathVariable Long id, @Valid @RequestBody ChangeStatusRequest request) {
        return AlertResponse.from(alertService.changeStatus(id, request.status()));
    }

    /** Body is optional: an empty request assigns the alert to the caller. */
    @PostMapping("/{id}/assign")
    public AlertResponse assign(@PathVariable Long id,
                                @Valid @RequestBody(required = false) AssignAlertRequest request,
                                Authentication authentication) {
        String assignee = request == null ? null : request.assignee();
        return AlertResponse.from(alertService.assign(id, assignee, Actor.from(authentication)));
    }
}
