package com.sentinel.events;

import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.sentinel.common.web.PageResponse;
import com.sentinel.events.dto.SecurityEventResponse;

/**
 * Read-only event search for analysts.
 *
 * <p>The query is a single repository call, so a dedicated service class would only forward it.
 * The controller talks to the repository directly; a service can be introduced when the logic grows.
 */
@RestController
@RequestMapping("/api/events")
public class EventQueryController {

    private final SecurityEventRepository repository;

    public EventQueryController(SecurityEventRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public PageResponse<SecurityEventResponse> search(
            @RequestParam(required = false) EventType type,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) String username,
            @PageableDefault(size = 50, sort = "occurredAt", direction = Sort.Direction.DESC) Pageable pageable) {
        return PageResponse.from(repository.search(type, sourceIp, username, pageable), SecurityEventResponse::from);
    }
}
