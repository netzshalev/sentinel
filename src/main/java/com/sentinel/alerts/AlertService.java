package com.sentinel.alerts;

import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Set;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.sentinel.common.error.ForbiddenOperationException;
import com.sentinel.common.error.NotFoundException;
import com.sentinel.common.security.Actor;
import com.sentinel.detection.AlertCandidate;
import com.sentinel.user.UserRepository;

/** Creating alerts from detections, and the analyst workflow on top of them. */
@Service
public class AlertService {

    private static final Set<AlertStatus> ACTIVE_STATUSES = EnumSet.of(AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED);

    private final AlertRepository alerts;
    private final UserRepository users;
    private final Clock clock;

    public AlertService(AlertRepository alerts, UserRepository users, Clock clock) {
        this.alerts = alerts;
        this.users = users;
        this.clock = clock;
    }

    /**
     * Raises an alert, or merges it into the matching active alert (same rule and dedup key).
     * Without de-duplication, an ongoing attack would bury analysts under identical alerts
     * ("alert fatigue").
     */
    @Transactional
    public Alert raise(AlertCandidate candidate) {
        Instant now = clock.instant();
        return alerts.findFirstByRuleIdAndDedupKeyAndStatusIn(candidate.ruleId(), candidate.dedupKey(), ACTIVE_STATUSES)
                .map(existing -> {
                    existing.registerOccurrence(candidate, now);
                    return existing;
                })
                .orElseGet(() -> alerts.save(new Alert(candidate, now)));
    }

    @Transactional(readOnly = true)
    public Alert get(Long id) {
        return alerts.findById(id).orElseThrow(() -> new NotFoundException("Alert " + id + " not found"));
    }

    @Transactional(readOnly = true)
    public Page<Alert> search(AlertStatus status, Severity severity, String assignee, Pageable pageable) {
        return alerts.search(status, severity, assignee, pageable);
    }

    @Transactional
    public Alert changeStatus(Long id, AlertStatus target) {
        Alert alert = get(id);
        alert.changeStatus(target, clock.instant());
        return alert;
    }

    /**
     * Assigns an alert. Analysts may only take an alert themselves; admins can assign it to anyone.
     * A null {@code assignee} means "assign to me".
     */
    @Transactional
    public Alert assign(Long id, String assignee, Actor actor) {
        String target = assignee == null ? actor.username() : assignee;
        if (!actor.admin() && !target.equals(actor.username())) {
            throw new ForbiddenOperationException("Analysts can only assign alerts to themselves");
        }
        if (!users.existsByUsername(target)) {
            throw new NotFoundException("User '" + target + "' not found");
        }
        Alert alert = get(id);
        alert.assignTo(target);
        return alert;
    }
}
