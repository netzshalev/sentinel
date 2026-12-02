package com.sentinel.alerts;

import java.util.Collection;
import java.util.Optional;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AlertRepository extends JpaRepository<Alert, Long> {

    /** The active alert (if any) that a repeat trigger should be merged into. */
    Optional<Alert> findFirstByRuleIdAndDedupKeyAndStatusIn(String ruleId, String dedupKey,
                                                            Collection<AlertStatus> statuses);

    /** Search with optional filters: a null parameter means "don't filter on this field". */
    @Query("""
            select a from Alert a
            where (:status is null or a.status = :status)
              and (:severity is null or a.severity = :severity)
              and (:assignee is null or a.assignee = :assignee)
            """)
    Page<Alert> search(@Param("status") AlertStatus status,
                       @Param("severity") Severity severity,
                       @Param("assignee") String assignee,
                       Pageable pageable);
}
