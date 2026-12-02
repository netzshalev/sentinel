package com.sentinel.events;

import java.time.Instant;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {

    /** Search with optional filters: a null parameter means "don't filter on this field". */
    @Query("""
            select e from SecurityEvent e
            where (:type is null or e.type = :type)
              and (:sourceIp is null or e.sourceIp = :sourceIp)
              and (:username is null or e.username = :username)
            """)
    Page<SecurityEvent> search(@Param("type") EventType type,
                               @Param("sourceIp") String sourceIp,
                               @Param("username") String username,
                               Pageable pageable);

    long countByTypeAndSourceIpAndOccurredAtGreaterThanEqual(EventType type, String sourceIp, Instant since);

    boolean existsByTypeAndUsernameAndIdNot(EventType type, String username, Long excludedId);

    boolean existsByTypeAndUsernameAndSourceIpAndIdNot(EventType type, String username, String sourceIp,
                                                       Long excludedId);
}
