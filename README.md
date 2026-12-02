# Sentinel
n[![CI](https://github.com/netzshalev/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/netzshalev/sentinel/actions/workflows/ci.yml)

A security monitoring backend in **Java 21 + Spring Boot 4**. Services push security events into it, a pluggable detection engine runs rules on every event, and analysts triage the resulting alerts through a JWT-secured REST API.

Sentinel monitors itself too: every login, lockout and token anomaly on its own auth module goes through the same detection pipeline. A brute-force attack on the analyst login raises an alert in Sentinel.

## Features

**Authentication & authorization**
- Registration and login with BCrypt password hashing
- Short-lived JWT access tokens (HS256, signed with Spring Security's Nimbus support, no third-party JWT library)
- Opaque refresh tokens, **rotated on every use** and stored only as SHA-256 hashes
- **Refresh-token reuse detection**: replaying a used token revokes all of the user's sessions and raises a CRITICAL alert
- Account lockout after 5 consecutive failed logins, with admin unlock
- Role-based access (`ANALYST`, `ADMIN`); machine clients authenticate separately with API keys
- Defences against username enumeration (identical error messages and BCrypt timing for unknown users)

**Detection & alerting**
- Event ingestion API for other services, authenticated per client by API key
- Pluggable rules: implement one interface and register a bean
- Built-in rules: brute force / password spraying, request flood, login from a new IP, account lockout, token reuse
- Alert **de-duplication**: an ongoing attack updates one alert's occurrence count instead of creating hundreds of alerts
- Alert lifecycle `OPEN → ACKNOWLEDGED → RESOLVED`, with assignment rules and optimistic locking

## Architecture

```mermaid
flowchart LR
    GW[External service<br/>e.g. gateway] -- "X-API-Key" --> ING[Ingest API]
    AUTH[Auth module<br/>login / refresh] -- internal --> SVC
    ING --> SVC[EventIngestionService]
    SVC --> DB[(Events)]
    SVC --> ENG[DetectionEngine]
    ENG --> R1[IpThresholdRule<br/>brute-force / flood]
    ENG --> R2[NewSourceIpLoginRule]
    ENG --> R3[EventTypeMatchRule<br/>lockout / token reuse]
    ENG --> AS[AlertService<br/>dedup]
    AS --> ADB[(Alerts)]
    AN[Analyst] -- "Bearer JWT" --> API[Alerts / Events API]
    API --> ADB
```

Code is organised **by feature**, not by layer:

```
com.sentinel
├── auth/        login, refresh rotation, token issuing
├── user/        user entity (owns its lockout rules), admin endpoints, bootstrap admin
├── security/    two filter chains (API key / JWT), JWT config, properties
├── events/      event model, ingestion, search
├── detection/   engine, rule interface, EventHistory port, rules/
├── alerts/      alert entity + lifecycle, triage API
└── common/      error handling (RFC 9457 ProblemDetail), paging, clock
```

### Design decisions

| Decision | Why |
|---|---|
| Rules depend on an `EventHistory` interface, not the JPA repository | Each rule is unit tested with a tiny stub, no database needed |
| `IpThresholdRule` and `EventTypeMatchRule` are generic and configured as several beans | Composition over near-duplicate classes; thresholds live in `application.yml` |
| Two separate `SecurityFilterChain`s | An API key can never reach analyst endpoints, and a user JWT can never inject events |
| The event `source` comes from the API key, not the request body | A client cannot impersonate another service |
| Client IP from `getRemoteAddr()`, never a raw `X-Forwarded-For` | That header is attacker-controlled; use `server.forward-headers-strategy` behind a trusted proxy |
| `noRollbackFor` on login/refresh transactions | A failed login must still persist the failure counter, the lock and the security event |
| Detection windows measured from the event's own timestamp | Deterministic, and correct for late-arriving events; future timestamps are rejected |
| All time comes from an injected `Clock` | Time-based logic is testable |

## Running it

Requirements: **JDK 21** and Maven, or IntelliJ IDEA (which includes Maven).

```bash
mvn spring-boot:run        # start on http://localhost:8080
mvn test                   # unit + integration tests
```

A bootstrap admin (`admin` / `change-me-admin-password`) and a demo API key are configured in `application.yml` for local use. Override them with the environment variables `SENTINEL_JWT_SECRET`, `SENTINEL_ADMIN_PASSWORD` and `SENTINEL_DEMO_API_KEY` anywhere real.

## API walkthrough

```bash
# 1. Register an analyst and log in
curl -X POST localhost:8080/api/auth/register -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"correct-horse-battery"}'

curl -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"correct-horse-battery"}'
# -> {"accessToken":"eyJ...","tokenType":"Bearer","expiresIn":900,"refreshToken":"..."}

# 2. A service reports 5 failed logins from one IP
for i in 1 2 3 4 5; do
  curl -X POST localhost:8080/api/ingest/events -H 'X-API-Key: dev-only-demo-api-key-change-me' \
    -H 'Content-Type: application/json' -d '{"type":"LOGIN_FAILURE","sourceIp":"203.0.113.50","username":"bob"}'
done

# 3. The analyst sees the alert, takes it and resolves it
curl localhost:8080/api/alerts?status=OPEN -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8080/api/alerts/1/assign -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8080/api/alerts/1/status -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"RESOLVED"}'
```

| Method | Path | Who |
|---|---|---|
| POST | `/api/auth/register`, `/login`, `/refresh`, `/logout` | public |
| POST | `/api/ingest/events` | API key |
| GET | `/api/events?type=&sourceIp=&username=` | analyst, admin |
| GET | `/api/alerts?status=&severity=&assignee=` | analyst, admin |
| GET | `/api/alerts/{id}` | analyst, admin |
| POST | `/api/alerts/{id}/assign` | analyst (self only), admin (anyone) |
| POST | `/api/alerts/{id}/status` | analyst, admin |
| GET | `/api/admin/users` | admin |
| POST | `/api/admin/users/{id}/unlock` | admin |

Errors use RFC 9457 `application/problem+json`.

## Adding a detection rule

```java
@Component
public class OffHoursAdminLoginRule implements DetectionRule {
    public String id() { return "off-hours-admin-login"; }

    public Optional<AlertCandidate> evaluate(SecurityEvent event, EventHistory history) {
        // return Optional.of(new AlertCandidate(...)) to raise an alert
    }
}
```

The engine picks it up automatically; no other code changes.

## Roadmap

- PostgreSQL + Flyway migrations, Docker Compose
- Asynchronous detection via Kafka (ingestion no longer waits on rules)
- MITRE ATT&CK technique tags on rules
- OpenAPI / Swagger UI
- Rate limiting on `/api/auth/login`
