# Secure Auth Service

A security-focused Java authentication service demonstrating secure session lifecycle design with Spring Boot, PostgreSQL and Redis. **A portfolio implementation, not a production-ready identity provider.**

[![Java CI with Maven](https://github.com/rahimhashemi/secure-auth-service/actions/workflows/maven.yml/badge.svg?branch=master)](https://github.com/rahimhashemi/secure-auth-service/actions/workflows/maven.yml)

[Engineering case study](https://rahimhashemi.github.io/projects/secure-auth-service/) · [Refresh token rotation article](https://rahimhashemi.github.io/blog/refresh-token-rotation/) · [Detailed engineering guide](docs/engineering-guide.md)

## Key capabilities

- Short-lived JWT access tokens, hashed opaque refresh tokens, rotation and reuse detection.
- Revocable device sessions, session listing and selective logout.
- BCrypt passwords, TOTP MFA, one-time recovery codes and password-authenticated challenges.
- Email verification and password recovery through an encrypted transactional mail outbox.
- Shared Redis rate limits, audit events and versioned Flyway migrations.

## Architecture

A package-oriented modular monolith using Java 17, Spring Boot 4.1.2, Spring MVC, Spring Security, JPA, PostgreSQL and Redis.

```mermaid
flowchart LR
    Client --> Filters["Rate limit and JWT filters"]
    Filters --> API["Authentication and session APIs"]
    Filters --> Redis[("Redis")]
    Filters --> DB[("PostgreSQL")]
    API --> Services["Authentication, MFA and session services"]
    Services --> DB
    Services --> Outbox["Encrypted mail outbox"]
    Outbox --> Worker["Mail worker"]
    Worker --> SMTP
```

PostgreSQL is the authoritative session store. Redis provides shared rate limiting, not session persistence. See the [detailed architecture and sequence diagrams](docs/engineering-guide.md#architecture).

## Engineering decisions

| Decision | Benefit | Trade-off |
| --- | --- | --- |
| Modular monolith | Simple deployment and local transactions | Modules share a deployment lifecycle |
| Hashed opaque refresh tokens | Raw tokens are not stored | Persistent lookup and rotation required |
| Live PostgreSQL session checks | Revocation on the next authenticated request | Database lookup per authenticated request |
| User-row locking | Serializes session mutations across instances | Same-user operations contend for locks |
| Redis atomic rate limits | Shared abuse controls | Login and refresh fail closed on Redis failure |
| Encrypted transactional outbox | Durable email intent and retries | Worker and encryption-key management |
| Testcontainers | Tests against real infrastructure | Docker and image availability required |

## Quick start

Requires Docker Compose v2 and OpenSSL. Follow the [first-time secret setup](docs/engineering-guide.md#first-setup-persist-the-secrets) before starting; preserve existing secrets and database data.

```bash
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

Local API: http://localhost:8081 · Swagger: http://localhost:8081/swagger-ui.html · Mailpit: http://localhost:8025

Register, confirm the email in Mailpit, then log in. See [API examples](docs/engineering-guide.md#api-examples) and the [local runbook](docs/local-development.md).

## API overview

| Area | Operations |
| --- | --- |
| Authentication | Register, login, refresh, logout, logout-all |
| Account | Email verification, password recovery, /me |
| Sessions | List and revoke individual or other sessions |
| MFA | TOTP enrollment, challenge verification and recovery codes |

## Test evidence

CI runs Maven verification on Java 17 and 21 with PostgreSQL, Redis and Mailpit Testcontainers.

The [reviewed master run](https://github.com/rahimhashemi/secure-auth-service/actions/runs/47697486348) at commit `00bde338c524fa36d1dc717c917ea5503d2d3240` passed both Java build/test jobs; its separate dependency-graph submission job failed. The overall workflow was therefore unsuccessful. This is historical evidence, not a guarantee of current or production security.

```bash
bash mvnw -B clean verify
```

Coverage areas include refresh reuse/concurrency, session revocation, MFA challenges, recovery codes, email outbox, rate limits and migrations. See [test details](docs/engineering-guide.md#tests).

## Known limitations

No OAuth2/OIDC, step-up sessions or absolute session lifetime. Clients must serialize refresh requests. Live session checks incur database overhead. TLS, browser token storage, CSRF and deployment hardening need deployment-specific review. See [remaining limitations](docs/engineering-guide.md#remaining-limitations).

## Technical documentation

- [Detailed engineering and operating guide](docs/engineering-guide.md)
- [Session management](docs/session-management.md) and [session policy](docs/session-policy.md)
- [TOTP MFA](docs/totp-mfa.md) and [security hardening](docs/security-hardening.md)
- [Email verification](docs/email-verification.md) and [database migrations](docs/database-migrations.md)
- [Local development](docs/local-development.md), [routing and audit](docs/auth-routing-and-audit.md), [Spring Boot upgrade](docs/spring-boot-upgrade.md)
