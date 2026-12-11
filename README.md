# Spring IAM

Centralized **Identity & Access Management** (AuthN + AuthZ) as a reusable
template. Deploy it once as the authentication and authorization backbone for a
microservice fleet, a modular monolith, or a set of independent apps.

Every service asks IAM one question — **"Can subject S do permission P on
resource R at scope C under context X?"** — and IAM is the single source of
truth for the answer.

---

## What it does

**Authentication** — a central token issuer, not a gatekeeper.
- Password + OAuth2 (Google) login, email verification, account lockout,
  password/email change, reactivation.
- TOTP multi-factor authentication with recovery codes, required per role if
  you want, applied to social login too; tokens carry an `amr` claim.
- **RS256** access tokens (15 min) verified locally by consumers via
  **JWKS** — no shared secrets. Opaque rotating refresh tokens with per-device
  sessions and theft detection.
- Multi-device session management (list / revoke).

**Authorization** — a layered, deny-overrides decision engine.
- Permissions (`domain.resource.action`), roles + role hierarchy, and a
  **flexible scope tree** (levels are deployment-defined, not hardcoded).
- Deny rules (always win), ABAC assignment conditions, ABAC policies
  (ENFORCE/SHADOW), and per-instance resource grants (ReBAC).
- Every layer is **opt-in** via feature flags — the baseline is plain RBAC.
- Immutable, partitioned audit of every decision; Redis-cached for low latency.

---

## Quick start

```bash
# 1. Configure
cp .env.example .env          # edit secrets; defaults work for local dev

# 2. Start Postgres + Redis (+ the service)
docker compose up -d

# 3. Or run the service against local infra
./mvnw spring-boot:run

# 4. Explore
#    Swagger UI:  http://localhost:8080/docs
#    JWKS:        http://localhost:8080/.well-known/jwks.json
#    Health:      http://localhost:8080/actuator/health
```

Dev seed admin (from `V5__example_seed.sql`): `admin@example.com` /
`Admin@123!`. **Replace V5 for production.**

### Run the published image (no build, no Redis)

Each release publishes `ghcr.io/mesubash/spring-iam:<version>` (JVM) and
`:<version>-native` (native, smaller), for amd64 and arm64. For one small
deployment, this `docker-compose.yml` is all you need:

```yaml
services:
  postgres:
    image: postgres:16-alpine
    environment: { POSTGRES_PASSWORD: change-me, POSTGRES_DB: iam_db }
    volumes: [iam_db:/var/lib/postgresql/data]
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres"]
      interval: 2s
      retries: 30
  iam:
    image: ghcr.io/mesubash/spring-iam:latest-native
    depends_on:
      postgres: { condition: service_healthy }   # the native image starts faster than Postgres
    restart: unless-stopped
    ports: ["8080:8080"]
    environment:
      DB_HOST: postgres
      DB_PASSWORD: change-me
      IAM_STORE: memory   # single instance, no Redis; use redis + REDIS_HOST to scale out
      # For production also set the secrets listed in .env.example
      # (IAM_KEY_ENCRYPTION_KEY, IAM_COOKIE_KEY, IAM_INTERNAL_API_KEY, ...).
volumes:
  iam_db:
```

Each release also attaches the API spec (`openapi.json`), so you can generate a
typed client for any language. To verify tokens from Node, Python or Go, see
[the integration guide](docs/INTEGRATION_GUIDE.md#3-verify-tokens-locally-all-modes).

---

### Native image (small footprint)

For small deployments, build a GraalVM native executable instead of the JVM image:

```bash
docker build -f Dockerfile.native -t spring-iam:native .   # ~7 min, needs ~12 GB RAM for Docker
```

Measured on the same host against the same Postgres and Redis:

| | JVM image | Native image |
|---|---|---|
| Image size | 189 MB | 109 MB |
| Startup | ~4.5 s | ~0.6 s |
| Memory, idle | ~600–700 MB | ~130 MB |
| Memory, after load | ~950 MB | ~450 MB |
| `/api/v1/authorize` throughput | ~1,000–1,200 req/s | ~1,000 req/s |

Limitation: `iam.features.oauth2` is fixed when the native image is built (it is
off by default). To offer Google login from a native image, build it with the flag on.

If you add code that uses reflection (new libraries, `@JdbcType`, proxied beans), register
it in `config/NativeHints.java`, or re-run the GraalVM tracing agent and update
`META-INF/native-image/io.github.mesubash/spring-iam-agent/`.

---

## Ready-made frontends

IAM is API-only. Two companion apps are built against this API, each with a live demo that needs no backend:

| App | For | Demo |
| --- | --- | --- |
| [accounts-portal](https://github.com/mesubash/accounts-portal) | Sign-in pages for your users: sign up, email verification, password reset, TOTP with recovery codes, Google, SSO hand-off | [accounts-portal.vercel.app](https://accounts-portal.vercel.app) |
| [access-control-hub](https://github.com/mesubash/access-control-hub) | Admin console: users, roles, scopes, policies, audit log, and a step-by-step view of each decision | [access-control-console.vercel.app](https://access-control-console.vercel.app) |

```bash
git clone https://github.com/mesubash/accounts-portal && cd accounts-portal
bun install
IAM_URL=http://localhost:8080 bun run dev     # http://localhost:3000
```

Set `APP_FRONTEND_URL` to the portal's address so SSO sends signed-out users there.
Prefer your own UI? Build it against `/api/auth/**` and `/api/v1/**` the same way.

---

## Core concepts

| Concept | Meaning |
|---|---|
| **Permission** | Immutable key `domain.<resource-path>.action` (3–6 segments) |
| **Role** | Named bundle of permissions; says *what*, never *where* |
| **Scope** | Node in a deployment-defined org tree; grants flow down |
| **Assignment** | subject × role × scope (+ optional conditions/expiry) |
| **Deny rule** | Explicit override; always wins; wildcards + expiry |
| **Policy** | ABAC condition tree (ALLOW/DENY, ENFORCE or SHADOW) |
| **Resource grant** | Per-instance permission — "share X with Y", no role |

---

## Using it as a template

1. Keep migrations `V1`–`V4` (core schema + platform permissions + system roles).
2. Replace `V5__example_seed.sql` with your scopes, permissions, roles, and admin.
3. Configure `.env` (see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)).
4. Turn on only the feature flags you need — everything defaults to the simple
   baseline.
5. Integrate services per [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md).

---

## Documentation

| Document | What's in it |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Current-state overview of both modules |
| [docs/API_REFERENCE.md](docs/API_REFERENCE.md) | Every endpoint, auth, request/response |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | All env vars and feature flags |
| [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) | How to consume IAM (claims / PDP / hybrid) |
| [docs/AUTHZ_DESIGN.md](docs/AUTHZ_DESIGN.md) | Authorization engine — deep design spec |
| [docs/AUTHN_DESIGN.md](docs/AUTHN_DESIGN.md) | Token issuer — deep design spec |
| [docs/UI_PLAN.md](docs/UI_PLAN.md) | Admin console + frontend SDK plan |
| [docs/FUTURE_ENHANCEMENTS.md](docs/FUTURE_ENHANCEMENTS.md) | Deferred features with trigger conditions |
| [CHANGELOG.md](CHANGELOG.md) | Release notes and upgrade notes |
| [web/README.md](web/README.md) | `iam-console` — standalone React frontend (separate build/deploy) |

---

## Tech stack

Spring Boot 4 · Java 21 · PostgreSQL 16 (ltree/closure/partitions) · Redis ·
Flyway · RS256 JWT + JWKS · OpenAPI/Swagger · Micrometer/Prometheus · Maven.

## License

[MIT](LICENSE) © Subash Singh Dhami
