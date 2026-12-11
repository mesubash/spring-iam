# Configuration

Every setting, its env var, and its default. Settings live in
`src/main/resources/application.yml`; override via environment variables
(docker-compose reads `.env`).

---

## Infrastructure

| Env var | Default | Purpose |
|---|---|---|
| `DB_HOST` | `localhost` | PostgreSQL host (compose overrides to `postgres`) |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_NAME` | `iam_db` | database name |
| `DB_USERNAME` / `DB_PASSWORD` | `postgres` / `postgres` | credentials |
| `JPA_DDL_AUTO` | `none` | Flyway owns the schema; `validate` to check entities in CI |
| `IAM_STORE` | `redis` | where sessions, one-time codes, revocations, rate limits and the authorization cache live: `redis`, or `memory` (no Redis; single instance only, state lost on restart) |
| `REDIS_HOST` | `localhost` | Redis host (compose overrides to `redis`); unused with `IAM_STORE=memory` |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_PASSWORD` | *(empty)* | Redis auth |
| `SERVER_PORT` | `8080` | HTTP port |

PostgreSQL needs the `uuid-ossp`, `ltree`, and `pgcrypto` extensions — the
migrations create them.

**`IAM_STORE=memory`** suits a single small deployment: it needs only PostgreSQL.
Run one instance only: a second instance would not see the first one's logouts,
rate-limit counters or MFA challenges. Other services can't use the shared-Redis
sign-out cutoff; they use introspection or the revocation feed instead.

---

## Keys & tokens (AuthN)

| Key (env) | Default | Purpose |
|---|---|---|
| `APP_JWT_SECRET` | *(random per boot)* | Signs OAuth state cookies and feeds the cookie-key fallback. Access tokens are RS256 from `signing_keys`, not this secret. Unset = a random secret per boot (logged): fine for one instance, set it when running several. |
| `APP_JWT_ISSUER` | `spring-iam` | `iss` claim on issued access tokens; tokens from any other issuer are rejected |
| `APP_JWT_AUDIENCE` | *(empty)* | optional `aud` claim; when set, tokens without it are rejected |
| `APP_JWT_ALLOWED_AUDIENCES` | *(empty)* | per-app audiences, comma list (e.g. `portal,billing`). Clients pick one with `audience` on login, OAuth start or SSO authorize; the session keeps it across refreshes; an unknown value is a `400`. Default when none is named: `APP_JWT_AUDIENCE`, else the first entry. The IAM accepts tokens for any of them (plus `APP_JWT_AUDIENCE`). Empty = off: tokens behave as with `APP_JWT_AUDIENCE` alone. |
| `IAM_KEY_ENCRYPTION_KEY` | *(empty)* | AES-GCM-encrypts signing private keys at rest. **Set in production** — unset stores them plaintext (logged loudly). |
| `IAM_COOKIE_KEY` | *(derived from `APP_JWT_SECRET`)* | Independent key for refresh-cookie encryption. Set it to decouple from the JWT secret. |
| `app.jwt.expiration` | `900000` (15 min) | access-token TTL (ms) |
| `app.jwt.refresh-expiration` | `604800000` (7 d) | session lifetime (ms) |
| `APP_JWT_CLAIMS_MODE` | `roles` | `minimal` \| `roles` \| `permissions` — how much authz data rides in the token |
| `iam.authn.session.max-per-identity` | `10` | active sessions per user before LRU eviction |
| `iam.authn.session.rotation-grace-seconds` | `60` | refresh retry window before a replay is treated as theft |
| `IAM_KEY_ROTATION_DAYS` | `90` | nightly job rotates the active signing key past this age (`0` = off) |
| `iam.authn.keys.rotation-cron` | `0 20 3 * * *` | when that check runs |

**Signing keys bootstrap themselves** on first start (an RSA-2048 key pair is
generated and stored, one key even when several replicas start together).
They rotate automatically (see `IAM_KEY_ROTATION_DAYS`) or on demand via
`POST /api/v1/keys/rotate` (SuperAdmin). A rotated key keeps verifying for an
hour, and every replica picks up the new active key within a minute.

---

## Cookies & CORS

| Env var | Default | Purpose |
|---|---|---|
| `app.jwt.refresh-token-cookie-name` | `__Host-Refresh` | refresh cookie name |
| `APP_COOKIE_SECURE` | `true` | `__Host-` cookies require Secure; set `false` only for plain-HTTP local dev (and rename the cookie) |
| `APP_COOKIE_DOMAIN` | *(empty)* | cookie domain (ignored for `__Host-` cookies) |
| `APP_JWT_ENCRYPT_COOKIES` | `true` | AES-GCM-encrypt the cookie value |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8080` | allowed origins |
| `APP_FRONTEND_URL` | `http://localhost:3000` | default OAuth redirect origin |
| `APP_ALLOWED_REDIRECT_URIS` | *(empty)* | OAuth and SSO redirect allowlist (empty ⇒ frontend origin only) |

---

## Single sign-on

`GET /api/auth/sso/authorize` sends codes only to `redirect_uri`s on the redirect allowlist above
(`APP_ALLOWED_REDIRECT_URIS` + `CORS_ALLOWED_ORIGINS`). See API_REFERENCE § Single sign-on.

| Property | Default | Purpose |
|---|---|---|
| `iam.sso.login-url` | `${app.frontend.url}/login` | login page for an authorize request without a usable session; gets `?continue=<authorize URL>` and must navigate there after sign-in |
| `iam.sso.consent-url` | *(empty)* | page that asks before an app origin gets its first SSO code; gets `?redirect_uri=…&continue=…`. Empty: no consent step |

The `continue` URL is built from the request URL, so behind a reverse proxy set
`server.forward-headers-strategy` so that it shows the public host.

---

## Service-to-service auth

| Env var | Default | Purpose |
|---|---|---|
| `IAM_INTERNAL_API_KEY` | *(empty)* | shared internal key for PDP calls; empty disables the single-key path |
| `IAM_JWT_SECRET` / `IAM_JWT_ISSUER` / `IAM_JWT_AUDIENCE` | *(empty)* | service-JWT verification (optional) |

With the service registry flag on, each service gets its own API key instead of
the shared one.

---

## Authorization engine

| Key | Default | Purpose |
|---|---|---|
| `iam.authorization.policy-mode` | `deny-only` | `deny-only` (ALLOW policies inert — policies only restrict) \| `required-allow` (positive gating; sharp edge — see AUTHZ_DESIGN §4.9) |
| `iam.authorization.cache.deny-rules-ttl` | `60` | deny cache seconds |
| `iam.authorization.cache.permissions-ttl` | `300` | permission-set cache seconds |
| `iam.authorization.cache.scope-ttl` | `3600` | scope containment cache seconds |
| `iam.authorization.cache.role-ttl` | `1800` | role-permission cache seconds |
| `iam.authorization.cache.policy-ttl` | `120` | policy candidate cache seconds |

---

## Feature flags (`iam.features.*`)

All default **false** — the baseline is plain RBAC + scopes + deny rules.
Discover live state at `GET /api/v1/meta/features`. Disabled features 404.

| Flag | Enables |
|---|---|
| `resource-grants` | per-instance ReBAC grants + `/api/v1/resource-grants` |
| `groups` | subject groups + `/api/v1/groups`; deny/assignments resolve subject ∪ groups |
| `service-registry` | per-service API keys + manifest sync (`/api/v1/services`) |
| `oauth2` | social login beans + endpoints (also requires an OAuth registration, see below) |
| `break-glass` | `/api/v1/break-glass` emergency elevation |
| `introspection` | `POST /api/v1/token/introspect` |
| `revocation-feed` | `GET /api/v1/token/revocations` |

### Enabling OAuth2

No client registration ships by default (so the app boots with zero OAuth
credentials). To turn it on: set `iam.features.oauth2=true` **and** provide a
registration via env — Google's provider endpoints are built in, so only the
client id/secret are needed:

```
SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_GOOGLE_CLIENT_ID=...
SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_GOOGLE_CLIENT_SECRET=...
```

---

## Account, rate limiting, integrity, audit

| Key | Default | Purpose |
|---|---|---|
| `iam.account.lockout.max-attempts` | `5` | failed logins before lockout |
| `iam.account.lockout.lockout-duration-minutes` | `30` | lockout duration |
| `iam.account.lockout.window-minutes` | `15` | sliding window: only failures this recent count toward a lockout |
| `IAM_MFA_ISSUER` | `spring-iam` | name shown in authenticator apps |
| `IAM_MFA_REQUIRED_ROLES` | *(empty)* | comma-separated roles that must use MFA (holders without it are sent to enrollment at login) |
| `IAM_PASSWORD_BREACH_CHECK` | `false` | reject passwords listed by Have I Been Pwned on register, reset, change, verify-and-setup and admin set (not generated ones). k-anonymity: only a 5-char SHA-1 prefix is sent. Needs outbound HTTPS to `api.pwnedpasswords.com`; fail-open (3 s timeout) |
| `iam.rate-limit.max-requests` | `10` | requests per IP per auth endpoint per window |
| `iam.rate-limit.refresh-max-requests` | `60` | `/api/auth/refresh` requests per session (refresh cookie) per window; cookieless calls count per IP |
| `iam.rate-limit.window-seconds` | `60` | rate-limit window |
| `iam.rate-limit.fail-mode` (`IAM_RATELIMIT_FAIL_MODE`) | `closed` | `closed` (reject when Redis is down) \| `open` (allow) |
| `iam.integrity.fail-on-error` | `false` | refuse startup on broken invariants |
| `iam.integrity.reconciliation-cron` | `-` | nightly closure/ltree drift check (`-` disables) |
| `iam.break-glass.webhook-url` (`IAM_BREAK_GLASS_WEBHOOK`) | *(empty)* | optional alert POST on break-glass grant |
| `iam.audit.partitioning.*` / `iam.audit.retention.*` | see yml | monthly partition create-ahead + retention |
| `logging.level.io.github.mesubash.iam.config.RequestLoggingFilter` | inherits (`INFO`+) | one access-log line per request (method, path, status, ms, client IP, Origin; never query strings, bodies, tokens or cookies; `/actuator`, `/docs` skipped). Set `WARN` to silence |

---

## Production checklist

- [ ] Set `IAM_KEY_ENCRYPTION_KEY` (encrypts signing keys at rest)
- [ ] Set `IAM_COOKIE_KEY` (independent from any JWT secret)
- [ ] Set `APP_JWT_SECRET` when running more than one instance
- [ ] Consider `IAM_MFA_REQUIRED_ROLES=SuperAdmin`
- [ ] Exactly one trusted reverse proxy in front: the client IP is the rightmost `X-Forwarded-For` hop
- [ ] Set a strong `IAM_INTERNAL_API_KEY` (or enable the service registry)
- [ ] `APP_COOKIE_SECURE=true` (default) behind HTTPS
- [ ] `iam.integrity.fail-on-error=true`
- [ ] Configure `APP_ALLOWED_REDIRECT_URIS` if using OAuth
- [ ] Enable audit partition + retention jobs; scrape `/actuator/prometheus`
- [ ] Replace `V5__example_seed.sql` with your own scopes/roles/admin
