# Integration Guide

How a consuming service or frontend integrates with Spring IAM. Pick the
consumption mode that fits your latency and freshness needs, then wire the
minimal pieces below.

> Building a **browser SPA / admin UI**? See
> [FRONTEND_INTEGRATION.md](FRONTEND_INTEGRATION.md) for the response envelopes,
> the token-refresh rules, and permission-driven dynamic rendering.

---

## 1. Concepts you must hold

- **subject id** = the identity's UUID (`sub` claim). It is the universal key in
  assignments, deny rules, grants, and audit. Your service stores this, not the
  email.
- **permission key** = `domain.<resource-path>.action`, 3–6 segments
  (`invoice.invoice.approve`, `shop.order.insurance.create`). Your service owns
  its `domain`(s) and defines the keys.
- **scope** = where authority applies. If you don't use a hierarchy, everything
  lives at the seeded ROOT scope and you never think about it.
- **access token** = RS256 JWT, 15 min, verified locally via JWKS.
- **refresh token** = opaque; a `__Host-Refresh` cookie (web) or a body field
  (mobile). Never inspect it.

---

## 2. Choose a consumption mode

| Mode | How | Latency | Freshness | Use for |
|---|---|---|---|---|
| **Claims** | verify JWT, read `roles`/`perms` | 0 network | ≤ 15 min (TTL) | coarse gates, high-volume reads |
| **PDP** | `POST /api/v1/authorize` | 1 cached call | ≤ cache TTL | fine-grained, sensitive ops |
| **Hybrid** *(recommended)* | claims for reads, PDP for writes | mixed | mixed | most services |

---

## 3. Verify tokens locally (all modes)

Fetch the public keys once and cache them; re-fetch on an unknown `kid`.

```
GET {IAM}/.well-known/jwks.json   →   { "keys": [ { kty, kid, n, e, alg:"RS256" } ] }
```

Verify each incoming `Authorization: Bearer <token>`:

1. Resolve the key by the token header `kid`.
2. Verify RS256 signature, `exp`, and `typ == "access"`.
3. Read `sub` (subject id), `sid` (session), and `roles` / `perms` per your mode.
4. If the IAM issues per-app audiences (`APP_JWT_ALLOWED_AUDIENCES`), require
   `aud` to contain **your** app's audience, so a token minted for another app
   is refused here.

Any standard JWT library does this — no IAM SDK required, no shared secret.
Set `APP_JWT_CLAIMS_MODE=permissions` on IAM if you want `perms` embedded and
want to skip PDP calls entirely for simple apps.

**Revocation window:** local verification trusts the token until it expires
(≤ 15 min). If you need tighter revocation, call introspection (§6) or poll the
revocation feed on sensitive paths.

**Node** (`npm i jose`):

```js
import { createRemoteJWKSet, jwtVerify } from "jose";

const JWKS = createRemoteJWKSet(new URL(`${IAM}/.well-known/jwks.json`)); // caches, refetches on new kid

export async function verify(token) {
  const { payload } = await jwtVerify(token, JWKS, { algorithms: ["RS256"] /*, audience: "billing" */ });
  if (payload.typ !== "access") throw new Error("not an access token");
  return payload; // sub, sid, roles / perms
}
```

**Python** (`pip install "pyjwt[crypto]"`):

```python
import jwt

jwks = jwt.PyJWKClient(f"{IAM}/.well-known/jwks.json")  # caches keys

def verify(token: str) -> dict:
    key = jwks.get_signing_key_from_jwt(token).key
    # With per-app audiences, pass audience="billing" instead of turning the check off.
    claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("not an access token")
    return claims
```

**Go** (`github.com/golang-jwt/jwt/v5`, `github.com/MicahParks/keyfunc/v3`; Go 1.25+):

```go
jwks, err := keyfunc.NewDefault([]string{iam + "/.well-known/jwks.json"}) // refreshes in the background
// ...
claims := jwt.MapClaims{}
tok, err := jwt.ParseWithClaims(raw, claims, jwks.Keyfunc,
    jwt.WithValidMethods([]string{"RS256"}) /*, jwt.WithAudience("billing") */)
if err != nil || !tok.Valid || claims["typ"] != "access" {
    // 401
}
```

### 3.1 Sign-out cutoff (shared Redis)

Needs the IAM to run with `IAM_STORE=redis` (the default); with `IAM_STORE=memory`
there is no shared Redis to read, so use introspection or the revocation feed (§6).

If your service can read the IAM's Redis, you can close that window for
whole-account events without any HTTP call. Whenever the IAM ends **all** of an
identity's sessions — logout-all, password reset or change, admin set-password
(with session revocation), admin suspend/deactivate — it writes:

| Key | Value | TTL | Written by |
|---|---|---|---|
| `auth:revoked-before:<identityId>` | epoch millis | access-token lifetime + 5 min | the IAM only |

Reject an access token when `iat * 1000 <= value` for its `sub`. A missing key
means no cutoff. The IAM applies the same rule to its own endpoints. Because
`iat` has one-second precision, the IAM writes the last millisecond of the
second *before* the revoke, so a sign-in completed right after it is not
rejected; a token minted earlier in that same second is still caught on the
IAM's own endpoints by the session blacklist.

```java
boolean revoked(Claims c) {
    String cutoff = redis.opsForValue().get("auth:revoked-before:" + c.getSubject());
    return cutoff != null && c.getIssuedAt().getTime() <= Long.parseLong(cutoff);
}
```

Rules:

- **Read it, never write it.** The shared key signs the person out of every
  service. A service that wants to end only its own tokens for someone (its own
  ban, deletion, membership change) writes its own key, e.g.
  `auth:revoked-before:<service>:<identityId>`, and checks both.
- **Fail closed.** If Redis can't be read, treat the token as revoked.
- Single-session logout is not covered here — it blacklists the session id
  (`sid`); use introspection or the revocation feed (§6) for that.

---

## 4. PDP calls (fine-grained decisions)

Authenticate service→IAM calls with the internal API key
(`X-Internal-Api-Key: <key>`), or a per-service key if the service registry is
enabled.

```jsonc
POST {IAM}/api/v1/authorize
{
  "subject": "c3d9…",                      // from the user's token `sub`
  "permission": "invoice.invoice.approve",
  "resource": {
    "scopeId": "…",                         // required: the scope to check in (ROOT's id for global)
    "type": "invoice",                      // optional
    "id": "INV-7",                          // optional
    "metadata": { "amount": 9000 }          // optional, for ABAC policies
  },
  "context": { "additionalContext": { "mfa": true } } }   // optional

→ { "authorized": true, "reason": "allowed", "policyVersion": 4172, "auditId": "…" }
```

- **Lists**: `POST /api/v1/filter-resources { subjectId, permission,
  resourceType, resourceIds[≤500] }` → `{ allowed: [...] }`. One call instead of
  N.
- **Batch**: `POST /api/v1/authorize/batch` (≤ 50 items).
- **Bootstrap a UI**: `POST /api/v1/effective-permissions { subject, scopeId }`
  → the user's full permission set at a scope.
- **Debug**: `POST /api/v1/authorize/explain` returns the full pipeline trace
  (no audit written).

---

## 5. Register your permissions (service registry, optional)

With `iam.features.service-registry=true`, permissions live in your codebase and
sync on deploy — no manual seeding:

```jsonc
PUT {IAM}/api/v1/services/{yourServiceName}/permissions   // auth: your service API key
{ "permissions": [
    { "key": "invoice.invoice.create",  "description": "Create invoice" },
    { "key": "invoice.invoice.approve", "description": "Approve invoice" } ],
  "deprecateMissing": true }
→ { "created": 1, "unchanged": 1, "deprecated": 0 }
```

You may only sync domains your service owns. Keys are immutable — missing ones
get deprecated, never deleted.

---

## 6. Live token state (optional, flagged)

- `POST /api/v1/token/introspect { token }` → `{ active, sub, sid, exp, roles }`
  (internal callers) — for paths that can't tolerate the TTL revocation window.
- `GET /api/v1/token/revocations?since=<ISO>` → revoked session ids since a
  timestamp — for offline/edge consumers that poll and cache decisions locally.

---

## 6a. Account and grant APIs for your service (API key)

A resource server that onboards users itself can do it over its API key
(`X-Internal-Api-Key`), without an admin token:

```jsonc
POST {IAM}/api/v1/internal/accounts            // create; unverified LOCAL gets the verification email
{ "email": "ada@example.com", "passwordHash": "$2a$10$…", "verified": false }
→ 201 { "id": "…", "email": "ada@example.com", "emailVerified": false, "provider": "LOCAL", … }

POST {IAM}/api/v1/internal/provisioning/grants   // idempotent
{ "subjectId": "<identity uuid>", "roleId": "<your role>", "scopeId": "<your scope>" }
```

- Your own transaction failed after the account was created? `DELETE
  /api/v1/internal/accounts/{id}` discards it while it is still unused, so the
  address is not stuck.
- Mail your own verification link: `POST …/accounts/{id}/verification-token` →
  `{ token }`, then link to `/api/auth/verify-email?token=…`.
- "Confirm your password" screens: `POST …/accounts/{id}/verify-password
  { password }` → 204 or 401 (counts toward the lock).
- Reconcile: `GET …/provisioning/grants` lists only the grants made through
  this API; `DELETE …/provisioning/grants/{assignmentId}` revokes one.

The key is shared by every service, so IAM refuses what would let it reach
administration: no grants at ROOT or of system roles, and no password,
verification, deactivation or password-check on an account that holds
SuperAdmin or any ROOT role. See API_REFERENCE § 5.

---

## 7. Frontend integration

The end-user login flow:

1. `POST /api/auth/login {email, password}` → `{ data: { accessToken, expiresIn,
   identity } }`. The refresh token arrives as an HttpOnly cookie automatically.
2. Keep `accessToken` **in memory only** (never localStorage).
3. On any 401: `POST /api/auth/refresh` (no body; the cookie does the work) →
   new access token; retry the original request once; on failure, redirect to
   login.
4. Bootstrap capabilities: `GET /api/authz/me/scopes` (org switcher) and
   `GET /api/authz/me/permissions?scopeId=…` → drive nav/buttons off permission
   keys, **never** off role names.
5. Treat a 403 as a normal outcome: show a quiet notice and refetch the
   permission set.

OAuth login (when enabled) redirects back with `?code=…`; exchange it once:
`POST /api/auth/oauth/exchange { code }` → tokens. Tokens never appear in a URL.

**Several apps, one IAM.** List them in `APP_JWT_ALLOWED_AUDIENCES` (e.g.
`portal,billing`) and have each app ask for its own: `"audience": "billing"` in
the login body, `&audience=billing` on the OAuth start URL or on
`/api/auth/sso/authorize`. The token's `aud` is then `billing` for the life of
the session. Register each app in the service registry under the same name with
its `ownedDomains`, and `/api/authz/me/permissions` returns only that app's keys.

**Backend-for-frontend.** A server that forwards the browser's refresh cookie
can ask who is signed in with `GET /api/auth/whoami` → `{ data: { id, email,
displayName, emailVerified, mfaEnabled, roles } }`, or 401. It never rotates
the cookie, so it is safe on every request; mint access tokens with
`/api/auth/refresh` only when you need one.

The same BFF can run account self-service on the cookie: `POST
/api/auth/self/{change-password, mfa/setup, mfa/enable, mfa/disable, profile,
logout}`. Always send `Content-Type: application/json` (also on the bodiless
`mfa/setup` and `logout`); anything else is 415. Current password, TOTP codes and
the password policy apply exactly as on the bearer endpoints, and `self/logout`
ends only this session.

See [`UI_PLAN.md`](UI_PLAN.md) for the admin-console and permission-driven-UI
design.

---

## 8. Worked example — a service protecting an endpoint (hybrid)

```
// 1. On every request: verify the Bearer token via JWKS → get subjectId + roles.
// 2. Cheap read? gate locally on a role/perm claim.
// 3. Sensitive write? call the PDP:

if (method == GET) {
    require(tokenClaims.roles.contains("InvoiceViewer"));      // claims mode
} else if (action == "approve") {
    val d = iam.authorize(subjectId, "invoice.invoice.approve", // PDP mode
                          "invoice", invoiceId, scopeId, context);
    require(d.authorized);
}
```

Nothing in your service interprets scopes, hierarchy, or policies — IAM owns
all of it. Your code only knows permission-key strings.
