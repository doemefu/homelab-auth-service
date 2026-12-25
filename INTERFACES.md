# homelab-auth-service — Interfaces

This document describes how external services, applications, and clients interact with `homelab-auth-service`.

---

## Interface Types

The auth-service exposes **three types of interfaces**:

1. **OIDC Protocol Endpoints** — For OIDC-compatible clients (furchert-ch, LiteLLM, device-service Swagger UI)
2. **REST API** — For programmatic user management (admin operations)
3. **JWKS Endpoint** — For service-to-service token validation

---

## 1. OIDC Client Integration

### Standard OIDC Configuration

All OIDC clients should use the following configuration:

| Parameter | Value |
|-----------|-------|
| **Discovery URL** | `https://auth.furchert.ch/.well-known/openid-configuration` |
| **Issuer** | `https://auth.furchert.ch` |
| **Authorization Endpoint** | `https://auth.furchert.ch/oauth2/authorize` |
| **Token Endpoint** | `https://auth.furchert.ch/oauth2/token` |
| **UserInfo Endpoint** | `https://auth.furchert.ch/userinfo` |
| **JWKS URI** | `https://auth.furchert.ch/oauth2/jwks` |
| **End Session Endpoint** | `https://auth.furchert.ch/connect/logout` |

### Supported Grant Types

| Grant Type | Supported | Notes |
|------------|-----------|-------|
| Authorization Code | ✅ Yes | With PKCE required |
| Refresh Token | ✅ Yes | Issued automatically |
| Client Credentials | ✅ Yes | IoT device clients (§8), `device-service` (`clients:admin`) and `furchert-ch` (`netmon:read`, `analytics:write`, `analytics:read`, §2) |
| Password | ❌ No | Not supported |

### Required Scopes

- `openid` (required)
- `profile` (recommended)
- `email` (recommended)

### Service scopes

`netmon:*`, `analytics:*`, `login-events:*` and `clients:admin` are service scopes:
they are issued **only through `client_credentials`** (#143).

- Requesting one at `/oauth2/authorize` returns an error redirect to the client's
  `redirect_uri` with `error=invalid_scope`, before login and consent.
- A token request of any other grant (`authorization_code`, `refresh_token`, …)
  whose authorization holds a service scope is refused with `400 invalid_grant`;
  the user signs in again with OIDC scopes only. A refresh that narrows the scopes
  to non-service scopes (`scope=openid profile email`) is accepted.
- The list lives in one place (`ServiceScopes`); a new service scope must be added
  there and here.

### Token Response

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid profile email",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4..."
}
```

### Consent

Clients with `require-authorization-consent: true` show a consent page after login;
today these are `claude-mcp-hub` and `claude-club-mcp`. Every other client signs in without one.

- **Storage.** The decision is stored in `oauth2_authorization_consent`: client, username,
  granted scopes, `created_at` (first grant) and `updated_at` (latest decision; Flyway V8).
  It survives restarts. When the stored scopes cover the request, no consent page is shown;
  otherwise it appears again with the stored scopes pre-selected.
- **Deleted when** the user denies every scope, the user's password is reset, the username
  changes, the user's role changes, the user is set to `INACTIVE` or deleted, the client is deleted, or an operator
  revokes it (`DEPLOYMENT.md`). There is no purge job. After a deletion the consent page is
  shown again at the next authorization.
- **Privacy.** Rows contain the username and the granted scopes, no secrets; they appear in
  database dumps and snapshots like `users`. Each decision writes one INFO log line with
  the client id, the scopes and the action, never the username.

### ID Token Claims

Standard OIDC claims plus custom claims:

```json
{
  "sub": "username",
  "name": "username",
  "email": "user@example.com",
  "role": "ADMIN",
  "iss": "https://auth.furchert.ch",
  "aud": "client-id",
  "iat": 1714234567,
  "exp": 1714235467
}
```

The `role` claim contains the user's role (`USER` or `ADMIN`). If the role in the `users` table differs from the role at sign-in, the token gets `USER` until the user signs in again.

### When a New Sign-In Is Required

A sign-in stands for the account until the password is reset, the username, role or status changes, or the user is
deleted. An e-mail change does not count. Afterwards, for every client:

- `/oauth2/authorize` leads to `/login`, also from a browser that is still signed in here and from an open consent page.
- The token endpoint answers `400 invalid_grant` for a code or refresh token from the earlier sign-in.
- `/userinfo` answers `401 invalid_token`, and the admin API (§4) `401`, for an access token from before the change.
- **Other resource servers accept an access token that is already issued until it expires** (15 minutes by default, 10
  for `claude-mcp-hub` and `claude-club-mcp`), because they check it without asking this service.

A sign-in belongs to the account, not to the username, also when the name is given to another user. A login session here
also ends 12 hours after the password was entered, or after 30 minutes without a request. For clients with a user
allowlist, the allowlist is checked at the authorization request and again when the code is exchanged, not on refresh.

### Access Token Audience

`aud` of an access token names the client that requested it **and** the services the token is for (contract:
infrastructure `docs/054-access-token-audiences.md`, #101). ID tokens keep `aud` = client id.

| Token | `aud` |
|---|---|
| `furchert-ch`, signed-in user | `furchert-ch`, `https://auth.furchert.ch/api/v1`, `https://device.furchert.ch` |
| `furchert-ch`, scope `netmon:read`, `analytics:write` or `analytics:read` | `furchert-ch`, `https://data.furchert.ch` |
| `device-service`, scope `clients:admin` | `device-service`, `https://auth.furchert.ch/api/v1` |
| `data-service`, scope `login-events:read` | `data-service`, `https://auth.furchert.ch/api/v1` |
| `litellm`, `device-service` sign-in, IoT device clients, any token without a mapped scope | the client id only |
| `claude-mcp-hub`, `claude-club-mcp` | their own server only, without the client id (§2) |

- The values are identifiers, compared exactly; they need not resolve. `https://data.furchert.ch` has no DNS record.
- One value is serialised as a string, several as an array; accept both.
- A service requires its own audience, never a client id; auth-service (`/api/v1/**`), device-service and data-service
  do. The client id stays in `aud`, but do not build checks on it.
- Configuration: `app.oidc.scope-audiences` maps a service scope to a service, `user-token-audiences` lists the
  services of a client's user tokens (§2). Both are read at every token issue, so a change needs no migration and
  reaches a signed-in user with the next refresh.

### UserInfo Response

```json
{
  "sub": "username",
  "name": "username",
  "email": "user@example.com",
  "role": "ADMIN"
}
```

Note: The `role` claim in UserInfo is **not** prefixed with `ROLE_`. It follows the same rule as in the tokens: `USER`
when the role differs from the one at sign-in. If the sign-in no longer stands for the account, the answer is
`401 invalid_token` ("When a New Sign-In Is Required" above).

### RP-Initiated Logout

```
GET /connect/logout?id_token_hint=<id_token>&post_logout_redirect_uri=<registered URI>
```

- `id_token_hint` is **required** and must resolve to a stored authorization:
  - Authorizations are purged by `TokenCleanupScheduler` roughly 7 days after login (the
    refresh-token TTL).
  - An ID token issued in a different IdP browser session (`sid` mismatch) is rejected.
  - A passkey confirmation or a second sign-in in the same browser session changes the session id, so a
    logout with an ID token issued before it ends the IdP session but lands on `/login?logout` instead of
    the `post_logout_redirect_uri`.
- On success: the IdP session is ended and the browser is redirected to the registered
  `post_logout_redirect_uri`.
- On error (the hint does not resolve, for example because its authorization row has been purged):

  | Hint | Signed in at the IdP | Answer |
  |------|----------------------|--------|
  | missing, or not signed by this server | yes or no | `400` error page, session unchanged |
  | signed by this server | no | redirect to `/login?logout` |
  | an ID token (also an expired one) whose `sub` is the signed-in user | yes | the IdP session ends, redirect to `/login?logout` |
  | an ID token of another user, or a token of another type | yes | `400` error page, session unchanged |

  The redirect never goes to the requested URI, which cannot be validated against the registered client without
  a resolvable hint.
- RPs whose own session outlives ~7 days (e.g. furchert-ch's 30-day sliding Auth.js
  session) should expect the `/login?logout` landing in that case, not an error page,
  unless another user is signed in at the IdP (`400` page).
- **ID tokens are never valid bearer tokens.** `id_token_hint` at this endpoint is the
  only use of an ID token that this IdP accepts. RPs may therefore pass the ID token in the
  logout redirect URL: furchert-ch does this, and the hint then also shows up in browser
  history and IdP logs (furchert-ch `DEPLOYMENT.md` § "Federated logout — id_token exposure
  (#79)"). That is safe only while every resource server refuses ID tokens.
  - `/api/v1/**` here answers `401` for any token with an `azp` claim (§4 "Authentication").
  - Every other resource server that trusts this IdP must do the same (§3 "Reject ID tokens").
  - Fleet invariant: doemefu/furchert-ch#199. device-service enforces it since
    doemefu/homelab-device-service#115.
  - Guard tests here: `IdTokenRejectingValidatorTest`, `JwtDecoderIdTokenTest`,
    `IdTokenBearerRejectionTest`.

---

## 2. Client-Specific Integration Guides

### Grafana and Home Assistant

No OIDC clients: neither application is configured for OIDC login against this IdP. The former
`grafana` and `homeassistant` client registrations were removed (#154); see `DEPLOYMENT.md`
§ "Removed grafana and homeassistant clients" (Flyway V11 deletes the stored rows).

### n8n

No OIDC client: the n8n community edition cannot use OIDC (an enterprise feature), so n8n uses its own
local login. The former `n8n` client was removed by Flyway V9.

### LiteLLM

LiteLLM reads its SSO settings from environment variables only, not from its config file. The deployed values
are in doemefu/homelab `cluster/apps/litellm/deployment.yaml`:

```yaml
env:
  - name: GENERIC_CLIENT_ID
    value: "litellm"
  - name: GENERIC_CLIENT_SECRET            # plaintext secret, from the Secret litellm-secrets
    valueFrom:
      secretKeyRef:
        name: litellm-secrets
        key: LITELLM_OIDC_CLIENT_SECRET
  - name: GENERIC_AUTHORIZATION_ENDPOINT
    value: "https://auth.furchert.ch/oauth2/authorize"
  - name: GENERIC_TOKEN_ENDPOINT
    value: "https://auth.furchert.ch/oauth2/token"
  - name: GENERIC_USERINFO_ENDPOINT
    value: "https://auth.furchert.ch/userinfo"
  - name: PROXY_BASE_URL                   # makes the redirect URI https://ai.furchert.ch/sso/callback
    value: "https://ai.furchert.ch"
  - name: GENERIC_CLIENT_USE_PKCE          # PKCE is required for every authorization_code client
    value: "true"
  - name: GENERIC_ROLE_MAPPINGS_GROUP_CLAIM
    value: "role"
  - name: GENERIC_ROLE_MAPPINGS_ROLES
    value: "{'proxy_admin': ['ADMIN']}"
  - name: GENERIC_ROLE_MAPPINGS_DEFAULT_ROLE
    value: "internal_user_viewer"
```

Role mapping (doemefu/homelab#303): at every SSO login LiteLLM reads the `role` claim from `/userinfo` and
stores the mapped role: `ADMIN` becomes `proxy_admin`, everyone else `internal_user_viewer`. Add or remove the
three `GENERIC_ROLE_MAPPINGS_*` variables together; an incomplete or malformed set can
break every LiteLLM SSO login.

### device-service (Spring Boot)

device-service uses Spring Security OAuth2 Client. In `application.yaml`:

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          auth-service:
            client-id: device-service
            client-secret: ${DEVICE_SERVICE_CLIENT_SECRET}
            authorization-grant-type: authorization_code
            scope: openid,profile,email
            redirect-uri: "https://device.furchert.ch/login/oauth2/code/device-service"
        provider:
          auth-service:
            issuer-uri: https://auth.furchert.ch
```

For token validation (resource server config):

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://auth.furchert.ch
          jwk-set-uri: http://auth-service.apps.svc.cluster.local:8080/oauth2/jwks
```

The client accepts only the production redirect URI above (#106; existing rows: Flyway V12). A device-service
running on `localhost` cannot use this client for its Swagger UI login; the live API docs are at
`https://device.furchert.ch/swagger-ui.html`.

### furchert-ch — redirect URIs

| | Production | Local development |
|---|---|---|
| Redirect URI | `https://furchert.ch/api/auth/callback/furchert-ch` | `http://localhost:3000/api/auth/callback/furchert-ch` |
| Post-logout redirect URI | `https://furchert.ch` | `http://localhost:3000` |

The `localhost` entries are accepted (owner decision 2026-12-22, #106): there is a single developer, the client has a
secret, and PKCE is mandatory. Move them to a separate development client if that changes.

### furchert-ch — service token for data-service (`netmon:read`)

The `furchert-ch` client has `authorization_code` + `refresh_token` (dashboard SSO)
**and** `client_credentials`, with the extra scope `netmon:read`. furchert-ch uses
it server-side to call the data-service network-monitoring API
(contract: `../docs/060-network-monitoring.md` §7.5). No new secret: the request
uses the existing furchert-ch client secret.

```bash
printf 'user = "furchert-ch:%s"\n' "$OIDC_CLIENT_SECRET" | curl -s -K - \
  -d 'grant_type=client_credentials&scope=netmon:read' \
  http://auth-service.apps.svc.cluster.local:8080/oauth2/token
```

Transport: this call is cluster-internal plain HTTP, the same path as every other
in-cluster call to auth-service (TLS terminates at the Cloudflare edge), so the
client secret crosses the cluster pod network as Basic auth. The NetworkPolicy
`apps/auth-service` limits who can reach :8080 ("Important Notes", item 5, "Client IP").

The access token carries `sub=furchert-ch`, `aud` = `furchert-ch` and
`https://data.furchert.ch`, and `scope=["netmon:read"]`, with no `role` and no `device_id` claim. Only explicitly
requested scopes are granted, and a client without `netmon:read` gets
`400 invalid_scope`. Existing databases receive the grant and scope through Flyway
`V6__furchert_ch_client_credentials.sql`; fresh databases get them from
`application.yaml` via the seeder.

### furchert-ch — service tokens for web analytics (`analytics:write`, `analytics:read`)

The `furchert-ch` client also holds the scopes `analytics:write` and
`analytics:read` for `client_credentials` service tokens to the data-service
web-analytics API (contract: `../docs/100-web-analytics.md` §11). No new client
and no new secret: the request uses the existing furchert-ch client secret, with
the same cluster-internal transport as the `netmon:read` token above.

| Scope | Used by (furchert-ch) | Checked by (data-service) |
|-------|-----------------------|---------------------------|
| `analytics:write` | forward queue | `POST /api/webanalytics/events` |
| `analytics:read` | `/dashboard/analytics` | `GET /api/webanalytics/*` |

data-service accepts a token only with its own audience `https://data.furchert.ch`
**and** the scope; a token with a `role` claim gets `403`.

```bash
printf 'user = "furchert-ch:%s"\n' "$OIDC_CLIENT_SECRET" | curl -s -K - \
  -d 'grant_type=client_credentials&scope=analytics:write' \
  http://auth-service.apps.svc.cluster.local:8080/oauth2/token
```

furchert-ch requests exactly one scope per token (one token for `netmon:read`,
one for `analytics:write`, one for `analytics:read`) and never combines them.
The access token carries `sub=furchert-ch`, `aud` = `furchert-ch` and
`https://data.furchert.ch`, and `scope=["analytics:write"]` or `scope=["analytics:read"]`, with no `role` and no
`device_id` claim; a client without the scope gets `400 invalid_scope`. Existing
databases receive the scopes through Flyway `V10__furchert_ch_analytics_scopes.sql`;
fresh databases get them from `application.yaml` via the seeder.

### data-service — login-event pull (`login-events:read`)

auth-service keeps a transient outbox of form-login attempts that data-service pulls
(network monitoring NM-4; contract: `../docs/060-network-monitoring.md` §7.6, §9, §10).
auth-service makes no outbound call: data-service pulls, auth-service only exposes.

**Client.** `data-service`, grant `client_credentials` only, scope `login-events:read`,
no redirect URIs. It is seeded from `application.yaml` on the first boot where its
secret is set; while the secret is blank the seeder skips it.

```bash
printf 'user = "data-service:%s"\n' "$AUTH_CLIENT_SECRET" | curl -s -K - \
  -d 'grant_type=client_credentials&scope=login-events:read' \
  http://auth-service.apps.svc.cluster.local:8080/oauth2/token
```

**Endpoint.** `GET /api/v1/login-events?after=<id>&limit=<n>`

| Parameter | Default | Rule |
|---|---|---|
| `after` | `0` | id cursor, `>= 0`; returns rows with `id > after` |
| `limit` | `500` | `1..1000`, otherwise `400` |

- Requires `SCOPE_login-events:read` via method security. A user token, including one
  with `role=ADMIN`, gets `403`; no token gets `401`.
- Returns `503` while the feature is disabled (see Configuration below). The scope
  check runs first, so an unscoped caller still gets `403`.
- Rows younger than 10 s are not served yet, so ids whose transaction commits late
  are never skipped. Pass `nextAfter` back as `after`, and fetch again at once while
  `hasMore` is true.
- Responses carry Spring Security's default `Cache-Control: no-cache, no-store`.

```json
{ "events": [ {"id": 1234, "eventId": "0b6f…", "occurredAt": "2026-09-23T21:00:00.123Z",
               "outcome": "failure", "clientIp": "203.0.113.7", "ipSource": "cf-connecting-ip",
               "usernameHmac": "<64 hex>", "subject": null, "userAgent": "…"} ],
  "nextAfter": 1234, "hasMore": false }
```

| Field | Meaning |
|---|---|
| `outcome` | `success`; `locked` = the account is not `ACTIVE` (checked before the password); `failure` = anything else |
| `clientIp`, `ipSource` | `CF-Connecting-IP` when it holds a valid IP literal (`cf-connecting-ip`), else the request's remote address (`remote-addr`). Tomcat's RemoteIpValve can already derive the remote address from `X-Forwarded-For`, so both are header-derived; they are trusted only from the callers the NetworkPolicy admits ("Important Notes", item 5, "Client IP"). `clientIp` is `null` when neither is a valid IP. |
| `usernameHmac` | Lowercase hex `HMAC-SHA256(LOGIN_EVENT_HMAC_KEY, lowercase(trim(submitted username)))` when that name belongs to an existing account (compared without case; a new or renamed account counts after at most 1 s), so failures can be matched to the successes of the same account. For any other submitted name it is the HMAC of a fresh random value: same format, different for every event, not usable for grouping. When a read of the account names fails, the names of the last successful read stay in use; until the first successful read after a start, every `failure` gets the random value. The key never leaves auth-service. |
| `subject` | Plaintext username, set **only** for `success` |
| `userAgent` | Truncated to 512 characters; `null` when absent |

Absent values are `null`, never omitted. Only form logins on `/login` are recorded;
bearer-token and OAuth2 client authentications are not.

**Capture and retention.** The Spring Security authentication event listener captures
the request data on the login thread and hands it to one bounded background writer.
When its queue is full the event is dropped with a rate-limited WARN, so a login never
fails or slows down because of telemetry. `failure` and `locked` events also have budgets:

| Budget | Per minute | Burst |
|---|---|---|
| Each client network (IPv4 address or IPv6 /64) | 30 | 60 |
| Names of existing accounts (including `locked`), all networks together | 15 | 300 |
| Names without an account, all networks together | 30 | 300 |

What is over a budget is dropped and counted per reason in the same WARN. These events use
at most three quarters of the queue; the rest stays free for `success`, which has no budget.
Every 10 minutes rows whose `recorded_at` is older than 72 h are purged, then the oldest
`failure` and `locked` rows above 200 000 (the default budgets allow at most 195 000 in 72 h
without a restart; each restart allows up to 600 more); `success` rows always stay for the
72 h. Counts of `failure` and `locked` events are therefore a lower bound. Privacy: log lines
never contain IPs, usernames or user agents, but `homelabdb` dumps and Longhorn snapshots
capture up to 72 h of outbox rows.

**Configuration.**

| Env | Kubernetes Secret key (`homelab-auth-secrets`) | SOPS variable (owner) |
|---|---|---|
| `DATA_SERVICE_CLIENT_SECRET` | `data-service-client-secret`, value `{noop}<plaintext>` (deprecated, logged as a WARN; target `{bcrypt}` via homelab#154) | `auth_service_data_service_client_secret` (data-service uses the plain value) |
| `LOGIN_EVENT_HMAC_KEY` | `login-event-hmac-key`, at least 32 characters, e.g. `openssl rand -hex 32`; the keys for known devices and known client secrets are derived from it (Important Notes 5) | `auth_service_login_event_hmac_key` |

Both env vars are **optional**, and `k8s/deployment.yaml` wires them with
`optional: true`. auth-service is Flux-auto-deployed on merge and is the sole IdP, so a
missing Secret key must never stop the pod. While either is missing or the key is too
short, the app starts normally, does not seed `data-service`, records nothing, answers
`503` on the endpoint, and logs one WARN naming the missing variable. Enabling it takes
the SOPS variables, a playbook 59 run that creates the Secret keys, and an auth-service
restart. Rotating the HMAC key breaks HMAC continuity with events already stored in
data-service. Other settings live under `app.login-events.*`: `ttl` 72h, `settle` 10s,
`queue-capacity` 1000, `network-failures-per-minute` 30, `network-failure-burst` 60,
`account-failures-per-minute` 15, `account-failure-burst` 300,
`unknown-name-failures-per-minute` 30, `unknown-name-failure-burst` 300,
`max-failure-rows` 200000, `default-limit` 500, `max-limit` 1000, and `purge-cron`, which
runs every 10 minutes.

### claude-mcp-hub — MCP hub connector (audience-bound tokens)

The claude.ai custom connector for the MCP hub signs in through this client. Its tokens
are for the hub only. Contract: `../docs/080-mcp-hub.md` §4 and ADR
`../docs/adr/0003-mcp-hub-authorization.md`; issue `#107`, Epic `doemefu/homelab#168`.

**Registration.**

| Setting | Value |
|---|---|
| Client id / type | `claude-mcp-hub`, confidential |
| Grants | `authorization_code`, `refresh_token` (no `client_credentials`) |
| Redirect URIs | `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`; no post-logout redirect URIs |
| Client authentication | `client_secret_post` and `client_secret_basic` |
| PKCE | required, `S256` |
| Scopes | `mail:read`, `calendar:read` only (`openid` is refused with `invalid_scope`) |
| Consent | required: the consent page lists both scopes; the decision is stored (§1 "Consent") |
| Owner-only rule | Only usernames in `CLAUDE_MCP_HUB_ALLOWED_USERS` get a code. Exact, case-sensitive match with the stored username (the token's `sub`); blank entries are ignored; empty or unset rejects everyone (fail closed). Checked on authorization requests only, before the consent page; refresh is not affected. A rejected request ends with an `access_denied` error redirect |
| Access-token lifetime | 10 minutes |
| Refresh token | 7 days, rotated on every refresh (sliding); a superseded refresh token gets `invalid_grant` |

**Token shape.**

| Part | Value |
|---|---|
| Header `typ` | `at+jwt` |
| `aud` | exactly `https://mcp.furchert.ch/mcp` (a single audience is serialised as a string) |
| `client_id` | `claude-mcp-hub` |
| `scope` | the granted scopes (`mail:read`, `calendar:read`) |
| `role`, `device_id` | never present |
| ID token | none is issued |

**`resource` parameter (RFC 8707).** Allowed value: `https://mcp.furchert.ch/mcp`, exact
match. A different value (including a trailing-slash variant) or several values of which
one is not allowed: `400 invalid_target` on code exchange and refresh, an
`invalid_target` error redirect on `/oauth2/authorize`. An absent `resource` is fine. The
audience comes from configuration; the received value is never copied into the token. A
rejected value is logged at WARN (control characters replaced, truncated to 200
characters).

Tokens of this client are intended for the MCP hub only.

**Configuration drift.** The registered-client row of `claude-mcp-hub` carries the client
setting `settings.client.homelab.audience-bound`. While this setting is present, the
identity provider issues codes and tokens for the client only if its `app.oidc.clients[]`
entry with `access-token-audience` is configured; otherwise authorization requests end
with `access_denied` and token requests with `unauthorized_client`. Remove the client as
described in `DEPLOYMENT.md` ("Remove or rename the claude-mcp-hub client") before
removing or renaming its entry.

**Configuration.**

| Env | Kubernetes Secret key (`homelab-auth-secrets`) | SOPS variable (owner) |
|---|---|---|
| `CLAUDE_MCP_HUB_CLIENT_SECRET` | `claude-mcp-hub-client-secret`, value `{bcrypt}` hash with cost 10 | `auth_service_claude_mcp_hub_client_secret` |
| `CLAUDE_MCP_HUB_ALLOWED_USERS` | `claude-mcp-hub-allowed-users`, comma-separated usernames, exact spelling | `auth_service_claude_mcp_hub_allowed_users` |

Both env vars are **optional** (`optional: true` in `k8s/deployment.yaml`) and read at
start-up. While the secret is blank the seeder skips the client; while the allowlist is
empty every authorization request for it is rejected and one WARN is logged at start-up.
The seeder only creates the row on the first start with a secret; later changes to the
row (secret rotation, settings) need SQL or a Flyway migration. Allowlist changes need
only the Secret and a pod restart.

### claude-club-mcp — club-assistant MCP connector (audience-bound tokens)

Second pre-registered client of the same kind as `claude-mcp-hub` (club-assistant D67). Its tokens are for
the club MCP server only. Registration, owner-only rule, token lifetime, refresh rotation, `resource`
handling and configuration drift behave exactly as in the section above; only these values differ:

| Setting | Value |
|---|---|
| Client id / type | `claude-club-mcp`, confidential |
| Scopes | `club:read` only (`openid` and the hub scopes are refused with `invalid_scope`) |
| Token `aud` | exactly `https://club-mcp.furchert.ch/mcp` |
| Allowed `resource` | `https://club-mcp.furchert.ch/mcp` (the hub URL gives `invalid_target`) |
| Token `client_id` | `claude-club-mcp`; no `role`, no `device_id`, no ID token; header `typ` `at+jwt` |
| Owner-only rule | usernames in `CLAUDE_CLUB_MCP_ALLOWED_USERS` (independent of the hub list) |

| Env | Kubernetes Secret key (`homelab-auth-secrets`) | SOPS variable (owner) |
|---|---|---|
| `CLAUDE_CLUB_MCP_CLIENT_SECRET` | `claude-club-mcp-client-secret`, value `{bcrypt}` hash with cost 10 | `auth_service_claude_club_mcp_client_secret` |
| `CLAUDE_CLUB_MCP_ALLOWED_USERS` | `claude-club-mcp-allowed-users`, comma-separated usernames, exact spelling | `auth_service_claude_club_mcp_allowed_users` |

Both env vars are optional and read at start-up, like the hub's. Runbook: `DEPLOYMENT.md`
"Enable, change or revoke the claude-club-mcp client". Both clients share issuer and JWKS, so isolation
between the hub and the club server rests on `aud`, `client_id`, scope and each server's subject allowlist.

**Per-client keys in `app.oidc.clients[]`.** Every client can use these keys; the
defaults keep the behaviour of all other clients unchanged.

| Key | Default | Meaning |
|---|---|---|
| `client-authentication-methods` | `[client_secret_basic]` | Token-endpoint client authentication methods |
| `reuse-refresh-tokens` | `true` | `false` rotates the refresh token on every refresh |
| `require-authorization-consent` | `false` | Show the consent page before issuing a code |
| `access-token-time-to-live` | `app.jwt.access-token-expiry` (15 min) | Access-token lifetime, e.g. `10m` |
| `access-token-audience` | none | Audience-bound tokens: `typ: at+jwt`, `aud` = this value, a `client_id` claim, no `role`. Also marks the seeded row with `settings.client.homelab.audience-bound` |
| `user-token-audiences` | `[]` | Services (audiences) this client's user access tokens are valid for, next to the client id (§1 "Access Token Audience"); ignored with `access-token-audience` |
| `allowed-resources` | `[]` | Allowed `resource` values; empty = the parameter is ignored |
| `restrict-to-allowed-users` | `false` | Only `allowed-users` may obtain a code |
| `allowed-users` | `[]` | Exact, case-sensitive usernames (a comma-separated env value binds to the list) |

---

## 3. Service-to-Service Token Validation

Downstream services validate JWT tokens by:

1. **Fetching the JWKS** from `https://auth.furchert.ch/oauth2/jwks` (or cluster-internal URL)
2. **Caching the public keys** by `kid` (key ID)
3. **Validating token signatures** locally

### JWKS Endpoint

The signing key's `kid` changes with every key rotation (`APP_JWT_KEY_ID`, DEPLOYMENT.md "RSA key rotation").
Consumers must select keys by `kid` and refetch the JWKS for an unknown `kid`; never pin `auth-service-v1`.

```bash
# Public access
curl -s https://auth.furchert.ch/oauth2/jwks | jq

# Cluster-internal access
curl -s http://auth-service.apps.svc.cluster.local:8080/oauth2/jwks | jq
```

Response:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "e": "AQAB",
      "use": "sig",
      "kid": "auth-service-v1",
      "alg": "RS256",
      "n": "x0G4..."
    }
  ]
}
```

### Token Validation Configuration

For Spring Boot services using `spring-boot-starter-oauth2-resource-server`:

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://auth.furchert.ch
          jwk-set-uri: http://auth-service.apps.svc.cluster.local:8080/oauth2/jwks
          audiences: https://device.furchert.ch   # the service's own name (§1 "Access Token Audience"), never a client id
```

**Important:** For cluster-internal services, use the internal JWKS URI (`http://auth-service.apps.svc.cluster.local:8080/oauth2/jwks`) to avoid external network calls. The public URL (`https://auth.furchert.ch/oauth2/jwks`) can also be used but adds latency.

**Reject ID tokens.** The YAML above only configures Spring's default validators (signature, `exp`/`nbf`, `iss`) and the audience check. A client's ID token never carries a service name, but keep a second barrier: the default validators alone accept an ID token as well. ID tokens are signed with the same key and carry `role`. Register a validator that refuses tokens with an `azp` claim, as auth-service does for its own API (`AuthorizationServerConfig#jwtDecoder`). A `JwtDecoder` bean of your own replaces Boot's, so it must check the audience itself:

```java
@Bean
JwtDecoder jwtDecoder(@Value("${spring.security.oauth2.resourceserver.jwt.jwk-set-uri}") String jwkSetUri,
                      @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
                      @Value("${spring.security.oauth2.resourceserver.jwt.audiences}") String audience) {
    NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
    OAuth2TokenValidator<Jwt> noIdTokens = jwt -> jwt.hasClaim("azp")
            ? OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "ID tokens are not accepted", null))
            : OAuth2TokenValidatorResult.success();
    OAuth2TokenValidator<Jwt> ownAudience = new JwtClaimValidator<List<String>>("aud",
            aud -> aud != null && aud.contains(audience));
    decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(
            new JwtIssuerValidator(issuer), ownAudience, noIdTokens));
    return decoder;
}
```

### Custom Validation (Non-Spring)

For services not using Spring Security, implement JWT validation using the JWKS:

1. Cache the JWKS response
2. Extract the `n` (modulus) and `e` (exponent) values
3. Reconstruct the RSA public key
4. Verify the token signature
5. Validate claims:
   - `iss` = `https://auth.furchert.ch`
   - `aud` contains your service's own name (§1 "Access Token Audience"); it can be a string or an array. Do not check for a client id.
   - `exp` > current time
   - no `azp` claim. Only ID tokens carry it; never accept an ID token as a bearer token.

---

## 4. REST API Interface

### Base URL

- **Cluster-internal:** `http://auth-service.apps.svc.cluster.local:8080/api/v1`
- **From a workstation:** `kubectl -n apps port-forward svc/auth-service 18080:8080`, then `http://localhost:18080/api/v1`

There is no public base URL: the Cloudflare Tunnel answers `404` for `/api/v1/*`, the Swagger UI and the OpenAPI documents on the public hostname (doemefu/homelab#306).

### Authentication

The REST API uses **Bearer token authentication** with JWT tokens obtained via OIDC flow.

- **Header:** `Authorization: Bearer <token>`
- **Token Type:** Access token from OIDC token endpoint. **ID tokens are rejected** with `401`, recognised by their `azp` claim: Spring Authorization Server sets `azp` on every ID token and on no access token. ID tokens are signed with the same key and carry `role` too, so without this check an ID token, which every OIDC client receives, would act as an access token for its 30 min lifetime.
- **Audience (#101):** only access tokens whose `aud` contains this API's own name, `https://auth.furchert.ch/api/v1`, are accepted; any other token answers `401`, also one with `role: ADMIN` and also one that names only a client id (for example a token issued to LiteLLM). §1 "Access Token Audience" lists the tokens that carry it. A new caller needs a mapped scope (`app.oidc.scope-audiences`) or, for user tokens, `user-token-audiences` on its client; a new service scope also needs an entry in `ServiceScopes` (code). It applies to `/api/v1/**` only; `/userinfo` is not affected by this rule.
- **Account:** a user's token (it carries `role`) is accepted only while the user is `ACTIVE`, still has that role, and has not been changed since the token was issued (§1 "When a New Sign-In Is Required"); otherwise `401`. A user who changes the own password needs a new sign-in for the next call. `iat` has whole seconds, so a token issued in the same second as the change is refused too. The writes of an `ADMIN` (`/users`, `/clients`, the password reset of a user) check the caller again right before they store anything, so a request that was waiting while the caller's own account was changed answers `401` and changes nothing. Tokens of services (`client_credentials`) are not affected.

### Authorization Rules

| Endpoint | Required Role | Notes |
|----------|---------------|-------|
| `GET /users/{id}` | Any authenticated | Own profile only; another user's id answers `404` exactly like an absent id |
| `POST /users/{id}/reset-password` | Any authenticated | Own account (current password required) or `ADMIN`; another user's id answers `404` like an absent id. `429` with `Retry-After` after too many wrong current passwords (Important Notes 5) |
| All other `/users` endpoints | `ADMIN` | Full CRUD access, incl. the paginated list `GET /users` |
| All `/clients` endpoints | `ADMIN` **or** `clients:admin` scope | IoT device client lifecycle — see §8 |
| `GET /login-events` | `login-events:read` scope only (ADMIN gets 403) | Login-event outbox for data-service — see §2 "data-service" |

**Password policy (#150).** `password` on `POST /users` and `newPassword` on
`POST /users/{id}/reset-password` must have at least 15 characters (Unicode code points) and at most 72 bytes in
UTF-8. They must not be on the bundled list of common passwords, and must not equal the username, the e-mail
address, its local part or its domain. The list and account comparisons ignore case and surrounding whitespace.
There are no composition rules and no expiry. A rejection answers `400` and names the failed rule under the field:

```json
{ "status": 400, "error": "password does not meet the policy", "timestamp": "…",
  "details": { "newPassword": "too common: it appears in lists of breached passwords" } }
```

The rule texts are `too short: use at least 15 characters`, `too long: use at most 72 bytes (UTF-8)`,
`too common: it appears in lists of breached passwords` and `must not be the username or the e-mail address`.
A value outside 15–72 characters is already refused by request validation (`"error": "Validation failed"`, the
field under `details`). The policy applies when a password is set; existing passwords keep working.

`GET /users?page=0&size=50` lists users ordered by `id` ascending (`page` zero-based, `size` 1–100, default 50; out-of-range values return `400`). Response: `{ "users": [<UserResponse>…], "page": 0, "size": 50, "totalElements": 7 }` — each entry has the same shape as `GET /users/{id}` (`id`, `username`, `email`, `role`, `status`, `createdAt`, `updatedAt`). The `clients:admin` scope does **not** grant access; a user token with role `ADMIN` is required (furchert-ch `/dashboard/auth` calls it server-side with the signed-in admin's access token).

**Reserved usernames (#143).** Every registered client id is reserved as a username,
compared ignoring case and surrounding whitespace: every `app.oidc.clients[*].client-id`
in `application.yaml` (also when that client is not seeded yet) and every client id
stored in `oauth2_registered_client`, including IoT device clients (§8). Today this is
`device-service`, `litellm`, `furchert-ch`, `data-service`, `claude-mcp-hub`,
`claude-club-mcp` and every device client id
(keep this list in step with `app.oidc.clients` in `application.yaml`).
`POST /users` or a rename via `PUT /users/{id}` to a reserved name answers `409`
(`"error": "username not available"`, `"details": {"username": "not available"}`; `400` before #103); updates
without a rename are not affected. The other direction, a device client named like a user, answers `409` too (§8).

**Shared `sub` namespace (#103).** `sub` is the username in a user's token and the `client_id` in a
`client_credentials` token, so `sub` alone does not say which kind of principal a token stands for. The rule above
keeps the two sets apart; user and device-client changes through the API take one database lock, so two requests at
the same time cannot both get a name. No database constraint enforces it: rows written with `psql`, and a client id
added to `application.yaml` while a user already has that name, are not checked (`DEPLOYMENT.md` § Runbooks "Check
usernames against client ids"). A resource server that authorizes a service must therefore require a claim that users
cannot carry: a service scope (§1 "Service scopes", issued only through `client_credentials`), or `device_id` for an
IoT device (§8). It may check `sub` in addition, to tell services apart, but never as the only criterion.

**Error messages (#151).** Admin API errors never echo request input: `error` is a constant text and `details`
(when present) maps the request field to a constant text, for example `400` `"username already in use"` /
`{"username": "already in use"}`, `"email already in use"` / `{"email": "already in use"}`,
`"unsupported status value"` / `{"status": "unsupported value"}`, `"Current password is required"` or
`"Current password is incorrect"` / `{"currentPassword": "required" | "incorrect"}`, `"page must be >= 0"`,
`"size must be between 1 and 100"`, and for `GET /login-events` `"after must be >= 0"` / `{"after": "must be >= 0"}`
and `"limit must be between 1 and 1000"` / `{"limit": "must be between 1 and 1000"}`; `404` `"unknown user"` and `"unknown client"`; `409` `"client already exists"`
/ `{"clientId": "already exists"}`, `"client id not available"` / `{"clientId": "not available"}`,
`"username not available"` / `{"username": "not available"}`, and `"account was changed, try again"` for a change of the
own password while the same account is being changed; `429` `"too many attempts, try again later"` with a
`Retry-After` header (seconds) for a request that sets a password or creates a client (Important Notes 5). Any other
`400` from a rejected argument answers `"invalid request"`. Request-validation errors keep
`"Validation failed"` with the field messages under `details`.

Deleting a user, setting the user's status to `INACTIVE`, or changing the user's role revokes the user's authorizations and consents; reactivation restores nothing. The user has to sign in again and then has the new role; §1 "When a New Sign-In Is Required" describes what happens to existing sessions and tokens. A request that sets the current role or status again requires no new sign-in.

### API Summary

See [OVERVIEW.md](./OVERVIEW.md#accessible-urls--apis) for the complete API reference.

### OpenAPI Specification

The OpenAPI JSON (`/api-docs`) and the Swagger UI (`/swagger-ui.html`) need a form-login session and are
in-cluster only. From a workstation, start the port-forward from "Base URL" and open
`http://localhost:18080/swagger-ui.html` in a browser; after the login, `http://localhost:18080/api-docs`
returns the JSON.

---

## 5. Health & Monitoring Interfaces

### Health Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /actuator/health` | startup and readiness probes — returns `{"status":"UP"}`; `503` without the database |
| `GET /actuator/health/liveness` | State of the process only, independent of the database |
| `GET /actuator/health/readiness` | Ready for requests, including the database |
| `GET /actuator/info` | Service metadata — name, version, etc. |

These endpoints are **unauthenticated** and accessible without tokens.

### Kubernetes Probes

The deployment uses:
- **Startup Probe:** `GET /actuator/health` (5s period, 60 failures — 300s budget)
- **Liveness Probe:** `GET /actuator/health/liveness` (10s period, 3 failures)
- **Readiness Probe:** `GET /actuator/health` (5s period, 3 failures)

Each probe waits up to 5 s for the answer.

---

## 6. Configure a New OIDC Client

To add a new OIDC client to auth-service:

> **Note — registered clients are JDBC-backed.** Clients are persisted in the
> `oauth2_registered_client` table (Flyway V5). The `app.oidc.clients` list in
> `application.yaml` is **bootstrap-only**: `StaticClientSeeder` seeds each
> entry on first boot and **skips any client that already exists**. After the
> first boot, editing or removing an existing client in `application.yaml` has
> no effect — change it via a Flyway migration (precedent: `V6`, furchert-ch),
> `psql` or, for IoT device clients, the admin API (§8). The steps below apply to the initial bootstrap of a new SSO client.

> **Checklist (#143).** The client id becomes a reserved username (§4 "Reserved
> usernames"): check the proposed id against existing users before configuring it
> (`DEPLOYMENT.md` § Runbooks "Check usernames against client ids", query with
> `NEW_CLIENT_ID`), then add it to the §4 list and to the configured-id query in that
> runbook. A new service scope (issued only through
> `client_credentials`) must be added to `ServiceScopes` and §1 "Service scopes".

### Step 1: Generate Client Secret

Production secrets are `{bcrypt}` hashes with cost 10. Any other encoding (for example the plaintext `{noop}`, fine
for local development) is accepted but logged as a WARN at every start (#100).

```bash
# Plaintext for the client application, e.g.: openssl rand -hex 32  (bcrypt uses only the first 72 bytes)
# htpasswd prompts for the plaintext, so it stays out of the shell history and the process list.
# The secret value stored in K8s will be: {bcrypt}$2y$10$...
CLIENT_SECRET_ENCODED="{bcrypt}$(htpasswd -nBC 10 "" | tr -d ':\n')"
```

### Step 2: Create/Update K8s Secret

```bash
printf '{"stringData":{"my-new-client-secret":"%s"}}' "$CLIENT_SECRET_ENCODED" |
  kubectl patch secret homelab-auth-secrets -n apps --type merge --patch-file /dev/stdin
```

### Step 3: Add Client Configuration

Edit `application.yaml` and add to `app.oidc.clients`:

```yaml
app:
  oidc:
    clients:
      - client-id: my-new-client
        client-secret: "${MY_NEW_CLIENT_SECRET}"
        redirect-uris:
          - "https://my-new-client.furchert.ch/login/oauth2/code/my-new-client"
        post-logout-redirect-uris:
          - "https://my-new-client.furchert.ch"
        scopes: [openid, profile, email]
```

Optional per-client keys (authentication methods, consent, token lifetime, refresh
rotation, audience-bound tokens, allowed `resource` values, user allowlist) are listed in
§2 "claude-mcp-hub"; their defaults keep today's behaviour.

### Step 4: Reference Secret in Deployment

Add to `k8s/deployment.yaml`:

```yaml
env:
  - name: MY_NEW_CLIENT_SECRET
    valueFrom:
      secretKeyRef:
        name: homelab-auth-secrets
        key: my-new-client-secret
```

### Step 5: Restart Service

```bash
# Not `kubectl rollout restart`: Flux reverts it (DEPLOYMENT.md, "Restart service").
kubectl -n apps delete pod -l app=auth-service
kubectl -n apps get pods -l app=auth-service
```

### Step 6: Configure Client Application

Provide the client with:
- **Client ID:** `my-new-client`
- **Client Secret:** The **plaintext** secret (without `{noop}` or `{bcrypt}` prefix)
- **Discovery URL:** `https://auth.furchert.ch/.well-known/openid-configuration`

---

## 7. Cluster-Internal Access Patterns

### From Other Pods in `apps` Namespace

Access auth-service using the Kubernetes DNS name:

```
http://auth-service.apps.svc.cluster.local:8080
```

### From Other Namespaces

```
http://auth-service.apps.svc.cluster.local:8080
```

### Service Account Requirements

No special ServiceAccount is required, and the pod mounts no ServiceAccount token (`automountServiceAccountToken: false`). The auth-service does not use network policies.

---

## 8. IoT Device Clients (client_credentials)

IoT devices authenticate to Mosquitto with a short-lived JWT obtained from the
token endpoint using the OAuth2 **`client_credentials`** grant. Each device is
represented by its own registered client (`client_kind = 'device'`), created
and revoked through an internal admin API. This API is **admin-only** and not
part of the public OIDC surface.

### Admin API — Device Client Lifecycle

**Base URL:** `http://auth-service.apps.svc.cluster.local:8080/api/v1/clients`
(in-cluster only; port-forward from a workstation: §4 "Base URL")

**Authorization:** a JWT with role `ADMIN`, **or** a client token carrying the
`clients:admin` scope (this is how `device-service` calls it service-to-service).

| Method | Path | Body | Response |
|--------|------|------|----------|
| `POST` | `/api/v1/clients` | `{ "clientId": "terra1", "description": "Greenhouse terrarium 1" }` | `201` — created client with one-time secret |
| `GET` | `/api/v1/clients` | — | `200` — list of device clients (`client_kind='device'` only) |
| `GET` | `/api/v1/clients/{clientId}` | — | `200` single client, or `404` |
| `DELETE` | `/api/v1/clients/{clientId}` | — | `204` (idempotent) — see revocation note below |

`clientId` must match `[a-z0-9-]{3,32}` (also the device's MQTT username).
`description` is optional, max 200 chars. Client ids and usernames share one
namespace (#143): `POST` answers `409` when the id is already a client, is a
configured client id (`app.oidc.clients`), or equals an existing username
(ignoring case and surrounding whitespace).

**Create response** (`201`) — the `clientSecret` is plaintext and returned
**exactly once**; it is stored only as a bcrypt hash and cannot be retrieved
again:

```json
{
  "clientId": "terra1",
  "clientSecret": "8f3k...Base64URL...",
  "scopes": ["mqtt:pub", "mqtt:sub"],
  "createdAt": "2026-05-16T10:00:00Z"
}
```

**List / get response:**

```json
{
  "clientId": "terra1",
  "description": "Greenhouse terrarium 1",
  "createdAt": "2026-05-16T10:00:00Z",
  "scopes": ["mqtt:pub", "mqtt:sub"]
}
```

**Delete:** removes the client from `oauth2_registered_client` and deletes its
outstanding `oauth2_authorization` rows, so new token requests fail
immediately. JWTs already issued to the device remain valid at any resource server
that accepts them until their `exp` (see revocation note in *Important Notes*).

### Requesting a Device Token

```bash
(
  printf 'Client secret: '; IFS= read -rs CLIENT_SECRET; echo
  printf 'user = "terra1:%s"\n' "$CLIENT_SECRET" |
    curl -K - -d 'grant_type=client_credentials' https://auth.furchert.ch/oauth2/token
)
```

Response — a 1-hour access token, **no refresh token** (devices
re-authenticate on expiry):

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "mqtt:pub mqtt:sub"
}
```

### Device Token Claims

`client_credentials` tokens for device clients carry a `device_id` claim (the
`clientId`) and **no `role` claim**. Target design (infrastructure
`docs/053-mqtt-device-authentication.md`, still a draft; Mosquitto accepts anonymous connections today):
Mosquitto's JWT plugin uses `device_id` as the MQTT username for ACL evaluation and validates the
signature via `/oauth2/jwks` like any other token.

```json
{
  "sub": "terra1",
  "aud": "terra1",
  "scope": "mqtt:pub mqtt:sub",
  "device_id": "terra1",
  "iss": "https://auth.furchert.ch",
  "iat": 1714234567,
  "exp": 1714238167
}
```

---

## Important Notes

1. **Single-Pod Limitation:** auth-service runs as a single pod (replicas: 1) because Spring Authorization Server stores sessions in memory. Scaling to multiple replicas requires adding Spring Session with Redis/PostgreSQL backend.

2. **Token Expiry:** Access tokens expire after 15 minutes, refresh tokens after 7 days. Clients must implement token refresh logic. Per-client lifetimes can differ (`claude-mcp-hub`: 10 minutes, rotating refresh tokens). Do not send the same refresh token twice at the same time: both requests can get `invalid_grant` and the refresh token is revoked, so the user has to sign in again. This also applies to clients that reuse their refresh token (`furchert-ch`, `litellm`); one refresh after another works.

3. **Session Management:** The OIDC login flow uses cookie-based sessions. The User CRUD API uses JWT tokens and compares a user's token with the account. A session ends after 30 minutes without a request (before the sign-in after 15 minutes), 12 hours after the login, or with a change of the account (§1 "When a New Sign-In Is Required"). At most 3000 browsers that have not signed in keep a session (`app.session.max-anonymous`); beyond that one of these sessions is dropped, never one of a signed-in user: the oldest from the client network (IPv6: /64) with the most of them if it has more than 50, otherwise the oldest of all. A sign-in form whose session has ended leads to `/login?expired` with a message. After the sign-in the browser continues with the waiting `GET /oauth2/authorize` request (or with `/account/passkeys`, `/swagger-ui.html` or `/swagger-ui/index.html`, without their query); if nothing waits, it ends on `/login?signed-in`.

4. **Key Rotation:** When RSA keys are rotated, all existing tokens become invalid immediately. Downstream services must fetch the new JWKS.

5. **Failed-attempt throttle (#104) and hashing gate:** in-memory, temporary locks; only failures count; `users.status` is never changed and no authorization is revoked. Defaults (`app.login-throttle.*`, `app.hashing-gate.*`):
   - `POST /login`: per submitted username (lower-cased, trimmed; existing or not) 10 failures in 15 min lock it for 5 min, and per client IP (IPv6 aggregated to its /64) 8 failures in 15 min lock it for 15 min. IPv6 has two wider limits: 40 failures in 15 min lock a /56 for 15 min, and after 120 failures in 15 min from a /48 each /56 in it is allowed one failure per window for the next 15 min. A throttled attempt is redirected to `/login?throttled` before any credential check ("Too many sign-in attempts"), the same for existing and unknown usernames. Wrong credentials and disabled/locked accounts count; infrastructure errors do not.
   - **Known devices (#196):** a successful form login sets the cookie `__Host-known-device` (`HttpOnly; Secure; SameSite=Lax; Path=/`, 180 days). Login attempts from that browser for that user pass all limits above, from every network. They have a limit of their own, 10 failures in 15 min; over it the browser is treated like any other until 15 min have passed. The cookie signs nobody in and replaces no password. It survives a logout and a password change; deleting it in the browser makes that browser new again. The browsers of one user from before the last change of the account (password, username, role or status) share a second limit: after 30 failures in 15 min together, all of them are treated like any other browser for 15 min, and a success does not reset the count. Browsers with a sign-in after the change are not part of it. A browser remembers the user who signed in last. The network of an earlier login makes no difference any more.
   - Password change with the current password (`POST /api/v1/users/{id}/reset-password`, #197): per user id 10 wrong current passwords in 15 min lock it for 5 min: `429` with `Retry-After`, before the password is checked. Independent of the form login; a correct password resets the count; an admin's reset is not limited.
   - Client authentication (`client_secret_basic`/`client_secret_post` at the token, introspection and revocation endpoints): per (client IP, client_id) 10 wrong secrets (`invalid_client` for a registered client that allows the presented method) in 5 min lock that pair for 5 min. A throttled request gets `429`, `Retry-After: <seconds>`, `Cache-Control: no-store` and `{"error":"temporarily_unavailable","error_description":"..."}` (not an RFC 6749 error code; how each client library reacts to it is unverified). Unknown client ids are never tracked. Other client-authentication errors keep Spring Authorization Server's default (401 `invalid_client`, else 400).
   - Per client_id over all sources: 50 such failures in 5 min put the client into strict mode for 5 min: each tracked source gets one attempt at a time, and a source that already has a failure is rejected (`429`) until its window ends, without a lock (overflow keys keep their own bound). It cuts guesses per real network about tenfold; it does not limit a caller that sets the IP header itself (see "Client IP" below). Successes do not reset this count.
   - **Known client secrets:** a secret that has authenticated the client in the last 30 days passes the lock and strict mode from every network, also after a restart, so other callers cannot lock the client out. One exception: after 1000 rejected requests of one (client IP, client_id) within one lock or window, a known secret is rejected as well while that pair is locked, in strict mode after a failure, or has as many attempts in flight as its limit. The service keeps keyed fingerprints of at most 16 secrets per client (table `client_known_secret`), never a secret.
   - **Client IP** (throttle and login events): `CF-Connecting-IP` (set by Cloudflare for tunnel traffic), else the remote address, which Tomcat's RemoteIpValve may take from `X-Forwarded-For`. The service does not check who set these headers. They are trusted only from the callers that the NetworkPolicy `apps/auth-service` admits to :8080 (live since 2026-12-22, homelab#444, #133): cloudflared, furchert-ch, device-service, data-service, mcp-hub and club-mcp. Such a caller could set the headers itself, and then the per-IP keys do not limit it; this is accepted (#133). The username key does not depend on the IP. `server.tomcat.remoteip.internal-proxies` stays at its default. A new in-cluster caller needs an entry in the policy (limits and checks: infrastructure `DEPLOYMENT.md` "auth-service NetworkPolicy").
   - A success resets the count but never lifts an active lock. For attempts without an exemption, failures plus attempts in flight never exceed the threshold of a tracked key. When a table is full of active entries (not reachable by guessing on this hardware), a new key is counted on one of 256 overflow keys chosen by its secret-salted hash. An overflow key never locks: it allows the kind's threshold of failures per 60 s window and as many attempts in flight, then rejects fast (`429` or `/login?throttled`, Retry-After at most 60 s); a success never resets it. A flood on one overflow key cannot reject a new key on another. Every minute the service logs how many attempts were rejected (counts only).
   - **Hashing gate:** a limited number of password and client-secret hashes run at the same time, in separate lanes, so callers of one lane never wait for those of another:

     | Lane | Used by | At the same time | Longest wait | Waiting |
     |------|---------|------------------|--------------|---------|
     | `login` | form login | 2 | 2 s | 16 |
     | `reserved` | form login from a known device, passwords and new device clients on the admin API | 1 | 3 s | 16, 2 per user; browsers from before an account change have 2 places of their own |
     | `unknown-client` | client secrets that are not known | 1 | 2 s | 16 |
     | `known-client` | known client secrets | 1 | 3 s | 16, 4 per client |

     A request that would have to wait longer, or finds too many waiting, is answered without a check and without being counted: `/login?throttled`, or `429` with `Retry-After` for clients and the admin API. Clients should repeat such a request after that time.
   - Counters live in memory: a pod restart clears every lock. Known devices and known client secrets survive it as long as `LOGIN_EVENT_HMAC_KEY` is set and unchanged. Rejected attempts publish no authentication event, so they produce no login event for data-service.
   - The Cloudflare edge rate-limit rule (spec 080 §4.7, D32) stays in place. The gate bounds the CPU used for hashes; the edge rule keeps requests away before they take a place in a lane.

6. **Device Token Revocation:** Deleting a device client stops *new* tokens from being issued; JWTs already held by a device stay valid until their `exp` (1-hour TTL by default) at any resource server that accepts them. Mosquitto does not check device tokens yet (infrastructure `docs/053-mqtt-device-authentication.md` is a draft). Cutting off issued tokens requires a signing-key rotation, which affects every client. Runbook: `DEPLOYMENT.md` "Revoke a device client".

7. **RP-Initiated Logout Failure Mode:** An unresolvable `id_token_hint` (purged authorization, `sid` mismatch) ends the IdP's local session only when the hint is an ID token of the signed-in user, even if expired or already purged; without a signed-in user the answer is the redirect to `/login?logout`. Any other hint gets a `400` error page and no session change (§2 "RP-Initiated Logout").

8. **Request limits**, for every client:
   - A request body has at most 64 KB; a longer one gets `413`, chunked or not, on every path.
   - The parameters of an authorization request have at most 4096 characters together (form-encoded names and values); a longer one gets a `400` page with `invalid_request` instead of an error redirect.
   - A user has at most 20 unfinished authorizations per client (consent page open, or code not exchanged). A new request is never refused; the oldest one is deleted, and its consent form then gets `400 invalid_request`, its code `invalid_grant`. A consent page is also deleted one hour after it was opened. In both cases the client starts a new authorization request.
