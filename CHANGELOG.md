# Changelog

## [Unreleased]

### Security

- A password reset and a change of the username, role or status now end every sign-in of the account: the next request of a login session leads to `/login`, and codes, refresh tokens and `/userinfo` need a new sign-in, for every client. The admin API answers `401` for a user's token from before the change, also after the user's own password change. A login session ends 12 hours after the login at the latest. Access tokens that are already issued stay valid at other services until they expire (`INTERFACES.md` §1 "When a New Sign-In Is Required"). Flyway V14 adds `users.sign_in_valid_from`; existing sessions and grants stay valid until the next change of the account, and an older image runs on the new schema.
- Simultaneous changes of one user no longer overwrite each other. A change of the own password can answer `409` (`account was changed, try again`), and a login is refused when the account changes during the password check. Writes of an `ADMIN` on `/api/v1/users` and `/api/v1/clients` check the caller again inside the transaction and answer `401` when the caller's own account was changed meanwhile.
- Creating a user, or renaming one, deletes the authorizations and consents that are still stored under the new name.
- The user allowlist of a client is checked again when the authorization code is exchanged.
- `/userinfo` reports `role` by the same rule as the tokens: `USER` when the role differs from the one at sign-in.
- Request limits: a request body has at most 64 KB (`413`), the parameters of an authorization request at most 4096 characters (`400 invalid_request`), and a user at most 20 unfinished authorizations per client; beyond that the oldest one is deleted. Consent pages are deleted after one hour, the purge runs every 10 minutes, and Flyway V15 adds `created_at` and lookup indexes to `oauth2_authorization` (additive).
- Sessions: 15 minutes idle time before the sign-in (30 minutes after it, as before) and at most 3000 sessions without a sign-in; beyond that the oldest one gives way, first from a client network that has more than 50 of them. Only `GET /oauth2/authorize`, `/account/passkeys`, `/swagger-ui.html` and `/swagger-ui/index.html` are remembered for after the sign-in; other requests create no session. An ended session is also removed from the session registry of the authorization server.
- `/connect/logout` with a hint that does not resolve ends the session only for an ID token of the signed-in user. A token of another user or type gets `400`; without a signed-in user the answer is still the redirect to `/login?logout` (`INTERFACES.md` "RP-Initiated Logout").
- A sign-in form whose session has ended leads back to the login page with a message instead of `403`, and a sign-in that no application waits for ends on a confirmation page instead of `403`.
- `/actuator/health/liveness` (without the database) and `/actuator/health/readiness` are public. The probes wait 5 s for an answer instead of 1 s. The Deployment sets the maximum heap to 160 MB (`DEPLOYMENT.md` "Memory and session limits").
- Login-event outbox: `failure` and `locked` events have budgets per client network (30 per minute, burst 60), for names of existing accounts (15, burst 300) and for all other names (30, burst 300), use at most three quarters of the queue, and at most 200 000 such rows are kept. `success` events are exempt and stay for 72 h. The dropped-events WARN counts per reason. New settings under `app.login-events`: `network-failures-per-minute`, `network-failure-burst`, `account-failures-per-minute`, `account-failure-burst`, `unknown-name-failures-per-minute`, `unknown-name-failure-burst`, `max-failure-rows` (`INTERFACES.md` §2 "data-service"). The purge runs every 10 minutes instead of hourly. `usernameHmac` is stable only for names of existing accounts; for any other submitted name it is the HMAC of a random value in the same format. Values for existing accounts are unchanged.
- A browser in which a user has signed in before can sign that user in while the username or the network is locked, from every network (#196). It is recognised by a signed cookie (`__Host-known-device`, 180 days) and has a limit of its own (10 failures in 15 minutes). This replaces the exemption of known networks: right after the update every browser counts as new until its next sign-in. `app.login-throttle.known-good-ttl` is gone.
- Changing the own password is limited to 10 wrong current passwords in 15 minutes per user, then `429` with `Retry-After` for 5 minutes (#197). An admin's reset is not limited.
- Password and client-secret hashes run through a gate with separate lanes: 2 at the same time for sign-ins, 1 each for known devices and the admin API, for known client secrets and for other client secrets. A request that would wait longer than 2 to 3 seconds gets `/login?throttled` or `429` with `Retry-After`. New settings `app.hashing-gate.*`, switch `APP_HASHING_GATE_ENABLED=false`.
- A client secret that has authenticated a client in the last 30 days passes the throttle from every network, also after a restart. Flyway V16 adds `client_known_secret`, which holds keyed fingerprints only (additive; an older image runs on the new schema). After 1000 rejected requests of one client IP and client id within one lock, the pair is rejected without exception until the lock ends.
- IPv6 logins are also limited per /56 (40 failures in 15 minutes) and per /48 (after 120 failures one failure per /56).
- A password check takes the same work whatever the cost of the stored hash, also for unknown and inactive users.
- The documented setup and token request commands read secret values from a prompt, standard input or files instead of command-line arguments. The first-time setup names infrastructure playbook 59 as the production way, creates a 3072-bit PKCS#8 key and includes the required `furchert-ch-client-secret`.
- The per-IP limit of the failed-attempt throttle on `POST /login` is 8 failures in 15 minutes instead of 20 (#135); the lock stays 15 minutes and the username limit stays 10. After 8 failed logins from one network, only users who logged in from it in the last 30 days can still log in there for the next 15 minutes. If 10 failures for one username come from a network known for it, both the username and the network are locked, so that user waits up to 5 minutes there too; with the old limit the sign-in still worked. `APP_LOGIN_THROTTLE_IP_MAX_FAILURES` overrides the value.
- Spring Boot 4.2.1, which manages Tomcat 11.0.30 (CVE-2026-118028, #185, #186); the temporary `tomcat.version` override is gone.
- The admin API (`/api/v1/**`) accepts only access tokens whose `aud` contains its own audience `https://auth.furchert.ch/api/v1` (#101, step 4 of homelab `docs/054-access-token-audiences.md`; replaces the client id allowlist of #153). Any other token answers `401`. Issued tokens and `/userinfo` are unchanged. Rollback: plain revert.
- Admin API error responses no longer echo request input (#151): `error` is a constant text per case (for example `username already in use`, `unknown user`, `client id not available`), and `details` names the request field (`INTERFACES.md` §4 "Error messages"). Any other rejected argument answers `invalid request`. Clients that matched the old texts must switch to the status code and the `details` key; furchert-ch never did.
- Password policy for passwords set through the API (#150): at least 15 characters, at most 72 bytes, not on a bundled list of common passwords, not the username or e-mail address. A rejection answers `400` and names the failed rule under the field (`INTERFACES.md` §4 "Password policy"). Existing passwords keep working until they are changed.
- User passwords are hashed with bcrypt (`APP_PASSWORD_BCRYPT_STRENGTH`, default 12; the Deployment sets 11 after the raspi4 measurement); an older hash is re-encoded at the next successful login. OAuth client secrets keep cost 10 on their own encoder, so client authentication never rewrites them at the user cost. The first-admin bootstrap runbook no longer puts the password on the command line.
- The unused `grafana` and `homeassistant` OIDC clients are removed (#154): no longer configured, `GRAFANA_CLIENT_SECRET` / `HA_CLIENT_SECRET` are no longer read, and Flyway V11 deletes their rows, authorizations and consents (as V9 did for n8n).
- CI supply-chain hardening (doemefu/homelab-device-service#126): every GitHub Action is pinned to a full commit SHA, the Dockerfile base images and the QEMU/BuildKit images used by the image build are pinned by digest, and new PR checks enforce the pins (`pinned-actions`), lint the workflows (`actionlint`) and build the image without pushing it (`image`). Dependabot waits 7 days before proposing a new action release.
- Registered client ids are reserved as usernames (#143): creating or renaming a user to a configured or stored client id (ignoring case) answers `409` (`400` before #103), and creating a device client whose id equals an existing username or a configured client id answers `409`. Read-only check queries in `DEPLOYMENT.md` § Runbooks "Check usernames against client ids".
- Service scopes (`netmon:*`, `analytics:*`, `login-events:*`, `clients:admin`) are issued only through `client_credentials` (#143): `/oauth2/authorize` answers `error=invalid_scope`, and a token request of any other grant whose authorization holds one answers `400 invalid_grant`.
- The unused `n8n` OIDC client is removed (the n8n community edition cannot use OIDC): no longer configured, `N8N_CLIENT_SECRET` no longer read, and Flyway V9 deletes its row, authorizations and consents (its row held a plaintext `{noop}` secret).
- Operator runbooks in `DEPLOYMENT.md` § Runbooks: SSO client-secret rotation, device-client revocation (stops new tokens; Mosquitto does not check device tokens yet), registered-client inspection, `client_kind` cache (#53).
- `GET /api/v1/users/{id}` and `POST /api/v1/users/{id}/reset-password` answer `404` (same body as an absent id) when a non-admin asks for another user's id, instead of `403`, so ids cannot be probed (#106).
- Every response sends `X-Robots-Tag: noindex, nofollow` (#168), from a servlet filter ahead of all security chains, so search engines drop the IdP's pages. robots.txt is not used: crawlers must be able to read the header.
- The login page sends a `Content-Security-Policy` (`default-src 'none'`, same-origin and inline styles, no scripts, `frame-ancestors 'none'`; no `form-action`, which would block the redirect to the client after sign-in). The session cookie is explicitly `Secure; HttpOnly; SameSite=Lax` (#106).
- The JWK `kid` is configurable (`APP_JWT_KEY_ID`, default unchanged `auth-service-v1`); the rotation runbook bumps it together with a 3072-bit key (#106).
- The `device-service` OIDC client no longer accepts `localhost` redirect URIs (#106): removed from the configuration, and Flyway V12 removes them from the existing row. The Swagger UI login of a locally running device-service no longer works against the production IdP; `https://device.furchert.ch` is unchanged. `furchert-ch` keeps its `localhost` entries (`INTERFACES.md` §2).
- Failed-attempt throttle on `POST /login` and client authentication (#104): temporary in-memory locks per username, per client IP and per (client IP, client id); only failures count; throttled form logins go to `/login?throttled`, throttled client authentication gets `429` with `Retry-After`. Known networks keep logging in while a username is locked, and a secret that already authenticated a client passes its lock. Failures of one client id from all sources (the IP header is forgeable in-cluster) switch it into strict mode (one attempt at a time per tracked source, rejected after one failure until its window ends, no lock); it does not stop a caller who can forge the IP header inside the cluster (#133). When a tracking table is full, new keys are bounded on secret-salted overflow keys with a 60 s window and fast 429s, never a lock. `users.status` is never changed. Kill switch `APP_LOGIN_THROTTLE_ENABLED=false`.
- `StaticClientSeeder` logs one WARN per SSO client whose configured or stored client secret is not a `{bcrypt}` hash (for example the plaintext `{noop}` encoding). The line names the client and where the value sits, never the value. WARN only: such clients keep working until homelab#154 has moved every client to `{bcrypt}` (#100). Docs no longer recommend `{noop}` outside local development; runbook in `DEPLOYMENT.md`.
- The pod no longer mounts a ServiceAccount token (`automountServiceAccountToken: false`); auth-service never calls the Kubernetes API (homelab#160).
- The Deployment now enforces a container `securityContext`: non-root uid/gid 100/101, read-only root filesystem (writable `emptyDir` at `/tmp`), no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp (#105).
- The admin REST API (`/api/v1/**`) rejects ID tokens presented as bearer tokens (`401`). ID tokens share the signing key and `role` claim with access tokens, so an admin's ID token could previously call the admin API for its 30 min lifetime (found via doemefu/furchert-ch#79).

### Breaking

- Direct auth API (`/api/v1/auth/**`) removed — login, refresh, logout, and JWKS are no longer served at these paths. Downstream services must update to the OIDC endpoints.

### Added

- Passkey requirement per client (#108): `require-passkey` in the client definition, off everywhere. For `claude-mcp-hub` it is `CLAUDE_MCP_HUB_REQUIRE_PASSKEY` (default `false`) with `passkey-grant-max-age: 90d`. While on, `/oauth2/authorize` asks for a passkey confirmation not older than 10 minutes, and the token endpoint answers `400 invalid_grant` for a user grant without a confirmation or with one older than the maximum age. Other clients are unaffected. One start-up line names the clients that require a passkey.
- Passkey enrolment and step-up endpoints (#108), present only while `app.passkey.enabled` is true (default `false`): registration with a one-time enrolment code, a passkey confirmation on top of a password session, removal after a fresh confirmation. The pages `/account/passkeys` and `/login/passkey` have their own `Content-Security-Policy` without inline script or style.
- Groundwork for passkeys as second factor (#108), without effect yet: Flyway V13 (`user_entities`, `user_credentials`, `passkey_enrolment_codes`), the `spring-security-webauthn` dependency (version from the Spring Boot BOM) and the settings `app.passkey.*` (`PASSKEY_ENABLED`, default `false`). No endpoint uses them. On a rollback keep the migration file.
- Access tokens name the services they are for (#101, step 1 of homelab `docs/054-access-token-audiences.md`): `aud` keeps the client id and gains the audiences mapped from the granted service scopes (`app.oidc.scope-audiences`), for user tokens of `furchert-ch` those in `user-token-audiences`. Additive; the services check these values from steps 2 to 4 on. ID tokens and the tokens of `litellm`, `claude-mcp-hub`, `claude-club-mcp`, the `device-service` sign-in and IoT device clients are unchanged. No migration, no new environment variable.
- `furchert-ch` client gains the scopes `analytics:write` and `analytics:read` for `client_credentials` service tokens to the data-service web-analytics API, one scope per token (web analytics WA-0, homelab#348 / #142, `docs/100-web-analytics.md` §11). Client and secret are reused. Flyway V10 adds both scopes to existing databases idempotently.
- `claude-club-mcp` client for the club-assistant MCP connector (club-assistant D67): same shape as `claude-mcp-hub` (confidential, `authorization_code` + `refresh_token`, PKCE, consent page, 10-minute `at+jwt` access tokens, rotating refresh tokens), scope `club:read` only, `aud` and the only allowed `resource` = `https://club-mcp.furchert.ch/mcp`, owner-only allowlist. Configuration only, no Java change. Optional env vars `CLAUDE_CLUB_MCP_CLIENT_SECRET` and `CLAUDE_CLUB_MCP_ALLOWED_USERS` (Secret `homelab-auth-secrets` keys `claude-club-mcp-client-secret` and `claude-club-mcp-allowed-users`, both `optional: true`); without the secret the client is not seeded, without the allowlist every authorization request is rejected.
- `GET /api/v1/users?page&size`: paginated user list (ordered by id, `size` 1–100, default 50), `ADMIN` only — backs the furchert-ch `/dashboard/auth` admin GUI (doemefu/furchert-ch#44)
- OIDC Identity Provider via Spring Authorization Server — SSO for all furchert.ch homelab services
- Authorization Code Flow with PKCE (`/oauth2/authorize`, `/oauth2/token`)
- OIDC discovery document at `/.well-known/openid-configuration`
- Login page at `/login` (form-based authentication)
- JWKS endpoint at `/oauth2/jwks` (replaces `/api/v1/auth/jwks`)
- UserInfo endpoint at `/userinfo`
- RP-Initiated Logout at `/connect/logout`
- Pre-configured OIDC clients: `grafana`, `homeassistant`, `device-service`, `n8n`
- Flyway V3 migration: creates `oauth2_authorization` and `oauth2_authorization_consent` tables for Spring Authorization Server
- Flyway V4 migration: drops legacy `refresh_tokens` table
- Flyway V5 migration: creates `oauth2_registered_client` (Spring AS JDBC schema) with extension column `client_kind VARCHAR(20) NOT NULL DEFAULT 'sso'`
- `StaticClientSeeder` — idempotent one-shot bootstrap of YAML-defined SSO clients into the new `oauth2_registered_client` table on first boot
- Admin REST API `POST/GET/DELETE /api/v1/clients` for IoT device client lifecycle, gated by `hasRole('ADMIN') or hasAuthority('SCOPE_clients:admin')`
- `device_id` JWT claim emitted on `client_credentials` access tokens where `client_kind='device'` (consumed by Mosquitto JWT plugin)
- `ResourceConflictException` → HTTP 409; `AuthorizationDeniedException`/`AccessDeniedException` → HTTP 403 in `GlobalExceptionHandler`
- `@EnableMethodSecurity` enabled globally on `SecurityConfig` so `@PreAuthorize` works on controllers
- `app.oidc.device-clients.access-token-ttl-seconds` (default 3600) and `allowed-scopes` config properties

- Login-event outbox for network monitoring (NM-4, homelab#114 / #94, `docs/060-network-monitoring.md` §7.6). A Spring Security event listener records every form-login attempt with outcome `success`/`failure`/`locked`, client IP from `CF-Connecting-IP` or the remote address, an HMAC-SHA256 username hash, and the plaintext subject on success only. A bounded background writer stores them in the new `login_event_outbox` table (Flyway V7), which is purged hourly after 72 h.
- `GET /api/v1/login-events?after&limit`: id-cursor pull endpoint for data-service, gated by `@PreAuthorize("hasAuthority('SCOPE_login-events:read')")`
- `data-service` registered client (`client_credentials`, scope `login-events:read`, no redirect URIs)
- Optional env vars `DATA_SERVICE_CLIENT_SECRET` and `LOGIN_EVENT_HMAC_KEY` (Secret `homelab-auth-secrets` keys `data-service-client-secret` and `login-event-hmac-key`, both `optional: true`). While either is absent, the feature is off with one startup WARN and the endpoint answers `503`.
- `claude-mcp-hub` client for the claude.ai MCP hub connector (#107, homelab#168, `docs/080-mcp-hub.md` §4): `authorization_code` + `refresh_token`, `client_secret_post` and `client_secret_basic`, PKCE, scopes `mail:read` and `calendar:read`, consent page, 10-minute access tokens, rotating refresh tokens. Its access tokens carry header `typ: at+jwt`, `aud` = `https://mcp.furchert.ch/mcp`, a `client_id` claim and no `role`; no ID token. A `resource` value other than the hub URL gets `invalid_target`. Only usernames on the client's allowlist get a code (exact, case-sensitive; empty list rejects everyone).
- Per-client keys in `app.oidc.clients[]`: `client-authentication-methods`, `reuse-refresh-tokens`, `require-authorization-consent`, `access-token-time-to-live`, `access-token-audience`, `allowed-resources`, `restrict-to-allowed-users`, `allowed-users`. Defaults keep every existing client unchanged.
- Optional env vars `CLAUDE_MCP_HUB_CLIENT_SECRET` and `CLAUDE_MCP_HUB_ALLOWED_USERS` (Secret `homelab-auth-secrets` keys `claude-mcp-hub-client-secret` and `claude-mcp-hub-allowed-users`, both `optional: true`). Without the secret the client is not seeded; without the allowlist every authorization request for it is rejected, with one startup WARN.
- Consent decisions are stored in `oauth2_authorization_consent` (previously kept in memory) for every client that requires consent; Flyway V8 adds `created_at`/`updated_at`; one audit log line per decision (client id, scopes; no username).

### Changed

- `StaticClientSeeder` skips clients whose secret resolves to blank. This makes optional clients such as `data-service` possible.
- A non-numeric query parameter now returns `400` instead of `500` (`MethodArgumentTypeMismatchException` handler).
- Changing a user's role (`PUT /api/v1/users/{id}`) removes the user's authorizations (refresh tokens) and consents. Setting the current role again removes nothing.
- Every user token is now checked against the `users` table when it is issued, not only against the authorities captured at sign-in. If the role there differs from the role at sign-in, the token gets `role=USER` until the user signs in again; a deleted or `INACTIVE` user gets `invalid_grant`. Before, a demoted admin kept receiving `role=ADMIN` tokens via refresh (up to 7 days) or by reusing their login session, and a deleted or deactivated user could still get tokens through an open login session. A promoted user gets `ADMIN` after signing out and in again. Access tokens issued before a change stay valid until they expire.
- Setting a user's status to `INACTIVE` (`PUT /api/v1/users/{id}`) removes the user's authorizations (refresh tokens) and consents; reactivating the user restores nothing, a new sign-in is needed (#107).
- Deleting a user (`DELETE /api/v1/users/{id}`) also removes the user's authorizations (refresh tokens) and consents, as a password reset already does (#107).
- `StaticClientSeeder` reads authentication methods, consent, access-token lifetime and refresh rotation from each client definition; defaults keep existing clients unchanged. Clients with `access-token-audience` are seeded with the setting `settings.client.homelab.audience-bound` and receive no codes or tokens while their configuration entry is missing.

- Token storage migrated from `refresh_tokens` table to `oauth2_authorization` table (Flyway V3)
- `TokenCleanupScheduler` now purges expired `oauth2_authorization` records (was: `refresh_tokens`)
- `server.forward-headers-strategy=native` required for correct issuer URL behind reverse proxy
- Username change and password reset now revoke all active OAuth2 authorizations, requiring re-authentication
- `PasswordEncoder` switched to `DelegatingPasswordEncoder` to support `{noop}`/`{bcrypt}` prefixes for OIDC client secrets
- API filter chain is now stateless (no sessions); login form uses a separate stateful filter chain
- OIDC client secret env vars must include the Spring Security `{id}` prefix (e.g. `{noop}secret`)
- Registered clients moved from in-memory to JDBC (`oauth2_registered_client`); after first boot, YAML edits to client definitions are no-ops — manage via `psql` or `/api/v1/clients`
- `device-service` OIDC client extended to multi-grant (`authorization_code` + `refresh_token` + `client_credentials`) with new `clients:admin` scope (for service-to-service calls to `/api/v1/clients`)
- `furchert-ch` OIDC client extended to multi-grant (`authorization_code` + `refresh_token` + `client_credentials`) with new `netmon:read` scope, so furchert-ch can fetch a service token for data-service (network monitoring NM-0, homelab#114 / #93, `docs/060-network-monitoring.md` §7.5). Flyway V6 applies the grant and scope to existing databases idempotently.
- `JwtAuthenticationConverter` now emits both `ROLE_*` (from `role` claim) and `SCOPE_*` (from `scope` claim) authorities

### Removed

- Sentry (doemefu/homelab#339): the unused `sentry-spring-boot-4` dependency, its configuration and the `SENTRY_DSN` variable. Errors are in the pod log as before.
- jjwt dependency (`io.jsonwebtoken:jjwt-*`)
- `RefreshToken` entity and `RefreshTokenRepository`
- `JwtService`, `JwtAuthenticationFilter`
- Proprietary `TokenCleanupScheduler` (replaced by a new scheduler purging `oauth2_authorization`)
- Proprietary auth endpoints: `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/jwks`

### Fixed

- Requests without a handler, with an unsupported HTTP method or an unsupported content type answer 404 / 405 (with `Allow`) / 415 in the usual JSON error shape instead of 500, and no longer log "Unhandled exception" at ERROR. Other Spring MVC request errors (e.g. missing parameter 400, upload size 413) keep their own status too (#147).
- k8s: raise CPU limit to 1 CPU and startupProbe budget to 300 s — pods scheduled on the 4-core node exceeded the 150 s startup budget under the 500m quota and crash-looped (#74).
- Error responses no longer collapse to an empty 403: the catch-all security chain now permits the container's ERROR-dispatch forward to `/error` (direct requests to `/error` still fall through to `denyAll()`; the forward is CSRF-exempt), so Spring Boot renders proper error bodies again — browsers had been downloading the empty responses (#77).
- OIDC RP-initiated logout with an unresolvable `id_token_hint` (purged authorization, `sid` mismatch) now ends the IdP session and redirects to `/login?logout` instead of failing with `invalid_token`, but only when the `id_token_hint` is a token signed by this server (expired/purged included) — this proves it came from a legitimate former RP session; forged or missing hints get the standard 400 error page instead, so the endpoint cannot be used as a cross-site forced-logout link (#77, #78).

---

## [0.1.0] — Initial release

### Added
- Initial implementation of homelab-auth-service
- JWT issuance and refresh using jjwt 0.12.6 + RSA key pair
- JWKS endpoint (`GET /api/v1/auth/jwks`) for downstream service token validation
- User CRUD: create, get, update, delete (`/api/v1/users`)
- Password reset with current-password verification for self-service
- Role-based access control: `USER`, `ADMIN`
- API versioning: all endpoints under `/api/v1/`
- Flyway V1 schema migration (users + refresh_tokens tables)
- Refresh token rotation on every refresh — DB-backed, revocable
- Logout invalidates all refresh tokens for the user
- Spring Boot 4.0.5 / Java 25 / Spring Security 7
- Multi-arch Docker image (`linux/amd64`, `linux/arm64`)
- K8s manifests (Deployment + Service, namespace `apps`)
- GitHub Actions CI: test + multi-arch build/push to ghcr.io

### Changed
- Refresh tokens are now SHA-256 hashed before database storage (breaking: existing tokens invalidated)
- JWKS endpoint includes `kid: "auth-service-v1"`; JWT headers now carry `kid`
- All timestamps migrated from `LocalDateTime` to `Instant` (`TIMESTAMPTZ` in PostgreSQL)
- `password_hash` column widened to `VARCHAR(255)`
- `refresh_tokens.token` column resized to `VARCHAR(64)` for SHA-256 hex strings
- K8s deployment image tag changed from `:latest` to `:<SHA>` placeholder
- Username changes and password resets now invalidate all refresh tokens for the user
- Unified error response format: filter-chain 401/403 and service-layer exceptions use consistent JSON shape

### Added
- `TokenCleanupScheduler`: expired refresh tokens are automatically purged every hour
- Service-layer validation for roles (`USER`/`ADMIN` only) and status (`ACTIVE`/`INACTIVE` only)
- `AccessDeniedException` and `BadCredentialsException` handlers in `GlobalExceptionHandler`
- Flyway V2 migration for schema changes above
