# homelab-auth-service — Overview

**OIDC Identity Provider (Spring Authorization Server)** for the furchert.ch homelab IoT ecosystem.

---

## Context & Purpose

The `homelab-auth-service` is the **central authentication and authorization service** for the doemefu homelab environment. It provides:

- **Single Sign-On (SSO)** across all homelab services via OIDC Authorization Code Flow with PKCE
- **Token issuance and validation** for service-to-service communication
- **User management** through a REST API for administrative tasks

### Architecture Position

```
auth-service (this service)
├── OIDC SSO ├──> LiteLLM (https://ai.furchert.ch)
├── OIDC SSO ├──> device-service (https://device.furchert.ch)
├── OAuth2 ├──> claude-mcp-hub (claude.ai connector; audience-bound tokens for the MCP hub)
└── JWKS endpoint ──> device-service (token validation)
                     └── JWKS endpoint ──> data-service (token validation)
```

**Key Design Principle:** Other services validate tokens by fetching the RSA public key from `/oauth2/jwks` at startup. There is **no runtime dependency** on auth-service for every request. This makes the architecture resilient — downstream services can continue validating tokens even if auth-service is temporarily unavailable.

---

## Features

### Core Capabilities

| Category | Feature | Description |
|----------|---------|-------------|
| **OIDC Provider** | OIDC Discovery | Endpoint at `/.well-known/openid-configuration` |
| | Authorization Code Flow | With PKCE support for web/mobile clients |
| | Client Credentials Flow | IoT device clients — short-lived MQTT JWT with `device_id` claim |
| | Refresh Tokens | Issued alongside access tokens (SSO clients only) |
| | UserInfo Endpoint | Returns standard OIDC claims + custom `role` claim |
| | JWT Tokens | Signed with RSA-2048 keys |
| | JWKS Endpoint | Public key rotation support via `/oauth2/jwks` |
| | RP-Initiated Logout | Endpoint at `/connect/logout` |
| **User Management** | CRUD API | Create, read, update, delete users |
| | Role-Based Access | Roles: `USER`, `ADMIN` |
| | Self-Service | Users can view own profile, reset own password |
| | Password Reset | Admin can reset any user, users can reset own with current password |
| | Status Management | Users can be `ACTIVE` or `INACTIVE` |
| **Administration** | Admin API | Full user CRUD with role elevation |
| | Token Cleanup | Automatic purge of expired OAuth2 authorizations and of consent pages older than one hour (every 10 minutes) |
| | Health Checks | `/actuator/health` for startup/readiness, `/actuator/health/liveness` for liveness |
| | OpenAPI Docs | Swagger UI at `/swagger-ui.html`, in-cluster only |

### Security Features

- **Password Hashing:** BCrypt with automatic encoding detection
- **Token Security:** RSA-2048 signed JWTs with configurable expiry
- **OIDC Client Secrets:** `{bcrypt}` hashes in production; other encodings such as `{noop}` (plaintext, local development) are accepted but logged as a WARN at start-up
- **Session Management:** Stateful sessions for OIDC flow, stateless JWT for API
- **CSRF Protection:** Enabled for form-based login, disabled for API endpoints
- **Failed-attempt throttle:** temporary in-memory locks on `POST /login` (per username and per client network), on the current password in a password change and on client authentication (per client IP and client id); known devices and known client secrets pass. A hashing gate bounds simultaneous password and client-secret checks. Details in `INTERFACES.md` Important Notes

---

## Accessible URLs & APIs

### Base URL

- **Production:** `https://auth.furchert.ch`
- **Cluster-internal:** `http://auth-service.apps.svc.cluster.local:8080`

The admin API (`/api/v1/*`), the Swagger UI and the OpenAPI documents are internal-only: the Cloudflare Tunnel answers `404` for them on the public hostname (doemefu/homelab#306). Use the cluster-internal URL, or a port-forward from a workstation ([INTERFACES.md §4](./INTERFACES.md#4-rest-api-interface)).

### OIDC Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/.well-known/openid-configuration` | None | OIDC Discovery document |
| GET | `/oauth2/authorize` | Session (form login) | Authorization endpoint — initiates OIDC flow |
| POST | `/oauth2/token` | Client credentials (Basic; `client_secret_post` also for `claude-mcp-hub`) | Token endpoint — `authorization_code` (SSO) and `client_credentials` (IoT device, `device-service`, `furchert-ch`) grants |
| GET | `/oauth2/jwks` | None | JSON Web Key Set — public keys for token validation |
| GET | `/userinfo` | Bearer token | OIDC UserInfo endpoint — returns user claims |
| POST | `/connect/logout` | Session | RP-Initiated Logout — redirects to post-logout URL |
| GET | `/login` | None | Login page — form-based authentication |

### User CRUD API (v1)

**Base Path:** `/api/v1/users`

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/users?page&size` | ADMIN | List users, ordered by id (`size` 1–100, default 50) |
| POST | `/api/v1/users` | ADMIN | Create a new user |
| GET | `/api/v1/users/{id}` | Bearer token (ADMIN or self) | Get user details |
| PUT | `/api/v1/users/{id}` | ADMIN | Update user (username, email, role, status) |
| DELETE | `/api/v1/users/{id}` | ADMIN | Delete user |
| POST | `/api/v1/users/{id}/reset-password` | ADMIN or self | Reset password (self requires current password) |

### Device Client API (v1)

**Base Path:** `/api/v1/clients` — internal admin API for IoT device OAuth2
client lifecycle. See [INTERFACES.md §8](./INTERFACES.md) for full details.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/v1/clients` | ADMIN or `clients:admin` scope | Create a device client (returns one-time secret) |
| GET | `/api/v1/clients` | ADMIN or `clients:admin` scope | List device clients (`client_kind='device'`) |
| GET | `/api/v1/clients/{clientId}` | ADMIN or `clients:admin` scope | Get a device client, or `404` |
| DELETE | `/api/v1/clients/{clientId}` | ADMIN or `clients:admin` scope | Delete a device client (idempotent) |

### Login-Event API (v1)

**Base Path:** `/api/v1/login-events` — transient outbox of form-login attempts,
pulled by data-service (network monitoring, `../docs/060-network-monitoring.md` §7.6).
See [INTERFACES.md §2](./INTERFACES.md) for the payload and configuration.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/v1/login-events?after=&limit=` | `login-events:read` scope (client `data-service`) | Page of login events by id cursor; `503` while the feature is disabled |

### Management & Documentation

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/actuator/health` | None | Health check — K8s startup/readiness; `/actuator/health/liveness` for liveness |
| GET | `/actuator/info` | None | Service metadata |
| GET | `/swagger-ui.html` | Session (form login) | Swagger UI — interactive API documentation (in-cluster only) |
| GET | `/api-docs` | Session (form login) | OpenAPI JSON specification (in-cluster only) |

---

## Technology Stack

| Component | Version/Technology |
|-----------|-------------------|
| **Runtime** | Java 25 (Temurin) |
| **Framework** | Spring Boot 4.2.1 |
| **Security** | Spring Security 7, Spring Authorization Server |
| **OIDC** | OpenID Connect 1.0 |
| **JWT** | RSA-2048 signed tokens |
| **Database** | PostgreSQL (Flyway migrations) |
| **ORM** | Spring Data JPA (Hibernate) |
| **API Docs** | SpringDoc OpenAPI 3.3.0 |
| **Templating** | Thymeleaf (login page) |
| **Container** | Multi-arch Docker (linux/amd64 + linux/arm64) |

---

## Service Contracts

### Token Claims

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

**Device client (`client_credentials`) tokens** carry a `device_id` claim
instead of `role` — meant as the MQTT username once Mosquitto checks device tokens (infrastructure docs/053, draft):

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

**`claude-mcp-hub` access tokens** are bound to the MCP hub: header `typ: at+jwt`, `aud`
= the hub URL (a single audience is serialised as a string), a `client_id` claim, no `role`
and no ID token. See `INTERFACES.md` §2 "claude-mcp-hub".

```json
{
  "sub": "username",
  "aud": "https://mcp.furchert.ch/mcp",
  "client_id": "claude-mcp-hub",
  "scope": ["mail:read", "calendar:read"],
  "iss": "https://auth.furchert.ch",
  "iat": 1714234567,
  "exp": 1714235167
}
```

### Token Expiry

- **Access Token:** 15 minutes (configurable via `app.jwt.access-token-expiry`)
- **`claude-mcp-hub` Access Token:** 10 minutes; its refresh token rotates on every refresh
- **Device Client Token:** 1 hour (`app.oidc.device-clients.access-token-ttl-seconds`), no refresh token
- **Refresh Token:** 7 days (configurable via `app.jwt.refresh-token-expiry`)
- **Authorization Code:** 5 minutes (hardcoded)

### Client Configuration

All OIDC clients are configured in `application.yaml` under `app.oidc.clients`. Each client requires:

- `client-id`: Unique identifier
- `client-secret`: Spring Security encoded, `{bcrypt}` in production (`{noop}` only for local development)
- `redirect-uris`: List of allowed callback URLs
- `post-logout-redirect-uris`: Where to redirect after logout
- `scopes`: List of OIDC scopes (typically `openid`, `profile`, `email`)
- `grant-types` (optional): defaults to `authorization_code` + `refresh_token`
- further optional per-client keys (authentication methods, consent, token lifetime, refresh rotation, audience-bound tokens, allowed `resource` values, user allowlist): see `INTERFACES.md` §2 "claude-mcp-hub"

A client whose secret resolves to blank is not seeded. The `data-service` client relies
on that: its secret env var is optional.

See [INTERFACES.md](./INTERFACES.md) for client integration details.

---

## Related Repositories

| Repository | Purpose |
|------------|---------|
| [doemefu/homelab](https://github.com/doemefu/homelab) | Infrastructure-as-Code — Ansible, K3s cluster, platform services (PostgreSQL, InfluxDB, Mosquitto) |
| [doemefu/homelab-device-service](https://github.com/doemefu/homelab-device-service) | Real-time IoT device management — MQTT subscriber, InfluxDB writer, WebSocket broadcast, scheduling |
| [doemefu/homelab-data-service](https://github.com/doemefu/homelab-data-service) | Historical data queries (InfluxDB) + schedule CRUD |

Full architecture documentation: [homelab/docs/](https://github.com/doemefu/homelab/tree/main/docs)
