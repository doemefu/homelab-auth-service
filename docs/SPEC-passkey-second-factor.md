# SPEC — Passkey as Second Factor per OAuth Client

> Require a passkey (WebAuthn) in addition to the password when a user authorizes a client that is flagged for it. First and only flagged client: `claude-mcp-hub`. No other client changes behaviour.

**Status:** Accepted (2026-12-22). Implementation follows § 11.
**Issue:** [#108](https://github.com/doemefu/homelab-auth-service/issues/108)
**Cross-references:**
- `homelab` repository, `docs/080-mcp-hub.md` §4 — authorization contract of `claude-mcp-hub` (consent, token shape, revocation levers L1–L6)
- `homelab` repository, `docs/adr/0003-mcp-hub-authorization.md` — auth-service as authorization server of the hub
- [`DEPLOYMENT.md`](../DEPLOYMENT.md) § Runbooks — "Revoke the authorizations and the consent"

Sources are numbered [S1]… and listed in § 14. "Framework" means Spring Security 7.2.1, the version that Spring Boot 4.2.1 (this repository's parent) manages.

---

## 1. Decisions already taken

| # | Decision |
|---|---|
| O1 | The second factor is a passkey, not TOTP |
| O2 | It applies only to the authorization of `claude-mcp-hub` at first |
| O3 | The dependency `org.springframework.security:spring-security-webauthn` is approved |
| O4 | Spec first, then small pull requests; two registered passkeys and a documented emergency exit before it is switched on |

**Non-goals:** login without a password; a second factor for all logins; TOTP or recovery codes; changes to the hub, its token shape or its scopes; attestation checks of authenticator models.

## 2. What the framework provides, and what it does not

| Finding (7.2.1) | Consequence for this design |
|---|---|
| `spring-security-webauthn` is in the Spring Security BOM, so it needs no version here. It brings `com.webauthn4j:webauthn4j-core:0.31.11.RELEASE`, which was built against Jackson 3.2.3 (`jackson-databind`, `jackson-dataformat-cbor`); the Boot BOM pins both to 3.1.9 [S1] | PR 1 proves the combination in CI with a real registration and assertion before anything depends on it |
| `http.webAuthn(...)` adds options, registration and authentication endpoints. Creation and request options are served by filters placed **before** `AuthorizationFilter` [S2] | Not used. An own chain puts every path behind one deny-by-default rule (§ 4.1) |
| A successful `POST /login/webauthn` is a complete login of its own; the stock provider does not look at the account status [S3] | An own step-up provider accepts a passkey only on top of an existing password session (§ 4.2) |
| The stock result type `WebAuthnAuthentication` is not covered by the Jackson modules that `JdbcOAuth2AuthorizationService` loads by default; `FactorGrantedAuthority` is, including its `issuedAt` [S4] | The session keeps its `UsernamePasswordAuthenticationToken`; only a `FACTOR_WEBAUTHN` authority is added |
| `@EnableMultiFactorAuthentication` works application-wide: it merges factors in every authentication filter [S5] | Not used, because other clients must not change |
| `AllRequiredFactorsAuthorizationManager` with `RequiredFactor.validDuration` checks presence and age of a factor [S5] | Used for the rules in § 3 and § 4.1 |
| `JdbcPublicKeyCredentialUserEntityRepository` and `JdbcUserCredentialRepository` exist, with fixed table names `user_entities` and `user_credentials` and a PostgreSQL schema [S6]. Without repository beans the DSL stores passkeys in memory | JDBC repositories, tables created by Flyway (§ 7) |
| Every `POST`/`DELETE` of the feature needs the CSRF token; challenges live in the HTTP session and are removed at first use [S1]. The 5-minute timeout in the options is only a hint to the browser [S7] | Works with the existing in-memory sessions and one replica. An unused challenge ends with the session, which is accepted: it is single-use and tied to that session |
| The registration filter has no hook for a code, a name rule or log lines, and a failed registration leaves it as an unhandled exception [S2]. The default page uses an inline script [S1] | Own controllers for registration and removal, own Thymeleaf pages with an external script (§ 4.1, § 6) |

## 3. Enforcement

### 3.1 The rule

A client definition gets one new runtime property, read like `restrict-to-allowed-users` (never stored in `oauth2_registered_client`, because the seeder does not update existing rows):

```yaml
app:
  oidc:
    clients:
      - client-id: claude-mcp-hub
        require-passkey: ${CLAUDE_MCP_HUB_REQUIRE_PASSKEY:false}
        passkey-grant-max-age: 90d
```

For a client with `require-passkey: true`:

> A token is issued through a user-driven grant only if the user signed in with the password **and** confirmed with a passkey, bound to the same account, when the grant was created.

The rule is enforced at two independent places.

**E1 — authorization endpoint (asks for the passkey).** Chain 1 gets one additional `authorizeHttpRequests` rule in front of `anyRequest().authenticated()`. In 7.2.1 `OAuth2AuthorizationEndpointFilter` runs after `AuthorizationFilter`, so the rule covers both the authorization request and the consent submission [S8].

| Request to `/oauth2/authorize` | Requirement |
|---|---|
| Any value of the `client_id` parameter names a flagged client; authorization request by `GET` or `POST` | `FACTOR_PASSWORD` present and `FACTOR_WEBAUTHN` not older than 10 minutes |
| Consent submission for a flagged client | Both factors present (no age limit, so reading the consent page slowly does not fail) |
| Everything else | Unchanged: authenticated |

A missing or expired factor is answered by chain 1's access-denied handling: the request is saved in the session and the browser goes to `/login/passkey`. After the confirmation the saved authorization request runs again. A consent submission cannot be replayed (the request cache keeps `GET` only); the step-up page then says "Start the connection again from the application".

**E2 — token issuance (the authoritative check).** In the token customizer, directly after the service-scope check and before anything that shapes or returns a token, including the audience mapping of #101: for a flagged client and every grant except `client_credentials`, the principal stored with the authorization must contain `FACTOR_PASSWORD` and `FACTOR_WEBAUTHN`; otherwise `invalid_grant`. This check reads only the resolved `RegisteredClient` and the stored principal, never a request parameter or a claim, and it holds whatever path created the authorization. The token customizer sees the stored principal both at the code exchange and at every refresh [S9].

**Not in `ClientAuthorizationRequestValidator`.** That validator runs in the pre-validation filter, before `AuthorizationFilter`, and is not repeated for a validated request [S8]. A check there would answer `access_denied` to a password session before the passkey could be requested. The existing user allowlist stays where it is and therefore runs before the passkey question.

### 3.2 Cases

| Case | Behaviour |
|---|---|
| Not signed in | `/login` → `/login/passkey` → consent (if needed) → callback |
| Already signed in with the password only, for example through another client | `/login/passkey` → consent (if needed) → callback |
| Passkey confirmed less than 10 minutes ago in this session | No further question |
| Signed in again on `/login` | The new session state holds the password factor only; the passkey is asked again |
| `prompt` parameter | Evaluated by the framework only for requests with the `openid` scope [S8]. `claude-mcp-hub` has no `openid` scope, so `prompt` has no effect; E1 and E2 apply regardless |
| Refresh of a grant created with a passkey | No interaction. The stored principal carries the factor |
| Refresh of a grant created before the switch-on | `400 invalid_grant`; the client asks the user to sign in (§ 8) |
| User without a passkey | The step-up page says that no passkey is registered and that enrolment needs an enrolment code. No token |
| User not on the client's allowlist | `access_denied` as today, no passkey question |
| Pushed authorization requests, device grant | Not enabled for this client. E2 covers them if they ever are |

### 3.3 Other clients

E1 and E2 match on the flag only. Two side effects are possible for another OIDC client used **in the same browser session after** a step-up. They follow from the framework and are accepted:

- `auth_time` in an id_token issued afterwards is the time of the passkey confirmation, because the framework uses the newest factor [S9].
- The session id changes at step-up (§ 4.2). A logout started by an application whose id_token is older than the step-up can end on `/login?logout` instead of the application's own page. The session is ended either way.

`ExistingClientsUnchangedGateTest` is extended: with the flag on for `claude-mcp-hub`, every other client gets the same responses and claims with a password-only session.

## 4. Step-up

### 4.1 Filter chain

A new chain, between the login chain and the final deny-all chain, exists only while `app.passkey.enabled` is true. It matches exactly the paths below; the login chain, `/login` and its CSP stay untouched.

| Path | Method | Purpose | Rule |
|---|---|---|---|
| `/login/passkey` | GET | Step-up page | `FACTOR_PASSWORD` |
| `/webauthn/authenticate/options` | POST | Challenge for an assertion (framework filter) | `FACTOR_PASSWORD` |
| `/login/webauthn` | POST | Verifies the assertion (framework filter, own provider § 4.2) | `FACTOR_PASSWORD` |
| `/account/passkeys` | GET | List, register, test, remove | `FACTOR_PASSWORD` |
| `/account/passkeys/options`, `/account/passkeys` | POST | Registration (own controller) | `FACTOR_PASSWORD`, and an enrolment code in the body (§ 5) |
| `/account/passkeys/{id}` | DELETE | Removal (own controller) | `FACTOR_WEBAUTHN` not older than 10 minutes; own passkeys only |
| `/passkey/passkey.js`, `/passkey/passkey.css` | GET | Static files | Public |
| anything else in the chain | | | Denied |

The two framework filters are placed after `AuthorizationFilter`. The controllers call `WebAuthnRelyingPartyOperations` and the repositories directly and answer a failed ceremony with 4xx. A request without a session goes to `/login` (HTML) or gets 401 (fetch). CSRF stays on; the pages hand the token to the script through `<meta>` tags and the script sends it as a header.

The edge rate limit counts the exact paths `/login` and `/oauth2/token` (spec 080 §4.7), so the additional requests do not use up its budget.

### 4.2 Verification

The step-up provider accepts an assertion only if all of these hold, and otherwise answers 401 without changing the session:

1. The current authentication is a `UsernamePasswordAuthenticationToken` with `FACTOR_PASSWORD`.
2. The passkey belongs to the user of the current session. This is checked first, because the framework saves counter and `last_used` before it returns the user [S7]. The check locks the row, and steps 2 to 4 run in one transaction: the framework's save inserts a missing row, so without the lock a passkey removed in the meantime would come back.
3. The account is read again and is `ACTIVE`. Nothing else is taken from that read.
4. `WebAuthnRelyingPartyOperations.authenticate` verifies the assertion (challenge, origin, RP id, signature, counter) with **user verification `required`**. The framework default is `preferred`, and the server checks the flag only for `required` [S7]; both options customizers set it.

Result: the **current** authentication, extended through `toBuilder()` by a new `FACTOR_WEBAUTHN` that replaces an earlier one. Principal and role stay those of the sign-in. The principal is not rebuilt from `UserDetailsService`: that object still carries the password hash, which only `ProviderManager` erases [S3], and a new role would take effect without a new sign-in, against `INTERFACES.md`.

The session id is changed (`ChangeSessionIdAuthenticationStrategy`, set explicitly because the WebAuthn filter has no default strategy). The provider is called without the shared `ProviderManager`, so no second login event is recorded and the login throttle does not count it.

A passkey is never sufficient on its own: rule 1 fails without a password session.

## 5. Enrolment

### 5.1 Who may register, and when

Every registration needs a password session **and a one-time enrolment code**. One code registers one passkey, the first as well as any later one. A confirmation with an existing passkey does not replace the code: there is one path to build and test, and a session cannot register a passkey without an action in the cluster. The cost is one more command for the second passkey.

Options considered:

| Option | Assessment |
|---|---|
| **A. One-time enrolment code, created with cluster access (recommended)** | Bound to one user, valid 15 minutes, single use, stored as a hash. Needs no deployment and is also the emergency exit (§ 9) |
| B. Time-limited enrolment window through configuration | Open for every signed-in user while it lasts; needs two pull requests (open, close); easy to leave open |
| C. Registration only from the home network | The service sees header-derived addresses (#133 is open), so the network is not a reliable proof here; blocks enrolment while travelling |

**Creating a code (option A).** One statement creates the code, stores only its hash and prints the code once. The value has 122 random bits, so an unsalted SHA-256 is sufficient. `<username>` is the stored auth-service username.

```bash
kubectl -n apps exec -i postgresql-0 -c postgresql -- psql -U postgres -d homelabdb -v ON_ERROR_STOP=1 -tA <<'SQL'
WITH c AS MATERIALIZED (SELECT gen_random_uuid()::text AS code),
     i AS (INSERT INTO passkey_enrolment_codes (username, code_hash, expires_at)
           SELECT '<username>', encode(sha256(convert_to(code, 'UTF8')), 'hex'), now() + interval '15 minutes' FROM c)
SELECT code FROM c;
SQL
```

**Using a code.** The page sends the code with both registration requests; no proof is kept in the session.

1. **Options:** the code must exist for the current user, be unused and not expired. It is not used up yet, so a cancelled browser dialog can be repeated.
2. **Registration:** the user in the stored creation options must be the current user. One transaction marks the code as used (conditional update on user, hash, `used_at IS NULL` and `expires_at > now()`; exactly one row) and saves the passkey. Parallel requests therefore register one passkey, and a failed verification leaves the code usable.

The binding to the account is the `username` of the code row, so a code does not carry over when another user signs in within the same browser session. Wrong, used and expired codes get the same answer.

### 5.2 Two passkeys

The second passkey must be **independent** of the first. A passkey in a synchronised key store appears on all devices of that account and is lost with the account, so two devices sharing one key store count as one. The registration options exclude passkeys that are already registered [S7], so the same key store is normally refused a second time. The list shows "synchronised" or "this device only" from the stored `backup_eligible` value. The server cannot prove independence; it is a precondition of PR 5 (§ 11).

A phone or a security key can be registered from a computer through the browser's own device selection.

### 5.3 Naming, listing, removing

- **Name:** required, 1–64 characters after trimming, shown escaped. It is chosen at registration; renaming means remove and register again.
- **List:** name, created, last used, synchronised or not. Never public keys or credential ids as visible text.
- **Test:** a button runs the step-up and stays on the page, even if an authorization request is waiting in the session.
- **Remove:** needs a fresh passkey confirmation. A removal waits for a confirmation that is running with the same passkey; one that comes later is refused. The page asks again before the last one is removed; without a passkey the flagged client is refused (§ 9.2).
- Removing a passkey ends neither running sessions nor existing grants. After a **loss**, follow § 9.3.

### 5.4 Account changes

| Event | Passkeys |
|---|---|
| Username changed | Follow the user (`ON UPDATE CASCADE`) |
| User deleted | Deleted (`ON DELETE CASCADE`), so a later account with the same name starts without passkeys |
| User deactivated | Kept, unusable: the password login already fails, and rule 3 of § 4.2 refuses the step-up |
| Password reset or role change | Kept. Grants are revoked as today |

## 6. Relying party, browser and edge

| Setting | Value | Reason |
|---|---|---|
| `app.passkey.rp-id` | `auth.furchert.ch` | The narrowest value. The parent domain would make the passkeys usable for every subdomain. **A later change invalidates all passkeys** [S10] |
| `app.passkey.allowed-origins` | `https://auth.furchert.ch` | Exactly one origin. Local development and tests use `localhost` with its port |
| User verification | `required` | Device PIN or biometrics; see § 4.2 |
| Resident key | `required` (framework default) | |
| Attestation | `none` (framework default) | The authenticator model is not evaluated |

- **Cloudflare Tunnel:** the origin is part of the data that the authenticator signs, and it is compared with the configured value, not with request headers. The tunnel and `forward-headers-strategy` therefore do not influence verification. The host name must stay the one users see.
- **Session cookie:** unchanged (`Secure`, `HttpOnly`, `SameSite=Lax`). The step-up requests are same-origin; the entry from the client is a top-level `GET`, which `Lax` allows.
- **Session timeout:** unchanged (Boot default, 30 minutes).
- **CSP of the passkey pages only:** `default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`. No inline script and no inline style. `/login` keeps its CSP without any script.
- **Script:** one small own file. It starts the ceremony on a button press, not on page load, because browsers may require a user gesture. Without WebAuthn support the page says so. The framework's login script is not used, since it sends every failure to `/login?error`, which would be misleading here.
- **Embedded browsers:** whether the sign-in window of every client application offers passkeys is not verified. Adding the connector in a desktop browser is the reference path.

## 7. Data model — one Flyway migration

PR 1 takes the next free number: V13 or later, since V12 belongs to #195. Additive only: an older image runs on the new schema.

```sql
-- Table and column names are fixed by Spring Security's JDBC repositories.
CREATE TABLE user_entities (
    id           VARCHAR(1000) PRIMARY KEY,              -- random WebAuthn user handle, no personal data
    name         VARCHAR(50)  NOT NULL UNIQUE
                 REFERENCES users (username) ON UPDATE CASCADE ON DELETE CASCADE,
    display_name VARCHAR(200)
);

CREATE TABLE user_credentials (
    credential_id                VARCHAR(1000) PRIMARY KEY,
    user_entity_user_id          VARCHAR(1000) NOT NULL REFERENCES user_entities (id) ON DELETE CASCADE,
    public_key                   BYTEA         NOT NULL,
    signature_count              BIGINT,
    uv_initialized               BOOLEAN,
    backup_eligible              BOOLEAN       NOT NULL,
    authenticator_transports     VARCHAR(1000),
    public_key_credential_type   VARCHAR(100),
    backup_state                 BOOLEAN       NOT NULL,
    attestation_object           BYTEA,
    attestation_client_data_json BYTEA,
    created                      TIMESTAMPTZ,
    last_used                    TIMESTAMPTZ,
    label                        VARCHAR(1000) NOT NULL
);
CREATE INDEX idx_user_credentials_user ON user_credentials (user_entity_user_id);

CREATE TABLE passkey_enrolment_codes (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username   VARCHAR(50) NOT NULL REFERENCES users (username) ON UPDATE CASCADE ON DELETE CASCADE,
    code_hash  VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

Differences from the upstream schema [S6]: foreign keys, `UNIQUE` on the name, `TIMESTAMPTZ` (repository convention), the index and a shorter `name`. The tables hold public keys only; a database dump contains nothing that can sign. Enrolment codes older than 24 hours are deleted when a code is used.

## 8. Existing grants and refresh tokens

- **Lifetime today:** refresh tokens of `claude-mcp-hub` rotate at every use and are valid for 7 days from the last use, so a grant in regular use has no end date.
- **A refresh never asks for a passkey.** No user is present. E2 only checks that the grant was created with one.
- **Grants from before the switch-on** therefore end at their next refresh; an access token already issued stays valid for at most 10 minutes. These grants are refused, not deleted: if the flag is switched off again within the 7 days, they work again. To end them for good, run the existing runbook "Revoke the authorizations and the consent" for `claude-mcp-hub` once, right after the switch-on.
- **What Claude shows:** the go-live drill of the hub (2026-10-01) showed that Claude asks for a new login when a refresh is refused. After the runbook the consent page appears as well, because the consent row is gone. Removing the connector in Claude is not a revocation: it sends no request to auth-service (spec 080 §4.6).
- **End date (Q2):** `FACTOR_WEBAUTHN` carries the time of the confirmation. With `passkey-grant-max-age` set, E2 answers `invalid_grant` once the confirmation is older. Claude's access to the hub then **stops until the user signs in again with a passkey**. The value comes from configuration, so a change applies to existing grants too. Without the property there is no end date.

## 9. Switch, misconfiguration and emergency exit

### 9.1 Two switches

| Switch | Default | Meaning |
|---|---|---|
| `app.passkey.enabled` (`PASSKEY_ENABLED`) | `false` | Enrolment and step-up pages exist |
| `require-passkey` per client (`CLAUDE_MCP_HUB_REQUIRE_PASSKEY`) | `false` | The client requires it |

Both are plain values in `k8s/deployment.yaml` and change by pull request. At start-up one INFO line names the clients that require a passkey, or `none`, so that a lost environment entry is visible. Some weeks after PR 5 the default of the second switch becomes `true` (PR 6).

### 9.2 Behaviour when something is wrong

Principle: the flagged client fails closed, the identity provider keeps running.

| Situation | Behaviour |
|---|---|
| Requirement on, feature off | E1 and E2 refuse `claude-mcp-hub`; one WARN at start-up. Other clients unaffected |
| RP id or origins missing or inconsistent (origin not `https`, host not covered by the RP id; `localhost` exempt) | The feature counts as off, one WARN names the property. With the requirement on: as above |
| Requirement on, the user has no passkey | Refused. With one passkey it works |
| Value of a switch is not a boolean, an empty value included | Start-up fails, the new pod does not become ready and the old one keeps serving. Fix or revert the pull request |
| Entry of the requirement missing or its name misspelled | The default applies: off until PR 6. The start-up line says `none` |
| Database not reachable | As today: no login at all |
| An older image without this feature is deployed | The requirement is not enforced. Do this only knowingly |

### 9.3 Loss of a passkey, and emergency exit

Needs cluster access. It never disables the requirement and leaves no bypass behind: without a passkey the client cannot be authorized. The order matters: a running session keeps a confirmation it already has, so sessions end before the grants are revoked.

1. Delete the passkey. If another one is left: confirm with it on `https://auth.furchert.ch/account/passkeys` and remove the lost one. If all are lost, delete them in the database (credentials follow by cascade):
   ```bash
   kubectl -n apps exec postgresql-0 -c postgresql -- psql -U postgres -d homelabdb -c "DELETE FROM user_entities WHERE name = '<username>'"
   ```
2. Restart the pod. This ends all login sessions, of every user:
   ```bash
   kubectl -n apps delete pod -l app=auth-service
   ```
3. Run "Revoke the authorizations and the consent" for `claude-mcp-hub`. An access token already issued stays valid for at most 10 minutes; the hub's kill switch (spec 080 §4.6, L2) is faster.
4. Sign in with the password and register the replacement, one enrolment code per passkey (§ 5.1).
5. Connect the client again.

If the feature itself is defective, switch the requirement off by pull request (§ 11, rollback of PR 5).

A database restore brings back the passkeys of the time of the dump; check the list afterwards.

## 10. Audit and metrics

- **Log lines (this feature):** one line per event, INFO for success and WARN for refusal: `passkey registered`, `passkey removed`, `passkey step-up succeeded|refused`, `enrolment code used|refused`, `authorization refused: passkey missing` (E2, with the client id). Fixed reason codes; no usernames, passkey names, credential ids, codes or addresses. This follows the existing log rules.
- **Database:** `created` and `last_used` per passkey, `used_at` per enrolment code.
- **Login events (later, contract first):** the outbox accepts only `success`, `failure` and `locked` (a database constraint), and the read API of data-service knows the same three values. Step-up events are therefore **not** written into it by this feature. They join the audit event types planned in #109: first the contract (`homelab` repository, `docs/060-network-monitoring.md` §7.6), then data-service, then auth-service.
- **Metrics:** auth-service exposes no metrics endpoint yet (#80). When it does: counters for step-ups, registrations and E2 refusals, labelled by outcome only. No new dependency for this feature.

## 11. Pull requests

The order is binding, and reverts go in reverse order. Up to PR 4 nothing changes for any user.

| PR | Content | Visible effect | Rollback |
|---|---|---|---|
| 1 | Dependency, Flyway migration (V13 or later), JDBC repositories, `app.passkey.*` with validation, software test authenticator, Jackson compatibility test | None | Revert the PR **but keep the migration file**. Without it the next migration with that number fails validation and stops the start-up (same rule as for V8 in `DEPLOYMENT.md`) |
| 2 | Passkey chain, pages, enrolment codes, step-up provider, behind `app.passkey.enabled=false`; browser test (Q3). The registration controller removes the creation options from the session **before** it verifies, as the framework filter does, so that each challenge is used once; with a test | None in production | Revert, or leave off |
| 3 | `require-passkey` with E1 and E2 (and the end date of Q2), flag off; gate tests for all clients. Starts after the first, additive step of the audience change (#101) is merged | None | Revert, or leave off |
| 4 | `INTERFACES.md`, `DEPLOYMENT.md` runbooks (enrolment, switch-on, emergency exit), `CHANGELOG.md`; the row lock of § 4.2 | None | Revert |
| 4a | `PASSKEY_ENABLED=true` in `k8s/deployment.yaml`, a pull request of its own so that the owner chooses the moment | The passkey pages exist | Set the value back to `false` |
| 5 | `CLAUDE_MCP_HUB_REQUIRE_PASSKEY=true` in `k8s/deployment.yaml`. **Precondition:** two independent passkeys are registered (§ 5.2), recommended one synchronised key store and one hardware security key kept elsewhere | The hub requires a passkey | Set the value back to `false`; grants from before the switch-on work again unless they were revoked |
| 6 | Some weeks later: default `true` in `application.yaml` | None | Set the value to `false` in `k8s/deployment.yaml` |
| Follow-up, `homelab` repository | Note in spec 080 §4.1 and §4.6 and in ADR 0003 | Documentation | — |

PR 1 and PR 2 do not touch the token customizer and can run in parallel with #101. Once device-service or data-service rely on the audiences of #101, auth-service must not go back behind that step; with this order no passkey rollback crosses it. After PR 5, undo a change with a revert commit, not with an older image (§ 9.2).

Each pull request needs an independent review. PR 5 is merged only after steps 1–4 of § 11.1.

### 11.1 Owner steps

1. After PR 4a is live, sign in and open `https://auth.furchert.ch/account/passkeys`.
2. Create an enrolment code (§ 5.1) and register the first passkey. Create a second code and register the second, independent one.
3. Test each passkey once with "Test passkey" on the same page.
4. Run the count query (§ 11.2). The result must be 2 or more.
5. Merge PR 5, wait for the rollout and check that the start-up line reads `Clients that require a passkey: claude-mcp-hub`.
6. Run "Revoke the authorizations and the consent" for `claude-mcp-hub`.
7. In Claude, connect again: password, passkey, consent. Check that a hub tool answers.
8. Sign in to one other application and check that no passkey is requested.

### 11.2 Count query

```bash
kubectl -n apps exec postgresql-0 -c postgresql -- psql -U postgres -d homelabdb -tAc "SELECT count(*) FROM user_credentials c JOIN user_entities e ON e.id = c.user_entity_user_id WHERE e.name = '<username>'"
```

## 12. Tests

All tests run in CI.

| Level | Covers |
|---|---|
| **Software authenticator** (own test class: EC key pair, builds attestation `none` and assertions as CBOR/JSON) with MockMvc and PostgreSQL in Testcontainers | Real registration and verification without a browser: happy path; refused for wrong origin, RP id, challenge or signature, missing user verification, another user's passkey (its record stays unchanged), inactive user, missing password factor. A failed registration answers 4xx. After a step-up the principal holds no password, the role is the one from sign-in, and a second step-up renews the time |
| **Gate tests for the flagged client** | No session; password-only session; expired factor; `POST` authorization request; several `client_id` values; consent submission without the factor; code exchange and refresh with and without the factor; end date; requirement on with the feature off |
| **Storage round trip** | An authorization whose principal carries both factors is written, read back and refreshed; `issuedAt` survives and the stored row contains no password hash |
| **`ExistingClientsUnchangedGateTest`** | Every other client, flag on (§ 3.3) |
| **Enrolment** | Without a code; code expired, used, of another user; creation options of another user in the same browser session; parallel registrations with one code save one passkey; rename and delete cascades |
| **Login events and throttle** | A step-up creates no outbox row and does not count as a login attempt |
| **Pages** | CSP and cache headers of the passkey pages; `/login` headers unchanged (`LoginPageHeadersIntegrationTest`); the paths are denied as before while the feature is off |
| **Production configuration** | `ProductionYaml…Test` classes: defaults are off; RP id and origin match the issuer |
| **Browser test (Q3)** | Headless Chrome with a virtual authenticator through the DevTools protocol, as in Spring Security's own test [S11]: register, authorize the hub, cancel. The `ubuntu-latest` runner image ships Chrome and a matching ChromeDriver [S12]. Tagged, so that a local `./mvnw test` does not need a browser |

## 13. Owner decisions (2026-12-22)

| # | Question | Decision |
|---|---|---|
| Q1 | How is a registration authorised (§ 5.1)? | **Option A**, a one-time code created with cluster access, valid 15 minutes, one per passkey. It is also the emergency exit, so there is only one mechanism to test |
| Q2 | Should a hub grant end some time after the passkey confirmation, even when in regular use (§ 8)? | **Yes, after 90 days.** Plainly: on that day Claude's access to mail and calendar through the hub stops, also for scheduled tasks, until the owner signs in again with a passkey. That is about four times a year. The alternative is no end date, as today |
| Q3 | May `org.seleniumhq.selenium:selenium-java` be added as a **test-only** dependency (version managed by Spring Boot, 4.51.0)? | **Yes.** The software authenticator covers the server; only a browser test covers the script, the CSP and the pages together. Without it, these are checked by hand in § 11.1 |

Later, not part of this decision: the same flag for other consent clients (possible by configuration) or a rule for administrator logins (needs its own design).

## 14. Sources

Checked on 2026-12-22. Source files are linked at tag `7.2.1`.

- **[S1]** Spring Security reference, [Passkeys](https://docs.spring.io/spring-security/reference/servlet/authentication/passkeys.html) ([7.2.1 text](https://github.com/spring-projects/spring-security/blob/7.2.1/docs/modules/ROOT/pages/servlet/authentication/passkeys.adoc)); versions from the [Spring Boot 4.2.1 BOM](https://repo1.maven.org/maven2/org/springframework/boot/spring-boot-dependencies/4.2.1/spring-boot-dependencies-4.2.1.pom) and the [webauthn4j-core POM](https://repo1.maven.org/maven2/com/webauthn4j/webauthn4j-core/0.31.11.RELEASE/webauthn4j-core-0.31.11.RELEASE.pom)
- **[S2]** [`WebAuthnConfigurer`](https://github.com/spring-projects/spring-security/blob/7.2.1/config/src/main/java/org/springframework/security/config/annotation/web/configurers/WebAuthnConfigurer.java), [`WebAuthnRegistrationFilter`](https://github.com/spring-projects/spring-security/blob/7.2.1/webauthn/src/main/java/org/springframework/security/web/webauthn/registration/WebAuthnRegistrationFilter.java)
- **[S3]** [`WebAuthnAuthenticationProvider`](https://github.com/spring-projects/spring-security/blob/7.2.1/webauthn/src/main/java/org/springframework/security/web/webauthn/authentication/WebAuthnAuthenticationProvider.java), [`ProviderManager`](https://github.com/spring-projects/spring-security/blob/7.2.1/core/src/main/java/org/springframework/security/authentication/ProviderManager.java)
- **[S4]** [`SecurityJacksonModules`](https://github.com/spring-projects/spring-security/blob/7.2.1/core/src/main/java/org/springframework/security/jackson/SecurityJacksonModules.java), [`FactorGrantedAuthorityMixin`](https://github.com/spring-projects/spring-security/blob/7.2.1/core/src/main/java/org/springframework/security/jackson/FactorGrantedAuthorityMixin.java), [`WebauthnJacksonModule`](https://github.com/spring-projects/spring-security/blob/7.2.1/webauthn/src/main/java/org/springframework/security/web/webauthn/jackson/WebauthnJacksonModule.java)
- **[S5]** Spring Security reference, [Multi-factor authentication](https://docs.spring.io/spring-security/reference/servlet/authentication/mfa.html) ([7.2.1 text](https://github.com/spring-projects/spring-security/blob/7.2.1/docs/modules/ROOT/pages/servlet/authentication/mfa.adoc)); [`AbstractAuthenticationProcessingFilter`](https://github.com/spring-projects/spring-security/blob/7.2.1/web/src/main/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.java); [`AllRequiredFactorsAuthorizationManager`](https://github.com/spring-projects/spring-security/blob/7.2.1/core/src/main/java/org/springframework/security/authorization/AllRequiredFactorsAuthorizationManager.java)
- **[S6]** [`user-entities-schema.sql`](https://github.com/spring-projects/spring-security/blob/7.2.1/web/src/main/resources/org/springframework/security/user-entities-schema.sql), [`user-credentials-schema-postgres.sql`](https://github.com/spring-projects/spring-security/blob/7.2.1/web/src/main/resources/org/springframework/security/user-credentials-schema-postgres.sql)
- **[S7]** [`Webauthn4JRelyingPartyOperations`](https://github.com/spring-projects/spring-security/blob/7.2.1/webauthn/src/main/java/org/springframework/security/web/webauthn/management/Webauthn4JRelyingPartyOperations.java)
- **[S8]** [`OAuth2AuthorizationEndpointConfigurer`](https://github.com/spring-projects/spring-security/blob/7.2.1/config/src/main/java/org/springframework/security/config/annotation/web/configurers/oauth2/server/authorization/OAuth2AuthorizationEndpointConfigurer.java), [`OAuth2AuthorizationEndpointFilter`](https://github.com/spring-projects/spring-security/blob/7.2.1/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/web/OAuth2AuthorizationEndpointFilter.java), [`OAuth2AuthorizationCodeRequestAuthenticationProvider`](https://github.com/spring-projects/spring-security/blob/7.2.1/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2AuthorizationCodeRequestAuthenticationProvider.java)
- **[S9]** [`OAuth2RefreshTokenAuthenticationProvider`](https://github.com/spring-projects/spring-security/blob/7.2.1/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/authentication/OAuth2RefreshTokenAuthenticationProvider.java), [`JwtGenerator`](https://github.com/spring-projects/spring-security/blob/7.2.1/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/token/JwtGenerator.java), [`OidcLogoutAuthenticationProvider`](https://github.com/spring-projects/spring-security/blob/7.2.1/oauth2/oauth2-authorization-server/src/main/java/org/springframework/security/oauth2/server/authorization/oidc/authentication/OidcLogoutAuthenticationProvider.java)
- **[S10]** W3C, [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) (relying party identifier, user verification, backup eligibility)
- **[S11]** [`WebAuthnWebDriverTests`](https://github.com/spring-projects/spring-security/blob/7.2.1/config/src/integration-test/java/org/springframework/security/config/annotation/configurers/WebAuthnWebDriverTests.java), [Chrome DevTools Protocol, WebAuthn domain](https://chromedevtools.github.io/devtools-protocol/tot/WebAuthn/)
- **[S12]** GitHub runner images, [Ubuntu 26.04](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2604-Readme.md)
