-- #108 (docs/SPEC-passkey-second-factor.md §7): passkeys as second factor. Additive: an older image runs on
-- this schema. Keep this file when the change that added it is reverted (spec §11).
--
-- Table and column names of the first two tables are fixed by Spring Security's JDBC repositories
-- (JdbcPublicKeyCredentialUserEntityRepository, JdbcUserCredentialRepository). They hold public keys only.
CREATE TABLE user_entities (
    id           VARCHAR(1000) PRIMARY KEY,              -- random WebAuthn user handle, no personal data
    name         VARCHAR(50)   NOT NULL UNIQUE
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

-- One-time enrolment codes, created by the operator with SQL (spec §5.1). Only the SHA-256 of a code is stored.
CREATE TABLE passkey_enrolment_codes (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username   VARCHAR(50) NOT NULL REFERENCES users (username) ON UPDATE CASCADE ON DELETE CASCADE,
    code_hash  VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
