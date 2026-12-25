-- Age and lookup indexes for oauth2_authorization. Additive: the framework reads and writes with explicit column
-- lists, so the previous image keeps working on this schema and the default fills the new column for it too.

-- Fails instead of waiting behind a long transaction while every sign-in waits behind this one; the pod then restarts
-- and tries again. Only for this transaction.
SET LOCAL lock_timeout = '5s';

-- created_at is the age of a row that has no authorization code yet (consent page open); every other timestamp of
-- such a row is NULL. Existing rows get the time of this migration.
ALTER TABLE oauth2_authorization
    ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- One index for each column JdbcOAuth2AuthorizationService looks up. A lookup without a token type (introspection
-- and revocation without a hint) joins all seven with OR and can use the indexes only if none is missing. Hash,
-- because the values are long, are only compared for equality, and a JWT can exceed the b-tree entry size.
CREATE INDEX idx_oauth2_authorization_state ON oauth2_authorization USING hash (state);
CREATE INDEX idx_oauth2_authorization_code ON oauth2_authorization USING hash (authorization_code_value);
CREATE INDEX idx_oauth2_authorization_access_token ON oauth2_authorization USING hash (access_token_value);
CREATE INDEX idx_oauth2_authorization_id_token ON oauth2_authorization USING hash (oidc_id_token_value);
CREATE INDEX idx_oauth2_authorization_refresh_token ON oauth2_authorization USING hash (refresh_token_value);
CREATE INDEX idx_oauth2_authorization_user_code ON oauth2_authorization USING hash (user_code_value);
CREATE INDEX idx_oauth2_authorization_device_code ON oauth2_authorization USING hash (device_code_value);

-- Revocation by user name, and the bound on unfinished authorizations per user and client.
CREATE INDEX idx_oauth2_authorization_principal
    ON oauth2_authorization (principal_name, registered_client_id, created_at);
