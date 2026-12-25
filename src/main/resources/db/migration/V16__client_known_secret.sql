-- Client secrets that have authenticated a client before, so that the login throttle still knows them after a restart.
-- Additive: the previous image neither reads nor writes this table.

-- Fails instead of waiting behind a long transaction; the pod then restarts and tries again. Only for this transaction.
SET LOCAL lock_timeout = '5s';

-- fingerprint is the hex form of an HMAC-SHA256 over client id and secret, with a key that is not in the database.
-- Deleting a client deletes its rows, also with SQL or by the previous image.
CREATE TABLE client_known_secret
(
    client_id    VARCHAR(100) NOT NULL REFERENCES oauth2_registered_client (client_id) ON DELETE CASCADE,
    fingerprint  CHAR(64)     NOT NULL,
    last_used_at TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (client_id, fingerprint)
);
