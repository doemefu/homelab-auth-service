-- Sign-ins made before this moment no longer stand for the account: the service sets it when a user is created, on a
-- password reset, and when the username, role or status changes. Login sessions, stored authorizations and admin API
-- tokens are compared with it. Additive: the default keeps every existing sign-in valid, and an older image, which
-- does not know the column, runs on this schema. Keep this file when the change that added it is reverted.
ALTER TABLE users ADD COLUMN sign_in_valid_from TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0);
