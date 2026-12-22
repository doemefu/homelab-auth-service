-- Remove the localhost redirect URIs from the existing device-service SSO client (#106 item 3).
-- StaticClientSeeder skips client_ids that already exist, so the YAML change only covers fresh databases;
-- this migration is the path for existing ones. furchert-ch keeps its localhost entries (accepted, INTERFACES.md §2).
--
-- Both columns hold SAS comma-separated lists (no spaces). Every other entry keeps its value and position. A list
-- without a localhost entry, a list with nothing else in it (it would become empty) and a NULL column are left
-- alone, so re-running is a no-op; on a fresh database (no device-service row yet) both statements match 0 rows.

UPDATE oauth2_registered_client
SET redirect_uris = array_to_string(ARRAY(
        SELECT uri FROM unnest(string_to_array(redirect_uris, ',')) WITH ORDINALITY AS list(uri, pos)
        WHERE uri !~* '^https?://localhost([:/]|$)' ORDER BY pos), ',')
WHERE client_id = 'device-service' AND client_kind = 'sso'
  AND EXISTS (SELECT 1 FROM unnest(string_to_array(redirect_uris, ',')) AS uri
              WHERE uri ~* '^https?://localhost([:/]|$)')
  AND EXISTS (SELECT 1 FROM unnest(string_to_array(redirect_uris, ',')) AS uri
              WHERE uri <> '' AND uri !~* '^https?://localhost([:/]|$)');

UPDATE oauth2_registered_client
SET post_logout_redirect_uris = array_to_string(ARRAY(
        SELECT uri FROM unnest(string_to_array(post_logout_redirect_uris, ',')) WITH ORDINALITY AS list(uri, pos)
        WHERE uri !~* '^https?://localhost([:/]|$)' ORDER BY pos), ',')
WHERE client_id = 'device-service' AND client_kind = 'sso'
  AND EXISTS (SELECT 1 FROM unnest(string_to_array(post_logout_redirect_uris, ',')) AS uri
              WHERE uri ~* '^https?://localhost([:/]|$)')
  AND EXISTS (SELECT 1 FROM unnest(string_to_array(post_logout_redirect_uris, ',')) AS uri
              WHERE uri <> '' AND uri !~* '^https?://localhost([:/]|$)');
