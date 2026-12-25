package ch.furchert.homelab.auth.repository;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.stereotype.Repository;

/** Row lock on a passkey (V13, docs/SPEC-passkey-second-factor.md §4.2), which the framework's repository lacks. */
@Repository
@RequiredArgsConstructor
public class OwnPasskeyRepository {

    private final JdbcTemplate jdbcTemplate;

    /**
     * Locks the passkey until the end of the surrounding transaction, so nobody can remove it meanwhile. Waits for a
     * removal that is already running and then finds no row.
     *
     * @return false if the passkey does not exist or belongs to another user
     */
    public boolean lock(String username, Bytes credentialId) {
        return !jdbcTemplate.queryForList("SELECT 1 FROM user_credentials c "
                + "JOIN user_entities e ON e.id = c.user_entity_user_id "
                + "WHERE e.name = ? AND c.credential_id = ? FOR UPDATE OF c",
                username, credentialId.toBase64UrlString()).isEmpty();
    }
}
