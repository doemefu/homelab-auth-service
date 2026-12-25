package ch.furchert.homelab.auth.security;

import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

/**
 * Keeps at most {@value #MAX_UNFINISHED} unfinished authorizations (consent page open, or code not exchanged yet) per
 * user and client. Beyond that the oldest ones are deleted, so a new request is never refused; whoever still uses a
 * deleted one gets {@code invalid_request} (consent) or {@code invalid_grant} (code) and starts again. Authorizations
 * with tokens do not count and are never deleted here.
 * <p>
 * The endpoints save outside a transaction, so the new row is committed before the others are deleted. If the deletion
 * fails, the sign-in goes on and the next request of the user tries again.
 */
@Slf4j
public class BoundedAuthorizationService implements OAuth2AuthorizationService {

    static final int MAX_UNFINISHED = 20;

    // The outer access_token_value condition is checked again on a row that a parallel code exchange just updated.
    private static final String TRIM_SQL = """
            DELETE FROM oauth2_authorization
            WHERE access_token_value IS NULL
              AND id IN (
                SELECT id FROM oauth2_authorization
                WHERE principal_name = ? AND registered_client_id = ? AND id <> ?
                  AND authorization_grant_type = 'authorization_code' AND access_token_value IS NULL
                ORDER BY created_at DESC, id
                OFFSET ?)
            """;

    private final OAuth2AuthorizationService delegate;
    private final JdbcOperations jdbc;

    public BoundedAuthorizationService(OAuth2AuthorizationService delegate, JdbcOperations jdbc) {
        this.delegate = delegate;
        this.jdbc = jdbc;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        delegate.save(authorization);
        if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(authorization.getAuthorizationGrantType())
                && authorization.getAccessToken() == null) {
            // The saved row is not a candidate: an approved consent can be older than the 20 others.
            try {
                jdbc.update(TRIM_SQL, authorization.getPrincipalName(), authorization.getRegisteredClientId(),
                        authorization.getId(), MAX_UNFINISHED - 1);
            } catch (DataAccessException e) {
                // Only the type: the message can contain values of the row.
                log.warn("Old unfinished authorizations not deleted: {}", e.getClass().getSimpleName());
            }
        }
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
    }

    @Override
    public @Nullable OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public @Nullable OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
        return delegate.findByToken(token, tokenType);
    }
}
