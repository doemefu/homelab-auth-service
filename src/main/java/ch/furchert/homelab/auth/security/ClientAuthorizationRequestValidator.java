package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.OidcClientProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Runs after SAS's default authorization-request validator (redirect_uri, scope) for every client.
 * Rejects a request with more than {@value #MAX_PARAMETERS_LENGTH} characters of parameters with a plain 400
 * {@code invalid_request}: SAS stores all of them, unknown ones too, and an error redirect would carry the state back.
 * Rejects a client marked audience-bound whose configuration is missing with an access_denied error
 * redirect, a service scope (issued only through client_credentials, {@link ServiceScopes}) with an
 * invalid_scope error redirect, a resource parameter that is not allowed for the client with an invalid_target error
 * redirect, and an authenticated user who is not on the client's allowlist with an access_denied
 * error redirect (before any consent page). Registered on the authorization endpoint only; if pushed
 * authorization requests (PAR) are ever enabled, it must be added to the PAR endpoint as well.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ClientAuthorizationRequestValidator implements Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {

    /** Form-encoded names and values together; a genuine request stays below 1000. */
    static final int MAX_PARAMETERS_LENGTH = 4096;

    private final OidcClientProperties properties;
    private final ResourceIndicatorPolicy resourcePolicy;
    private final ClientUserAllowlist userAllowlist;

    @Override
    public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        RegisteredClient client = context.getRegisteredClient();
        String clientId = client.getClientId();
        if (encodedLength(request) > MAX_PARAMETERS_LENGTH) {
            log.info("Authorization request for client '{}' rejected: parameters too long", clientId);
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST, "The authorization request is too long", null), null);
        }
        if (properties.isAudienceBoundWithoutDefinition(client)) {
            log.warn("Client '{}' is marked audience-bound but has no configured audience; request rejected", clientId);
            throw error(OAuth2ErrorCodes.ACCESS_DENIED, "This client is not configured", request);
        }
        // Service scopes are issued only through client_credentials (#143); checked before login and consent.
        if (!ServiceScopes.serviceScopesIn(request.getScopes()).isEmpty()) {
            log.info("Authorization request for client '{}' rejected: service scope requested", clientId);
            throw error(OAuth2ErrorCodes.INVALID_SCOPE, "This scope is only available to client_credentials", request);
        }
        if (!resourcePolicy.isAllowed(client, ResourceIndicatorPolicy.values(
                request.getAdditionalParameters().get(ResourceIndicatorPolicy.PARAMETER)))) {
            throw error(ResourceIndicatorPolicy.INVALID_TARGET, "The requested resource is not valid for this client", request);
        }
        // The validator also runs for the anonymous first request, before the login redirect;
        // the owner-only rule applies once a user is authenticated (the replayed request).
        if (request.getPrincipal() instanceof Authentication user && isAuthenticatedUser(user)
                && !userAllowlist.permits(client, user.getName())) {
            // No username in the log line (log-privacy precedent in INTERFACES.md); see docs for recovery.
            log.warn("Authorization request for client '{}' rejected: user is not on its allowlist", clientId);
            throw error(OAuth2ErrorCodes.ACCESS_DENIED, "The user is not allowed to use this client", request);
        }
    }

    private static int encodedLength(OAuth2AuthorizationCodeRequestAuthenticationToken request) {
        int length = encodedLength("client_id", request.getClientId())
                + encodedLength("redirect_uri", request.getRedirectUri())
                + encodedLength("state", request.getState())
                + encodedLength("scope", String.join(" ", request.getScopes()));
        for (Map.Entry<String, Object> parameter : request.getAdditionalParameters().entrySet()) {
            Object value = parameter.getValue();
            for (Object single : value instanceof Object[] several ? several : new Object[] {value}) {
                length += encodedLength(parameter.getKey(), single);
            }
        }
        return length;
    }

    private static int encodedLength(String name, Object value) {
        return value == null ? 0 : URLEncoder.encode(name, StandardCharsets.UTF_8).length()
                + URLEncoder.encode(value.toString(), StandardCharsets.UTF_8).length() + 2;
    }

    private static boolean isAuthenticatedUser(Authentication a) {
        return a.isAuthenticated() && !(a instanceof AnonymousAuthenticationToken);
    }

    private static OAuth2AuthorizationCodeRequestAuthenticationException error(
            String code, String description, OAuth2AuthorizationCodeRequestAuthenticationToken request) {
        // Carrying the request token lets SAS redirect the error to the (already validated) redirect_uri.
        return new OAuth2AuthorizationCodeRequestAuthenticationException(new OAuth2Error(code, description, null), request);
    }
}
