package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.config.PasskeySecurityConfig;
import ch.furchert.homelab.auth.service.PasskeyFeature;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.authorization.AllRequiredFactorsAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.FactorAuthorizationDecision;
import org.springframework.security.authorization.RequiredFactorError;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Clients with {@code require-passkey} (#108, docs/SPEC-passkey-second-factor.md §3): the authorization endpoint asks
 * for the passkey, and the token customizer checks the stored grant, whatever path created it. While passkeys are off
 * or misconfigured, both refuse these clients (fail closed). Every other client is unaffected.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PasskeyRequirement {

    private static final RequestMatcher AUTHORIZATION_ENDPOINT =
            PathPatternRequestMatcher.withDefaults().matcher("/oauth2/authorize");

    private final OidcClientProperties properties;
    private final PasskeyFeature feature;

    /** Any value of the parameter counts, so a repeated one cannot hide the client. */
    public boolean appliesTo(HttpServletRequest request) {
        if (!AUTHORIZATION_ENDPOINT.matches(request)) {
            return false;
        }
        String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
        return clientIds != null && Stream.of(clientIds).anyMatch(this::isRequiredFor);
    }

    /** The rule for requests that {@link #appliesTo} matches. */
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
                                         RequestAuthorizationContext context) {
        if (!feature.isEnabled()) {
            return new AuthorizationDecision(false);
        }
        // Reading the consent page slowly must not fail, so its submission has no age limit.
        Duration maxAge = isConsentSubmission(context.getRequest()) ? null : PasskeySecurityConfig.FRESH;
        return passwordAndPasskey(maxAge).authorize(authentication, context);
    }

    /**
     * Refuses a token for a user grant that was not made with password and passkey, or whose confirmation is older
     * than the client's maximum age. Uses the resolved client and the stored principal only.
     */
    public void check(JwtEncodingContext context) {
        String clientId = context.getRegisteredClient().getClientId();
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())
                || !isRequiredFor(clientId)) {
            return;
        }
        Duration maxAge = properties.findClient(clientId).orElseThrow().getPasskeyGrantMaxAge();
        Authentication principal = context.getPrincipal();
        FactorAuthorizationDecision decision = passwordAndPasskey(maxAge).authorize(() -> principal, null);
        String reason = !feature.isEnabled() ? "passkeys are off"
                : decision.isGranted() ? null
                : decision.getFactorErrors().stream().allMatch(RequiredFactorError::isExpired) ? "passkey expired"
                : "passkey missing";
        if (reason != null) {
            log.warn("authorization refused: {}, client '{}'", reason, clientId);
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                    "A sign-in with a passkey is required", null));
        }
    }

    /** Makes a lost or forgotten setting visible (spec §9.1). */
    @EventListener(ApplicationReadyEvent.class)
    public void logClients() {
        List<String> clientIds = properties.getClients().stream()
                .filter(OidcClientProperties.ClientDefinition::isRequirePasskey)
                .map(OidcClientProperties.ClientDefinition::getClientId).toList();
        log.info("Clients that require a passkey: {}", clientIds.isEmpty() ? "none" : String.join(", ", clientIds));
        if (!clientIds.isEmpty() && !feature.isEnabled()) {
            log.warn("Passkeys are off, so every user sign-in of these clients is refused: {}",
                    String.join(", ", clientIds));
        }
    }

    private boolean isRequiredFor(String clientId) {
        return properties.findClient(clientId).filter(OidcClientProperties.ClientDefinition::isRequirePasskey).isPresent();
    }

    /** @param maxAge of the passkey confirmation; null = no limit */
    private static AllRequiredFactorsAuthorizationManager<RequestAuthorizationContext> passwordAndPasskey(Duration maxAge) {
        return AllRequiredFactorsAuthorizationManager.<RequestAuthorizationContext>builder()
                .requireFactor(factor -> factor.passwordAuthority())
                .requireFactor(factor -> factor.webauthnAuthority().validDuration(maxAge)).build();
    }

    /** The same distinction as in the framework's OAuth2AuthorizationEndpointFilter. */
    private static boolean isConsentSubmission(HttpServletRequest request) {
        return "POST".equals(request.getMethod()) && Stream.of(OAuth2ParameterNames.RESPONSE_TYPE,
                        OAuth2ParameterNames.REQUEST_URI, OAuth2ParameterNames.REDIRECT_URI,
                        PkceParameterNames.CODE_CHALLENGE, PkceParameterNames.CODE_CHALLENGE_METHOD)
                .allMatch(name -> request.getParameter(name) == null);
    }
}
