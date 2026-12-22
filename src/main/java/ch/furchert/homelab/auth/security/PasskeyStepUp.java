package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.PasskeyEnabledCondition;
import ch.furchert.homelab.auth.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationRequestToken;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.util.Map;

/**
 * Adds a passkey confirmation to an existing password session (#108, docs/SPEC-passkey-second-factor.md §4.2). A
 * passkey is never a login of its own.
 * <p>
 * Deliberately neither an {@code AuthenticationProvider} nor an {@code AuthenticationManager}: Spring Security would
 * pick up a bean of these types for the password login. It is called directly, so a step-up publishes no
 * authentication event: no login event is recorded and the login throttle does not count it.
 */
@Component
@Conditional(PasskeyEnabledCondition.class)
@RequiredArgsConstructor
@Slf4j
public class PasskeyStepUp {

    private static final String DEFAULT_TARGET = "/account/passkeys";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final PublicKeyCredentialUserEntityRepository userEntities;
    private final UserCredentialRepository credentials;
    private final WebAuthnRelyingPartyOperations relyingParty;
    private final UserRepository users;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    /** @return the current authentication plus a new passkey factor; principal and role stay those of the sign-in */
    public Authentication authenticate(Authentication request) {
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        if (!(current instanceof UsernamePasswordAuthenticationToken) || current.getAuthorities().stream()
                .noneMatch(a -> FactorGrantedAuthority.PASSWORD_AUTHORITY.equals(a.getAuthority()))) {
            throw new Refused("no-password-session", null);
        }
        try {
            RelyingPartyAuthenticationRequest assertion =
                    ((WebAuthnAuthenticationRequestToken) request).getWebAuthnRequest();
            // Before the verification, because the framework saves counter and last use before it returns the user.
            if (!isOwnPasskey(current.getName(), assertion)) {
                throw new Refused("not-own-passkey", null);
            }
            if (users.findByUsername(current.getName()).filter(u -> "ACTIVE".equals(u.getStatus())).isEmpty()) {
                throw new Refused("account-not-active", null);
            }
            relyingParty.authenticate(assertion);
        } catch (Refused e) {
            throw e;
        } catch (RuntimeException e) {
            // Class name only: framework messages contain the credential id.
            throw new Refused("verification-failed " + e.getClass().getSimpleName(), e);
        }
        return current.toBuilder().authorities(authorities -> {
            authorities.removeIf(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()));
            authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY));
        }).build();
    }

    private boolean isOwnPasskey(String username, RelyingPartyAuthenticationRequest assertion) {
        PublicKeyCredentialUserEntity own = userEntities.findByUsername(username);
        CredentialRecord passkey = credentials.findByCredentialId(assertion.getPublicKey().getRawId());
        return own != null && passkey != null && own.getId().equals(passkey.getUserEntityUserId());
    }

    /**
     * Tells the page where to go next. The saved request stays in the session: the request cache removes it when it
     * runs again, and "Test passkey" must not discard an authorization request that is waiting.
     */
    public void onSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        log.info("passkey step-up succeeded");
        SavedRequest saved = requestCache.getRequest(request, response);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(JSON.writeValueAsString(
                Map.of("redirectUrl", saved != null ? saved.getRedirectUrl() : DEFAULT_TARGET)));
    }

    /** Also reached for an unreadable request and for a challenge that is missing or was already used. */
    public void onFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException failure) {
        log.warn("passkey step-up refused: {}", failure instanceof Refused ? failure.getMessage() : "invalid-request");
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
    }

    /** The message is a fixed reason code, safe to log. */
    private static final class Refused extends BadCredentialsException {

        private Refused(String reason, Throwable cause) {
            super(reason, cause);
        }
    }
}
