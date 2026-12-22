package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.security.PasskeyStepUp;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authorization.AllRequiredFactorsAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.authentication.PublicKeyCredentialRequestOptionsFilter;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;

import java.time.Duration;
import java.util.HashSet;

/** Passkey step-up and enrolment (#108, docs/SPEC-passkey-second-factor.md §4). */
@Configuration
@Conditional(PasskeyEnabledCondition.class)
public class PasskeySecurityConfig {

    /** How long a passkey confirmation counts as fresh (spec §3.1, §4.1). */
    public static final Duration FRESH = Duration.ofMinutes(10);

    /** No inline script or style; {@code form-action} is safe here because no form leads to a client. */
    static final String PASSKEY_PAGE_CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; "
            + "style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
            + "object-src 'none'";

    @Bean
    WebAuthnRelyingPartyOperations passkeyRelyingParty(PublicKeyCredentialUserEntityRepository userEntities,
                                                       UserCredentialRepository credentials,
                                                       PasskeyProperties properties) {
        Webauthn4JRelyingPartyOperations relyingParty = new Webauthn4JRelyingPartyOperations(userEntities, credentials,
                PublicKeyCredentialRpEntity.builder().id(properties.getRpId()).name("furchert.ch").build(),
                new HashSet<>(properties.getAllowedOrigins()));
        // The framework default is "preferred", and the server checks the flag only for "required".
        relyingParty.setCustomizeCreationOptions(options -> options.authenticatorSelection(
                AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED).build()));
        relyingParty.setCustomizeRequestOptions(
                options -> options.userVerification(UserVerificationRequirement.REQUIRED));
        return relyingParty;
    }

    /**
     * Chain 4: passkey endpoints for a user who signed in with the password on chain 3. The two framework filters run
     * after the authorization rules; they are not beans, because Boot would register them for every request.
     */
    @Bean
    @Order(4)
    SecurityFilterChain passkeySecurityFilterChain(HttpSecurity http, WebAuthnRelyingPartyOperations relyingParty,
                                                   PasskeyStepUp stepUp) {
        AuthorizationManager<RequestAuthorizationContext> password =
                AllRequiredFactorsAuthorizationManager.<RequestAuthorizationContext>builder()
                        .requireFactor(factor -> factor.passwordAuthority()).build();
        AuthorizationManager<RequestAuthorizationContext> freshPasskey =
                AllRequiredFactorsAuthorizationManager.<RequestAuthorizationContext>builder()
                        .requireFactor(factor -> factor.passwordAuthority())
                        .requireFactor(factor -> factor.webauthnAuthority().validDuration(FRESH)).build();

        WebAuthnAuthenticationFilter assertionFilter = new WebAuthnAuthenticationFilter();
        assertionFilter.setAuthenticationManager(stepUp::authenticate);
        // The filter has no default strategy.
        assertionFilter.setSessionAuthenticationStrategy(new ChangeSessionIdAuthenticationStrategy());
        assertionFilter.setAuthenticationSuccessHandler(stepUp::onSuccess);
        assertionFilter.setAuthenticationFailureHandler(stepUp::onFailure);

        AuthenticationEntryPoint loginPage = new LoginUrlAuthenticationEntryPoint("/login");
        AuthenticationEntryPoint unauthorized = new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED);

        http
                .securityMatcher("/login/passkey", "/login/webauthn", "/webauthn/authenticate/options",
                        "/account/passkeys", "/account/passkeys/**", "/passkey/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, "/passkey/passkey.js", "/passkey/passkey.css").permitAll()
                        .requestMatchers(HttpMethod.GET, "/login/passkey", "/account/passkeys").access(password)
                        .requestMatchers(HttpMethod.POST, "/webauthn/authenticate/options", "/login/webauthn",
                                "/account/passkeys/options", "/account/passkeys").access(password)
                        .requestMatchers(HttpMethod.DELETE, "/account/passkeys/{id}").access(freshPasskey)
                        .anyRequest().denyAll())
                // Every GET is a page; the other requests come from the script.
                .exceptionHandling(ex -> ex.authenticationEntryPoint((request, response, failure) ->
                        (HttpMethod.GET.matches(request.getMethod()) ? loginPage : unauthorized)
                                .commence(request, response, failure)))
                .headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives(PASSKEY_PAGE_CSP)))
                .addFilterAfter(new PublicKeyCredentialRequestOptionsFilter(relyingParty), AuthorizationFilter.class)
                .addFilterAfter(assertionFilter, AuthorizationFilter.class);

        return http.build();
    }
}
