package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.security.AccountSignIn;
import ch.furchert.homelab.auth.security.AuditingAuthorizationConsentService;
import ch.furchert.homelab.auth.security.BoundedAuthorizationService;
import ch.furchert.homelab.auth.security.ClientAuthenticationErrorHandler;
import ch.furchert.homelab.auth.security.ClientAuthorizationRequestValidator;
import ch.furchert.homelab.auth.security.ClientUserAllowlist;
import ch.furchert.homelab.auth.security.HashingGate;
import ch.furchert.homelab.auth.security.IdTokenRejectingValidator;
import ch.furchert.homelab.auth.security.LoginThrottle;
import ch.furchert.homelab.auth.security.OidcUserInfoMapper;
import ch.furchert.homelab.auth.security.PasskeyRequirement;
import ch.furchert.homelab.auth.security.ResourceIndicatorPolicy;
import ch.furchert.homelab.auth.security.ResourceIndicatorTokenRequestGuard;
import ch.furchert.homelab.auth.security.RsaKeyProvider;
import ch.furchert.homelab.auth.security.ServiceScopes;
import ch.furchert.homelab.auth.security.ThrottlingClientSecretAuthenticationProvider;
import ch.furchert.homelab.auth.service.ClientKindLookup;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.util.Assert;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

@Configuration
@EnableConfigurationProperties(OidcClientProperties.class)
@RequiredArgsConstructor
@Slf4j
public class AuthorizationServerConfig {

    private final OidcClientProperties oidcClientProperties;
    private final RsaKeyProvider rsaKeyProvider;
    private final RsaKeyProperties rsaKeyProperties;
    private final OidcUserInfoMapper userInfoMapper;
    private final ClientAuthorizationRequestValidator authorizationRequestValidator;
    private final ResourceIndicatorPolicy resourceIndicatorPolicy;

    /**
     * Chain 1 (AS endpoints): handles OAuth2/OIDC protocol endpoints.
     * Login is handled by chain 2 in SecurityConfig — this chain redirects
     * unauthenticated HTML requests to /login. The shared HTTP session
     * carries authentication state between chains.
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, LoginThrottle loginThrottle,
                                                                      HashingGate hashingGate,
                                                                      RegisteredClientRepository registeredClientRepository,
                                                                      ClientSecretEncoder clientSecretEncoder,
                                                                      JdbcOperations jdbcOperations,
                                                                      PasskeyRequirement passkeyRequirement) {
        http
                .securityMatcher("/oauth2/**", "/.well-known/**", "/userinfo", "/connect/**")
                .oauth2AuthorizationServer(as -> as
                        // Failed-attempt throttle (#104) around the bcrypt client-secret check, for every
                        // endpoint that authenticates clients; 429 for throttled attempts, SAS default otherwise.
                        .clientAuthentication(client -> client
                                .authenticationProviders(providers -> {
                                    providers.replaceAll(provider -> {
                                        if (!(provider instanceof ClientSecretAuthenticationProvider secret)) {
                                            return provider;
                                        }
                                        // Cost-10 client-secret encoder, not the user-password bean (#150):
                                        // a secret whose cost is below the encoder's is re-encoded.
                                        return new ThrottlingClientSecretAuthenticationProvider(secret, loginThrottle,
                                                hashingGate, registeredClientRepository, clientSecretEncoder.encoder(), jdbcOperations);
                                    });
                                    // Fail start-up rather than run without the client throttle.
                                    Assert.state(providers.stream().anyMatch(
                                                    ThrottlingClientSecretAuthenticationProvider.class::isInstance),
                                            "ClientSecretAuthenticationProvider not found: client throttle not installed");
                                })
                                .errorResponseHandler(new ClientAuthenticationErrorHandler()))
                        .authorizationEndpoint(authorization -> authorization
                                // Keep SAS's redirect_uri + scope validation first; per-client rules run after it.
                                // Registered on the endpoint configurer (Spring Security 7.2+) so both the
                                // pre-validation filter and the authentication provider run the composite validator.
                                .authorizationCodeRequestAuthenticationValidator(
                                        new OAuth2AuthorizationCodeRequestAuthenticationValidator()
                                                .andThen(authorizationRequestValidator)))
                        // Constructed here, never a bean: an AuthenticationConverter bean would replace the
                        // bearer-token converter of every resource-server chain (see the guard's Javadoc).
                        .tokenEndpoint(token -> token.accessTokenRequestConverters(converters ->
                                converters.addFirst(new ResourceIndicatorTokenRequestGuard(
                                        oidcClientProperties, resourceIndicatorPolicy))))
                        .oidc(oidc -> oidc
                                .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(userInfoMapper))
                                .providerConfigurationEndpoint(Customizer.withDefaults())
                                .logoutEndpoint(logout -> logout.errorResponseHandler(oidcLogoutErrorResponseHandler()))
                        )
                )
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(passkeyRequirement::appliesTo).access(passkeyRequirement::authorize)
                        .anyRequest().authenticated())
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                )
                .exceptionHandling(ex -> ex
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
                        )
                        // Only the passkey rule above reports this factor; the request is saved and runs again.
                        .defaultDeniedHandlerForMissingAuthority(
                                (request, response, denied) -> response.sendRedirect("/login/passkey"),
                                FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                );

        return http.build();
    }

    /**
     * RP-initiated logout ({@code /connect/logout}) requires an {@code id_token_hint}
     * that resolves to a stored {@code oauth2_authorization} row. That lookup fails
     * once the authorization has been purged by {@link ch.furchert.homelab.auth.service.TokenCleanupScheduler}
     * (roughly the refresh-token TTL — 7 days — after login) or when the ID token was
     * issued to a different browser session ({@code sid} mismatch). Spring Authorization
     * Server's default handler turns that into a bare {@code 400 invalid_token} error
     * page and leaves the IdP's own session alive.
     * <p>
     * This handler decides in the following order:
     * <ol>
     *   <li>The hint is not a JWT signed by this server ({@link #idTokenHintSignatureDecoder()}): the standard
     *       {@code 400}. Only the signature is checked; an expired or already purged ID token still counts.</li>
     *   <li>Nobody is signed in: the redirect below, without touching the session (a sign-in may be waiting in it).</li>
     *   <li>The hint is an ID token ({@link IdTokenRejectingValidator#isIdToken}) of the signed-in user: the local
     *       session ends, then the redirect.</li>
     *   <li>Anything else, that is an ID token of another user or a token of another type: {@code 400}, and the
     *       session stays. A GET link can carry any token, so only the user's own ID token ends the session.</li>
     * </ol>
     * The redirect target is fixed to {@code /login?logout} rather than the client's
     * requested {@code post_logout_redirect_uri}: that URI can only be validated against
     * the registered client once the {@code id_token_hint} has resolved, so honoring it
     * here would be an open redirect.
     */
    private AuthenticationFailureHandler oidcLogoutErrorResponseHandler() {
        JwtDecoder idTokenHintSignatureDecoder = idTokenHintSignatureDecoder();
        return (HttpServletRequest request, HttpServletResponse response, AuthenticationException exception) -> {
            String hint = request.getParameter("id_token_hint");
            Jwt token = null;
            if (hint != null && !hint.isBlank()) {
                try {
                    token = idTokenHintSignatureDecoder.decode(hint);
                } catch (JwtException e) {
                    // Stays null: not signed by this server.
                }
            }
            Authentication user = SecurityContextHolder.getContext().getAuthentication();
            boolean signedIn = user != null && user.isAuthenticated() && !(user instanceof AnonymousAuthenticationToken);
            boolean ownIdToken = signedIn && token != null && IdTokenRejectingValidator.isIdToken(token)
                    && user.getName().equals(token.getSubject());

            if (exception instanceof OAuth2AuthenticationException oauth2Exception) {
                OAuth2Error error = oauth2Exception.getError();
                log.warn("OIDC logout rejected: {} ({}) — {}", error.getErrorCode(), error.getDescription(),
                        token == null ? "id_token_hint not verifiable, returning standard error response"
                                : !signedIn ? "server-signed id_token_hint, nobody is signed in"
                                : ownIdToken ? "ID token of the signed-in user, performing local logout"
                                : "id_token_hint is not an ID token of the signed-in user, session kept");
            }

            if (ownIdToken) {
                new SecurityContextLogoutHandler().logout(request, response, user);
            }
            if (ownIdToken || (token != null && !signedIn)) {
                response.sendRedirect("/login?logout");
            } else if (exception instanceof OAuth2AuthenticationException oauth2Exception) {
                response.sendError(HttpStatus.BAD_REQUEST.value(), oauth2Exception.getError().toString());
            } else {
                response.sendError(HttpStatus.BAD_REQUEST.value());
            }
        };
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        RSAPublicKey publicKey = (RSAPublicKey) rsaKeyProvider.getPublicKey();
        RSAPrivateKey privateKey = (RSAPrivateKey) rsaKeyProvider.getPrivateKey();
        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(rsaKeyProperties.getKeyId())
                .build();
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    /**
     * Signature-only decoder used exclusively by {@link #oidcLogoutErrorResponseHandler()}
     * to check whether an {@code id_token_hint} was genuinely signed by this server. Timestamp
     * and issuer validation are intentionally disabled ({@code setJwtValidator} always succeeds):
     * this decoder's only job is proving provenance (a valid signature), not token freshness —
     * an expired or already-purged token must still pass here so the handler can distinguish it
     * from a forged/garbage hint. Never used to authenticate or authorize a request.
     * <p>
     * Deliberately <em>not</em> a {@code @Bean}: {@code SecurityConfig}'s resource-server
     * chain auto-discovers a {@code JwtDecoder} bean by type for access-token validation, and
     * a second bean of that type there would make that lookup ambiguous. This decoder is only
     * ever built once, from {@link #authorizationServerSecurityFilterChain(HttpSecurity)}
     * (a singleton {@code @Bean} method invoked once at startup), and captured in the
     * returned handler's closure.
     */
    private JwtDecoder idTokenHintSignatureDecoder() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(jwkSource()).build();
        decoder.setJwtValidator(token -> OAuth2TokenValidatorResult.success());
        return decoder;
    }

    /**
     * Bearer-token decoder for this server's resource-server endpoints ({@code /api/v1/**}).
     * Keeps Spring's default validators (type, timestamps) and additionally rejects ID tokens, which carry
     * the same signature and {@code role} claim as access tokens ({@link IdTokenRejectingValidator}).
     */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        NimbusJwtDecoder decoder = (NimbusJwtDecoder) OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
        decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(new IdTokenRejectingValidator()));
        return decoder;
    }

    /**
     * JDBC-backed registered-client repository. SSO clients are seeded from
     * application.yaml on first boot by {@link StaticClientSeeder}; device
     * clients are created via the admin API. An empty DB on boot is valid:
     * the seeder will populate it.
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcOperations jdbcOperations) {
        return new JdbcRegisteredClientRepository(jdbcOperations);
    }

    /** At most 20 unfinished authorizations per user and client ({@link BoundedAuthorizationService}). */
    @Bean
    public OAuth2AuthorizationService authorizationService(
            JdbcOperations jdbcOperations,
            RegisteredClientRepository registeredClientRepository) {
        return new BoundedAuthorizationService(
                new JdbcOAuth2AuthorizationService(jdbcOperations, registeredClientRepository), jdbcOperations);
    }

    /**
     * Consent decisions are stored in oauth2_authorization_consent (Flyway V3, timestamps V8) for every
     * client that requires consent; clients with consent disabled never write rows. Revocation paths
     * (password reset, username change, user deactivation, user deletion, device-client deletion) delete the rows.
     */
    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(
            JdbcOperations jdbcOperations,
            RegisteredClientRepository registeredClientRepository) {
        return new AuditingAuthorizationConsentService(
                new JdbcOAuth2AuthorizationConsentService(jdbcOperations, registeredClientRepository),
                jdbcOperations, registeredClientRepository);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer(oidcClientProperties.getIssuer())
                .build();
    }

    /**
     * Adds JWT claims:
     * <ul>
     *   <li>{@code role}: the role at sign-in if the {@code users} table still has it, otherwise
     *       {@code USER}. Every grant except client_credentials.</li>
     *   <li>{@code device_id}: the clientId of the registered client, added ONLY for
     *       client_credentials access tokens whose client_kind = 'device'. Mosquitto's
     *       JWT plugin uses this for MQTT ACL evaluation.</li>
     *   <li>audience-bound clients ({@code access-token-audience}): access tokens of user-driven
     *       grants get header {@code typ: at+jwt}, {@code aud} = [configured audience] and a
     *       {@code client_id} claim, and no {@code role} or {@code device_id} (docs/080 §4.2).</li>
     *   <li>every other client: {@code aud} of access tokens = the client id plus the audiences of the
     *       services the token is for ({@link #addServiceAudiences}, docs/054).</li>
     * </ul>
     * Tokens of any grant other than client_credentials whose authorized scopes contain a service scope
     * ({@link ServiceScopes}) are refused with {@code invalid_grant} (#143), and so are user grants without a
     * passkey confirmation for clients that require one ({@link PasskeyRequirement}, #108). User grants whose sign-in
     * no longer stands for the account ({@link AccountSignIn}) get {@code invalid_grant} for every client, and so does
     * the exchange of a code when the user is not on the client's allowlist; a refresh does not check the allowlist.
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(ClientKindLookup clientKindLookup,
                                                                    AccountSignIn accountSignIn,
                                                                    ClientUserAllowlist clientUserAllowlist,
                                                                    PasskeyRequirement passkeyRequirement) {
        return context -> {
            boolean isAccessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
            boolean isIdToken = "id_token".equals(context.getTokenType().getValue());
            if (!isAccessToken && !isIdToken) return;

            // Service scopes are issued only through client_credentials (#143). Fail closed for every other
            // grant, before any client-specific shaping; invalid_grant tells the client to sign in again.
            if (!AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())
                    && !ServiceScopes.serviceScopesIn(context.getAuthorizedScopes()).isEmpty()) {
                throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                        "This scope is only available to client_credentials", null));
            }
            passkeyRequirement.check(context);

            // Audience-bound clients (docs/080 §4.2): tokens for one resource server only. Limited to
            // user-driven grants, so a device client that happens to share the client_id is unaffected.
            // Fail closed (#107): a row seeded as audience-bound never falls back to the default shape.
            // The token-request guard refuses such a client first; this is the last line of defence.
            if (oidcClientProperties.isAudienceBoundWithoutDefinition(context.getRegisteredClient())) {
                throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
                        "This client is not configured", null));
            }
            AuthorizationGrantType grant = context.getAuthorizationGrantType();
            // The stored authorization keeps the principal from sign-in, so the account is checked on every token,
            // before any client-specific shaping. This also covers a row that a refresh wrote back after a revocation.
            User user = AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant) ? null
                    : accountSignIn.accountOf(context.getPrincipal())
                    .orElseThrow(() -> new OAuth2AuthenticationException(new OAuth2Error(
                            OAuth2ErrorCodes.INVALID_GRANT, "A new sign-in is required", null)));
            if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
                    && !clientUserAllowlist.permits(context.getRegisteredClient(), user.getUsername())) {
                throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                        "The user is not allowed for this client", null));
            }
            String clientId = context.getRegisteredClient().getClientId();
            String audience = oidcClientProperties.findClient(clientId)
                    .map(OidcClientProperties.ClientDefinition::getAccessTokenAudience)
                    .filter(a -> !a.isBlank())
                    .orElse(null);
            if (isAccessToken && audience != null
                    && (AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
                        || AuthorizationGrantType.REFRESH_TOKEN.equals(grant))) {
                context.getJwsHeader().type("at+jwt");
                // Mutable list on purpose: the claims are stored with the authorization as typed JSON and
                // read back on every refresh; the store's Jackson allowlist rejects JDK immutable lists.
                context.getClaims().audience(new ArrayList<>(List.of(audience)));
                context.getClaims().claim("client_id", clientId);
                return; // no role, no device_id
            }
            if (isAccessToken) {
                addServiceAudiences(context);
            }

            // A role that differs from the one at sign-in yields USER until the user signs in again.
            if (user != null) {
                context.getClaims().claim("role", AccountSignIn.roleOf(user, context.getPrincipal()).name());
            }

            // device_id claim — client_credentials access tokens for device clients
            if (isAccessToken
                    && AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())
                    && clientKindLookup.isDevice(context.getRegisteredClient().getId())) {
                context.getClaims().claim("device_id", context.getRegisteredClient().getClientId());
            }
        };
    }

    /**
     * Adds the audiences of the services an access token is for (docs/054, #101): for client_credentials the ones
     * mapped from the granted scopes, for user grants the client's {@code user-token-audiences}. The client id
     * always stays the first value: services that still check it keep working, also after a rollback. A token
     * without a mapped service keeps the framework default, {@code aud} = [client id].
     */
    private void addServiceAudiences(JwtEncodingContext context) {
        AuthorizationGrantType grant = context.getAuthorizationGrantType();
        String clientId = context.getRegisteredClient().getClientId();
        Set<String> audiences = new LinkedHashSet<>();
        audiences.add(clientId);
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant)) {
            context.getAuthorizedScopes().stream()
                    .map(oidcClientProperties.getScopeAudiences()::get)
                    .filter(Objects::nonNull)
                    .forEach(audiences::add);
        } else if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
                || AuthorizationGrantType.REFRESH_TOKEN.equals(grant)) {
            oidcClientProperties.findClient(clientId)
                    .ifPresent(client -> audiences.addAll(client.getUserTokenAudiences()));
        }
        if (audiences.size() > 1) {
            // Mutable list on purpose, as for the audience-bound clients above: an immutable one breaks refresh.
            context.getClaims().audience(new ArrayList<>(audiences));
        }
    }
}
