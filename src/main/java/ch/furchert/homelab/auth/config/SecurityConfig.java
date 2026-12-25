package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.ApiAccountValidator;
import ch.furchert.homelab.auth.security.ApiAudienceValidator;
import ch.furchert.homelab.auth.security.GatedPasswordEncoder;
import ch.furchert.homelab.auth.security.HashingGate;
import ch.furchert.homelab.auth.security.KnownDevices;
import ch.furchert.homelab.auth.security.LoginThrottle;
import ch.furchert.homelab.auth.security.LoginThrottleFilter;
import ch.furchert.homelab.auth.security.SignInRequestCache;
import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ContentSecurityPolicyHeaderWriter;
import org.springframework.security.web.header.writers.DelegatingRequestMatcherHeaderWriter;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;

import java.util.ArrayList;
import java.util.Collection;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    private static final String LOGIN_URL = "/login";
    private static final String ADMIN = "ADMIN";

    /**
     * Login page CSP (#106): same-origin and inline styles, no scripts (login.html has a style block and no
     * user content).
     * No {@code form-action}: browsers apply it to every redirect after the login POST, and the chain ends
     * at the client's redirect URI on another origin, so it would break SSO.
     */
    static final String LOGIN_PAGE_CSP = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; "
            + "base-uri 'none'; frame-ancestors 'none'; object-src 'none'";

    /**
     * Chain 2: stateless resource-server for the admin REST API.
     * CSRF is not required: Bearer tokens are sent via the Authorization header,
     * which browsers cannot forge cross-site. ignoringRequestMatchers covers all
     * requests in this chain without calling disable() (satisfies CodeQL).
     */
    @Bean
    @Order(2)
    public SecurityFilterChain apiSecurityFilterChain(HttpSecurity http, JwtDecoder jwtDecoder, UserRepository users) {
        http
                .securityMatcher("/api/v1/**")
                .authorizeHttpRequests(auth -> auth
                        // HEAD is matched explicitly: the GET matcher does not cover it, and MVC
                        // would serve HEAD from the list handler (Content-Length leaks the page size).
                        .requestMatchers(HttpMethod.HEAD, "/api/v1/users").hasRole(ADMIN)
                        .requestMatchers(HttpMethod.GET, "/api/v1/users").hasRole(ADMIN)
                        .requestMatchers(HttpMethod.POST, "/api/v1/users").hasRole(ADMIN)
                        .requestMatchers(HttpMethod.PUT, "/api/v1/users/**").hasRole(ADMIN)
                        .requestMatchers(HttpMethod.DELETE, "/api/v1/users/**").hasRole(ADMIN)
                        // /api/v1/clients/** uses method-level @PreAuthorize on the controller
                        // (role ADMIN OR scope clients:admin). The filter chain only enforces
                        // authentication; method security enforces the exact rule.
                        .anyRequest().authenticated()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .oauth2ResourceServer(rs -> rs
                        // The JwtDecoder bean plus this API's own audience (docs/054, #101), for this chain
                        // only: the bean also authenticates /userinfo, which every relying party calls.
                        // A user's token must also still match the account.
                        .jwt(jwt -> jwt.decoder(ApiAccountValidator.restrict(
                                        ApiAudienceValidator.restrict(jwtDecoder), users))
                                .jwtAuthenticationConverter(jwtAuthenticationConverter()))
                )
                .exceptionHandling(ex -> ex
                        // HttpStatusEntryPoint calls response.setStatus(), not sendError() — it
                        // never marks the response as "in error", so Boot's /error rendering
                        // (and our catch-all fix above) never triggers and the body stays empty
                        // (#77). Call sendError() directly for the same fixed 401, routed through
                        // the same /error rendering as every other endpoint.
                        .authenticationEntryPoint((request, response, authException) ->
                                response.sendError(HttpStatus.UNAUTHORIZED.value(), HttpStatus.UNAUTHORIZED.getReasonPhrase()))
                )
                .csrf(csrf -> csrf.ignoringRequestMatchers(request -> true));

        return http.build();
    }

    /**
     * Chain 3: stateful form-login chain for the OIDC login page and actuator.
     * CSRF is enabled (default) to protect the session-based login form.
     * The failed-attempt throttle (#104) runs right before the form-login filter, after CSRF.
     * <p>
     * A sign-in form whose session has ended leads back to the form instead of a 403, and a sign-in that no request
     * is waiting for ends on a page of its own ({@link SignInRequestCache} decides what waits). Own failure handler:
     * only redirects, stores nothing in the session.
     */
    @Bean
    @Order(3)
    public SecurityFilterChain loginSecurityFilterChain(HttpSecurity http, LoginThrottle loginThrottle,
                                                        KnownDevices knownDevices, HashingGate hashingGate,
                                                        RequestCache requestCache) {
        http
                .securityMatcher(LOGIN_URL, "/actuator/**", "/swagger-ui.html", "/swagger-ui/**", "/api-docs", "/api-docs/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(LOGIN_URL, "/actuator/health", "/actuator/health/liveness",
                                "/actuator/health/readiness", "/actuator/info").permitAll()
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage(LOGIN_URL)
                        .successHandler(rememberDeviceAndContinue(knownDevices, requestCache))
                        .failureHandler((request, response, failure) -> response.sendRedirect(LOGIN_URL + "?error"))
                        .permitAll()
                )
                .exceptionHandling(ex -> ex.accessDeniedHandler(loginPageForExpiredForm()))
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                )
                .addFilterBefore(new LoginThrottleFilter(loginThrottle, knownDevices, hashingGate, LOGIN_URL),
                        UsernamePasswordAuthenticationFilter.class)
                // CSP for the login page only (every method), not for actuator or Swagger in this chain.
                .headers(headers -> headers.addHeaderWriter(new DelegatingRequestMatcherHeaderWriter(
                        PathPatternRequestMatcher.withDefaults().matcher(LOGIN_URL),
                        new ContentSecurityPolicyHeaderWriter(LOGIN_PAGE_CSP))));

        return http.build();
    }

    /** The framework's default handler; before it redirects, the browser becomes a known device of the user. */
    private static AuthenticationSuccessHandler rememberDeviceAndContinue(KnownDevices knownDevices,
                                                                          RequestCache requestCache) {
        SavedRequestAwareAuthenticationSuccessHandler next = new SavedRequestAwareAuthenticationSuccessHandler();
        next.setDefaultTargetUrl(LOGIN_URL + "?signed-in");
        next.setRequestCache(requestCache);
        return (request, response, user) -> {
            knownDevices.remember(response, user.getName());
            next.onAuthenticationSuccess(request, response, user);
        };
    }

    /** On {@code POST /login} only a missing or outdated CSRF token is refused, that is a form whose session has ended. */
    private static AccessDeniedHandler loginPageForExpiredForm() {
        RequestMatcher loginPost = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, LOGIN_URL);
        AccessDeniedHandler forbidden = new AccessDeniedHandlerImpl();
        return (request, response, denied) -> {
            if (loginPost.matches(request)) {
                response.sendRedirect(LOGIN_URL + "?expired");
            } else {
                forbidden.handle(request, response, denied);
            }
        };
    }

    /**
     * Chain 999: catch-all — deny everything not matched by an earlier chain.
     * This covers paths like /swagger-ui.html, /api-docs, and static assets.
     * <p>
     * Boot renders every {@code sendError()} (4xx/5xx from any chain, including
     * this one) by forwarding the request to {@code /error} as an ERROR dispatch.
     * Security's filter chain runs for ERROR dispatches too (default
     * {@code spring.security.filter.dispatcher-types}), so without the
     * exemptions below that forward was itself denied by this catch-all,
     * collapsing every error response into an empty 403 (#77).
     * <p>
     * Only the ERROR dispatch is permitted, not the {@code /error} path itself:
     * a direct {@code GET /error} falls through to {@code anyRequest().denyAll()},
     * gets its own 403, and that 403 is then rendered via the same ERROR-dispatch
     * forward as any other error — it is never exposed as a plain endpoint an
     * unauthenticated caller can hit directly.
     */
    @Bean
    @Order(999)
    public SecurityFilterChain catchAllSecurityFilterChain(HttpSecurity http) {
        http
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .anyRequest().denyAll())
                // The ERROR-dispatch forward to /error keeps the original HTTP method
                // (e.g. a CSRF-rejected POST /login). This chain has CSRF enabled by
                // default and is re-entered for the forward, so without this exemption
                // CsrfFilter rejects again and the response collapses back to the
                // empty-body 403 that made browsers download error responses (#77).
                .csrf(csrf -> csrf.ignoringRequestMatchers("/error"));
        return http.build();
    }

    /**
     * User passwords: {@code {bcrypt}} at {@code app.password.bcrypt-strength} (default 12). The only
     * {@link PasswordEncoder} bean, used by the global login provider and {@code UserService}; client secrets
     * use {@link #clientSecretEncoder} (see {@link PasswordEncoders}). Every hash passes the {@link HashingGate}.
     */
    @Bean
    public PasswordEncoder passwordEncoder(@Value("${app.password.bcrypt-strength:12}") int bcryptStrength,
                                           HashingGate hashingGate) {
        Assert.isTrue(bcryptStrength >= 10 && bcryptStrength <= 16,
                "app.password.bcrypt-strength must be between 10 and 16");
        return new GatedPasswordEncoder(PasswordEncoders.userPasswords(bcryptStrength), hashingGate,
                HashingGate.Lane.LOGIN);
    }

    /** Tells the authorization server's session registry which sessions have ended; without it their entries stay. */
    @Bean
    HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    /** OAuth client secrets: bcrypt cost 10, for the authorization server and device clients. */
    @Bean
    public ClientSecretEncoder clientSecretEncoder(HashingGate hashingGate) {
        return new ClientSecretEncoder(new GatedPasswordEncoder(PasswordEncoders.clientSecrets(), hashingGate,
                HashingGate.Lane.UNKNOWN_CLIENT));
    }

    /**
     * Emits both ROLE_* authorities (from the "role" claim used by user JWTs) and
     * SCOPE_* authorities (from the standard "scope" claim used by client_credentials
     * tokens). Both converters always return an empty collection (never null) when
     * the corresponding claim is absent.
     */
    static JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopesConverter = new JwtGrantedAuthoritiesConverter();
        // default: reads "scope" / "scp", prefix "SCOPE_"

        JwtGrantedAuthoritiesConverter rolesConverter = new JwtGrantedAuthoritiesConverter();
        rolesConverter.setAuthoritiesClaimName("role");
        rolesConverter.setAuthorityPrefix("ROLE_");

        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>();
            Collection<GrantedAuthority> scopes = scopesConverter.convert(jwt);
            Collection<GrantedAuthority> roles = rolesConverter.convert(jwt);
            authorities.addAll(scopes);
            authorities.addAll(roles);
            return authorities;
        });
        return converter;
    }
}
