package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Duration;

/**
 * Client-authentication half of the throttle (#104): wraps Spring Authorization Server's
 * {@link ClientSecretAuthenticationProvider}, so it covers every endpoint that authenticates clients
 * with {@code client_secret_basic}/{@code client_secret_post} and keys on exactly the client id that
 * SAS authenticates. Only {@code invalid_client} failures of a registered client with the presented method
 * allowed count (a wrong secret); unknown ids and method mismatches cost no bcrypt check and never count. A throttled
 * attempt, or one that got no permit in time from the {@link HashingGate}, fails before the secret is checked, with
 * {@link ThrottledException} (rendered as 429 by {@link ClientAuthenticationErrorHandler}).
 * <p>
 * Never a Spring bean: an AuthenticationProvider bean would join the global authentication manager.
 */
@Slf4j
public class ThrottlingClientSecretAuthenticationProvider implements AuthenticationProvider {

    /** Raised for a throttled client authentication; carries the Retry-After value. */
    public static class ThrottledException extends OAuth2AuthenticationException {
        private final Duration retryAfter;

        ThrottledException(Duration retryAfter) {
            super(new OAuth2Error("temporarily_unavailable",
                    "Too many client authentication attempts; retry later.", null));
            this.retryAfter = retryAfter;
        }

        public Duration getRetryAfter() {
            return retryAfter;
        }
    }

    private final ClientSecretAuthenticationProvider delegate;
    private final LoginThrottle throttle;
    private final HashingGate hashingGate;
    private final RegisteredClientRepository registeredClients;
    private final PasswordEncoder encoder;
    private final JdbcOperations jdbc;

    /** @param encoder for the client secrets; it is set on the delegate as well */
    public ThrottlingClientSecretAuthenticationProvider(ClientSecretAuthenticationProvider delegate,
                                                         LoginThrottle throttle, HashingGate hashingGate,
                                                         RegisteredClientRepository registeredClients,
                                                         PasswordEncoder encoder, JdbcOperations jdbc) {
        this.delegate = delegate;
        this.throttle = throttle;
        this.hashingGate = hashingGate;
        this.registeredClients = registeredClients;
        this.encoder = encoder;
        this.jdbc = jdbc;
        delegate.setPasswordEncoder(withoutUpgrade(encoder));
    }

    /** SAS would refuse a correct secret when there is no permit for its second hash; see {@link #reEncode}. */
    private static PasswordEncoder withoutUpgrade(PasswordEncoder encoder) {
        return new PasswordEncoder() {
            @Override
            public @Nullable String encode(@Nullable CharSequence secret) {
                return encoder.encode(secret);
            }

            @Override
            public boolean matches(@Nullable CharSequence secret, @Nullable String stored) {
                return encoder.matches(secret, stored);
            }
        };
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        if (!(authentication instanceof OAuth2ClientAuthenticationToken token)
                || !usesSecret(token)) {
            return delegate.authenticate(authentication);
        }
        String clientId = String.valueOf(token.getPrincipal());
        String secret = token.getCredentials() == null ? null : token.getCredentials().toString();
        LoginThrottle.Admission admission = throttle.acquireClient(clientId, currentClientIp(), secret);
        if (!admission.admitted()) {
            throw new ThrottledException(admission.retryAfter());
        }
        LoginThrottle.Outcome outcome = LoginThrottle.Outcome.NONE;
        HashingGate.Lane lane = admission.known() ? HashingGate.Lane.KNOWN_CLIENT : HashingGate.Lane.UNKNOWN_CLIENT;
        try (HashingGate.Scope _ = hashingGate.use(lane, admission.known() ? clientId : null)) {
            Authentication result = delegate.authenticate(authentication);
            outcome = result != null ? LoginThrottle.Outcome.SUCCESS : LoginThrottle.Outcome.NONE;
            if (result instanceof OAuth2ClientAuthenticationToken authenticated) {
                reEncode(authenticated.getRegisteredClient(), secret, lane);
            }
            return result;
        } catch (OAuth2AuthenticationException e) {
            if (OAuth2ErrorCodes.INVALID_CLIENT.equals(e.getError().getErrorCode()) && secretWasChecked(token)) {
                outcome = LoginThrottle.Outcome.FAILURE;
            }
            throw e;
        } catch (TooManyRequestsException e) {
            throw new ThrottledException(e.getRetryAfter());   // nothing was checked, so nothing is counted
        } finally {
            throttle.complete(admission.ticket(), outcome);
        }
    }

    /**
     * Stores an outdated secret ({noop}, lower cost) at the current cost, but only while a permit is free and the stored
     * value is still the checked one. The secret was correct, so a failure here only leaves the old value.
     */
    private void reEncode(@Nullable RegisteredClient client, @Nullable String secret, HashingGate.Lane lane) {
        if (client == null || secret == null || !encoder.upgradeEncoding(client.getClientSecret())) {
            return;
        }
        try (HashingGate.Scope _ = hashingGate.useIfFree(lane)) {
            jdbc.update("UPDATE oauth2_registered_client SET client_secret = ? WHERE id = ? AND client_secret = ?",
                    encoder.encode(secret), client.getId(), client.getClientSecret());
        } catch (TooManyRequestsException e) {
            log.debug("Client secret not re-encoded: no permit is free");   // at one of the next authentications
        } catch (DataAccessException | IllegalArgumentException e) {
            log.warn("Client secret not re-encoded: {}", e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }

    private static boolean usesSecret(OAuth2ClientAuthenticationToken token) {
        ClientAuthenticationMethod method = token.getClientAuthenticationMethod();
        return ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(method)
                || ClientAuthenticationMethod.CLIENT_SECRET_POST.equals(method);
    }

    /**
     * True when SAS got as far as the secret check: the client is registered and allows the presented
     * method. A method mismatch fails before any bcrypt work and must not count, or anyone could fill the
     * table with public client ids for free.
     */
    private boolean secretWasChecked(OAuth2ClientAuthenticationToken token) {
        try {
            RegisteredClient client = registeredClients.findByClientId(String.valueOf(token.getPrincipal()));
            return client != null && client.getClientAuthenticationMethods().contains(token.getClientAuthenticationMethod());
        } catch (DataAccessException e) {
            // Never let bookkeeping replace the authentication error; this failure is not counted.
            log.warn("Login throttle: client lookup failed ({}); failure not counted", e.getClass().getSimpleName());
            return false;
        }
    }

    private static String currentClientIp() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servlet) {
            HttpServletRequest request = servlet.getRequest();
            return ClientIpResolver.resolve(request).ip();
        }
        return null;
    }
}
