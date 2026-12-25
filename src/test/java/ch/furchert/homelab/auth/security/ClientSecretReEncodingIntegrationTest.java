package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.PasswordEncoders;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** {@link ThrottlingClientSecretAuthenticationProvider}: an outdated secret is stored at the current cost. */
@ExtendWith(OutputCaptureExtension.class)
class ClientSecretReEncodingIntegrationTest extends AbstractIntegrationTest {

    private static final String CLIENT = "re-encoded-client";
    private static final String SECRET = "the-current-secret";

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    RegisteredClientRepository clients;
    @Autowired
    OAuth2AuthorizationService authorizations;
    @Autowired
    LoginThrottle throttle;
    @Autowired
    HashingGate gate;

    @AfterEach
    void removeClient() {
        jdbc.update("DELETE FROM oauth2_registered_client WHERE client_id = ?", CLIENT);
        throttle.clear();
    }

    /** @param beforeEncode runs after the secret was checked and before the new hash is stored */
    private boolean authenticates(String secret, JdbcOperations store, Runnable beforeEncode) {
        clients.save(RegisteredClient.withId(CLIENT).clientId(CLIENT).clientSecret("{noop}" + secret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build());
        PasswordEncoder real = PasswordEncoders.clientSecrets();
        PasswordEncoder encoder = new PasswordEncoder() {
            @Override
            public @Nullable String encode(@Nullable CharSequence raw) {
                beforeEncode.run();
                return real.encode(raw);
            }

            @Override
            public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
                return real.matches(raw, stored);
            }

            @Override
            public boolean upgradeEncoding(@Nullable String stored) {
                return real.upgradeEncoding(stored);
            }
        };
        return new ThrottlingClientSecretAuthenticationProvider(
                new ClientSecretAuthenticationProvider(clients, authorizations), throttle, gate, clients, encoder, store)
                .authenticate(new OAuth2ClientAuthenticationToken(CLIENT, ClientAuthenticationMethod.CLIENT_SECRET_POST,
                        secret, null)).isAuthenticated();
    }

    private List<String> stored() {
        return jdbc.queryForList("SELECT client_secret FROM oauth2_registered_client WHERE client_id = ?",
                String.class, CLIENT);
    }

    @Test
    void anOutdatedSecretIsStoredAtTheCurrentCost() {
        assertThat(authenticates(SECRET, jdbc, () -> { })).isTrue();
        assertThat(stored()).singleElement().asString().startsWith("{bcrypt}$2a$10$");
    }

    @Test
    void aSecretChangedAfterTheCheckStays() {
        assertThat(authenticates(SECRET, jdbc, () -> jdbc.update(
                "UPDATE oauth2_registered_client SET client_secret = '{noop}next' WHERE client_id = ?", CLIENT))).isTrue();
        assertThat(stored()).containsExactly("{noop}next");
    }

    @Test
    void aClientDeletedAfterTheCheckStaysDeleted() {
        assertThat(authenticates(SECRET, jdbc, () -> jdbc.update(
                "DELETE FROM oauth2_registered_client WHERE client_id = ?", CLIENT))).isTrue();
        assertThat(stored()).isEmpty();
    }

    @Test
    void aCorrectSecretIsAcceptedWhenTheNewHashCannotBeStored(CapturedOutput out) {
        JdbcOperations failing = mock(JdbcOperations.class);
        when(failing.update(anyString(), any(Object[].class))).thenThrow(new QueryTimeoutException("text of the error"));
        assertThat(authenticates(SECRET, failing, () -> { })).isTrue();
        assertThat(stored()).containsExactly("{noop}" + SECRET);
        assertThat(out.getAll()).containsOnlyOnce("Client secret not re-encoded: QueryTimeoutException")
                .doesNotContain("text of the error").doesNotContain(SECRET);
    }

    @Test
    void aCorrectSecretThatIsTooLongForBcryptIsAccepted(CapturedOutput out) {
        String longSecret = "x".repeat(73);
        assertThat(authenticates(longSecret, jdbc, () -> { })).isTrue();
        assertThat(stored()).containsExactly("{noop}" + longSecret);
        assertThat(out.getAll()).containsOnlyOnce("Client secret not re-encoded: IllegalArgumentException")
                .doesNotContain("72 bytes").doesNotContain(longSecret);
    }
}
