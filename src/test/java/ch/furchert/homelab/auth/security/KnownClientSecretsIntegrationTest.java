package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.service.DeviceClientService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** Known client secrets with a configured key, over restarts: every instance reads what the one before has written. */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = "app.login-events.hmac-key=" + KnownDevicesTest.KEY)
class KnownClientSecretsIntegrationTest extends AbstractIntegrationTest {

    private static final String CLIENT = "device-service";

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    KnownClientSecrets live;
    @Autowired
    DeviceClientService deviceClients;
    @Autowired
    MockMvc mockMvc;

    private final LoginThrottleProperties properties = new LoginThrottleProperties();
    private final LoginThrottleTest.TestClock clock = new LoginThrottleTest.TestClock();

    @BeforeEach
    void emptyTable() {
        live.clear();
        jdbc.update("DELETE FROM client_known_secret");
    }

    private KnownClientSecrets restart(String hmacKey) {
        KnownClientSecrets secrets = new KnownClientSecrets(KnownDevicesTest.keys(hmacKey), jdbc, properties, clock,
                Runnable::run);
        secrets.load();
        return secrets;
    }

    private KnownClientSecrets restart() {
        return restart(KnownDevicesTest.KEY);
    }

    private static void succeeds(KnownClientSecrets secrets, String client, String secret) {
        secrets.remember(client, secrets.fingerprint(client, secret));
    }

    private static boolean knows(KnownClientSecrets secrets, String client, String secret) {
        return secrets.isKnown(client, secrets.fingerprint(client, secret));
    }

    private int rows() {
        return jdbc.queryForObject("SELECT count(*) FROM client_known_secret", Integer.class);
    }

    @Test
    void aSecretIsStillKnownAfterARestartAndPassesALockFromTheStart() {
        succeeds(restart(), CLIENT, "right");
        KnownClientSecrets restarted = restart();
        assertThat(knows(restarted, CLIENT, "right")).isTrue();
        assertThat(knows(restarted, CLIENT, "wrong")).isFalse();
        assertThat(knows(restarted, "litellm", "right")).isFalse();

        LoginThrottle throttle = new LoginThrottle(properties, restarted, clock);
        for (int i = 0; i < 10; i++) {
            throttle.complete(throttle.acquireClient(CLIENT, "160.79.104.10", "guess").ticket(),
                    LoginThrottle.Outcome.FAILURE);
        }
        assertThat(throttle.acquireClient(CLIENT, "160.79.104.10", "guess").admitted()).isFalse();
        assertThat(throttle.acquireClient(CLIENT, "160.79.104.10", "right").known()).isTrue();
    }

    @Test
    void theRunningServiceStoresAndReadsThem() throws Exception {
        mockMvc.perform(post("/oauth2/introspect").param("client_id", "claude-mcp-hub")
                .param("client_secret", "hub-secret").param("token", "none"));
        HashingGateIntegrationTest.await(() -> rows() == 1);
        live.clear();
        assertThat(knows(live, "claude-mcp-hub", "hub-secret")).isFalse();
        live.load();
        assertThat(knows(live, "claude-mcp-hub", "hub-secret")).isTrue();
    }

    @Test
    void theTableHoldsNeitherTheSecretNorItsStoredHash() {
        succeeds(restart(), CLIENT, "right");
        String fingerprint = jdbc.queryForObject("SELECT fingerprint FROM client_known_secret", String.class);
        String stored = jdbc.queryForObject("SELECT client_secret FROM oauth2_registered_client WHERE client_id = ?",
                String.class, CLIENT);
        assertThat(fingerprint).matches("[0-9a-f]{64}").doesNotContain("right").isNotEqualTo(stored);
    }

    @Test
    void afterARotationTheOldSecretIsForgottenWithItsFirstFailure() {
        KnownClientSecrets secrets = restart();
        succeeds(secrets, CLIENT, "old");
        LoginThrottle throttle = new LoginThrottle(properties, secrets, clock);

        throttle.complete(throttle.acquireClient(CLIENT, "10.42.0.7", "old").ticket(), LoginThrottle.Outcome.FAILURE);
        throttle.complete(throttle.acquireClient(CLIENT, "10.42.0.7", "new").ticket(), LoginThrottle.Outcome.SUCCESS);

        for (KnownClientSecrets instance : List.of(secrets, restart())) {
            assertThat(knows(instance, CLIENT, "old")).isFalse();
            assertThat(knows(instance, CLIENT, "new")).isTrue();
        }
    }

    @Test
    void withAnotherKeyEveryClientIsUnknownUntilItsNextSuccess() {
        succeeds(restart(), CLIENT, "right");
        String otherKey = KnownDevicesTest.KEY + "-2";
        KnownClientSecrets changed = restart(otherKey);
        assertThat(knows(changed, CLIENT, "right")).isFalse();
        succeeds(changed, CLIENT, "right");
        assertThat(knows(restart(otherKey), CLIENT, "right")).isTrue();
        // The row of the old key expires.
        clock.advance(Duration.ofDays(29));
        succeeds(changed, CLIENT, "right");
        clock.advance(Duration.ofDays(2));
        changed.purgeExpired();
        assertThat(rows()).isEqualTo(1);
        assertThat(knows(restart(otherKey), CLIENT, "right")).isTrue();
    }

    @Test
    void withoutAKeyNothingIsReadOrWritten() {
        succeeds(restart(), CLIENT, "right");
        KnownClientSecrets memoryOnly = restart("");
        succeeds(memoryOnly, CLIENT, "right");
        assertThat(knows(memoryOnly, CLIENT, "right")).isTrue();
        clock.advance(Duration.ofDays(31));
        memoryOnly.purgeExpired();
        assertThat(knows(memoryOnly, CLIENT, "right")).isFalse();
        assertThat(rows()).isEqualTo(1);
    }

    @Test
    void deletingAClientForgetsItsSecrets() {
        String clientId = "ksdevice";
        String secret = deviceClients.create(clientId, null).clientSecret();
        succeeds(live, clientId, secret);
        HashingGateIntegrationTest.await(() -> rows() == 1);

        deviceClients.delete(clientId);

        assertThat(knows(live, clientId, secret)).isFalse();
        assertThat(rows()).isZero();
        assertThat(knows(restart(), clientId, secret)).isFalse();
    }

    @Test
    void aSecretInUseIsWrittenOnceADayAndStaysKnown() {
        KnownClientSecrets secrets = restart();
        succeeds(secrets, CLIENT, "right");
        jdbc.update("DELETE FROM client_known_secret");
        clock.advance(Duration.ofHours(23));
        succeeds(secrets, CLIENT, "right");
        assertThat(rows()).isZero();
        clock.advance(Duration.ofHours(1));
        succeeds(secrets, CLIENT, "right");
        assertThat(rows()).isEqualTo(1);
        for (int day = 0; day < 40; day++) {
            clock.advance(Duration.ofDays(1));
            succeeds(secrets, CLIENT, "right");
            secrets.purgeExpired();
        }
        assertThat(knows(restart(), CLIENT, "right")).isTrue();
        clock.advance(Duration.ofDays(30));
        assertThat(knows(secrets, CLIENT, "right")).isFalse();
        assertThat(knows(restart(), CLIENT, "right")).isFalse();
    }

    @Test
    void atMost16SecretsPerClientAreKept() {
        KnownClientSecrets secrets = restart();
        for (int i = 0; i < 20; i++) {
            clock.advance(Duration.ofSeconds(1));
            succeeds(secrets, CLIENT, "secret" + i);
        }
        assertThat(rows()).isEqualTo(16);
        for (KnownClientSecrets instance : List.of(secrets, restart())) {
            assertThat(knows(instance, CLIENT, "secret3")).isFalse();
            assertThat(knows(instance, CLIENT, "secret4")).isTrue();
        }
    }

    @Test
    void theNumberOfClientsInMemoryIsBounded() {
        KnownClientSecrets memoryOnly = restart("");
        for (int i = 0; i <= KnownClientSecrets.MAX_CLIENTS; i++) {
            clock.advance(Duration.ofMillis(1));
            succeeds(memoryOnly, "client" + i, "right");
        }
        assertThat(memoryOnly.trackedClients()).isEqualTo(KnownClientSecrets.MAX_CLIENTS);
        assertThat(knows(memoryOnly, "client0", "right")).isFalse();
        assertThat(knows(memoryOnly, "client1", "right")).isTrue();
    }

    @Test
    void aFailedWriteCostsNothingAndIsRepeatedWithTheNextSuccess(CapturedOutput out) {
        KnownClientSecrets secrets = restart();
        // No such client: the foreign key refuses the row.
        succeeds(secrets, "not-registered", "the-real-secret");
        assertThat(knows(secrets, "not-registered", "the-real-secret")).isTrue();
        succeeds(secrets, "not-registered", "the-real-secret");
        assertThat(out.getAll()).containsSubsequence(
                "Known client secrets not written: DataIntegrityViolationException",
                "Known client secrets not written: DataIntegrityViolationException").doesNotContain("the-real-secret");

        boolean[] full = {true};
        KnownClientSecrets busy = new KnownClientSecrets(KnownDevicesTest.keys(KnownDevicesTest.KEY), jdbc, properties,
                clock, task -> {
            if (full[0]) {
                throw new RejectedExecutionException();
            }
            task.run();
        });
        succeeds(busy, CLIENT, "right");
        assertThat(knows(busy, CLIENT, "right")).isTrue();
        assertThat(rows()).isZero();
        full[0] = false;
        succeeds(busy, CLIENT, "right");
        assertThat(rows()).isEqualTo(1);
    }

    @Test
    void anUnreadableTableLeavesTheServiceWithItsMemory(CapturedOutput out) {
        jdbc.execute("ALTER TABLE client_known_secret RENAME TO client_known_secret_away");
        try {
            KnownClientSecrets secrets = restart();
            succeeds(secrets, CLIENT, "right");
            assertThat(knows(secrets, CLIENT, "right")).isTrue();
        } finally {
            jdbc.execute("ALTER TABLE client_known_secret_away RENAME TO client_known_secret");
        }
        assertThat(out.getAll()).contains("Known client secrets not loaded: BadSqlGrammarException");
    }
}
