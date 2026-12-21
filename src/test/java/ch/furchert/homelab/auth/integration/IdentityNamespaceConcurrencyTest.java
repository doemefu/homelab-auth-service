package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.exception.ResourceConflictException;
import ch.furchert.homelab.auth.service.DeviceClientService;
import ch.furchert.homelab.auth.service.UserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * #103: a user and a device client that take the same name at the same time. The first transaction stays
 * open while the second one starts; the second must wait on the advisory lock and then see the committed
 * name. Without the lock both would pass their checks, because no constraint spans the two tables.
 */
class IdentityNamespaceConcurrencyTest extends AbstractIntegrationTest {

    private static final String NAME = "ns-race";
    private static final String OTHER = "ns-race-other";

    @Autowired
    UserService userService;
    @Autowired
    DeviceClientService deviceClientService;
    @Autowired
    PlatformTransactionManager transactionManager;
    @Autowired
    JdbcTemplate jdbc;

    @AfterEach
    void cleanUp() {
        jdbc.update("DELETE FROM users WHERE username IN (?, ?)", NAME, OTHER);
        jdbc.update("DELETE FROM oauth2_registered_client WHERE client_id = ?", NAME);
    }

    @Test
    void deviceClientWaitsForAnUncommittedUserOfTheSameNameAndIsRejected() throws Exception {
        assertSecondIsRejected(() -> userService.createUser(user(NAME)),
                () -> deviceClientService.create(NAME, null));

        assertThat(count("users", "username")).isEqualTo(1);
        assertThat(count("oauth2_registered_client", "client_id")).isZero();
    }

    @Test
    void userWaitsForAnUncommittedDeviceClientOfTheSameNameAndIsRejected() throws Exception {
        assertSecondIsRejected(() -> deviceClientService.create(NAME, null),
                () -> userService.createUser(user(NAME)));

        assertThat(count("users", "username")).isZero();
        assertThat(count("oauth2_registered_client", "client_id")).isEqualTo(1);
    }

    @Test
    void renameWaitsForAnUncommittedDeviceClientOfTheSameNameAndIsRejected() throws Exception {
        long id = userService.createUser(user(OTHER)).id();

        assertSecondIsRejected(() -> deviceClientService.create(NAME, null),
                () -> userService.updateUser(id, new UpdateUserRequest(NAME, null, null, null)));

        assertThat(count("users", "username")).isZero();
        assertThat(count("oauth2_registered_client", "client_id")).isEqualTo(1);
    }

    private void assertSecondIsRejected(Runnable first, Runnable second) throws Exception {
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            Future<?> waiting = new TransactionTemplate(transactionManager).execute(tx -> {
                first.run();
                Future<?> started = pool.submit(second);
                awaitBlockedOnAdvisoryLock();
                return started;
            });
            assertThatThrownBy(() -> waiting.get(30, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(ResourceConflictException.class);
        }
    }

    private void awaitBlockedOnAdvisoryLock() {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(20));
        while (Instant.now().isBefore(deadline)) {
            Integer waiting = jdbc.queryForObject(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted", Integer.class);
            if (waiting != null && waiting > 0) {
                return;
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        throw new AssertionError("the second transaction did not wait for the identity-namespace lock");
    }

    private Integer count(String table, String column) {
        return jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE " + column + " = ?", Integer.class, NAME);
    }

    private static CreateUserRequest user(String name) {
        return new CreateUserRequest(name, name + "@test.local", "correct-horse-battery-staple", null);
    }
}
