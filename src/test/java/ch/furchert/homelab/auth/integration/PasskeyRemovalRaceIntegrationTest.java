package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.service.PasskeyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.DefaultTransactionDefinition;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * #108, docs/SPEC-passkey-second-factor.md §4.2 and §5.3: a passkey that is removed while it is being used stays
 * removed. The first side runs in an open transaction, and the second one is started and must wait for it.
 */
@TestPropertySource(properties = {"app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
class PasskeyRemovalRaceIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "removal-race-user";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    PasskeyService passkeyService;
    @Autowired
    PlatformTransactionManager transactionManager;

    private final SoftwareAuthenticator authenticator =
            new SoftwareAuthenticator(Algorithm.ES256, "https://auth.test.local");
    private PasskeyFlow flow;
    private MockHttpSession session;
    private String passkeyId;

    @BeforeEach
    void signedInUserWithAPasskey() throws Exception {
        flow = new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder);
        flow.createUser(USER, Role.USER);
        session = flow.login(USER);
        flow.enrol(session, USER, authenticator);
        passkeyId = passkeyIds().getFirst();
    }

    @AfterEach
    void deleteUser() {
        jdbc.update("DELETE FROM users WHERE username = ?", USER);
    }

    @Test
    void aPasskeyRemovedWhileItIsBeingUsedStaysRemoved() throws Exception {
        String assertion = authenticator.get(flow.requestOptions(session));

        int stepUp = whileUncommitted(() -> passkeyService.remove(USER, Bytes.fromBase64(passkeyId)),
                () -> flow.confirm(session, assertion).andReturn().getResponse().getStatus());

        assertThat(passkeyIds()).isEmpty();
        assertThat(stepUp).isEqualTo(401);
        assertThat(PasskeyFlow.authentication(session).getAuthorities())
                .noneMatch(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()));
    }

    @Test
    void aRemovalWaitsForAConfirmationThatIsRunning() throws Exception {
        MockHttpSession remover = flow.login(USER);
        flow.confirm(remover, authenticator).andExpect(status().isOk());

        int removal = whileUncommitted(() -> flow.confirm(session, authenticator).andExpect(status().isOk()),
                () -> mockMvc.perform(delete("/account/passkeys/" + passkeyId).session(remover).with(csrf()))
                        .andReturn().getResponse().getStatus());

        assertThat(removal).isEqualTo(204);
        assertThat(passkeyIds()).isEmpty();
        flow.confirm(session, authenticator).andExpect(status().isUnauthorized());
        assertThat(passkeyIds()).isEmpty();
    }

    private interface Step {
        void run() throws Exception;
    }

    /** Runs {@code first}, starts {@code second}, waits until it is blocked by {@code first}, then commits. */
    private int whileUncommitted(Step first, Callable<Integer> second) throws Exception {
        try (ExecutorService pool = Executors.newSingleThreadExecutor()) {
            TransactionStatus transaction = transactionManager.getTransaction(new DefaultTransactionDefinition());
            try {
                first.run();
                Future<Integer> waiting = pool.submit(second);
                awaitBlockedByThisTransaction();
                transactionManager.commit(transaction);
                return waiting.get(30, TimeUnit.SECONDS);
            } finally {
                if (!transaction.isCompleted()) {
                    transactionManager.rollback(transaction);
                }
            }
        }
    }

    private void awaitBlockedByThisTransaction() throws InterruptedException {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(20));
        while (Instant.now().isBefore(deadline)) {
            Integer blocked = jdbc.queryForObject("SELECT count(*) FROM pg_locks "
                    + "WHERE NOT granted AND pg_backend_pid() = ANY (pg_blocking_pids(pid))", Integer.class);
            if (blocked != null && blocked > 0) {
                return;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("the second request did not wait for the first one");
    }

    private List<String> passkeyIds() {
        return jdbc.queryForList("SELECT c.credential_id FROM user_credentials c JOIN user_entities e "
                + "ON e.id = c.user_entity_user_id WHERE e.name = ?", String.class, USER);
    }
}
