package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.ClientSecretEncoder;
import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.ResetPasswordRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.exception.InvalidInputException;
import ch.furchert.homelab.auth.exception.ResourceConflictException;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.LoginThrottle;
import ch.furchert.homelab.auth.service.DeviceClientService;
import ch.furchert.homelab.auth.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Two changes of one user, or a login and a change, at the same time. The password encoder is the point where the other
 * request runs: bcrypt is the longest step of a login and of a password change.
 */
@ExtendWith(OutputCaptureExtension.class)
@RecordApplicationEvents
class AccountChangeConcurrencyTest extends AbstractIntegrationTest {

    private static final String PASSWORD = "the-first-password-1";
    private static final String OWN_CHANGE = "the-users-own-change";
    private static final String ADMIN_RESET = "set-by-the-admin-now";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    UserService userService;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    TransactionTemplate transactions;
    @Autowired
    LoginThrottle throttle;
    @Autowired
    LoginThrottleProperties throttleProperties;
    @Autowired
    ApplicationEvents events;
    @Autowired
    DeviceClientService deviceClientService;
    @MockitoSpyBean
    ClientSecretEncoder clientSecretEncoder;
    @MockitoSpyBean
    PasswordEncoder passwordEncoder;

    private String username;
    private long id;

    @BeforeEach
    void createUser() {
        username = "cc-" + UUID.randomUUID();
        User user = new User();
        user.setUsername(username);
        user.setEmail(username + "@test.local");
        user.setPasswordHash(passwordEncoder.encode(PASSWORD));
        user.setRole(Role.ADMIN);
        id = users.save(user).getId();
    }

    private User stored() {
        return users.findById(id).orElseThrow();
    }

    /** In a transaction of its own, as another request would do it. */
    private static void inAnotherRequest(Runnable change) {
        CompletableFuture.runAsync(change).orTimeout(20, TimeUnit.SECONDS).join();
    }

    private void onceAfterEncoding(String password, Runnable change) {
        AtomicBoolean done = new AtomicBoolean();
        doAnswer(call -> {
            Object hash = call.callRealMethod();
            if (done.compareAndSet(false, true)) {
                inAnotherRequest(change);
            }
            return hash;
        }).when(passwordEncoder).encode(password);
    }

    private void onceAfterChecking(String password, Runnable change) {
        AtomicBoolean done = new AtomicBoolean();
        doAnswer(call -> {
            Object matches = call.callRealMethod();
            if (done.compareAndSet(false, true)) {
                inAnotherRequest(change);
            }
            return matches;
        }).when(passwordEncoder).matches(eq(password), any());
    }

    private void adminResets() {
        userService.resetPassword(id, new ResetPasswordRequest(null, ADMIN_RESET), "admin", true);
    }

    private void deactivate() {
        userService.updateUser(id, new UpdateUserRequest(null, null, null, "INACTIVE"));
    }

    private void changeOwnPassword() {
        userService.resetPassword(id, new ResetPasswordRequest(PASSWORD, OWN_CHANGE), username, false);
    }

    private MvcResult login() throws Exception {
        return mockMvc.perform(post("/login").param("username", username).param("password", PASSWORD)
                .session(new MockHttpSession()).with(csrf())).andReturn();
    }

    private static void assertRefused(MvcResult login) {
        assertThat(login.getResponse().getRedirectedUrl()).isEqualTo("/login?error");
        assertThat(login.getRequest().getSession().getAttribute(SPRING_SECURITY_CONTEXT_KEY)).isNull();
    }

    /** Waits until a database session waits for a lock, at most 10 seconds. */
    private void awaitBlockedStatement() {
        Instant end = Instant.now().plus(Duration.ofSeconds(10));
        while (Instant.now().isBefore(end)) {
            Integer waiting = jdbc.queryForObject("SELECT count(*) FROM pg_locks WHERE NOT granted", Integer.class);
            if (waiting != null && waiting > 0) {
                return;
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    @Test
    void aPasswordChangeKeepsADeactivationMadeMeanwhile() {
        onceAfterEncoding(OWN_CHANGE, this::deactivate);

        assertThatThrownBy(this::changeOwnPassword)
                .isInstanceOf(ResourceConflictException.class).hasMessage("account was changed, try again");

        assertThat(stored().getStatus()).isEqualTo("INACTIVE");
        assertThat(passwordEncoder.matches(PASSWORD, stored().getPasswordHash())).isTrue();
    }

    @Test
    void aPasswordChangeKeepsARoleChangedMeanwhile() {
        onceAfterEncoding(OWN_CHANGE, () -> userService.updateUser(id, new UpdateUserRequest(null, null, Role.USER, null)));

        changeOwnPassword();

        assertThat(stored().getRole()).isEqualTo(Role.USER);
        assertThat(passwordEncoder.matches(OWN_CHANGE, stored().getPasswordHash())).isTrue();
    }

    @Test
    void aPasswordChangeDoesNotReplaceAResetMadeMeanwhile() {
        onceAfterEncoding(OWN_CHANGE, this::adminResets);

        assertThatThrownBy(this::changeOwnPassword)
                .isInstanceOf(InvalidInputException.class).hasMessage("Current password is incorrect");

        assertThat(passwordEncoder.matches(ADMIN_RESET, stored().getPasswordHash())).isTrue();
    }

    @Test
    void aPasswordChangeAcceptsAHashThatALoginReEncodedMeanwhile() {
        String reEncoded = "{bcrypt}" + new BCryptPasswordEncoder(4).encode(PASSWORD);
        onceAfterEncoding(OWN_CHANGE, () -> jdbc.update("UPDATE users SET password_hash = ? WHERE id = ?", reEncoded, id));

        changeOwnPassword();

        assertThat(passwordEncoder.matches(OWN_CHANGE, stored().getPasswordHash())).isTrue();
    }

    @Test
    void anEditKeepsAResetThatIsNotCommittedYet() throws Exception {
        CompletableFuture<?> edit = transactions.execute(status -> {
            adminResets();
            CompletableFuture<?> other = CompletableFuture.runAsync(() -> userService.updateUser(id,
                    new UpdateUserRequest(null, "edited" + username + "@test.local", null, null)));
            awaitBlockedStatement();
            return other;
        });
        edit.get(30, TimeUnit.SECONDS);

        assertThat(stored().getEmail()).startsWith("edited");
        assertThat(passwordEncoder.matches(ADMIN_RESET, stored().getPasswordHash())).isTrue();
    }

    @Test
    void aLoginIsRefusedWhenTheAccountChangesDuringThePasswordCheck() throws Exception {
        onceAfterChecking(PASSWORD, this::adminResets);
        assertRefused(login());
    }

    private static CreateUserRequest newUser(String name) {
        return new CreateUserRequest(name, name + "@test.local", OWN_CHANGE, null);
    }

    @Test
    void aUserIsCreatedWithoutATransactionDuringTheHashingAndTheNameIsCheckedAgainAfterIt() {
        List<Boolean> inTransaction = new ArrayList<>();
        String name = username + "-n";
        doAnswer(call -> {
            inTransaction.add(TransactionSynchronizationManager.isActualTransactionActive());
            Object hash = call.callRealMethod();
            if (inTransaction.size() == 1) {
                inAnotherRequest(() -> userService.createUser(newUser(name)));
            }
            return hash;
        }).when(passwordEncoder).encode(OWN_CHANGE);

        assertThatThrownBy(() -> userService.createUser(newUser(name)))
                .isInstanceOf(InvalidInputException.class).hasMessage("username already in use");

        assertThat(inTransaction).containsExactly(false, false);
        assertThat(users.findByUsername(name)).isPresent();
    }

    @Test
    void aDeviceClientIsCreatedWithoutATransactionDuringTheHashingAndTheNameIsCheckedAgainAfterIt() {
        List<Boolean> inTransaction = new ArrayList<>();
        String clientId = "ccdev" + UUID.randomUUID().toString().substring(0, 8);
        PasswordEncoder real = clientSecretEncoder.encoder();
        PasswordEncoder observed = mock(PasswordEncoder.class);
        doReturn(observed).when(clientSecretEncoder).encoder();
        when(observed.encode(any())).thenAnswer(call -> {
            inTransaction.add(TransactionSynchronizationManager.isActualTransactionActive());
            if (inTransaction.size() == 1) {
                inAnotherRequest(() -> deviceClientService.create(clientId, null));
            }
            return real.encode(call.getArgument(0));
        });

        try {
            assertThatThrownBy(() -> deviceClientService.create(clientId, null))
                    .isInstanceOf(ResourceConflictException.class).hasMessage("client already exists");

            assertThat(inTransaction).containsExactly(false, false);
            assertThat(deviceClientService.get(clientId).clientId()).isEqualTo(clientId);
        } finally {
            deviceClientService.delete(clientId);
        }
    }

    /** The password was right, but for the event listeners it is one failed login. */
    @Test
    void aLoginRefusedAfterThePasswordCheckIsOneFailure() throws Exception {
        LoginThrottleProperties.Limits limits = throttleProperties.getUser();
        throttleProperties.setUser(new LoginThrottleProperties.Limits(2, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        try {
            onceAfterChecking(PASSWORD, this::adminResets);
            assertRefused(login());
            assertThat(events.stream(AbstractAuthenticationFailureEvent.class)).hasSize(1);
            assertThat(events.stream(AuthenticationSuccessEvent.class)).isEmpty();

            // Counted once: the limit of 2 is reached with the next failure, not before.
            assertRefused(login());
            assertThat(login().getResponse().getRedirectedUrl()).isEqualTo("/login?throttled");
        } finally {
            throttleProperties.setUser(limits);
            throttle.clear();
        }
    }

    @Test
    void aLoginIsRefusedWhenTheUserIsDeactivatedAndReactivatedDuringThePasswordCheck() throws Exception {
        onceAfterChecking(PASSWORD, () -> {
            deactivate();
            userService.updateUser(id, new UpdateUserRequest(null, null, null, "ACTIVE"));
        });
        assertRefused(login());
    }

    @Test
    void aLoginThatReEncodesTheHashIsRefusedWhenThePasswordIsResetMeanwhile() throws Exception {
        jdbc.update("UPDATE users SET password_hash = ? WHERE id = ?",
                "{bcrypt}" + new BCryptPasswordEncoder(4).encode(PASSWORD), id);
        onceAfterEncoding(PASSWORD, this::adminResets);

        assertRefused(login());
        assertThat(passwordEncoder.matches(ADMIN_RESET, stored().getPasswordHash())).isTrue();
    }

    @Test
    void aLoginWaitsForAChangeThatIsNotCommittedYet() throws Exception {
        CompletableFuture<MvcResult> login = transactions.execute(status -> {
            deactivate();
            CompletableFuture<MvcResult> other = CompletableFuture.supplyAsync(() -> {
                try {
                    return login();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            awaitBlockedStatement();
            assertThat(other).isNotDone();
            return other;
        });

        assertRefused(login.get(30, TimeUnit.SECONDS));
    }

    @Test
    void thePasswordFactorIsIssuedAfterTheReEncodedHashIsStored() throws Exception {
        jdbc.update("UPDATE users SET password_hash = ? WHERE id = ?",
                "{bcrypt}" + new BCryptPasswordEncoder(4).encode(PASSWORD), id);
        Instant[] encoded = new Instant[1];
        onceAfterEncoding(PASSWORD, () -> encoded[0] = Instant.now());

        MockHttpSession session = (MockHttpSession) login().getRequest().getSession();

        assertThat(PasskeyFlow.authentication(session).getAuthorities()).filteredOn(FactorGrantedAuthority.class::isInstance)
                .singleElement().satisfies(factor -> assertThat(((FactorGrantedAuthority) factor).getIssuedAt())
                        .isAfterOrEqualTo(encoded[0]));
        assertThat(stored().getPasswordHash()).startsWith("{bcrypt}$2a$12$");
    }

    @Test
    void aValidityInTheFutureRefusesTheLoginWithAHint(CapturedOutput output) throws Exception {
        jdbc.update("UPDATE users SET sign_in_valid_from = now() + interval '1 hour' WHERE id = ?", id);

        assertRefused(login());

        assertThat(output).contains("sign_in_valid_from of the account is in the future; check the time of the node");
        assertThat(output).doesNotContain(username);
    }
}
