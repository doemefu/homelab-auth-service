package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.HashingGateProperties;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.HashingGate.Lane;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import javax.sql.DataSource;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * {@link HashingGate} over the real chains. A lane is occupied by hashes that end when the test says so, and requests
 * wait long enough that no result depends on the time.
 */
class HashingGateIntegrationTest extends AbstractIntegrationTest {

    private static final String PASSWORD = "the-first-password-1";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    HashingGate gate;
    @Autowired
    HashingGateProperties properties;
    @Autowired
    LoginThrottle throttle;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    DataSource dataSource;
    @Autowired
    ApplicationContext context;

    private final CountDownLatch release = new CountDownLatch(1);
    private ExecutorService threads;
    private String username;
    private long id;

    /** Repeats the check until it holds, at most 20 seconds. */
    static void await(BooleanSupplier condition) {
        Instant end = Instant.now().plusSeconds(20);
        while (!condition.getAsBoolean()) {
            assertThat(Instant.now()).as("condition not met in time").isBefore(end);
            Thread.onSpinWait();
        }
    }

    private List<HashingGateProperties.Lane> lanes() {
        return List.of(properties.getLogin(), properties.getReserved(), properties.getUnknownClient(),
                properties.getKnownClient());
    }

    @BeforeEach
    void setUp() {
        throttle.clear();
        lanes().forEach(lane -> lane.setMaxWait(Duration.ofSeconds(20)));
        threads = Executors.newCachedThreadPool();
        username = "hg-" + UUID.randomUUID();
        id = createUser(username, passwordEncoder.encode(PASSWORD), "ACTIVE");
    }

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        threads.shutdown();
        assertThat(threads.awaitTermination(30, TimeUnit.SECONDS)).isTrue();
        HashingGateProperties defaults = new HashingGateProperties();
        properties.setLogin(defaults.getLogin());
        properties.setReserved(defaults.getReserved());
        properties.setUnknownClient(defaults.getUnknownClient());
        properties.setKnownClient(defaults.getKnownClient());
        throttle.clear();
        // Whatever happened, every permit is back and nobody waits.
        for (Lane lane : Lane.values()) {
            assertThat(gate.freePermits(lane)).isEqualTo(lane == Lane.LOGIN ? 2 : 1);
            assertThat(gate.waiting(lane)).isZero();
        }
    }

    private long createUser(String name, String hash, String status) {
        User user = new User();
        user.setUsername(name);
        user.setEmail(name + "@test.local");
        user.setPasswordHash(hash);
        user.setRole(Role.USER);
        user.setStatus(status);
        return users.save(user).getId();
    }

    private void occupy(Lane lane) {
        int permits = gate.freePermits(lane);
        for (int i = 0; i < permits; i++) {
            threads.execute(() -> gate.run(lane, () -> {
                try {
                    return release.await(60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }));
        }
        await(() -> gate.freePermits(lane) == 0);
    }

    /** All permits taken and no place to wait. */
    private void fill(Lane lane) {
        switch (lane) {
            case LOGIN -> properties.getLogin().setMaxWaiting(0);
            case RESERVED -> properties.getReserved().setMaxWaiting(0);
            case UNKNOWN_CLIENT -> properties.getUnknownClient().setMaxWaiting(0);
            case KNOWN_CLIENT -> properties.getKnownClient().setMaxWaiting(0);
        }
        occupy(lane);
    }

    private MvcResult login(String name, String password, Cookie... cookies) throws Exception {
        MockHttpServletRequestBuilder login = post("/login").param("username", name).param("password", password)
                .with(csrf());
        if (cookies.length > 0) {
            login.cookie(cookies);
        }
        return mockMvc.perform(login).andReturn();
    }

    private static String target(MvcResult login) {
        return login.getResponse().getRedirectedUrl();
    }

    private MvcResult client(String endpoint, String secret) throws Exception {
        MockHttpServletRequestBuilder request = post(endpoint).param("client_id", "claude-mcp-hub")
                .param("client_secret", secret);
        return mockMvc.perform("/oauth2/token".equals(endpoint)
                ? request.param("grant_type", "refresh_token").param("refresh_token", "none")
                : request.param("token", "none")).andReturn();
    }

    private MvcResult changeOwnPassword(String current) throws Exception {
        return mockMvc.perform(post("/api/v1/users/" + id + "/reset-password").contentType(MediaType.APPLICATION_JSON)
                .content("{\"currentPassword\":\"" + current + "\",\"newPassword\":\"another-long-password\"}")
                .with(jwt().jwt(token -> token.subject(username)).authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andReturn();
    }

    @Test
    void aKnownDeviceAndKnownClientsAreServedWhileUnknownCallersTakeEverythingElse() throws Exception {
        Cookie device = login(username, PASSWORD).getResponse().getCookie(KnownDevices.COOKIE);
        client("/oauth2/introspect", "hub-secret");
        fill(Lane.LOGIN);
        fill(Lane.UNKNOWN_CLIENT);

        assertThat(target(login(username, PASSWORD))).isEqualTo("/login?throttled");
        MvcResult known = login(username, PASSWORD, device);
        assertThat(target(known)).isEqualTo("/login?signed-in");
        assertThat(known.getResponse().getCookie(KnownDevices.COOKIE)).isNotNull();

        MvcResult unknownClient = client("/oauth2/introspect", "guess");
        assertThat(unknownClient.getResponse().getStatus()).isEqualTo(429);
        assertThat(unknownClient.getResponse().getHeader("Retry-After")).isEqualTo("20");
        assertThat(client("/oauth2/introspect", "hub-secret").getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void aRequestWithoutAPermitIsAnsweredTheSameForEveryUserAndCountsNothing() throws Exception {
        String inactive = username + "-i";
        createUser(inactive, passwordEncoder.encode(PASSWORD), "INACTIVE");
        login("nobody", "wrong");   // the framework's first hash for unknown users is done
        throttle.clear();
        fill(Lane.LOGIN);

        for (String name : List.of(username, inactive, "nobody")) {
            for (String password : List.of(PASSWORD, "wrong")) {
                assertThat(target(login(name, password))).as(name).isEqualTo("/login?throttled");
            }
        }
        assertThat(throttle.trackedEntries()).isZero();
    }

    /** A second one would switch off the global login provider, and a gated check with it. */
    @Test
    void theAccountLoginProviderIsTheOnlyProviderBean() {
        assertThat(context.getBeansOfType(AuthenticationProvider.class).values()).singleElement()
                .isInstanceOf(AccountLoginProvider.class);
    }

    @Test
    void aClientRequestWithoutAPermitCountsNothing() throws Exception {
        fill(Lane.UNKNOWN_CLIENT);
        for (String endpoint : List.of("/oauth2/token", "/oauth2/introspect", "/oauth2/revoke")) {
            MvcResult refused = client(endpoint, "guess");
            assertThat(refused.getResponse().getStatus()).as(endpoint).isEqualTo(429);
            assertThat(refused.getResponse().getContentAsString()).contains("temporarily_unavailable");
        }
        assertThat(throttle.trackedEntries()).isZero();
    }

    @Test
    void theAdminApiAnswers429AndChangesNothing() throws Exception {
        fill(Lane.RESERVED);
        String hash = users.findById(id).orElseThrow().getPasswordHash();
        var admin = jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"));

        MvcResult own = changeOwnPassword(PASSWORD);
        MvcResult reset = mockMvc.perform(post("/api/v1/users/" + id + "/reset-password").with(admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"another-long-password\"}")).andReturn();
        MvcResult user = mockMvc.perform(post("/api/v1/users").with(admin).contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"hg-new\",\"email\":\"hg-new@test.local\",\"password\":\"another-long-password\"}"))
                .andReturn();
        MvcResult client = mockMvc.perform(post("/api/v1/clients").with(admin).contentType(MediaType.APPLICATION_JSON)
                .content("{\"clientId\":\"hgdevice\"}")).andReturn();

        for (MvcResult refused : List.of(own, reset, user, client)) {
            assertThat(refused.getResponse().getStatus()).isEqualTo(429);
            assertThat(refused.getResponse().getHeader("Retry-After")).isEqualTo("20");
            assertThat(refused.getResponse().getContentAsString()).contains("too many attempts, try again later");
        }
        assertThat(users.findById(id).orElseThrow().getPasswordHash()).isEqualTo(hash);
        assertThat(users.findByUsername("hg-new")).isEmpty();
    }

    @Test
    void wrongCurrentPasswordsAreLimitedOverTheApi() throws Exception {
        for (int i = 0; i < 10; i++) {
            assertThat(changeOwnPassword("wrong").getResponse().getStatus()).isEqualTo(400);
        }
        MvcResult locked = changeOwnPassword(PASSWORD);
        assertThat(locked.getResponse().getStatus()).isEqualTo(429);
        assertThat(Integer.parseInt(locked.getResponse().getHeader("Retry-After"))).isBetween(280, 300);
        assertThat(target(login(username, PASSWORD))).isEqualTo("/login?signed-in");   // the form is not affected
    }

    @ParameterizedTest
    @ValueSource(strings = {"login", "login-unknown", "login-inactive", "change", "token", "introspect", "revoke"})
    void aWaitingRequestHoldsNoDatabaseConnection(String flow) throws Exception {
        String inactive = username + "-i";
        createUser(inactive, passwordEncoder.encode(PASSWORD), "INACTIVE");
        Lane lane = flow.startsWith("login") ? Lane.LOGIN : "change".equals(flow) ? Lane.RESERVED : Lane.UNKNOWN_CLIENT;
        occupy(lane);

        CompletableFuture<MvcResult> request = CompletableFuture.supplyAsync(() -> {
            try {
                return switch (flow) {
                    case "login" -> login(username, PASSWORD);
                    case "login-unknown" -> login("nobody", PASSWORD);
                    case "login-inactive" -> login(inactive, PASSWORD);
                    case "change" -> changeOwnPassword(PASSWORD);
                    default -> client("/oauth2/" + flow, "hub-secret");
                };
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }, threads);
        await(() -> gate.waiting(lane) == 1);
        HikariDataSource pool = dataSource.unwrap(HikariDataSource.class);
        await(() -> pool.getHikariPoolMXBean().getActiveConnections() == 0);
        assertThat(gate.waiting(lane)).isEqualTo(1);
        assertThat(request).isNotDone();

        release.countDown();
        MvcResult answer = request.get(30, TimeUnit.SECONDS);
        switch (flow) {
            case "login" -> assertThat(target(answer)).isEqualTo("/login?signed-in");
            case "login-unknown", "login-inactive" -> assertThat(target(answer)).isEqualTo("/login?error");
            case "change" -> assertThat(answer.getResponse().getStatus()).isEqualTo(204);
            case "token" -> assertThat(answer.getResponse().getContentAsString()).contains("invalid_grant");
            default -> assertThat(answer.getResponse().getStatus()).isEqualTo(200);
        }
    }
}
