package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.service.DeviceClientService;
import ch.furchert.homelab.auth.service.ReservedClientIds;
import ch.furchert.homelab.auth.service.UserService;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Writes of an administrator on the admin API while the administrator's own account is being changed: the open change
 * wins, and the lock order keeps simultaneous writes free of deadlocks. Real tokens of furchert-ch, real database.
 */
class ApiCallerConcurrencyTest extends AbstractIntegrationTest {

    private static final String PASSWORD = "password123";
    private static final String CALLBACK = "https://furchert.test.local/api/auth/callback/furchert-ch";

    /** Every write of the admin API that a user's token can reach. */
    enum Write { OWN_ROLE, OTHER_ROLE, OTHER_PASSWORD, OWN_PASSWORD, DELETE_USER, CREATE_USER, CREATE_CLIENT, DELETE_CLIENT }

    @Autowired
    MockMvc mockMvc;
    @Autowired
    ObjectMapper objectMapper;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    JWKSource<SecurityContext> jwkSource;
    @Autowired
    UserService userService;
    @Autowired
    DeviceClientService deviceClientService;
    @Autowired
    ReservedClientIds reservedClientIds;
    @Autowired
    TransactionTemplate transactions;

    private String name;
    private String clientId;
    private Admin first;
    private Admin second;

    private record Admin(long id, String username, String token) {
    }

    @BeforeEach
    void twoAdministratorsAndADeviceClient() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        name = "ac-" + suffix;
        clientId = "acdev" + suffix;
        deviceClientService.create(clientId, null);
        first = admin(name + "-1");
        second = admin(name + "-2");
        assertThat(first.id()).isLessThan(second.id());
    }

    @AfterEach
    void deleteClients() {
        deviceClientService.delete(clientId);
        deviceClientService.delete(clientId + "n");
    }

    private Admin admin(String username) throws Exception {
        AuthCodeFlow flow = new AuthCodeFlow(mockMvc, objectMapper, users, passwordEncoder, jdbc, jwkSource);
        flow.createUser(username, PASSWORD, Role.ADMIN);
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        String code = AuthCodeFlow.param(flow.authorizeAs(new AuthCodeFlow.Req("furchert-ch", CALLBACK,
                "openid profile email", null), username, PASSWORD, p).getResponse().getRedirectedUrl(), "code");
        String token = flow.json(flow.exchangeBasic("furchert-ch", "furchert-ch-secret", code, CALLBACK, p, null)
                .andExpect(status().isOk()).andReturn()).get("access_token").asString();
        return new Admin(users.findByUsername(username).orElseThrow().getId(), username, token);
    }

    private MockHttpServletResponse send(Admin caller, HttpMethod method, String path, String body) {
        try {
            var request = request(method, "/api/v1" + path).header("Authorization", "Bearer " + caller.token());
            if (body != null) {
                request.contentType(MediaType.APPLICATION_JSON).content(body);
            }
            return mockMvc.perform(request).andReturn().getResponse();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private MockHttpServletResponse send(Admin caller, Admin other, Write write) {
        String user = "/users/" + other.id();
        String password = "{\"newPassword\":\"set-with-the-old-token\"}";
        return switch (write) {
            case OWN_ROLE -> send(caller, HttpMethod.PUT, "/users/" + caller.id(),
                    "{\"role\":\"ADMIN\",\"status\":\"ACTIVE\"}");
            case OTHER_ROLE -> send(caller, HttpMethod.PUT, user, "{\"role\":\"USER\"}");
            case OTHER_PASSWORD -> send(caller, HttpMethod.POST, user + "/reset-password", password);
            case OWN_PASSWORD -> send(caller, HttpMethod.POST, "/users/" + caller.id() + "/reset-password", password);
            case DELETE_USER -> send(caller, HttpMethod.DELETE, user, null);
            case CREATE_USER -> send(caller, HttpMethod.POST, "/users", "{\"username\":\"" + name + "-n\",\"email\":\""
                    + name + "-n@test.local\",\"password\":\"set-with-the-old-token\",\"role\":\"ADMIN\"}");
            case CREATE_CLIENT -> send(caller, HttpMethod.POST, "/clients", "{\"clientId\":\"" + clientId + "n\"}");
            case DELETE_CLIENT -> send(caller, HttpMethod.DELETE, "/clients/" + clientId, null);
        };
    }

    private List<Map<String, Object>> state() {
        return List.copyOf(jdbc.queryForList("SELECT id::text, username, email, password_hash, role, status, "
                + "sign_in_valid_from::text FROM users WHERE username LIKE ? UNION ALL SELECT id, client_id, client_secret, "
                + "'', '', '', '' FROM oauth2_registered_client WHERE client_id LIKE ? ORDER BY 1", name + "%", clientId + "%"));
    }

    private int waiting(String lockTypes) {
        Integer count = jdbc.queryForObject("SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype ~ ?",
                Integer.class, lockTypes);
        return count == null ? 0 : count;
    }

    private void awaitWaiting(int count) {
        Instant end = Instant.now().plus(Duration.ofSeconds(20));
        while (waiting(".") < count) {
            assertThat(Instant.now()).as("%d statements wait for a lock", count).isBefore(end);
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static int statusOf(CompletableFuture<MockHttpServletResponse> response) throws Exception {
        return response.get(30, TimeUnit.SECONDS).getStatus();
    }

    @ParameterizedTest
    @EnumSource(Write.class)
    void aWriteThatWaitsForAChangeOfItsCallerIsRefused(Write write) throws Exception {
        for (UpdateUserRequest change : List.of(new UpdateUserRequest(null, null, Role.USER, null),
                new UpdateUserRequest(null, null, null, "INACTIVE"))) {
            // The caller has the higher id once and the lower id once.
            Admin caller = change.role() != null ? second : first;
            Admin other = change.role() != null ? first : second;
            List<List<Map<String, Object>>> changed = new ArrayList<>();
            CompletableFuture<MockHttpServletResponse> waiting = transactions.execute(status -> {
                userService.updateUser(caller.id(), change);
                users.flush();
                changed.add(state());
                var response = CompletableFuture.supplyAsync(() -> send(caller, other, write));
                awaitWaiting(1);
                return response;
            });

            MockHttpServletResponse response = waiting.get(30, TimeUnit.SECONDS);

            assertThat(response.getStatus()).as("%s", change).isEqualTo(401);
            assertThat(response.getContentAsString()).contains("\"error\":\"Unauthorized\"").doesNotContain(name);
            assertThat(state()).isEqualTo(changed.getFirst());
        }
    }

    @ParameterizedTest
    @EnumSource(Write.class)
    void theSameWriteSucceedsWithoutSuchAChange(Write write) {
        assertThat(send(first, second, write).getStatus()).isIn(200, 201, 204);
    }

    @Test
    void bothOfTwoAdministratorsWhoChangeEachOtherLockTheLowerIdFirst() throws Exception {
        List<CompletableFuture<MockHttpServletResponse>> responses = transactions.execute(status -> {
            jdbc.queryForList("SELECT id FROM users WHERE id = ? FOR UPDATE", first.id());
            var both = List.of(CompletableFuture.supplyAsync(() -> send(first, second, Write.OTHER_ROLE)),
                    CompletableFuture.supplyAsync(() -> send(second, first, Write.OTHER_ROLE)));
            awaitWaiting(2);
            assertThat(jdbc.queryForList("SELECT id FROM users WHERE id = ? FOR UPDATE SKIP LOCKED", second.id())).hasSize(1);
            return both;
        });

        assertThat(List.of(statusOf(responses.get(0)), statusOf(responses.get(1)))).containsExactlyInAnyOrder(200, 401);
        assertThat(state()).filteredOn(row -> "ADMIN".equals(row.get("role"))).hasSize(1);
    }

    @RepeatedTest(5)
    void simultaneousChangesOfEachOtherFinishAndOneWins() throws Exception {
        var one = CompletableFuture.supplyAsync(() -> send(first, second, Write.OTHER_ROLE));
        var two = CompletableFuture.supplyAsync(() -> send(second, first, Write.OTHER_ROLE));

        assertThat(List.of(statusOf(one), statusOf(two))).containsExactlyInAnyOrder(200, 401);
        assertThat(state()).filteredOn(row -> "ADMIN".equals(row.get("role"))).hasSize(1);
    }

    /** Creating a user or a client waits for the caller's row before it asks for the namespace lock, like a rename. */
    @ParameterizedTest
    @EnumSource(value = Write.class, names = {"CREATE_USER", "CREATE_CLIENT"})
    void theNamespaceLockComesAfterTheUserRows(Write create) throws Exception {
        List<CompletableFuture<MockHttpServletResponse>> responses = transactions.execute(status -> {
            reservedClientIds.lockIdentityNamespace();
            var rename = CompletableFuture.supplyAsync(() -> send(first, HttpMethod.PUT, "/users/" + second.id(),
                    "{\"username\":\"" + name + "-r\"}"));
            awaitWaiting(1);
            var created = CompletableFuture.supplyAsync(() -> send(first, second, create));
            awaitWaiting(2);
            assertThat(waiting("advisory")).isEqualTo(1);
            return List.of(rename, created);
        });

        assertThat(statusOf(responses.get(0))).isEqualTo(200);
        assertThat(statusOf(responses.get(1))).isEqualTo(201);
    }
}
