package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * #108, docs/SPEC-passkey-second-factor.md §5: one enrolment code registers one passkey. Without a test transaction,
 * because the roll-back of a failed registration is part of what is tested.
 */
@TestPropertySource(properties = {"app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
class PasskeyEnrolmentIntegrationTest extends AbstractIntegrationTest {

    private static final String ORIGIN = "https://auth.test.local";
    private static final String USER = "enrol-user";
    private static final String OTHER = "enrol-other";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;

    private PasskeyFlow flow;
    private MockHttpSession session;

    @BeforeEach
    void signIn() throws Exception {
        flow = new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder);
        flow.createUser(USER, Role.USER);
        flow.createUser(OTHER, Role.USER);
        session = flow.login(USER);
    }

    @AfterEach
    void deleteUsers() {
        jdbc.update("DELETE FROM users WHERE username IN (?, ?)", USER, OTHER);
    }

    private static SoftwareAuthenticator authenticator() {
        return new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
    }

    private int passkeys(String username) {
        Integer n = jdbc.queryForObject("SELECT count(*) FROM user_credentials c JOIN user_entities e "
                + "ON e.id = c.user_entity_user_id WHERE e.name = ?", Integer.class, username);
        return n == null ? 0 : n;
    }

    private static void expectCodeRefused(ResultActions result) throws Exception {
        result.andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("enrolment code not accepted"))
                .andExpect(jsonPath("$.details.code").value("is wrong, expired or already used"));
    }

    @Test
    void oneCodeRegistersOnePasskey() throws Exception {
        String code = flow.enrolmentCode(USER);
        JsonNode options = PasskeyFlow.json(flow.creationOptions(session, code));
        assertThat(options.get("authenticatorSelection").get("userVerification").asString()).isEqualTo("required");
        assertThat(options.get("rp").get("id").asString()).isEqualTo("auth.test.local");

        flow.register(session, " " + code + " ", "  Key <one>  ", authenticator().create(options))
                .andExpect(status().isNoContent());

        assertThat(jdbc.queryForObject("SELECT c.label FROM user_credentials c JOIN user_entities e "
                + "ON e.id = c.user_entity_user_id WHERE e.name = ?", String.class, USER)).isEqualTo("Key <one>");
        expectCodeRefused(flow.creationOptions(session, code));
        flow.enrol(session, USER, authenticator());
        assertThat(passkeys(USER)).isEqualTo(2);
    }

    @Test
    void aCodeMustExistBelongToTheUserAndBeValid() throws Exception {
        String expired = flow.enrolmentCode(USER);
        jdbc.update("UPDATE passkey_enrolment_codes SET expires_at = now() WHERE username = ?", USER);
        String open = flow.enrolmentCode(USER);
        JsonNode options = PasskeyFlow.json(flow.creationOptions(session, open));

        for (String code : new String[] {null, "", "wrong", expired, flow.enrolmentCode(OTHER)}) {
            expectCodeRefused(flow.creationOptions(session, code));
        }
        expectCodeRefused(flow.register(session, expired, "Key", authenticator().create(options)));
        assertThat(passkeys(USER)).isZero();
    }

    /** The answer is valid, but its challenge was used up by the first attempt. */
    @Test
    void theCreationOptionsAreGoneBeforeTheVerification() throws Exception {
        String code = flow.enrolmentCode(USER);
        JsonNode options = PasskeyFlow.json(flow.creationOptions(session, code));
        SoftwareAuthenticator wrongOrigin = new SoftwareAuthenticator(Algorithm.ES256, "https://other.test.local");

        flow.register(session, code, "Key", wrongOrigin.create(options)).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("passkey not accepted"));
        flow.register(session, code, "Key", authenticator().create(options)).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("passkey not accepted"));
        assertThat(passkeys(USER)).isZero();

        // Neither attempt used up the code.
        flow.register(session, code, "Key", authenticator().create(PasskeyFlow.json(flow.creationOptions(session, code))))
                .andExpect(status().isNoContent());
    }

    @Test
    void anInvalidBodyOrNameIsRefusedAndKeepsTheCode() throws Exception {
        String code = flow.enrolmentCode(USER);
        for (String name : new String[] {null, "   ", "x".repeat(65)}) {
            JsonNode options = PasskeyFlow.json(flow.creationOptions(session, code));
            flow.register(session, code, name, authenticator().create(options)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("invalid passkey name"));
        }
        PasskeyFlow.json(flow.creationOptions(session, code));
        flow.register(session, code, "Key", "{\"response\":5}").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Invalid request body"));
        PasskeyFlow.json(flow.creationOptions(session, code));
        flow.register(session, code, "Key", "{}").andExpect(status().isBadRequest());

        PasskeyFlow.json(flow.creationOptions(session, code));
        assertThat(passkeys(USER)).isZero();
    }

    @Test
    void creationOptionsOfAnotherUserInTheSameBrowserSessionAreRefused() throws Exception {
        JsonNode options = PasskeyFlow.json(flow.creationOptions(session, flow.enrolmentCode(USER)));
        String otherCode = flow.enrolmentCode(OTHER);
        MockHttpSession sameSession = flow.login(OTHER, session);

        flow.register(sameSession, otherCode, "Key", authenticator().create(options)).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("passkey not accepted"));

        assertThat(passkeys(USER) + passkeys(OTHER)).isZero();
    }

    @Test
    void parallelRegistrationsWithOneCodeSaveOnePasskey() throws Exception {
        String code = flow.enrolmentCode(USER);
        List<Callable<Integer>> registrations = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            MockHttpSession own = flow.login(USER);
            String credential = authenticator().create(PasskeyFlow.json(flow.creationOptions(own, code)));
            registrations.add(() -> flow.register(own, code, "Key", credential).andReturn().getResponse().getStatus());
        }

        List<Integer> statuses = new ArrayList<>();
        try (ExecutorService executor = Executors.newFixedThreadPool(registrations.size())) {
            for (Future<Integer> result : executor.invokeAll(registrations)) {
                statuses.add(result.get());
            }
        }

        assertThat(statuses).containsExactlyInAnyOrder(204, 400, 400, 400);
        assertThat(passkeys(USER)).isEqualTo(1);
    }

    @Test
    void parallelFirstRequestsOfAUserAllGetOptions() throws Exception {
        String code = flow.enrolmentCode(USER);
        List<Callable<Integer>> requests = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            MockHttpSession own = flow.login(USER);
            requests.add(() -> flow.creationOptions(own, code).andReturn().getResponse().getStatus());
        }

        List<Integer> statuses = new ArrayList<>();
        try (ExecutorService executor = Executors.newFixedThreadPool(requests.size())) {
            for (Future<Integer> result : executor.invokeAll(requests)) {
                statuses.add(result.get());
            }
        }

        assertThat(statuses).containsOnly(200);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM user_entities WHERE name = ?", Integer.class, USER))
                .isEqualTo(1);
    }

    @Test
    void usingACodeDeletesOldOnes() throws Exception {
        flow.enrolmentCode(OTHER);
        jdbc.update("UPDATE passkey_enrolment_codes SET created_at = now() - interval '25 hours' WHERE username = ?", OTHER);

        flow.enrol(session, USER, authenticator());

        assertThat(jdbc.queryForList("SELECT username FROM passkey_enrolment_codes WHERE username IN (?, ?)",
                String.class, USER, OTHER)).containsExactly(USER);
    }
}
