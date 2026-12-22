package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** MockMvc helper for passkey enrolment and step-up (#108): users, sign-in, enrolment codes and the four requests. */
final class PasskeyFlow {

    static final String PASSWORD = "correct horse battery staple";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final MockMvc mockMvc;
    private final JdbcTemplate jdbc;
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;

    PasskeyFlow(MockMvc mockMvc, JdbcTemplate jdbc, UserRepository users, PasswordEncoder passwordEncoder) {
        this.mockMvc = mockMvc;
        this.jdbc = jdbc;
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    void createUser(String username, Role role) {
        User user = new User();
        user.setUsername(username);
        user.setEmail(username + "@test.local");
        user.setPasswordHash(passwordEncoder.encode(PASSWORD));
        user.setRole(role);
        users.saveAndFlush(user);
    }

    MockHttpSession login(String username) throws Exception {
        return login(username, new MockHttpSession());
    }

    MockHttpSession login(String username, MockHttpSession session) throws Exception {
        return (MockHttpSession) mockMvc.perform(post("/login").param("username", username).param("password", PASSWORD)
                        .session(session).with(csrf()))
                .andExpect(status().is3xxRedirection()).andReturn().getRequest().getSession();
    }

    /** The operator statement of docs/SPEC-passkey-second-factor.md §5.1. */
    String enrolmentCode(String username) {
        return jdbc.queryForObject("""
                WITH c AS MATERIALIZED (SELECT gen_random_uuid()::text AS code),
                     i AS (INSERT INTO passkey_enrolment_codes (username, code_hash, expires_at)
                           SELECT ?, encode(sha256(convert_to(code, 'UTF8')), 'hex'), now() + interval '15 minutes' FROM c)
                SELECT code FROM c""", String.class, username);
    }

    ResultActions creationOptions(MockHttpSession session, String code) throws Exception {
        return postJson(session, "/account/passkeys/options", JSON.writeValueAsString(
                JSON.createObjectNode().put("code", code)));
    }

    ResultActions register(MockHttpSession session, String code, String name, String credential) throws Exception {
        return postJson(session, "/account/passkeys", JSON.writeValueAsString(
                JSON.createObjectNode().put("code", code).put("name", name).set("credential", JSON.readTree(credential))));
    }

    /** Code, options and registration in one go. */
    void enrol(MockHttpSession session, String username, SoftwareAuthenticator authenticator) throws Exception {
        String code = enrolmentCode(username);
        register(session, code, "Test key", authenticator.create(json(creationOptions(session, code))))
                .andExpect(status().isNoContent());
    }

    JsonNode requestOptions(MockHttpSession session) throws Exception {
        return json(postJson(session, "/webauthn/authenticate/options", ""));
    }

    ResultActions confirm(MockHttpSession session, String assertion) throws Exception {
        return postJson(session, "/login/webauthn", assertion);
    }

    ResultActions confirm(MockHttpSession session, SoftwareAuthenticator authenticator) throws Exception {
        return confirm(session, authenticator.get(requestOptions(session)));
    }

    static JsonNode json(ResultActions result) throws Exception {
        return JSON.readTree(result.andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    static Authentication authentication(MockHttpSession session) {
        return ((SecurityContext) session.getAttribute(SPRING_SECURITY_CONTEXT_KEY)).getAuthentication();
    }

    private ResultActions postJson(MockHttpSession session, String path, String body) throws Exception {
        return mockMvc.perform(post(path).session(session).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content(body)
                // As a browser's session cookie: only then does the session fixation protection run.
                .with(request -> {
                    request.setRequestedSessionId(session.getId());
                    return request;
                }));
    }
}
