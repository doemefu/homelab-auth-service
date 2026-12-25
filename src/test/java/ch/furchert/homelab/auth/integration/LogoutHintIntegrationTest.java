package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** RP-initiated logout with a hint the framework cannot resolve: whose token ends which session. */
class LogoutHintIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "logout-user";
    private static final String OTHER = "logout-other";
    private static final String PASSWORD = "password123";
    private static final AuthCodeFlow.Req APP = new AuthCodeFlow.Req("test-client", "https://app.test.local/callback", "openid", null);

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

    private AuthCodeFlow flow;

    @BeforeEach
    void setUp() {
        flow = new AuthCodeFlow(mockMvc, objectMapper, users, passwordEncoder, jdbc, null);
        flow.createUser(USER, PASSWORD, Role.USER);
        flow.createUser(OTHER, PASSWORD, Role.USER);
    }

    private MockHttpSession login(String username) throws Exception {
        return (MockHttpSession) mockMvc.perform(post("/login").param("username", username).param("password", PASSWORD)
                .with(csrf())).andExpect(status().is3xxRedirection()).andReturn().getRequest().getSession();
    }

    /** Tokens of a finished sign-in whose stored authorization has been purged. */
    private JsonNode purgedTokens(String username) throws Exception {
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        String code = AuthCodeFlow.param(flow.authorizeAs(APP, username, PASSWORD, pkce).getResponse().getRedirectedUrl(), "code");
        JsonNode tokens = flow.json(flow.exchangeBasic("test-client", "test-secret", code, APP.redirectUri(), pkce, null)
                .andExpect(status().isOk()).andReturn());
        jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", username);
        return tokens;
    }

    private ResultActions logout(String hint, MockHttpSession session) throws Exception {
        MockHttpServletRequestBuilder request = get("/connect/logout").param("id_token_hint", hint).with(r -> {
            r.setQueryString("id_token_hint=" + hint);
            return r;
        });
        return mockMvc.perform(session == null ? request : request.session(session));
    }

    @Test
    void theOwnIdTokenEndsTheSession() throws Exception {
        MockHttpSession session = login(USER);
        logout(purgedTokens(USER).get("id_token").asString(), session)
                .andExpect(status().isFound()).andExpect(redirectedUrl("/login?logout"));
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void anotherTokenIsRefusedAndTheSessionStays() throws Exception {
        MockHttpSession session = login(USER);
        JsonNode others = purgedTokens(OTHER);
        String own = purgedTokens(USER).get("access_token").asString();
        for (String hint : new String[] {others.get("id_token").asString(), others.get("access_token").asString(), own, "x.y.z"}) {
            logout(hint, session).andExpect(status().isBadRequest());
        }
        assertThat(session.isInvalid()).isFalse();
        mockMvc.perform(AuthCodeFlow.authorize(APP, AuthCodeFlow.pkce()).session(session))
                .andExpect(result -> assertThat(result.getResponse().getRedirectedUrl()).contains("code="));
    }

    @Test
    void withoutASignedInUserTheBrowserIsRedirectedAndAWaitingSignInIsKept() throws Exception {
        String hint = purgedTokens(USER).get("id_token").asString();
        logout(hint, null).andExpect(status().isFound()).andExpect(redirectedUrl("/login?logout"));

        MockHttpSession waiting = (MockHttpSession) flow.authorizeAnonymous(APP, AuthCodeFlow.pkce()).getRequest().getSession();
        logout(hint, waiting).andExpect(status().isFound()).andExpect(redirectedUrl("/login?logout"));
        assertThat(waiting.isInvalid()).isFalse();
    }
}
