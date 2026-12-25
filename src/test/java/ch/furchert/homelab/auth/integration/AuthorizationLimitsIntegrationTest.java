package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.service.TokenCleanupScheduler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Size, number and age of the rows in oauth2_authorization that belong to unfinished sign-ins, and their indexes. */
class AuthorizationLimitsIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "bound-user";
    private static final String PASSWORD = "password123";
    private static final String HUB_USER = "hubowner";
    private static final AuthCodeFlow.Req APP = new AuthCodeFlow.Req("test-client", "https://app.test.local/callback", "openid", null);
    private static final AuthCodeFlow.Req HUB = new AuthCodeFlow.Req(AuthCodeFlow.HUB, AuthCodeFlow.HUB_CALLBACK,
            AuthCodeFlow.HUB_SCOPE, AuthCodeFlow.HUB_RESOURCE);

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
    TokenCleanupScheduler cleanup;

    private AuthCodeFlow flow;

    @BeforeEach
    void setUp() {
        flow = new AuthCodeFlow(mockMvc, objectMapper, users, passwordEncoder, jdbc, null);
        flow.createUser(USER, PASSWORD, Role.USER);
        flow.createUser(HUB_USER, PASSWORD, Role.USER);
        jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name IN (?, ?)", USER, HUB_USER);
        flow.forgetConsent(AuthCodeFlow.HUB, HUB_USER);
    }

    private MockHttpSession login(String username) throws Exception {
        return (MockHttpSession) mockMvc.perform(post("/login").param("username", username).param("password", PASSWORD)
                .with(csrf())).andExpect(status().is3xxRedirection()).andReturn().getRequest().getSession();
    }

    private String code(AuthCodeFlow.Req app, MockHttpSession session, AuthCodeFlow.Pkce pkce) throws Exception {
        return AuthCodeFlow.param(mockMvc.perform(AuthCodeFlow.authorize(app, pkce).session(session))
                .andExpect(status().isFound()).andReturn().getResponse().getRedirectedUrl(), "code");
    }

    private ResultActions exchange(String code, AuthCodeFlow.Pkce pkce) throws Exception {
        return flow.exchangeBasic("test-client", "test-secret", code, APP.redirectUri(), pkce, null);
    }

    private int rows(String username) {
        return jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE principal_name = ?", Integer.class, username);
    }

    @Test
    void theOldestUnusedCodesGiveWayAndTheNewestStillWork() throws Exception {
        MockHttpSession session = login(USER);
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        String refreshToken = flow.json(exchange(code(APP, session, pkce), pkce).andExpect(status().isOk()).andReturn())
                .get("refresh_token").asString();
        AuthCodeFlow.Req otherApp = new AuthCodeFlow.Req("litellm", "https://ai.test.local/callback", "openid", null);
        String otherCode = code(otherApp, session, pkce);

        List<String> codes = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            codes.add(code(APP, session, pkce));
        }

        assertThat(rows(USER)).isEqualTo(20 + 2);
        exchange(codes.get(4), pkce).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        exchange(codes.get(5), pkce).andExpect(status().isOk());
        exchange(codes.get(24), pkce).andExpect(status().isOk());
        // Finished grants and other clients are not counted.
        flow.refreshBasic("test-client", "test-secret", refreshToken, null).andExpect(status().isOk());
        flow.exchangeBasic("litellm", "test-secret-litellm", otherCode, otherApp.redirectUri(), pkce, null)
                .andExpect(status().isOk());
    }

    @Test
    void theOldestConsentPagesGiveWayAndAnApprovedOneIsKept() throws Exception {
        MockHttpSession session = login(HUB_USER);
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        List<MvcResult> pages = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            pages.add(mockMvc.perform(AuthCodeFlow.authorize(HUB, pkce).session(session)).andExpect(status().isOk()).andReturn());
        }
        assertThat(rows(HUB_USER)).isEqualTo(20);

        // A page whose row is gone answers with the framework's error page; nothing is stored.
        mockMvc.perform(consent(pages.get(0), session)).andExpect(status().isBadRequest());
        assertThat(flow.consentRows(AuthCodeFlow.HUB, HUB_USER)).isZero();

        // Page 5 is the oldest one left.
        String callback = mockMvc.perform(consent(pages.get(5), session)).andExpect(status().isFound()).andReturn()
                .getResponse().getRedirectedUrl();
        flow.exchangePost(AuthCodeFlow.HUB, AuthCodeFlow.HUB_SECRET, AuthCodeFlow.param(callback, "code"),
                AuthCodeFlow.HUB_CALLBACK, pkce, AuthCodeFlow.HUB_RESOURCE).andExpect(status().isOk());
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aFailingDeletionOfOldCodesDoesNotFailTheSignIn(CapturedOutput output) throws Exception {
        MockHttpSession session = login(USER);
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        jdbc.execute("CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS "
                + "$$ BEGIN RAISE EXCEPTION 'refused'; END $$");
        jdbc.execute("CREATE TRIGGER refuse_delete BEFORE DELETE ON oauth2_authorization FOR EACH ROW "
                + "WHEN (OLD.principal_name = '" + USER + "') EXECUTE FUNCTION refuse_delete()");
        try {
            String code = null;
            for (int i = 0; i < 22; i++) {
                code = code(APP, session, pkce);
            }
            assertThat(rows(USER)).isEqualTo(22);
            assertThat(output.getOut().lines().filter(line -> line.contains("Old unfinished authorizations not deleted")))
                    .hasSize(2).noneMatch(line -> line.contains(USER));
            exchange(code, pkce).andExpect(status().isOk());
        } finally {
            jdbc.execute("DROP FUNCTION refuse_delete() CASCADE");
        }
        code(APP, session, pkce);
        assertThat(rows(USER)).isEqualTo(20 + 1);
    }

    private static MockHttpServletRequestBuilder consent(MvcResult page, MockHttpSession session) throws Exception {
        return post("/oauth2/authorize").session(session).param("client_id", AuthCodeFlow.HUB)
                .param("state", AuthCodeFlow.hiddenInput(page.getResponse().getContentAsString(), "state"))
                .param("scope", "mail:read", "calendar:read");
    }

    @Test
    void anAuthorizationRequestIsStoredCompletelySoItsLengthIsLimited() throws Exception {
        MockHttpSession session = login(USER);
        mockMvc.perform(withParameter("ui_locales", "x".repeat(3000)).session(session)).andExpect(status().isFound());
        assertThat(jdbc.queryForObject("SELECT attributes FROM oauth2_authorization WHERE principal_name = ?", String.class, USER))
                .contains("x".repeat(3000));

        mockMvc.perform(withParameter("ui_locales", "x".repeat(4096)).session(session)).andExpect(status().isBadRequest());
        // Without a session the answer is the same, before the login page.
        mockMvc.perform(withParameter("ui_locales", "x".repeat(4096))).andExpect(status().isBadRequest());
        // As a form, which has no limit of its own, with several values.
        mockMvc.perform(post("/oauth2/authorize").session(session).param("response_type", "code")
                .param("client_id", APP.clientId()).param("redirect_uri", APP.redirectUri()).param("scope", "openid")
                .param("code_challenge", AuthCodeFlow.pkce().challenge()).param("code_challenge_method", "S256")
                .param("a", "x".repeat(2100), "y".repeat(2100))).andExpect(status().isBadRequest());
        assertThat(rows(USER)).isEqualTo(1);
    }

    private static MockHttpServletRequestBuilder withParameter(String name, String value) throws Exception {
        return AuthCodeFlow.authorize(APP, AuthCodeFlow.pkce()).param(name, value).with(request -> {
            request.setQueryString(request.getQueryString() + "&" + name + "=" + value);
            return request;
        });
    }

    @Test
    void theCleanupRemovesConsentPagesAfterAnHour() throws Exception {
        MockHttpSession session = login(HUB_USER);
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        for (int i = 0; i < 2; i++) {
            mockMvc.perform(AuthCodeFlow.authorize(HUB, pkce).session(session)).andExpect(status().isOk());
        }
        MockHttpSession appSession = login(USER);
        String code = code(APP, appSession, pkce);
        exchange(code(APP, appSession, pkce), pkce).andExpect(status().isOk());
        jdbc.update("UPDATE oauth2_authorization SET created_at = now() - interval '59 minutes' WHERE principal_name = ?", HUB_USER);
        jdbc.update("UPDATE oauth2_authorization SET created_at = now() - interval '61 minutes' WHERE id = "
                + "(SELECT min(id) FROM oauth2_authorization WHERE principal_name = ?)", HUB_USER);
        // Rows with a code or tokens go by their own expiry, whatever their age.
        jdbc.update("UPDATE oauth2_authorization SET created_at = now() - interval '6 days' WHERE principal_name = ?", USER);

        cleanup.purgeExpiredAuthorizations();

        assertThat(rows(HUB_USER)).isEqualTo(1);
        assertThat(rows(USER)).isEqualTo(2);
        exchange(code, pkce).andExpect(status().isOk());
    }

    @Test
    @Transactional
    void everyLookupOfTheFrameworkCanUseAnIndex() {
        jdbc.execute("SET LOCAL enable_seqscan = off");
        List<String> columns = List.of("state", "authorization_code_value", "access_token_value", "oidc_id_token_value",
                "refresh_token_value", "user_code_value", "device_code_value");
        List<String> filters = new ArrayList<>(columns.stream().map(column -> column + " = 'x'").toList());
        filters.add(String.join(" OR ", filters));      // introspection and revocation without a token type
        filters.add("principal_name = 'x'");
        for (String filter : filters) {
            assertThat(String.join("\n", jdbc.queryForList(
                    "EXPLAIN SELECT * FROM oauth2_authorization WHERE " + filter, String.class)))
                    .as(filter).contains("Index Scan").doesNotContain("Seq Scan");
        }
    }
}
