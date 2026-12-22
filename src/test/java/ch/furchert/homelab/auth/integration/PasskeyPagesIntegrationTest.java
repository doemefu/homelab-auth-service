package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** #108, docs/SPEC-passkey-second-factor.md §5.3 and §6: access, headers and content of the passkey pages. */
@TestPropertySource(properties = {"app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
@Transactional
class PasskeyPagesIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "pages-user";
    private static final String CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
            + "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
    private static final List<String> PAGES = List.of("/login/passkey", "/account/passkeys");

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
        session = flow.login(USER);
    }

    private String page(String path, MockHttpSession session) throws Exception {
        return mockMvc.perform(get(path).session(session).accept(MediaType.TEXT_HTML)).andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", CSP))
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andReturn().getResponse().getContentAsString();
    }

    private void enrol(String name) throws Exception {
        String code = flow.enrolmentCode(USER);
        flow.register(session, code, name, new SoftwareAuthenticator(Algorithm.ES256, "https://auth.test.local")
                .create(PasskeyFlow.json(flow.creationOptions(session, code)))).andExpect(status().isNoContent());
    }

    @Test
    void thePagesNeedAPasswordSession() throws Exception {
        for (String path : PAGES) {
            mockMvc.perform(get(path).accept(MediaType.TEXT_HTML)).andExpect(status().isFound())
                    .andExpect(redirectedUrlPattern("**/login"));
        }
    }

    @Test
    void thePagesFollowTheirContentSecurityPolicy() throws Exception {
        enrol("Key");
        for (String path : PAGES) {
            String html = page(path, session);
            assertThat(html).contains("<script src=\"/passkey/passkey.js\" defer></script>")
                    .contains("href=\"/passkey/passkey.css\"")
                    .doesNotContain("<style").doesNotContain("style=").doesNotContain("<script>")
                    .doesNotContainPattern("\\son[a-z]+=").doesNotContain("th:");
        }
    }

    @Test
    void theAccountPageListsThePasskeysEscaped() throws Exception {
        assertThat(page("/account/passkeys", session)).contains("No passkey is registered.")
                .doesNotContain("id=\"test\"");

        enrol("<b>Key</b>");

        assertThat(page("/account/passkeys", session)).contains("&lt;b&gt;Key&lt;/b&gt;").doesNotContain("<b>Key")
                .contains("This device only").contains("id=\"test\"").contains("class=\"remove\" data-id=\"")
                .doesNotContain("No passkey is registered.");
    }

    @Test
    void theStepUpPageKnowsWhetherAPasskeyExistsAndASignInIsWaiting() throws Exception {
        assertThat(page("/login/passkey", session)).contains("No passkey is registered for your account")
                .doesNotContain("id=\"confirm\"");
        enrol("Key");
        assertThat(page("/login/passkey", session)).contains("No sign-in is waiting").contains("id=\"confirm\"");

        MockHttpSession waiting = (MockHttpSession) mockMvc.perform(AuthCodeFlow.authorize(
                        new AuthCodeFlow.Req("test-client", "https://app.test.local/callback", "openid", null),
                        AuthCodeFlow.pkce()).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection()).andReturn().getRequest().getSession();
        assertThat(page("/login/passkey", flow.login(USER, waiting))).contains("needs a passkey in addition")
                .doesNotContain("No sign-in is waiting");
    }

    @Test
    void theStaticFilesArePublicAndNothingElseIs() throws Exception {
        mockMvc.perform(get("/passkey/passkey.js")).andExpect(status().isOk());
        mockMvc.perform(get("/passkey/passkey.css")).andExpect(status().isOk());
        mockMvc.perform(get("/passkey/other.js").session(session)).andExpect(status().isForbidden());
        mockMvc.perform(get("/account/passkeys/AAAA").session(session)).andExpect(status().isForbidden());
    }

    @Test
    void theLoginPageKeepsItsOwnPolicyWithoutScripts() throws Exception {
        mockMvc.perform(get("/login")).andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; style-src 'self' "
                        + "'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"));
    }
}
