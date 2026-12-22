package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_CALLBACK;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_RESOURCE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_SCOPE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_SECRET;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** #108, docs/SPEC-passkey-second-factor.md §3 and §8: claude-mcp-hub with {@code require-passkey}, passkeys on. */
@TestPropertySource(properties = {"app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
@ExtendWith(OutputCaptureExtension.class)
@Transactional
class PasskeyRequirementIntegrationTest extends AbstractIntegrationTest {

    private static final String USER = "requirement-user";
    private static final String STEP_UP = "/login/passkey";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    ObjectMapper objectMapper;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    OidcClientProperties properties;
    @Autowired
    OAuth2AuthorizationService authorizations;

    private final SoftwareAuthenticator authenticator =
            new SoftwareAuthenticator(Algorithm.ES256, "https://auth.test.local");
    private PasskeyFlow passkeys;
    private AuthCodeFlow codes;
    private OidcClientProperties.ClientDefinition hub;
    private List<String> allowedUsers;
    private MockHttpSession session;

    @BeforeEach
    void signedInUserWithAPasskey() throws Exception {
        passkeys = new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder);
        codes = new AuthCodeFlow(mockMvc, objectMapper, users, passwordEncoder, jdbc, null);
        hub = properties.findClient(HUB).orElseThrow();
        allowedUsers = hub.getAllowedUsers();
        hub.setAllowedUsers(List.of(USER));
        hub.setRequirePasskey(true);
        passkeys.createUser(USER, Role.USER);
        session = passkeys.login(USER);
        passkeys.enrol(session, USER, authenticator);
    }

    @AfterEach
    void restoreTheClient() {
        hub.setAllowedUsers(allowedUsers);
        hub.setRequirePasskey(false);
        hub.setPasskeyGrantMaxAge(null);
    }

    private MvcResult authorize(MockHttpSession session, AuthCodeFlow.Pkce pkce) throws Exception {
        return mockMvc.perform(AuthCodeFlow.authorize(
                new AuthCodeFlow.Req(HUB, HUB_CALLBACK, HUB_SCOPE, HUB_RESOURCE), pkce)
                .session(session).accept(MediaType.TEXT_HTML)).andReturn();
    }

    /** Runs the authorization in the session, with the consent page if it appears. */
    private String code(MockHttpSession session, AuthCodeFlow.Pkce pkce) throws Exception {
        MvcResult result = authorize(session, pkce);
        if (result.getResponse().getStatus() == 200) {
            result = codes.approveConsent(result, HUB, "mail:read", "calendar:read");
        }
        String code = AuthCodeFlow.param(result.getResponse().getRedirectedUrl(), "code");
        assertThat(code).as(result.getResponse().getRedirectedUrl()).isNotBlank();
        return code;
    }

    private ResultActions exchange(String code, AuthCodeFlow.Pkce pkce) throws Exception {
        return codes.exchangePost(HUB, HUB_SECRET, code, HUB_CALLBACK, pkce, HUB_RESOURCE);
    }

    private JsonNode tokens(MockHttpSession session) throws Exception {
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        return codes.json(exchange(code(session, pkce), pkce).andExpect(status().isOk()).andReturn());
    }

    private ResultActions refresh(JsonNode tokens) throws Exception {
        return codes.refreshPost(HUB, HUB_SECRET, tokens.get("refresh_token").asString(), HUB_RESOURCE);
    }

    private static void expectInvalidGrant(ResultActions result) throws Exception {
        result.andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    private static void expectStepUp(MvcResult result) {
        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getRedirectedUrl()).isEqualTo(STEP_UP);
    }

    /** Puts a confirmation of this age into the session. */
    private static void confirmedBefore(MockHttpSession session, Duration age) {
        Authentication aged = PasskeyFlow.authentication(session).toBuilder().authorities(authorities -> {
            authorities.removeIf(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()));
            authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY)
                    .issuedAt(Instant.now().minus(age)).build());
        }).build();
        session.setAttribute(SPRING_SECURITY_CONTEXT_KEY, new SecurityContextImpl(aged));
    }

    @Test
    void asksForThePasskeyOnceAndThenIssuesTheUsualTokens() throws Exception {
        MockHttpSession browser = new MockHttpSession();
        MvcResult anonymous = authorize(browser, AuthCodeFlow.pkce());
        assertThat(anonymous.getResponse().getRedirectedUrl()).isEqualTo("/login");
        passkeys.login(USER, browser);
        expectStepUp(authorize(browser, AuthCodeFlow.pkce()));

        passkeys.confirm(browser, authenticator).andExpect(status().isOk())
                .andExpect(jsonPath("$.redirectUrl").value(containsString("/oauth2/authorize?")));

        JsonNode tokens = tokens(browser);
        Map<String, Object> claims = AuthCodeFlow.payload(tokens.get("access_token").asString());
        assertThat(claims).containsEntry("sub", USER).containsEntry("client_id", HUB).doesNotContainKey("role");
        assertThat(AuthCodeFlow.audiences(claims)).containsExactly(HUB_RESOURCE);
        tokens(browser);   // within 10 minutes without another question
        refresh(tokens).andExpect(status().isOk());
    }

    @Test
    void aConfirmationOlderThanTenMinutesIsAskedForAgain() throws Exception {
        confirmedBefore(session, Duration.ofSeconds(601));

        expectStepUp(authorize(session, AuthCodeFlow.pkce()));
    }

    @Test
    void anAuthorizationRequestByPostNeedsThePasskeyToo() throws Exception {
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        expectStepUp(mockMvc.perform(post("/oauth2/authorize").session(session).with(csrf())
                .param("response_type", "code").param("client_id", HUB).param("redirect_uri", HUB_CALLBACK)
                .param("scope", HUB_SCOPE).param("state", "s").param("code_challenge", pkce.challenge())
                .param("code_challenge_method", "S256")).andReturn());

        // A POST cannot run again, so nothing is waiting.
        assertThat(mockMvc.perform(get(STEP_UP).session(session)).andReturn().getResponse().getContentAsString())
                .contains("No sign-in is waiting");
    }

    @Test
    void aRepeatedClientIdNeverLeadsToACode() throws Exception {
        for (String[] ids : List.of(new String[] {"test-client", HUB}, new String[] {HUB, "test-client"})) {
            MockHttpServletResponse response = mockMvc.perform(post("/oauth2/authorize").session(session).with(csrf())
                    .param("client_id", ids).param("state", "s").param("scope", "mail:read")).andReturn().getResponse();
            assertThat(response.getStatus()).isEqualTo(400);
            assertThat(response.getRedirectedUrl()).isNull();
        }
    }

    @Test
    void aConsentPageFromBeforeTheSwitchOnNeedsThePasskey() throws Exception {
        hub.setRequirePasskey(false);
        MvcResult consent = authorize(session, AuthCodeFlow.pkce());
        hub.setRequirePasskey(true);

        expectStepUp(codes.approveConsent(consent, HUB, "mail:read", "calendar:read"));
    }

    @Test
    void readingTheConsentPageSlowlyDoesNotFail() throws Exception {
        passkeys.confirm(session, authenticator).andExpect(status().isOk());
        MvcResult consent = authorize(session, AuthCodeFlow.pkce());
        confirmedBefore(session, Duration.ofMinutes(25));

        assertThat(AuthCodeFlow.param(codes.approveConsent(consent, HUB, "mail:read", "calendar:read")
                .getResponse().getRedirectedUrl(), "code")).isNotBlank();
    }

    @Test
    void grantsFromBeforeTheSwitchOnAreRefusedAndWorkAgainAfterASwitchOff(CapturedOutput output) throws Exception {
        hub.setRequirePasskey(false);
        JsonNode tokens = tokens(session);
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        String code = code(session, pkce);
        hub.setRequirePasskey(true);

        expectInvalidGrant(exchange(code, pkce));
        expectInvalidGrant(refresh(tokens));
        assertThat(output).contains("authorization refused: passkey missing, client 'claude-mcp-hub'")
                .doesNotContain(USER);

        hub.setRequirePasskey(false);
        refresh(tokens).andExpect(status().isOk());
    }

    @Test
    void theStoredGrantKeepsTheConfirmationAndNoPasswordHash() throws Exception {
        passkeys.confirm(session, authenticator).andExpect(status().isOk());
        Instant confirmed = confirmation(PasskeyFlow.authentication(session));

        JsonNode tokens = tokens(session);
        for (int i = 0; i < 2; i++) {
            var stored = authorizations.findByToken(tokens.get("refresh_token").asString(), OAuth2TokenType.REFRESH_TOKEN);
            assertThat(confirmation(stored.getAttribute(Principal.class.getName())))
                    .isCloseTo(confirmed, within(1, ChronoUnit.MILLIS));
            assertThat(jdbc.queryForObject("SELECT attributes FROM oauth2_authorization WHERE id = ?", String.class,
                    stored.getId())).contains("FACTOR_PASSWORD", "FACTOR_WEBAUTHN").doesNotContain("$2a$", "$2b$", "$2y$");
            tokens = codes.json(refresh(tokens).andExpect(status().isOk()).andReturn());
        }
    }

    private static Instant confirmation(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .filter(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()))
                .map(a -> ((FactorGrantedAuthority) a).getIssuedAt()).findFirst().orElseThrow();
    }

    @Test
    void aGrantEndsAtItsMaximumAge(CapturedOutput output) throws Exception {
        JsonNode young = tokensConfirmedBefore(Duration.ofDays(89));
        JsonNode old = tokensConfirmedBefore(Duration.ofDays(91));

        young = codes.json(refresh(young).andExpect(status().isOk()).andReturn());   // no maximum age set
        old = codes.json(refresh(old).andExpect(status().isOk()).andReturn());

        hub.setPasskeyGrantMaxAge(Duration.ofDays(90));   // applies to existing grants
        refresh(young).andExpect(status().isOk());
        expectInvalidGrant(refresh(old));
        assertThat(output).contains("authorization refused: passkey expired, client 'claude-mcp-hub'");
    }

    /** With the requirement off, so that the authorization endpoint accepts the old confirmation. */
    private JsonNode tokensConfirmedBefore(Duration age) throws Exception {
        hub.setRequirePasskey(false);
        confirmedBefore(session, age);
        JsonNode tokens = tokens(session);
        hub.setRequirePasskey(true);
        return tokens;
    }

    @Test
    void aNewSignInDropsTheConfirmation() throws Exception {
        passkeys.confirm(session, authenticator).andExpect(status().isOk());
        assertThat(authorize(session, AuthCodeFlow.pkce()).getResponse().getStatus()).isEqualTo(200);

        passkeys.login(USER, session);

        assertThat(PasskeyFlow.authentication(session).getAuthorities())
                .noneMatch(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()));
        expectStepUp(authorize(session, AuthCodeFlow.pkce()));
    }

    @Test
    void aUserWhoIsNotOnTheAllowlistIsRefusedWithoutAPasskeyQuestion() throws Exception {
        hub.setAllowedUsers(List.of("someone-else"));

        String location = authorize(session, AuthCodeFlow.pkce()).getResponse().getRedirectedUrl();

        assertThat(location).startsWith(HUB_CALLBACK);
        assertThat(AuthCodeFlow.param(location, "error")).isEqualTo("access_denied");
    }

    @Test
    void anotherClientInTheSameSessionIsNotAsked() throws Exception {
        assertThat(AuthCodeFlow.param(mockMvc.perform(AuthCodeFlow.authorize(new AuthCodeFlow.Req("test-client",
                        "https://app.test.local/callback", "openid", null), AuthCodeFlow.pkce()).session(session))
                .andReturn().getResponse().getRedirectedUrl(), "code")).isNotBlank();
    }
}
