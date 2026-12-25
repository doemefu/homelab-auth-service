package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.ResetPasswordRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.service.UserService;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.assertj.core.data.TemporalUnitOffset;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.security.Principal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static ch.furchert.homelab.auth.integration.AuthCodeFlow.CLUB;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.CLUB_RESOURCE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.CLUB_SCOPE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.CLUB_SECRET;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_CALLBACK;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A sign-in stands for the account only until its password, username, role or status changes: afterwards the login
 * session, stored authorizations, {@code /userinfo} and the admin API need a new one. Real database, real
 * authorization-code flows with furchert-ch and with an audience-bound client.
 */
class SignInValidityIntegrationTest extends AbstractIntegrationTest {

    private static final String PASSWORD = "password123";
    private static final String NEW_PASSWORD = "a-new-password-of-length";
    private static final String FC = "furchert-ch";
    private static final String FC_SECRET = "furchert-ch-secret";
    private static final AuthCodeFlow.Req FC_REQUEST = new AuthCodeFlow.Req(FC,
            "https://furchert.test.local/api/auth/callback/furchert-ch", "openid profile email", null);
    private static final AuthCodeFlow.Req CLUB_REQUEST =
            new AuthCodeFlow.Req(CLUB, HUB_CALLBACK, CLUB_SCOPE, CLUB_RESOURCE);

    /** The stored authorization holds the time as a decimal number that is read back as a double. */
    private static final TemporalUnitOffset STORAGE_PRECISION = within(1, ChronoUnit.MICROS);

    enum Change { RESET, DEACTIVATE, DEACTIVATE_AND_REACTIVATE, DELETE, RENAME, DELETE_AND_REUSE, RENAME_AND_REUSE, ROLE }

    @Autowired
    MockMvc mockMvc;
    @Autowired
    ObjectMapper objectMapper;
    @Autowired
    UserRepository userRepository;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    JWKSource<SecurityContext> jwkSource;
    @Autowired
    UserService userService;
    @Autowired
    OAuth2AuthorizationService authorizationService;
    @Autowired
    OidcClientProperties props;

    private AuthCodeFlow flow;
    private String username;
    private long id;
    private List<String> clubUsers;

    @BeforeEach
    void anAdminOnTheClubAllowlist() {
        flow = new AuthCodeFlow(mockMvc, objectMapper, userRepository, passwordEncoder, jdbc, jwkSource);
        username = "si-" + UUID.randomUUID();
        flow.createUser(username, PASSWORD, Role.ADMIN);
        id = userRepository.findByUsername(username).orElseThrow().getId();
        clubUsers = club().getAllowedUsers();
        club().setAllowedUsers(List.of(username));
    }

    @AfterEach
    void restoreAllowlist() {
        club().setAllowedUsers(clubUsers);
    }

    private OidcClientProperties.ClientDefinition club() {
        return props.findClient(CLUB).orElseThrow();
    }

    private void apply(Change change) {
        switch (change) {
            case RESET -> userService.resetPassword(id, new ResetPasswordRequest(null, NEW_PASSWORD), "admin", true);
            case DEACTIVATE -> userService.updateUser(id, new UpdateUserRequest(null, null, null, "INACTIVE"));
            case DEACTIVATE_AND_REACTIVATE -> {
                apply(Change.DEACTIVATE);
                userService.updateUser(id, new UpdateUserRequest(null, null, null, "ACTIVE"));
            }
            case DELETE -> userService.deleteUser(id);
            case RENAME -> userService.updateUser(id, new UpdateUserRequest("x" + username, null, null, null));
            case DELETE_AND_REUSE, RENAME_AND_REUSE -> {
                apply(change == Change.DELETE_AND_REUSE ? Change.DELETE : Change.RENAME);
                // The new holder's value has whole seconds; the sign-in above must be from an earlier one.
                sleepToTheNextSecond();
                userService.createUser(new CreateUserRequest(username, "new" + username + "@test.local", NEW_PASSWORD,
                        Role.ADMIN));
            }
            case ROLE -> userService.updateUser(id, new UpdateUserRequest(null, null, Role.USER, null));
        }
    }

    private static void sleepToTheNextSecond() {
        try {
            Thread.sleep(1000 - System.currentTimeMillis() % 1000);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private JsonNode fcTokens() throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        MvcResult authorized = flow.authorizeAs(FC_REQUEST, username, PASSWORD, p);
        return exchange(authorized, p).body();
    }

    private record Exchanged(MvcResult authorized, JsonNode body) {
    }

    private Exchanged exchange(MvcResult authorized, AuthCodeFlow.Pkce p) throws Exception {
        String code = AuthCodeFlow.param(authorized.getResponse().getRedirectedUrl(), "code");
        return new Exchanged(authorized, flow.json(flow.exchangeBasic(FC, FC_SECRET, code, FC_REQUEST.redirectUri(), p,
                null).andExpect(status().isOk()).andReturn()));
    }

    private ResultActions api(String token) throws Exception {
        return mockMvc.perform(get("/api/v1/users").header("Authorization", "Bearer " + token));
    }

    private ResultActions userInfo(String token) throws Exception {
        return mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + token));
    }

    private static void assertLedToLogin(MvcResult result, MockHttpSession session) {
        assertThat(result.getResponse().getRedirectedUrl()).endsWith("/login");
        assertThat(session.isInvalid()).isTrue();
    }

    @ParameterizedTest
    @EnumSource(Change.class)
    void anExistingLoginSessionLeadsToTheLoginPage(Change change) throws Exception {
        MvcResult first = flow.authorizeAs(FC_REQUEST, username, PASSWORD, AuthCodeFlow.pkce());
        MockHttpSession fcSession = (MockHttpSession) first.getRequest().getSession();
        MvcResult consentPage = flow.authorizeAs(CLUB_REQUEST, username, PASSWORD, AuthCodeFlow.pkce());
        MockHttpSession clubSession = (MockHttpSession) consentPage.getRequest().getSession();
        assertThat(AuthCodeFlow.param(first.getResponse().getRedirectedUrl(), "code")).isNotNull();
        assertThat(consentPage.getResponse().getStatus()).isEqualTo(200);

        apply(change);

        assertLedToLogin(mockMvc.perform(AuthCodeFlow.authorize(FC_REQUEST, AuthCodeFlow.pkce()).session(fcSession))
                .andReturn(), fcSession);
        // The page that is still open in the browser.
        String state = AuthCodeFlow.hiddenInput(consentPage.getResponse().getContentAsString(), "state");
        assertLedToLogin(mockMvc.perform(post("/oauth2/authorize").param("client_id", CLUB).param("state", state)
                .param("scope", "club:read").session(clubSession).accept(MediaType.TEXT_HTML)).andReturn(), clubSession);
    }

    @Test
    void theLoginAfterwardsContinuesTheSavedRequest() throws Exception {
        MockHttpSession old = (MockHttpSession) flow.authorizeAs(FC_REQUEST, username, PASSWORD, AuthCodeFlow.pkce())
                .getRequest().getSession();
        apply(Change.RESET);
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        MockHttpSession fresh = (MockHttpSession) mockMvc.perform(AuthCodeFlow.authorize(FC_REQUEST, p).session(old)
                .accept(MediaType.TEXT_HTML)).andReturn().getRequest().getSession();

        MvcResult login = mockMvc.perform(post("/login").param("username", username).param("password", NEW_PASSWORD)
                .session(fresh).with(csrf())).andReturn();

        assertThat(login.getResponse().getRedirectedUrl()).contains("/oauth2/authorize");
        exchange(mockMvc.perform(AuthCodeFlow.authorize(FC_REQUEST, p)
                .session((MockHttpSession) login.getRequest().getSession())).andReturn(), p);
    }

    /** The framework inserts a missing row on save, as a refresh does that overlaps the revocation. */
    @ParameterizedTest
    @EnumSource(Change.class)
    void anAuthorizationWrittenBackAfterTheChangeIsRefused(Change change) throws Exception {
        JsonNode fc = fcTokens();
        AuthCodeFlow.TokenPair clubTokens = flow.clubTokens(username, PASSWORD);
        OAuth2Authorization fcGrant = authorizationService.findByToken(fc.get("refresh_token").asString(),
                OAuth2TokenType.REFRESH_TOKEN);
        OAuth2Authorization clubGrant = authorizationService.findByToken(clubTokens.refreshToken(),
                OAuth2TokenType.REFRESH_TOKEN);
        userInfo(fc.get("access_token").asString()).andExpect(status().isOk()).andExpect(jsonPath("$.role").value("ADMIN"));

        apply(change);
        assertThat(authorizationService.findById(fcGrant.getId())).isNull();
        authorizationService.save(fcGrant);
        authorizationService.save(clubGrant);
        assertThat(authorizationService.findById(fcGrant.getId())).isNotNull();

        flow.refreshBasic(FC, FC_SECRET, fc.get("refresh_token").asString(), null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        flow.refreshPost(CLUB, CLUB_SECRET, clubTokens.refreshToken(), CLUB_RESOURCE)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        userInfo(fc.get("access_token").asString())
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("invalid_token"));
    }

    @ParameterizedTest
    @EnumSource(Change.class)
    void theAdminApiRefusesATokenFromBeforeTheChange(Change change) throws Exception {
        String token = fcTokens().get("access_token").asString();
        api(token).andExpect(status().isOk());

        apply(change);

        api(token).andExpect(status().isUnauthorized());
        mockMvc.perform(put("/api/v1/users/" + id).header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"ADMIN\",\"status\":\"ACTIVE\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void aJustCreatedUserCanUseTheApiAtOnce() throws Exception {
        username = "si-" + UUID.randomUUID();
        userService.createUser(new CreateUserRequest(username, username + "@test.local", NEW_PASSWORD, Role.ADMIN));
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();

        api(exchange(flow.authorizeAs(FC_REQUEST, username, NEW_PASSWORD, p), p).body().get("access_token").asString())
                .andExpect(status().isOk());
    }

    @Test
    void anEmailChangeKeepsTheSignIn() throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        Exchanged first = exchange(flow.authorizeAs(FC_REQUEST, username, PASSWORD, p), p);

        userService.updateUser(id, new UpdateUserRequest(username, "mail" + username + "@test.local", Role.ADMIN, "ACTIVE"));

        api(first.body().get("access_token").asString()).andExpect(status().isOk());
        flow.refreshBasic(FC, FC_SECRET, first.body().get("refresh_token").asString(), null).andExpect(status().isOk());
        MvcResult again = mockMvc.perform(AuthCodeFlow.authorize(FC_REQUEST, AuthCodeFlow.pkce())
                .session((MockHttpSession) first.authorized().getRequest().getSession())).andReturn();
        assertThat(AuthCodeFlow.param(again.getResponse().getRedirectedUrl(), "code")).isNotNull();
    }

    /** A code issued before the row changed: the token customizer decides alone, without a revocation or a session. */
    @ParameterizedTest
    @CsvSource({"status = 'INACTIVE'", "sign_in_valid_from = now()"})
    void aCodeFromBeforeTheChangeIsRefused(String change) throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        String fcCode = AuthCodeFlow.param(flow.authorizeAs(FC_REQUEST, username, PASSWORD, p).getResponse()
                .getRedirectedUrl(), "code");
        String clubCode = flow.clubCode(CLUB_REQUEST, username, PASSWORD, p);
        jdbc.update("UPDATE users SET " + change + " WHERE id = ?", id);

        flow.exchangeBasic(FC, FC_SECRET, fcCode, FC_REQUEST.redirectUri(), p, null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        flow.exchangePost(CLUB, CLUB_SECRET, clubCode, HUB_CALLBACK, p, CLUB_RESOURCE)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    @Test
    void aRoleThatDiffersFromTheSignInIsUserInTokensAndUserInfo() throws Exception {
        jdbc.update("UPDATE users SET role = 'USER' WHERE id = ?", id);
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        MvcResult authorized = flow.authorizeAs(FC_REQUEST, username, PASSWORD, p);
        jdbc.update("UPDATE users SET role = 'ADMIN' WHERE id = ?", id);

        String token = exchange(authorized, p).body().get("access_token").asString();

        assertThat(AuthCodeFlow.payload(token)).containsEntry("role", "USER");
        userInfo(token).andExpect(status().isOk()).andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void theAllowlistIsCheckedAgainWhenTheCodeIsExchangedButNotOnRefresh() throws Exception {
        AuthCodeFlow.TokenPair tokens = flow.clubTokens(username, PASSWORD);
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        String code = flow.clubCode(CLUB_REQUEST, username, PASSWORD, p);
        club().setAllowedUsers(List.of("clubowner"));

        flow.exchangePost(CLUB, CLUB_SECRET, code, HUB_CALLBACK, p, CLUB_RESOURCE)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        flow.refreshPost(CLUB, CLUB_SECRET, tokens.refreshToken(), CLUB_RESOURCE).andExpect(status().isOk());
    }

    @Test
    void theTimeOfThePasswordIsKeptByStorageAndRefresh() throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        Exchanged first = exchange(flow.authorizeAs(FC_REQUEST, username, PASSWORD, p), p);
        Authentication session = PasskeyFlow.authentication(
                (MockHttpSession) first.authorized().getRequest().getSession());
        assertThat(session.getPrincipal().getClass()).isEqualTo(User.class);
        String refreshToken = first.body().get("refresh_token").asString();
        assertThat(passwordAt(storedPrincipal(refreshToken))).isCloseTo(passwordAt(session), STORAGE_PRECISION);

        // The clock of the production system has nanoseconds, this one perhaps not.
        Instant signedIn = Instant.parse("2026-12-25T14:20:28.273329177Z");
        storePrincipal(refreshToken, session.toBuilder().authorities(authorities -> {
            authorities.removeIf(FactorGrantedAuthority.class::isInstance);
            authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    .issuedAt(signedIn).build());
        }).build());
        Instant stored = passwordAt(storedPrincipal(refreshToken));
        assertThat(stored).isCloseTo(signedIn, STORAGE_PRECISION);

        // Every refresh reads and writes it again; the difference does not grow.
        for (int i = 0; i < 3; i++) {
            flow.refreshBasic(FC, FC_SECRET, refreshToken, null).andExpect(status().isOk());
            assertThat(passwordAt(storedPrincipal(refreshToken))).isEqualTo(stored);
        }
    }

    /** Stored by a version that did not record the password factor yet. */
    @Test
    void anAuthorizationWithoutThePasswordFactorRefreshesUntilTheFirstChange() throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        String refreshToken = exchange(flow.authorizeAs(FC_REQUEST, username, PASSWORD, p), p).body()
                .get("refresh_token").asString();
        storePrincipal(refreshToken, storedPrincipal(refreshToken).toBuilder()
                .authorities(authorities -> authorities.removeIf(FactorGrantedAuthority.class::isInstance)).build());
        assertThat(storedPrincipal(refreshToken).getAuthorities()).noneMatch(FactorGrantedAuthority.class::isInstance);

        flow.refreshBasic(FC, FC_SECRET, refreshToken, null).andExpect(status().isOk());

        OAuth2Authorization grant = authorizationService.findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN);
        apply(Change.RESET);
        authorizationService.save(grant);
        flow.refreshBasic(FC, FC_SECRET, refreshToken, null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    @Test
    void anExistingLoginSessionLeadsToTheLoginPageOnTheApiDocumentationToo() throws Exception {
        MockHttpSession session = (MockHttpSession) flow.authorizeAs(FC_REQUEST, username, PASSWORD, AuthCodeFlow.pkce())
                .getRequest().getSession();
        mockMvc.perform(get("/api-docs").session(session)).andExpect(status().isOk());

        apply(Change.ROLE);

        assertLedToLogin(mockMvc.perform(get("/api-docs").session(session).accept(MediaType.TEXT_HTML)).andReturn(), session);
    }

    @ParameterizedTest
    @EnumSource(value = Change.class, names = {"DELETE_AND_REUSE", "RENAME_AND_REUSE"})
    void aNewHolderOfTheNameStartsWithoutStoredAuthorizationsAndConsents(Change change) throws Exception {
        apply(change == Change.DELETE_AND_REUSE ? Change.DELETE : Change.RENAME);
        String other = "si-" + UUID.randomUUID();
        flow.createUser(other, PASSWORD, Role.USER);
        for (String table : List.of("oauth2_authorization", "oauth2_authorization_consent")) {
            assertThat(rows(table)).isZero();
        }
        // Left behind under the free name.
        jdbc.update("INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type) "
                + "SELECT ?, id, ?, 'authorization_code' FROM oauth2_registered_client WHERE client_id = ?",
                UUID.randomUUID().toString(), username, FC);
        jdbc.update("INSERT INTO oauth2_authorization_consent (registered_client_id, principal_name, authorities) "
                + "SELECT id, ?, 'SCOPE_openid' FROM oauth2_registered_client WHERE client_id = ?", username, FC);

        if (change == Change.DELETE_AND_REUSE) {
            userService.createUser(new CreateUserRequest(username, "new" + username + "@test.local", NEW_PASSWORD, null));
        } else {
            userService.updateUser(userRepository.findByUsername(other).orElseThrow().getId(),
                    new UpdateUserRequest(username, null, null, null));
        }

        for (String table : List.of("oauth2_authorization", "oauth2_authorization_consent")) {
            assertThat(rows(table)).as(table).isZero();
        }
    }

    private Integer rows(String table) {
        return jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE principal_name = ?", Integer.class, username);
    }

    private void storePrincipal(String refreshToken, Authentication principal) {
        authorizationService.save(OAuth2Authorization.from(authorizationService.findByToken(refreshToken,
                OAuth2TokenType.REFRESH_TOKEN)).attribute(Principal.class.getName(), principal).build());
    }

    private Authentication storedPrincipal(String refreshToken) {
        return authorizationService.findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN)
                .getAttribute(Principal.class.getName());
    }

    private static Instant passwordAt(Authentication signIn) {
        return signIn.getAuthorities().stream().filter(FactorGrantedAuthority.class::isInstance)
                .map(a -> ((FactorGrantedAuthority) a).getIssuedAt()).findFirst().orElseThrow();
    }
}
