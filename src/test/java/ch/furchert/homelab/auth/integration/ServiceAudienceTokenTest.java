package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Service audiences on access tokens (docs/054, #101): the client id stays, the audiences of the services the
 * token is for are added; ID tokens and clients without a mapped service do not change. Real filter chain and
 * JDBC authorization store. Other client types: claude-mcp-hub and claude-club-mcp in {@code McpHubTokenGateTest}
 * and {@code McpClubTokenGateTest}, data-service in {@code LoginEventOutboxIntegrationTest}, IoT device clients
 * in {@code DeviceClientLifecycleTest}.
 */
class ServiceAudienceTokenTest extends AbstractIntegrationTest {

    private static final String FC = "furchert-ch";
    private static final String FC_SECRET = "furchert-ch-secret";
    private static final String FC_CALLBACK = "https://furchert.test.local/api/auth/callback/furchert-ch";
    private static final String USER = "svcaud-user";
    private static final String PASSWORD = "password123";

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
    OAuth2AuthorizationService authorizations;
    @Autowired
    OidcClientProperties properties;

    private AuthCodeFlow flow;

    @BeforeEach
    void setUp() {
        flow = new AuthCodeFlow(mockMvc, objectMapper, userRepository, passwordEncoder, jdbc, jwkSource);
        flow.createUser(USER, PASSWORD, Role.USER);
    }

    @Test
    void furchertChUserTokenKeepsItsServicesAcrossRefreshes() throws Exception {
        JsonNode tokens = signIn(FC, FC_SECRET, FC_CALLBACK);
        assertFurchertChTokens(tokens);

        // The claims are read back from the store on every refresh; an immutable list fails there.
        JsonNode refreshed = refresh(FC, FC_SECRET, tokens);
        assertFurchertChTokens(refreshed);
        assertFurchertChTokens(refresh(FC, FC_SECRET, refreshed.has("refresh_token") ? refreshed : tokens));
    }

    @Test
    void storedAuthorizationSurvivesTheJsonRoundTrip() throws Exception {
        String access = signIn(FC, FC_SECRET, FC_CALLBACK).get("access_token").asString();
        List<String> expected = List.of(FC, AUTH_API, DEVICE_API);

        OAuth2Authorization stored = authorizations.findByToken(access, OAuth2TokenType.ACCESS_TOKEN);
        assertThat(stored.getAccessToken().getClaims()).containsEntry("aud", expected);
        // The expression of the runbook query in DEPLOYMENT.md "Service audiences".
        assertThat(jdbc.queryForObject("SELECT substring(access_token_metadata from '\"aud\":\\[[^]]*\\]') "
                + "FROM oauth2_authorization WHERE id = ?", String.class, stored.getId())).contains(expected);
        authorizations.save(stored);   // written from the deserialized form, read once more
        assertThat(authorizations.findById(stored.getId()).getAccessToken().getClaims()).containsEntry("aud", expected);
    }

    @Test
    void sessionsFromBeforeTheChangeAndAfterARollbackKeepRefreshing() throws Exception {
        OidcClientProperties.ClientDefinition fc = properties.findClient(FC).orElseThrow();
        List<String> configured = fc.getUserTokenAudiences();
        try {
            fc.setUserTokenAudiences(List.of());               // the shape before #101
            JsonNode old = signIn(FC, FC_SECRET, FC_CALLBACK);
            assertThat(audiences(old, "access_token")).containsExactly(FC);

            fc.setUserTokenAudiences(configured);              // rollout: the next refresh has the new shape
            assertFurchertChTokens(refresh(FC, FC_SECRET, old));

            fc.setUserTokenAudiences(List.of());               // rollback: the row stored with several values is readable
            assertThat(audiences(refresh(FC, FC_SECRET, old), "access_token")).containsExactly(FC);
        } finally {
            fc.setUserTokenAudiences(configured);
        }
    }

    @ParameterizedTest
    @CsvSource({
            "litellm, test-secret-litellm, https://ai.test.local/callback",
            "device-service, device-service-secret, https://device.test.local/callback"
    })
    void signInOnlyClientsKeepTheClientIdAsTheOnlyAudience(String client, String secret, String callback) throws Exception {
        JsonNode tokens = signIn(client, secret, callback);
        JsonNode refreshed = refresh(client, secret, tokens);
        for (JsonNode body : List.of(tokens, refreshed)) {
            assertThat(audiences(body, "access_token")).containsExactly(client);
            assertThat(audiences(body, "id_token")).containsExactly(client);
        }
        // Refreshing replaces the stored access token, so only the last one is checked here.
        getWith("/userinfo", refreshed, 200);
    }

    @ParameterizedTest
    @CsvSource({
            "device-service, device-service-secret, clients:admin, " + AUTH_API,
            "furchert-ch, furchert-ch-secret, netmon:read, " + DATA_API,
            "furchert-ch, furchert-ch-secret, analytics:write, " + DATA_API,
            "furchert-ch, furchert-ch-secret, analytics:read, " + DATA_API,
            "furchert-ch, furchert-ch-secret, netmon:read analytics:read, " + DATA_API   // one service, listed once
    })
    void serviceTokensNameTheServiceOfTheGrantedScope(String client, String secret, String scope, String audience)
            throws Exception {
        Map<String, Object> claims = AuthCodeFlow.payload(serviceToken(client, secret, scope));
        assertThat(AuthCodeFlow.audiences(claims)).containsExactly(client, audience);
        assertThat(claims).containsEntry("sub", client).doesNotContainKeys("role", "device_id", "client_id", "azp");
    }

    @Test
    void serviceTokenWithoutAScopeNamesNoService() throws Exception {
        assertThat(AuthCodeFlow.audiences(AuthCodeFlow.payload(serviceToken(FC, FC_SECRET, null)))).containsExactly(FC);
    }

    private void assertFurchertChTokens(JsonNode body) throws Exception {
        assertThat(audiences(body, "access_token")).containsExactly(FC, AUTH_API, DEVICE_API);
        assertThat(AuthCodeFlow.payload(body.get("access_token").asString())).containsEntry("role", "USER");
        assertThat(audiences(body, "id_token")).containsExactly(FC);   // access tokens only
        long id = userRepository.findByUsername(USER).orElseThrow().getId();
        getWith("/api/v1/users/" + id, body, 200);
        getWith("/userinfo", body, 200);
    }

    private void getWith(String path, JsonNode body, int expected) throws Exception {
        mockMvc.perform(get(path).header("Authorization", "Bearer " + body.get("access_token").asString()))
                .andExpect(status().is(expected));
    }

    private JsonNode signIn(String client, String secret, String callback) throws Exception {
        AuthCodeFlow.Pkce p = AuthCodeFlow.pkce();
        String code = AuthCodeFlow.param(flow.authorizeAs(
                new AuthCodeFlow.Req(client, callback, "openid profile email", null), USER, PASSWORD, p)
                .getResponse().getRedirectedUrl(), "code");
        return flow.json(flow.exchangeBasic(client, secret, code, callback, p, null)
                .andExpect(status().isOk()).andReturn());
    }

    private JsonNode refresh(String client, String secret, JsonNode tokens) throws Exception {
        return flow.json(flow.refreshBasic(client, secret, tokens.get("refresh_token").asString(), null)
                .andExpect(status().isOk()).andReturn());
    }

    private String serviceToken(String client, String secret, String scope) throws Exception {
        MockHttpServletRequestBuilder request = post("/oauth2/token").param("grant_type", "client_credentials")
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        (client + ":" + secret).getBytes(StandardCharsets.UTF_8)));
        if (scope != null) {
            request.param("scope", scope);
        }
        return flow.json(mockMvc.perform(request).andExpect(status().isOk()).andReturn()).get("access_token").asString();
    }

    private static List<String> audiences(JsonNode body, String token) {
        return AuthCodeFlow.audiences(AuthCodeFlow.payload(body.get(token).asString()));
    }
}
