package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.entity.Role;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MvcResult;

import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_CALLBACK;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_RESOURCE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_SCOPE;
import static ch.furchert.homelab.auth.integration.AuthCodeFlow.HUB_SECRET;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * #108, docs/SPEC-passkey-second-factor.md §3.3 and §9.2: claude-mcp-hub requires a passkey while passkeys are off.
 * It is refused, and every inherited check of the other clients passes as without the flag.
 */
class PasskeyRequirementWithPasskeysOffTest extends ExistingClientsUnchangedGateTest {

    @Autowired
    OidcClientProperties properties;

    @BeforeEach
    void requireAPasskey() {
        properties.findClient(HUB).orElseThrow().setRequirePasskey(true);
    }

    @AfterEach
    void restoreTheClient() {
        properties.findClient(HUB).orElseThrow().setRequirePasskey(false);
    }

    private AuthCodeFlow flow() {
        AuthCodeFlow flow = new AuthCodeFlow(mockMvc, objectMapper, userRepository, passwordEncoder, jdbc, jwkSource);
        flow.createUser("hubowner", "password123", Role.USER);
        flow.createUser("clubowner", "password123", Role.USER);
        return flow;
    }

    @Test
    void theFlaggedClientIsRefusedAtBothPlaces() throws Exception {
        AuthCodeFlow flow = flow();
        AuthCodeFlow.Req request = new AuthCodeFlow.Req(HUB, HUB_CALLBACK, HUB_SCOPE, HUB_RESOURCE);
        properties.findClient(HUB).orElseThrow().setRequirePasskey(false);
        AuthCodeFlow.TokenPair tokens = flow.hubTokens("hubowner", "password123");
        properties.findClient(HUB).orElseThrow().setRequirePasskey(true);

        MvcResult result = flow.authorizeAs(request, "hubowner", "password123", AuthCodeFlow.pkce());
        assertThat(result.getResponse().getStatus()).isEqualTo(403);
        assertThat(result.getResponse().getRedirectedUrl()).isNull();
        flow.refreshPost(HUB, HUB_SECRET, tokens.refreshToken(), HUB_RESOURCE)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    @Test
    void theOtherConnectorClientIsUnaffected() throws Exception {
        AuthCodeFlow.TokenPair tokens = flow().clubTokens("clubowner", "password123");
        assertThat(tokens.accessToken()).isNotBlank();
    }

    /** The requirement is about users: a flagged client keeps its client_credentials tokens. */
    @Test
    void clientCredentialsNeedNoPasskey() throws Exception {
        properties.findClient("device-service").orElseThrow().setRequirePasskey(true);
        try {
            existingServiceTokenStillAcceptedOnAdminApi();
        } finally {
            properties.findClient("device-service").orElseThrow().setRequirePasskey(false);
        }
    }
}
