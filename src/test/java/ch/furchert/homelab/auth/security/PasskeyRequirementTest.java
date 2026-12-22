package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.OidcClientProperties;
import ch.furchert.homelab.auth.config.PasskeyProperties;
import ch.furchert.homelab.auth.service.PasskeyFeature;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Start-up lines and request matching (#108); the behaviour is covered by the integration tests. */
@ExtendWith(OutputCaptureExtension.class)
class PasskeyRequirementTest {

    private static PasskeyRequirement requirement(boolean required, boolean passkeysOn) {
        OidcClientProperties.ClientDefinition flagged = new OidcClientProperties.ClientDefinition();
        flagged.setClientId("flagged");
        flagged.setRequirePasskey(required);
        OidcClientProperties.ClientDefinition other = new OidcClientProperties.ClientDefinition();
        other.setClientId("other");
        OidcClientProperties clients = new OidcClientProperties();
        clients.setClients(List.of(flagged, other));
        PasskeyProperties passkey = new PasskeyProperties();
        passkey.setEnabled(passkeysOn);
        passkey.setRpId("auth.test.local");
        passkey.setAllowedOrigins(List.of("https://auth.test.local"));
        return new PasskeyRequirement(clients, new PasskeyFeature(passkey));
    }

    private static MockHttpServletRequest request(String path, String... clientIds) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        request.setParameter("client_id", clientIds);
        return request;
    }

    @Test
    void oneLineNamesTheClientsOrNone(CapturedOutput output) {
        requirement(false, false).logClients();
        assertThat(output).contains("Clients that require a passkey: none").doesNotContain("WARN");
        requirement(true, true).logClients();
        assertThat(output).contains("Clients that require a passkey: flagged").doesNotContain("Passkeys are off");
    }

    @Test
    void warnsWhenTheClientsCannotBeUsed(CapturedOutput output) {
        requirement(true, false).logClients();
        assertThat(output).containsOnlyOnce("Passkeys are off, so every user sign-in of these clients is refused: flagged");
    }

    @Test
    void appliesToTheAuthorizationEndpointOfAFlaggedClientOnly() {
        PasskeyRequirement on = requirement(true, true);
        assertThat(on.appliesTo(request("/oauth2/authorize", "flagged"))).isTrue();
        assertThat(on.appliesTo(request("/oauth2/authorize", "other", "flagged"))).isTrue();
        assertThat(on.appliesTo(request("/oauth2/authorize", "other"))).isFalse();
        assertThat(on.appliesTo(new MockHttpServletRequest("GET", "/oauth2/authorize"))).isFalse();
        assertThat(on.appliesTo(request("/oauth2/token", "flagged"))).isFalse();
        assertThat(requirement(false, true).appliesTo(request("/oauth2/authorize", "flagged"))).isFalse();
    }
}
