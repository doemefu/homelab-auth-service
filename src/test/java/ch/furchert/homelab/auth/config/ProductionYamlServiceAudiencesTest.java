package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.security.ApiAudienceValidator;
import ch.furchert.homelab.auth.security.ServiceScopes;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks the service audiences (docs/054, #101) in the real {@code src/main/resources/application.yaml} (the test
 * classpath shadows it). A mistake fails here, in CI, and not at start-up: a mapping problem must never stop the IdP.
 */
class ProductionYamlServiceAudiencesTest {

    private static final String AUTH_API = "https://auth.furchert.ch/api/v1";
    private static final String DEVICE_API = "https://device.furchert.ch";
    private static final String DATA_API = "https://data.furchert.ch";

    @Test
    void scopesAreMappedWithTheirColon() throws IOException {
        assertThat(production().getScopeAudiences()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "clients:admin", AUTH_API, "login-events:read", AUTH_API,
                "netmon:read", DATA_API, "analytics:write", DATA_API, "analytics:read", DATA_API));
    }

    @Test
    void theAdminApiRequiresTheIssuedAudience() {
        assertThat(ApiAudienceValidator.AUDIENCE).isEqualTo(AUTH_API);
    }

    @Test
    void everyServiceScopeOfAConfiguredClientIsMapped() throws IOException {
        OidcClientProperties oidc = production();
        Set<String> serviceScopes = oidc.getClients().stream().flatMap(c -> c.getScopes().stream())
                .filter(ServiceScopes::isServiceScope).collect(Collectors.toSet());
        assertThat(oidc.getScopeAudiences().keySet()).isEqualTo(serviceScopes);
    }

    @Test
    void onlyFurchertChUserTokensNameServices() throws IOException {
        for (OidcClientProperties.ClientDefinition c : production().getClients()) {
            assertThat(c.getUserTokenAudiences()).as(c.getClientId()).isEqualTo(
                    "furchert-ch".equals(c.getClientId()) ? List.of(AUTH_API, DEVICE_API) : List.of());
        }
    }

    @Test
    void noServiceAudienceEqualsAClientIdTheIssuerOrAnAudienceBoundClientsAudience() throws IOException {
        OidcClientProperties oidc = production();
        Set<String> audiences = Stream.concat(oidc.getScopeAudiences().values().stream(),
                        oidc.getClients().stream().flatMap(c -> c.getUserTokenAudiences().stream()))
                .collect(Collectors.toSet());
        assertThat(audiences).doesNotContain(oidc.getIssuer())
                .doesNotContainAnyElementsOf(oidc.getClients().stream()
                        .map(OidcClientProperties.ClientDefinition::getClientId).toList())
                .doesNotContain("https://mcp.furchert.ch/mcp", "https://club-mcp.furchert.ch/mcp");
    }

    private static OidcClientProperties production() throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);
        return Binder.get(environment).bind("app.oidc", OidcClientProperties.class).get();
    }
}
