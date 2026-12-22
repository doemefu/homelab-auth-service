package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * #106 item 3: the real {@code src/main/resources/application.yaml} (the test classpath shadows it) seeds
 * device-service with the same redirect URIs that Flyway V12 leaves on an existing row. furchert-ch keeps its
 * localhost entries (accepted, INTERFACES.md §2).
 */
class ProductionYamlRedirectUrisTest {

    @Test
    void deviceServiceHasNoLocalhostUri() throws IOException {
        OidcClientProperties.ClientDefinition client = client("device-service");

        assertThat(client.getRedirectUris())
                .containsExactly("https://device.furchert.ch/login/oauth2/code/device-service");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("https://device.furchert.ch");
    }

    @Test
    void furchertChKeepsItsLocalhostUris() throws IOException {
        OidcClientProperties.ClientDefinition client = client("furchert-ch");

        assertThat(client.getRedirectUris()).containsExactly(
                "https://furchert.ch/api/auth/callback/furchert-ch",
                "http://localhost:3000/api/auth/callback/furchert-ch");
        assertThat(client.getPostLogoutRedirectUris())
                .containsExactly("https://furchert.ch", "http://localhost:3000");
    }

    private static OidcClientProperties.ClientDefinition client(String clientId) throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("fake-env", Map.of(
                "DEVICE_SERVICE_CLIENT_SECRET", "{noop}x", "LITELLM_CLIENT_SECRET", "{noop}x",
                "FURCHERT_CH_CLIENT_SECRET", "{noop}x")));
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);
        return Binder.get(environment).bind("app.oidc", OidcClientProperties.class).get().getClients().stream()
                .filter(c -> clientId.equals(c.getClientId())).findFirst().orElseThrow();
    }
}
