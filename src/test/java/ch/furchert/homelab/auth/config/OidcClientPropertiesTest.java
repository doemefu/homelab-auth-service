package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = OidcClientPropertiesTest.Config.class)
@TestPropertySource(properties = {
        "app.oidc.issuer=https://auth.furchert.ch",
        "app.oidc.clients[0].client-id=grafana",
        "app.oidc.clients[0].client-secret={bcrypt}$2a$10$hashedvalue",
        "app.oidc.clients[0].redirect-uris[0]=https://grafana.furchert.ch/login/generic_oauth",
        "app.oidc.clients[0].post-logout-redirect-uris[0]=https://grafana.furchert.ch",
        "app.oidc.clients[0].scopes[0]=openid",
        "app.oidc.clients[0].scopes[1]=profile",
        "app.oidc.clients[0].scopes[2]=email"
})
class OidcClientPropertiesTest {

    @EnableConfigurationProperties(OidcClientProperties.class)
    static class Config {
    }

    @Autowired
    OidcClientProperties props;

    @Test
    void loadsIssuer() {
        assertThat(props.getIssuer()).isEqualTo("https://auth.furchert.ch");
    }

    @Test
    void loadsClientId() {
        assertThat(props.getClients()).hasSize(1);
        assertThat(props.getClients().getFirst().getClientId()).isEqualTo("grafana");
    }

    @Test
    void loadsClientSecret() {
        assertThat(props.getClients().getFirst().getClientSecret()).startsWith("{bcrypt}");
    }

    @Test
    void loadsRedirectUris() {
        assertThat(props.getClients().getFirst().getRedirectUris())
                .containsExactly("https://grafana.furchert.ch/login/generic_oauth");
    }

    @Test
    void loadsPostLogoutRedirectUris() {
        assertThat(props.getClients().getFirst().getPostLogoutRedirectUris())
                .containsExactly("https://grafana.furchert.ch");
    }

    @Test
    void loadsScopes() {
        assertThat(props.getClients().getFirst().getScopes())
                .containsExactlyInAnyOrder("openid", "profile", "email");
    }

    /** #108, docs/SPEC-passkey-second-factor.md §9.2: the new pod does not become ready, so the old one stays. */
    @ParameterizedTest
    @ValueSource(strings = {"", "ture"})
    void aPasskeyRequirementThatIsNotABooleanStopsTheStartUp(String value) {
        new ApplicationContextRunner().withUserConfiguration(Config.class)
                .withPropertyValues("app.oidc.clients[0].client-id=flagged",
                        "app.oidc.clients[0].require-passkey=" + value)
                .run(context -> assertThat(context).hasFailed());
        new ApplicationContextRunner().withUserConfiguration(Config.class)
                .withPropertyValues("app.oidc.clients[0].client-id=flagged",
                        "app.oidc.clients[0].require-passkey=true")
                .run(context -> assertThat(context).hasNotFailed());
    }
}
