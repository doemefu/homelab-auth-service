package ch.furchert.homelab.auth.config;

import ch.furchert.homelab.auth.service.PasskeyFeature;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * #108: the real {@code src/main/resources/application.yaml} (the test classpath shadows it) keeps passkeys off,
 * and its relying-party id and origin are valid for the issuer, so the later switch-on is a flag only.
 */
class ProductionYamlPasskeyTest {

    private final StandardEnvironment env = new StandardEnvironment();

    @BeforeEach
    void load() throws IOException {
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(env.getPropertySources()::addLast);
    }

    private PasskeyProperties passkey() {
        return Binder.get(env).bind("app.passkey", PasskeyProperties.class).get();
    }

    @Test
    void passkeysAreOffByDefault() {
        assertThat(passkey().isEnabled()).isFalse();
    }

    @Test
    void relyingPartyMatchesTheIssuerAndIsValidOnceSwitchedOn() {
        String issuer = env.getProperty("app.oidc.issuer");
        PasskeyProperties passkey = passkey();
        assertThat(passkey.getRpId()).isEqualTo(URI.create(issuer).getHost());
        assertThat(passkey.getAllowedOrigins()).containsExactly(issuer);

        passkey.setEnabled(true);
        assertThat(new PasskeyFeature(passkey).isEnabled()).isTrue();
    }
}
