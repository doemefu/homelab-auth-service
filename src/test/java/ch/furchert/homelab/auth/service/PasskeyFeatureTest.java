package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.PasskeyProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
class PasskeyFeatureTest {

    private static boolean enabled(boolean flag, String rpId, String... origins) {
        PasskeyProperties properties = new PasskeyProperties();
        properties.setEnabled(flag);
        properties.setRpId(rpId);
        properties.setAllowedOrigins(List.of(origins));
        return new PasskeyFeature(properties).isEnabled();
    }

    @Test
    void offByDefaultWithoutAWarning(CapturedOutput output) {
        assertThat(new PasskeyFeature(new PasskeyProperties()).isEnabled()).isFalse();
        assertThat(enabled(false, "auth.test.local", "https://auth.test.local")).isFalse();
        assertThat(output).doesNotContain("Passkey feature");
    }

    @ParameterizedTest
    @CsvSource({
            "auth.test.local, https://auth.test.local",
            "auth.test.local, https://auth.test.local:8443",
            "test.local, https://auth.test.local",
            "localhost, http://localhost:8080"})
    void onWithAConsistentConfiguration(String rpId, String origin) {
        assertThat(enabled(true, rpId, origin)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://auth.test.local",               // not https
            "https://other.local",                  // other host
            "https://notauth.test.local",           // only a suffix of the name
            "https://auth.test.local/",             // not an origin
            "https://Auth.test.local",              // browsers report lower case
            "https://auth.test.local:443",          // browsers leave the default port out
            "auth.test.local",
            "https://auth test"})
    void offWithOneWarningWhenAnOriginDoesNotFit(String origin, CapturedOutput output) {
        assertThat(enabled(true, "auth.test.local", "https://auth.test.local", origin)).isFalse();
        assertThat(output).containsOnlyOnce("Passkey feature is off").contains("app.passkey.allowed-origins");
    }

    @Test
    void offWithoutRpIdOrOrigins(CapturedOutput output) {
        assertThat(enabled(true, "", "https://auth.test.local")).isFalse();
        assertThat(output).contains("app.passkey.rp-id is not set");
        assertThat(enabled(true, "auth.test.local")).isFalse();
        assertThat(output).contains("app.passkey.allowed-origins is empty");
    }
}
