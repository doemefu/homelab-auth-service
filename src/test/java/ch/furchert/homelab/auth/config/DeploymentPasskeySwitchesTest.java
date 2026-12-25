package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * #108, docs/SPEC-passkey-second-factor.md §9.1: a missing or misspelled entry would silently fall back to the default
 * "off", so {@code k8s/deployment.yaml} must hold both switches, and {@code application.yaml} must read these names.
 */
class DeploymentPasskeySwitchesTest {

    @Test
    @SuppressWarnings("unchecked")
    void theDeploymentSetsBothSwitchesByTheirExactNames() throws IOException {
        Map<String, Object> deployment;
        try (InputStream in = Files.newInputStream(Path.of("k8s/deployment.yaml"))) {
            deployment = new Yaml().load(in);
        }
        Map<String, Object> spec = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>)
                deployment.get("spec")).get("template")).get("spec");
        Map<String, Object> values = new HashMap<>();
        ((List<Map<String, Object>>) ((List<Map<String, Object>>) spec.get("containers")).getFirst().get("env"))
                .forEach(entry -> values.put((String) entry.get("name"), entry.get("value")));

        // Strings: Kubernetes refuses an unquoted true.
        assertThat(values).containsEntry("PASSKEY_ENABLED", "true")
                .containsEntry("CLAUDE_MCP_HUB_REQUIRE_PASSKEY", "false");
        assertThat(Files.readString(Path.of("src/main/resources/application.yaml")))
                .contains("${PASSKEY_ENABLED:", "${CLAUDE_MCP_HUB_REQUIRE_PASSKEY:");
    }
}
