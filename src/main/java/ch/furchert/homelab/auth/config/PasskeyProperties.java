package ch.furchert.homelab.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Passkey settings (#108, docs/SPEC-passkey-second-factor.md §6 and §9). Whether the feature is active is decided by
 * {@link ch.furchert.homelab.auth.service.PasskeyFeature}, not by {@code enabled} alone.
 */
@ConfigurationProperties(prefix = "app.passkey")
@Getter
@Setter
public class PasskeyProperties {

    /** Env {@code PASSKEY_ENABLED}. */
    private boolean enabled;

    /** WebAuthn relying-party id. Changing it invalidates every registered passkey. */
    private String rpId = "";

    /** Exact origins of the pages that run a passkey ceremony. */
    private List<String> allowedOrigins = new ArrayList<>();
}
