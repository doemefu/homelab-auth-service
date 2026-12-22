package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.PasskeyProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Decides once at startup whether the passkey feature is active (#108, docs/SPEC-passkey-second-factor.md §9.2).
 * <p>
 * An inconsistent relying-party id or origin switches the feature off with one WARN instead of stopping the pod:
 * auth-service is the sole IdP, so a passkey setting must never take every login down.
 */
@Component
@Slf4j
public class PasskeyFeature {

    private static final String LOCALHOST = "localhost";

    private final boolean enabled;

    public PasskeyFeature(PasskeyProperties properties) {
        List<String> problems = properties.isEnabled() ? problems(properties) : List.of();
        this.enabled = properties.isEnabled() && problems.isEmpty();
        if (!problems.isEmpty()) {
            log.warn("Passkey feature is off despite app.passkey.enabled=true: {}", String.join(", ", problems));
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** The same decision without the log line, for conditions that run before any bean exists. */
    public static boolean isUsable(PasskeyProperties properties) {
        return properties.isEnabled() && problems(properties).isEmpty();
    }

    private static List<String> problems(PasskeyProperties properties) {
        List<String> problems = new ArrayList<>();
        String rpId = properties.getRpId();
        if (rpId == null || rpId.isBlank()) {
            problems.add("app.passkey.rp-id is not set");
        } else if (properties.getAllowedOrigins().isEmpty()) {
            problems.add("app.passkey.allowed-origins is empty");
        } else if (!properties.getAllowedOrigins().stream().allMatch(origin -> matches(origin, rpId))) {
            problems.add("app.passkey.allowed-origins has an entry that is not an https origin of app.passkey.rp-id");
        }
        return problems;
    }

    /** Exactly the form a browser reports: lower-case scheme://host[:port], no default port, nothing after it. */
    private static boolean matches(String origin, String rpId) {
        URI uri;
        try {
            uri = URI.create(origin);
        } catch (IllegalArgumentException e) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) {
            return false;
        }
        String port = uri.getPort() == -1 ? "" : ":" + uri.getPort();
        boolean secure = "https".equals(uri.getScheme()) || ("http".equals(uri.getScheme()) && LOCALHOST.equals(host));
        boolean defaultPort = uri.getPort() == ("https".equals(uri.getScheme()) ? 443 : 80);
        return secure
                && !defaultPort
                && origin.equals(uri.getScheme() + "://" + host + port)
                && origin.equals(origin.toLowerCase(Locale.ROOT))
                && (host.equals(rpId) || host.endsWith("." + rpId));
    }
}
