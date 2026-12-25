package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * Keys for the login throttle, derived from {@code LOGIN_EVENT_HMAC_KEY} with one label per purpose. Without that key
 * (or with one that is too short) they come from a random value of this process: everything works, but known devices
 * and known client secrets are forgotten with a restart.
 */
@Component
@Slf4j
public class DerivedKeys {

    private static final String ALGORITHM = "HmacSHA256";
    /** Same minimum as for the login events, which count a shorter key as not set. */
    private static final int MIN_KEY_LENGTH = 32;

    private final byte[] source;
    private final boolean stable;

    public DerivedKeys(LoginEventProperties properties) {
        String configured = properties.getHmacKey();
        this.stable = configured != null && !configured.isBlank() && configured.length() >= MIN_KEY_LENGTH;
        if (stable) {
            this.source = configured.getBytes(StandardCharsets.UTF_8);
        } else {
            this.source = new byte[32];
            new SecureRandom().nextBytes(source);
            log.info("LOGIN_EVENT_HMAC_KEY is not usable: known devices and client secrets are kept until the next restart only");
        }
    }

    /** Whether the keys are the same after a restart. */
    boolean isStable() {
        return stable;
    }

    /**
     * @param label in upper case. {@link UsernameHmac} uses the same source key directly, for lower-case names, so no
     *              username hash can equal a derived key.
     */
    SecretKeySpec derive(String label) {
        Assert.isTrue(!label.equals(label.toLowerCase(Locale.ROOT)), "label must contain upper-case letters");
        return new SecretKeySpec(hmac(new SecretKeySpec(source, ALGORITHM), label), ALGORITHM);
    }

    static byte[] hmac(SecretKeySpec key, String message) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
