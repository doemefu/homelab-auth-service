package ch.furchert.homelab.auth.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Failed-attempt throttle for form login, the password change and client authentication (#104), see
 * {@link ch.furchert.homelab.auth.security.LoginThrottle}. Values are read on every attempt.
 */
@ConfigurationProperties(prefix = "app.login-throttle")
@Validated
@Getter
@Setter
public class LoginThrottleProperties {

    /** Kill switch: false lets every attempt through unchecked (filter and client decorator pass through). */
    private boolean enabled = true;

    /** Per submitted username (lower-cased, trimmed), form login only. */
    @Valid
    @NotNull
    private Limits user = new Limits(10, Duration.ofMinutes(15), Duration.ofMinutes(5));

    /** Per client IP (IPv6 aggregated to its /64), form login only. Below the username threshold on purpose (#135). */
    @Valid
    @NotNull
    private Limits ip = new Limits(8, Duration.ofMinutes(15), Duration.ofMinutes(15));

    /**
     * Per IPv6 /56, form login only. More than one /64 of the same /56 can fail before it locks, but not all 256.
     */
    @Valid
    @NotNull
    private Limits prefix56 = new Limits(40, Duration.ofMinutes(15), Duration.ofMinutes(15));

    /**
     * Per IPv6 /48, form login only. Never rejects by itself: over {@code max-failures} each /56 in it gets one failed
     * attempt for {@code lock-duration}.
     */
    @Valid
    @NotNull
    private Limits prefix48 = new Limits(120, Duration.ofMinutes(15), Duration.ofMinutes(15));

    /** Per known device. When locked, the device is treated like an unknown one. */
    @Valid
    @NotNull
    private Limits device = new Limits(10, Duration.ofMinutes(15), Duration.ofMinutes(15));

    /**
     * Per user id: known devices from before the last change of the account (password, username, role, status) together,
     * in addition to {@link #device}. When locked, all of them are treated like unknown ones; newer ones are not.
     */
    @Valid
    @NotNull
    private Limits devicesBeforeChange = new Limits(30, Duration.ofMinutes(15), Duration.ofMinutes(15));

    /** Per user id: the current password in a change of the own password. */
    @Valid
    @NotNull
    private Limits passwordChange = new Limits(10, Duration.ofMinutes(15), Duration.ofMinutes(5));

    /** Per (client IP, client_id), every client-authenticating endpoint. */
    @Valid
    @NotNull
    private Limits client = new Limits(10, Duration.ofMinutes(5), Duration.ofMinutes(5));

    /**
     * Per client_id over all sources (the client IP header is forgeable inside the cluster). Reaching
     * {@code max-failures} puts the client into strict mode for {@code lock-duration}: one failed attempt
     * per source. Never rejects a source without failures.
     */
    @Valid
    @NotNull
    private Limits clientId = new Limits(50, Duration.ofMinutes(5), Duration.ofMinutes(5));

    /**
     * After this many rejections of one (client IP, client_id) within one lock or window, also a known secret is
     * rejected while the pair rejects unknown ones, until the lock or window ends. High, because the genuine client can
     * share the address with others.
     */
    @Positive
    private int maxRejectionsPerLock = 1000;

    /** A browser is a known device of a user this long after the user's last sign-in there. */
    @NotNull
    @DurationMin(seconds = 1)
    private Duration knownDeviceTtl = Duration.ofDays(180);

    /** A client secret stays known this long after its last use. */
    @NotNull
    @DurationMin(seconds = 1)
    private Duration knownSecretTtl = Duration.ofDays(30);

    /** Upper bound of the tracked keys of each kind; client keys have a fixed bound of their own. */
    @Positive
    private int maxEntries = 30_000;

    @Getter
    @Setter
    public static class Limits {

        @Positive
        private int maxFailures;

        /** At least 1 s: Boot reads a unit-less value as milliseconds, which would disable the lock. */
        @NotNull
        @DurationMin(seconds = 1)
        private Duration window;

        @NotNull
        @DurationMin(seconds = 1)
        private Duration lockDuration;

        public Limits() {
        }

        public Limits(int maxFailures, Duration window, Duration lockDuration) {
            this.maxFailures = maxFailures;
            this.window = window;
            this.lockDuration = lockDuration;
        }
    }
}
