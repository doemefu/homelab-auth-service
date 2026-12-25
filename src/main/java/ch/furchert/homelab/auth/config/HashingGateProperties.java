package ch.furchert.homelab.auth.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.validator.constraints.time.DurationMax;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Bounds of the password and client-secret hashing, see {@link ch.furchert.homelab.auth.security.HashingGate}. The
 * waiting requests of all lanes together (64) must stay well below Tomcat's 200 threads.
 */
@ConfigurationProperties(prefix = "app.hashing-gate")
@Validated
@Getter
@Setter
public class HashingGateProperties {

    /** Kill switch: false hashes without any bound. Read on every hash. */
    private boolean enabled = true;

    /** Form login without a known device. */
    @Valid
    @NotNull
    private Lane login = new Lane(2, 16, 16, Duration.ofSeconds(2));

    /** Form login from a known device, and the passwords and client secrets of the admin API. Per user: 2 waiting. */
    @Valid
    @NotNull
    private Lane reserved = new Lane(1, 16, 2, Duration.ofSeconds(3));

    /** Client secrets that have not authenticated the client before. */
    @Valid
    @NotNull
    private Lane unknownClient = new Lane(1, 16, 16, Duration.ofSeconds(2));

    /**
     * Client secrets that have. Per client: 4 waiting, because furchert-ch can ask for its three service tokens and a
     * user's refresh at the same moment. The wait ends before the 5 s after which it gives up.
     */
    @Valid
    @NotNull
    private Lane knownClient = new Lane(1, 16, 4, Duration.ofSeconds(3));

    @Getter
    @Setter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Lane {

        /** Hashes at the same time. Read at start-up. */
        @Positive
        private int permits;

        /** Requests that wait for a permit; the next one is refused at once. */
        @PositiveOrZero
        private int maxWaiting;

        /** The same for one user or client. */
        @PositiveOrZero
        private int maxWaitingPerKey;

        /** At least 100 ms: Boot reads a unit-less value as milliseconds. */
        @NotNull
        @DurationMin(millis = 100)
        @DurationMax(seconds = 10)
        private Duration maxWait;
    }
}
