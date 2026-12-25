package ch.furchert.homelab.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Login-event outbox settings (NM-4, docs/060 §7.6). The feature is enabled only when
 * {@code hmac-key} is set and the consumer client ({@code consumer-client-id}) is configured
 * with a client secret — see {@link ch.furchert.homelab.auth.service.LoginEventFeature}.
 * <p>
 * Budgets of the failure and locked events: first one per client network, then one for events whose name belongs
 * to an account and one for all other names. The last two bound the rows: with the defaults
 * 72 h x 60 min x (15 + 30) + 300 + 300 = 195 000 without a restart, below {@code max-failure-rows} (200 000); each
 * restart allows up to 600 more. Keep the sum below the limit when changing a value, or the purge removes rows
 * before the TTL. Success events have no budget.
 */
@ConfigurationProperties(prefix = "app.login-events")
@Getter
@Setter
public class LoginEventProperties {

    /**
     * Key for the username HMAC (env {@code LOGIN_EVENT_HMAC_KEY}). Blank = feature disabled.
     * Must never be logged.
     */
    private String hmacKey = "";

    /**
     * The registered client that pulls the outbox. Its configured client secret doubles as the
     * "consumer provisioned" signal.
     */
    private String consumerClientId = "data-service";

    /** Rows older than this (by {@code recorded_at}) are purged. */
    private Duration ttl = Duration.ofHours(72);

    /** At most this many failure and locked rows are kept; the purge deletes the oldest above it. */
    private int maxFailureRows = 200_000;

    /** Rows younger than this are not served yet, so late-committing ids are never skipped. */
    private Duration settle = Duration.ofSeconds(10);

    /** Capacity of the bounded insert queue; attempts beyond it are dropped. A quarter is kept for successes. */
    private int queueCapacity = 1000;

    /** Failure and locked events per minute and client network (IPv4 address or IPv6 /64); more are dropped. */
    private int networkFailuresPerMinute = 30;

    /** Events accepted at once from one network before {@link #networkFailuresPerMinute} applies. */
    private int networkFailureBurst = 60;

    /** Failure and locked events per minute for names of existing accounts, all networks together. */
    private int accountFailuresPerMinute = 15;

    /** Events accepted at once before {@link #accountFailuresPerMinute} applies. */
    private int accountFailureBurst = 300;

    /** Failure events per minute for names without an account, all networks together. */
    private int unknownNameFailuresPerMinute = 30;

    /** Events accepted at once before {@link #unknownNameFailuresPerMinute} applies. */
    private int unknownNameFailureBurst = 300;

    private int defaultLimit = 500;

    private int maxLimit = 1000;
}
