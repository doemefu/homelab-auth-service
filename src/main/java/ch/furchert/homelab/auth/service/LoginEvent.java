package ch.furchert.homelab.auth.service;

import java.time.Instant;
import java.util.UUID;

/**
 * Immutable login attempt captured on the request thread and inserted off it.
 * Holds personal data: never log instances of this record.
 *
 * @param username trimmed submitted name; the recorder turns it into the stored hash and it is never stored
 *                 itself. {@code null} when it is longer than any account name.
 * @param subject  plaintext username, set for {@link #SUCCESS} only
 */
public record LoginEvent(
        UUID eventId,
        Instant occurredAt,
        String outcome,
        String clientIp,
        String ipSource,
        String username,
        String subject,
        String userAgent) {

    public static final String SUCCESS = "success";
    public static final String FAILURE = "failure";
    public static final String LOCKED = "locked";

    @Override
    public String toString() {
        // Keep IPs, user agents and usernames out of any accidental string conversion.
        return "LoginEvent[eventId=" + eventId + ", outcome=" + outcome + "]";
    }
}
