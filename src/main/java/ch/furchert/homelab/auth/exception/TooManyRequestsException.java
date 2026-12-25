package ch.furchert.homelab.auth.exception;

import java.time.Duration;

/**
 * An attempt was refused before anything was checked; answered with {@code 429} and {@code Retry-After}. Deliberately
 * not an {@code AuthenticationException}: the login provider would report it as a wrong password or a locked account.
 */
public class TooManyRequestsException extends RuntimeException {

    private final transient Duration retryAfter;

    public TooManyRequestsException(Duration retryAfter) {
        super("too many attempts, try again later");
        this.retryAfter = retryAfter;
    }

    public Duration getRetryAfter() {
        return retryAfter;
    }

    /** Value of the {@code Retry-After} header: whole seconds, rounded up, at least 1. */
    public static long headerValue(Duration retryAfter) {
        return Math.max(1, (retryAfter.toMillis() + 999) / 1000);
    }
}
