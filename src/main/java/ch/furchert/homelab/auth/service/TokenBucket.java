package ch.furchert.homelab.auth.service;

import java.util.concurrent.TimeUnit;

/** Token bucket that starts full. Not thread-safe: the owner confines or locks it. */
final class TokenBucket {

    private final int perMinute;
    private final int burst;
    private double tokens;
    private long lastRefillNanos;

    TokenBucket(int perMinute, int burst, long nowNanos) {
        this.perMinute = perMinute;
        this.burst = burst;
        this.tokens = burst;
        this.lastRefillNanos = nowNanos;
    }

    boolean tryTake(long nowNanos) {
        double refill = (double) (nowNanos - lastRefillNanos) * perMinute / TimeUnit.MINUTES.toNanos(1);
        tokens = Math.min(burst, tokens + refill);
        lastRefillNanos = nowNanos;
        if (tokens < 1) {
            return false;
        }
        tokens--;
        return true;
    }
}
