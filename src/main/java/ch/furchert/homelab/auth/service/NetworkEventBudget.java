package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.security.LoginThrottle;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One {@link TokenBucket} per client network ({@link LoginThrottle#network}: IPv4 address or IPv6 /64) in a
 * bounded map: at {@link #MAX_NETWORKS} the least recently used network is forgotten. Events without an IP
 * share one bucket. The networks stay in memory and are never logged.
 */
final class NetworkEventBudget {

    static final int MAX_NETWORKS = 10_000;

    private final int perMinute;
    private final int burst;
    private final Map<String, TokenBucket> buckets = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, TokenBucket> eldest) {
            return size() > MAX_NETWORKS;
        }
    };

    NetworkEventBudget(int perMinute, int burst) {
        this.perMinute = perMinute;
        this.burst = burst;
    }

    synchronized boolean tryTake(String clientIp, long nowNanos) {
        String network = LoginThrottle.network(clientIp);
        return buckets.computeIfAbsent(network == null ? "" : network, n -> new TokenBucket(perMinute, burst, nowNanos))
                .tryTake(nowNanos);
    }

    synchronized int size() {
        return buckets.size();
    }
}
