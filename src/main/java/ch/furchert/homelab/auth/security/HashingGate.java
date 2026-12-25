package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.HashingGateProperties;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Bounds how many bcrypt hashes run at the same time ({@link GatedPasswordEncoder} sends every one through here). Each
 * {@link Lane} has its own permits, so the callers of one lane never wait for those of another. A request waits a short
 * time for a permit, in the order of arrival; when too many wait already or the time is over it is refused with
 * {@link TooManyRequestsException}, before anything was checked.
 * <p>
 * A permit is held during one hash only, never during database work. Within a transaction nobody waits, because a
 * waiting request must not hold a connection or a lock: the hash runs at once or is refused.
 */
@Component
@Slf4j
public class HashingGate {

    public enum Lane {
        /** Form login without a known device. */
        LOGIN,
        /** Form login from a known device, and the admin API. */
        RESERVED,
        /** A client secret that has not authenticated the client before. */
        UNKNOWN_CLIENT,
        /** A client secret that has. */
        KNOWN_CLIENT
    }

    /** Until it is closed, hashes of the current thread belong to the lane it was opened for. */
    public interface Scope extends AutoCloseable {
        @Override
        void close();
    }

    private record Use(Lane lane, @Nullable String key, boolean waits) {
    }

    private final HashingGateProperties properties;
    private final ThreadLocal<Use> current = new ThreadLocal<>();
    private final Map<Lane, Queue> queues = new EnumMap<>(Lane.class);

    public HashingGate(HashingGateProperties properties) {
        this.properties = properties;
        for (Lane lane : Lane.values()) {
            queues.put(lane, new Queue(limits(lane).getPermits()));
        }
        if (!properties.isEnabled()) {
            log.warn("Hashing gate DISABLED (app.hashing-gate.enabled=false): simultaneous password and client-secret "
                    + "checks are not bounded");
        }
    }

    /** @param key the user or client whose waiting requests are bounded as well; null for none */
    public Scope use(Lane lane, @Nullable String key) {
        return open(new Use(lane, key, true));
    }

    /** For a hash that can be left out: it runs when a permit is free, otherwise it is refused without waiting. */
    public Scope useIfFree(Lane lane) {
        return open(new Use(lane, null, false));
    }

    private Scope open(Use use) {
        Use before = current.get();
        current.set(use);
        return () -> {
            if (before == null) {
                current.remove();
            } else {
                current.set(before);
            }
        };
    }

    /**
     * Runs one hash.
     *
     * @param lane applies outside a {@link #use scope}
     */
    public <T> T run(Lane lane, Supplier<T> hash) {
        if (!properties.isEnabled()) {
            return hash.get();
        }
        Use use = current.get();
        Lane effective = use == null ? lane : use.lane();
        Queue queue = queues.get(effective);
        HashingGateProperties.Lane limits = limits(effective);
        boolean waits = use == null || use.waits();
        if (!queue.enter(use == null ? null : use.key(), waits, limits)) {
            if (waits) {
                queue.rejected.incrementAndGet();
            }
            throw new TooManyRequestsException(limits.getMaxWait());
        }
        try {
            return hash.get();
        } finally {
            queue.permits.release();
        }
    }

    @Scheduled(fixedDelay = 60_000)
    void reportRejections() {
        StringBuilder sb = new StringBuilder();
        queues.forEach((lane, queue) -> {
            long rejected = queue.rejected.getAndSet(0);
            if (rejected > 0) {
                sb.append(sb.isEmpty() ? "" : ", ").append(lane).append(' ').append(rejected);
            }
        });
        if (!sb.isEmpty()) {
            log.warn("Hashing gate: requests refused since the last report because too many were waiting: {}", sb);
        }
    }

    private HashingGateProperties.Lane limits(Lane lane) {
        return switch (lane) {
            case LOGIN -> properties.getLogin();
            case RESERVED -> properties.getReserved();
            case UNKNOWN_CLIENT -> properties.getUnknownClient();
            case KNOWN_CLIENT -> properties.getKnownClient();
        };
    }

    int waiting(Lane lane) {
        return queues.get(lane).waiting();
    }

    int freePermits(Lane lane) {
        return queues.get(lane).permits.availablePermits();
    }

    private static final class Queue {

        private final Semaphore permits;
        private final AtomicLong rejected = new AtomicLong();
        /** Guarded by this. */
        private final Map<String, Integer> waitingByKey = new HashMap<>();
        private int waiting;

        private Queue(int permits) {
            this.permits = new Semaphore(permits, true);
        }

        /** @return whether the caller now holds a permit */
        private boolean enter(@Nullable String key, boolean waits, HashingGateProperties.Lane limits) {
            try {
                // The timed form does not overtake waiting requests, unlike tryAcquire().
                if (permits.tryAcquire(0, TimeUnit.NANOSECONDS)) {
                    return true;
                }
                if (!waits || TransactionSynchronizationManager.isActualTransactionActive() || !join(key, limits)) {
                    return false;
                }
                try {
                    return permits.tryAcquire(limits.getMaxWait().toNanos(), TimeUnit.NANOSECONDS);
                } finally {
                    leave(key);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        private synchronized boolean join(@Nullable String key, HashingGateProperties.Lane limits) {
            if (waiting >= limits.getMaxWaiting()
                    || (key != null && waitingByKey.getOrDefault(key, 0) >= limits.getMaxWaitingPerKey())) {
                return false;
            }
            waiting++;
            if (key != null) {
                waitingByKey.merge(key, 1, Integer::sum);
            }
            return true;
        }

        private synchronized void leave(@Nullable String key) {
            waiting--;
            if (key != null) {
                waitingByKey.computeIfPresent(key, (k, n) -> n == 1 ? null : n - 1);
            }
        }

        private synchronized int waiting() {
            return waiting;
        }
    }
}
