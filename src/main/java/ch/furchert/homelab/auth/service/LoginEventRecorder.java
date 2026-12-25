package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.repository.LoginEventOutboxRepository;
import ch.furchert.homelab.auth.security.UsernameHmac;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Inserts captured login events off the login path on one daemon thread with a bounded queue
 * (docs/060 §7.6). A full queue drops the event: telemetry must never fail or slow a login.
 * Failure and locked events also pass a token bucket ({@code failures-per-minute}, {@code failure-burst});
 * successes do not. Drops and insert errors are logged at WARN (expected backpressure, not an ERROR),
 * rate-limited, and without IPs, usernames or user agents.
 * <p>
 * The username hash is computed here, off the login path, because it needs an account lookup: a submitted name
 * of an existing account gets the stable {@link UsernameHmac#hash}, any other name {@link UsernameHmac#random}.
 */
@Component
@Slf4j
public class LoginEventRecorder {

    static final long DROP_WARN_INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);

    private final LoginEventOutboxRepository repository;
    private final ReservedClientIds names;
    private final UsernameHmac usernameHmac;
    private final int failuresPerMinute;
    private final int failureBurst;
    private final LongSupplier nanoTime;
    private final ThreadPoolExecutor executor;
    private final AtomicLong droppedSinceLastWarn = new AtomicLong();
    private final AtomicLong lastDropWarnNanos;
    private double failureTokens;
    private long lastRefillNanos;

    @Autowired
    public LoginEventRecorder(LoginEventOutboxRepository repository, ReservedClientIds names,
                              UsernameHmac usernameHmac, LoginEventProperties properties) {
        this(repository, names, usernameHmac, properties, System::nanoTime);
    }

    LoginEventRecorder(LoginEventOutboxRepository repository, ReservedClientIds names,
                       UsernameHmac usernameHmac, LoginEventProperties properties, LongSupplier nanoTime) {
        this.repository = repository;
        this.names = names;
        this.usernameHmac = usernameHmac;
        this.failuresPerMinute = properties.getFailuresPerMinute();
        this.failureBurst = properties.getFailureBurst();
        this.nanoTime = nanoTime;
        this.failureTokens = failureBurst;
        this.lastRefillNanos = nanoTime.getAsLong();
        this.lastDropWarnNanos = new AtomicLong(lastRefillNanos - DROP_WARN_INTERVAL_NANOS);
        this.executor = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(Math.max(1, properties.getQueueCapacity())),
                runnable -> {
                    Thread t = new Thread(runnable, "login-event-recorder");
                    t.setDaemon(true);
                    return t;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    public void submit(LoginEvent event) {
        if (!LoginEvent.SUCCESS.equals(event.outcome()) && !takeFailureToken()) {
            countDropped();
            return;
        }
        try {
            executor.execute(() -> insert(event));
        } catch (RejectedExecutionException e) {
            countDropped();
        }
    }

    private synchronized boolean takeFailureToken() {
        long now = nanoTime.getAsLong();
        double refill = (double) (now - lastRefillNanos) * failuresPerMinute / TimeUnit.MINUTES.toNanos(1);
        failureTokens = Math.min(failureBurst, failureTokens + refill);
        lastRefillNanos = now;
        if (failureTokens < 1) {
            return false;
        }
        failureTokens--;
        return true;
    }

    private void countDropped() {
        long dropped = droppedSinceLastWarn.incrementAndGet();
        long now = nanoTime.getAsLong();
        long last = lastDropWarnNanos.get();
        if (now - last >= DROP_WARN_INTERVAL_NANOS && lastDropWarnNanos.compareAndSet(last, now)) {
            droppedSinceLastWarn.addAndGet(-dropped);
            log.warn("Dropped {} login event(s) in the last interval (failure rate limit or full queue)", dropped);
        }
    }

    private String usernameHmac(LoginEvent event) {
        // success and locked are only published for a loaded account, so only a failure needs the lookup.
        if (LoginEvent.FAILURE.equals(event.outcome()) && !isAccountName(event.username())) {
            return usernameHmac.random();
        }
        return usernameHmac.hash(event.username());
    }

    private boolean isAccountName(String username) {
        try {
            return names.isUsernameTaken(username);
        } catch (RuntimeException e) {
            // Class name only, as below.
            log.warn("Could not look up the account of a login event: {}", e.getClass().getSimpleName());
            return false;
        }
    }

    private void insert(LoginEvent event) {
        try {
            repository.insert(event, usernameHmac(event));
        } catch (RuntimeException e) {
            // Class name only: the driver message could echo parameter values (IPs, usernames).
            log.warn("Could not store login event: {}", e.getClass().getSimpleName());
        }
    }

    @PreDestroy
    void shutdown() throws InterruptedException {
        executor.shutdown();
        executor.awaitTermination(5, TimeUnit.SECONDS);
    }
}
