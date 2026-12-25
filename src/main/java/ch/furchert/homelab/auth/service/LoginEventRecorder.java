package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.repository.LoginEventOutboxRepository;
import ch.furchert.homelab.auth.security.UsernameHmac;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Inserts captured login events off the login path on one daemon thread with a bounded queue
 * (docs/060 §7.6). A full queue drops the event: telemetry must never fail or slow a login.
 * Failure and locked events also pass budgets ({@link LoginEventProperties}): one per client network before the
 * queue, then one for names of existing accounts and a separate one for all other names. They use at most three
 * quarters of the queue. None of this applies to successes. Drops and insert errors are logged at WARN (expected backpressure, not an ERROR),
 * rate-limited, and without IPs, usernames or user agents.
 * <p>
 * The account lookup ({@link AccountNames}) runs here, off the login path: a submitted name of an existing account
 * gets the stable {@link UsernameHmac#hash}, any other name {@link UsernameHmac#random}.
 */
@Component
@Slf4j
public class LoginEventRecorder {

    private enum DropReason { NETWORK, ACCOUNT, UNKNOWN_NAME, QUEUE_FULL }

    static final long DROP_WARN_INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);

    private final LoginEventOutboxRepository repository;
    private final AccountNames accountNames;
    private final UsernameHmac usernameHmac;
    private final LongSupplier nanoTime;
    private final NetworkEventBudget networkBudget;
    /** The next two are used on the recorder thread only. */
    private final TokenBucket accountBudget;
    private final TokenBucket unknownNameBudget;
    /** Queue slots that failure and locked events may hold; the rest stays free for successes. */
    private final Semaphore failureSlots;
    private final ThreadPoolExecutor executor;
    private final Map<DropReason, AtomicLong> droppedSinceLastWarn = new EnumMap<>(DropReason.class);
    private final AtomicLong lastDropWarnNanos;

    @Autowired
    public LoginEventRecorder(LoginEventOutboxRepository repository, AccountNames accountNames,
                              UsernameHmac usernameHmac, LoginEventProperties properties) {
        this(repository, accountNames, usernameHmac, properties, System::nanoTime);
    }

    LoginEventRecorder(LoginEventOutboxRepository repository, AccountNames accountNames,
                       UsernameHmac usernameHmac, LoginEventProperties properties, LongSupplier nanoTime) {
        this.repository = repository;
        this.accountNames = accountNames;
        this.usernameHmac = usernameHmac;
        this.nanoTime = nanoTime;
        long now = nanoTime.getAsLong();
        this.networkBudget = new NetworkEventBudget(
                properties.getNetworkFailuresPerMinute(), properties.getNetworkFailureBurst());
        this.accountBudget = new TokenBucket(
                properties.getAccountFailuresPerMinute(), properties.getAccountFailureBurst(), now);
        this.unknownNameBudget = new TokenBucket(
                properties.getUnknownNameFailuresPerMinute(), properties.getUnknownNameFailureBurst(), now);
        for (DropReason reason : DropReason.values()) {
            droppedSinceLastWarn.put(reason, new AtomicLong());
        }
        this.lastDropWarnNanos = new AtomicLong(now - DROP_WARN_INTERVAL_NANOS);
        int queueCapacity = Math.max(1, properties.getQueueCapacity());
        this.failureSlots = new Semaphore(Math.max(1, queueCapacity - Math.ceilDiv(queueCapacity, 4)));
        this.executor = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                runnable -> {
                    Thread t = new Thread(runnable, "login-event-recorder");
                    t.setDaemon(true);
                    return t;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    public void submit(LoginEvent event) {
        if (LoginEvent.SUCCESS.equals(event.outcome())) {
            enqueue(() -> insert(event, usernameHmac.hash(event.username())));
            return;
        }
        if (!networkBudget.tryTake(event.clientIp(), nanoTime.getAsLong())) {
            drop(DropReason.NETWORK);
            return;
        }
        if (!failureSlots.tryAcquire()) {
            drop(DropReason.QUEUE_FULL);
            return;
        }
        boolean queued = enqueue(() -> {
            failureSlots.release();     // the event has left the queue
            insertWithinBudget(event);
        });
        if (!queued) {
            failureSlots.release();
        }
    }

    private boolean enqueue(Runnable task) {
        try {
            executor.execute(task);
            return true;
        } catch (RejectedExecutionException e) {
            drop(DropReason.QUEUE_FULL);
            return false;
        }
    }

    private void insertWithinBudget(LoginEvent event) {
        // locked is only published for a loaded account, so only a failure needs the lookup.
        boolean account = LoginEvent.LOCKED.equals(event.outcome()) || isAccountName(event.username());
        if (!(account ? accountBudget : unknownNameBudget).tryTake(nanoTime.getAsLong())) {
            drop(account ? DropReason.ACCOUNT : DropReason.UNKNOWN_NAME);
            return;
        }
        insert(event, account ? usernameHmac.hash(event.username()) : usernameHmac.random());
    }

    private void drop(DropReason reason) {
        droppedSinceLastWarn.get(reason).incrementAndGet();
        long now = nanoTime.getAsLong();
        long last = lastDropWarnNanos.get();
        if (now - last >= DROP_WARN_INTERVAL_NANOS && lastDropWarnNanos.compareAndSet(last, now)) {
            log.warn("Login events dropped in the last interval: {} over a network budget, {} over the account "
                            + "budget, {} over the budget for unknown names, {} because the queue was full",
                    takeCount(DropReason.NETWORK), takeCount(DropReason.ACCOUNT),
                    takeCount(DropReason.UNKNOWN_NAME), takeCount(DropReason.QUEUE_FULL));
        }
    }

    private long takeCount(DropReason reason) {
        return droppedSinceLastWarn.get(reason).getAndSet(0);
    }

    private boolean isAccountName(String username) {
        try {
            return accountNames.contains(username);
        } catch (RuntimeException e) {
            // Class name only, as below.
            log.warn("Could not look up the accounts for login events: {}", e.getClass().getSimpleName());
            return false;
        }
    }

    private void insert(LoginEvent event, String hash) {
        try {
            repository.insert(event, hash);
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
