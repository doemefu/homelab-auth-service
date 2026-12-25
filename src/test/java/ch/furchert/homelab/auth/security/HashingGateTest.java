package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.HashingGateProperties;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.security.HashingGate.Lane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HashingGateTest {

    private final HashingGateProperties properties = new HashingGateProperties();
    private final CountDownLatch release = new CountDownLatch(1);
    private ExecutorService threads;
    private HashingGate gate;

    @BeforeEach
    void setUp() {
        for (HashingGateProperties.Lane lane : List.of(properties.getLogin(), properties.getReserved(),
                properties.getUnknownClient(), properties.getKnownClient())) {
            lane.setMaxWait(Duration.ofSeconds(20));   // ended by the test, not by the time
        }
        gate = new HashingGate(properties);
        threads = Executors.newCachedThreadPool();
    }

    @AfterEach
    void stop() {
        release.countDown();
        threads.shutdownNow();
    }

    private CompletableFuture<String> hash(Lane lane, String key) {
        return CompletableFuture.supplyAsync(() -> {
            try (HashingGate.Scope _ = gate.use(lane, key)) {
                return gate.run(Lane.LOGIN, this::hashUntilReleased);
            }
        }, threads);
    }

    private String hashUntilReleased() {
        try {
            assertThat(release.await(20, TimeUnit.SECONDS)).isTrue();
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
        return "hash";
    }

    private void occupy(Lane lane, int permits) {
        for (int i = 0; i < permits; i++) {
            hash(lane, "occupied");
        }
        HashingGateIntegrationTest.await(() -> gate.freePermits(lane) == 0);
    }

    private void awaitWaiting(Lane lane, int waiting) {
        HashingGateIntegrationTest.await(() -> gate.waiting(lane) == waiting);
    }

    @Test
    void neverMoreHashesAtTheSameTimeThanPermits() {
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        properties.getLogin().setMaxWaiting(100);
        List<CompletableFuture<?>> all = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            all.add(CompletableFuture.runAsync(() -> gate.run(Lane.LOGIN, () -> {
                most.accumulateAndGet(running.incrementAndGet(), Math::max);
                Thread.yield();
                return running.decrementAndGet();
            }), threads));
        }
        CompletableFuture.allOf(all.toArray(CompletableFuture[]::new)).orTimeout(20, TimeUnit.SECONDS).join();
        assertThat(most.get()).isBetween(1, 2);
        assertThat(gate.freePermits(Lane.LOGIN)).isEqualTo(2);
        assertThat(gate.waiting(Lane.LOGIN)).isZero();
    }

    @Test
    void theNextRequestIsRefusedAtOnceWhenTooManyWait() {
        properties.getLogin().setMaxWaiting(3);
        occupy(Lane.LOGIN, 2);
        List<CompletableFuture<String>> waiting = List.of(hash(Lane.LOGIN, null), hash(Lane.LOGIN, null),
                hash(Lane.LOGIN, null));
        awaitWaiting(Lane.LOGIN, 3);

        assertThatThrownBy(() -> gate.run(Lane.LOGIN, () -> "hash")).isInstanceOfSatisfying(
                TooManyRequestsException.class, e -> assertThat(e.getRetryAfter()).isEqualTo(Duration.ofSeconds(20)));

        release.countDown();
        assertThat(waiting).allSatisfy(hash -> assertThat(hash.get(20, TimeUnit.SECONDS)).isEqualTo("hash"));
    }

    @ParameterizedTest
    @EnumSource(Lane.class)
    void theOtherLanesAreNotAffectedByAFullOne(Lane full) {
        occupy(full, full == Lane.LOGIN ? 2 : 1);
        for (Lane other : Lane.values()) {
            if (other != full) {
                assertThat(gate.run(other, () -> "hash")).isEqualTo("hash");
            }
        }
    }

    @Test
    void oneClientCannotTakeAllPlacesInTheQueue() {
        properties.getKnownClient().setMaxWaitingPerKey(2);
        occupy(Lane.KNOWN_CLIENT, 1);
        hash(Lane.KNOWN_CLIENT, "busy");
        hash(Lane.KNOWN_CLIENT, "busy");
        awaitWaiting(Lane.KNOWN_CLIENT, 2);

        assertThatThrownBy(() -> hash(Lane.KNOWN_CLIENT, "busy").orTimeout(20, TimeUnit.SECONDS).join())
                .hasCauseInstanceOf(TooManyRequestsException.class);
        CompletableFuture<String> other = hash(Lane.KNOWN_CLIENT, "other");
        awaitWaiting(Lane.KNOWN_CLIENT, 3);
        release.countDown();
        assertThat(other.orTimeout(20, TimeUnit.SECONDS).join()).isEqualTo("hash");
    }

    @Test
    void theWaitEndsAndFreesThePlace() {
        properties.getReserved().setMaxWait(Duration.ofMillis(1));
        properties.getReserved().setMaxWaiting(1);
        occupy(Lane.RESERVED, 1);
        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(() -> gate.run(Lane.RESERVED, () -> "hash")).isInstanceOf(TooManyRequestsException.class);
            assertThat(gate.waiting(Lane.RESERVED)).isZero();
        }
    }

    @Test
    void aFailedHashReturnsItsPermit() {
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> gate.run(Lane.RESERVED, () -> {
                throw new IllegalArgumentException("password too long");
            })).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(gate.freePermits(Lane.RESERVED)).isEqualTo(1);
    }

    @Test
    void anInterruptedRequestGivesUpItsPlaceAndStaysInterrupted() throws Exception {
        occupy(Lane.RESERVED, 1);
        AtomicReference<Boolean> refusedAndInterrupted = new AtomicReference<>();
        Thread waiting = new Thread(() -> {
            try {
                gate.run(Lane.RESERVED, () -> "hash");
            } catch (TooManyRequestsException e) {
                refusedAndInterrupted.set(Thread.currentThread().isInterrupted());
            }
        });
        waiting.start();
        awaitWaiting(Lane.RESERVED, 1);
        waiting.interrupt();
        waiting.join(20_000);
        assertThat(refusedAndInterrupted.get()).isTrue();
        assertThat(gate.waiting(Lane.RESERVED)).isZero();

        release.countDown();
        HashingGateIntegrationTest.await(() -> gate.freePermits(Lane.RESERVED) == 1);
    }

    @Test
    void withinATransactionNobodyWaits() {
        TransactionSynchronizationManager.setActualTransactionActive(true);
        try {
            assertThat(gate.run(Lane.RESERVED, () -> "hash")).isEqualTo("hash");
            occupy(Lane.RESERVED, 1);
            // Would wait 20 seconds and then fail the class's time budget; the queue stays empty.
            long start = System.nanoTime();
            assertThatThrownBy(() -> gate.run(Lane.RESERVED, () -> "hash")).isInstanceOf(TooManyRequestsException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(10));
        } finally {
            TransactionSynchronizationManager.setActualTransactionActive(false);
        }
    }

    @Test
    void aHashThatCanBeLeftOutRunsOnlyWhenAPermitIsFree() {
        try (HashingGate.Scope _ = gate.useIfFree(Lane.RESERVED)) {
            assertThat(gate.run(Lane.LOGIN, () -> "hash")).isEqualTo("hash");
            occupy(Lane.RESERVED, 1);
            CompletableFuture<Void> refused = CompletableFuture.runAsync(() -> {
                try (HashingGate.Scope _ = gate.useIfFree(Lane.RESERVED)) {
                    gate.run(Lane.LOGIN, () -> "hash");
                }
            }, threads);
            // Ends by itself although the permit is still taken.
            assertThatThrownBy(() -> refused.get(10, TimeUnit.SECONDS)).hasCauseInstanceOf(TooManyRequestsException.class);
        }
    }

    @Test
    void aScopeEndsWithItsBlockAndRestoresTheOuterOne() {
        occupy(Lane.RESERVED, 1);
        properties.getReserved().setMaxWaiting(0);
        try (HashingGate.Scope _ = gate.use(Lane.RESERVED, null)) {
            try (HashingGate.Scope _ = gate.use(Lane.KNOWN_CLIENT, "client")) {
                assertThat(gate.run(Lane.LOGIN, () -> "hash")).isEqualTo("hash");
            }
            assertThatThrownBy(() -> gate.run(Lane.LOGIN, () -> "hash")).isInstanceOf(TooManyRequestsException.class);
        }
        assertThat(gate.run(Lane.LOGIN, () -> "hash")).isEqualTo("hash");
    }

    @Test
    void theSwitchTurnsTheGateOff() {
        occupy(Lane.RESERVED, 1);
        properties.getReserved().setMaxWaiting(0);
        properties.setEnabled(false);
        assertThat(gate.run(Lane.RESERVED, () -> "hash")).isEqualTo("hash");
    }
}
