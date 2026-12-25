package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.security.KnownDevices.KnownDevice;
import ch.furchert.homelab.auth.security.LoginThrottle.Admission;
import ch.furchert.homelab.auth.security.LoginThrottle.Outcome;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationFailureDisabledEvent;
import org.springframework.security.authentication.event.AuthenticationFailureServiceExceptionEvent;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.IntFunction;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
class LoginThrottleTest {

    /** Mutable clock for window and lock expiry. */
    static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-11-03T00:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private LoginThrottleProperties props;
    private TestClock clock;
    private LoginThrottle throttle;

    @BeforeEach
    void setUp() {
        props = new LoginThrottleProperties();
        props.setUser(new LoginThrottleProperties.Limits(3, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        props.setIp(new LoginThrottleProperties.Limits(5, Duration.ofMinutes(15), Duration.ofMinutes(15)));
        props.setClient(new LoginThrottleProperties.Limits(3, Duration.ofMinutes(5), Duration.ofMinutes(5)));
        props.setClientId(new LoginThrottleProperties.Limits(5, Duration.ofMinutes(5), Duration.ofMinutes(5)));
        clock = new TestClock();
        throttle = newThrottle(props);
    }

    private LoginThrottle newThrottle(LoginThrottleProperties properties) {
        // No configured key: the known client secrets are kept in memory only and need no database.
        KnownClientSecrets knownSecrets = new KnownClientSecrets(new DerivedKeys(new LoginEventProperties()), null,
                properties, clock, Runnable::run);
        return new LoginThrottle(properties, knownSecrets, clock);
    }

    private static KnownDevice device(String id) {
        return new KnownDevice(id, 7, false);
    }

    private static KnownDevice deviceBeforeChange(String id) {
        return new KnownDevice(id, 7, true);
    }

    private boolean login(String user, String ip, Outcome outcome) {
        return login(user, ip, (KnownDevice) null, outcome);
    }

    private boolean login(String user, String ip, String device, Outcome outcome) {
        return login(user, ip, device == null ? null : device(device), outcome);
    }

    private boolean login(String user, String ip, KnownDevice device, Outcome outcome) {
        Admission a = throttle.acquireLogin(user, ip, device);
        if (a.admitted()) {
            throttle.complete(a.ticket(), outcome);
        }
        return a.admitted();
    }

    private boolean client(String clientId, String ip, String secret, Outcome outcome) {
        Admission a = throttle.acquireClient(clientId, ip, secret);
        if (a.admitted()) {
            throttle.complete(a.ticket(), outcome);
        }
        return a.admitted();
    }

    @Test
    void usernameLocksAfterMaxFailuresAndNotBefore() {
        assertThat(login("owner", "203.0.113.1", Outcome.FAILURE)).isTrue();
        assertThat(login("owner", "203.0.113.2", Outcome.FAILURE)).isTrue();
        assertThat(throttle.acquireLogin("owner", "203.0.113.3", null).admitted()).isTrue();   // 2 failures: still open
        throttle.clear();
        for (int i = 0; i < 3; i++) {
            assertThat(login("owner", "203.0.113." + i, Outcome.FAILURE)).isTrue();
        }
        Admission locked = throttle.acquireLogin("owner", "198.51.100.7", null);   // any IP: the username is locked
        assertThat(locked.admitted()).isFalse();
        assertThat(locked.retryAfter()).isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void defaultLimitsLockTheNetworkBeforeTheUsername() {
        throttle = newThrottle(new LoginThrottleProperties());
        for (int i = 0; i < 8; i++) {
            assertThat(login("owner", "203.0.113.1", Outcome.FAILURE)).isTrue();
        }
        Admission locked = throttle.acquireLogin("owner", "203.0.113.1", null);
        assertThat(locked.admitted()).isFalse();
        assertThat(locked.retryAfter()).isEqualTo(Duration.ofMinutes(15));
        assertThat(throttle.acquireLogin("owner", "198.51.100.7", null).admitted()).isTrue();   // username still open
    }

    @Test
    void usernameMatchingIgnoresCaseAndSurroundingSpace() {
        for (int i = 0; i < 3; i++) {
            login(" Owner ", "203.0.113." + i, Outcome.FAILURE);
        }
        assertThat(throttle.acquireLogin("owner", "198.51.100.7", null).admitted()).isFalse();
    }

    @Test
    void lockEndsAfterLockDuration() {
        for (int i = 0; i < 3; i++) {
            login("owner", "203.0.113." + i, Outcome.FAILURE);
        }
        clock.advance(Duration.ofMinutes(5).minusSeconds(1));
        assertThat(throttle.acquireLogin("owner", "198.51.100.7", null).admitted()).isFalse();
        clock.advance(Duration.ofSeconds(2));
        assertThat(login("owner", "198.51.100.7", Outcome.FAILURE)).isTrue();   // window restarted at expiry
        assertThat(login("owner", "198.51.100.8", Outcome.FAILURE)).isTrue();
    }

    @Test
    void attemptsWhileLockedAreNotCounted() {
        for (int i = 0; i < 3; i++) {
            login("owner", "203.0.113." + i, Outcome.FAILURE);
        }
        for (int i = 0; i < 20; i++) {
            assertThat(throttle.acquireLogin("owner", "198.51.100." + i, null).admitted()).isFalse();
        }
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertThat(throttle.acquireLogin("owner", "198.51.100.99", null).admitted()).isTrue();
    }

    @Test
    void windowExpiryResetsTheCount() {
        login("owner", "203.0.113.1", Outcome.FAILURE);
        login("owner", "203.0.113.2", Outcome.FAILURE);
        clock.advance(Duration.ofMinutes(15).plusSeconds(1));
        login("owner", "203.0.113.3", Outcome.FAILURE);
        login("owner", "203.0.113.4", Outcome.FAILURE);
        assertThat(throttle.acquireLogin("owner", "203.0.113.5", null).admitted()).isTrue();
    }

    @Test
    void successResetsTheUsernameCounter() {
        login("owner", "203.0.113.1", Outcome.FAILURE);
        login("owner", "203.0.113.2", Outcome.FAILURE);
        login("owner", "203.0.113.3", Outcome.SUCCESS);
        login("owner", "203.0.113.4", Outcome.FAILURE);
        login("owner", "203.0.113.5", Outcome.FAILURE);
        assertThat(throttle.acquireLogin("owner", "203.0.113.6", null).admitted()).isTrue();
    }

    @Test
    void successesNeverLock() {
        for (int i = 0; i < 50; i++) {
            assertThat(login("owner", "203.0.113.1", Outcome.SUCCESS)).isTrue();
        }
    }

    @Test
    void nonCountingOutcomesNeverLock() {
        for (int i = 0; i < 50; i++) {
            assertThat(login("owner", "203.0.113.1", Outcome.NONE)).isTrue();
        }
        assertThat(throttle.trackedEntries()).isZero();
    }

    @Test
    void ipLockIsIndependentOfTheUsernameLock() {
        for (int i = 0; i < 5; i++) {
            login("user" + i, "203.0.113.1", Outcome.FAILURE);   // 5 usernames, one IP
        }
        assertThat(throttle.acquireLogin("someone-else", "203.0.113.1", null).admitted()).isFalse();
        assertThat(login("user0", "198.51.100.1", Outcome.SUCCESS)).isTrue();   // same username elsewhere
    }

    @Test
    void usernameLockAppliesAcrossIps() {
        for (int i = 0; i < 3; i++) {
            login("owner", "203.0.113." + i, Outcome.FAILURE);
        }
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", null).admitted()).isFalse();
        assertThat(login("other", "203.0.113.0", Outcome.SUCCESS)).isTrue();   // the IPs are not locked
    }

    private void lockUserAndNetwork(String user, String ip) {
        for (int i = 0; i < 5; i++) {
            login("other" + i, ip, Outcome.FAILURE);
        }
        for (int i = 0; i < 3; i++) {
            login(user, "203.0.113." + (100 + i), Outcome.FAILURE);
        }
    }

    @Test
    void theNetworkOfAnEarlierLoginGetsNoException() {
        login("owner", "192.0.2.10", Outcome.SUCCESS);
        lockUserAndNetwork("nobody", "192.0.2.10");
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("stranger", "192.0.2.10", null).admitted()).isFalse();
    }

    @Test
    void aKnownDevicePassesTheLocksOfItsUserAndNetwork() {
        lockUserAndNetwork("owner", "192.0.2.10");
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", null).admitted()).isFalse();

        Admission known = throttle.acquireLogin("owner", "192.0.2.10", device("device-1"));
        assertThat(known.admitted()).isTrue();
        assertThat(known.known()).isTrue();
        throttle.complete(known.ticket(), Outcome.SUCCESS);
        // Its success does not lift the locks for the others.
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", null).admitted()).isFalse();
    }

    @Test
    void aKnownDeviceIsNotHeldUpByTheAttemptsOfOthersInFlight() {
        for (int i = 0; i < 3; i++) {   // never completed: the username has no free slot
            assertThat(throttle.acquireLogin("owner", "203.0.113." + i, null).admitted()).isTrue();
        }
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", device("device-1")).admitted()).isTrue();
    }

    @Test
    void aKnownDeviceHasALimitOfItsOwnAndIsThenTreatedLikeAnyOther() {
        lockUserAndNetwork("owner", "192.0.2.10");
        for (int i = 0; i < 10; i++) {
            assertThat(login("owner", "192.0.2.10", "device-1", Outcome.FAILURE)).isTrue();
        }
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", device("device-1")).admitted()).isFalse();
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", device("device-2")).admitted()).isTrue();   // another device

        // Without a lock it can still sign in, only without the exemption.
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        Admission plain = throttle.acquireLogin("owner", "198.51.100.1", device("device-1"));
        assertThat(plain.admitted()).isTrue();
        assertThat(plain.known()).isFalse();

        clock.advance(Duration.ofMinutes(10));
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", device("device-1")).known()).isTrue();
    }

    @Test
    void theAttemptsOfAKnownDeviceInFlightAreBounded() {
        int known = 0;
        for (int i = 0; i < 30; i++) {
            known += throttle.acquireLogin("owner", "192.0.2.10", device("device-1")).known() ? 1 : 0;
        }
        assertThat(known).isEqualTo(10);
    }

    @Test
    void theFailuresOfAKnownDeviceCountForItsUser() {
        for (int i = 0; i < 3; i++) {
            login("owner", "192.0.2.10", "device-1", Outcome.FAILURE);
        }
        assertThat(throttle.acquireLogin("owner", "198.51.100.1", null).admitted()).isFalse();
    }

    /** One wrong password from each device; returns how many attempts were exempt. */
    private int failFromDevicesBeforeChange(int devices) {
        int known = 0;
        for (int i = 0; i < devices; i++) {
            Admission a = throttle.acquireLogin("owner", "192.0.2.10", deviceBeforeChange("before-" + i));
            known += a.known() ? 1 : 0;
            throttle.complete(a.ticket(), Outcome.FAILURE);
        }
        return known;
    }

    @Test
    void devicesFromBeforeAnAccountChangeShareOneLimit(CapturedOutput out) {
        lockUserAndNetwork("owner", "192.0.2.10");
        assertThat(failFromDevicesBeforeChange(100)).isEqualTo(30);
        assertThat(out.getAll())
                .contains("Login throttle: known devices from before an account change locked for 900 s after 30");

        // A device from after the change and the devices of another user are not affected.
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", device("after")).known()).isTrue();
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", new KnownDevice("x", 8, true)).known()).isTrue();
        clock.advance(Duration.ofMinutes(15).plusSeconds(1));
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", deviceBeforeChange("before-1")).known()).isTrue();
    }

    @Test
    void devicesFromBeforeAnAccountChangeShareTheLimitInParallel() throws Exception {
        lockUserAndNetwork("owner", "192.0.2.10");
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService threads = Executors.newFixedThreadPool(32)) {
            List<Future<Boolean>> attempts = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                String id = "before-" + i;
                attempts.add(threads.submit(() -> {
                    start.await();
                    Admission a = throttle.acquireLogin("owner", "192.0.2.10", deviceBeforeChange(id));
                    throttle.complete(a.ticket(), Outcome.FAILURE);
                    return a.known();
                }));
            }
            start.countDown();
            int known = 0;
            for (Future<Boolean> attempt : attempts) {
                known += attempt.get() ? 1 : 0;
            }
            assertThat(known).isEqualTo(30);
        }
    }

    @Test
    void attemptsInFlightUseTheSharedLimitOfTheDevicesBeforeAChange() {
        int known = 0;
        for (int i = 0; i < 100; i++) {   // never completed
            known += throttle.acquireLogin("owner", "192.0.2.10", deviceBeforeChange("before-" + i)).known() ? 1 : 0;
        }
        assertThat(known).isEqualTo(30);
    }

    @Test
    void aDeviceFromBeforeAChangeStillHasItsOwnLimit() {
        lockUserAndNetwork("owner", "192.0.2.10");
        for (int i = 0; i < 20; i++) {
            assertThat(login("owner", "192.0.2.10", deviceBeforeChange("before"), Outcome.FAILURE)).isEqualTo(i < 10);
        }
        assertThat(failFromDevicesBeforeChange(100)).isEqualTo(20);
    }

    @Test
    void aSuccessDoesNotResetTheSharedLimitOfTheDevicesBeforeAChange() {
        lockUserAndNetwork("owner", "192.0.2.10");
        assertThat(failFromDevicesBeforeChange(29)).isEqualTo(29);
        assertThat(login("owner", "192.0.2.10", deviceBeforeChange("other"), Outcome.SUCCESS)).isTrue();
        assertThat(failFromDevicesBeforeChange(29)).isEqualTo(1);
    }

    @Test
    void withoutTheExemptionADeviceFromBeforeAChangeSignsInLikeAnyOther(CapturedOutput out) {
        props.setUser(new LoginThrottleProperties.Limits(100, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        failFromDevicesBeforeChange(30);
        for (int i = 0; i < 20; i++) {
            Admission a = throttle.acquireLogin("owner", "198.51.100." + i, deviceBeforeChange("before"));
            assertThat(a.admitted()).isTrue();
            assertThat(a.known()).isFalse();
            throttle.complete(a.ticket(), Outcome.FAILURE);
        }
        // Nothing of it is counted on the device, and an attempt that was admitted is not reported as rejected.
        assertThat(throttle.peek("device", "before")).isNull();
        throttle.purgeExpired();
        assertThat(out.getAll()).doesNotContain("Login throttle: rejected");
    }

    @Test
    void aSuccessResetsTheCountOfTheDevice() {
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < 9; i++) {
                login("owner", "192.0.2.10", "device-1", Outcome.FAILURE);
            }
            login("owner", "192.0.2.10", "device-1", Outcome.SUCCESS);
        }
        assertThat(throttle.acquireLogin("owner", "192.0.2.10", device("device-1")).known()).isTrue();
    }

    @Test
    void inFlightAttemptsCountTowardsTheHardBound() {
        List<Admission> open = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            Admission a = throttle.acquireLogin("owner", "203.0.113." + i, null);
            assertThat(a.admitted()).isTrue();
            open.add(a);
        }
        assertThat(throttle.acquireLogin("owner", "203.0.113.9", null).admitted()).isFalse();
        open.forEach(a -> throttle.complete(a.ticket(), Outcome.SUCCESS));
        assertThat(throttle.acquireLogin("owner", "203.0.113.9", null).admitted()).isTrue();
    }

    @Test
    void parallelAttemptsNeverExceedTheBound() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            String ip = "203.0.113." + i;
            results.add(pool.submit(() -> {
                start.await();
                return throttle.acquireLogin("owner", ip, null).admitted();   // never completed: all stay in flight
            }));
        }
        start.countDown();
        int admitted = 0;
        for (Future<Boolean> f : results) {
            admitted += f.get() ? 1 : 0;
        }
        pool.shutdown();
        assertThat(admitted).isEqualTo(3);
    }

    @Test
    void successDuringAnotherInFlightAttemptKeepsTheBookkeeping() {
        Admission first = throttle.acquireLogin("owner", "203.0.113.1", null);
        Admission second = throttle.acquireLogin("owner", "203.0.113.2", null);
        throttle.complete(first.ticket(), Outcome.SUCCESS);
        throttle.complete(second.ticket(), Outcome.FAILURE);
        throttle.complete(second.ticket(), Outcome.FAILURE);   // a second completion of a ticket is ignored
        assertThat(throttle.peek("user", "owner").inFlight()).isZero();
        assertThat(throttle.peek("user", "owner").failures()).isEqualTo(1);
    }

    @Test
    void completionAfterClearDoesNotRecreateEntries() {
        Admission a = throttle.acquireLogin("owner", "203.0.113.1", null);
        throttle.clear();
        throttle.complete(a.ticket(), Outcome.FAILURE);
        assertThat(throttle.trackedEntries()).isZero();
    }

    @Test
    void ipv6AddressesAreAggregatedToTheirSlash64() {
        for (int i = 1; i <= 5; i++) {
            login("user" + i, "2001:db8:1:2::" + i, Outcome.FAILURE);
        }
        assertThat(throttle.acquireLogin("fresh", "2001:db8:1:2:ffff::1", null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("fresh", "2001:db8:1:3::1", null).admitted()).isTrue();
    }

    /** Failed logins of ever new usernames, one after the other; returns how many were admitted. */
    private int sprayFrom(int networks, IntFunction<String> address, int perNetwork) {
        int admitted = 0;
        for (int n = 0; n < networks; n++) {
            for (int i = 0; i < perNetwork; i++) {
                admitted += login("name-" + n + "-" + i, address.apply(n), Outcome.FAILURE) ? 1 : 0;
            }
        }
        return admitted;
    }

    @Test
    void aSlash56HasATotalBound() {
        assertThat(sprayFrom(256, n -> "2001:db8:1:" + Integer.toHexString(n) + "::1", 5)).isEqualTo(40);
        Admission rejected = throttle.acquireLogin("fresh", "2001:db8:1:ff::1", null);
        assertThat(rejected.admitted()).isFalse();
        assertThat(rejected.retryAfter()).isEqualTo(Duration.ofMinutes(15));
        assertThat(throttle.acquireLogin("fresh", "2001:db8:1:100::1", null).admitted()).isTrue();   // the next /56
        clock.advance(Duration.ofMinutes(15).plusSeconds(1));
        assertThat(throttle.acquireLogin("fresh", "2001:db8:1:ff::1", null).admitted()).isTrue();
    }

    @Test
    void aSlash48HasATotalBoundOfItsLimitPlusOneForEachSlash56(CapturedOutput out) {
        // 256 networks /56 with 5 attempts each. The first 24 use up the limit of 120, every later one gets 1 attempt.
        int admitted = sprayFrom(256, n -> "2001:db8:1:" + Integer.toHexString(n << 8) + "::1", 5);
        assertThat(admitted).isEqualTo(120 + 256 - 24);
        assertThat(out.getAll()).contains("Login throttle: client network (/48) in strict mode for 900 s");
        // Another round from other /64 networks of the same /56 networks adds nothing.
        assertThat(sprayFrom(256, n -> "2001:db8:1:" + Integer.toHexString((n << 8) + 1) + "::1", 5)).isZero();
        assertThat(throttle.acquireLogin("fresh", "2001:db8:2::1", null).admitted()).isTrue();   // the next /48
    }

    @Test
    void aSlash56WithoutFailuresIsStillAdmittedInStrictMode() {
        sprayFrom(24, n -> "2001:db8:1:" + Integer.toHexString(n << 8) + "::1", 5);
        assertThat(login("owner", "2001:db8:1:ff00::1", Outcome.SUCCESS)).isTrue();
        assertThat(login("owner", "2001:db8:1:ff00::1", Outcome.SUCCESS)).isTrue();
    }

    @Test
    void aKnownDevicePassesTheLimitsOfItsIpv6Networks() {
        sprayFrom(256, n -> "2001:db8:1:" + Integer.toHexString(n << 8) + "::1", 5);
        assertThat(throttle.acquireLogin("owner", "2001:db8:1:100::9", null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("owner", "2001:db8:1:100::9", device("device-1")).admitted()).isTrue();
    }

    @Test
    void ipv4AddressesHaveNoWiderKeys() {
        login("owner", "203.0.113.1", Outcome.FAILURE);
        assertThat(throttle.trackedEntries()).isEqualTo(2);   // username and address
    }

    private boolean passwordCheck(long userId, Outcome outcome) {
        Admission a = throttle.acquirePasswordCheck(userId);
        if (a.admitted()) {
            throttle.complete(a.ticket(), outcome);
        }
        return a.admitted();
    }

    @Test
    void thePasswordChangeLocksPerUserAndApartFromTheLogin() {
        for (int i = 0; i < 10; i++) {
            assertThat(passwordCheck(7, Outcome.FAILURE)).isTrue();
        }
        Admission locked = throttle.acquirePasswordCheck(7);
        assertThat(locked.admitted()).isFalse();
        assertThat(locked.retryAfter()).isEqualTo(Duration.ofMinutes(5));
        assertThat(passwordCheck(8, Outcome.SUCCESS)).isTrue();
        assertThat(login("owner", "203.0.113.1", Outcome.SUCCESS)).isTrue();
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertThat(passwordCheck(7, Outcome.SUCCESS)).isTrue();
    }

    @Test
    void aCorrectCurrentPasswordResetsTheCount() {
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < 9; i++) {
                assertThat(passwordCheck(7, Outcome.FAILURE)).isTrue();
            }
            assertThat(passwordCheck(7, Outcome.SUCCESS)).isTrue();
        }
    }

    @Test
    void missingIpOnlyUsesTheUsernameKey() {
        for (int i = 0; i < 3; i++) {
            login("owner", null, Outcome.FAILURE);
        }
        assertThat(throttle.acquireLogin("owner", null, null).admitted()).isFalse();
        assertThat(throttle.acquireLogin("other", null, null).admitted()).isTrue();
    }

    @Test
    void hugeUsernamesAreStoredAsFixedSizeKeys() {
        String huge = "x".repeat(1_000_000);
        assertThat(throttle.key("user", huge)).isEqualTo(throttle.key("user", huge));
        assertThat(throttle.key("user", huge)).isNotEqualTo(throttle.key("user", huge + "y"));
        // Salted per process: another instance places the same input elsewhere.
        assertThat(newThrottle(props).key("user", "owner")).isNotEqualTo(throttle.key("user", "owner"));
        assertThat(LoginThrottle.Key.class.getRecordComponents()).hasSize(4);   // four longs, whatever the input
    }

    @Test
    void fullMapOfLockedEntriesSendsNewKeysToBoundedOverflowShards() {
        props.setMaxEntries(4);
        props.setUser(new LoginThrottleProperties.Limits(1, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        props.setIp(new LoginThrottleProperties.Limits(1000, Duration.ofMinutes(15), Duration.ofMinutes(15)));
        for (int i = 0; i < 4; i++) {
            login("locked" + i, null, Outcome.FAILURE);
        }
        assertThat(login("new-user", null, Outcome.FAILURE)).isTrue();          // counted on its shard
        int shard = throttle.overflowShard("user", "new-user");
        assertThat(throttle.peekOverflow("user", shard)).isNotNull();
        String sameShard = otherUsername(shard, true);
        // The shard is bounded (max 1 failure per 60 s window): fast reject, no lock, Retry-After <= 60 s.
        Admission same = throttle.acquireLogin(sameShard, null, null);
        assertThat(same.admitted()).isFalse();
        assertThat(same.retryAfter()).isLessThanOrEqualTo(Duration.ofSeconds(60));
        assertThat(throttle.peekOverflow("user", shard).lockedAt(clock.millis())).isFalse();
        // A flood on one shard cannot reject a new user on another shard.
        assertThat(login(otherUsername(shard, false), "198.51.100.200", Outcome.SUCCESS)).isTrue();
        clock.advance(Duration.ofSeconds(61));
        assertThat(throttle.acquireLogin(sameShard, null, null).admitted()).isTrue();   // the short window ended
        for (int i = 0; i < 4; i++) {
            assertThat(throttle.acquireLogin("locked" + i, null, null).admitted()).isFalse();
        }
    }

    private String otherUsername(int shard, boolean same) {
        for (int i = 0; ; i++) {
            String candidate = "candidate" + i;
            if ((throttle.overflowShard("user", candidate) == shard) == same) {
                return candidate;
            }
        }
    }

    @Test
    void aSuccessNeverResetsAnOverflowShard() {
        props.setMaxEntries(4);
        props.setUser(new LoginThrottleProperties.Limits(2, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        for (int i = 0; i < 4; i++) {   // fill the table with locked entries
            login("locked" + i, null, Outcome.FAILURE);
            login("locked" + i, null, Outcome.FAILURE);
        }
        int shard = throttle.overflowShard("user", "guess-a");
        login("guess-a", null, Outcome.FAILURE);
        login(otherUsername(shard, true), null, Outcome.SUCCESS);   // a valid account on the same shard
        assertThat(throttle.peekOverflow("user", shard).failures()).isEqualTo(1);
        login("guess-a", null, Outcome.FAILURE);
        assertThat(throttle.peekOverflow("user", shard).failures()).isEqualTo(2);
        assertThat(throttle.peekOverflow("user", shard).lockedAt(clock.millis())).isFalse();   // never locks
        assertThat(throttle.acquireLogin("guess-a", null, null).admitted()).isFalse();             // but bounded
    }

    @Test
    void fullScanFindsAnEvictableEntryOutsideTheSample() {
        throttle.setEvictionSample(0);   // the sample finds nothing: only the full scan can make room
        props.setMaxEntries(40);
        props.setUser(new LoginThrottleProperties.Limits(1, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        for (int i = 0; i < 39; i++) {
            login("locked" + i, null, Outcome.FAILURE);   // locked: never evictable
        }
        Admission open = throttle.acquireLogin("in-flight-free", null, null);   // the 40th entry, then idle-able
        props.setUser(new LoginThrottleProperties.Limits(5, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        throttle.complete(open.ticket(), Outcome.FAILURE);   // 1 failure, not locked: the only evictable one
        login("newcomer", null, Outcome.FAILURE);
        assertThat(throttle.fullScans()).isEqualTo(1);
        assertThat(throttle.peek("user", "newcomer")).isNotNull();   // tracked under its own key
    }

    @Test
    void fullMapEvictsAnUnlockedEntry() {
        props.setMaxEntries(4);
        for (int i = 0; i < 4; i++) {
            login("one-failure" + i, null, Outcome.FAILURE);
        }
        login("new-user", null, Outcome.FAILURE);
        assertThat(throttle.peek("user", "new-user")).isNotNull();
        assertThat(throttle.trackedEntries()).isLessThanOrEqualTo(4);
    }

    @Test
    void purgeRemovesExpiredEntries() {
        login("owner", "203.0.113.1", Outcome.FAILURE);
        client("device-service", "203.0.113.1", "wrong", Outcome.FAILURE);
        clock.advance(Duration.ofMinutes(16));
        throttle.purgeExpired();
        assertThat(throttle.trackedEntries()).isZero();
    }

    @Test
    void lockWarningNamesNeitherUsernameNorIp(CapturedOutput out) {
        for (int i = 0; i < 3; i++) {
            login("secret-looking-name", "203.0.113.77", Outcome.FAILURE);
        }
        assertThat(out.getAll()).contains("Login throttle: username locked for 300 s after 3 failed attempts")
                .doesNotContain("secret-looking-name").doesNotContain("203.0.113.77");
    }

    @Test
    void clientLocksPerIpAndClientId() {
        for (int i = 0; i < 3; i++) {
            assertThat(client("device-service", "203.0.113.1", "wrong", Outcome.FAILURE)).isTrue();
        }
        Admission locked = throttle.acquireClient("device-service", "203.0.113.1", "right");
        assertThat(locked.admitted()).isFalse();
        assertThat(locked.retryAfter()).isEqualTo(Duration.ofMinutes(5));
        assertThat(client("device-service", "198.51.100.1", "right", Outcome.SUCCESS)).isTrue();   // other IP
        assertThat(client("furchert-ch", "203.0.113.1", "right", Outcome.SUCCESS)).isTrue();      // other client
    }

    @Test
    void clientConcurrencyIsBoundedUntilTheSecretIsKnown() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            results.add(pool.submit(() -> {
                start.await();
                return throttle.acquireClient("furchert-ch", "10.42.0.5", "guess").admitted();
            }));
        }
        start.countDown();
        int admitted = 0;
        for (Future<Boolean> f : results) {
            admitted += f.get() ? 1 : 0;
        }
        pool.shutdown();
        assertThat(admitted).isEqualTo(3);
        throttle.clear();
        assertThat(client("furchert-ch", "10.42.0.5", "right", Outcome.SUCCESS)).isTrue();
        for (int i = 0; i < 20; i++) {   // a known secret is never bounded
            assertThat(throttle.acquireClient("furchert-ch", "10.42.0.5", "right").admitted()).isTrue();
        }
    }

    @Test
    void rotatingTheSourceIpPutsTheClientIntoStrictMode(CapturedOutput out) {
        // Five failures, each from a fresh (forged) IP: no per-source key locks, but the client id counts them all.
        for (int i = 0; i < 5; i++) {
            assertThat(client("device-service", "10.99.0." + i, "guess" + i, Outcome.FAILURE)).isTrue();
        }
        assertThat(out.getAll()).contains("Login throttle: client 'device-service' in strict mode for 300 s");
        // Strict mode: a new source gets exactly one failed attempt.
        assertThat(client("device-service", "10.99.1.1", "guess", Outcome.FAILURE)).isTrue();
        assertThat(throttle.acquireClient("device-service", "10.99.1.1", "guess").admitted()).isFalse();
        // A clean source is never rejected, so the working client still gets in, and a known secret too.
        assertThat(client("device-service", "10.42.0.9", "right", Outcome.SUCCESS)).isTrue();
        assertThat(throttle.acquireClient("device-service", "10.99.1.1", "right").admitted()).isTrue();
        // Strict mode ends after its duration.
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertThat(client("device-service", "10.99.2.1", "guess", Outcome.FAILURE)).isTrue();
        assertThat(throttle.acquireClient("device-service", "10.99.2.1", "guess").admitted()).isTrue();
    }

    @Test
    void overflowShardsAreNeverUnbounded() {
        props.setMaxEntries(4);
        props.setUser(new LoginThrottleProperties.Limits(1, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        props.setIp(new LoginThrottleProperties.Limits(1000, Duration.ofMinutes(15), Duration.ofMinutes(15)));
        for (int i = 0; i < 4; i++) {
            login("locked" + i, null, Outcome.FAILURE);
        }
        props.setUser(new LoginThrottleProperties.Limits(3, Duration.ofMinutes(15), Duration.ofMinutes(5)));
        int shard = throttle.overflowShard("user", "flood");
        int admitted = 0;
        int tried = 0;
        for (int i = 0; tried < 50; i++) {   // parallel attempts on one shard, never completed
            String name = "flood" + i;
            if (throttle.overflowShard("user", name) == shard) {
                admitted += throttle.acquireLogin(name, null, null).admitted() ? 1 : 0;
                tried++;
            }
        }
        assertThat(admitted).isLessThanOrEqualTo(3);
    }

    @Test
    void strictModeRejectsButNeverLocks() {
        for (int i = 0; i < 5; i++) {
            client("device-service", "10.99.0." + i, "guess" + i, Outcome.FAILURE);
        }
        client("device-service", "10.99.1.1", "guess", Outcome.FAILURE);
        Admission rejected = throttle.acquireClient("device-service", "10.99.1.1", "guess");
        assertThat(rejected.admitted()).isFalse();
        assertThat(rejected.retryAfter()).isGreaterThan(Duration.ofMinutes(4));   // until its window ends
        assertThat(throttle.peek("client", "10.99.1.1|device-service").lockedAt(clock.millis())).isFalse();
    }

    @Test
    void strictModeAllowsOneAttemptAtATimePerSource() {
        for (int i = 0; i < 5; i++) {
            client("device-service", "10.99.0." + i, "guess" + i, Outcome.FAILURE);
        }
        assertThat(throttle.acquireClient("device-service", "10.42.0.30", "right").admitted()).isTrue();
        assertThat(throttle.acquireClient("device-service", "10.42.0.30", "right").admitted()).isFalse();
    }

    @Test
    void aFullClientTableOnlyRejectsSourcesOnFloodedShards() {
        throttle.setClientCapacity(4);
        for (int c = 0; c < 4; c++) {   // fill the per-source table with locked entries
            for (int i = 0; i < 3; i++) {
                client("other" + c, "10.98.0." + c, "guess", Outcome.FAILURE);
            }
        }
        // The attacker floods the overflow shard of its own sources (it cannot pick the victim's shard).
        int flooded = throttle.overflowShard("client", "10.97.0.0|claude-mcp-hub");
        int sent = 0;
        for (int i = 0; sent < 60; i++) {
            String ip = "10.97." + (i / 256) + "." + (i % 256);
            if (throttle.overflowShard("client", ip + "|claude-mcp-hub") == flooded) {
                client("claude-mcp-hub", ip, "guess", Outcome.FAILURE);
                sent++;
            }
        }
        int otherShards = 0;
        for (int i = 0; i < 200; i++) {
            String ip = "160.79.104." + i;
            if (throttle.overflowShard("client", ip + "|claude-mcp-hub") == flooded) {
                continue;
            }
            Admission a = throttle.acquireClient("claude-mcp-hub", ip, "the-real-secret");
            assertThat(a.admitted()).isTrue();   // a victim on another shard is never rejected
            throttle.complete(a.ticket(), Outcome.NONE);
            otherShards++;
        }
        assertThat(otherShards).isGreaterThan(150);
    }

    @Test
    void aCleanSourceOnAFloodedShardIsStillAdmittedInStrictMode() {
        throttle.setClientCapacity(4);
        for (int c = 0; c < 4; c++) {   // fill the per-source table with locked entries
            for (int i = 0; i < 3; i++) {
                client("other" + c, "10.98.0." + c, "guess", Outcome.FAILURE);
            }
        }
        for (int i = 0; i < 5; i++) {   // strict mode for the hub (client id max 5)
            client("claude-mcp-hub", "10.96.0." + i, "guess", Outcome.FAILURE);
        }
        // One failure on the shard of a victim source: below the shard bound (client max 3).
        String victim = "160.79.104.10";
        int shard = throttle.overflowShard("client", victim + "|claude-mcp-hub");
        for (int i = 0; ; i++) {
            String ip = "10.95." + (i / 256) + "." + (i % 256);
            if (throttle.overflowShard("client", ip + "|claude-mcp-hub") == shard) {
                client("claude-mcp-hub", ip, "guess", Outcome.FAILURE);
                break;
            }
        }
        assertThat(throttle.acquireClient("claude-mcp-hub", victim, "the-real-secret").admitted()).isTrue();
    }

    @Test
    void successesDoNotResetTheAllSourcesCount() {
        for (int i = 0; i < 4; i++) {
            client("furchert-ch", "10.99.0." + i, "guess", Outcome.FAILURE);
            client("furchert-ch", "10.42.0.5", "right", Outcome.SUCCESS);   // busy legitimate traffic
        }
        assertThat(throttle.peek("client-id", "furchert-ch").failures()).isEqualTo(4);
    }

    @Test
    void aRotatedSecretLosesItsExemption() {
        assertThat(client("device-service", "10.42.0.7", "old", Outcome.SUCCESS)).isTrue();
        // The client's secret was rotated: the old secret now fails, and stops being exempt.
        assertThat(client("device-service", "10.42.0.7", "old", Outcome.FAILURE)).isTrue();
        for (int i = 0; i < 2; i++) {
            client("device-service", "10.42.0.7", "old", Outcome.FAILURE);
        }
        assertThat(throttle.acquireClient("device-service", "10.42.0.7", "old").admitted()).isFalse();
    }

    @Test
    void rejectionsAreReportedAsCountsOnly(CapturedOutput out) {
        for (int i = 0; i < 3; i++) {
            login("secret-looking-name", "203.0.113.77", Outcome.FAILURE);
        }
        for (int i = 0; i < 4; i++) {
            throttle.acquireLogin("secret-looking-name", "203.0.113.78", null);
        }
        throttle.purgeExpired();
        assertThat(out.getAll()).contains("Login throttle: rejected 4 attempts since the last report")
                .contains("username: 4 locked").doesNotContain("secret-looking-name").doesNotContain("203.0.113.7");
    }

    @Test
    void aKnownClientSecretPassesItsOwnLock(CapturedOutput out) {
        assertThat(client("claude-mcp-hub", "160.79.104.10", "the-real-secret", Outcome.SUCCESS)).isTrue();
        for (int i = 0; i < 3; i++) {
            client("claude-mcp-hub", "160.79.104.10", "guess" + i, Outcome.FAILURE);
        }
        assertThat(throttle.acquireClient("claude-mcp-hub", "160.79.104.10", "guess-again").admitted()).isFalse();
        assertThat(throttle.acquireClient("claude-mcp-hub", "160.79.104.10", "the-real-secret").admitted()).isTrue();
        assertThat(out.getAll()).contains("Login throttle: client 'claude-mcp-hub' locked")
                .doesNotContain("the-real-secret").doesNotContain("guess").doesNotContain("160.79.104.10");
    }

    @Test
    void aKnownClientSecretIsNotHeldUpByTheAttemptsOfOthersInFlight() {
        client("claude-mcp-hub", "160.79.104.10", "the-real-secret", Outcome.SUCCESS);
        for (int i = 0; i < 3; i++) {   // never completed
            assertThat(throttle.acquireClient("claude-mcp-hub", "160.79.104.10", "guess").admitted()).isTrue();
        }
        assertThat(throttle.acquireClient("claude-mcp-hub", "160.79.104.10", "guess").admitted()).isFalse();
        assertThat(throttle.acquireClient("claude-mcp-hub", "160.79.104.10", "the-real-secret").admitted()).isTrue();
    }

    @Test
    void afterManyRejectionsWithinOneLockAKnownSecretIsRejectedLikeAnyOther() {
        String shared = "160.79.104.10";
        client("claude-mcp-hub", "10.42.0.7", "the-real-secret", Outcome.SUCCESS);
        for (int i = 0; i < 3; i++) {
            client("claude-mcp-hub", shared, "guess" + i, Outcome.FAILURE);
        }
        for (int i = 0; i < 999; i++) {
            assertThat(throttle.acquireClient("claude-mcp-hub", shared, "guess" + i).admitted()).isFalse();
        }
        assertThat(client("claude-mcp-hub", shared, "the-real-secret", Outcome.SUCCESS)).isTrue();
        throttle.acquireClient("claude-mcp-hub", shared, "guess");   // the 1000th

        Admission right = throttle.acquireClient("claude-mcp-hub", shared, "the-real-secret");
        Admission wrong = throttle.acquireClient("claude-mcp-hub", shared, "guess");
        assertThat(right).isEqualTo(wrong);
        assertThat(right.retryAfter()).isEqualTo(Duration.ofMinutes(5));
        // Every other network is unaffected, and the pair opens again with the end of the lock.
        assertThat(client("claude-mcp-hub", "160.79.104.11", "the-real-secret", Outcome.SUCCESS)).isTrue();
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertThat(client("claude-mcp-hub", shared, "the-real-secret", Outcome.SUCCESS)).isTrue();
    }

    @Test
    void rejectionsWithoutALockOnlyCountWhileThePairIsFull() {
        String shared = "160.79.104.10";
        client("claude-mcp-hub", "10.42.0.7", "the-real-secret", Outcome.SUCCESS);
        List<Admission> inFlight = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            inFlight.add(throttle.acquireClient("claude-mcp-hub", shared, "guess"));
        }
        for (int i = 0; i < 1000; i++) {
            assertThat(throttle.acquireClient("claude-mcp-hub", shared, "guess").admitted()).isFalse();
        }
        assertThat(throttle.acquireClient("claude-mcp-hub", shared, "the-real-secret").admitted()).isFalse();

        throttle.complete(inFlight.getFirst().ticket(), Outcome.NONE);
        assertThat(throttle.acquireClient("claude-mcp-hub", shared, "the-real-secret").admitted()).isTrue();
    }

    @Test
    void theRejectionsInStrictModeAreCountedAsWell() {
        String shared = "160.79.104.10";
        client("claude-mcp-hub", "10.42.0.7", "the-real-secret", Outcome.SUCCESS);
        for (int i = 0; i < 5; i++) {
            client("claude-mcp-hub", "10.96.0." + i, "guess", Outcome.FAILURE);
        }
        client("claude-mcp-hub", shared, "guess", Outcome.FAILURE);
        for (int i = 0; i < 1000; i++) {
            assertThat(throttle.acquireClient("claude-mcp-hub", shared, "guess" + i).admitted()).isFalse();
        }
        assertThat(throttle.acquireClient("claude-mcp-hub", shared, "the-real-secret").admitted()).isFalse();
    }

    @Test
    void everyTableIsBounded() {
        props.setMaxEntries(50);
        throttle.setClientCapacity(50);
        for (int i = 0; i < 2000; i++) {
            String v6 = "2001:db8:" + Integer.toHexString(i) + "::1";
            login("name" + i, v6, new KnownDevice("device" + i, i, true), Outcome.FAILURE);
            passwordCheck(i, Outcome.FAILURE);
            client("client" + i, v6, "guess", Outcome.FAILURE);
        }
        assertThat(throttle.trackedEntries()).isLessThanOrEqualTo(9 * (50 + LoginThrottle.OVERFLOW_SHARDS));
    }

    @Test
    void disabledThrottleAdmitsEverything() {
        props.setEnabled(false);
        for (int i = 0; i < 10; i++) {
            assertThat(login("owner", "203.0.113.1", Outcome.FAILURE)).isTrue();
        }
        assertThat(throttle.trackedEntries()).isZero();
    }

    @Test
    void onlyCredentialFailuresCount() {
        UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.unauthenticated("owner", "pw");
        assertThat(LoginThrottle.outcomeOf(new AuthenticationFailureBadCredentialsEvent(token,
                new BadCredentialsException("x")))).isEqualTo(Outcome.FAILURE);
        assertThat(LoginThrottle.outcomeOf(new AuthenticationFailureDisabledEvent(token,
                new DisabledException("x")))).isEqualTo(Outcome.FAILURE);
        assertThat(LoginThrottle.outcomeOf(new AuthenticationFailureServiceExceptionEvent(token,
                new AuthenticationServiceException("db down")))).isEqualTo(Outcome.NONE);
    }
}
