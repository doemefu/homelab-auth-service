package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.repository.LoginEventOutboxRepository;
import ch.furchert.homelab.auth.security.UsernameHmac;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(OutputCaptureExtension.class)
class LoginEventRecorderTest {

    private final AccountNames names = mock(AccountNames.class);
    private final AtomicLong nanos = new AtomicLong();

    private static LoginEvent event() {
        return event(LoginEvent.FAILURE, "alice");
    }

    private static LoginEvent event(String outcome, String username) {
        return event(outcome, username, "203.0.113.7");
    }

    private static LoginEvent event(String outcome, String username, String ip) {
        return new LoginEvent(UUID.randomUUID(), Instant.now(), outcome, ip, "cf-connecting-ip",
                username, LoginEvent.SUCCESS.equals(outcome) ? username : null, "Mozilla/5.0 TestAgent");
    }

    private static LoginEventProperties properties() {
        LoginEventProperties props = new LoginEventProperties();
        props.setHmacKey("0123456789abcdef0123456789abcdef");
        return props;
    }

    private LoginEventRecorder recorder(LoginEventOutboxRepository repo, LoginEventProperties props) {
        return new LoginEventRecorder(repo, names, new UsernameHmac(props), props, nanos::get);
    }

    /** Submits one event and returns the username hash it is stored with. */
    private String storedHash(LoginEvent event) throws Exception {
        return storedHash(event, names);
    }

    private String storedHash(LoginEvent event, AccountNames accountNames) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventProperties props = properties();
        LoginEventRecorder recorder =
                new LoginEventRecorder(repo, accountNames, new UsernameHmac(props), props, nanos::get);
        recorder.submit(event);
        recorder.shutdown();
        ArgumentCaptor<String> hash = ArgumentCaptor.forClass(String.class);
        verify(repo).insert(eq(event), hash.capture());
        return hash.getValue();
    }

    @Test
    void fullQueueDropsEventsWithoutThrowing() throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        doAnswer(inv -> {
            started.countDown();
            release.await(5, TimeUnit.SECONDS);
            return null;
        }).when(repo).insert(any(), any());
        LoginEventProperties props = properties();
        props.setQueueCapacity(1);
        LoginEventRecorder recorder = recorder(repo, props);

        recorder.submit(event());                       // runs, blocks in insert
        assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
        recorder.submit(event());                       // queued (capacity 1)
        assertThatCode(() -> {
            recorder.submit(event());                   // dropped
            recorder.submit(event());                   // dropped
        }).doesNotThrowAnyException();

        release.countDown();
        recorder.shutdown();
        verify(repo, times(2)).insert(any(), any());
    }

    @Test
    void insertFailureIsSwallowed() throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        doThrow(new IllegalStateException("db down")).when(repo).insert(any(), any());
        LoginEventRecorder recorder = recorder(repo, properties());

        assertThatCode(() -> recorder.submit(event())).doesNotThrowAnyException();
        recorder.shutdown();
        verify(repo, timeout(2000)).insert(any(), any());
    }

    /** An IPv4 address of its own for every {@code i} below 65536. */
    private static String ip(int i) {
        return "10.0." + i / 256 + "." + i % 256;
    }

    private static void verifyStored(LoginEventOutboxRepository repo, int times, String outcome, String username) {
        verify(repo, times(times)).insert(
                argThat(e -> outcome.equals(e.outcome()) && username.equals(e.username())), any());
    }

    @Test
    void floodFromOneNetworkLeavesOtherNetworksAndSuccessesRecorded(CapturedOutput output) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventRecorder recorder = recorder(repo, properties());
        for (int i = 0; i < 500; i++) {
            recorder.submit(event(LoginEvent.FAILURE, "flood", "2001:db8:0:1::" + Integer.toHexString(i + 1)));
        }
        recorder.submit(event(LoginEvent.FAILURE, "other", "198.51.100.1"));
        recorder.submit(event(LoginEvent.LOCKED, "locked", "198.51.100.2"));
        recorder.submit(event(LoginEvent.SUCCESS, "alice", "2001:db8:0:1::1"));
        nanos.addAndGet(LoginEventRecorder.DROP_WARN_INTERVAL_NANOS);
        for (int i = 0; i < 31; i++) {
            recorder.submit(event(LoginEvent.FAILURE, "later", "2001:db8:0:1::1"));
        }
        recorder.shutdown();

        verifyStored(repo, 60, LoginEvent.FAILURE, "flood");     // the burst
        verifyStored(repo, 30, LoginEvent.FAILURE, "later");     // one minute of refill
        verifyStored(repo, 1, LoginEvent.FAILURE, "other");
        verifyStored(repo, 1, LoginEvent.LOCKED, "locked");
        verifyStored(repo, 1, LoginEvent.SUCCESS, "alice");
        // The first drop is logged at once, the other 439 with the next one after the interval.
        assertThat(output).contains("interval: 1 over a network budget, 0 over the account")
                .contains("interval: 440 over a network budget, 0 over the account")
                .doesNotContain("flood").doesNotContain("2001:db8").doesNotContain("TestAgent");
    }

    @Test
    void floodOfUnknownNamesLeavesExistingAccountsAndSuccessesRecorded(CapturedOutput output) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventProperties props = properties();
        props.setQueueCapacity(10_000);     // this test is about the budgets, not about the speed of the queue
        when(names.contains("alice")).thenReturn(true);
        LoginEventRecorder recorder = recorder(repo, props);
        for (int i = 0; i < 3000; i++) {
            recorder.submit(event(LoginEvent.FAILURE, "nobody", ip(i)));
            if (i % 30 == 0) {
                recorder.submit(event(LoginEvent.FAILURE, "alice", ip(10_000 + i)));
                recorder.submit(event(LoginEvent.LOCKED, "locked", ip(20_000 + i)));
                recorder.submit(event(LoginEvent.SUCCESS, "alice", ip(i)));
            }
        }
        recorder.shutdown();

        verifyStored(repo, 300, LoginEvent.FAILURE, "nobody");
        verifyStored(repo, 100, LoginEvent.FAILURE, "alice");
        verifyStored(repo, 100, LoginEvent.LOCKED, "locked");
        verifyStored(repo, 100, LoginEvent.SUCCESS, "alice");
        assertThat(output).contains("0 over the account budget, 1 over the budget for unknown names, 0 because");
    }

    @Test
    void existingAccountsHaveTheirOwnBudgetAndSuccessesHaveNone() throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventProperties props = properties();
        props.setQueueCapacity(10_000);
        when(names.contains("alice")).thenReturn(true);
        LoginEventRecorder recorder = recorder(repo, props);
        for (int i = 0; i < 1000; i++) {
            recorder.submit(event(LoginEvent.FAILURE, "alice", ip(i)));
            recorder.submit(event(LoginEvent.SUCCESS, "alice", ip(i)));
        }
        recorder.submit(event(LoginEvent.FAILURE, "nobody", ip(5000)));
        recorder.shutdown();

        verifyStored(repo, 300, LoginEvent.FAILURE, "alice");
        verifyStored(repo, 1000, LoginEvent.SUCCESS, "alice");
        verifyStored(repo, 1, LoginEvent.FAILURE, "nobody");
    }

    @Test
    void aQuarterOfTheQueueStaysFreeForSuccesses(CapturedOutput output) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        doAnswer(inv -> {
            started.countDown();
            release.await(5, TimeUnit.SECONDS);
            return null;
        }).when(repo).insert(any(), any());
        LoginEventProperties props = properties();
        props.setQueueCapacity(8);
        LoginEventRecorder recorder = recorder(repo, props);

        recorder.submit(event(LoginEvent.SUCCESS, "first"));     // runs, blocks in insert
        assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
        for (int i = 0; i < 20; i++) {
            recorder.submit(event());                            // 6 of the 8 slots
        }
        recorder.submit(event(LoginEvent.SUCCESS, "second"));
        recorder.submit(event(LoginEvent.SUCCESS, "third"));
        release.countDown();
        recorder.shutdown();

        verifyStored(repo, 6, LoginEvent.FAILURE, "alice");
        verifyStored(repo, 1, LoginEvent.SUCCESS, "second");
        verifyStored(repo, 1, LoginEvent.SUCCESS, "third");
        assertThat(output).contains("1 because the queue was full");
    }

    @Test
    void failureForAnAccountNameKeepsTheStableHash() throws Exception {
        when(names.contains("Alice")).thenReturn(true);
        assertThat(storedHash(event(LoginEvent.FAILURE, "Alice")))
                .isEqualTo(new UsernameHmac(properties()).hash("alice"));
    }

    @Test
    void failureForAnyOtherNameGetsARandomHash() throws Exception {
        String stable = new UsernameHmac(properties()).hash("nobody");
        String first = storedHash(event(LoginEvent.FAILURE, "nobody"));
        String second = storedHash(event(LoginEvent.FAILURE, "nobody"));
        assertThat(List.of(first, second)).allMatch(h -> h.matches("[0-9a-f]{64}"))
                .doesNotContain(stable).doesNotHaveDuplicates();
        assertThat(storedHash(event(LoginEvent.FAILURE, null))).matches("[0-9a-f]{64}");
    }

    @Test
    void failedLookupGivesARandomHashAndLogsNoName(CapturedOutput output) throws Exception {
        JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
        when(jdbcTemplate.queryForList(anyString(), eq(String.class)))
                .thenThrow(new IllegalStateException("lookup of alice failed"));
        assertThat(storedHash(event(), new AccountNames(jdbcTemplate, nanos::get))).matches("[0-9a-f]{64}")
                .isNotEqualTo(new UsernameHmac(properties()).hash("alice"));
        assertThat(output).contains("IllegalStateException").doesNotContain("alice");
    }

    @Test
    void successAndLockedNeedNoLookup() throws Exception {
        String stable = new UsernameHmac(properties()).hash("alice");
        assertThat(storedHash(event(LoginEvent.SUCCESS, "alice"))).isEqualTo(stable);
        assertThat(storedHash(event(LoginEvent.LOCKED, "alice"))).isEqualTo(stable);
        verifyNoInteractions(names);
    }

    @Test
    void lookupRunsOnTheRecorderThread() throws Exception {
        AtomicReference<String> thread = new AtomicReference<>();
        when(names.contains("alice")).thenAnswer(inv -> {
            thread.set(Thread.currentThread().getName());
            return true;
        });
        storedHash(event());
        assertThat(thread.get()).isEqualTo("login-event-recorder");
    }

    @Test
    void toStringHidesPersonalData() {
        assertThat(event().toString()).doesNotContain("203.0.113.7").doesNotContain("TestAgent")
                .doesNotContain("alice");
    }
}
