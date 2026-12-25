package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.repository.LoginEventOutboxRepository;
import ch.furchert.homelab.auth.security.UsernameHmac;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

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
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(OutputCaptureExtension.class)
class LoginEventRecorderTest {

    private final ReservedClientIds names = mock(ReservedClientIds.class);

    private static LoginEvent event() {
        return event(LoginEvent.FAILURE, "alice");
    }

    private static LoginEvent event(String outcome, String username) {
        return new LoginEvent(UUID.randomUUID(), Instant.now(), outcome, "203.0.113.7", "cf-connecting-ip",
                username, LoginEvent.SUCCESS.equals(outcome) ? username : null, "Mozilla/5.0 TestAgent");
    }

    private static LoginEventProperties properties() {
        LoginEventProperties props = new LoginEventProperties();
        props.setHmacKey("0123456789abcdef0123456789abcdef");
        return props;
    }

    private LoginEventRecorder recorder(LoginEventOutboxRepository repo, LoginEventProperties props) {
        return new LoginEventRecorder(repo, names, new UsernameHmac(props), props);
    }

    /** Submits one event and returns the username hash it is stored with. */
    private String storedHash(LoginEvent event) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventRecorder recorder = recorder(repo, properties());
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

    @Test
    void failuresFollowTheBurstAndRateWhileSuccessesAlwaysPass(CapturedOutput output) throws Exception {
        LoginEventOutboxRepository repo = mock(LoginEventOutboxRepository.class);
        LoginEventProperties props = properties();
        props.setFailureBurst(3);
        props.setFailuresPerMinute(60);
        AtomicLong nanos = new AtomicLong();
        LoginEventRecorder recorder = new LoginEventRecorder(repo, names, new UsernameHmac(props), props, nanos::get);

        for (int i = 0; i < 5; i++) {
            recorder.submit(event(i % 2 == 0 ? LoginEvent.FAILURE : LoginEvent.LOCKED, "alice"));   // 3 of 5 stored
            recorder.submit(event(LoginEvent.SUCCESS, "alice"));                                    // 5 of 5 stored
        }
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(2));
        for (int i = 0; i < 3; i++) {
            recorder.submit(event());                                                               // 2 of 3 stored
        }
        nanos.addAndGet(TimeUnit.HOURS.toNanos(1));
        for (int i = 0; i < 5; i++) {
            recorder.submit(event());                                                               // the burst again
        }
        recorder.shutdown();

        verify(repo, times(5)).insert(argThat(e -> LoginEvent.SUCCESS.equals(e.outcome())), any());
        verify(repo, times(3 + 2 + 3)).insert(argThat(e -> !LoginEvent.SUCCESS.equals(e.outcome())), any());
        // First drop at once, the other three with the next drop after the interval: counts only.
        assertThat(output).contains("Dropped 1 login event(s)").contains("Dropped 3 login event(s)")
                .doesNotContain("alice").doesNotContain("203.0.113.7").doesNotContain("TestAgent");
    }

    @Test
    void failureForAnAccountNameKeepsTheStableHash() throws Exception {
        when(names.isUsernameTaken("Alice")).thenReturn(true);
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
        when(names.isUsernameTaken("alice")).thenThrow(new IllegalStateException("lookup of alice failed"));
        assertThat(storedHash(event())).matches("[0-9a-f]{64}")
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
        when(names.isUsernameTaken("alice")).thenAnswer(inv -> {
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
