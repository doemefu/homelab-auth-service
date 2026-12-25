package ch.furchert.homelab.auth.security;

import jakarta.servlet.http.HttpSessionBindingEvent;
import jakarta.servlet.http.HttpSessionEvent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Duration;
import java.util.List;
import java.util.stream.IntStream;

import static ch.furchert.homelab.auth.security.AnonymousSessions.NETWORK_THRESHOLD;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

/** Which session gives way at the limit. */
@ExtendWith(OutputCaptureExtension.class)
class AnonymousSessionsTest {

    private static final int MAX = 60;

    private final AnonymousSessions sessions = new AnonymousSessions(Duration.ofMinutes(15), MAX);

    @AfterEach
    void noRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    /** A session whose first request comes from the address; without one there is no request at all. */
    private MockHttpSession open(String address) {
        RequestContextHolder.resetRequestAttributes();
        if (address != null) {
            MockHttpServletRequest request = new MockHttpServletRequest();
            request.setRemoteAddr(address);
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        }
        MockHttpSession session = new MockHttpSession();
        sessions.sessionCreated(new HttpSessionEvent(session));
        return session;
    }

    private List<MockHttpSession> open(String address, int count) {
        return IntStream.range(0, count).mapToObj(i -> open(address)).toList();
    }

    @Test
    void theNetworkWithTheMostSessionsGivesWayFirst(CapturedOutput output) {
        MockHttpSession other = open("192.0.2.1");
        List<MockHttpSession> many = open("198.51.100.7", MAX + 5);

        assertThat(other.isInvalid()).isFalse();
        assertThat(many.subList(0, 6)).allMatch(MockHttpSession::isInvalid);
        assertThat(many.subList(6, many.size())).noneMatch(MockHttpSession::isInvalid);
        assertThat(output).contains("app.session.max-anonymous").doesNotContain("198.51.100");
    }

    @Test
    void withFewSessionsPerNetworkTheOldestOfAllGivesWay() {
        List<MockHttpSession> one = IntStream.range(0, MAX + 5).mapToObj(i -> open("192.0.2." + i)).toList();
        assertThat(one.subList(0, 5)).allMatch(MockHttpSession::isInvalid);
        assertThat(one.subList(5, one.size())).noneMatch(MockHttpSession::isInvalid);
    }

    @Test
    void exactlyTheThresholdIsNotMoreThanTheThreshold() {
        MockHttpSession oldest = open("192.0.2.1");
        List<MockHttpSession> many = open("198.51.100.7", NETWORK_THRESHOLD);
        IntStream.range(0, MAX - NETWORK_THRESHOLD).forEach(i -> open("203.0.113." + i));

        assertThat(oldest.isInvalid()).isTrue();
        assertThat(many).noneMatch(MockHttpSession::isInvalid);
    }

    @Test
    void addressesOfOneIpv6SubscriberAndSessionsWithoutARequestEachCountTogether() {
        MockHttpSession other = open("192.0.2.1");
        List<MockHttpSession> subscriber = IntStream.range(0, MAX)
                .mapToObj(i -> open("2001:db8:0:1::" + Integer.toHexString(i + 1))).toList();
        assertThat(subscriber.getFirst().isInvalid()).isTrue();

        subscriber.forEach(session -> sessions.sessionDestroyed(new HttpSessionEvent(session)));
        List<MockHttpSession> unknown = open(null, MAX);
        assertThat(unknown.getFirst().isInvalid()).isTrue();
        assertThat(other.isInvalid()).isFalse();
    }

    @Test
    void aSessionReportedTwiceCountsOnce() {
        MockHttpSession oldest = open("192.0.2.1");
        List<MockHttpSession> many = open("198.51.100.7", 30);
        many.forEach(session -> sessions.sessionCreated(new HttpSessionEvent(session)));
        IntStream.range(0, MAX - 30).forEach(i -> open("203.0.113." + i));

        assertThat(oldest.isInvalid()).isTrue();
        assertThat(many).noneMatch(MockHttpSession::isInvalid);
    }

    @Test
    void endedAndSignedInSessionsNoLongerCount() {
        List<MockHttpSession> ended = open("198.51.100.7", 30);
        List<MockHttpSession> signedIn = open("198.51.100.7", 30);
        for (int twice = 0; twice < 2; twice++) {
            ended.forEach(session -> sessions.sessionDestroyed(new HttpSessionEvent(session)));
            signedIn.forEach(session -> sessions.attributeAdded(
                    new HttpSessionBindingEvent(session, SPRING_SECURITY_CONTEXT_KEY, "context")));
        }
        // The network is back at zero: with its 30 new sessions it is not the one that gives way.
        MockHttpSession oldest = open("192.0.2.1");
        List<MockHttpSession> again = open("198.51.100.7", 30);
        IntStream.range(0, MAX - 30).forEach(i -> open("203.0.113." + i));

        assertThat(oldest.isInvalid()).isTrue();
        assertThat(again).noneMatch(MockHttpSession::isInvalid);
        assertThat(signedIn).noneMatch(MockHttpSession::isInvalid);
    }
}
