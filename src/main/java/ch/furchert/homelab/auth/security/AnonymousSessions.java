package ch.furchert.homelab.auth.security;

import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionAttributeListener;
import jakarta.servlet.http.HttpSessionBindingEvent;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionListener;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

/**
 * Bounds the sessions of browsers that have not signed in: they end after a shorter idle time, and beyond
 * {@code app.session.max-anonymous} one is dropped, so a new browser always gets a session. The security context in the
 * session marks a sign-in: from then on the session has the normal idle time and is never dropped here.
 * <p>
 * The dropped one is the oldest of the client network ({@link LoginThrottle#network}) with the most of these sessions
 * if that network has more than {@value #NETWORK_THRESHOLD}, otherwise the oldest of all. So many sessions from one
 * network do not end the sign-in of a user elsewhere. Users who share a network share its sessions, and when the
 * sessions come from many networks with few each, the oldest of all gives way as before.
 * <p>
 * Boot registers this bean as a servlet listener. Sessions live in memory only, so this set starts empty as well.
 */
@Component
@Slf4j
public class AnonymousSessions implements HttpSessionListener, HttpSessionAttributeListener {

    static final int NETWORK_THRESHOLD = 50;

    /** For sessions created without a request or an address. */
    private static final String UNKNOWN_NETWORK = "";

    private static final long LOG_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

    private final int idleSeconds;
    private final int max;

    /** Session to client network, in order of creation; guards itself and {@link #perNetwork}. */
    private final Map<HttpSession, String> sessions = new LinkedHashMap<>();
    /** Number of entries in {@link #sessions} for each network that has one. */
    private final Map<String, Integer> perNetwork = new HashMap<>();
    private long dropped;
    private long lastLog = System.nanoTime() - LOG_INTERVAL_NANOS;

    public AnonymousSessions(@Value("${app.session.anonymous-timeout:15m}") Duration idle,
                             @Value("${app.session.max-anonymous:3000}") int max) {
        Assert.isTrue(idle.toSeconds() > 0, "app.session.anonymous-timeout must be at least 1s");
        Assert.isTrue(max > 0, "app.session.max-anonymous must be positive");
        this.idleSeconds = Math.toIntExact(idle.toSeconds());
        this.max = max;
    }

    @Override
    public void sessionCreated(HttpSessionEvent event) {
        event.getSession().setMaxInactiveInterval(idleSeconds);
        String network = currentNetwork();
        HttpSession oldest = null;
        synchronized (sessions) {
            if (sessions.putIfAbsent(event.getSession(), network) == null) {
                perNetwork.merge(network, 1, Integer::sum);
            }
            if (sessions.size() > max) {
                oldest = nextToDrop();
                forget(oldest);
                logDrop();
            }
        }
        // Outside the lock: invalidating calls sessionDestroyed.
        if (oldest != null) {
            drop(oldest);
        }
    }

    @Override
    public void sessionDestroyed(HttpSessionEvent event) {
        forget(event.getSession());
    }

    @Override
    public void attributeAdded(HttpSessionBindingEvent event) {
        if (SPRING_SECURITY_CONTEXT_KEY.equals(event.getName())) {
            HttpSession session = event.getSession();
            forget(session);
            session.setMaxInactiveInterval(session.getServletContext().getSessionTimeout() * 60);
        }
    }

    /** The only way out of both maps; a session that is no longer in them changes nothing. */
    private void forget(HttpSession session) {
        synchronized (sessions) {
            String network = sessions.remove(session);
            if (network != null) {
                perNetwork.computeIfPresent(network, (key, count) -> count > 1 ? count - 1 : null);
            }
        }
    }

    /** Only with the lock held. */
    private HttpSession nextToDrop() {
        Map.Entry<String, Integer> largest = Collections.max(perNetwork.entrySet(), Map.Entry.comparingByValue());
        if (largest.getValue() <= NETWORK_THRESHOLD) {
            return sessions.keySet().iterator().next();
        }
        return sessions.entrySet().stream().filter(entry -> entry.getValue().equals(largest.getKey()))
                .findFirst().orElseThrow().getKey();
    }

    /** The listener event has no request; Boot's request context filter runs before the security chains. */
    private static String currentNetwork() {
        String network = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? LoginThrottle.network(ClientIpResolver.resolve(attributes.getRequest()).ip()) : null;
        return network != null ? network : UNKNOWN_NETWORK;
    }

    private static void drop(HttpSession session) {
        try {
            // A sign-in that finishes right after this check still ends with its session; the user signs in once more.
            if (session.getAttribute(SPRING_SECURITY_CONTEXT_KEY) == null) {
                session.invalidate();
            }
        } catch (IllegalStateException e) {
            // Ended in the meantime.
        }
    }

    private void logDrop() {
        dropped++;
        if (System.nanoTime() - lastLog >= LOG_INTERVAL_NANOS) {
            log.warn("More than {} sessions without a sign-in (app.session.max-anonymous): {} dropped since the "
                    + "last message", max, dropped);
            dropped = 0;
            lastLog = System.nanoTime();
        }
    }
}
