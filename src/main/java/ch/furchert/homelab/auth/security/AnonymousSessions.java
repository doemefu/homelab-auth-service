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

import java.time.Duration;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

/**
 * Bounds the sessions of browsers that have not signed in: they end after a shorter idle time, and beyond
 * {@code app.session.max-anonymous} the oldest one is dropped, so a new browser always gets a session. The security
 * context in the session marks a sign-in: from then on the session has the normal idle time and is never dropped here.
 * <p>
 * Boot registers this bean as a servlet listener. Sessions live in memory only, so this set starts empty as well.
 */
@Component
@Slf4j
public class AnonymousSessions implements HttpSessionListener, HttpSessionAttributeListener {

    private static final long LOG_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

    private final int idleSeconds;
    private final int max;

    /** In order of creation; guarded by itself. */
    private final Set<HttpSession> sessions = new LinkedHashSet<>();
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
        HttpSession oldest = null;
        synchronized (sessions) {
            sessions.add(event.getSession());
            if (sessions.size() > max) {
                Iterator<HttpSession> iterator = sessions.iterator();
                oldest = iterator.next();
                iterator.remove();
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
        synchronized (sessions) {
            sessions.remove(event.getSession());
        }
    }

    @Override
    public void attributeAdded(HttpSessionBindingEvent event) {
        if (SPRING_SECURITY_CONTEXT_KEY.equals(event.getName())) {
            HttpSession session = event.getSession();
            synchronized (sessions) {
                sessions.remove(session);
            }
            session.setMaxInactiveInterval(session.getServletContext().getSessionTimeout() * 60);
        }
    }

    private static void drop(HttpSession session) {
        try {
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
            log.warn("More than {} sessions without a sign-in (app.session.max-anonymous): {} oldest dropped since the "
                    + "last message", max, dropped);
            dropped = 0;
            lastLog = System.nanoTime();
        }
    }
}
