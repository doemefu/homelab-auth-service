package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.security.UsernameHmac;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.stream.Collectors;

/**
 * Tells whether a submitted name belongs to an account, both sides normalized as for the username hash. The names
 * of all accounts are read at most once per second and only on demand, so the database work does not grow with the
 * number of events; a new or renamed account is known after at most one second. When a read fails, the names of the
 * last successful read stay in use (none before the first one) and the next read follows after one second.
 */
@Component
@Slf4j
public class AccountNames {

    static final long MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(1);

    private final JdbcTemplate jdbcTemplate;
    private final LongSupplier nanoTime;
    private Set<String> names = Set.of();
    private long loadedNanos;

    @Autowired
    public AccountNames(JdbcTemplate jdbcTemplate) {
        this(jdbcTemplate, System::nanoTime);
    }

    AccountNames(JdbcTemplate jdbcTemplate, LongSupplier nanoTime) {
        this.jdbcTemplate = jdbcTemplate;
        this.nanoTime = nanoTime;
        this.loadedNanos = nanoTime.getAsLong() - MAX_AGE_NANOS;
    }

    public synchronized boolean contains(String username) {
        if (nanoTime.getAsLong() - loadedNanos >= MAX_AGE_NANOS) {
            load();
        }
        return username != null && names.contains(UsernameHmac.normalize(username));
    }

    private void load() {
        try {
            names = jdbcTemplate.queryForList("SELECT username FROM users", String.class).stream()
                    .map(UsernameHmac::normalize)
                    .collect(Collectors.toUnmodifiableSet());
        } catch (RuntimeException e) {
            log.warn("Could not read the account names for login events: {}", e.getClass().getSimpleName());
        } finally {
            loadedNanos = nanoTime.getAsLong();     // after the attempt, so a slow read is not repeated at once
        }
    }
}
