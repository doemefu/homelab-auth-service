package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.security.UsernameHmac;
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
 * number of events; a new or renamed account is known after at most one second.
 */
@Component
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

    /** Throws when the read fails; until the next read, one second later, no name is known then. */
    public synchronized boolean contains(String username) {
        long now = nanoTime.getAsLong();
        if (now - loadedNanos >= MAX_AGE_NANOS) {
            loadedNanos = now;
            names = Set.of();
            names = jdbcTemplate.queryForList("SELECT username FROM users", String.class).stream()
                    .map(UsernameHmac::normalize)
                    .collect(Collectors.toUnmodifiableSet());
        }
        return username != null && names.contains(UsernameHmac.normalize(username));
    }
}
