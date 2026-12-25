package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Remembers which secrets have authenticated which client, as keyed fingerprints. A known secret only passes the
 * throttle ({@link LoginThrottle#acquireClient}); the stored hash is checked every time.
 * <ul>
 *   <li><b>Rotation:</b> the new secret becomes known with its first success, the old one is forgotten with its first
 *   failure.</li>
 *   <li><b>Deletion of a client</b> forgets its secrets; in the table by the foreign key.</li>
 *   <li><b>Change of {@code LOGIN_EVENT_HMAC_KEY}:</b> no stored fingerprint matches any more. Every client is unknown
 *   until its next success, and the old rows expire.</li>
 * </ul>
 * The table {@code client_known_secret} (V16) is read at start-up and written on a thread of its own. Without a
 * configured key it is not used, and when it fails the memory alone counts.
 */
@Component
@Slf4j
public class KnownClientSecrets {

    static final int PER_CLIENT = 16;
    static final int MAX_CLIENTS = 10_000;
    /** A secret in constant use is written once in this time. */
    static final Duration WRITE_INTERVAL = Duration.ofDays(1);
    private static final int QUEUE_CAPACITY = 1000;

    /** @param storedAt when the row was last written; the epoch when it was not */
    private record Known(String fingerprint, Instant lastUsed, Instant storedAt) {
    }

    private final SecretKeySpec key;
    private final boolean persistent;
    private final JdbcTemplate jdbc;
    private final LoginThrottleProperties properties;
    private final Clock clock;
    private final Executor writer;
    private final ConcurrentHashMap<String, List<Known>> known = new ConcurrentHashMap<>();

    @Autowired
    public KnownClientSecrets(DerivedKeys keys, JdbcTemplate jdbc, LoginThrottleProperties properties) {
        this(keys, jdbc, properties, Clock.systemUTC(), new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(QUEUE_CAPACITY), runnable -> {
            Thread t = new Thread(runnable, "known-client-secrets");
            t.setDaemon(true);
            return t;
        }));
    }

    KnownClientSecrets(DerivedKeys keys, JdbcTemplate jdbc, LoginThrottleProperties properties, Clock clock,
                       Executor writer) {
        this.key = keys.derive("KNOWN-CLIENT-SECRET");
        this.persistent = keys.isStable();
        this.jdbc = jdbc;
        this.properties = properties;
        this.clock = clock;
        this.writer = writer;
    }

    @PostConstruct
    void load() {
        if (!persistent) {
            return;
        }
        try {
            jdbc.query("SELECT client_id, fingerprint, last_used_at FROM client_known_secret WHERE last_used_at > ?",
                    row -> {
                        Instant lastUsed = row.getTimestamp("last_used_at").toInstant();
                        put(row.getString("client_id"), new Known(row.getString("fingerprint"), lastUsed, lastUsed));
                    }, Timestamp.from(oldestValid()));
        } catch (RuntimeException e) {
            log.warn("Known client secrets not loaded: {}", e.getClass().getSimpleName());
        }
    }

    String fingerprint(String clientId, String secret) {
        return HexFormat.of().formatHex(DerivedKeys.hmac(key, clientId + "\n" + secret));
    }

    boolean isKnown(String clientId, String fingerprint) {
        Instant oldest = oldestValid();
        return known.getOrDefault(clientId, List.of()).stream()
                .anyMatch(k -> same(k, fingerprint) && k.lastUsed().isAfter(oldest));
    }

    /** The secret has just authenticated the client. */
    void remember(String clientId, String fingerprint) {
        Instant now = clock.instant();
        Instant storedAt = known.getOrDefault(clientId, List.of()).stream().filter(k -> same(k, fingerprint))
                .map(Known::storedAt).findFirst().orElse(Instant.EPOCH);
        boolean write = persistent && !storedAt.plus(WRITE_INTERVAL).isAfter(now);
        put(clientId, new Known(fingerprint, now, write ? now : storedAt));
        if (write && !write(() -> store(clientId, fingerprint, now))) {
            markNotStored(clientId, fingerprint);
        }
    }

    /** A known secret was refused, so the client has another one now. */
    void forget(String clientId, String fingerprint) {
        known.computeIfPresent(clientId, (id, list) -> {
            List<Known> kept = list.stream().filter(k -> !same(k, fingerprint)).toList();
            return kept.isEmpty() ? null : kept;
        });
        write(() -> jdbc.update("DELETE FROM client_known_secret WHERE client_id = ? AND fingerprint = ?",
                clientId, fingerprint));
    }

    /** The client was deleted; its rows go with it. */
    public void forgetClient(String clientId) {
        known.remove(clientId);
    }

    @Scheduled(fixedDelay = 1, timeUnit = TimeUnit.HOURS)
    void purgeExpired() {
        Instant oldest = oldestValid();
        known.keySet().forEach(clientId -> known.computeIfPresent(clientId, (id, list) -> {
            List<Known> kept = list.stream().filter(k -> k.lastUsed().isAfter(oldest)).toList();
            return kept.isEmpty() ? null : kept;
        }));
        write(() -> jdbc.update("DELETE FROM client_known_secret WHERE last_used_at <= ?", Timestamp.from(oldest)));
    }

    /** Memory only, as after a restart without a configured key. */
    void clear() {
        known.clear();
    }

    int trackedClients() {
        return known.size();
    }

    private Instant oldestValid() {
        return clock.instant().minus(properties.getKnownSecretTtl());
    }

    private void put(String clientId, Known entry) {
        if (!known.containsKey(clientId) && known.size() >= MAX_CLIENTS) {
            known.entrySet().stream().min(Comparator.comparing(e -> e.getValue().getFirst().lastUsed()))
                    .ifPresent(oldest -> known.remove(oldest.getKey(), oldest.getValue()));
        }
        known.merge(clientId, List.of(entry), (old, added) ->
                Stream.concat(added.stream(), old.stream().filter(k -> !same(k, entry.fingerprint())))
                        .sorted(Comparator.comparing(Known::lastUsed).reversed()).limit(PER_CLIENT).toList());
    }

    private void store(String clientId, String fingerprint, Instant now) {
        try {
            jdbc.update("INSERT INTO client_known_secret (client_id, fingerprint, last_used_at) VALUES (?, ?, ?) "
                    + "ON CONFLICT (client_id, fingerprint) DO UPDATE SET last_used_at = excluded.last_used_at",
                    clientId, fingerprint, Timestamp.from(now));
            jdbc.update("DELETE FROM client_known_secret WHERE client_id = ? AND fingerprint NOT IN (SELECT fingerprint "
                    + "FROM client_known_secret WHERE client_id = ? ORDER BY last_used_at DESC, fingerprint LIMIT ?)",
                    clientId, clientId, PER_CLIENT);
        } catch (RuntimeException e) {
            markNotStored(clientId, fingerprint);
            throw e;
        }
    }

    /** The next success writes it again. */
    private void markNotStored(String clientId, String fingerprint) {
        known.computeIfPresent(clientId, (id, list) -> list.stream()
                .map(k -> same(k, fingerprint) ? new Known(fingerprint, k.lastUsed(), Instant.EPOCH) : k).toList());
    }

    /** @return false when the queue is full */
    private boolean write(Runnable statement) {
        if (!persistent) {
            return true;
        }
        try {
            writer.execute(() -> {
                try {
                    statement.run();
                } catch (RuntimeException e) {
                    // Class name only: the message could contain values of the row.
                    log.warn("Known client secrets not written: {}", e.getClass().getSimpleName());
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            return false;
        }
    }

    private static boolean same(Known entry, String fingerprint) {
        return MessageDigest.isEqual(entry.fingerprint().getBytes(StandardCharsets.US_ASCII),
                fingerprint.getBytes(StandardCharsets.US_ASCII));
    }

    @PreDestroy
    void shutdown() throws InterruptedException {
        if (writer instanceof ExecutorService executor) {
            executor.shutdown();
            executor.awaitTermination(5, TimeUnit.SECONDS);
        }
    }
}
