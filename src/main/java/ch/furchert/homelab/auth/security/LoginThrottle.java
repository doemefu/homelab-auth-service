package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.config.LoginThrottleProperties.Limits;
import ch.furchert.homelab.auth.security.KnownDevices.KnownDevice;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationFailureCredentialsExpiredEvent;
import org.springframework.security.authentication.event.AuthenticationFailureDisabledEvent;
import org.springframework.security.authentication.event.AuthenticationFailureExpiredEvent;
import org.springframework.security.authentication.event.AuthenticationFailureLockedEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Failed-attempt throttle with temporary locks (#104). The counters are in memory only: one replica, and a
 * restart clears them.
 * <ul>
 *   <li>Form login ({@link LoginThrottleFilter}): one key per submitted username (lower-cased, trimmed)
 *   and one per client IP (IPv6 aggregated to its /64). IPv6 has two more keys: a /56 locks like a client IP,
 *   with a higher limit, and a /48 over its limit puts its /56 networks into strict mode (below). An attempt
 *   from a known device of the user ({@link KnownDevices}) passes all of them. It has a limit of its own;
 *   after that it is treated like any other attempt until the limit's lock ends. The devices of one user from
 *   before the last change of the account share a second limit, which a success does not reset; after it they
 *   are all treated like any other, while a device from after the change keeps its exemption.</li>
 *   <li>Current password in the password change ({@code UserService}): one key per user id, independent of
 *   the form login.</li>
 *   <li>Client authentication ({@link ThrottlingClientSecretAuthenticationProvider}): one key per
 *   (client IP, client_id). A secret that has authenticated this client before ({@link KnownClientSecrets})
 *   passes the lock from every network, so nobody else can lock the client out. Only when a pair has been
 *   rejected {@code max-rejections-per-lock} times within one lock or window, a known secret is rejected as
 *   well while the pair is locked or full, so the number of secrets that can be tried is bounded. The client IP comes
 *   from a header that callers inside the cluster can forge, so a second, IP-independent key per client_id
 *   counts failures from all sources: past its threshold the client is in strict mode, where each tracked
 *   source gets one attempt at a time and is rejected after one failure until its window ends, without a
 *   lock (overflow keys keep their own bound). Strict mode does not stop a caller who forges
 *   the header (#133).</li>
 * </ul>
 * Only failures count. {@code max-failures} failures inside {@code window} lock the key for
 * {@code lock-duration}; attempts during a lock are rejected before any credential check and are not
 * counted, so a lock always ends. A success resets the count but never lifts an active lock. For
 * attempts without an exemption, failures plus attempts in flight never exceed {@code max-failures}.
 * Keys are salted SHA-256 digests, so neither huge inputs nor plaintext usernames are kept and table
 * positions cannot be predicted. When a table is full of active entries, a new key is counted on one of
 * {@value #OVERFLOW_SHARDS} overflow keys chosen by its secret-salted hash. An overflow key never locks: it
 * bounds failures within a short window ({@code 60 s}) and attempts in flight, and rejects fast with a
 * Retry-After of at most 60 s; a success never resets it. The throttle itself never waits; the wait for a hash
 * is bounded by {@link HashingGate}. Log lines never contain
 * a username, an IP or a secret; client locks name the (registered) client id.
 * {@code users.status} is never touched and no authorization is revoked.
 */
@Component
@Slf4j
public class LoginThrottle {

    public enum Outcome { SUCCESS, FAILURE, NONE }

    /** Request attribute carrying the form-login {@link Outcome} from the event listener to the filter. */
    public static final String OUTCOME_ATTRIBUTE = LoginThrottle.class.getName() + ".OUTCOME";

    static final int MAX_CLIENT_ENTRIES = 10_000;
    static final int OVERFLOW_SHARDS = 256;
    static final Duration OVERFLOW_WINDOW = Duration.ofSeconds(60);
    private static final int EVICTION_SAMPLE = 16;
    private static final long FULL_SCAN_INTERVAL_MILLIS = 10_000;
    private static final long WARNING_INTERVAL_MILLIS = 60_000;

    enum Kind {
        USER("username", false), IP("client IP", true), IP56("client network (/56)", true),
        IP48("client network (/48)", true), DEVICE("known device", false),
        DEVICES_BEFORE_CHANGE("known devices from before an account change", true), PASSWORD("current password", false),
        CLIENT("client", false), CLIENT_ID("client id (all sources)", true);

        final String label;
        /** Used by several users or sources, so the success of one says nothing about the others. */
        final boolean shared;

        Kind(String label, boolean shared) {
            this.label = label;
            this.shared = shared;
        }
    }

    /** How far an attempt is exempt: not at all, until the key had too many rejections, or completely. */
    private enum Exemption { NONE, KNOWN_SECRET, FULL }

    /** Salted SHA-256 digest of {@code kind:value}; fixed size whatever the input. */
    record Key(long a, long b, long c, long d) {
    }

    /** @param rejections in the current window or lock */
    record Counter(int failures, int inFlight, long windowStart, long lockedUntil, int rejections) {
        boolean lockedAt(long now) {
            return lockedUntil > now;
        }

        boolean idleAt(long now) {
            return failures == 0 && inFlight == 0 && !lockedAt(now);
        }
    }

    /** @param known the attempt comes from a known device or has a known client secret, and passed because of it */
    public record Admission(boolean admitted, Ticket ticket, Duration retryAfter, boolean known) {
    }

    /** One key that an attempt must pass. */
    private record Demand(Kind kind, Key key, Exemption exemption, boolean strict) {
    }

    private record Slot(Kind kind, Key key, boolean overflow) {
    }

    private record Reservation(boolean admitted, Slot slot, Duration retryAfter) {
    }

    /** Handle of one admitted attempt; only its first {@link #complete} counts. */
    public static final class Ticket {
        private final List<Slot> slots;
        private final String clientId;
        private final String fingerprint;
        private final boolean knownSecret;
        private final AtomicBoolean completed = new AtomicBoolean();

        private Ticket(List<Slot> slots) {
            this(slots, null, null, false);
        }

        private Ticket(List<Slot> slots, String clientId, String fingerprint, boolean knownSecret) {
            this.slots = slots;
            this.clientId = clientId;
            this.fingerprint = fingerprint;
            this.knownSecret = knownSecret;
        }
    }

    private final LoginThrottleProperties properties;
    private final KnownClientSecrets knownSecrets;
    private final Clock clock;
    private final byte[] keySalt = new byte[32];
    private final Map<Kind, ConcurrentHashMap<Key, Counter>> counters = new EnumMap<>(Kind.class);
    private final Map<Kind, Key[]> overflowKeys = new EnumMap<>(Kind.class);
    private final Set<Key> allOverflowKeys = new HashSet<>();
    private final Map<Kind, AtomicLong> lastFullScan = new EnumMap<>(Kind.class);
    private final Map<Kind, AtomicLong> rejectedLocked = new EnumMap<>(Kind.class);
    private final Map<Kind, AtomicLong> rejectedInFlight = new EnumMap<>(Kind.class);
    private final Map<Kind, AtomicLong> rejectedStrict = new EnumMap<>(Kind.class);
    private final Map<Kind, AtomicLong> rejectedOverflow = new EnumMap<>(Kind.class);
    private final Map<Kind, AtomicLong> overflowed = new EnumMap<>(Kind.class);
    private final AtomicBoolean missingContextWarned = new AtomicBoolean();
    private final AtomicBoolean missingIpWarned = new AtomicBoolean();
    private final AtomicLong fullScans = new AtomicLong();
    private volatile int evictionSample = EVICTION_SAMPLE;
    private volatile int clientCapacity = MAX_CLIENT_ENTRIES;

    @Autowired
    public LoginThrottle(LoginThrottleProperties properties, KnownClientSecrets knownSecrets) {
        this(properties, knownSecrets, Clock.systemUTC());
    }

    LoginThrottle(LoginThrottleProperties properties, KnownClientSecrets knownSecrets, Clock clock) {
        this.properties = properties;
        this.knownSecrets = knownSecrets;
        this.clock = clock;
        new SecureRandom().nextBytes(keySalt);   // per process: table positions cannot be precomputed
        for (Kind kind : Kind.values()) {
            counters.put(kind, new ConcurrentHashMap<>());
            Key[] shards = new Key[OVERFLOW_SHARDS];
            for (int i = 0; i < OVERFLOW_SHARDS; i++) {
                shards[i] = key("overflow", kind.name() + ":" + i);
                allOverflowKeys.add(shards[i]);
            }
            overflowKeys.put(kind, shards);
            lastFullScan.put(kind, new AtomicLong(Long.MIN_VALUE / 2));
            rejectedLocked.put(kind, new AtomicLong());
            rejectedInFlight.put(kind, new AtomicLong());
            rejectedStrict.put(kind, new AtomicLong());
            rejectedOverflow.put(kind, new AtomicLong());
            overflowed.put(kind, new AtomicLong());
        }
        if (properties.isEnabled()) {
            log.info("Login throttle enabled: username {}, client IP {}, client {}, client id strict mode {} "
                            + "(max failures / window / lock)", describe(properties.getUser()),
                    describe(properties.getIp()), describe(properties.getClient()), describe(properties.getClientId()));
        } else {
            log.warn("Login throttle DISABLED (app.login-throttle.enabled=false): no brute-force protection "
                    + "on POST /login, the password change and client authentication");
        }
    }

    private static String describe(Limits l) {
        return l.getMaxFailures() + "/" + l.getWindow() + "/" + l.getLockDuration();
    }

    public boolean isEnabled() {
        return properties.isEnabled();
    }

    // ---- form login -------------------------------------------------------------------------------

    /** @param device what {@link KnownDevices#recognise} returned for this username; null for none */
    public Admission acquireLogin(String username, String clientIp, @Nullable KnownDevice device) {
        if (!isEnabled()) {
            return unlimited();
        }
        long now = clock.millis();
        String user = username == null ? "" : UsernameHmac.normalize(username);
        String network = network(clientIp);
        if (network == null) {
            warnOnce(missingIpWarned, "no client IP; only the username key applies");
        }
        List<Slot> slots = new ArrayList<>(6);
        // Over a limit of its devices the attempt goes on without an exemption.
        boolean known = device != null && passesAsDevice(slots, device, now);
        // The failures of a known device count for the other keys too; it only passes them.
        Exemption exemption = known ? Exemption.FULL : Exemption.NONE;
        List<Demand> demands = new ArrayList<>(4);
        demands.add(new Demand(Kind.USER, key("user", user), exemption, false));
        if (network != null) {
            demands.add(new Demand(Kind.IP, key("ip", network), exemption, false));
            String site = ipv6Prefix(clientIp, 56);
            if (site != null) {
                Key block = key("ip48", ipv6Prefix(clientIp, 48));
                demands.add(new Demand(Kind.IP56, key("ip56", site), exemption, isLocked(Kind.IP48, block, now)));
                // Never rejects; it only counts and decides about strict mode.
                demands.add(new Demand(Kind.IP48, block, Exemption.FULL, false));
            }
        }
        for (Demand demand : demands) {
            Duration retryAfter = passes(slots, demand, now);
            if (retryAfter != null) {
                release(slots, now);
                return new Admission(false, null, retryAfter, false);
            }
        }
        return new Admission(true, new Ticket(slots), Duration.ZERO, known);
    }

    private boolean passesAsDevice(List<Slot> slots, KnownDevice device, long now) {
        if (passes(slots, new Demand(Kind.DEVICE, key("device", device.id()), Exemption.NONE, false), now) != null) {
            return false;
        }
        if (device.beforeAccountChange() && passes(slots, new Demand(Kind.DEVICES_BEFORE_CHANGE,
                key("devices-before-change", Long.toString(device.userId())), Exemption.NONE, false), now) != null) {
            release(slots, now);
            slots.clear();
            return false;
        }
        return true;
    }

    /** Reserves the slot and adds it to the list. Returns null, or the time to wait when the key rejects. */
    private @Nullable Duration passes(List<Slot> slots, Demand demand, long now) {
        Reservation r = reserve(demand.kind(), demand.key(), now, demand.exemption(), demand.strict());
        if (!r.admitted()) {
            return r.retryAfter();
        }
        slots.add(r.slot());
        return null;
    }

    private static Admission unlimited() {
        return new Admission(true, null, Duration.ZERO, false);
    }

    // ---- current password ---------------------------------------------------------------------------

    /** The check of the current password when a user changes the own password. */
    public Admission acquirePasswordCheck(long userId) {
        if (!isEnabled()) {
            return unlimited();
        }
        Reservation r = reserve(Kind.PASSWORD, key("password", Long.toString(userId)), clock.millis(), Exemption.NONE,
                false);
        return r.admitted() ? new Admission(true, new Ticket(List.of(r.slot())), Duration.ZERO, false)
                : new Admission(false, null, r.retryAfter(), false);
    }

    // ---- form login events --------------------------------------------------------------------------

    @EventListener
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken) {
            markOutcome(Outcome.SUCCESS);
        }
    }

    @EventListener
    public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken) {
            markOutcome(outcomeOf(event));
        }
    }

    /** Wrong credentials and account-status failures count; infrastructure errors (e.g. DB down) do not. */
    static Outcome outcomeOf(AbstractAuthenticationFailureEvent event) {
        boolean counts = event instanceof AuthenticationFailureBadCredentialsEvent
                || event instanceof AuthenticationFailureDisabledEvent
                || event instanceof AuthenticationFailureLockedEvent
                || event instanceof AuthenticationFailureExpiredEvent
                || event instanceof AuthenticationFailureCredentialsExpiredEvent;
        return counts ? Outcome.FAILURE : Outcome.NONE;
    }

    private void markOutcome(Outcome outcome) {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes != null) {
            attributes.setAttribute(OUTCOME_ATTRIBUTE, outcome, RequestAttributes.SCOPE_REQUEST);
        } else {
            warnOnce(missingContextWarned, "no request context for a form-login event; the attempt is not counted");
        }
    }

    private static void warnOnce(AtomicBoolean flag, String what) {
        if (flag.compareAndSet(false, true)) {
            log.warn("Login throttle: {} (logged once)", what);
        }
    }

    // ---- client authentication ----------------------------------------------------------------------

    public Admission acquireClient(String clientId, String clientIp, String presentedSecret) {
        if (!isEnabled()) {
            return unlimited();
        }
        long now = clock.millis();
        String network = network(clientIp);
        if (network == null) {
            warnOnce(missingIpWarned, "no client IP; client keys fall back to one key per client id");
        }
        String fingerprint = presentedSecret == null ? null : knownSecrets.fingerprint(clientId, presentedSecret);
        Key clientIdKey = key("client-id", clientId);
        boolean strict = isLocked(Kind.CLIENT_ID, clientIdKey, now);
        if (fingerprint != null && knownSecrets.isKnown(clientId, fingerprint)) {
            // Not bounded here by attempts in flight: others could use them up. HashingGate has a bound per client.
            Reservation r = reserve(Kind.CLIENT, clientKey(network, clientId), now, Exemption.KNOWN_SECRET, strict);
            return r.admitted()
                    ? new Admission(true, new Ticket(List.of(r.slot()), clientId, fingerprint, true), Duration.ZERO, true)
                    : new Admission(false, null, r.retryAfter(), false);
        }
        Reservation r = reserve(Kind.CLIENT, clientKey(network, clientId), now, Exemption.NONE, strict);
        if (!r.admitted()) {
            return new Admission(false, null, r.retryAfter(), false);
        }
        // Counts failures from every source; never rejects (strict mode only tightens the per-source key).
        Reservation all = reserve(Kind.CLIENT_ID, clientIdKey, now, Exemption.FULL, false);
        return new Admission(true, new Ticket(List.of(r.slot(), all.slot()), clientId, fingerprint, false),
                Duration.ZERO, false);
    }

    private Key clientKey(String network, String clientId) {
        return key("client", (network == null ? "-" : network) + "|" + clientId);
    }

    private boolean isLocked(Kind kind, Key key, long now) {
        Counter c = normalize(counters.get(kind).get(key), limits(kind), now);
        return c != null && c.lockedAt(now);
    }

    // ---- shared bookkeeping -------------------------------------------------------------------------

    public void complete(Ticket ticket, Outcome outcome) {
        if (ticket == null || !ticket.completed.compareAndSet(false, true)) {
            return;
        }
        long now = clock.millis();
        for (Slot slot : ticket.slots) {
            int lockedAfter = completeSlot(slot, outcome, now);
            if (lockedAfter > 0) {
                logLock(slot.kind(), ticket.clientId, lockedAfter);
            }
        }
        if (outcome == Outcome.SUCCESS && ticket.fingerprint != null) {
            knownSecrets.remember(ticket.clientId, ticket.fingerprint);
        } else if (outcome == Outcome.FAILURE && ticket.knownSecret) {
            knownSecrets.forget(ticket.clientId, ticket.fingerprint);   // the secret was rotated
        }
    }

    /** Drops expired entries and logs how many attempts were rejected since the last run (counts only). */
    @Scheduled(fixedDelay = 60_000)
    public void purgeExpired() {
        long now = clock.millis();
        for (Kind kind : Kind.values()) {
            purge(kind, now);
        }
        reportRejections();
    }

    private void reportRejections() {
        StringBuilder sb = new StringBuilder();
        long total = 0;
        for (Kind kind : Kind.values()) {
            long locked = rejectedLocked.get(kind).getAndSet(0);
            long inFlight = rejectedInFlight.get(kind).getAndSet(0);
            long strict = rejectedStrict.get(kind).getAndSet(0);
            long overflowRejects = rejectedOverflow.get(kind).getAndSet(0);
            long over = overflowed.get(kind).getAndSet(0);
            if (locked + inFlight + strict + overflowRejects + over > 0) {
                sb.append(sb.isEmpty() ? "" : "; ").append(kind.label).append(": ").append(locked)
                        .append(" locked, ").append(inFlight).append(" in-flight bound, ").append(strict)
                        .append(" strict mode, ").append(overflowRejects).append(" overflow bound (")
                        .append(over).append(" attempts on overflow keys)");
                total += locked + inFlight + strict + overflowRejects;
            }
        }
        if (!sb.isEmpty()) {
            log.warn("Login throttle: rejected {} attempts since the last report ({})", total, sb);
        }
    }

    /** Forgets every counter and, in memory, every known client secret (tests). */
    public void clear() {
        counters.values().forEach(Map::clear);
        knownSecrets.clear();
    }

    int trackedEntries() {
        return counters.values().stream().mapToInt(Map::size).sum();
    }

    Counter peek(String kind, String value) {
        return counters.get(Kind.valueOf(kind.toUpperCase(Locale.ROOT).replace('-', '_'))).get(key(kind, value));
    }

    /** Tests: 0 skips the sample, so every eviction goes through the full scan. */
    void setEvictionSample(int sample) {
        this.evictionSample = sample;
    }

    long fullScans() {
        return fullScans.get();
    }

    /** Tests: shrink the client tables. */
    void setClientCapacity(int capacity) {
        this.clientCapacity = capacity;
    }

    /** Overflow shard of a value, as {@link #reserve} picks it. */
    int overflowShard(String kind, String value) {
        return shard(key(kind, value));
    }

    Counter peekOverflow(String kind, int shard) {
        Kind k = Kind.valueOf(kind.toUpperCase(Locale.ROOT));
        return counters.get(k).get(overflowKeys.get(k)[shard]);
    }

    private static int shard(Key key) {
        return (int) Long.remainderUnsigned(key.a(), OVERFLOW_SHARDS);
    }

    private Limits limits(Kind kind) {
        return switch (kind) {
            case USER -> properties.getUser();
            case IP -> properties.getIp();
            case IP56 -> properties.getPrefix56();
            case IP48 -> properties.getPrefix48();
            case DEVICE -> properties.getDevice();
            case DEVICES_BEFORE_CHANGE -> properties.getDevicesBeforeChange();
            case PASSWORD -> properties.getPasswordChange();
            case CLIENT -> properties.getClient();
            case CLIENT_ID -> properties.getClientId();
        };
    }

    private int capacity(Kind kind) {
        return kind == Kind.CLIENT || kind == Kind.CLIENT_ID ? clientCapacity : properties.getMaxEntries();
    }

    /** Lock expired → fresh window; window expired without a lock → count restarts. In-flight is kept. */
    private static Counter normalize(Counter c, Limits limits, long now) {
        if (c == null) {
            return null;
        }
        if (c.lockedUntil() != 0 && c.lockedUntil() <= now) {
            return new Counter(0, c.inFlight(), now, 0, 0);
        }
        if (c.lockedUntil() == 0 && now - c.windowStart() >= limits.getWindow().toMillis()) {
            return new Counter(0, c.inFlight(), now, 0, 0);
        }
        return c;
    }

    /** @param strict strict mode: one attempt at a time, and rejected after one failure in the window */
    private Reservation reserve(Kind kind, Key key, long now, Exemption exemption, boolean strict) {
        ConcurrentHashMap<Key, Counter> map = counters.get(kind);
        Key effective = key;
        boolean overflow = false;
        if (!map.containsKey(key) && map.size() >= capacity(kind) && !makeRoom(kind, now)) {
            // Full of active entries: the new key is counted on its overflow shard (salted hash).
            effective = overflowKeys.get(kind)[shard(key)];
            overflow = true;
            overflowed.get(kind).incrementAndGet();
        }
        boolean overflowSlot = overflow;
        Limits limits = overflowSlot ? overflowLimits(kind) : limits(kind);
        Key slotKey = effective;
        Reservation[] out = new Reservation[1];
        map.compute(slotKey, (k, old) -> {
            Counter c = normalize(old, limits, now);
            if (c == null) {
                c = new Counter(0, 0, now, 0, 0);
            }
            int max = limits.getMaxFailures();
            // Overflow keys are shared, so they never lock: a short window and the in-flight bound reject fast.
            boolean locked = !overflowSlot && c.lockedAt(now);
            // Strict mode only tightens tracked per-source keys: an overflow shard is shared by bystanders.
            boolean full = c.failures() + c.inFlight() >= (strict && !overflowSlot ? 1 : max);
            boolean reject = switch (exemption) {
                case NONE -> locked || full;
                case KNOWN_SECRET -> !overflowSlot && (locked || full)
                        && c.rejections() >= properties.getMaxRejectionsPerLock();
                case FULL -> false;
            };
            if (reject) {
                if (!grantsExemption(kind)) {
                    (locked ? rejectedLocked : overflowSlot ? rejectedOverflow
                            : strict ? rejectedStrict : rejectedInFlight).get(kind).incrementAndGet();
                }
                Duration retry = locked ? Duration.ofMillis(c.lockedUntil() - now)
                        : c.failures() > 0
                        ? Duration.ofMillis(Math.max(1000, c.windowStart() + limits.getWindow().toMillis() - now))
                        : Duration.ofSeconds(1);
                out[0] = new Reservation(false, null, retry);
                return c.idleAt(now) ? null : new Counter(c.failures(), c.inFlight(), c.windowStart(),
                        c.lockedUntil(), c.rejections() + 1);
            }
            out[0] = new Reservation(true, new Slot(kind, slotKey, overflowSlot), Duration.ZERO);
            return new Counter(c.failures(), c.inFlight() + 1, c.windowStart(),
                    overflowSlot ? 0 : c.lockedUntil(), c.rejections());
        });
        return out[0];
    }

    /** A refusal of these keys costs the exemption, not the attempt, so it is no rejection. */
    private static boolean grantsExemption(Kind kind) {
        return kind == Kind.DEVICE || kind == Kind.DEVICES_BEFORE_CHANGE;
    }

    /** Same failure threshold as the kind, but a 60 s window and no lock (see reserve/completeSlot). */
    private Limits overflowLimits(Kind kind) {
        return new Limits(limits(kind).getMaxFailures(), OVERFLOW_WINDOW, OVERFLOW_WINDOW);
    }

    private void release(List<Slot> slots, long now) {
        slots.forEach(slot -> completeSlot(slot, Outcome.NONE, now));
    }

    /** @return the failure count that just locked the key, or 0 */
    private int completeSlot(Slot slot, Outcome outcome, long now) {
        Limits limits = slot.overflow() ? overflowLimits(slot.kind()) : limits(slot.kind());
        int[] lockedAfter = {0};
        counters.get(slot.kind()).computeIfPresent(slot.key(), (k, old) -> {
            Counter c = normalize(old, limits, now);
            int inFlight = Math.max(0, c.inFlight() - 1);
            int failures = c.failures();
            long windowStart = c.windowStart();
            long lockedUntil = c.lockedUntil();
            if (outcome == Outcome.FAILURE) {
                failures++;
                if (!slot.overflow() && failures >= limits.getMaxFailures() && lockedUntil <= now) {
                    lockedUntil = now + limits.getLockDuration().toMillis();
                    lockedAfter[0] = failures;
                }
            } else if (outcome == Outcome.SUCCESS && !slot.kind().shared && !slot.overflow()) {
                // A success proves the credential: reset the count, but an active lock stays, so a
                // legitimate login never hands an attacker a fresh budget. An overflow key is shared, so
                // one user's success proves nothing about the others and never resets it.
                failures = 0;
                windowStart = now;
            }
            Counter next = new Counter(failures, inFlight, windowStart, lockedUntil, c.rejections());
            return next.idleAt(now) ? null : next;
        });
        return lockedAfter[0];
    }

    private void logLock(Kind kind, String clientId, int failures) {
        long seconds = limits(kind).getLockDuration().toSeconds();
        if (kind == Kind.CLIENT) {
            // Failures are only counted for registered clients, so this is never attacker-chosen text.
            log.warn("Login throttle: client '{}' locked for {} s after {} failed attempts",
                    sanitize(clientId), seconds, failures);
        } else if (kind == Kind.CLIENT_ID) {
            log.warn("Login throttle: client '{}' in strict mode for {} s after {} failed attempts from all sources "
                    + "(one attempt at a time per source, rejected after one failure)", sanitize(clientId), seconds, failures);
        } else if (kind == Kind.IP48) {
            log.warn("Login throttle: {} in strict mode for {} s after {} failed attempts "
                    + "(one failed attempt per /56)", kind.label, seconds, failures);
        } else {
            log.warn("Login throttle: {} locked for {} s after {} failed attempts", kind.label, seconds, failures);
        }
    }

    private static String sanitize(String value) {
        String s = value == null ? "" : value.replaceAll("[^A-Za-z0-9._:-]", "?");
        return s.length() <= 64 ? s : s.substring(0, 64);
    }

    private void purge(Kind kind, long now) {
        Limits limits = limits(kind);
        Limits overflow = overflowLimits(kind);
        ConcurrentHashMap<Key, Counter> map = counters.get(kind);
        for (Key key : map.keySet()) {
            map.computeIfPresent(key, (k, c) -> {
                Counter n = normalize(c, allOverflowKeys.contains(k) ? overflow : limits, now);
                return n.idleAt(now) ? null : n;
            });
        }
    }

    private static boolean evictable(Counter c, long now) {
        return !c.lockedAt(now) && c.inFlight() == 0;
    }

    /**
     * Bounded work: evict the entry with the fewest failures out of a small sample; if the sample holds no
     * evictable entry, at most every 10 s per table, purge and scan the whole table. Locked or in-flight
     * entries are never evicted.
     */
    private boolean makeRoom(Kind kind, long now) {
        ConcurrentHashMap<Key, Counter> map = counters.get(kind);
        Key victim = pickVictim(map, now, evictionSample);
        if (victim == null) {
            AtomicLong last = lastFullScan.get(kind);
            long previous = last.get();
            if (now - previous >= FULL_SCAN_INTERVAL_MILLIS && last.compareAndSet(previous, now)) {
                fullScans.incrementAndGet();
                purge(kind, now);
                if (map.size() < capacity(kind)) {
                    return true;
                }
                victim = pickVictim(map, now, Integer.MAX_VALUE);
            }
        }
        if (victim != null) {
            map.computeIfPresent(victim, (k, c) -> evictable(c, now) ? null : c);
        }
        return map.size() < capacity(kind);
    }

    private Key pickVictim(Map<Key, Counter> map, long now, int sample) {
        if (sample <= 0) {
            return null;
        }
        Key victim = null;
        int fewest = Integer.MAX_VALUE;
        int seen = 0;
        for (Map.Entry<Key, Counter> e : map.entrySet()) {
            Counter c = e.getValue();
            if (!allOverflowKeys.contains(e.getKey()) && evictable(c, now) && c.failures() < fewest) {
                victim = e.getKey();
                fewest = c.failures();
            }
            if (++seen >= sample) {
                break;
            }
        }
        return victim;
    }

    Key key(String kind, String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(keySalt);
            byte[] d = digest.digest((kind + ":" + value).getBytes(StandardCharsets.UTF_8));
            ByteBuffer b = ByteBuffer.wrap(d);
            return new Key(b.getLong(), b.getLong(), b.getLong(), b.getLong());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** IPv4 as is; IPv6 aggregated to its /64 (one subscriber); null when there is no IP. */
    public static String network(String ip) {
        if (ip == null || ip.isBlank()) {
            return null;
        }
        String prefix = ipv6Prefix(ip, 64);
        return prefix == null ? ip : prefix;
    }

    /** @return the network of an IPv6 address; null for anything else */
    private static @Nullable String ipv6Prefix(String ip, int bits) {
        if (ip.indexOf(':') < 0) {
            return null;
        }
        try {
            byte[] bytes = InetAddress.ofLiteral(ip).getAddress();
            if (bytes.length != 16) {
                return null;
            }
            Arrays.fill(bytes, bits / 8, 16, (byte) 0);
            return InetAddress.getByAddress(bytes).getHostAddress() + "/" + bits;
        } catch (IllegalArgumentException | java.net.UnknownHostException e) {
            return null;
        }
    }
}
