package ch.furchert.homelab.auth.config;

import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.function.IntConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A check takes the work of one bcrypt hash at the configured cost, also against a stored value with a lower cost and
 * whatever the result. One step of the cost doubles the work, so after a check at cost c one hash at each cost from c
 * to the configured cost minus 1 adds up to the full amount. A stored value that is not bcrypt gets one full hash.
 * An empty password is refused without any hash, whatever is stored. A stored value with a higher cost than configured
 * still takes longer.
 */
final class EvenCostPasswordEncoder implements PasswordEncoder {

    private static final Pattern BCRYPT = Pattern.compile("^(?:\\{bcrypt})?\\$2[aby]?\\$(\\d\\d)\\$.*");
    /** Not the presented password: bcrypt refuses to encode more than 72 bytes. */
    private static final String FILLER = "work without a result";

    private final PasswordEncoder delegate;
    private final int strength;
    private final IntConsumer hashAtCost;

    EvenCostPasswordEncoder(PasswordEncoder delegate, int strength) {
        this(delegate, strength, cost -> new BCryptPasswordEncoder(cost).encode(FILLER));
    }

    EvenCostPasswordEncoder(PasswordEncoder delegate, int strength, IntConsumer hashAtCost) {
        this.delegate = delegate;
        this.strength = strength;
        this.hashAtCost = hashAtCost;
    }

    @Override
    public @Nullable String encode(@Nullable CharSequence rawPassword) {
        return delegate.encode(rawPassword);
    }

    @Override
    public boolean matches(@Nullable CharSequence rawPassword, @Nullable String encodedPassword) {
        boolean matches = delegate.matches(rawPassword, encodedPassword);
        if (rawPassword != null && !rawPassword.isEmpty() && encodedPassword != null && !encodedPassword.isEmpty()) {
            Matcher stored = BCRYPT.matcher(encodedPassword);
            if (!stored.matches()) {
                hashAtCost.accept(strength);
            } else {
                for (int cost = Integer.parseInt(stored.group(1)); cost < strength; cost++) {
                    hashAtCost.accept(cost);
                }
            }
        }
        return matches;
    }

    @Override
    public boolean upgradeEncoding(@Nullable String encodedPassword) {
        return delegate.upgradeEncoding(encodedPassword);
    }
}
