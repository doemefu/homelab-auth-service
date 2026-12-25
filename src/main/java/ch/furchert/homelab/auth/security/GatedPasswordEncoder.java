package ch.furchert.homelab.auth.security;

import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Runs every hash of the delegate through the {@link HashingGate}, one permit per call. */
public class GatedPasswordEncoder implements PasswordEncoder {

    private final PasswordEncoder delegate;
    private final HashingGate gate;
    private final HashingGate.Lane lane;

    /** @param lane the lane of callers that did not open a scope */
    public GatedPasswordEncoder(PasswordEncoder delegate, HashingGate gate, HashingGate.Lane lane) {
        this.delegate = delegate;
        this.gate = gate;
        this.lane = lane;
    }

    @Override
    public @Nullable String encode(@Nullable CharSequence rawPassword) {
        return gate.run(lane, () -> delegate.encode(rawPassword));
    }

    @Override
    public boolean matches(@Nullable CharSequence rawPassword, @Nullable String encodedPassword) {
        return gate.run(lane, () -> delegate.matches(rawPassword, encodedPassword));
    }

    @Override
    public boolean upgradeEncoding(@Nullable String encodedPassword) {
        return delegate.upgradeEncoding(encodedPassword);
    }
}
