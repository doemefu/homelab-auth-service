package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The work of a check, counted in bcrypt rounds (2^cost) instead of time. */
class EvenCostPasswordEncoderTest {

    private static final String PW = "a-throwaway-test-passphrase";
    private static final int STRENGTH = 8;

    private final List<Integer> additional = new ArrayList<>();
    private final EvenCostPasswordEncoder encoder =
            new EvenCostPasswordEncoder(PasswordEncoders.delegating(STRENGTH), STRENGTH, additional::add);

    private long additionalRounds() {
        return additional.stream().mapToLong(cost -> 1L << cost).sum();
    }

    @ParameterizedTest
    @ValueSource(ints = {4, 5, 6, 7, 8})
    void everyCheckTakesTheRoundsOfTheConfiguredCost(int storedCost) {
        String hash = new BCryptPasswordEncoder(storedCost).encode(PW);
        for (String stored : List.of(hash, "{bcrypt}" + hash)) {
            for (String presented : List.of(PW, "wrong")) {
                additional.clear();
                assertThat(encoder.matches(presented, stored)).isEqualTo(PW.equals(presented));
                assertThat((1L << storedCost) + additionalRounds()).isEqualTo(1L << STRENGTH);
            }
        }
    }

    @Test
    void aStoredValueWithoutBcryptGetsOneFullHash() {
        assertThat(encoder.matches("wrong", "{noop}" + PW)).isFalse();
        assertThat(additional).containsExactly(STRENGTH);
    }

    @Test
    void anEmptyPasswordTakesNoHashWhateverIsStored() {
        assertThat(encoder.matches("", new BCryptPasswordEncoder(4).encode(PW))).isFalse();
        assertThat(encoder.matches(null, "{noop}" + PW)).isFalse();
        assertThat(additional).isEmpty();
    }

    @Test
    void aPasswordLongerThanBcryptEncodesIsRefusedLikeAnyOther() {
        var real = new EvenCostPasswordEncoder(PasswordEncoders.delegating(5), 5);
        assertThat(real.matches("x".repeat(100), new BCryptPasswordEncoder(4).encode(PW))).isFalse();
    }
}
