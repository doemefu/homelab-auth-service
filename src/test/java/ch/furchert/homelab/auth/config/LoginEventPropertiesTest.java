package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LoginEventPropertiesTest {

    /** The Javadoc of {@link LoginEventProperties} states this sum. */
    @Test
    void defaultBudgetsOverTheTtlStayBelowTheRowLimit() {
        LoginEventProperties p = new LoginEventProperties();
        long rows = p.getTtl().toMinutes() * (p.getAccountFailuresPerMinute() + p.getUnknownNameFailuresPerMinute())
                + p.getAccountFailureBurst() + p.getUnknownNameFailureBurst();
        assertThat(rows).isEqualTo(195_000).isLessThan(p.getMaxFailureRows());
    }
}
