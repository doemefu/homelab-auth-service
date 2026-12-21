package ch.furchert.homelab.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** #104: the production defaults in the real {@code src/main/resources/application.yaml} bind as documented. */
class ProductionYamlLoginThrottleTest {

    @Test
    void productionDefaultsBind() throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);

        LoginThrottleProperties p = Binder.get(environment)
                .bind("app.login-throttle", LoginThrottleProperties.class).get();

        assertThat(p.isEnabled()).isTrue();
        assertThat(p.getUser().getMaxFailures()).isEqualTo(10);
        assertThat(p.getUser().getWindow()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p.getUser().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getUserLockEscalation().getMaxDuration()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p.getUserLockEscalation().getResetAfter()).isEqualTo(Duration.ofHours(1));
        assertThat(p.getIp().getMaxFailures()).isEqualTo(20);
        assertThat(p.getIp().getWindow()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p.getIp().getLockDuration()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p.getClient().getMaxFailures()).isEqualTo(10);
        assertThat(p.getClient().getWindow()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClient().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClientId().getMaxFailures()).isEqualTo(50);
        assertThat(p.getClientId().getWindow()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClientId().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getKnownGoodTtl()).isEqualTo(Duration.ofDays(30));
        assertThat(p.getMaxEntries()).isEqualTo(30_000);
    }

    /** #155: the variable names given in DEPLOYMENT.md override the YAML values. */
    @Test
    void documentedEscalationVariablesOverrideTheYaml() throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource("test-systemEnvironment", Map.of(
                "APP_LOGIN_THROTTLE_USER_LOCK_ESCALATION_MAX_DURATION", "5m",
                "APP_LOGIN_THROTTLE_USER_LOCK_ESCALATION_RESET_AFTER", "2h")));
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);

        LoginThrottleProperties p = Binder.get(environment)
                .bind("app.login-throttle", LoginThrottleProperties.class).get();

        assertThat(p.getUserLockEscalation().getMaxDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getUserLockEscalation().getResetAfter()).isEqualTo(Duration.ofHours(2));
    }

    @Test
    void durationsShorterThanOneSecondAreRejected() {
        // Boot binds a unit-less Duration as milliseconds: "900" would silently disable a lock.
        LoginThrottleProperties p = new LoginThrottleProperties();
        p.getUser().setWindow(Duration.ofMillis(900));
        p.getIp().setLockDuration(Duration.ZERO);
        p.getUserLockEscalation().setMaxDuration(Duration.ofMillis(900));
        p.getUserLockEscalation().setResetAfter(Duration.ZERO);
        p.setKnownGoodTtl(Duration.ofMillis(-1));
        try (var factory = jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            assertThat(factory.getValidator().validate(p)).extracting(v -> v.getPropertyPath().toString())
                    .containsExactlyInAnyOrder("user.window", "ip.lockDuration", "knownGoodTtl",
                            "userLockEscalation.maxDuration", "userLockEscalation.resetAfter");
        }
    }
}
