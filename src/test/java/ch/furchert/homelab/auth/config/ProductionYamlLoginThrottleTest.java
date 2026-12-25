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
import java.util.stream.Stream;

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
        assertThat(p.getIp().getMaxFailures()).isEqualTo(8);
        assertThat(p.getIp().getWindow()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p.getIp().getLockDuration()).isEqualTo(Duration.ofMinutes(15));
        assertThat(p).usingRecursiveComparison().isEqualTo(new LoginThrottleProperties());   // file and class agree
        assertThat(p.getPrefix56().getMaxFailures()).isEqualTo(40);
        assertThat(p.getPrefix48().getMaxFailures()).isEqualTo(120);
        assertThat(p.getDevice().getMaxFailures()).isEqualTo(10);
        assertThat(p.getDevicesBeforeChange().getMaxFailures()).isEqualTo(30);
        assertThat(p.getPasswordChange().getMaxFailures()).isEqualTo(10);
        assertThat(p.getPasswordChange().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClient().getMaxFailures()).isEqualTo(10);
        assertThat(p.getClient().getWindow()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClient().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClientId().getMaxFailures()).isEqualTo(50);
        assertThat(p.getClientId().getWindow()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getClientId().getLockDuration()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getMaxRejectionsPerLock()).isEqualTo(1000);
        assertThat(p.getKnownDeviceTtl()).isEqualTo(Duration.ofDays(180));
        assertThat(p.getKnownSecretTtl()).isEqualTo(Duration.ofDays(30));
        assertThat(p.getMaxEntries()).isEqualTo(30_000);
    }

    @Test
    void theHashingGateDefaultsBindAndLeaveMostTomcatThreadsFree() throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);

        HashingGateProperties p = Binder.get(environment)
                .bind("app.hashing-gate", HashingGateProperties.class).get();

        assertThat(p).usingRecursiveComparison().isEqualTo(new HashingGateProperties());
        assertThat(p.isEnabled()).isTrue();
        assertThat(Stream.of(p.getLogin(), p.getReserved(), p.getUnknownClient(), p.getKnownClient())
                .mapToInt(lane -> lane.getPermits() + lane.getMaxWaiting()).sum()).isEqualTo(69).isLessThan(100);
    }

    /** The variable names of the runbook. */
    @Test
    void environmentVariablesOverrideTheFile() throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, Map.of(
                        "APP_HASHING_GATE_ENABLED", "false", "APP_HASHING_GATE_KNOWN_CLIENT_MAX_WAITING", "9",
                        "APP_LOGIN_THROTTLE_USER_MAX_FAILURES", "50", "APP_LOGIN_THROTTLE_IP_MAX_FAILURES", "60")));
        new YamlPropertySourceLoader()
                .load("main-application-yaml", new FileSystemResource("src/main/resources/application.yaml"))
                .forEach(environment.getPropertySources()::addLast);

        Binder binder = Binder.get(environment);
        HashingGateProperties gate = binder.bind("app.hashing-gate", HashingGateProperties.class).get();
        assertThat(gate.isEnabled()).isFalse();
        assertThat(gate.getKnownClient().getMaxWaiting()).isEqualTo(9);
        LoginThrottleProperties throttle = binder.bind("app.login-throttle", LoginThrottleProperties.class).get();
        assertThat(throttle.getUser().getMaxFailures()).isEqualTo(50);
        assertThat(throttle.getIp().getMaxFailures()).isEqualTo(60);
    }

    @Test
    void durationsShorterThanOneSecondAreRejected() {
        // Boot binds a unit-less Duration as milliseconds: "900" would silently disable a lock.
        LoginThrottleProperties p = new LoginThrottleProperties();
        p.getUser().setWindow(Duration.ofMillis(900));
        p.getIp().setLockDuration(Duration.ZERO);
        p.setKnownDeviceTtl(Duration.ofMillis(-1));
        try (var factory = jakarta.validation.Validation.buildDefaultValidatorFactory()) {
            assertThat(factory.getValidator().validate(p)).extracting(v -> v.getPropertyPath().toString())
                    .containsExactlyInAnyOrder("user.window", "ip.lockDuration", "knownDeviceTtl");
        }
    }
}
