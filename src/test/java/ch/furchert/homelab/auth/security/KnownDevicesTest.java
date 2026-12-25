package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginEventProperties;
import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.repository.UserRepository.IdAndSignInValidFrom;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(OutputCaptureExtension.class)
class KnownDevicesTest {

    static final String KEY = "test-login-event-hmac-key-0123456789abcdef";

    private final UserRepository users = mock(UserRepository.class);
    private final LoginThrottleTest.TestClock clock = new LoginThrottleTest.TestClock();
    private KnownDevices devices;

    static DerivedKeys keys(String hmacKey) {
        LoginEventProperties properties = new LoginEventProperties();
        properties.setHmacKey(hmacKey);
        return new DerivedKeys(properties);
    }

    private KnownDevices knownDevices(String hmacKey) {
        return new KnownDevices(keys(hmacKey), users, new LoginThrottleProperties(), clock);
    }

    @BeforeEach
    void setUp() {
        devices = knownDevices(KEY);
        user("alex", 7L, Instant.EPOCH);
        user("kim", 8L, Instant.EPOCH);
    }

    private void user(String name, long id, Instant signInValidFrom) {
        when(users.findIdByUsername(name)).thenReturn(Optional.of(id));
        when(users.findIdAndSignInValidFrom(name)).thenReturn(Optional.of(new IdAndSignInValidFrom(id, signInValidFrom)));
    }

    private Authentication signInOf(String username) {
        return new TestingAuthenticationToken(username, null, List.of(FactorGrantedAuthority
                .withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).issuedAt(clock.instant()).build()));
    }

    private String signIn(KnownDevices at, String username) {
        MockHttpServletResponse response = new MockHttpServletResponse();
        at.remember(response, signInOf(username));
        return response.getCookie(KnownDevices.COOKIE).getValue();
    }

    private static MockHttpServletRequest with(String value) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("JSESSIONID", "x"), new Cookie(KnownDevices.COOKIE, value));
        return request;
    }

    @Test
    void theCookieIsForThisHostOverTlsOnly() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        devices.remember(response, signInOf("alex"));
        assertThat(response.getHeader("Set-Cookie")).startsWith("__Host-known-device=1.7.")
                .contains("; Path=/;").contains("Max-Age=15552000").contains("; Secure").contains("; HttpOnly")
                .contains("; SameSite=Lax").doesNotContain("Domain").doesNotContain("alex");
    }

    @Test
    void recognisesTheDeviceOnlyForTheUserWhoSignedIn() {
        String cookie = signIn(devices, "alex");
        assertThat(devices.recognise(with(cookie), "alex")).isEqualTo(new KnownDevices.KnownDevice(cookie, 7, false));
        assertThat(devices.recognise(with(cookie), "kim")).isNull();
        assertThat(devices.recognise(with(cookie), "nobody")).isNull();
        assertThat(devices.recognise(new MockHttpServletRequest(), "alex")).isNull();
    }

    @Test
    void aLaterHolderOfTheNameIsAnotherUser() {
        String cookie = signIn(devices, "alex");
        user("alex", 9L, Instant.EPOCH);
        assertThat(devices.recognise(with(cookie), "alex")).isNull();
    }

    @Test
    void tellsWhetherTheSignInWasBeforeTheLastChangeOfTheAccount() {
        String cookie = signIn(devices, "alex");
        Instant signedInAt = clock.instant();
        user("alex", 7L, signedInAt);
        assertThat(devices.recognise(with(cookie), "alex").beforeAccountChange()).isFalse();
        user("alex", 7L, signedInAt.plusMillis(1));   // the same second counts as before
        assertThat(devices.recognise(with(cookie), "alex").beforeAccountChange()).isTrue();
        clock.advance(Duration.ofSeconds(1));
        assertThat(devices.recognise(with(signIn(devices, "alex")), "alex").beforeAccountChange()).isFalse();
    }

    /** The account can change between the check of the password and the answer. */
    @Test
    void theCookieHasTheTimeOfThePasswordCheck() {
        Authentication signIn = signInOf("alex");
        clock.advance(Duration.ofSeconds(2));
        user("alex", 7L, clock.instant());
        clock.advance(Duration.ofSeconds(2));
        MockHttpServletResponse response = new MockHttpServletResponse();
        devices.remember(response, signIn);
        String cookie = response.getCookie(KnownDevices.COOKIE).getValue();
        assertThat(devices.recognise(with(cookie), "alex").beforeAccountChange()).isTrue();
    }

    @Test
    void everyOtherSpellingOfTheValueIsRefusedWithoutAskingTheDatabase() {
        String cookie = signIn(devices, "alex");
        String[] parts = cookie.split("\\.");
        // The last character of the signature carries two unused bits; the next one of the alphabet decodes the same.
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        char last = cookie.charAt(cookie.length() - 1);
        String sameBytes = cookie.substring(0, cookie.length() - 1) + alphabet.charAt(alphabet.indexOf(last) + 1);
        UserRepository unused = mock(UserRepository.class);
        KnownDevices strict = new KnownDevices(keys(KEY), unused, new LoginThrottleProperties(), clock);
        for (String changed : List.of("", "1", cookie + "=", cookie + ".x", sameBytes,
                "1.8." + parts[2] + "." + parts[3], "1.07." + parts[2] + "." + parts[3],
                "1.7." + (Long.parseLong(parts[2]) + 1) + "." + parts[3], "2.7." + parts[2] + "." + parts[3],
                "1.7." + parts[2] + "." + "A".repeat(43), "x".repeat(8000))) {
            assertThat(strict.recognise(with(changed), "alex")).as(changed).isNull();
        }
        verifyNoInteractions(unused);
    }

    @Test
    void theDeviceIsForgottenAfter180Days() {
        String cookie = signIn(devices, "alex");
        clock.advance(Duration.ofDays(180).minusSeconds(1));
        assertThat(devices.recognise(with(cookie), "alex")).isNotNull();
        clock.advance(Duration.ofSeconds(1));
        assertThat(devices.recognise(with(cookie), "alex")).isNull();
    }

    @Test
    void theCookieStaysValidAfterARestartOnlyWithAConfiguredKey() {
        assertThat(knownDevices(KEY).recognise(with(signIn(devices, "alex")), "alex")).isNotNull();
        for (String unusable : new String[] {null, "", "too-short"}) {
            KnownDevices before = knownDevices(unusable);
            String cookie = signIn(before, "alex");
            assertThat(before.recognise(with(cookie), "alex")).isNotNull();
            assertThat(knownDevices(unusable).recognise(with(cookie), "alex")).isNull();
        }
    }

    @Test
    void anotherKeyOrPurposeGivesAnotherSignature() {
        assertThat(knownDevices(KEY + "2").recognise(with(signIn(devices, "alex")), "alex")).isNull();
        assertThat(keys(KEY).derive("KNOWN-DEVICE-COOKIE").getEncoded())
                .isNotEqualTo(keys(KEY).derive("KNOWN-CLIENT-SECRET").getEncoded());
    }

    @Test
    void aFailingDatabaseCostsTheExemptionButNotTheLogin(CapturedOutput out) {
        String cookie = signIn(devices, "alex");
        when(users.findIdByUsername("alex")).thenThrow(new QueryTimeoutException("timeout for alex"));
        when(users.findIdAndSignInValidFrom("alex")).thenThrow(new QueryTimeoutException("timeout for alex"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        devices.remember(response, signInOf("alex"));
        assertThat(response.getCookie(KnownDevices.COOKIE)).isNull();
        assertThat(devices.recognise(with(cookie), "alex")).isNull();
        assertThat(out.getAll()).contains("Known device not checked: QueryTimeoutException")
                .doesNotContain("alex").doesNotContain(cookie);
    }
}
