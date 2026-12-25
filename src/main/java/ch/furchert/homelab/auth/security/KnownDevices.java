package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.repository.UserRepository;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Recognises a browser in which a user has signed in before, by a signed cookie. It only exempts attempts for that
 * user from the login throttle ({@link LoginThrottle#acquireLogin}); it never signs anybody in, so it stays valid after
 * a password reset. Cookies from before the last change of the account share a budget, though. A browser remembers one
 * user, the last one who signed in.
 * <p>
 * Value: {@code 1.<user id>.<issued at, epoch seconds>.<signature>}. It is never logged.
 */
@Component
@Slf4j
public class KnownDevices {

    /**
     * @param id                  identifies the cookie; as secret as the cookie itself
     * @param beforeAccountChange the sign-in was before {@code users.sign_in_valid_from}, the last change of the
     *                            password, username, role or status
     */
    public record KnownDevice(String id, long userId, boolean beforeAccountChange) {
    }

    /** The prefix makes browsers accept it only with Secure, Path=/ and without a Domain. */
    static final String COOKIE = "__Host-known-device";

    private static final Pattern VALUE = Pattern.compile("(1\\.(\\d{1,19})\\.(\\d{1,12}))\\.([A-Za-z0-9_-]{43})");

    private final SecretKeySpec key;
    private final UserRepository users;
    private final LoginThrottleProperties properties;
    private final Clock clock;

    @Autowired
    public KnownDevices(DerivedKeys keys, UserRepository users, LoginThrottleProperties properties) {
        this(keys, users, properties, Clock.systemUTC());
    }

    KnownDevices(DerivedKeys keys, UserRepository users, LoginThrottleProperties properties, Clock clock) {
        this.key = keys.derive("KNOWN-DEVICE-COOKIE");
        this.users = users;
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * @param username as submitted, trimmed
     * @return the device if this user has signed in there before, otherwise null
     */
    public @Nullable KnownDevice recognise(HttpServletRequest request, String username) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (COOKIE.equals(cookie.getName()) && cookie.getValue() != null) {
                Matcher value = VALUE.matcher(cookie.getValue());
                if (value.matches() && isSigned(value.group(1), value.group(4)) && !isExpired(value.group(3))) {
                    // Whole seconds: a sign-in in the second of the change counts as before it.
                    Instant issuedAt = Instant.ofEpochSecond(Long.parseLong(value.group(3)));
                    return find(username, users::findIdAndSignInValidFrom)
                            .filter(user -> user.id().toString().equals(value.group(2)))
                            .map(user -> new KnownDevice(cookie.getValue(), user.id(),
                                    issuedAt.isBefore(user.signInValidFrom())))
                            .orElse(null);
                }
            }
        }
        return null;
    }

    /**
     * Call it before the response is committed. A failure costs the exemption, not the login. The cookie has the time of
     * the password check, so one from before a change of the account never looks newer than the change.
     */
    public void remember(HttpServletResponse response, Authentication signIn) {
        Instant signedInAt = AccountSignIn.passwordConfirmedAt(signIn).orElseGet(clock::instant);
        find(signIn.getName(), users::findIdByUsername).ifPresent(id -> {
            String signed = "1." + id + "." + signedInAt.getEpochSecond();
            response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(COOKIE, signed + "." + signature(signed))
                    .httpOnly(true).secure(true).sameSite("Lax").path("/")
                    .maxAge(properties.getKnownDeviceTtl()).build().toString());
        });
    }

    private boolean isExpired(String issuedAt) {
        Duration age = Duration.between(Instant.ofEpochSecond(Long.parseLong(issuedAt)), clock.instant());
        return age.compareTo(properties.getKnownDeviceTtl()) >= 0;
    }

    /** Compares the encoded forms, so exactly one spelling of a cookie is valid. */
    private boolean isSigned(String signed, String signature) {
        return MessageDigest.isEqual(signature(signed).getBytes(StandardCharsets.US_ASCII),
                signature.getBytes(StandardCharsets.US_ASCII));
    }

    private String signature(String signed) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(DerivedKeys.hmac(key, signed));
    }

    private static <T> Optional<T> find(String username, Function<String, Optional<T>> query) {
        try {
            return query.apply(username);
        } catch (DataAccessException | TransactionException e) {
            log.warn("Known device not checked: {}", e.getClass().getSimpleName());
            return Optional.empty();
        }
    }
}
