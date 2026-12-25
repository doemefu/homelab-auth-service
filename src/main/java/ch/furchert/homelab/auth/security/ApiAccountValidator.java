package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Accepts a user's access token on the admin API ({@code /api/v1/**}) only while the account is as the token says: the
 * user in {@code sub} exists, is ACTIVE, has the role in the {@code role} claim, and the token was issued after the
 * last change that requires a new sign-in ({@link User#getSignInValidFrom()}). Only user tokens carry {@code role};
 * the {@code client_credentials} tokens of services are not affected.
 */
@RequiredArgsConstructor
public class ApiAccountValidator implements OAuth2TokenValidator<Jwt> {

    private static final OAuth2Error ACCOUNT_CHANGED = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
            "The token no longer matches the account", null);

    private final UserRepository users;

    /** {@code decoder} with this validator applied after it (its own validators run first). */
    public static JwtDecoder restrict(JwtDecoder decoder, UserRepository users) {
        ApiAccountValidator validator = new ApiAccountValidator(users);
        return token -> {
            Jwt jwt = decoder.decode(token);
            OAuth2TokenValidatorResult result = validator.validate(jwt);
            if (result.hasErrors()) {
                throw new JwtValidationException(ACCOUNT_CHANGED.getDescription(), result.getErrors());
            }
            return jwt;
        };
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        if (!token.hasClaim("role")) {
            return OAuth2TokenValidatorResult.success();
        }
        return token.getSubject() != null && users.findByUsername(token.getSubject())
                .filter(user -> matches(token, user)).isPresent()
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(ACCOUNT_CHANGED);
    }

    /** The rule for a user's token; also used by {@link ApiCaller} when a write has locked the row. */
    static boolean matches(Jwt token, User user) {
        // iat has whole seconds, so a token from the second of the change may be older than the change: refused.
        Instant validFrom = user.getSignInValidFrom();
        Instant seconds = validFrom.truncatedTo(ChronoUnit.SECONDS);
        Instant earliest = seconds.equals(validFrom) ? seconds : seconds.plusSeconds(1);
        return AccountSignIn.ACTIVE.equals(user.getStatus())
                && user.getRole().name().equals(token.getClaimAsString("role"))
                && token.getIssuedAt() != null && !token.getIssuedAt().isBefore(earliest);
    }
}
