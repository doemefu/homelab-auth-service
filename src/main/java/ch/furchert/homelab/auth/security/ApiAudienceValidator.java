package ch.furchert.homelab.auth.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import java.util.List;

/**
 * Accepts a bearer token on the admin API ({@code /api/v1/**}) only if its {@code aud} contains this API's own
 * audience (docs/054, #101). A client id in {@code aud} is not enough, so a token without the API's audience is
 * refused even when it carries an admin role. {@code app.oidc} decides at issuance which tokens get it:
 * <ul>
 *   <li>{@code furchert-ch}: the signed-in user's access token ({@code user-token-audiences});</li>
 *   <li>{@code device-service}: its {@code client_credentials} token with scope {@code clients:admin};</li>
 *   <li>{@code data-service}: its {@code client_credentials} token with scope {@code login-events:read}.</li>
 * </ul>
 */
public class ApiAudienceValidator implements OAuth2TokenValidator<Jwt> {

    /** Must equal the value mapped in {@code app.oidc} (checked by {@code ProductionYamlServiceAudiencesTest}). */
    public static final String AUDIENCE = "https://auth.furchert.ch/api/v1";

    private static final OAuth2Error NOT_FOR_THIS_API = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
            "The token audience is not accepted by this API", null);

    /** {@code decoder} with this validator applied after it (its own validators run first). */
    public static JwtDecoder restrict(JwtDecoder decoder) {
        ApiAudienceValidator validator = new ApiAudienceValidator();
        return token -> {
            Jwt jwt = decoder.decode(token);
            OAuth2TokenValidatorResult result = validator.validate(jwt);
            if (result.hasErrors()) {
                throw new JwtValidationException(NOT_FOR_THIS_API.getDescription(), result.getErrors());
            }
            return jwt;
        };
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        List<String> audience = token.getAudience();
        return audience != null && audience.contains(AUDIENCE)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(NOT_FOR_THIS_API);
    }
}
