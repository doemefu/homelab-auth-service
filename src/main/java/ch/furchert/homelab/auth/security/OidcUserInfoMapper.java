package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.User;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.stereotype.Component;

import java.security.Principal;
import java.util.function.Function;

/**
 * User claims from the current {@code users} row. The sign-in that is stored with the authorization must still stand
 * for the account ({@link AccountSignIn}), otherwise {@code invalid_token} (401). {@code role} follows the same rule as
 * in the tokens.
 */
@Component
@RequiredArgsConstructor
public class OidcUserInfoMapper implements Function<OidcUserInfoAuthenticationContext, OidcUserInfo> {

    private final AccountSignIn accountSignIn;

    @Override
    public OidcUserInfo apply(OidcUserInfoAuthenticationContext context) {
        OAuth2Authorization authorization = context.getAuthorization();
        Authentication signIn = authorization.getAttribute(Principal.class.getName());

        User user = accountSignIn.accountOf(signIn)
                .orElseThrow(() -> new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_TOKEN));

        return OidcUserInfo.builder()
                .subject(user.getUsername())
                .email(user.getEmail())
                .claim("preferred_username", user.getUsername())
                .claim("role", AccountSignIn.roleOf(user, signIn).name())
                .build();
    }
}
