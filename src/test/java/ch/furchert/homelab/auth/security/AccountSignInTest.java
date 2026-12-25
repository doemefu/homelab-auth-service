package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The rules of {@link AccountSignIn} and of its two users: the session filter and the admin API's token check. */
class AccountSignInTest {

    private static final Instant CHANGED = Instant.parse("2026-12-25T10:00:00.500Z");

    private final UserRepository users = mock(UserRepository.class);
    private final AccountSignIn accountSignIn = new AccountSignIn(users);
    private final User user = new User();

    @BeforeEach
    void setUp() {
        user.setUsername("alex");
        user.setRole(Role.ADMIN);
        user.setSignInValidFrom(CHANGED);
        when(users.findByUsername("alex")).thenReturn(Optional.of(user));
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private static Authentication signIn(String username, Instant passwordAt) {
        List<GrantedAuthority> authorities = new ArrayList<>(List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
        if (passwordAt != null) {
            authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    .issuedAt(passwordAt).build());
        }
        return UsernamePasswordAuthenticationToken.authenticated(username, null, authorities);
    }

    @Test
    void acceptsASignInFromTheMomentOfTheChangeOn() {
        assertThat(accountSignIn.accountOf(signIn("alex", CHANGED.minusNanos(1000)))).isEmpty();
        assertThat(accountSignIn.accountOf(signIn("alex", CHANGED))).contains(user);
        assertThat(accountSignIn.accountOf(signIn("alex", CHANGED.plusSeconds(1)))).contains(user);
    }

    @Test
    void refusesAnUnknownOrInactiveUserAndAMissingSignIn() {
        assertThat(accountSignIn.accountOf(null)).isEmpty();
        assertThat(accountSignIn.accountOf(signIn("nobody", Instant.now()))).isEmpty();
        user.setStatus("INACTIVE");
        assertThat(accountSignIn.accountOf(signIn("alex", Instant.now()))).isEmpty();
    }

    @Test
    void acceptsAnAuthorizationWithoutThePasswordFactorOnlyUntilTheFirstChange() {
        assertThat(accountSignIn.accountOf(signIn("alex", null))).isEmpty();
        user.setSignInValidFrom(Instant.EPOCH);
        assertThat(accountSignIn.accountOf(signIn("alex", null))).contains(user);
    }

    @Test
    void theRoleIsTheOneAtSignInOrUser() {
        assertThat(AccountSignIn.roleOf(user, signIn("alex", CHANGED))).isEqualTo(Role.ADMIN);
        user.setRole(Role.USER);
        assertThat(AccountSignIn.roleOf(user, signIn("alex", CHANGED))).isEqualTo(Role.USER);
        user.setRole(Role.ADMIN);
        assertThat(AccountSignIn.roleOf(user, UsernamePasswordAuthenticationToken.authenticated("alex", null,
                List.of(new SimpleGrantedAuthority("ROLE_USER"))))).isEqualTo(Role.USER);
    }

    @Test
    void aLoginSessionEndsTwelveHoursAfterThePassword() throws Exception {
        user.setSignInValidFrom(Instant.EPOCH);
        Duration limit = AccountSessionFilter.MAX_AGE;
        assertThat(limit).isEqualTo(Duration.ofHours(12));

        assertThat(sessionSurvives(signIn("alex", Instant.now().minus(limit).plusSeconds(60)))).isTrue();
        assertThat(sessionSurvives(signIn("alex", Instant.now().minus(limit).minusSeconds(1)))).isFalse();
    }

    private boolean sessionSurvives(Authentication signIn) throws Exception {
        MockHttpSession session = new MockHttpSession();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setSession(session);
        SecurityContextHolder.getContext().setAuthentication(signIn);
        Authentication[] seen = new Authentication[1];
        FilterChain chain = (req, res) -> seen[0] = SecurityContextHolder.getContext().getAuthentication();

        new AccountSessionFilter(accountSignIn).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(seen[0] == null).isEqualTo(session.isInvalid());
        return seen[0] == signIn;
    }

    @Test
    void theAdminApiNeedsATokenIssuedAfterTheSecondOfTheChange() {
        ApiAccountValidator validator = new ApiAccountValidator(users);
        Instant second = Instant.parse("2026-12-25T10:00:00Z");

        assertThat(validator.validate(token("alex", "ADMIN", second)).hasErrors()).isTrue();
        assertThat(validator.validate(token("alex", "ADMIN", second.plusSeconds(1))).hasErrors()).isFalse();
        // Creation stores a whole second.
        user.setSignInValidFrom(second);
        assertThat(validator.validate(token("alex", "ADMIN", second)).hasErrors()).isFalse();
        assertThat(validator.validate(token("alex", "ADMIN", second.minusSeconds(1))).hasErrors()).isTrue();
    }

    @Test
    void theAdminApiNeedsAnActiveUserWithTheRoleOfTheToken() {
        ApiAccountValidator validator = new ApiAccountValidator(users);
        Instant now = Instant.now();

        assertThat(validator.validate(token("nobody", "ADMIN", now)).hasErrors()).isTrue();
        assertThat(validator.validate(token("alex", "USER", now)).hasErrors()).isTrue();
        user.setStatus("INACTIVE");
        assertThat(validator.validate(token("alex", "ADMIN", now)).hasErrors()).isTrue();
        // A client_credentials token has no role and stands for no user.
        assertThat(validator.validate(token("device-service", null, now)).hasErrors()).isFalse();
    }

    private static Jwt token(String subject, String role, Instant issuedAt) {
        Jwt.Builder token = Jwt.withTokenValue("t").header("alg", "RS256").subject(subject).issuedAt(issuedAt);
        return (role == null ? token : token.claim("role", role)).build();
    }
}
