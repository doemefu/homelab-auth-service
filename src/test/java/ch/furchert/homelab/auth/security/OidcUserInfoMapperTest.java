package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;

import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OidcUserInfoMapperTest {

    UserRepository userRepository;
    OidcUserInfoMapper mapper;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        mapper = new OidcUserInfoMapper(new AccountSignIn(userRepository));
    }

    private OidcUserInfoAuthenticationContext contextFor(String username) {
        return contextFor(username, "ROLE_USER", Instant.now());
    }

    private OidcUserInfoAuthenticationContext contextFor(String username, String role, Instant signedInAt) {
        OAuth2Authorization authorization = mock(OAuth2Authorization.class);
        when(authorization.getAttribute(Principal.class.getName())).thenReturn(
                UsernamePasswordAuthenticationToken.authenticated(username, null, List.of(
                        new SimpleGrantedAuthority(role), FactorGrantedAuthority
                                .withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).issuedAt(signedInAt).build())));
        OidcUserInfoAuthenticationContext context = mock(OidcUserInfoAuthenticationContext.class);
        when(context.getAuthorization()).thenReturn(authorization);
        return context;
    }

    @Test
    void mapsSubjectFromUsername() {
        User user = userWith("dominic", "dominic@furchert.ch", Role.USER);
        when(userRepository.findByUsername("dominic")).thenReturn(Optional.of(user));

        OidcUserInfo info = mapper.apply(contextFor("dominic"));

        assertThat(info.getSubject()).isEqualTo("dominic");
    }

    @Test
    void mapsEmail() {
        User user = userWith("dominic", "dominic@furchert.ch", Role.USER);
        when(userRepository.findByUsername("dominic")).thenReturn(Optional.of(user));

        OidcUserInfo info = mapper.apply(contextFor("dominic"));

        assertThat(info.getEmail()).isEqualTo("dominic@furchert.ch");
    }

    @Test
    void mapsPreferredUsername() {
        User user = userWith("dominic", "dominic@furchert.ch", Role.USER);
        when(userRepository.findByUsername("dominic")).thenReturn(Optional.of(user));

        OidcUserInfo info = mapper.apply(contextFor("dominic"));

        assertThat(info.getClaims()).containsEntry("preferred_username", "dominic");
    }

    @Test
    void mapsRoleClaimForUser() {
        User user = userWith("dominic", "dominic@furchert.ch", Role.USER);
        when(userRepository.findByUsername("dominic")).thenReturn(Optional.of(user));

        OidcUserInfo info = mapper.apply(contextFor("dominic"));

        assertThat(info.getClaims()).containsEntry("role", "USER");
    }

    @Test
    void mapsRoleClaimForAdmin() {
        User user = userWith("admin", "admin@furchert.ch", Role.ADMIN);
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(user));

        OidcUserInfo info = mapper.apply(contextFor("admin", "ROLE_ADMIN", Instant.now()));

        assertThat(info.getClaims()).containsEntry("role", "ADMIN");
    }

    @Test
    void aRoleThatDiffersFromTheSignInIsReportedAsUser() {
        when(userRepository.findByUsername("admin"))
                .thenReturn(Optional.of(userWith("admin", "admin@furchert.ch", Role.ADMIN)));

        assertThat(mapper.apply(contextFor("admin")).getClaims()).containsEntry("role", "USER");
    }

    @Test
    void anUnknownInactiveOrChangedAccountIsAnInvalidToken() {
        User inactive = userWith("inactive", "inactive@furchert.ch", Role.USER);
        inactive.setStatus("INACTIVE");
        User changed = userWith("changed", "changed@furchert.ch", Role.USER);
        changed.setSignInValidFrom(Instant.now());
        when(userRepository.findByUsername("ghost")).thenReturn(Optional.empty());
        when(userRepository.findByUsername("inactive")).thenReturn(Optional.of(inactive));
        when(userRepository.findByUsername("changed")).thenReturn(Optional.of(changed));

        for (String username : List.of("ghost", "inactive", "changed")) {
            var context = contextFor(username, "ROLE_USER", Instant.now().minusSeconds(60));
            assertThatThrownBy(() -> mapper.apply(context)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                    e -> assertThat(e.getError().getErrorCode()).isEqualTo("invalid_token"));
        }
    }

    private User userWith(String username, String email, Role role) {
        User u = new User();
        u.setUsername(username);
        u.setEmail(email);
        u.setRole(role);
        return u;
    }
}
