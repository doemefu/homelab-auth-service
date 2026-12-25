package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.CannotCreateTransactionException;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** {@link AccountLoginProvider} without a usable database; {@code AccountChangeConcurrencyTest} covers the rest. */
class AccountLoginProviderTest {

    private static final String OLD_HASH = new BCryptPasswordEncoder(4).encode("password123");

    private static UserRepository usersWith(String name, String status) {
        UserRepository users = mock(UserRepository.class);
        User user = new User();
        user.setUsername(name);
        user.setStatus(status);
        user.setPasswordHash(OLD_HASH);
        when(users.findByUsername(name)).thenReturn(Optional.of(user));
        when(users.findByUsernameForShare(name)).thenReturn(Optional.of(user));
        return users;
    }

    @Test
    void aCorrectLoginDoesNotDependOnTheReEncodingOfItsHash() {
        UserRepository users = usersWith("alex", "ACTIVE");
        PasswordEncoder encoder = spy(new BCryptPasswordEncoder(5));
        AccountLoginProvider provider = new AccountLoginProvider(new CustomUserDetailsService(users), encoder, users);
        var login = UsernamePasswordAuthenticationToken.unauthenticated("alex", "password123");
        // The framework's hash for unknown users is made at the first login; it is not the one that is refused here.
        provider.authenticate(login);
        clearInvocations(users);
        doThrow(new TooManyRequestsException(Duration.ofSeconds(2))).when(encoder).encode("password123");

        assertThat(provider.authenticate(login).isAuthenticated()).isTrue();

        verify(users, never()).replacePasswordHash(any(), any(), any(), any());
    }

    /** One check each; {@code EvenCostPasswordEncoderTest} shows that every check takes the same work. */
    @ParameterizedTest
    @CsvSource({"alex,ACTIVE,wrong", "alex,INACTIVE,wrong", "alex,INACTIVE,password123", "nobody,ACTIVE,wrong"})
    void everyRefusedLoginChecksThePasswordOnce(String name, String status, String password) {
        UserRepository users = usersWith("alex", status);
        PasswordEncoder encoder = spy(new BCryptPasswordEncoder(5));
        AccountLoginProvider provider = new AccountLoginProvider(new CustomUserDetailsService(users), encoder, users);

        assertThatThrownBy(() -> provider.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(name, password)))
                .isInstanceOf(AuthenticationException.class);

        verify(encoder).matches(eq(password), any());
        verify(encoder).encode("userNotFoundPassword");   // the first login of the process, for whatever name
        verify(encoder, never()).encode(password);
    }

    /** Not a wrong password, and not hidden behind the status of an inactive account. */
    @ParameterizedTest
    @CsvSource({"alex,ACTIVE", "alex,INACTIVE", "nobody,ACTIVE"})
    void aCheckWithoutAPermitIsReportedAsSuch(String name, String status) {
        UserRepository users = usersWith("alex", status);
        PasswordEncoder encoder = spy(new BCryptPasswordEncoder(5));
        doThrow(new TooManyRequestsException(Duration.ofSeconds(2))).when(encoder).matches(any(), any());
        ProviderManager manager = new ProviderManager(
                new AccountLoginProvider(new CustomUserDetailsService(users), encoder, users));

        assertThatThrownBy(() -> manager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(name, "password123")))
                .isInstanceOf(TooManyRequestsException.class);
    }

    static List<RuntimeException> databaseFailures() {
        return List.of(new QueryTimeoutException("timeout"), new CannotCreateTransactionException("no connection"));
    }

    @ParameterizedTest
    @MethodSource("databaseFailures")
    void aFailureOfTheAccountCheckIsAnInternalErrorNotAWrongPassword(RuntimeException failure) {
        UserRepository users = mock(UserRepository.class);
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(4);
        User user = new User();
        user.setUsername("alex");
        user.setPasswordHash(encoder.encode("password123"));
        when(users.findByUsername("alex")).thenReturn(Optional.of(user));
        when(users.findByUsernameForShare("alex")).thenThrow(failure);
        AccountLoginProvider provider = new AccountLoginProvider(new CustomUserDetailsService(users), encoder, users);
        var login = UsernamePasswordAuthenticationToken.unauthenticated("alex", "password123");

        assertThatThrownBy(() -> provider.authenticate(login))
                .isInstanceOfSatisfying(InternalAuthenticationServiceException.class, e -> assertThat(LoginThrottle
                        .outcomeOf(new AuthenticationFailureServiceExceptionEvent(login, e)))
                        .isEqualTo(LoginThrottle.Outcome.NONE));
    }
}
