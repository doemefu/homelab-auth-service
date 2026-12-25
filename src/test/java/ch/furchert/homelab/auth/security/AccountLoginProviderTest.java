package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.CannotCreateTransactionException;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** {@link AccountLoginProvider} without a usable database; {@code AccountChangeConcurrencyTest} covers the rest. */
class AccountLoginProviderTest {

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
