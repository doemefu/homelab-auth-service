package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.repository.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;

import java.time.Instant;

/**
 * The password login. It is the framework's provider, configured as Spring Security would do it, plus one check: the
 * password comparison takes a few hundred milliseconds, and the account may be changed meanwhile. The check runs after
 * the password factor has its time and waits for a change that is not committed yet. A later change has a later
 * {@code signInValidFrom} than the factor, so {@link AccountSignIn} refuses the session.
 * <p>
 * It also stores the re-encoded hash itself, because the framework's way would fail a correct login when the
 * {@link HashingGate} has no permit for the second hash.
 * <p>
 * The only {@code AuthenticationProvider} bean: Spring Security uses it for the global authentication manager.
 */
@Component
@Slf4j
public class AccountLoginProvider extends DaoAuthenticationProvider {

    private final UserRepository users;
    private final CustomUserDetailsService hashes;

    public AccountLoginProvider(CustomUserDetailsService userDetailsService, PasswordEncoder passwordEncoder,
                                UserRepository users) {
        super(userDetailsService);
        setPasswordEncoder(passwordEncoder);
        this.users = users;
        this.hashes = userDetailsService;
    }

    @Override
    protected Authentication createSuccessAuthentication(Object principal, Authentication authentication,
                                                         UserDetails user) {
        Instant validFrom = ((AccountUserDetails) user).getSignInValidFrom();
        reEncodeOutdatedHash(user, String.valueOf(authentication.getCredentials()));
        Authentication signIn = super.createSuccessAuthentication(
                User.withUserDetails(user).build(), authentication, user);
        if (!isUnchanged(user.getUsername(), validFrom)) {
            log.info("login refused: the account was changed during the password check");
            throw badCredentials();
        }
        if (!AccountSignIn.isAccepted(signIn, validFrom)) {
            // Accepting it would only lead back to the login page with the next request.
            log.warn("login refused: sign_in_valid_from of the account is in the future; check the time of the node");
            throw badCredentials();
        }
        return signIn;
    }

    private void reEncodeOutdatedHash(UserDetails user, String password) {
        if (!getPasswordEncoder().upgradeEncoding(user.getPassword())) {
            return;
        }
        try {
            hashes.updatePassword(user, getPasswordEncoder().encode(password));
        } catch (TooManyRequestsException e) {
            log.info("outdated password hash kept until the next login: too many hashes are waiting");
        }
    }

    private boolean isUnchanged(String username, Instant validFrom) {
        try {
            return users.findByUsernameForShare(username)
                    .filter(user -> AccountSignIn.ACTIVE.equals(user.getStatus()))
                    .filter(user -> validFrom.equals(user.getSignInValidFrom())).isPresent();
        } catch (DataAccessException | TransactionException e) {
            // The database failed, or no transaction could be opened (for example no free connection). Like a failed
            // read of the user: not a wrong password, so the throttle does not count it.
            throw new InternalAuthenticationServiceException("account check failed", e);
        }
    }

    private BadCredentialsException badCredentials() {
        return new BadCredentialsException(messages.getMessage(
                "AbstractUserDetailsAuthenticationProvider.badCredentials", "Bad credentials"));
    }
}
