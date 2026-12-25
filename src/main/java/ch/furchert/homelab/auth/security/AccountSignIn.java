package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Optional;

/**
 * Decides whether a sign-in still stands for an account. Login sessions and stored authorizations keep the principal
 * from the sign-in, so whoever uses one asks here: the {@code users} row must exist, be ACTIVE, and the password must
 * have been confirmed at or after {@link User#getSignInValidFrom()}. The time also tells the holders of a username
 * apart, because a user who gets the name later has a later value.
 */
@Component
@RequiredArgsConstructor
public class AccountSignIn {

    static final String ACTIVE = "ACTIVE";

    private final UserRepository users;

    /** @return the account the sign-in stands for; empty when the user has to sign in again */
    public Optional<User> accountOf(@Nullable Authentication signIn) {
        if (signIn == null) {
            return Optional.empty();
        }
        return users.findByUsername(signIn.getName())
                .filter(user -> ACTIVE.equals(user.getStatus()))
                .filter(user -> isAccepted(signIn, user.getSignInValidFrom()));
    }

    /** The role at sign-in if the account still has it, otherwise {@code USER}. */
    public static Role roleOf(User user, Authentication signIn) {
        String current = "ROLE_" + user.getRole().name();
        return signIn.getAuthorities().stream().anyMatch(a -> current.equals(a.getAuthority()))
                ? user.getRole() : Role.USER;
    }

    /**
     * When the password was confirmed; a refresh and a passkey step-up keep it. The storage of the authorization
     * writes it as a decimal number and reads it back less than one microsecond off, which does not matter here: a
     * login and a change of the same account wait for each other's row lock ({@link AccountLoginProvider}), so their
     * times are at least one database round trip apart. A creation stores a whole second, and the SQL runbook uses the
     * database clock; there the exact order does not matter.
     */
    static Optional<Instant> passwordConfirmedAt(Authentication signIn) {
        return signIn.getAuthorities().stream()
                .filter(a -> FactorGrantedAuthority.PASSWORD_AUTHORITY.equals(a.getAuthority()))
                .filter(FactorGrantedAuthority.class::isInstance)
                .map(a -> ((FactorGrantedAuthority) a).getIssuedAt())
                .findFirst();
    }

    /** An authorization without the password factor is older than the factor: valid until the account changes. */
    static boolean isAccepted(Authentication signIn, Instant validFrom) {
        return passwordConfirmedAt(signIn).map(confirmed -> !confirmed.isBefore(validFrom))
                .orElse(Instant.EPOCH.equals(validFrom));
    }
}
