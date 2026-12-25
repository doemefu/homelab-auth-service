package ch.furchert.homelab.auth.security;

import lombok.Getter;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.time.Instant;
import java.util.List;

/**
 * What a login starts from: the hash together with the sign-in validity of the same read. Never the principal of a
 * session or a stored authorization; {@link AccountLoginProvider} replaces it by the framework's {@link User}.
 */
@Getter
class AccountUserDetails extends User {

    private final transient Instant signInValidFrom;

    AccountUserDetails(ch.furchert.homelab.auth.entity.User user) {
        super(user.getUsername(), user.getPasswordHash(), AccountSignIn.ACTIVE.equals(user.getStatus()), true, true,
                true, List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())));
        this.signInValidFrom = user.getSignInValidFrom();
    }
}
