package ch.furchert.homelab.auth.security;

import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

/**
 * The administrator behind a write on the admin API. {@link ApiAccountValidator} checks the token when the request
 * arrives; a write may then wait for a lock, so it checks the caller again with the caller's row locked, and the row
 * cannot change before the write is committed.
 * <p>
 * <b>Lock order</b> of every write: first the {@code users} rows, by ascending id, each locked for update from the
 * start; then the identity-namespace lock ({@code ReservedClientIds}); then other tables. So two administrators who
 * change each other wait for one another and never deadlock.
 * <p>
 * A service token has no {@code role} and stands for no user; it, and a call from inside the service without a token,
 * pass without a caller check, as in {@link ApiAccountValidator}.
 */
@Component
@RequiredArgsConstructor
@Transactional(propagation = Propagation.MANDATORY)
public class ApiCaller {

    private final UserRepository users;

    /** For a write that changes no existing user. Call it first in the transaction. */
    public void check() {
        checkAndLock(null);
    }

    /**
     * Call it first in the transaction.
     *
     * @return the user to change, locked; empty when there is none
     * @throws BadCredentialsException (401) when the caller's token no longer matches an active administrator
     */
    public Optional<User> checkAndLock(@Nullable Long targetId) {
        Jwt token = userToken();
        TreeSet<Long> ids = new TreeSet<>();
        if (targetId != null) {
            ids.add(targetId);
        }
        // The id only: reading the row itself would keep its state from before the lock.
        Long callerId = token == null ? null
                : users.findIdByUsername(token.getSubject()).orElseThrow(ApiCaller::refused);
        if (callerId != null) {
            ids.add(callerId);
        }
        Map<Long, User> locked = new HashMap<>();
        ids.forEach(id -> users.findByIdForUpdate(id).ifPresent(user -> locked.put(id, user)));
        if (callerId != null && !isAdministrator(locked.get(callerId), token)) {
            throw refused();
        }
        return Optional.ofNullable(targetId).map(locked::get);
    }

    private static boolean isAdministrator(@Nullable User caller, Jwt token) {
        return caller != null && caller.getUsername().equals(token.getSubject())
                && caller.getRole() == Role.ADMIN && ApiAccountValidator.matches(token, caller);
    }

    private static @Nullable Jwt userToken() {
        return SecurityContextHolder.getContext().getAuthentication() instanceof JwtAuthenticationToken caller
                && caller.getToken().hasClaim("role") ? caller.getToken() : null;
    }

    private static BadCredentialsException refused() {
        return new BadCredentialsException("The token no longer matches the account");
    }
}
