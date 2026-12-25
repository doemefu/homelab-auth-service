package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.ResetPasswordRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.dto.UserPage;
import ch.furchert.homelab.auth.dto.UserResponse;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.exception.InvalidInputException;
import ch.furchert.homelab.auth.exception.ResourceConflictException;
import ch.furchert.homelab.auth.exception.ResourceNotFoundException;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.ApiCaller;
import ch.furchert.homelab.auth.security.HashingGate;
import ch.furchert.homelab.auth.security.LoginThrottle;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class UserService {

    private static final java.util.Set<String> VALID_STATUSES = java.util.Set.of("ACTIVE", "INACTIVE");

    static final int MAX_PAGE_SIZE = 100;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final ReservedClientIds reservedClientIds;
    private final PasswordPolicy passwordPolicy;
    private final TransactionOperations transactions;
    private final ApiCaller apiCaller;
    private final LoginThrottle loginThrottle;
    private final HashingGate hashingGate;

    /**
     * The bcrypt work is done before the transaction, so no lock is held meanwhile. The checks before it only give the
     * answer early; the ones under the lock decide.
     */
    public UserResponse createUser(CreateUserRequest request) {
        requireAvailable(request);
        passwordPolicy.check("password", request.password(), request.username(), request.email());
        String passwordHash = encode(request.password());

        return transactions.execute(status -> {
            apiCaller.check();
            reservedClientIds.lockIdentityNamespace();
            requireAvailable(request);

            User user = new User();
            user.setUsername(request.username());
            user.setEmail(request.email());
            user.setPasswordHash(passwordHash);
            user.setRole(request.role() != null ? request.role() : Role.USER);
            // An earlier holder of this username may still have a login session. Whole seconds, like the iat of a
            // token, so that a token issued in the same second is accepted by the admin API. Limit: a session from the
            // very second of the creation counts as one of the new user; stored authorizations are deleted in any case.
            user.setSignInValidFrom(Instant.now().truncatedTo(ChronoUnit.SECONDS));
            revokeAuthorizations(request.username());

            return UserResponse.from(userRepository.save(user));
        });
    }

    private void requireAvailable(CreateUserRequest request) {
        if (reservedClientIds.isReserved(request.username())) {
            throw usernameReserved();
        }
        if (userRepository.existsByUsername(request.username())) {
            throw invalid("username already in use", "username", "already in use");
        }
        if (userRepository.existsByEmail(request.email())) {
            throw invalid("email already in use", "email", "already in use");
        }
    }

    public UserPage listUsers(int page, int size) {
        if (page < 0) {
            throw invalid("page must be >= 0", "page", "must be >= 0");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw invalid("size must be between 1 and " + MAX_PAGE_SIZE, "size", "must be between 1 and " + MAX_PAGE_SIZE);
        }
        Page<User> result = userRepository.findAll(PageRequest.of(page, size, Sort.by("id")));
        return new UserPage(result.map(UserResponse::from).getContent(), page, size, result.getTotalElements());
    }

    public UserResponse getUser(Long id, String callerUsername, boolean isAdmin) {
        return UserResponse.from(findVisible(id, callerUsername, isAdmin));
    }

    @Transactional
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        User user = checkCallerAndLock(id);
        boolean signInAgain = false;

        if (request.username() != null && !request.username().equals(user.getUsername())) {
            reservedClientIds.lockIdentityNamespace();
            if (reservedClientIds.isReserved(request.username())) {
                throw usernameReserved();
            }
            if (userRepository.existsByUsername(request.username())) {
                throw invalid("username already in use", "username", "already in use");
            }
            // Revoke all active sessions for the old username before renaming.
            // oauth2_authorization rows are keyed by principal_name — any refresh tokens
            // issued under the old name would otherwise remain usable after the rename.
            revokeAuthorizations(user.getUsername());
            // Rows an earlier holder of the new name may have left (for example written back by a refresh).
            revokeAuthorizations(request.username());
            user.setUsername(request.username());
            signInAgain = true;
        }
        if (request.email() != null && !request.email().equals(user.getEmail())) {
            if (userRepository.existsByEmail(request.email())) {
                throw invalid("email already in use", "email", "already in use");
            }
            user.setEmail(request.email());
        }
        if (request.role() != null && request.role() != user.getRole()) {
            // Revoke refresh tokens and consents so every client has to send the user through sign-in again;
            // tokens then carry the new role (see the role claim in AuthorizationServerConfig.tokenCustomizer).
            revokeAuthorizations(user.getUsername());
            user.setRole(request.role());
            signInAgain = true;
        }
        if (request.status() != null) {
            if (!VALID_STATUSES.contains(request.status())) {
                throw invalid("unsupported status value", "status", "unsupported value");
            }
            signInAgain |= !request.status().equals(user.getStatus());
            user.setStatus(request.status());
            if ("INACTIVE".equals(request.status())) {
                // Same revocation as a deletion: a deactivated user's refresh tokens and consents go too,
                // so no client can keep refreshing (rotating refresh tokens would otherwise never expire).
                revokeAuthorizations(user.getUsername());
            }
        }
        if (signInAgain) {
            user.setSignInValidFrom(now());
        }

        return UserResponse.from(userRepository.save(user));
    }

    @Transactional
    public void deleteUser(Long id) {
        User user = checkCallerAndLock(id);
        // Same revocation as a password reset: the deleted user's refresh tokens and consents go too.
        revokeAuthorizations(user.getUsername());
        userRepository.deleteById(id);
    }

    /**
     * Sets a new password and requires a new sign-in everywhere. The bcrypt work is done before the transaction, so no
     * row lock is held meanwhile; for the user's own change the row must then still have the hash that was checked.
     */
    public void resetPassword(Long id, ResetPasswordRequest request, String callerUsername, boolean isAdmin) {
        User user = findVisible(id, callerUsername, isAdmin);

        if (!isAdmin) {
            if (request.currentPassword() == null || request.currentPassword().isBlank()) {
                throw invalid("Current password is required", "currentPassword", "required");
            }
            requireCurrentPassword(id, request, user);
        }

        passwordPolicy.check("newPassword", request.newPassword(), user.getUsername(), user.getEmail());
        String newHash = encode(request.newPassword());
        if (isAdmin) {
            storePassword(id, newHash, null);
            return;
        }
        Optional<User> changed = storePassword(id, newHash, user);
        if (changed.isPresent()) {
            // Usually a login that re-encoded the same password. Checked once more, then the caller has to retry.
            requireCurrentPassword(id, request, changed.get());
            if (storePassword(id, newHash, changed.get()).isPresent()) {
                throw accountChanged();
            }
        }
    }

    /** Counted per user, apart from the form login; a correct password resets the count. */
    private void requireCurrentPassword(Long id, ResetPasswordRequest request, User user) {
        LoginThrottle.Admission admission = loginThrottle.acquirePasswordCheck(id);
        if (!admission.admitted()) {
            throw new TooManyRequestsException(admission.retryAfter());
        }
        LoginThrottle.Outcome outcome = LoginThrottle.Outcome.NONE;
        try (HashingGate.Scope _ = hashingGate.use(HashingGate.Lane.RESERVED, "password:" + id)) {
            outcome = passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())
                    ? LoginThrottle.Outcome.SUCCESS : LoginThrottle.Outcome.FAILURE;
        } finally {
            loginThrottle.complete(admission.ticket(), outcome);
        }
        if (outcome == LoginThrottle.Outcome.FAILURE) {
            throw invalid("Current password is incorrect", "currentPassword", "incorrect");
        }
    }

    private String encode(String password) {
        try (HashingGate.Scope _ = hashingGate.use(HashingGate.Lane.RESERVED, null)) {
            return passwordEncoder.encode(password);
        }
    }

    /**
     * @param checked the user whose current password was verified; null for an admin, who needs none
     * @return empty when the password was stored; otherwise the current user, whose hash is no longer the checked one
     */
    private Optional<User> storePassword(Long id, String newHash, User checked) {
        return transactions.execute(status -> {
            User user = checked == null ? checkCallerAndLock(id) : lockById(id);
            if (checked != null) {
                if (!user.getUsername().equals(checked.getUsername())) {
                    throw notFound(id);
                }
                if (!"ACTIVE".equals(user.getStatus())) {
                    throw accountChanged();
                }
                if (!user.getPasswordHash().equals(checked.getPasswordHash())) {
                    return Optional.of(user);
                }
            }
            user.setPasswordHash(newHash);
            user.setSignInValidFrom(now());
            userRepository.save(user);
            // Force re-authentication: revoke all active OAuth2 authorizations (including
            // refresh tokens) so the user must log in again with the new password.
            revokeAuthorizations(user.getUsername());
            return Optional.empty();
        });
    }

    /**
     * For a non-admin caller another user's id answers exactly like an absent id (404, same message), so
     * an authenticated caller cannot probe which ids exist (#106).
     */
    private User findVisible(Long id, String callerUsername, boolean isAdmin) {
        User user = findById(id);
        if (!isAdmin && !user.getUsername().equals(callerUsername)) {
            throw notFound(id);
        }
        return user;
    }

    private static ResourceNotFoundException notFound(Long id) {
        return new ResourceNotFoundException("unknown user");
    }

    /** Constant message and details (#151): an error body never echoes request input. */
    private static InvalidInputException invalid(String message, String field, String detail) {
        return new InvalidInputException(message, Map.of(field, detail));
    }

    /** The name belongs to a registered client: 409, like a device client that asks for a username (#103). */
    private static ResourceConflictException usernameReserved() {
        return new ResourceConflictException("username not available", Map.of("username", "not available"));
    }

    private static ResourceConflictException accountChanged() {
        return new ResourceConflictException("account was changed, try again");
    }

    private User findById(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> notFound(id));
    }

    /** The administrator's own row and the user to change, locked in a fixed order ({@link ApiCaller}). */
    private User checkCallerAndLock(Long id) {
        return apiCaller.checkAndLock(id).orElseThrow(() -> notFound(id));
    }

    private User lockById(Long id) {
        return userRepository.findByIdForUpdate(id)
                .orElseThrow(() -> notFound(id));
    }

    /** Call it with the row lock held. Microseconds, as the database stores it. */
    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MICROS);
    }

    private void revokeAuthorizations(String principalName) {
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ?", principalName);
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", principalName);
    }
}
