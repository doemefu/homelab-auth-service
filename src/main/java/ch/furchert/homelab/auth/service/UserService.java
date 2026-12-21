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
import ch.furchert.homelab.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;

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

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {
        reservedClientIds.lockIdentityNamespace();
        if (reservedClientIds.isReserved(request.username())) {
            throw usernameReserved();
        }
        if (userRepository.existsByUsername(request.username())) {
            throw invalid("username already in use", "username", "already in use");
        }
        if (userRepository.existsByEmail(request.email())) {
            throw invalid("email already in use", "email", "already in use");
        }

        passwordPolicy.check("password", request.password(), request.username(), request.email());

        Role role = request.role() != null ? request.role() : Role.USER;

        User user = new User();
        user.setUsername(request.username());
        user.setEmail(request.email());
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(role);

        return UserResponse.from(userRepository.save(user));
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
        User user = findById(id);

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
            user.setUsername(request.username());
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
        }
        if (request.status() != null) {
            if (!VALID_STATUSES.contains(request.status())) {
                throw invalid("unsupported status value", "status", "unsupported value");
            }
            user.setStatus(request.status());
            if ("INACTIVE".equals(request.status())) {
                // Same revocation as a deletion: a deactivated user's refresh tokens and consents go too,
                // so no client can keep refreshing (rotating refresh tokens would otherwise never expire).
                revokeAuthorizations(user.getUsername());
            }
        }

        return UserResponse.from(userRepository.save(user));
    }

    @Transactional
    public void deleteUser(Long id) {
        User user = findById(id);
        // Same revocation as a password reset: the deleted user's refresh tokens and consents go too.
        revokeAuthorizations(user.getUsername());
        userRepository.deleteById(id);
    }

    @Transactional
    public void resetPassword(Long id, ResetPasswordRequest request, String callerUsername, boolean isAdmin) {
        User user = findVisible(id, callerUsername, isAdmin);

        if (!isAdmin) {
            if (request.currentPassword() == null || request.currentPassword().isBlank()) {
                throw invalid("Current password is required", "currentPassword", "required");
            }
            if (!passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
                throw invalid("Current password is incorrect", "currentPassword", "incorrect");
            }
        }

        passwordPolicy.check("newPassword", request.newPassword(), user.getUsername(), user.getEmail());
        user.setPasswordHash(passwordEncoder.encode(request.newPassword()));
        userRepository.save(user);
        // Force re-authentication: revoke all active OAuth2 authorizations (including
        // refresh tokens) so the user must log in again with the new password.
        revokeAuthorizations(user.getUsername());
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

    private User findById(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> notFound(id));
    }

    private void revokeAuthorizations(String principalName) {
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ?", principalName);
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", principalName);
    }
}
