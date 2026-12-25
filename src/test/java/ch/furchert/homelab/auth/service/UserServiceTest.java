package ch.furchert.homelab.auth.service;

import ch.furchert.homelab.auth.config.HashingGateProperties;
import ch.furchert.homelab.auth.config.LoginThrottleProperties;
import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.ResetPasswordRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.dto.UserPage;
import ch.furchert.homelab.auth.dto.UserResponse;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.exception.ResourceConflictException;
import ch.furchert.homelab.auth.exception.ResourceNotFoundException;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.ApiCaller;
import ch.furchert.homelab.auth.security.HashingGate;
import ch.furchert.homelab.auth.security.KnownClientSecrets;
import ch.furchert.homelab.auth.security.LoginThrottle;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionOperations;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private JdbcTemplate jdbcTemplate;
    @Mock
    private ReservedClientIds reservedClientIds;
    @Mock
    private PasswordPolicy passwordPolicy;

    private final LoginThrottleProperties throttleProperties = new LoginThrottleProperties();
    private final LoginThrottle loginThrottle =
            new LoginThrottle(throttleProperties, mock(KnownClientSecrets.class));

    private UserService userService;

    private User existingUser;

    @BeforeEach
    void setUp() {
        userService = new UserService(userRepository, passwordEncoder, jdbcTemplate, reservedClientIds, passwordPolicy,
                TransactionOperations.withoutTransaction(), new ApiCaller(userRepository),
                loginThrottle, new HashingGate(new HashingGateProperties()));
        existingUser = new User();
        existingUser.setId(1L);
        existingUser.setUsername("testuser");
        existingUser.setEmail("test@example.com");
        existingUser.setPasswordHash("$2a$12$hash");
        existingUser.setRole(Role.USER);
        existingUser.setStatus("ACTIVE");
    }

    @Test
    void createUser_withValidRequest_returnsUserResponse() {
        CreateUserRequest request = new CreateUserRequest("newuser", "new@example.com", "password123", null);
        when(userRepository.existsByUsername("newuser")).thenReturn(false);
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
        when(passwordEncoder.encode("password123")).thenReturn("$2a$12$encoded");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(2L);
            return u;
        });

        UserResponse response = userService.createUser(request);

        assertThat(response.username()).isEqualTo("newuser");
        assertThat(response.role()).isEqualTo("USER");
    }

    @Test
    void createUser_withDuplicateUsername_throwsIllegalArgument() {
        CreateUserRequest request = new CreateUserRequest("testuser", "new@example.com", "password123", null);
        when(userRepository.existsByUsername("testuser")).thenReturn(true);

        assertThatThrownBy(() -> userService.createUser(request))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("username already in use");
    }

    @Test
    void createUser_withDuplicateEmail_throwsIllegalArgument() {
        CreateUserRequest request = new CreateUserRequest("newuser", "test@example.com", "password123", null);
        when(userRepository.existsByUsername("newuser")).thenReturn(false);
        when(userRepository.existsByEmail("test@example.com")).thenReturn(true);

        assertThatThrownBy(() -> userService.createUser(request))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("email already in use");
    }

    @Test
    void listUsers_returnsPageOrderedById() {
        Pageable expected = PageRequest.of(1, 10, Sort.by("id"));
        when(userRepository.findAll(expected)).thenReturn(new PageImpl<>(List.of(existingUser), expected, 11));

        UserPage page = userService.listUsers(1, 10);

        assertThat(page.users()).extracting(UserResponse::username).containsExactly("testuser");
        assertThat(page.page()).isEqualTo(1);
        assertThat(page.size()).isEqualTo(10);
        assertThat(page.totalElements()).isEqualTo(11);
    }

    @Test
    void listUsers_withNegativePage_throwsIllegalArgument() {
        assertThatThrownBy(() -> userService.listUsers(-1, 10))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(userRepository);
    }

    @Test
    void listUsers_withSizeOutOfRange_throwsIllegalArgument() {
        assertThatThrownBy(() -> userService.listUsers(0, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> userService.listUsers(0, UserService.MAX_PAGE_SIZE + 1))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(userRepository);
    }

    @Test
    void getUser_asAdmin_returnsAnyUser() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));

        UserResponse response = userService.getUser(1L, "otheradmin", true);

        assertThat(response.username()).isEqualTo("testuser");
    }

    @Test
    void getUser_asOwnUser_returnsOwnProfile() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));

        UserResponse response = userService.getUser(1L, "testuser", false);

        assertThat(response.username()).isEqualTo("testuser");
    }

    @Test
    void getUser_asOtherUser_answersLikeAnAbsentId() {
        // #106: another user's id must be indistinguishable from an absent one.
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));

        assertThatThrownBy(() -> userService.getUser(1L, "otheruser", false))
                .isInstanceOf(ResourceNotFoundException.class).hasMessage("unknown user");
    }

    @Test
    void resetPassword_asOtherUser_answersLikeAnAbsentIdAndChangesNothing() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));

        assertThatThrownBy(() -> userService.resetPassword(1L,
                new ResetPasswordRequest("whatever", "new-password-123"), "otheruser", false))
                .isInstanceOf(ResourceNotFoundException.class).hasMessage("unknown user");
        verify(userRepository, never()).save(any());
        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    void getUser_whenNotFound_throwsResourceNotFound() {
        when(userRepository.findById(99L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.getUser(99L, "admin", true))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void updateUser_withNewUsername_updatesSuccessfully() {
        UpdateUserRequest request = new UpdateUserRequest("updateduser", null, null, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.existsByUsername("updateduser")).thenReturn(false);
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        UserResponse response = userService.updateUser(1L, request);

        assertThat(response).isNotNull();
        verify(userRepository).save(any(User.class));
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "updateduser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "updateduser");
        // Authorizations for the old username must be revoked before the rename
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
    }

    @Test
    void updateUser_withEmailOnly_updatesSuccessfully() {
        UpdateUserRequest request = new UpdateUserRequest(null, "new@example.com", null, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        verify(userRepository).save(any(User.class));
    }

    @Test
    void updateUser_settingInactiveRevokesAuthorizationsAndConsents() {
        UpdateUserRequest request = new UpdateUserRequest(null, null, null, "INACTIVE");
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        assertThat(existingUser.getStatus()).isEqualTo("INACTIVE");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
    }

    @Test
    void updateUser_settingActiveRevokesNothing() {
        existingUser.setStatus("INACTIVE");
        UpdateUserRequest request = new UpdateUserRequest(null, null, null, "ACTIVE");
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        assertThat(existingUser.getStatus()).isEqualTo("ACTIVE");
        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    void updateUser_changingRoleRevokesAuthorizationsAndConsents() {
        UpdateUserRequest request = new UpdateUserRequest(null, null, Role.ADMIN, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        assertThat(existingUser.getRole()).isEqualTo(Role.ADMIN);
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
    }

    @Test
    void updateUser_sameRoleRevokesNothing() {
        UpdateUserRequest request = new UpdateUserRequest(null, null, Role.USER, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        assertThat(existingUser.getRole()).isEqualTo(Role.USER);
        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    void deleteUser_whenExists_deletesSuccessfully() {
        User user = new User();
        user.setId(1L);
        user.setUsername("testuser");
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(user));

        userService.deleteUser(1L);

        verify(userRepository).deleteById(1L);
    }

    @Test
    void deleteUserRevokesAuthorizationsAndConsentsBeforeDeleting() {
        User user = new User();
        user.setId(7L);
        user.setUsername("testuser");
        when(userRepository.findByIdForUpdate(7L)).thenReturn(Optional.of(user));

        userService.deleteUser(7L);

        InOrder order = inOrder(jdbcTemplate, userRepository);
        order.verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        order.verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
        order.verify(userRepository).deleteById(7L);
    }

    @Test
    void deleteUser_whenNotFound_throwsResourceNotFound() {
        when(userRepository.findByIdForUpdate(99L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.deleteUser(99L))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void resetPassword_asAdmin_doesNotRequireCurrentPassword() {
        ResetPasswordRequest request = new ResetPasswordRequest(null, "newpassword123");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.resetPassword(1L, request, "admin", true);

        verify(passwordEncoder).encode("newpassword123");
        verify(userRepository).save(existingUser);
        // All active OAuth2 authorizations must be revoked on password reset
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
    }

    @Test
    void resetPassword_asSelf_requiresCorrectCurrentPassword() {
        ResetPasswordRequest request = new ResetPasswordRequest("oldpassword", "newpassword123");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.matches("oldpassword", "$2a$12$hash")).thenReturn(true);
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.resetPassword(1L, request, "testuser", false);

        verify(passwordEncoder).encode("newpassword123");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "testuser");
    }

    @Test
    void resetPassword_asSelf_withWrongCurrentPassword_throwsIllegalArgument() {
        ResetPasswordRequest request = new ResetPasswordRequest("wrongpassword", "newpassword123");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.matches(anyString(), anyString())).thenReturn(false);

        assertThatThrownBy(() -> userService.resetPassword(1L, request, "testuser", false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Current password is incorrect");
    }

    private void changeOwnPassword(String currentPassword) {
        userService.resetPassword(1L, new ResetPasswordRequest(currentPassword, "newpassword123"), "testuser", false);
    }

    private void failToChangeOwnPassword(int times) {
        for (int i = 0; i < times; i++) {
            assertThatThrownBy(() -> changeOwnPassword("wrong")).hasMessage("Current password is incorrect");
        }
    }

    @Test
    void resetPassword_asSelf_afterTooManyWrongPasswords_isRefusedBeforeTheCheck() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.matches("wrong", "$2a$12$hash")).thenReturn(false);
        failToChangeOwnPassword(10);

        assertThatThrownBy(() -> changeOwnPassword("oldpassword")).isInstanceOfSatisfying(TooManyRequestsException.class,
                e -> assertThat(e.getRetryAfter()).isBetween(Duration.ofSeconds(290), Duration.ofMinutes(5)));

        verify(passwordEncoder, times(10)).matches(anyString(), anyString());
        verify(passwordEncoder, never()).matches("oldpassword", "$2a$12$hash");
    }

    @Test
    void resetPassword_asAdmin_isNotLimited() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");
        failToChangeOwnPassword(10);

        userService.resetPassword(1L, new ResetPasswordRequest(null, "newpassword123"), "admin", true);

        verify(userRepository).save(existingUser);
    }

    @Test
    void resetPassword_asSelf_aCorrectPasswordResetsTheCount() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.matches(anyString(), anyString()))
                .thenAnswer(call -> "oldpassword".equals(call.getArgument(0)));
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$hash");
        failToChangeOwnPassword(9);
        changeOwnPassword("oldpassword");
        failToChangeOwnPassword(9);
        changeOwnPassword("oldpassword");
    }

    @Test
    void resetPassword_asSelf_isNotLimitedWhenTheThrottleIsOff() {
        throttleProperties.setEnabled(false);
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        failToChangeOwnPassword(20);
    }

    @Test
    void resetPassword_asSelf_withoutCurrentPassword_throwsIllegalArgument() {
        ResetPasswordRequest request = new ResetPasswordRequest(null, "newpassword123");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));

        assertThatThrownBy(() -> userService.resetPassword(1L, request, "testuser", false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Current password is required");
    }

    @Test
    void resetPassword_asAdmin_savesNewPasswordHash() {
        ResetPasswordRequest request = new ResetPasswordRequest(null, "newpassword123");
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.resetPassword(1L, request, "admin", true);

        verify(userRepository).save(existingUser);
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "testuser");
    }

    @Test
    void createUser_withReservedClientId_throwsAndSavesNothing() {
        CreateUserRequest request = new CreateUserRequest("Furchert-CH", "fc@example.com", "password123", null);
        // Taken while the password was hashed: the check under the lock decides.
        when(reservedClientIds.isReserved("Furchert-CH")).thenReturn(false, true);

        assertThatThrownBy(() -> userService.createUser(request))
                .isInstanceOf(ResourceConflictException.class)
                .hasMessage("username not available");
        verify(reservedClientIds).lockIdentityNamespace();
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void updateUser_renameToReservedClientId_throwsWithoutRevokingOrSaving() {
        UpdateUserRequest request = new UpdateUserRequest("device-service", null, null, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(reservedClientIds.isReserved("device-service")).thenReturn(true);

        assertThatThrownBy(() -> userService.updateUser(1L, request))
                .isInstanceOf(ResourceConflictException.class)
                .hasMessage("username not available");
        verify(reservedClientIds).lockIdentityNamespace();
        verify(userRepository, never()).save(any(User.class));
        verifyNoInteractions(jdbcTemplate);
        assertThat(existingUser.getUsername()).isEqualTo("testuser");
    }

    @Test
    void updateUser_withoutRename_skipsReservationCheck() {
        UpdateUserRequest request = new UpdateUserRequest(null, "new@example.com", null, null);
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, request);

        verifyNoInteractions(reservedClientIds);
    }

    @Test
    void createUser_acceptsSignInsFromTheCurrentSecondOn() {
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        Instant before = Instant.now().truncatedTo(ChronoUnit.SECONDS);

        userService.createUser(new CreateUserRequest("newuser", "new@example.com", "password123", null));

        ArgumentCaptor<User> saved = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(saved.capture());
        assertThat(saved.getValue().getSignInValidFrom()).isBetween(before, Instant.now());
        assertThat(saved.getValue().getSignInValidFrom().getNano()).isZero();
        // Nothing stored under the name belongs to the new user.
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "newuser");
        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", "newuser");
    }

    @Test
    void updateUser_onlyAChangedNameRoleOrStatusRequiresANewSignIn() {
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.save(any(User.class))).thenReturn(existingUser);

        userService.updateUser(1L, new UpdateUserRequest("testuser", "new@example.com", Role.USER, "ACTIVE"));
        assertThat(existingUser.getSignInValidFrom()).isEqualTo(Instant.EPOCH);

        for (UpdateUserRequest change : List.of(new UpdateUserRequest("renamed", null, null, null),
                new UpdateUserRequest(null, null, Role.ADMIN, null),
                new UpdateUserRequest(null, null, null, "INACTIVE"),
                new UpdateUserRequest(null, null, null, "ACTIVE"))) {
            existingUser.setSignInValidFrom(Instant.EPOCH);
            Instant before = Instant.now().truncatedTo(ChronoUnit.MICROS);
            userService.updateUser(1L, change);
            assertThat(existingUser.getSignInValidFrom()).as("%s", change).isBetween(before, Instant.now());
        }
    }

    @Test
    void resetPassword_requiresANewSignIn() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(existingUser));
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");
        Instant before = Instant.now().truncatedTo(ChronoUnit.MICROS);

        userService.resetPassword(1L, new ResetPasswordRequest(null, "newpassword123"), "admin", true);

        assertThat(existingUser.getSignInValidFrom()).isBetween(before, Instant.now());
    }

    @Test
    void resetPassword_asSelf_checksAChangedHashOnceMoreThenAnswersAConflict() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(existingUser));
        when(userRepository.findByIdForUpdate(1L)).thenReturn(Optional.of(withHash("second")))
                .thenReturn(Optional.of(withHash("third")));
        when(passwordEncoder.matches(anyString(), anyString())).thenReturn(true);
        when(passwordEncoder.encode("newpassword123")).thenReturn("$2a$12$newhash");

        assertThatThrownBy(() -> userService.resetPassword(1L,
                new ResetPasswordRequest("oldpassword", "newpassword123"), "testuser", false))
                .isInstanceOf(ResourceConflictException.class).hasMessage("account was changed, try again");

        verify(passwordEncoder).matches("oldpassword", "$2a$12$hash");
        verify(passwordEncoder).matches("oldpassword", "second");
        verify(userRepository, never()).save(any());
        verifyNoInteractions(jdbcTemplate);
    }

    private static User withHash(String hash) {
        User user = new User();
        user.setUsername("testuser");
        user.setPasswordHash(hash);
        return user;
    }
}
