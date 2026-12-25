package ch.furchert.homelab.auth.controller;

import ch.furchert.homelab.auth.config.SecurityConfig;
import ch.furchert.homelab.auth.dto.CreateUserRequest;
import ch.furchert.homelab.auth.dto.UpdateUserRequest;
import ch.furchert.homelab.auth.dto.UserPage;
import ch.furchert.homelab.auth.dto.UserResponse;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.exception.ResourceNotFoundException;
import ch.furchert.homelab.auth.exception.TooManyRequestsException;
import ch.furchert.homelab.auth.repository.UserRepository;
import ch.furchert.homelab.auth.security.HashingGate;
import ch.furchert.homelab.auth.security.KnownDevices;
import ch.furchert.homelab.auth.security.LoginThrottle;
import ch.furchert.homelab.auth.security.SignInRequestCache;
import ch.furchert.homelab.auth.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(UserController.class)
@Import({SecurityConfig.class, SignInRequestCache.class})
class UserControllerTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    ObjectMapper objectMapper;

    // SecurityConfig's login chain needs the #104 throttle; a mock reports "disabled" (filter passes through).
    @MockitoBean
    LoginThrottle loginThrottle;
    @MockitoBean
    HashingGate hashingGate;
    @MockitoBean
    KnownDevices knownDevices;

    // SecurityConfig's API chain compares user tokens with the account; jwt() bypasses the decoder.
    @MockitoBean
    UserRepository userRepository;

    @MockitoBean
    JwtDecoder jwtDecoder;

    @MockitoBean
    UserService userService;

    private UserResponse sampleUser() {
        return new UserResponse(1L, "testuser", "test@example.com", "USER", "ACTIVE",
                Instant.now(), Instant.now());
    }

    @Test
    void listUsers_asAdmin_returns200WithPage() throws Exception {
        when(userService.listUsers(0, 50)).thenReturn(new UserPage(List.of(sampleUser()), 0, 50, 1));

        mockMvc.perform(get("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.users[0].username").value("testuser"))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(50))
                .andExpect(jsonPath("$.totalElements").value(1));
    }

    @Test
    void listUsers_passesPageAndSize() throws Exception {
        when(userService.listUsers(2, 20)).thenReturn(new UserPage(List.of(), 2, 20, 0));

        mockMvc.perform(get("/api/v1/users").param("page", "2").param("size", "20")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(2));
    }

    @Test
    void listUsers_withInvalidSize_returns400() throws Exception {
        when(userService.listUsers(0, 500)).thenThrow(new IllegalArgumentException("size must be between 1 and 100"));

        mockMvc.perform(get("/api/v1/users").param("size", "500")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    void listUsers_asUser_returns403() throws Exception {
        mockMvc.perform(get("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void listUsers_withClientsAdminScopeOnly_returns403() throws Exception {
        mockMvc.perform(get("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("SCOPE_clients:admin"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void listUsers_headAsUser_returns403() throws Exception {
        mockMvc.perform(head("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void listUsers_unauthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/users"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void createUser_asAdmin_returns201() throws Exception {
        when(userService.createUser(any())).thenReturn(sampleUser());

        mockMvc.perform(post("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateUserRequest("testuser", "test@example.com", "correct-horse-battery-staple", Role.USER))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("testuser"));
    }

    @Test
    void createUser_asUser_returns403() throws Exception {
        mockMvc.perform(post("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_USER")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateUserRequest("testuser", "test@example.com", "correct-horse-battery-staple", Role.USER))))
                .andExpect(status().isForbidden());
    }

    @Test
    void createUser_unauthenticated_returns401() throws Exception {
        mockMvc.perform(post("/api/v1/users")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateUserRequest("testuser", "test@example.com", "correct-horse-battery-staple", Role.USER))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void createUser_withInvalidEmail_returns400() throws Exception {
        mockMvc.perform(post("/api/v1/users")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"u\",\"email\":\"not-an-email\",\"password\":\"correct-horse-battery-staple\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void getUser_asOwner_returns200() throws Exception {
        when(userService.getUser(1L, "testuser", false)).thenReturn(sampleUser());

        mockMvc.perform(get("/api/v1/users/1")
                        .with(jwt().jwt(j -> j.subject("testuser"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("testuser"));
    }

    @Test
    void getUser_whenNotFound_returns404() throws Exception {
        when(userService.getUser(eq(99L), any(), eq(true)))
                .thenThrow(new ResourceNotFoundException("User not found: 99"));

        mockMvc.perform(get("/api/v1/users/99")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isNotFound());
    }

    @Test
    void updateUser_asAdmin_returns200() throws Exception {
        when(userService.updateUser(eq(1L), any())).thenReturn(sampleUser());

        mockMvc.perform(put("/api/v1/users/1")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN")))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new UpdateUserRequest("newname", null, null, null))))
                .andExpect(status().isOk());
    }

    @Test
    void deleteUser_asAdmin_returns204() throws Exception {
        doNothing().when(userService).deleteUser(1L);

        mockMvc.perform(delete("/api/v1/users/1")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isNoContent());
    }

    @Test
    void deleteUser_asUser_returns403() throws Exception {
        mockMvc.perform(delete("/api/v1/users/1")
                        .with(jwt().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void resetPassword_overTheLimit_returns429WithRetryAfter() throws Exception {
        doThrow(new TooManyRequestsException(Duration.ofMillis(299_001)))
                .when(userService).resetPassword(eq(1L), any(), eq("testuser"), eq(false));

        mockMvc.perform(post("/api/v1/users/1/reset-password").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"old\",\"newPassword\":\"new-password-123\"}")
                        .with(jwt().jwt(token -> token.subject("testuser"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "300"))
                .andExpect(jsonPath("$.error").value("too many attempts, try again later"))
                .andExpect(jsonPath("$.details").doesNotExist());
    }
}
