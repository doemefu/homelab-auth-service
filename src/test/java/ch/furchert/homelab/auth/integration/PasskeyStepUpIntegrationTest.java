package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.integration.SoftwareAuthenticator.Algorithm;
import ch.furchert.homelab.auth.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** #108, docs/SPEC-passkey-second-factor.md §4: the passkey confirmation on top of a password session. */
@TestPropertySource(properties = {"app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
@RecordApplicationEvents
@Transactional
class PasskeyStepUpIntegrationTest extends AbstractIntegrationTest {

    private static final String ORIGIN = "https://auth.test.local";
    private static final String USER = "stepup-user";
    private static final String OTHER = "stepup-other";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    EntityManager entityManager;
    @Autowired
    ApplicationEvents events;

    private PasskeyFlow flow;
    private MockHttpSession session;
    private final SoftwareAuthenticator authenticator = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);

    @BeforeEach
    void signedInUserWithAPasskey() throws Exception {
        flow = new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder);
        flow.createUser(USER, Role.USER);
        session = flow.login(USER);
        flow.enrol(session, USER, authenticator);
    }

    private static List<FactorGrantedAuthority> passkeyFactors(MockHttpSession session) {
        return PasskeyFlow.authentication(session).getAuthorities().stream()
                .filter(a -> FactorGrantedAuthority.WEBAUTHN_AUTHORITY.equals(a.getAuthority()))
                .map(FactorGrantedAuthority.class::cast).toList();
    }

    private Map<String, Object> storedPasskey(String username) {
        return jdbc.queryForMap("SELECT c.signature_count, c.last_used FROM user_credentials c "
                + "JOIN user_entities e ON e.id = c.user_entity_user_id WHERE e.name = ?", username);
    }

    @Test
    void addsTheFactorAndKeepsPrincipalAndRole() throws Exception {
        Authentication before = PasskeyFlow.authentication(session);
        String sessionId = session.getId();
        // A role change takes effect with the next sign-in only (INTERFACES.md).
        jdbc.update("UPDATE users SET role = 'ADMIN' WHERE username = ?", USER);
        entityManager.clear();

        flow.confirm(session, authenticator).andExpect(status().isOk())
                .andExpect(jsonPath("$.redirectUrl").value("/account/passkeys"));

        Authentication after = PasskeyFlow.authentication(session);
        assertThat(after).isInstanceOf(UsernamePasswordAuthenticationToken.class);
        assertThat(after.getPrincipal()).isSameAs(before.getPrincipal());
        assertThat(((UserDetails) after.getPrincipal()).getPassword()).isNull();
        assertThat(after.getCredentials()).isNull();
        assertThat(List.<GrantedAuthority>copyOf(after.getAuthorities()))
                .containsAll(List.<GrantedAuthority>copyOf(before.getAuthorities()))
                .hasSize(before.getAuthorities().size() + 1)
                .noneMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
        assertThat(passkeyFactors(session)).singleElement()
                .satisfies(factor -> assertThat(factor.getIssuedAt()).isBetween(Instant.now().minusSeconds(60), Instant.now()));
        assertThat(session.getId()).isNotEqualTo(sessionId);
    }

    @Test
    void aSecondConfirmationReplacesTheFirst() throws Exception {
        flow.confirm(session, authenticator).andExpect(status().isOk());
        Instant first = passkeyFactors(session).getFirst().getIssuedAt();

        flow.confirm(session, authenticator).andExpect(status().isOk());

        assertThat(passkeyFactors(session)).singleElement()
                .satisfies(factor -> assertThat(factor.getIssuedAt()).isAfter(first));
    }

    /** The counter check cannot help here, so this proves that the challenge is gone after one use. */
    @Test
    void anAnswerIsAcceptedOnceEvenIfTheCounterStaysZero() throws Exception {
        SoftwareAuthenticator synchronised = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        synchronised.counterStaysZero = true;
        flow.enrol(session, USER, synchronised);
        String answer = synchronised.get(flow.requestOptions(session));

        flow.confirm(session, answer).andExpect(status().isOk());
        Instant confirmed = passkeyFactors(session).getFirst().getIssuedAt();
        flow.confirm(session, answer).andExpect(status().isUnauthorized());

        assertThat(passkeyFactors(session)).singleElement()
                .satisfies(factor -> assertThat(factor.getIssuedAt()).isEqualTo(confirmed));
        flow.confirm(session, synchronised).andExpect(status().isOk());
    }

    @Test
    void aFailedAttemptAlsoUsesUpTheChallenge() throws Exception {
        var options = flow.requestOptions(session);

        flow.confirm(session, authenticator.withOtherKey().get(options)).andExpect(status().isUnauthorized());
        flow.confirm(session, authenticator.get(options)).andExpect(status().isUnauthorized());

        assertThat(passkeyFactors(session)).isEmpty();
    }

    @Test
    void refusesAnInvalidAssertionAndKeepsTheSession() throws Exception {
        Authentication before = PasskeyFlow.authentication(session);

        flow.confirm(session, authenticator.withOtherKey()).andExpect(status().isUnauthorized());
        authenticator.userVerified = false;
        flow.confirm(session, authenticator).andExpect(status().isUnauthorized());
        authenticator.userVerified = true;
        authenticator.origin = "https://other.test.local";
        flow.confirm(session, authenticator).andExpect(status().isUnauthorized());
        authenticator.origin = ORIGIN;
        authenticator.rpIdOverride = "other.test.local";
        flow.confirm(session, authenticator).andExpect(status().isUnauthorized());
        flow.requestOptions(session);
        flow.confirm(session, "{\"not\":\"an assertion\"}").andExpect(status().isUnauthorized());

        assertThat(PasskeyFlow.authentication(session)).isEqualTo(before);
        assertThat(storedPasskey(USER)).containsEntry("signature_count", 1L);
    }

    @Test
    void refusesThePasskeyOfAnotherUserWithoutTouchingIt() throws Exception {
        flow.createUser(OTHER, Role.USER);
        MockHttpSession otherSession = flow.login(OTHER);
        Map<String, Object> before = storedPasskey(USER);

        // The other user has no passkey, so the options allow any and only the own check can refuse.
        flow.confirm(otherSession, authenticator).andExpect(status().isUnauthorized());

        assertThat(passkeyFactors(otherSession)).isEmpty();
        assertThat(storedPasskey(USER)).isEqualTo(before);
    }

    @Test
    void refusesADeactivatedUser() throws Exception {
        jdbc.update("UPDATE users SET status = 'INACTIVE' WHERE username = ?", USER);
        entityManager.clear();

        // The session ends with the first request, before a challenge is issued.
        mockMvc.perform(post("/webauthn/authenticate/options").session(session).with(csrf()))
                .andExpect(status().isUnauthorized());

        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void isNeverALoginOfItsOwn() throws Exception {
        mockMvc.perform(post("/webauthn/authenticate/options").with(csrf())).andExpect(status().isUnauthorized());
        mockMvc.perform(post("/login/webauthn").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content(authenticator.get(flow.requestOptions(session)))).andExpect(status().isUnauthorized());

        // Signed in, but not with the password.
        var noPassword = UsernamePasswordAuthenticationToken.authenticated(USER, null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        for (String path : List.of("/webauthn/authenticate/options", "/login/webauthn", "/account/passkeys/options",
                "/account/passkeys")) {
            mockMvc.perform(post(path).with(authentication(noPassword)).with(csrf())).andExpect(status().isForbidden());
        }
    }

    @Test
    void needsTheCsrfToken() throws Exception {
        for (String path : List.of("/webauthn/authenticate/options", "/login/webauthn", "/account/passkeys/options",
                "/account/passkeys")) {
            mockMvc.perform(post(path).session(session)).andExpect(status().isForbidden());
        }
    }

    @Test
    void publishesNoLoginEvent() throws Exception {
        long before = events.stream(AuthenticationSuccessEvent.class).count();

        flow.confirm(session, authenticator).andExpect(status().isOk());
        flow.confirm(session, authenticator.withOtherKey()).andExpect(status().isUnauthorized());

        assertThat(before).isPositive();   // the sign-in itself is recorded
        assertThat(events.stream(AuthenticationSuccessEvent.class).count()).isEqualTo(before);
        assertThat(events.stream(AbstractAuthenticationFailureEvent.class)).isEmpty();
    }

    @Test
    void returnsTheWaitingRequestAndLeavesItInTheSession() throws Exception {
        MockHttpSession waiting = (MockHttpSession) mockMvc.perform(AuthCodeFlow.authorize(
                        new AuthCodeFlow.Req("test-client", "https://app.test.local/callback", "openid", null),
                        AuthCodeFlow.pkce()).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection()).andReturn().getRequest().getSession();
        waiting = flow.login(USER, waiting);

        for (int i = 0; i < 2; i++) {
            flow.confirm(waiting, authenticator).andExpect(status().isOk())
                    .andExpect(jsonPath("$.redirectUrl").value(containsString("/oauth2/authorize")));
        }
    }

    @Test
    void removalNeedsAFreshConfirmation() throws Exception {
        String id = passkeyId(USER);
        mockMvc.perform(delete("/account/passkeys/" + id).session(session).with(csrf())).andExpect(status().isForbidden());

        Authentication current = PasskeyFlow.authentication(session);
        mockMvc.perform(delete("/account/passkeys/" + id).with(csrf())
                        .with(authentication(confirmedAt(current, Instant.now().minusSeconds(601)))))
                .andExpect(status().isForbidden());
        assertThat(passkeyId(USER)).isEqualTo(id);

        flow.confirm(session, authenticator).andExpect(status().isOk());
        mockMvc.perform(delete("/account/passkeys/" + id).session(session).with(csrf())).andExpect(status().isNoContent());
        assertThat(jdbc.queryForList("SELECT 1 FROM user_credentials WHERE credential_id = ?", id)).isEmpty();
    }

    @Test
    void removesOnlyOwnPasskeys() throws Exception {
        flow.createUser(OTHER, Role.USER);
        MockHttpSession otherSession = flow.login(OTHER);
        SoftwareAuthenticator otherAuthenticator = new SoftwareAuthenticator(Algorithm.ES256, ORIGIN);
        flow.enrol(otherSession, OTHER, otherAuthenticator);
        flow.confirm(otherSession, otherAuthenticator).andExpect(status().isOk());

        for (String id : List.of(passkeyId(USER), "AAAA")) {
            mockMvc.perform(delete("/account/passkeys/" + id).session(otherSession).with(csrf()))
                    .andExpect(status().isNotFound()).andExpect(jsonPath("$.error").value("unknown passkey"));
        }
        assertThat(passkeyId(USER)).isNotNull();
    }

    private String passkeyId(String username) {
        return jdbc.queryForObject("SELECT c.credential_id FROM user_credentials c JOIN user_entities e "
                + "ON e.id = c.user_entity_user_id WHERE e.name = ?", String.class, username);
    }

    private static Authentication confirmedAt(Authentication current, Instant instant) {
        return current.toBuilder().authorities(a -> a.add(FactorGrantedAuthority
                .withAuthority(FactorGrantedAuthority.WEBAUTHN_AUTHORITY).issuedAt(instant).build())).build();
    }
}
