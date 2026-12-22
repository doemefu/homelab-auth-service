package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpMethod.DELETE;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.POST;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

/** #108: with {@code app.passkey.enabled=false} (the default) nothing of the passkey feature is reachable. */
@Transactional
class PasskeyOffIntegrationTest extends AbstractIntegrationTest {

    @Autowired
    ApplicationContext context;
    @Autowired
    FilterChainProxy filterChainProxy;
    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    JdbcTemplate jdbc;

    @Test
    void theFilterChainsAreTheOnesFromBefore() {
        assertThat(context.getBeanNamesForType(SecurityFilterChain.class)).containsExactlyInAnyOrder(
                "authorizationServerSecurityFilterChain", "apiSecurityFilterChain", "loginSecurityFilterChain",
                "catchAllSecurityFilterChain");
        assertThat(filterChainProxy.getFilterChains()).hasSize(4);
        assertThat(filterChainProxy.getFilterChains()).flatExtracting(SecurityFilterChain::getFilters)
                .extracting(filter -> filter.getClass().getName()).noneMatch(name -> name.contains("webauthn"));
        assertThat(context.getBeanNamesForType(WebAuthnRelyingPartyOperations.class)).isEmpty();
    }

    @Test
    void everyPathAnswersLikeAnUnknownOneAndLeavesTheSessionAlone() throws Exception {
        PasskeyFlow flow = new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder);
        flow.createUser("passkey-off", Role.ADMIN);
        MockHttpSession session = flow.login("passkey-off");
        List<String> attributes = Collections.list(session.getAttributeNames());
        assertThat(attributes).noneMatch(name -> name.contains("webauthn"));

        for (String path : List.of("/login/passkey", "/login/webauthn", "/webauthn/authenticate/options",
                "/webauthn/register", "/webauthn/register/options", "/account/passkeys", "/account/passkeys/options",
                "/account/passkeys/AAAA", "/passkey/passkey.js", "/passkey/passkey.css")) {
            for (var method : List.of(GET, POST, DELETE)) {
                assertThat(mockMvc.perform(request(method, path).with(csrf())).andReturn().getResponse().getStatus())
                        .as("%s %s without a session", method, path).isEqualTo(403);
                assertThat(mockMvc.perform(request(method, path).session(session).with(csrf())).andReturn()
                        .getResponse().getStatus()).as("%s %s signed in", method, path).isEqualTo(403);
            }
        }
        assertThat(mockMvc.perform(request(GET, "/does-not-exist").session(session)).andReturn()
                .getResponse().getStatus()).isEqualTo(403);
        assertThat(Collections.list(session.getAttributeNames())).containsExactlyInAnyOrderElementsOf(attributes);
    }
}
