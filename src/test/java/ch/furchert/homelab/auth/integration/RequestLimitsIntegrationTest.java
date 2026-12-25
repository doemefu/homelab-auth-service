package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.entity.User;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroups;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

/**
 * Limits on request bodies, sessions and saved requests. Real server: MockMvc has neither Tomcat's body parsing nor
 * its session listeners. The JDK client gets the Secure session cookie by hand, because the server speaks plain HTTP.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestPropertySource(properties = {"app.session.max-anonymous=" + RequestLimitsIntegrationTest.MAX_ANONYMOUS,
        "app.hashing-gate.login.max-wait=10s",   // many sign-ins at once, also on a slow CI runner
        "app.passkey.enabled=true", "app.passkey.rp-id=auth.test.local",
        "app.passkey.allowed-origins=https://auth.test.local"})
@DirtiesContext
class RequestLimitsIntegrationTest extends AbstractIntegrationTest {

    static final int MAX_ANONYMOUS = 60;
    private static final int LIMIT = 64 * 1024;
    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String JSON = "application/json";
    private static final String USER = "limits-user";
    private static final String PASSWORD = "limits-password-1";

    @Autowired
    ServletWebServerApplicationContext context;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    HealthEndpointGroups healthGroups;
    @Autowired
    MockMvc mockMvc;
    @Autowired
    JdbcTemplate jdbc;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER).build();

    @BeforeEach
    void user() {
        createUser(USER, PASSWORD);
    }

    private void createUser(String username, String password) {
        if (users.findByUsername(username).isEmpty()) {
            User user = new User();
            user.setUsername(username);
            user.setEmail(username + "@test.local");
            user.setPasswordHash(passwordEncoder.encode(password));
            user.setRole(Role.USER);
            users.save(user);
        }
    }

    /** A browser with at most one cookie, the session. */
    private final class Browser {

        private String cookie;
        private String address;

        HttpResponse<String> get(String pathOrUrl) throws Exception {
            return send(request(pathOrUrl).GET());
        }

        HttpResponse<String> post(String path, String type, BodyPublisher body) throws Exception {
            return send(request(path).header("Content-Type", type).POST(body));
        }

        HttpResponse<String> submitLogin(String csrf, String password) throws Exception {
            return post("/login", FORM, BodyPublishers.ofString("username=" + USER + "&password=" + password
                    + "&_csrf=" + URLEncoder.encode(csrf, StandardCharsets.UTF_8)));
        }

        HttpResponse<String> login() throws Exception {
            return submitLogin(csrf(get("/login")), PASSWORD);
        }

        Session session() throws Exception {
            return RequestLimitsIntegrationTest.this.context().getManager().findSession(cookie.substring("JSESSIONID=".length()));
        }

        private HttpRequest.Builder request(String pathOrUrl) {
            return HttpRequest.newBuilder(URI.create("http://localhost:" + context.getWebServer().getPort()).resolve(pathOrUrl))
                    .header("Accept", "text/html,*/*;q=0.8");
        }

        private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
            if (cookie != null) {
                request.header("Cookie", cookie);
            }
            if (address != null) {
                request.header("CF-Connecting-IP", address);
            }
            HttpResponse<String> response = http.send(request.build(), BodyHandlers.ofString());
            response.headers().firstValue("Set-Cookie").ifPresent(value -> cookie = value.split(";", 2)[0]);
            return response;
        }
    }

    private Context context() {
        return (Context) ((TomcatWebServer) context.getWebServer()).getTomcat().getHost().findChildren()[0];
    }

    private static String csrf(HttpResponse<String> loginPage) {
        return AuthCodeFlow.hiddenInput(loginPage.body(), "_csrf");
    }

    private static String location(HttpResponse<String> response) {
        String location = response.headers().firstValue("Location").orElseThrow();
        return location.startsWith("http://localhost") ? location.replaceFirst("http://localhost:\\d+", "") : location;
    }

    private static String authorizePath(AuthCodeFlow.Pkce pkce) {
        return "/oauth2/authorize?response_type=code&client_id=test-client&redirect_uri="
                + URLEncoder.encode("https://app.test.local/callback", StandardCharsets.UTF_8)
                + "&scope=openid%20profile&state=a%2Bb%20c&code_challenge=" + pkce.challenge()
                + "&code_challenge_method=S256";
    }

    private static BodyPublisher chunked(String body) {
        return BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
    }

    // --- request bodies ---

    @ParameterizedTest
    @ValueSource(strings = {"/login", "/oauth2/token", "/api/v1/users", "/account/passkeys", "/does-not-exist"})
    void aBodyAboveTheLimitIsAnswered413OnEveryPath(String path) throws Exception {
        String tooLong = "a=" + "x".repeat(LIMIT);
        for (String type : List.of(FORM, JSON)) {
            HttpResponse<String> response = new Browser().post(path, type, BodyPublishers.ofString(tooLong));
            assertThat(response.statusCode()).as(type).isEqualTo(413);
            assertThat(response.body()).as(type).isNotBlank();
            assertThat(response.headers().firstValue("X-Robots-Tag")).isPresent();
        }
        assertThat(new Browser().post(path, JSON, chunked(tooLong)).statusCode()).isEqualTo(413);
    }

    @Test
    void aChunkedFormAboveTheLimitIsAnswered413() throws Exception {
        for (String path : List.of("/login", "/oauth2/token")) {
            assertThat(new Browser().post(path, FORM, chunked("a=" + "x".repeat(LIMIT))).statusCode()).as(path).isEqualTo(413);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/login/webauthn", "/oauth2/token", "/login"})
    void theLimitForChunkedBodiesDependsNeitherOnTheTypeNorOnTheMethod(String path) throws Exception {
        String tooLong = "a=" + "x".repeat(LIMIT);
        for (String type : List.of(FORM, "Application/X-WWW-Form-Urlencoded", FORM + ";charset=UTF-8",
                " application/X-www-form-urlencoded ; charset=utf-8", "text/plain")) {
            for (String method : List.of("POST", "PUT")) {
                Browser browser = new Browser();
                // The header makes the CSRF filter leave the parameters alone.
                HttpResponse<String> response = browser.send(browser.request(path).header("Content-Type", type)
                        .header("X-CSRF-TOKEN", "x").method(method, chunked(tooLong)));
                assertThat(response.statusCode()).as(method + " " + type).isEqualTo(413);
            }
        }
    }

    @Test
    void aChunkedFormWithADifferentlyWrittenTypeArrivesComplete() throws Exception {
        Browser browser = new Browser();
        String form = "username=" + USER + "&password=" + PASSWORD + "&_csrf="
                + URLEncoder.encode(csrf(browser.get("/login")), StandardCharsets.UTF_8);
        assertThat(location(browser.post("/login", "Application/X-WWW-Form-Urlencoded; charset=UTF-8", chunked(form))))
                .isEqualTo("/login?signed-in");
    }

    @Test
    void aChunkedFormIsReadAsUtf8() throws Exception {
        String password = "gr\u00fcne-\u00c4pfel-1";
        createUser("limits-umlaut", password);
        Browser browser = new Browser();
        String form = "username=limits-umlaut&password=" + URLEncoder.encode(password, StandardCharsets.UTF_8)
                + "&_csrf=" + URLEncoder.encode(csrf(browser.get("/login")), StandardCharsets.UTF_8);
        assertThat(location(browser.post("/login", FORM, chunked(form)))).isEqualTo("/login?signed-in");
    }

    @Test
    void chunkedBodiesWithinTheLimitArriveComplete() throws Exception {
        Browser browser = new Browser();
        String csrf = csrf(browser.get("/login"));
        String form = "username=" + USER + "&password=" + PASSWORD + "&_csrf=" + URLEncoder.encode(csrf, StandardCharsets.UTF_8);
        assertThat(location(browser.post("/login", FORM, chunked(form)))).isEqualTo("/login?signed-in");

        String tokens = http.send(new Browser().request("/oauth2/token").header("Content-Type", FORM)
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        "device-service:device-service-secret".getBytes(StandardCharsets.UTF_8)))
                .POST(chunked("grant_type=client_credentials&scope=clients:admin")).build(), BodyHandlers.ofString()).body();
        HttpResponse<String> created = http.send(new Browser().request("/api/v1/clients")
                .header("Authorization", "Bearer " + tokens.split("\"access_token\":\"")[1].split("\"")[0])
                .header("Content-Type", JSON).POST(chunked("{\"clientId\":\"limits-device\"}")).build(), BodyHandlers.ofString());
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(created.body()).contains("limits-device");
    }

    // --- saved requests and the sign-in ---

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/other?a=b", "/oauth2/other?a=b", "/connect/other", "/.well-known/other",
            "/does-not-exist", "/swagger-ui/other.js", "/actuator/health", "/actuator/health/liveness"})
    void requestsThatNoSignInContinuesCreateNoSession(String path) throws Exception {
        Browser browser = new Browser();
        browser.get(path);
        assertThat(browser.cookie).isNull();
    }

    @Test
    void theAuthorizationRequestContinuesUnchangedAfterTheSignIn() throws Exception {
        Browser browser = new Browser();
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        assertThat(location(browser.get(authorizePath(pkce)))).isEqualTo("/login");

        String target = location(browser.login());
        assertThat(target).isEqualTo(authorizePath(pkce));

        String callback = location(browser.get(target));
        assertThat(callback).startsWith("https://app.test.local/callback?code=");
        assertThat(AuthCodeFlow.param(callback, "state")).isEqualTo("a+b c");
        // Used up: the next sign-in in this session does not run it again.
        assertThat(location(browser.login())).isEqualTo("/login?signed-in");
    }

    @Test
    void thePagesAUserOpensDirectlyAreSavedWithoutTheirQuery() throws Exception {
        Browser browser = new Browser();
        browser.get("/swagger-ui.html?a=" + "x".repeat(3000));
        assertThat(location(browser.login())).isEqualTo("/swagger-ui.html");
    }

    @Test
    void aSignInThatNothingWaitsForEndsOnAPageOfItsOwn() throws Exception {
        Browser browser = new Browser();
        String target = location(browser.login());
        assertThat(target).isEqualTo("/login?signed-in");

        HttpResponse<String> page = browser.get(target);
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("You are signed in.").doesNotContain("<form");
        assertThat(new Browser().get(target).body()).doesNotContain("You are signed in.").contains("<form");
        assertThat(browser.get("/login").body()).contains("<form");
    }

    @Test
    void aFormWhoseSessionHasEndedLeadsBackToTheLoginPage() throws Exception {
        Browser browser = new Browser();
        String outdated = csrf(browser.get("/login"));
        for (String cookie : new String[] {null, "JSESSIONID=ended"}) {
            browser.cookie = cookie;
            HttpResponse<String> response = browser.submitLogin(outdated, PASSWORD);
            assertThat(location(response)).isEqualTo("/login?expired");
        }
        HttpResponse<String> page = browser.get("/login?expired");
        assertThat(page.body()).contains("Please sign in again.");
        assertThat(location(browser.submitLogin(csrf(page), PASSWORD))).isEqualTo("/login?signed-in");
        // Other refused requests of the same chain keep their 403.
        assertThat(new Browser().post("/actuator/health", FORM, BodyPublishers.ofString("a=b")).statusCode()).isEqualTo(403);
    }

    @Test
    void aFailedSignInLeavesNoSubmittedValuesInTheSession() throws Exception {
        Browser browser = new Browser();
        assertThat(location(browser.submitLogin(csrf(browser.get("/login")), "wrong"))).isEqualTo("/login?error");
        assertThat(Collections.list(browser.session().getSession().getAttributeNames()))
                .noneMatch(name -> name.contains("EXCEPTION"));
    }

    // --- sessions ---

    @Test
    void theIdleTimeGrowsWithTheSignIn() throws Exception {
        Browser browser = new Browser();
        String csrf = csrf(browser.get("/login"));
        assertThat(browser.session().getMaxInactiveInterval()).isEqualTo(15 * 60);

        browser.submitLogin(csrf, PASSWORD);
        assertThat(browser.session().getMaxInactiveInterval()).isEqualTo(30 * 60);
    }

    @Test
    void aFullSessionLimitDropsTheOldestAnonymousSessionAndNobodyElse() throws Exception {
        List<Browser> signedIn = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            Browser browser = new Browser();
            browser.login();
            signedIn.add(browser);
        }
        Browser oldest = new Browser();
        String form = csrf(oldest.get("/login"));
        for (int i = 0; i < 2 * MAX_ANONYMOUS; i++) {
            new Browser().get("/login");
        }

        assertThat(oldest.session()).isNull();
        assertThat(location(oldest.submitLogin(form, PASSWORD))).isEqualTo("/login?expired");
        assertThat(anonymousSessions()).isLessThanOrEqualTo(MAX_ANONYMOUS);
        for (Browser browser : signedIn) {
            assertThat(browser.get("/login?signed-in").body()).contains("You are signed in.");
        }
        // The limit is still reached: a new browser signs in as usual.
        Browser late = new Browser();
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        late.get(authorizePath(pkce));
        assertThat(location(late.get(location(late.login())))).startsWith("https://app.test.local/callback?code=");
    }

    private long anonymousSessions() {
        return Arrays.stream(context().getManager().findSessions())
                .filter(session -> session.getSession().getAttribute(SPRING_SECURITY_CONTEXT_KEY) == null).count();
    }

    @Test
    void manySessionsFromOneAddressLeaveAFormOpenedElsewhereUsable() throws Exception {
        Browser elsewhere = new Browser();
        elsewhere.address = "192.0.2.1";
        String form = csrf(elsewhere.get("/login"));
        for (int i = 0; i < 2 * MAX_ANONYMOUS; i++) {
            Browser browser = new Browser();
            browser.address = "198.51.100.7";
            browser.get("/login");
        }
        assertThat(location(elsewhere.submitLogin(form, PASSWORD))).isEqualTo("/login?signed-in");
    }

    @Test
    void parallelRequestsAtTheLimitAreAllAnsweredAndTheLimitHolds() throws Exception {
        for (int i = 0; i < MAX_ANONYMOUS; i++) {
            new Browser().get("/login");
        }
        List<Callable<String>> work = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            boolean signIn = i % 15 == 0;
            work.add(() -> {
                Browser browser = new Browser();
                if (signIn) {
                    browser.address = "192.0.2.1";
                    return location(browser.login());
                }
                return "" + browser.get("/login").statusCode();
            });
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(16)) {
            List<String> answers = new ArrayList<>();
            for (Future<String> answer : pool.invokeAll(work)) {
                answers.add(answer.get());
            }
            assertThat(answers).containsOnly("200", "/login?signed-in");
        }
        assertThat(anonymousSessions()).isLessThanOrEqualTo(MAX_ANONYMOUS);
    }

    @Test
    void anEndedSessionIsNoLongerNamedInAnIdToken() throws Exception {
        assertThat(idTokenClaims(false)).containsKey("sid");
        assertThat(idTokenClaims(true)).doesNotContainKey("sid");
    }

    private Map<String, Object> idTokenClaims(boolean endSessionFirst) throws Exception {
        // The registry goes by username: no session of an earlier sign-in may be left.
        Arrays.stream(context().getManager().findSessions()).forEach(Session::expire);
        Browser browser = new Browser();
        browser.login();
        return AuthCodeFlow.payload(idToken(browser, endSessionFirst));
    }

    private String idToken(Browser browser, boolean endSessionFirst) throws Exception {
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        String code = AuthCodeFlow.param(location(browser.get(authorizePath(pkce))), "code");
        if (endSessionFirst) {
            browser.session().getSession().invalidate();
        }
        String tokens = http.send(new Browser().request("/oauth2/token").header("Content-Type", FORM)
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        "test-client:test-secret".getBytes(StandardCharsets.UTF_8)))
                .POST(BodyPublishers.ofString("grant_type=authorization_code&code=" + code + "&code_verifier=" + pkce.verifier()
                        + "&redirect_uri=" + URLEncoder.encode("https://app.test.local/callback", StandardCharsets.UTF_8)))
                .build(), BodyHandlers.ofString()).body();
        return tokens.split("\"id_token\":\"")[1].split("\"")[0];
    }

    @Test
    void afterAChangeOfTheSessionIdALogoutWithTheFirstIdTokenEndsOnTheLoginPage() throws Exception {
        SoftwareAuthenticator authenticator = new SoftwareAuthenticator(SoftwareAuthenticator.Algorithm.ES256, "https://auth.test.local");
        MockHttpSession enrolment = (MockHttpSession) mockMvc.perform(MockMvcRequestBuilders.post("/login")
                .param("username", USER).param("password", PASSWORD).with(SecurityMockMvcRequestPostProcessors.csrf()))
                .andReturn().getRequest().getSession();
        new PasskeyFlow(mockMvc, jdbc, users, passwordEncoder).enrol(enrolment, USER, authenticator);

        assertThat(logoutAfter(browser -> { })).isEqualTo("https://app.test.local");
        assertThat(logoutAfter(browser -> stepUp(browser, authenticator))).isEqualTo("/login?logout");
        assertThat(logoutAfter(Browser::login)).isEqualTo("/login?logout");
    }

    private interface Step {
        void run(Browser browser) throws Exception;
    }

    /** Where the logout ends after an OpenID sign-in and the step; the session has ended in every case. */
    private String logoutAfter(Step step) throws Exception {
        Browser browser = new Browser();
        browser.login();
        String idToken = idToken(browser, false);
        step.run(browser);
        String target = location(browser.get("/connect/logout?id_token_hint=" + idToken
                + "&post_logout_redirect_uri=" + URLEncoder.encode("https://app.test.local", StandardCharsets.UTF_8)));
        assertThat(browser.session()).isNull();
        return target;
    }

    private void stepUp(Browser browser, SoftwareAuthenticator authenticator) throws Exception {
        String before = browser.cookie;
        String csrf = csrf(browser.get("/login"));
        String options = postJson(browser, csrf, "/webauthn/authenticate/options", "").body();
        HttpResponse<String> confirmed = postJson(browser, csrf, "/login/webauthn",
                authenticator.get(JsonMapper.builder().build().readTree(options)));
        assertThat(confirmed.statusCode()).as(confirmed.body()).isEqualTo(200);
        assertThat(browser.cookie).isNotEqualTo(before);
    }

    private HttpResponse<String> postJson(Browser browser, String csrf, String path, String body) throws Exception {
        return browser.send(browser.request(path).header("Content-Type", JSON).header("X-CSRF-TOKEN", csrf)
                .POST(BodyPublishers.ofString(body)));
    }

    // --- health groups ---

    @Test
    void livenessIsPublicAndIndependentOfTheDatabase() throws Exception {
        for (String group : List.of("liveness", "readiness")) {
            HttpResponse<String> response = new Browser().get("/actuator/health/" + group);
            assertThat(response.statusCode()).as(group).isEqualTo(200);
            assertThat(response.body()).as(group).contains("\"UP\"").doesNotContain("components");
        }
        assertThat(healthGroups.get("liveness").isMember("db")).isFalse();
        assertThat(healthGroups.get("readiness").isMember("db")).isTrue();
        assertThat(new Browser().get("/actuator/health/db").statusCode()).isEqualTo(302);
    }
}
