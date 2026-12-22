package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import ch.furchert.homelab.auth.entity.Role;
import ch.furchert.homelab.auth.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.openqa.selenium.By;
import org.openqa.selenium.chrome.ChromeDriver;
import org.openqa.selenium.chrome.ChromeDriverService;
import org.openqa.selenium.chrome.ChromeOptions;
import org.openqa.selenium.logging.LogType;
import org.openqa.selenium.support.ui.ExpectedConditions;
import org.openqa.selenium.support.ui.WebDriverWait;
import org.openqa.selenium.virtualauthenticator.VirtualAuthenticator;
import org.openqa.selenium.virtualauthenticator.VirtualAuthenticatorOptions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.TestSocketUtils;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.io.File;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * #108: the passkey pages, their script and their Content-Security-Policy in headless Chrome with a virtual
 * authenticator. Runs in the CI job {@code browser-test} only (tag {@code browser}); Chrome and ChromeDriver come with
 * the runner image, so nothing is downloaded.
 */
@Tag("browser")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class PasskeyBrowserTest extends AbstractIntegrationTest {

    private static final String USER = "browser-user";
    // The allowed origin contains the port, so it has to be known before the context starts.
    private static final int PORT = TestSocketUtils.findAvailableTcpPort();
    private static final String BASE = "http://localhost:" + PORT;
    private static final String APP = "browser-app";
    private static final String APP_SECRET = "browser-app-secret";
    private static final String CALLBACK = BASE + "/callback";

    @DynamicPropertySource
    static void passkeysOnLocalhost(DynamicPropertyRegistry registry) {
        registry.add("server.port", () -> PORT);
        registry.add("app.passkey.enabled", () -> true);
        registry.add("app.passkey.rp-id", () -> "localhost");
        registry.add("app.passkey.allowed-origins", () -> BASE);
        // An application that requires a passkey; its callback is an unknown path of this service (403).
        registry.add("app.oidc.clients[8].client-id", () -> APP);
        registry.add("app.oidc.clients[8].client-secret", () -> "{noop}" + APP_SECRET);
        registry.add("app.oidc.clients[8].redirect-uris[0]", () -> CALLBACK);
        registry.add("app.oidc.clients[8].scopes[0]", () -> "openid");
        registry.add("app.oidc.clients[8].require-passkey", () -> true);
        registry.add("app.oidc.clients[8].passkey-grant-max-age", () -> "90d");
    }

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;
    @Autowired
    MockMvc mockMvc;
    @Autowired
    ObjectMapper objectMapper;

    private PasskeyFlow flow;
    private ChromeDriver driver;

    @BeforeEach
    void startBrowser() {
        flow = new PasskeyFlow(null, jdbc, users, passwordEncoder);
        flow.createUser(USER, Role.USER);

        ChromeOptions options = new ChromeOptions();
        options.addArguments("--headless=new");
        options.setCapability("goog:loggingPrefs", Map.of(LogType.BROWSER, "ALL"));
        driver = new ChromeDriver(new ChromeDriverService.Builder()
                .usingDriverExecutable(new File(System.getenv("CHROMEWEBDRIVER"), "chromedriver")).build(), options);
    }

    @AfterEach
    void stopBrowser() {
        if (driver != null) {
            driver.quit();
        }
        jdbc.update("DELETE FROM users WHERE username = ?", USER);
    }

    @Test
    void registerConfirmCancelAndRemove() {
        VirtualAuthenticator authenticator = driver.addVirtualAuthenticator(authenticator());
        driver.get(BASE + "/account/passkeys");
        signIn();
        waitForText(By.id("none"), "No passkey is registered.");

        // A wrong code, then a cancelled dialog: the same code still works afterwards.
        register("wrong", "Browser key");
        waitForText(By.id("status"), "The enrolment code is wrong, expired or already used.");
        String code = flow.enrolmentCode(USER);
        authenticator.setUserVerified(false);
        register(code, "Browser key");
        waitForText(By.id("status"), "The passkey dialog was cancelled or timed out. Nothing was changed.");
        authenticator.setUserVerified(true);
        register(code, "Browser key");
        waitForText(By.id("status"), "The passkey is registered.");
        assertThat(driver.findElement(By.className("name")).getText()).isEqualTo("Browser key");

        // The same key store is not registered twice.
        register(flow.enrolmentCode(USER), "Again");
        waitForText(By.id("status"), "This device or key store already holds a registered passkey.");

        driver.findElement(By.id("test")).click();
        waitForText(By.id("status"), "The passkey works.");

        driver.get(BASE + "/login/passkey");
        authenticator.setUserVerified(false);
        driver.findElement(By.id("confirm")).click();
        waitForText(By.id("status"), "The passkey dialog was cancelled or timed out. Nothing was changed.");
        authenticator.setUserVerified(true);
        driver.findElement(By.id("confirm")).click();
        waiting().until(ExpectedConditions.urlToBe(BASE + "/account/passkeys"));

        driver.findElement(By.cssSelector("button.remove")).click();
        waiting().until(ExpectedConditions.alertIsPresent());
        assertThat(driver.switchTo().alert().getText()).startsWith("This is your last passkey.");
        driver.switchTo().alert().accept();
        waitForText(By.id("status"), "The passkey is removed.");
        waitForText(By.id("none"), "No passkey is registered.");

        // The session is gone, so is its CSRF token.
        driver.manage().deleteAllCookies();
        register("any", "Browser key");
        waitForText(By.id("status"), "Your session has ended. Reload the page and sign in again.");

        assertNoPolicyViolation();
    }

    /** From an application through sign-in, first registration and confirmation back to the application. */
    @Test
    void anApplicationThatRequiresAPasskeyGetsItsTokens() throws Exception {
        driver.addVirtualAuthenticator(authenticator());
        AuthCodeFlow.Pkce pkce = AuthCodeFlow.pkce();
        driver.get(BASE + "/oauth2/authorize?response_type=code&scope=openid&state=browser&client_id=" + APP
                + "&redirect_uri=" + URLEncoder.encode(CALLBACK, StandardCharsets.UTF_8)
                + "&code_challenge=" + pkce.challenge() + "&code_challenge_method=S256");
        signIn();
        waiting().until(ExpectedConditions.urlToBe(BASE + "/login/passkey"));
        assertThat(driver.findElement(By.id("none")).getText()).startsWith("No passkey is registered for your account.");

        driver.findElement(By.linkText("Manage passkeys")).click();
        waiting().until(ExpectedConditions.presenceOfElementLocated(By.id("register")));
        register(flow.enrolmentCode(USER), "Browser key");
        waitForText(By.id("status"), "The passkey is registered.");

        driver.get(BASE + "/login/passkey");
        assertThat(driver.findElement(By.className("card")).getText()).contains("needs a passkey in addition");
        driver.findElement(By.id("confirm")).click();
        waiting().until(ExpectedConditions.urlContains("/callback?"));
        String url = driver.getCurrentUrl();
        assertThat(AuthCodeFlow.param(url, "state")).isEqualTo("browser");

        AuthCodeFlow tokens = new AuthCodeFlow(mockMvc, objectMapper, users, passwordEncoder, jdbc, null);
        var body = tokens.json(tokens.exchangeBasic(APP, APP_SECRET, AuthCodeFlow.param(url, "code"), CALLBACK, pkce, null)
                .andExpect(status().isOk()).andReturn());
        tokens.refreshBasic(APP, APP_SECRET, body.get("refresh_token").asString(), null).andExpect(status().isOk());
        assertNoPolicyViolation();
    }

    private void assertNoPolicyViolation() {
        assertThat(driver.manage().logs().get(LogType.BROWSER).getAll())
                .noneMatch(entry -> entry.getMessage().contains("Content Security Policy"));
    }

    private static VirtualAuthenticatorOptions authenticator() {
        return new VirtualAuthenticatorOptions().setTransport(VirtualAuthenticatorOptions.Transport.INTERNAL)
                .setHasResidentKey(true).setHasUserVerification(true).setIsUserVerified(true);
    }

    private void signIn() {
        driver.findElement(By.id("username")).sendKeys(USER);
        driver.findElement(By.id("password")).sendKeys(PasskeyFlow.PASSWORD);
        driver.findElement(By.cssSelector("button[type=submit]")).click();
    }

    private void register(String code, String name) {
        driver.findElement(By.id("code")).clear();
        driver.findElement(By.id("code")).sendKeys(code);
        driver.findElement(By.id("name")).clear();
        driver.findElement(By.id("name")).sendKeys(name);
        driver.findElement(By.cssSelector("#register button")).click();
    }

    private void waitForText(By element, String text) {
        waiting().until(ExpectedConditions.textToBe(element, text));
    }

    private WebDriverWait waiting() {
        return new WebDriverWait(driver, Duration.ofSeconds(15));
    }
}
