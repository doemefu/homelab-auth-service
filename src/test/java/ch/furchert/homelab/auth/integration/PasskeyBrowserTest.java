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

import java.io.File;
import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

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

    @DynamicPropertySource
    static void passkeysOnLocalhost(DynamicPropertyRegistry registry) {
        registry.add("server.port", () -> PORT);
        registry.add("app.passkey.enabled", () -> true);
        registry.add("app.passkey.rp-id", () -> "localhost");
        registry.add("app.passkey.allowed-origins", () -> BASE);
    }

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder passwordEncoder;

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
        driver.findElement(By.id("username")).sendKeys(USER);
        driver.findElement(By.id("password")).sendKeys(PasskeyFlow.PASSWORD);
        driver.findElement(By.cssSelector("button[type=submit]")).click();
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

        assertThat(driver.manage().logs().get(LogType.BROWSER).getAll())
                .noneMatch(entry -> entry.getMessage().contains("Content Security Policy"));
    }

    private static VirtualAuthenticatorOptions authenticator() {
        return new VirtualAuthenticatorOptions().setTransport(VirtualAuthenticatorOptions.Transport.INTERNAL)
                .setHasResidentKey(true).setHasUserVerification(true).setIsUserVerified(true);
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
