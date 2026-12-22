package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.transaction.annotation.Transactional;

import javax.sql.DataSource;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies Flyway V12 (#106 item 3): the device-service row loses its localhost redirect URIs and nothing else.
 * Each test sets the two URI columns and replays the migration script inside a rolled-back transaction, so the
 * shared Testcontainers database stays untouched.
 */
@Transactional
class DeviceServiceLocalhostRedirectsMigrationTest extends AbstractIntegrationTest {

    private static final String V12_SCRIPT = "db/migration/V12__device_service_remove_localhost_redirects.sql";
    private static final String CALLBACK = "https://device.furchert.ch/login/oauth2/code/device-service";
    private static final String LOCAL_CALLBACK = "http://localhost:8081/login/oauth2/code/device-service";
    private static final String POST_LOGOUT = "https://device.furchert.ch";

    @Autowired
    JdbcTemplate jdbcTemplate;
    @Autowired
    DataSource dataSource;

    @Test
    void v12IsRecordedAsSuccessfullyApplied() {
        assertThat(jdbcTemplate.queryForObject(
                "SELECT success FROM flyway_schema_history_auth WHERE version = '12'", Boolean.class)).isTrue();
    }

    @Test
    void removesTheLocalhostEntryInEitherOrderAndKeepsEveryOtherColumn() {
        for (String stored : List.of(CALLBACK + "," + LOCAL_CALLBACK, LOCAL_CALLBACK + "," + CALLBACK)) {
            setUris("device-service", stored, POST_LOGOUT);
            Map<String, Object> expected = row("device-service");
            expected.put("redirect_uris", CALLBACK);

            runV12();

            assertThat(row("device-service")).as(stored).isEqualTo(expected);
        }
    }

    @Test
    void keepsTheOtherEntriesByteForByteAndInOrder() {
        // Only the host "localhost" matches, not a host or a path that merely contains the word.
        String kept = "https://z.example/cb?x=1,https://localhost.example/cb,https://a.example/localhost:8081/cb";
        setUris("device-service", "http://localhost," + kept + "," + LOCAL_CALLBACK,
                "http://localhost:8081," + POST_LOGOUT + ",https://localhost/bye");

        runV12();

        assertUris("device-service", kept, POST_LOGOUT);
    }

    @Test
    void isANoOpWhenAlreadyRemovedAndWhenRunAgain() {
        setUris("device-service", CALLBACK, POST_LOGOUT);
        runV12();
        assertUris("device-service", CALLBACK, POST_LOGOUT);

        setUris("device-service", CALLBACK + "," + LOCAL_CALLBACK, POST_LOGOUT);
        runV12();
        runV12();
        assertUris("device-service", CALLBACK, POST_LOGOUT);
    }

    @Test
    void neverLeavesAnEmptyListAndToleratesNull() {
        setUris("device-service", LOCAL_CALLBACK, null);

        runV12();

        assertUris("device-service", LOCAL_CALLBACK, null);
    }

    @Test
    void doesNotTouchOtherClients() {
        String redirects = "https://furchert.ch/api/auth/callback/furchert-ch,"
                + "http://localhost:3000/api/auth/callback/furchert-ch";
        setUris("furchert-ch", redirects, "https://furchert.ch,http://localhost:3000");

        runV12();

        assertUris("furchert-ch", redirects, "https://furchert.ch,http://localhost:3000");
    }

    @Test
    void isANoOpWhenTheRowIsAbsent() {
        // Fresh-database case: V12 runs before StaticClientSeeder has created the row.
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE client_id = 'device-service'");

        runV12();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM oauth2_registered_client WHERE client_id = 'device-service'", Integer.class))
                .isZero();
    }

    private void runV12() {
        // Joins the test transaction (DataSourceUtils), so it is rolled back with it.
        new ResourceDatabasePopulator(new ClassPathResource(V12_SCRIPT)).execute(dataSource);
    }

    private void setUris(String clientId, String redirectUris, String postLogoutRedirectUris) {
        assertThat(jdbcTemplate.update("UPDATE oauth2_registered_client SET redirect_uris = ?, "
                + "post_logout_redirect_uris = ? WHERE client_id = ?", redirectUris, postLogoutRedirectUris, clientId))
                .as("seeded %s row", clientId).isEqualTo(1);
    }

    private void assertUris(String clientId, String redirectUris, String postLogoutRedirectUris) {
        Map<String, Object> row = row(clientId);
        assertThat(row.get("redirect_uris")).isEqualTo(redirectUris);
        assertThat(row.get("post_logout_redirect_uris")).isEqualTo(postLogoutRedirectUris);
    }

    private Map<String, Object> row(String clientId) {
        return jdbcTemplate.queryForMap("SELECT * FROM oauth2_registered_client WHERE client_id = ?", clientId);
    }
}
