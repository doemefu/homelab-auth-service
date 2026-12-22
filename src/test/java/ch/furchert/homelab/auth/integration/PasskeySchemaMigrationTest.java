package ch.furchert.homelab.auth.integration;

import ch.furchert.homelab.auth.AbstractIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * V13 (#108): passkey data follows its user, and the operator statements of docs/SPEC-passkey-second-factor.md
 * (§5.1, §9.3, §11.2) run on the schema. {@code @Transactional} rolls every change back.
 */
@Transactional
class PasskeySchemaMigrationTest extends AbstractIntegrationTest {

    private static final String USER = "passkey-schema";

    /** Spec §5.1, with a bind parameter for the username. */
    private static final String CREATE_CODE = """
            WITH c AS MATERIALIZED (SELECT gen_random_uuid()::text AS code),
                 i AS (INSERT INTO passkey_enrolment_codes (username, code_hash, expires_at)
                       SELECT ?, encode(sha256(convert_to(code, 'UTF8')), 'hex'), now() + interval '15 minutes' FROM c)
            SELECT code FROM c""";

    /** Spec §11.2. */
    private static final String COUNT_PASSKEYS = "SELECT count(*) FROM user_credentials c "
            + "JOIN user_entities e ON e.id = c.user_entity_user_id WHERE e.name = ?";

    @Autowired
    JdbcTemplate jdbc;

    @BeforeEach
    void userWithOnePasskeyAndOneCode() {
        jdbc.update("INSERT INTO users (username, email, password_hash, role, status, created_at, updated_at) "
                + "VALUES (?, 'passkey-schema@test.local', 'x', 'USER', 'ACTIVE', now(), now())", USER);
        jdbc.update("INSERT INTO user_entities (id, name, display_name) VALUES ('handle-1', ?, ?)", USER, USER);
        jdbc.update("INSERT INTO user_credentials (credential_id, user_entity_user_id, public_key, backup_eligible, "
                + "backup_state, label) VALUES ('credential-1', 'handle-1', '\\x00'::bytea, false, false, 'Key')");
    }

    private int count(String sql, Object... args) {
        Integer n = jdbc.queryForObject(sql, Integer.class, args);
        return n == null ? 0 : n;
    }

    @Test
    void v13IsRecordedAsSuccessfullyApplied() {
        assertThat(jdbc.queryForObject(
                "SELECT success FROM flyway_schema_history_auth WHERE version = '13'", Boolean.class)).isTrue();
    }

    @Test
    void theOperatorStatementStoresOnlyTheHashOfTheCodeItPrints() throws Exception {
        String code = jdbc.queryForObject(CREATE_CODE, String.class, USER);

        Map<String, Object> row = jdbc.queryForMap("SELECT code_hash, used_at, "
                + "extract(epoch FROM expires_at - created_at)::int AS validity "
                + "FROM passkey_enrolment_codes WHERE username = ?", USER);
        assertThat(row.get("code_hash")).isEqualTo(HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8))));
        assertThat(row.get("used_at")).isNull();
        assertThat(row.get("validity")).isEqualTo((int) Duration.ofMinutes(15).toSeconds());
    }

    @Test
    void aCodeNeedsAnExistingUser() {
        assertThatThrownBy(() -> jdbc.queryForObject(CREATE_CODE, String.class, "no-such-user"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void renamingAUserKeepsPasskeysAndCodes() {
        jdbc.queryForObject(CREATE_CODE, String.class, USER);

        jdbc.update("UPDATE users SET username = 'passkey-renamed' WHERE username = ?", USER);

        assertThat(count(COUNT_PASSKEYS, USER)).isZero();
        assertThat(count(COUNT_PASSKEYS, "passkey-renamed")).isEqualTo(1);
        assertThat(count("SELECT count(*) FROM passkey_enrolment_codes WHERE username = 'passkey-renamed'")).isEqualTo(1);
    }

    @Test
    void deletingAUserDeletesPasskeysAndCodes() {
        jdbc.queryForObject(CREATE_CODE, String.class, USER);

        jdbc.update("DELETE FROM users WHERE username = ?", USER);

        assertThat(count("SELECT count(*) FROM user_entities WHERE id = 'handle-1'")).isZero();
        assertThat(count("SELECT count(*) FROM user_credentials WHERE credential_id = 'credential-1'")).isZero();
        assertThat(count("SELECT count(*) FROM passkey_enrolment_codes WHERE username = ?", USER)).isZero();
    }

    @Test
    void theEmergencyStatementDeletesEveryPasskeyOfTheUserAndKeepsTheUser() {
        jdbc.update("DELETE FROM user_entities WHERE name = ?", USER);

        assertThat(count("SELECT count(*) FROM user_credentials WHERE credential_id = 'credential-1'")).isZero();
        assertThat(count("SELECT count(*) FROM users WHERE username = ?", USER)).isEqualTo(1);
    }

    @Test
    void aUserHasOneWebAuthnEntity() {
        assertThatThrownBy(() -> jdbc.update(
                "INSERT INTO user_entities (id, name) VALUES ('handle-2', ?)", USER))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
