package ch.furchert.homelab.auth.repository;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * JDBC access to {@code passkey_enrolment_codes} (V13, docs/SPEC-passkey-second-factor.md §5.1). Codes are created by
 * the operator with SQL; the service only checks and uses them.
 */
@Repository
@RequiredArgsConstructor
public class PasskeyEnrolmentCodeRepository {

    private static final String OPEN_CODE =
            " username = ? AND code_hash = ? AND used_at IS NULL AND expires_at > now()";

    private final JdbcTemplate jdbcTemplate;

    public boolean isOpen(String username, String code) {
        return Boolean.TRUE.equals(jdbcTemplate.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM passkey_enrolment_codes WHERE" + OPEN_CODE + ")",
                Boolean.class, username, hash(code)));
    }

    /**
     * Marks an open code as used. Of several concurrent transactions only one gets {@code true}: the others wait for
     * the row lock and then no longer match. Also deletes codes older than 24 hours.
     */
    public boolean use(String username, String code) {
        boolean used = jdbcTemplate.update(
                "UPDATE passkey_enrolment_codes SET used_at = now() WHERE" + OPEN_CODE, username, hash(code)) == 1;
        if (used) {
            jdbcTemplate.update("DELETE FROM passkey_enrolment_codes WHERE created_at < now() - interval '24 hours'");
        }
        return used;
    }

    /** Same value as the operator statement: {@code encode(sha256(convert_to(code, 'UTF8')), 'hex')}. */
    private static String hash(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(code.strip().getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
