package ch.furchert.homelab.auth.repository;

import ch.furchert.homelab.auth.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);

    @Query("SELECT u.id FROM User u WHERE u.username = :username")
    Optional<Long> findIdByUsername(@Param("username") String username);

    record IdAndSignInValidFrom(Long id, Instant signInValidFrom) {
    }

    @Query("SELECT u.id, u.signInValidFrom FROM User u WHERE u.username = :username")
    Optional<IdAndSignInValidFrom> findIdAndSignInValidFrom(@Param("username") String username);

    /**
     * The current row, locked until the surrounding transaction ends. Every change of a user starts with it, so two
     * changes never overwrite each other. Call it before the row is read in any other way in that transaction.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM User u WHERE u.id = :id")
    Optional<User> findByIdForUpdate(@Param("id") Long id);

    /** Waits for a change of the user that is not committed yet and returns the row after it. */
    @Transactional
    @Lock(LockModeType.PESSIMISTIC_READ)
    @Query("SELECT u FROM User u WHERE u.username = :username")
    Optional<User> findByUsernameForShare(@Param("username") String username);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);

    /**
     * Replaces the password hash only while it is still {@code oldHash} (compare-and-swap), so a login-time
     * re-encode never overwrites a password that was changed in the meantime. Returns the updated row count.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE User u SET u.passwordHash = :newHash, u.updatedAt = :now "
            + "WHERE u.username = :username AND u.passwordHash = :oldHash")
    int replacePasswordHash(@Param("username") String username, @Param("oldHash") String oldHash,
                            @Param("newHash") String newHash, @Param("now") Instant now);
}
