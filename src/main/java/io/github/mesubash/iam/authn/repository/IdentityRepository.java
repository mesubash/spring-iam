package io.github.mesubash.iam.authn.repository;

import io.github.mesubash.iam.authn.entity.Identity;
import io.github.mesubash.iam.authn.entity.enums.AccountStatus;
import org.springframework.data.domain.Pageable;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface IdentityRepository extends JpaRepository<Identity, UUID> {

    Optional<Identity> findByPrimaryEmail(String primaryEmail);

    /**
     * Row lock (SELECT ... FOR NO KEY UPDATE) taken first when a session is issued, so
     * concurrent logins for one identity queue here instead of deadlocking later between
     * the identity update and the session inserts/evictions.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from Identity i where i.id = :id")
    Optional<Identity> findByIdForUpdate(@Param("id") UUID id);

    boolean existsByPrimaryEmail(String primaryEmail);

    // `query` is a lowercase substring ("" matches all — avoids binding a typeless
    // NULL string param, which Postgres rejects as lower(bytea)).
    @Query("""
            SELECT i FROM Identity i
            WHERE LOWER(i.primaryEmail) LIKE CONCAT('%', :query, '%')
              AND (:status IS NULL OR i.accountStatus = :status)
            ORDER BY i.primaryEmail
            """)
    List<Identity> search(@Param("query") String query,
                          @Param("status") AccountStatus status,
                          Pageable pageable);
}
