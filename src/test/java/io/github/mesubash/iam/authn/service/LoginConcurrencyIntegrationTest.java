package io.github.mesubash.iam.authn.service;

import io.github.mesubash.iam.authn.dto.LoginRequest;
import io.github.mesubash.iam.authn.dto.LoginResult;
import io.github.mesubash.iam.authn.entity.Credential;
import io.github.mesubash.iam.authn.entity.Identity;
import io.github.mesubash.iam.authn.entity.enums.AccountStatus;
import io.github.mesubash.iam.authn.entity.enums.CredentialType;
import io.github.mesubash.iam.authn.repository.CredentialRepository;
import io.github.mesubash.iam.authn.repository.IdentityRepository;
import io.github.mesubash.iam.shared.exception.UnauthorizedException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Concurrent logins and malformed input against real Postgres + Redis. */
@SpringBootTest
@AutoConfigureMockMvc
class LoginConcurrencyIntegrationTest {

    // More than the connection pool (20): logins used to deadlock on the identity row and,
    // holding one pooled connection while waiting for a second, starve the pool.
    private static final int CONCURRENT_LOGINS = 30;

    @Autowired private AuthService authService;
    @Autowired private IdentityRepository identityRepository;
    @Autowired private CredentialRepository credentialRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private MockMvc mvc;

    private Identity newIdentity(String password) {
        Identity identity = identityRepository.save(Identity.builder()
                .primaryEmail("concurrent-" + UUID.randomUUID() + "@example.com")
                .emailVerified(true)
                .accountStatus(AccountStatus.ACTIVE)
                .build());
        credentialRepository.save(Credential.builder()
                .identity(identity)
                .credentialType(CredentialType.PASSWORD)
                .identifier(identity.getPrimaryEmail())
                .secretHash(passwordEncoder.encode(password))
                .build());
        return identity;
    }

    private <T> List<Object> runConcurrently(Callable<T> task) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(CONCURRENT_LOGINS);
        try {
            List<Callable<T>> tasks = new ArrayList<>();
            for (int i = 0; i < CONCURRENT_LOGINS; i++) tasks.add(task);
            List<Object> outcomes = new ArrayList<>();
            for (Future<T> f : pool.invokeAll(tasks, 60, TimeUnit.SECONDS)) {
                try {
                    outcomes.add(f.get());
                } catch (Exception e) {
                    outcomes.add(e.getCause() != null ? e.getCause() : e);
                }
            }
            return outcomes;
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void concurrent_logins_for_one_identity_all_succeed() throws Exception {
        Identity identity = newIdentity("right-pass-1");
        LoginRequest request = new LoginRequest(identity.getPrimaryEmail(), "right-pass-1", null);

        List<Object> outcomes = runConcurrently(() -> authService.login(request, "10.0.0.1", "junit"));

        assertThat(outcomes).allSatisfy(o -> {
            assertThat(o).isInstanceOf(LoginResult.class);
            assertThat(((LoginResult) o).tokens().getAccessToken()).isNotBlank();
        });
    }

    @Test
    void concurrent_wrong_passwords_fail_cleanly() throws Exception {
        Identity identity = newIdentity("right-pass-1");
        LoginRequest request = new LoginRequest(identity.getPrimaryEmail(), "wrong-pass", null);

        List<Object> outcomes = runConcurrently(() -> authService.login(request, "10.0.0.1", "junit"));

        // Wrong password, or locked once the lockout threshold is hit: never a deadlock or pool timeout.
        assertThat(outcomes).allSatisfy(o ->
                assertThat(o).isInstanceOfAny(UnauthorizedException.class, AuthenticationException.class));
    }

    @Test
    void malformed_path_id_is_400_not_500() throws Exception {
        String token = authService.login(new LoginRequest("admin@example.com", "Admin@123!", null), null, "junit")
                .tokens().getAccessToken();

        mvc.perform(get("/api/v1/roles/not-a-uuid").header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Invalid value for 'id': expected UUID"));
    }
}
