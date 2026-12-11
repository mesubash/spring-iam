package io.github.mesubash.iam.authn.mfa;

import io.github.mesubash.iam.shared.store.InMemoryKeyValueStore;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class MfaChallengeServiceTest {

    private final MfaChallengeService service = new MfaChallengeService(new InMemoryKeyValueStore());

    @Test
    void challenge_roundtrips_identity() {
        UUID id = UUID.randomUUID();
        String token = service.issueChallenge(id, "google", null);
        assertThat(service.peekChallenge(token))
                .contains(new MfaChallengeService.Pending(id, "google", null));
    }

    @Test
    void challenge_roundtrips_requested_audience() {
        UUID id = UUID.randomUUID();
        String token = service.issueChallenge(id, "pwd", "billing");
        assertThat(service.peekChallenge(token))
                .contains(new MfaChallengeService.Pending(id, "pwd", "billing"));
    }

    @Test
    void unknown_or_null_token_is_empty() {
        assertThat(service.peekChallenge("nope")).isEmpty();
        assertThat(service.peekChallenge(null)).isEmpty();
    }

    @Test
    void attempts_counter_counts_down_to_zero() {
        String token = "t";
        assertThat(service.registerFailure(token)).isEqualTo(4);
        assertThat(service.registerFailure(token)).isEqualTo(3);
        assertThat(service.registerFailure(token)).isEqualTo(2);
        assertThat(service.registerFailure(token)).isEqualTo(1);
        assertThat(service.registerFailure(token)).isEqualTo(0);
    }
}
