package io.github.mesubash.iam.shared.store;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class InMemoryKeyValueStoreTest {

    /** A clock the test moves by hand. */
    private static final class TestClock extends Clock {
        private Instant now = Instant.parse("2026-01-01T00:00:00Z");
        void advance(Duration d) { now = now.plus(d); }
        @Override public Instant instant() { return now; }
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
    }

    private final TestClock clock = new TestClock();
    private final InMemoryKeyValueStore store = new InMemoryKeyValueStore(clock);

    @Test
    void values_expire_after_their_ttl() {
        store.set("k", "v", Duration.ofSeconds(10));
        clock.advance(Duration.ofSeconds(9));
        assertThat(store.get("k")).isEqualTo("v");
        assertThat(store.hasKey("k")).isTrue();
        assertThat(store.ttlSeconds("k")).isEqualTo(1);

        clock.advance(Duration.ofSeconds(1));
        assertThat(store.get("k")).isNull();
        assertThat(store.hasKey("k")).isFalse();
        assertThat(store.ttlSeconds("k")).isEqualTo(-2);
    }

    @Test
    void get_and_delete_is_single_use_and_ignores_expired_codes() {
        store.set("code", "x", Duration.ofMinutes(1));
        assertThat(store.getAndDelete("code")).isEqualTo("x");
        assertThat(store.getAndDelete("code")).isNull();

        store.set("old", "y", Duration.ofSeconds(1));
        clock.advance(Duration.ofSeconds(2));
        assertThat(store.getAndDelete("old")).isNull();
    }

    @Test
    void counter_window_starts_on_first_increment_and_resets_after_expiry() {
        assertThat(store.increment("c")).isEqualTo(1);
        assertThat(store.ttlSeconds("c")).isEqualTo(-1);   // no expiry until set, like Redis INCR
        store.expire("c", Duration.ofSeconds(60));
        assertThat(store.increment("c")).isEqualTo(2);
        assertThat(store.ttlSeconds("c")).isEqualTo(60);   // increment keeps the window

        clock.advance(Duration.ofSeconds(60));
        assertThat(store.increment("c")).isEqualTo(1);     // window over: counting restarts
    }

    @Test
    void counters_written_as_strings_read_back_as_numbers() {
        store.increment("ver");
        store.increment("ver");
        assertThat(Long.parseLong(store.get("ver"))).isEqualTo(2);
    }

    @Test
    void objects_come_back_as_copies() {
        Set<String> perms = new HashSet<>(Set.of("a.b.read"));
        store.setObject("p", perms, Duration.ofMinutes(1));
        perms.add("a.b.delete");                           // caller mutates after caching

        @SuppressWarnings("unchecked")
        Set<String> cached = (Set<String>) store.getObject("p");
        assertThat(cached).containsExactly("a.b.read");
        cached.add("x.y.z");                               // reader mutates its copy
        assertThat((Set<?>) store.getObject("p")).hasSize(1);
    }

    @Test
    void writes_sweep_expired_keys_at_most_once_a_minute() {
        for (int i = 0; i < 100; i++) store.set("k" + i, "v", Duration.ofSeconds(1));
        clock.advance(Duration.ofSeconds(61));
        store.set("fresh", "v", Duration.ofMinutes(5));    // triggers the sweep
        assertThat(store.size()).isEqualTo(1);
    }
}
