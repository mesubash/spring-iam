package io.github.mesubash.iam.shared.store;

import org.springframework.data.redis.serializer.RedisSerializer;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Process-memory store for single-instance deployments. Expired entries are dropped on
 * read, and writes trigger a full {@link #sweep()} at most once a minute.
 * Objects are kept as JSON bytes, like Redis, so callers never share a mutable instance.
 */
public class InMemoryKeyValueStore implements KeyValueStore {

    private record Entry(Object value, long expiresAtMillis) {
        boolean expired(long now) {
            return expiresAtMillis != NO_EXPIRY && now >= expiresAtMillis;
        }
    }

    private static final long NO_EXPIRY = -1;
    private static final long SWEEP_EVERY_MILLIS = 60_000;
    private static final RedisSerializer<Object> JSON = RedisSerializer.json();

    private final ConcurrentHashMap<String, Entry> map = new ConcurrentHashMap<>();
    private final Clock clock;
    private final AtomicLong lastSweep = new AtomicLong();

    public InMemoryKeyValueStore() {
        this(Clock.systemUTC());
    }

    InMemoryKeyValueStore(Clock clock) {
        this.clock = clock;
    }

    @Override
    public void set(String key, String value, Duration ttl) {
        maybeSweep();
        map.put(key, new Entry(value, expiresAt(ttl)));
    }

    @Override
    public String get(String key) {
        Entry e = live(key);
        return e == null ? null : (String) e.value();
    }

    @Override
    public String getAndDelete(String key) {
        Entry e = map.remove(key);
        return e == null || e.expired(now()) ? null : (String) e.value();
    }

    @Override
    public void delete(String key) {
        map.remove(key);
    }

    @Override
    public boolean hasKey(String key) {
        return live(key) != null;
    }

    @Override
    public long increment(String key) {
        maybeSweep();
        long now = now();
        Entry e = map.compute(key, (k, old) -> old == null || old.expired(now)
                ? new Entry("1", NO_EXPIRY)
                : new Entry(Long.toString(Long.parseLong((String) old.value()) + 1), old.expiresAtMillis()));
        return Long.parseLong((String) e.value());
    }

    @Override
    public void expire(String key, Duration ttl) {
        long now = now();
        map.computeIfPresent(key, (k, old) -> old.expired(now) ? null : new Entry(old.value(), expiresAt(ttl)));
    }

    @Override
    public long ttlSeconds(String key) {
        Entry e = live(key);
        if (e == null) return -2;
        if (e.expiresAtMillis() == NO_EXPIRY) return -1;
        return Math.max(0, (e.expiresAtMillis() - now() + 999) / 1000);
    }

    @Override
    public void setObject(String key, Object value, Duration ttl) {
        maybeSweep();
        map.put(key, new Entry(JSON.serialize(value), expiresAt(ttl)));
    }

    @Override
    public Object getObject(String key) {
        Entry e = live(key);
        return e == null ? null : JSON.deserialize((byte[]) e.value());
    }

    // ponytail: full scan once a minute; fine for one instance's keys, use Redis for larger loads
    private void maybeSweep() {
        long now = now();
        long last = lastSweep.get();
        if (now - last >= SWEEP_EVERY_MILLIS && lastSweep.compareAndSet(last, now)) {
            sweep();
        }
    }

    /** Drop every expired entry; bounds memory for keys that are written but never read again. */
    void sweep() {
        long now = now();
        map.values().removeIf(e -> e.expired(now));
    }

    int size() {
        return map.size();
    }

    private Entry live(String key) {
        Entry e = map.get(key);
        if (e != null && e.expired(now())) {
            map.remove(key, e);
            return null;
        }
        return e;
    }

    private long expiresAt(Duration ttl) {
        return now() + ttl.toMillis();
    }

    private long now() {
        return clock.millis();
    }
}
