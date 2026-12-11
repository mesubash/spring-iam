package io.github.mesubash.iam.shared.store;

import java.time.Duration;

/**
 * Short-lived key/value state: one-time codes, MFA challenges, revocations, rate-limit
 * counters and the authorization cache. Backed by Redis ({@code iam.store=redis}, the
 * default, required for more than one instance) or by process memory
 * ({@code iam.store=memory}, single instance only).
 */
public interface KeyValueStore {

    void set(String key, String value, Duration ttl);

    String get(String key);

    /** Atomically read and remove, for one-time codes. */
    String getAndDelete(String key);

    void delete(String key);

    boolean hasKey(String key);

    /** Atomic +1; a missing key counts from 0 and gets no expiry. */
    long increment(String key);

    void expire(String key, Duration ttl);

    /** Seconds until expiry; -1 if the key has no expiry, -2 if it does not exist. */
    long ttlSeconds(String key);

    /** Store an object as JSON; reads return a fresh copy, never a shared instance. */
    void setObject(String key, Object value, Duration ttl);

    Object getObject(String key);
}
