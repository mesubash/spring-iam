package io.github.mesubash.iam.shared.store;

import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.serializer.RedisSerializer;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/** Redis-backed store. Key names and value encodings match what earlier versions wrote. */
public class RedisKeyValueStore implements KeyValueStore {

    private final StringRedisTemplate strings;
    private final RedisTemplate<String, Object> objects;

    public RedisKeyValueStore(RedisConnectionFactory connectionFactory) {
        this.strings = new StringRedisTemplate(connectionFactory);
        this.objects = new RedisTemplate<>();
        objects.setConnectionFactory(connectionFactory);
        objects.setKeySerializer(RedisSerializer.string());
        objects.setValueSerializer(RedisSerializer.json());
        objects.afterPropertiesSet();
    }

    @Override
    public void set(String key, String value, Duration ttl) {
        strings.opsForValue().set(key, value, ttl);
    }

    @Override
    public String get(String key) {
        return strings.opsForValue().get(key);
    }

    @Override
    public String getAndDelete(String key) {
        return strings.opsForValue().getAndDelete(key);
    }

    @Override
    public void delete(String key) {
        strings.delete(key);
    }

    @Override
    public boolean hasKey(String key) {
        return Boolean.TRUE.equals(strings.hasKey(key));
    }

    @Override
    public long increment(String key) {
        Long value = strings.opsForValue().increment(key);
        return value == null ? 0 : value;
    }

    @Override
    public void expire(String key, Duration ttl) {
        strings.expire(key, ttl);
    }

    @Override
    public long ttlSeconds(String key) {
        Long ttl = strings.getExpire(key, TimeUnit.SECONDS);
        return ttl == null ? -2 : ttl;
    }

    @Override
    public void setObject(String key, Object value, Duration ttl) {
        objects.opsForValue().set(key, value, ttl);
    }

    @Override
    public Object getObject(String key) {
        return objects.opsForValue().get(key);
    }
}
