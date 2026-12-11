package io.github.mesubash.iam.config;

import io.github.mesubash.iam.shared.store.InMemoryKeyValueStore;
import io.github.mesubash.iam.shared.store.KeyValueStore;
import io.github.mesubash.iam.shared.store.RedisKeyValueStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.session.MapSessionRepository;
import org.springframework.session.SessionRepository;
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession;
import org.springframework.session.data.redis.RedisSessionRepository;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Chooses where short-lived state lives: {@code iam.store=redis} (default) or {@code memory}.
 * Decided with a plain runtime check, not {@code @ConditionalOnProperty}, because a native
 * image fixes conditions at build time and one image must serve both modes.
 */
@Slf4j
@Configuration
@EnableSpringHttpSession
public class StoreConfig {

    private final boolean memory;

    public StoreConfig(@Value("${iam.store:redis}") String store) {
        this.memory = switch (store.trim().toLowerCase()) {
            case "memory" -> true;
            case "redis" -> false;
            default -> throw new IllegalStateException("iam.store must be 'redis' or 'memory', was: " + store);
        };
        if (memory) {
            log.warn("iam.store=memory: sessions, revocations and rate limits live in this process. "
                    + "Run a single instance only; state is lost on restart.");
        }
    }

    @Bean
    public KeyValueStore keyValueStore(ObjectProvider<RedisConnectionFactory> redis) {
        return memory ? new InMemoryKeyValueStore() : new RedisKeyValueStore(redis.getObject());
    }

    /** Backs HTTP sessions (used only by the OAuth2 login redirect). Replaces Boot's Redis-only setup. */
    @Bean
    public SessionRepository<?> sessionRepository(
            ObjectProvider<RedisConnectionFactory> redis,
            @Value("${spring.session.timeout:${server.servlet.session.timeout:30m}}") Duration timeout,
            @Value("${spring.session.redis.namespace:spring:session}") String namespace) {
        if (memory) {
            MapSessionRepository repo = new MapSessionRepository(new ConcurrentHashMap<>());
            repo.setDefaultMaxInactiveInterval(timeout);
            return repo;
        }
        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(redis.getObject());
        template.setKeySerializer(RedisSerializer.string());
        template.setHashKeySerializer(RedisSerializer.string());
        template.afterPropertiesSet();
        RedisSessionRepository repo = new RedisSessionRepository(template);
        repo.setDefaultMaxInactiveInterval(timeout);
        repo.setRedisKeyNamespace(namespace);
        return repo;
    }
}
