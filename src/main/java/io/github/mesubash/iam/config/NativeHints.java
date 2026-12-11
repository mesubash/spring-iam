package io.github.mesubash.iam.config;

import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Reflection hints for the native image. Hibernate instantiates types named in
 * {@code @JdbcType} reflectively, which a native image strips unless registered.
 */
@Configuration
@ImportRuntimeHints(NativeHints.Registrar.class)
public class NativeHints {

    static class Registrar implements RuntimeHintsRegistrar {
        @Override
        public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
            hints.reflection().registerType(LTreeJdbcType.class,
                    MemberCategory.INVOKE_DECLARED_CONSTRUCTORS, MemberCategory.INVOKE_PUBLIC_CONSTRUCTORS);
            // Hibernate builds an array type for every basic Java type an entity uses
            // (Array.newInstance), which the JVM allows freely but a native image must know up front.
            for (Class<?> type : List.of(UUID.class, String.class, Instant.class, OffsetDateTime.class,
                    Boolean.class, Integer.class, Long.class)) {
                hints.reflection().registerType(type.arrayType());
            }
        }
    }
}
