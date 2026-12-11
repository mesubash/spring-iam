package io.github.mesubash.iam.authn.service.impl;

import io.github.mesubash.iam.authn.service.NotificationPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Fallback;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Dev default: logs the token instead of sending anything. Marked @Fallback (not
 * @ConditionalOnMissingBean, which depends on bean registration order in user config) so any
 * NotificationPort bean a deployment adds wins without further configuration.
 */
@Configuration
@Slf4j
public class LogNotificationAdapter {

    // Concrete return type, not NotificationPort: the @Async proxy must be generated at build
    // time for native images, and AOT can only do that for a type it can see here.
    @Bean
    @Fallback
    public LogNotificationPort logNotificationPort() {
        return new LogNotificationPort();
    }

    public static class LogNotificationPort implements NotificationPort {
        @Override
        public void sendEmailVerification(String email, String token) {
            log.warn("DEV notification adapter — email verification for {}: token={}", email, token);
        }

        @Override
        public void sendPasswordReset(String email, String token) {
            log.warn("DEV notification adapter — password reset for {}: token={}", email, token);
        }

        @Override
        public void sendReactivation(String email, String token) {
            log.warn("DEV notification adapter — reactivation for {}: token={}", email, token);
        }

        @Override
        public void sendAccountLocked(String email) {
            log.warn("DEV notification adapter — account locked for {}", email);
        }
    }
}
