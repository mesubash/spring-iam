package io.github.mesubash.iam.config;

import io.github.mesubash.iam.shared.store.InMemoryKeyValueStore;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

/** /refresh is limited per session at its own cap; other auth endpoints per IP. */
class RateLimitFilterTest {

    private final InMemoryKeyValueStore store = new InMemoryKeyValueStore();
    private final RateLimitFilter filter;

    RateLimitFilterTest() {
        filter = new RateLimitFilter(store);
        ReflectionTestUtils.setField(filter, "maxRequests", 2);
        ReflectionTestUtils.setField(filter, "refreshMaxRequests", 3);
        ReflectionTestUtils.setField(filter, "refreshCookieName", "__Host-Refresh");
        ReflectionTestUtils.setField(filter, "windowSeconds", 60);
        ReflectionTestUtils.setField(filter, "failMode", "closed");
    }

    private int call(String path, String cookie) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setRemoteAddr("203.0.113.9");
        if (cookie != null) request.setCookies(new Cookie("__Host-Refresh", cookie));
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }

    @Test
    void refreshIsCappedPerSessionNotPerIp() throws Exception {
        for (int i = 0; i < 3; i++) assertThat(call("/api/auth/refresh", "session-a")).isEqualTo(200);
        assertThat(call("/api/auth/refresh", "session-a")).isEqualTo(429);

        // Same IP, another session: its own budget.
        assertThat(call("/api/auth/refresh", "session-b")).isEqualTo(200);
        // The raw refresh token never becomes part of a key: it is hashed.
        assertThat(store.hasKey("rate_limit:/api/auth/refresh:sess:session-a")).isFalse();
        assertThat(store.hasKey("rate_limit:/api/auth/refresh:session-a")).isFalse();
    }

    @Test
    void cookielessRefreshAndOtherEndpointsAreCappedPerIp() throws Exception {
        for (int i = 0; i < 3; i++) assertThat(call("/api/auth/refresh", null)).isEqualTo(200);
        assertThat(call("/api/auth/refresh", null)).isEqualTo(429);

        for (int i = 0; i < 2; i++) assertThat(call("/api/auth/login", "session-a")).isEqualTo(200);
        assertThat(call("/api/auth/login", "session-c")).isEqualTo(429);
    }
}
