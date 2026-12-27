package io.siggi.pkiserver;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class FailureLimiterTest {
    private static final long MINUTE = TimeUnit.MINUTES.toNanos(1);

    @Test
    void slidingWindow() {
        AtomicLong now = new AtomicLong(1_000 * MINUTE);
        FailureLimiter limiter = new FailureLimiter(3, Duration.ofHours(1), now::get);
        assertEquals(0, limiter.blockedForSeconds("a"));
        assertFalse(limiter.recordFailure("a"));
        now.addAndGet(10 * MINUTE);
        assertFalse(limiter.recordFailure("a"));
        now.addAndGet(10 * MINUTE);
        assertEquals(0, limiter.blockedForSeconds("a"));
        assertTrue(limiter.recordFailure("a"), "the third failure blocks");
        // Blocked until the first failure is an hour old: 40 minutes from now.
        assertEquals(40 * 60, limiter.blockedForSeconds("a"));
        assertEquals(0, limiter.blockedForSeconds("b"), "per client");

        now.addAndGet(40 * MINUTE - 1);
        assertEquals(1, limiter.blockedForSeconds("a"));
        now.addAndGet(1);
        assertEquals(0, limiter.blockedForSeconds("a"), "the oldest failure left the window");
        assertTrue(limiter.recordFailure("a"), "back at the limit");
        assertEquals(10 * 60, limiter.blockedForSeconds("a"));

        now.addAndGet(2 * 60 * MINUTE);
        assertEquals(0, limiter.blockedForSeconds("a"));
        assertEquals(0, limiter.size(), "forgotten once its failures expired");
    }

    @Test
    void clientKeys() {
        assertEquals("203.0.113.7", FailureLimiter.clientKey("203.0.113.7"));
        assertEquals("2001:db8:1:2::/64", FailureLimiter.clientKey("2001:db8:1:2:3:4:5:6"));
        assertEquals("2001:db8:1:2::/64", FailureLimiter.clientKey("2001:0db8:0001:0002::1"));
        assertEquals("2001:db8:0:0::/64", FailureLimiter.clientKey("2001:db8::1"));
        assertEquals("0:0:0:0::/64", FailureLimiter.clientKey("::1"));
        assertEquals("203.0.113.7", FailureLimiter.clientKey("::ffff:203.0.113.7"), "IPv4-mapped is IPv4");
        assertEquals("not an address", FailureLimiter.clientKey("not an address"));
    }
}
