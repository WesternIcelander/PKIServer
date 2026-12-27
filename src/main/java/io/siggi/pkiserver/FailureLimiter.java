package io.siggi.pkiserver;

import io.siggi.http.util.Util;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Counts failed uploads per client, against denial of service: a client with
 * {@link #MAX_FAILURES} failures in the last {@link #WINDOW} (a sliding window) is blocked until
 * the oldest of them is older than that. A client is an IPv4 address or an IPv6 /64, since a
 * single IPv6 host usually has a whole /64 to pick addresses from.
 * <p>
 * State is in memory only, so a restart clears it.
 */
final class FailureLimiter {
    static final int MAX_FAILURES = 60;
    static final Duration WINDOW = Duration.ofHours(1);
    /** Drop clients without recent failures once the map gets this big. */
    private static final int PRUNE_THRESHOLD = 10_000;

    private final int maxFailures;
    private final long windowNanos;
    private final LongSupplier nanoTime;
    /** Failure times by client, oldest first, at most {@link #maxFailures} each. */
    private final Map<String, ArrayDeque<Long>> failures = new HashMap<>();

    FailureLimiter() {
        this(MAX_FAILURES, WINDOW, System::nanoTime);
    }

    FailureLimiter(int maxFailures, Duration window, LongSupplier nanoTime) {
        if (maxFailures <= 0) throw new IllegalArgumentException("maxFailures must be positive");
        this.maxFailures = maxFailures;
        this.windowNanos = window.toNanos();
        this.nanoTime = nanoTime;
    }

    /**
     * The client that {@code ip} counts as: the address itself for IPv4 (including IPv4-mapped
     * IPv6), its /64 for IPv6, or the string unchanged if it isn't an IP literal.
     */
    static String clientKey(String ip) {
        InetAddress address = Util.parseIPLiteral(ip);
        if (address == null) return ip;
        if (!(address instanceof Inet6Address)) return address.getHostAddress();
        byte[] bytes = address.getAddress();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(Integer.toHexString(((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff)));
        }
        return sb.append("::/64").toString();
    }

    /** Seconds until {@code client} may try again, or 0 if it isn't blocked. */
    synchronized long blockedForSeconds(String client) {
        long now = nanoTime.getAsLong();
        ArrayDeque<Long> times = failures.get(client);
        if (times == null) return 0;
        expire(times, now);
        if (times.isEmpty()) {
            failures.remove(client);
            return 0;
        }
        if (times.size() < maxFailures) return 0;
        long until = times.peekFirst() + windowNanos - now;
        return Math.max(1, (until + 999_999_999L) / 1_000_000_000L);
    }

    /**
     * Records a failed upload by {@code client}.
     *
     * @return true if this failure made the client blocked
     */
    synchronized boolean recordFailure(String client) {
        long now = nanoTime.getAsLong();
        ArrayDeque<Long> times = failures.get(client);
        if (times == null) {
            if (failures.size() >= PRUNE_THRESHOLD) prune(now);
            times = new ArrayDeque<>();
            failures.put(client, times);
        } else {
            expire(times, now);
        }
        // Blocked clients aren't processed, so they rarely fail again; never keep more than needed.
        if (times.size() >= maxFailures) times.pollFirst();
        times.addLast(now);
        return times.size() == maxFailures;
    }

    synchronized int size() {
        return failures.size();
    }

    private void expire(ArrayDeque<Long> times, long now) {
        while (!times.isEmpty() && now - times.peekFirst() >= windowNanos) times.pollFirst();
    }

    private void prune(long now) {
        for (Iterator<ArrayDeque<Long>> it = failures.values().iterator(); it.hasNext(); ) {
            ArrayDeque<Long> times = it.next();
            expire(times, now);
            if (times.isEmpty()) it.remove();
        }
    }
}
