package com.vaultshield.security;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Simple in-memory sliding-window rate limiter used to throttle brute-force
 * attempts on the unlock (and create) endpoints. Keyed by client address.
 * Not a @Component — it is wired as a @Bean with configured limits.
 */
public class UnlockRateLimiter {

    /** Defaults: 5 attempts per IP per 60s window. */
    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final long DEFAULT_WINDOW_MS = 60_000L;

    private final int maxAttempts;
    private final long windowMs;
    private final ConcurrentMap<String, long[]> attempts = new ConcurrentHashMap<>();

    public UnlockRateLimiter() {
        this(DEFAULT_MAX_ATTEMPTS, DEFAULT_WINDOW_MS);
    }

    public UnlockRateLimiter(int maxAttempts, long windowMs) {
        this.maxAttempts = maxAttempts;
        this.windowMs = windowMs;
    }

    /**
     * Record an attempt. Returns true if allowed, false if rate-limited.
     */
    public boolean allow(String key) {
        long now = System.currentTimeMillis();
        synchronized (this) {
            long[] window = attempts.get(key);
            if (window == null || now - window[0] >= windowMs) {
                // new or expired window
                attempts.put(key, new long[]{ now, 1 });
                return true;
            }
            if (window[1] >= maxAttempts) return false;
            window[1]++;
            return true;
        }
    }

    public void reset(String key) {
        attempts.remove(key);
    }

    public int currentCount(String key) {
        long[] w = attempts.get(key);
        return w == null ? 0 : (int) w[1];
    }
}
