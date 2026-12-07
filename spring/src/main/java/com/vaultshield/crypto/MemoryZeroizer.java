package com.vaultshield.crypto;

import java.security.SecureRandom;

/**
 * Best-effort in-memory key zeroization.
 *
 * Java's GC makes hard guarantees impossible, but we can still reduce the window
 * in which secret key material exists in heap: overwrite the backing arrays
 * immediately after use. Callers should prefer {@link #wipe(byte[])} in a
 * {@code finally} block right after a secret is no longer needed.
 */
public final class MemoryZeroizer {

    private static final byte[] FILL = new byte[128];

    static {
        // Static filler is itself wipeable; reuse a fixed pattern.
        new SecureRandom().nextBytes(FILL);
    }

    private MemoryZeroizer() {}

    /** Overwrite {@code buf} with cheap garbage. Null-safe. */
    public static void wipe(byte[] buf) {
        if (buf == null) return;
        int i = 0;
        while (i < buf.length) {
            int n = Math.min(FILL.length, buf.length - i);
            System.arraycopy(FILL, 0, buf, i, n);
            i += n;
        }
    }

    /** Overwrite a char[] (for passwords) then clear references. */
    public static void wipe(char[] buf) {
        if (buf == null) return;
        java.util.Arrays.fill(buf, (char) 0);
    }
}
