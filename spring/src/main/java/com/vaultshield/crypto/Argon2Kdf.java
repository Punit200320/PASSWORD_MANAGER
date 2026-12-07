package com.vaultshield.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Argon2id key-derivation function via Bouncy Castle (reference implementation).
 * Argon2id is memory-hard and the OWASP first choice for password KDF.
 */
public final class Argon2Kdf {

    /** Default OWASP-style parameters. */
    public static final int MEMORY_KIB = 64 * 1024; // 64 MiB
    public static final int ITERATIONS = 3;
    public static final int PARALLELISM = 4;
    public static final int HASH_LENGTH = 32;
    public static final int SALT_BYTES = 16;

    private Argon2Kdf() {}

    /** Generate a fresh random salt (base64). */
    public static String newSalt() {
        byte[] salt = new byte[SALT_BYTES];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    /**
     * Derive a 32-byte key.
     * @param password master password
     * @param salt base64-encoded salt
     * @param memoryKiB memory cost in KiB
     * @param iterations CPU cost
     * @param parallelism lanes
     */
    public static byte[] derive(String password, String salt, int memoryKiB, int iterations, int parallelism) {
        byte[] saltBytes = Base64.getDecoder().decode(salt);

        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(saltBytes)
                .withIterations(iterations)
                .withMemoryAsKB(memoryKiB)
                .withParallelism(parallelism)
                .build();

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[HASH_LENGTH];
        generator.generateBytes(password.getBytes(StandardCharsets.UTF_8), out);
        return out;
    }

    /** Derive using default parameters. */
    public static byte[] derive(String password, String salt) {
        return derive(password, salt, MEMORY_KIB, ITERATIONS, PARALLELISM);
    }
}
