package com.vaultshield.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Argon2id key-derivation function via Bouncy Castle (reference implementation).
 * Argon2id is memory-hard and the OWASP first choice for password KDF.
 *
 * Implements {@link Kdf} so the algorithm is injectable. Use
 * {@link #INSTANCE} (or inject the {@link Kdf} bean) to call it.
 */
public final class Argon2Kdf implements Kdf {

    /** Default OWASP-style parameters. */
    public static final int MEMORY_KIB = 64 * 1024; // 64 MiB
    public static final int ITERATIONS = 3;
    public static final int PARALLELISM = 4;
    public static final int HASH_LENGTH = 32;
    public static final int SALT_BYTES = 16;

    /** Shared stateless instance. */
    public static final Argon2Kdf INSTANCE = new Argon2Kdf();

    private Argon2Kdf() {}

    @Override
    public String newSalt() {
        byte[] salt = new byte[SALT_BYTES];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    @Override
    public int memoryKiB() {
        return MEMORY_KIB;
    }

    @Override
    public int iterations() {
        return ITERATIONS;
    }

    @Override
    public int parallelism() {
        return PARALLELISM;
    }

    @Override
    public byte[] derive(String password, String salt) throws Exception {
        return derive(password, salt, MEMORY_KIB, ITERATIONS, PARALLELISM);
    }

    @Override
    public byte[] derive(String password, String salt, int mKiB, int t, int p) throws Exception {
        byte[] saltBytes;
        try {
            saltBytes = Base64.getDecoder().decode(salt);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid base64 salt", e);
        }

        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(saltBytes)
                .withIterations(t)
                .withMemoryAsKB(mKiB)
                .withParallelism(p)
                .build();

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[HASH_LENGTH];
        generator.generateBytes(password.getBytes(StandardCharsets.UTF_8), out);
        return out;
    }
}
