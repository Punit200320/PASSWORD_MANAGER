package com.vaultshield.model;

/**
 * KDF parameters persisted with the vault so unlocking is reproducible.
 */
public record KdfParams(
        String algo,      // "argon2id"
        int m,            // memory KiB
        int t,            // iterations
        int p,            // parallelism
        String salt        // base64 16-byte salt
) {
    public static KdfParams argon2id(int memoryKiB, int iterations, int parallelism, String salt) {
        return new KdfParams("argon2id", memoryKiB, iterations, parallelism, salt);
    }
}
