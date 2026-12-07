package com.vaultshield.crypto;

/**
 * Key-derivation-function provider. Abstracted so the KDF algorithm (Argon2id,
 * scrypt, etc.) can be selected per environment and swapped for tests.
 */
public interface Kdf {

    /** Derive a 32-byte key from {@code password} + {@code salt}. */
    byte[] derive(String password, String salt) throws Exception;

    /** Derive with explicit parameters (memory KiB, iterations, parallelism). */
    byte[] derive(String password, String salt, int mKiB, int t, int p) throws Exception;

    /** Generate a cryptographically random salt string for a new vault. */
    String newSalt();

    int memoryKiB();

    int iterations();

    int parallelism();
}
