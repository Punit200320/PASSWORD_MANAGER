package com.vaultshield.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * AES-256-GCM authenticated encryption (AEAD) using JCA.
 * - 256-bit key, 96-bit nonce, 128-bit authentication tag.
 * - Encrypts and authenticates in one pass (tampering detected on decrypt).
 *
 * Implements {@link Aead} so crypto can be dependency-injected. Because the
 * AEAD API lives on the interface, this class exposes the operations through
 * {@link #INSTANCE} (use {@code AesGcm.INSTANCE.seal(...)}).
 */
public final class AesGcm implements Aead {

    public static final int KEY_BYTES = 32;
    public static final int IV_BYTES = 12;
    public static final int TAG_BITS = 128;

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Shared stateless instance (the JCA Cipher is created per call). */
    public static final AesGcm INSTANCE = new AesGcm();

    private AesGcm() {}

    @Override
    public int keyBytes() {
        return KEY_BYTES;
    }

    @Override
    public Sealed seal(byte[] key, byte[] plaintext, byte[] aad) throws Exception {
        if (key.length != KEY_BYTES) throw new IllegalArgumentException("AES-256 requires a 32-byte key");
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null && aad.length > 0) cipher.updateAAD(aad);
        byte[] combined = cipher.doFinal(plaintext); // ct || tag
        return Sealed.of(combined, iv);
    }

    @Override
    public byte[] open(byte[] key, Sealed sealed, byte[] aad) throws Exception {
        if (key.length != KEY_BYTES) throw new IllegalArgumentException("AES-256 requires a 32-byte key");
        byte[] iv = Base64.getDecoder().decode(sealed.iv());
        byte[] combined = Base64.getDecoder().decode(sealed.ct());

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, iv));
        if (aad != null && aad.length > 0) cipher.updateAAD(aad);
        return cipher.doFinal(combined);
    }

    /** Base64(ct || tag) — GCM appends the tag to ciphertext in JCA. */
    public record Sealed(String ct, String iv) {
        public static Sealed of(byte[] combined, byte[] iv) {
            return new Sealed(Base64.getEncoder().encodeToString(combined),
                    Base64.getEncoder().encodeToString(iv));
        }
    }
}
