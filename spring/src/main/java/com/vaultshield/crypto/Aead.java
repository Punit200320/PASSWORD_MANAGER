package com.vaultshield.crypto;

import com.vaultshield.crypto.AesGcm.Sealed;

/**
 * Cryptographic AEAD provider (absent/encrypt + integrity).
 * Abstracted so the encryption primitive can be swapped/tested independently
 * (e.g. a FIPS provider, or a mock for tests) without touching callers.
 */
public interface Aead {

    /** Encrypt {@code plaintext} with an AEAD mode, binding optional AAD. */
    Sealed seal(byte[] key, byte[] plaintext, byte[] aad) throws Exception;

    /** Decrypt/verify; throws on authentication failure or tampering. */
    byte[] open(byte[] key, Sealed sealed, byte[] aad) throws Exception;

    /** Required AES key length in bytes (always 32 for AES-256). */
    int keyBytes();
}
