package com.vaultshield.crypto;

import com.vaultshield.crypto.AesGcm.Sealed;

import java.nio.charset.StandardCharsets;

/**
 * Key hierarchy (mirrors 1Password / Bitwarden):
 *
 *   master password ──Argon2id──▶ KEK (Key Encryption Key)
 *   random             ──────────▶ DEK (Data Encryption Key)
 *   DEK ──AES-GCM(KEK)──▶ wrappedDEK (stored in vault)
 *   entries ──AES-GCM(DEK)──▶ sealed entry passwords (stored)
 *
 * Changing the master password only re-wraps the DEK — entries are untouched.
 */
public final class Keyring {

    private static final byte[] KEK_AAD = "vaultshield/kek".getBytes(StandardCharsets.UTF_8);

    private Keyring() {}

    public static Sealed wrapDek(byte[] kek, byte[] dek) throws Exception {
        return AesGcm.seal(kek, dek, KEK_AAD);
    }

    /** Unwrap; throws (auth failure) if the master password is wrong. */
    public static byte[] unwrapDek(byte[] kek, Sealed wrapped) throws Exception {
        return AesGcm.open(kek, wrapped, KEK_AAD);
    }
}
