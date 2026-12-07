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
 * The AEAD primitive is injected ({@link Aead}) so this layer is testable and
 * provider-swappable. KEK material is wiped immediately after use.
 */
public final class Keyring {

    public static final byte[] KEK_AAD = "vaultshield/kek".getBytes(StandardCharsets.UTF_8);

    private final Aead aead;

    public Keyring(Aead aead) {
        this.aead = aead;
    }

    /** Default wiring preserved for legacy/tests. */
    public static final Keyring DEFAULT = new Keyring(AesGcm.INSTANCE);

    public Sealed wrapDek(byte[] kek, byte[] dek) throws Exception {
        try {
            return aead.seal(kek, dek, KEK_AAD);
        } finally {
            MemoryZeroizer.wipe(kek);
        }
    }

    /** Unwrap; throws (auth failure) if the master password is wrong. */
    public byte[] unwrapDek(byte[] kek, Sealed wrapped) throws Exception {
        return aead.open(kek, wrapped, KEK_AAD);
    }

    // ---- static convenience (delegate to DEFAULT) ----

    public static Sealed wrapDekStatic(byte[] kek, byte[] dek) throws Exception {
        return DEFAULT.wrapDek(kek, dek);
    }

    public static byte[] unwrapDekStatic(byte[] kek, Sealed wrapped) throws Exception {
        return DEFAULT.unwrapDek(kek, wrapped);
    }
}
