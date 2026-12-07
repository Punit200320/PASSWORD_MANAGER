import { aes256GcmOpen, aes256GcmSeal, type Sealed } from "./aes.js";

/**
 * Key hierarchy (mirrors 1Password / Bitwarden design):
 *
 *   Master password ──Argon2id──▶ KEK (Key Encryption Key, 32B)
 *   random             ──────────▶ DEK (Data Encryption Key, 32B)
 *   DEK ──AES-GCM(KEK)──▶ wrappedDEK (stored in vault)
 *   entries ──AES-GCM(DEK)──▶ sealed entry passwords (stored)
 *
 * The DEK is a random key; the KEK only ever wraps the DEK. This means:
 *  - Changing the master password = re-wrap DEK only (cheap), never re-encrypt data.
 *  - The KEK is never stored, only the wrapped DEK is.
 *  - Wrong master password ⇒ GCM auth failure on unwrap ⇒ detected immediately.
 */

export const KEK_INFO = "vaultshield/kek";
export const DEK_INFO = "vaultshield/dek";
export const HMAC_INFO = "vaultshield/integrity";

/** Wrap a DEK under a KEK using AES-256-GCM. */
export function wrapDek(kek: Uint8Array, dek: Uint8Array): Sealed {
  return aes256GcmSeal(kek, dek);
}

/** Unwrap a DEK; throws (auth failure) if the master password is wrong. */
export function unwrapDek(kek: Uint8Array, wrapped: Sealed): Uint8Array {
  return aes256GcmOpen(kek, wrapped);
}
