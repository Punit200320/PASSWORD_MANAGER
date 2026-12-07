import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export interface Sealed {
  /** Base64 ciphertext */
  ct: string;
  /** Base64 12-byte nonce */
  iv: string;
  /** Base64 16-byte GCM auth tag */
  tag: string;
}

/**
 * AES-256-GCM authenticated encryption (AEAD).
 * - 256-bit key, 96-bit nonce, 128-bit authentication tag.
 * - Encrypts and authenticates in one pass: tampering is detected on decrypt.
 * Each call MUST use a fresh random nonce (never reused under the same key).
 */
export function aes256GcmSeal(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Sealed {
  if (key.length !== 32) throw new Error("AES-256 requires a 32-byte key");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  if (aad && aad.length) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ct: ct.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
  };
}

/** AES-256-GCM open; throws on authentication failure (wrong key / tampered). */
export function aes256GcmOpen(
  key: Uint8Array,
  sealed: Sealed,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error("AES-256 requires a 32-byte key");
  const iv = Buffer.from(sealed.iv, "base64");
  const tag = Buffer.from(sealed.tag, "base64");
  const ct = Buffer.from(sealed.ct, "base64");
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  if (aad && aad.length) decipher.setAAD(aad);
  const out = Buffer.concat([decipher.update(ct), decipher.final()]);
  return new Uint8Array(out);
}
