import type { Sealed } from "../crypto/aes.js";
import type { KdfParams } from "../crypto/kdf.js";

/** A stored credential. Sensitive fields live inside `sealed` (AES-256-GCM under DEK). */
export interface Entry {
  /** Stable id (uuid). Public metadata only. */
  id: string;
  createdAt: string;
  updatedAt: string;
  /** Cleartext pointer for fast listing/sorting; not secret. */
  label: string;
  /** AES-256-GCM sealed bundle: {title, username, url, notes, password}. */
  sealed: Sealed;
}

/** Plaintext form of an entry after decryption. */
export interface EntryPlaintext {
  title: string;
  username: string;
  url: string;
  notes: string;
  password: string;
}

export interface VaultMeta {
  version: number;
  name: string;
  createdAt: string;
  updatedAt: string;
}

/** On-disk vault container. */
export interface VaultFile {
  meta: VaultMeta;
  kdf: KdfParams;
  /** DEK wrapped under KEK (AES-256-GCM). */
  wrappedDek: Sealed;
  /** HMAC-SHA256 over canonical entries (integrity / tamper detection). */
  integrity: string;
  entries: Entry[];
}
