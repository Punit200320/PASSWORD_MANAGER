import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { aes256GcmOpen, aes256GcmSeal } from "../crypto/aes.js";
import { ARGON2ID_PARAMS, deriveKey, type KdfParams } from "../crypto/kdf.js";
import { unwrapDek, wrapDek } from "../crypto/keyring.js";
import type { Entry, EntryPlaintext, VaultFile } from "../model/types.js";

/**
 * Vault object: holds the unlocked DEK in memory (never persisted).
 * Operations on entries require a locked-in DEK.
 */
export class Vault {
  private constructor(
    public readonly file: VaultFile,
    private readonly dek: Uint8Array,
    public readonly sessionKey: string,
  ) {}

  /** Create a new vault. Generates a random DEK and wraps it under the KEK. */
  static async create(
    name: string,
    masterPassword: string,
    kdf: Omit<KdfParams, "salt"> = ARGON2ID_PARAMS,
  ): Promise<Vault> {
    const salt = randomBytes(16);
    const params: KdfParams = { ...kdf, salt: salt.toString("base64") };

    // KEK = Argon2id(masterPassword, salt)
    const kek = await deriveKey(masterPassword, params);
    // DEK = random 32 bytes (the actual data key)
    const dek = new Uint8Array(randomBytes(32));
    const wrappedDek = wrapDek(kek, dek);

    const now = new Date().toISOString();
    const file: VaultFile = {
      meta: { version: 1, name, createdAt: now, updatedAt: now },
      kdf: params,
      wrappedDek,
      integrity: "",
      entries: [],
    };
    const vault = new Vault(file, dek, randomUUID());
    vault.recomputeIntegrity();
    return vault;
  }

  /** Unlock an existing vault. Throws on wrong master password (GCM auth failure). */
  static async unlock(file: VaultFile, masterPassword: string): Promise<Vault> {
    const kek = await deriveKey(masterPassword, file.kdf);
    const dek = unwrapDek(kek, file.wrappedDek); // throws if wrong password
    if (!Vault.verifyIntegrity(file, dek)) {
      throw new Error("Vault integrity check failed: data was tampered with.");
    }
    return new Vault(file, dek, randomUUID());
  }

  /** Change master password: re-derive KEK and re-wrap the SAME DEK. */
  async changeMasterPassword(newMasterPassword: string): Promise<void> {
    const salt = randomBytes(16);
    const params: KdfParams = {
      ...ARGON2ID_PARAMS,
      salt: salt.toString("base64"),
    };
    const newKek = await deriveKey(newMasterPassword, params);
    this.file.wrappedDek = wrapDek(newKek, this.dek);
    this.file.kdf = params;
    this.file.meta.updatedAt = new Date().toISOString();
    this.recomputeIntegrity();
  }

  // ---- Entry CRUD -----------------------------------------------------------

  list(): Entry[] {
    return [...this.file.entries].sort((a, b) =>
      a.label.localeCompare(b.label),
    );
  }

  get(id: string): Entry | undefined {
    return this.file.entries.find((e) => e.id === id);
  }

  /** Decrypt a single entry into plaintext. */
  reveal(entry: Entry): EntryPlaintext {
    const raw = aes256GcmOpen(this.dek, entry.sealed, this.aad(entry.id));
    const json = new TextDecoder().decode(raw);
    return JSON.parse(json) as EntryPlaintext;
  }

  add(plain: EntryPlaintext, label?: string): Entry {
    const id = randomUUID();
    const now = new Date().toISOString();
    const sealed = aes256GcmSeal(this.dek, this.encode(plain), this.aad(id));
    const entry: Entry = {
      id,
      createdAt: now,
      updatedAt: now,
      label: label ?? this.defaultLabel(plain),
      sealed,
    };
    this.file.entries.push(entry);
    this.recomputeIntegrity();
    return entry;
  }

  update(id: string, plain: EntryPlaintext, label?: string): Entry {
    const entry = this.get(id);
    if (!entry) throw new Error("Entry not found");
    entry.sealed = aes256GcmSeal(this.dek, this.encode(plain), this.aad(id));
    entry.updatedAt = new Date().toISOString();
    if (label) entry.label = label;
    this.recomputeIntegrity();
    return entry;
  }

  remove(id: string): void {
    const before = this.file.entries.length;
    this.file.entries = this.file.entries.filter((e) => e.id !== id);
    if (this.file.entries.length === before) throw new Error("Entry not found");
    this.recomputeIntegrity();
  }

  // ---- Integrity / tamper detection ----------------------------------------

  /**
   * HMAC-SHA256 over a canonical serialization of all entries.
   * Key derived from the DEK (separate context) so an attacker who flips bits
   * in the file cannot forge a new MAC without the DEK.
   */
  private static canonical(entries: Entry[]): string {
    const sorted = [...entries].sort((a, b) => a.id.localeCompare(b.id));
    return JSON.stringify(
      sorted.map((e) => ({ id: e.id, label: e.label, sealed: e.sealed })),
    );
  }

  private static hmacKey(dek: Uint8Array): Uint8Array {
    // Derive a distinct integrity key from the DEK via a single SHA-256.
    return new Uint8Array(
      createHmac("sha256", dek).update("vaultshield/integrity").digest(),
    );
  }

  private static verifyIntegrity(file: VaultFile, dek: Uint8Array): boolean {
    const expected = createHmac("sha256", Vault.hmacKey(dek))
      .update(Vault.canonical(file.entries))
      .digest("base64");
    return expected === file.integrity;
  }

  private recomputeIntegrity(): void {
    this.file.integrity = createHmac("sha256", Vault.hmacKey(this.dek))
      .update(Vault.canonical(this.file.entries))
      .digest("base64");
    this.file.meta.updatedAt = new Date().toISOString();
  }

  // ---- Helpers ---------------------------------------------------------------

  private aad(id: string): Uint8Array {
    return new TextEncoder().encode(`vaultshield/entry/${id}`);
  }

  private encode(plain: EntryPlaintext): Uint8Array {
    return new TextEncoder().encode(JSON.stringify(plain));
  }

  private defaultLabel(plain: EntryPlaintext): string {
    return (plain.title || plain.username || plain.url || "Entry").slice(0, 120);
  }
}
