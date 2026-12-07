import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { VaultFile } from "../model/types.js";

/** Serialize a vault to bytes (pretty JSON). */
export function serializeVault(file: VaultFile): string {
  return JSON.stringify(file, null, 2);
}

/** Parse vault bytes. Throws on malformed/corrupt data. */
export function parseVault(data: string): VaultFile {
  try {
    const parsed = JSON.parse(data) as VaultFile;
    if (!parsed.meta || !parsed.kdf || !parsed.wrappedDek || !Array.isArray(parsed.entries)) {
      throw new Error("invalid vault structure");
    }
    return parsed;
  } catch (e) {
    throw new Error(`Vault file is corrupt or malformed: ${(e as Error).message}`);
  }
}

/**
 * Atomic write: write to a temp file then rename over the target.
 * Prevents torn/corrupt vaults if the process dies mid-write.
 */
export async function atomicWrite(path: string, content: string): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  await writeFile(tmp, content, { encoding: "utf8", mode: 0o600 });
  await rename(tmp, path);
}

export async function readVaultFile(path: string): Promise<VaultFile> {
  const raw = await readFile(path, "utf8");
  return parseVault(raw);
}
