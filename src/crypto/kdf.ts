import { argon2id, scrypt } from "hash-wasm";

/**
 * Key-derivation function settings. Defaults follow modern guidance:
 * Argon2id with 64 MiB memory, 3 iterations, 4 lanes (OWASP/arg2 recommended).
 */
export interface KdfParams {
  algo: "argon2id" | "scrypt";
  /** memory cost in KiB (argon2id) or N (scrypt) */
  m: number;
  /** iterations (argon2id) or cost N (scrypt) */
  t: number;
  /** parallelism (lanes) */
  p: number;
  /** Base64 16-byte random salt */
  salt: string;
}

export const ARGON2ID_PARAMS: Omit<KdfParams, "salt"> = {
  algo: "argon2id",
  m: 65536, // 64 MiB
  t: 3,
  p: 4,
};

export const SCRYPT_PARAMS: Omit<KdfParams, "salt"> = {
  algo: "scrypt",
  m: 2 ** 17, // N = 131072
  t: 8, // r
  p: 1, // p
};

/**
 * Derive a 32-byte key from a master password.
 * Returns the raw key bytes (not hex/base64).
 */
export async function deriveKey(password: string, params: KdfParams): Promise<Uint8Array> {
  const saltBytes = Uint8Array.from(Buffer.from(params.salt, "base64"));
  if (params.algo === "argon2id") {
    const out = await argon2id({
      password,
      salt: saltBytes,
      iterations: params.t,
      memorySize: params.m,
      parallelism: params.p,
      hashLength: 32,
      outputType: "binary",
    });
    return out;
  }
  // scrypt fallback (FIPS-focused environments). Cost N must be a power of 2.
  const out = await scrypt({
    password,
    salt: saltBytes,
    costFactor: params.m,
    blockSize: params.t,
    parallelism: params.p,
    hashLength: 32,
    outputType: "binary",
  });
  return out;
}
