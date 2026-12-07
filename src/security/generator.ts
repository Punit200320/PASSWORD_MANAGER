import { randomBytes } from "node:crypto";

/**
 * Cryptographically-secure password generator (CSPRNG via node:crypto).
 */
const LOWERCASE = "abcdefghijkmnopqrstuvwxyz"; // no l
const UPPERCASE = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I/O
const DIGITS = "23456789"; // no 0/1
const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?";

const GROUPS = [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS];

export interface GenerateOptions {
  length?: number;
  symbols?: boolean;
  numbers?: boolean;
}

/** Generate a random password using a CSPRNG. */
export function generatePassword(opts: GenerateOptions = {}): string {
  const length = opts.length ?? 20;
  const useSymbols = opts.symbols !== false;
  const useNumbers = opts.numbers !== false;

  const groups = [LOWERCASE, UPPERCASE];
  if (useNumbers) groups.push(DIGITS);
  if (useSymbols) groups.push(SYMBOLS);

  // Guarantee at least one char from each selected group.
  const chars: string[] = [];
  for (const g of groups) {
    chars.push(g[randomInt(g.length)]);
  }
  const pool = groups.join("");
  while (chars.length < length) {
    chars.push(pool[randomInt(pool.length)]);
  }
  // Fisher-Yates shuffle to avoid predictable leading group.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/**
 * Uniform random integer in [0, max) via rejection sampling.
 * Uses a 32-bit CSPRNG value and rejects values in the partial
 * remainder range, removing modulo bias entirely.
 */
function randomInt(max: number): number {
  // Largest multiple of `max` that fits in 2^32.
  const limit = Math.floor(0x100000000 / max) * max;
  for (;;) {
    const v = randomBytes(4).readUInt32LE(0);
    if (v < limit) return v % max;
  }
}
