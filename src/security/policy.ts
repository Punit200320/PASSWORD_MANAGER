/**
 * Security features: master-password policy + password strength estimation.
 */
export interface PolicyResult {
  ok: boolean;
  score: number; // 0-4 (guess: 0=very weak .. 4=strong)
  crackTimeSeconds: number; // rough entropy-based estimate
  reasons: string[];
}

/**
 * Estimate entropy in bits from character variety + length.
 * Conservative lower bound (doesn't account for dictionary/sequence patterns,
 * so it's only used for advisory guidance, not as a hard gate).
 */
export function estimateEntropyBits(password: string): number {
  const length = password.length;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 33;
  if (pool === 0) return 0;
  return length * Math.log2(pool);
}

const VERY_WEAK = 30;
const WEAK = 45;
const ACCEPTABLE = 60;

export function assessPassword(password: string): PolicyResult {
  const reasons: string[] = [];
  const entropy = estimateEntropyBits(password);

  if (password.length < 8) reasons.push(`At least 8 characters (got ${password.length})`);
  if (password.length < 12) reasons.push("12+ characters strongly recommended");
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password)) {
    reasons.push("Mix upper and lower case");
  }
  if (!/\d/.test(password)) reasons.push("Include at least one digit");
  if (password.length > 0 && /^([a-zA-Z]+)$/.test(password)) {
    reasons.push("Use a mix of character classes, not just letters");
  }

  let score = 0;
  let crackTimeSeconds = 0;
  if (entropy >= VERY_WEAK) { score = 1; crackTimeSeconds = 2 ** entropy / 1e9; }
  if (entropy >= WEAK) { score = 2; crackTimeSeconds = 2 ** entropy / 1e9; }
  if (entropy >= ACCEPTABLE) { score = 3; crackTimeSeconds = 2 ** entropy / 1e9; }
  if (entropy >= 75) { score = 4; crackTimeSeconds = 2 ** entropy / 1e9; }

  const ok = reasons.length === 0 || score >= 3;
  return { ok, score, crackTimeSeconds: Math.round(crackTimeSeconds), reasons };
}
