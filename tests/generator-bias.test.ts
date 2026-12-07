import { test } from "node:test";
import assert from "node:assert/strict";
import { generatePassword } from "../src/security/generator.js";

/**
 * The right statistical test for modulo bias is uniformity WITHIN a single
 * character group (the generator's "guarantee one per group" step intentionally
 * shifts the mix between groups, but within a group every char must be equally
 * likely — a biased randomInt would break exactly this).
 */
test("generated passwords are uniform within each character group (chi-square)", () => {
  const N = 20000, length = 24;
  const freq = new Map();
  for (let i = 0; i < N; i++) {
    for (const ch of generatePassword({ length, symbols: false, numbers: true })) {
      freq.set(ch, (freq.get(ch) || 0) + 1);
    }
  }
  const groups = {
    lowercase: /[a-z]/,
    uppercase: /[A-Z]/,
    digits: /[0-9]/,
  };
  for (const [name, re] of Object.entries(groups)) {
    const groupChars = [...freq.keys()].filter(c => re.test(c));
    const groupTotal = groupChars.reduce((s, c) => s + (freq.get(c) || 0), 0);
    const expected = groupTotal / groupChars.length;
    let chi2 = 0;
    for (const c of groupChars) {
      const obs = freq.get(c) || 0;
      chi2 += ((obs - expected) ** 2) / expected;
    }
    const dof = groupChars.length - 1;
    // 99.9th percentile for small dof groups is far below 50; threshold 50 is
    // generous for uniform, and a modulo-biased PRNG would blow well past it.
    assert.ok(chi2 < 50, `${name} chi2=${chi2.toFixed(2)} exceeds uniform bound`);
  }
});
