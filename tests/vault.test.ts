import { test } from "node:test";
import assert from "node:assert/strict";
import { aes256GcmOpen, aes256GcmSeal } from "../src/crypto/aes.js";
import { deriveKey, ARGON2ID_PARAMS } from "../src/crypto/kdf.js";
import { Vault } from "../src/store/vault.js";
import { assessPassword } from "../src/security/policy.js";
import { generatePassword } from "../src/security/generator.js";
import { serializeVault, parseVault } from "../src/store/storage.js";
import { randomBytes } from "node:crypto";

const MASTER = "Correct Horse Battery Staple! 2024";

function randomKey(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

test("AES-256-GCM round-trip", () => {
  const key = randomKey();
  const sealed = aes256GcmSeal(key, new TextEncoder().encode("super secret"));
  const open = aes256GcmOpen(key, sealed);
  assert.equal(new TextDecoder().decode(open), "super secret");
});

test("AES-256-GCM rejects tampered ciphertext", () => {
  const key = randomKey();
  const sealed = aes256GcmSeal(key, new TextEncoder().encode("message"));
  const tampered = { ...sealed, ct: Buffer.from(sealed.ct, "base64").map((b) => b ^ 0xff).toString("base64") };
  assert.throws(() => aes256GcmOpen(key, tampered));
});

test("AES-256-GCM rejects wrong key", () => {
  const sealed = aes256GcmSeal(randomKey(), new TextEncoder().encode("msg"));
  assert.throws(() => aes256GcmOpen(randomKey(), sealed));
});

test("KDF derives a stable 32-byte key", async () => {
  const salt = Buffer.from("aGVsbG8gd29ybGQgMTIzNDU2".replace("aGVsbG8=", "aGVsbG8="), "base64").toString("base64");
  const params = { ...ARGON2ID_PARAMS, salt };
  const k1 = await deriveKey(MASTER, params);
  const k2 = await deriveKey(MASTER, params);
  assert.equal(k1.length, 32);
  assert.deepEqual(k1, k2);
});

test("Different salts produce different keys", async () => {
  const p1 = { ...ARGON2ID_PARAMS, salt: Buffer.alloc(16, 1).toString("base64") };
  const p2 = { ...ARGON2ID_PARAMS, salt: Buffer.alloc(16, 2).toString("base64") };
  const k1 = await deriveKey(MASTER, p1);
  const k2 = await deriveKey(MASTER, p2);
  assert.notDeepEqual(k1, k2);
});

test("Vault create/unlock round-trip with wrong password rejection", async () => {
  const vault = await Vault.create("Test", MASTER);
  // unlock with correct password
  const unlocked = await Vault.unlock(vault.file, MASTER);
  assert.ok(unlocked);
  // wrong password => GCM auth failure
  await assert.rejects(() => Vault.unlock(vault.file, "wrong password!!!"));
});

test("Vault detects tampering of an entry", async () => {
  const vault = await Vault.create("Test", MASTER);
  vault.add({ title: "Gmail", username: "u", url: "https://gmail.com", notes: "", password: "pw1" });
  const forged = structuredClone(vault.file);
  // flip a bit in the first entry's ciphertext
  const entry = forged.entries[0];
  const ct = Buffer.from(entry.sealed.ct, "base64");
  ct[0] ^= 0x01;
  entry.sealed.ct = ct.toString("base64");
  // forged integrity is now invalid
  await assert.rejects(() => Vault.unlock(forged, MASTER), /integrity/);
});

test("Master password change preserves DEK (data unchanged)", async () => {
  const vault = await Vault.create("Test", MASTER);
  const e = vault.add({ title: "A", username: "u", url: "", notes: "", password: "secret123" });
  const before = vault.reveal(e).password;
  await vault.changeMasterPassword("New Master Password! 999");
  const unlocked = await Vault.unlock(vault.file, "New Master Password! 999");
  const after = unlocked.reveal(unlocked.get(e.id)!).password;
  assert.equal(after, before);
});

test("Serialize/parse round-trip", async () => {
  const vault = await Vault.create("Test", MASTER);
  vault.add({ title: "X", username: "u", url: "", notes: "", password: "p" });
  const parsed = parseVault(serializeVault(vault.file));
  const unlocked = await Vault.unlock(parsed, MASTER);
  assert.equal(unlocked.list().length, 1);
});

test("Policy flags weak passwords", () => {
  assert.equal(assessPassword("1234").ok, false);
  assert.equal(assessPassword("This is a strong Passphrase! 2024").ok, true);
});

test("Generator produces secure passwords", () => {
  const pw = generatePassword({ length: 24 });
  assert.equal(pw.length, 24);
  assert.match(pw, /\d/);
  assert.match(pw, /[^A-Za-z0-9]/);
});
