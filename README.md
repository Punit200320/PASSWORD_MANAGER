# VaultShield — Secure Password Manager

A dependency-light, security-first CLI password manager built in TypeScript.
It applies the architecture and cryptographic primitives used by production
password managers (1Password, Bitwarden), but with a modern, audited stack.

---

## 1. Threat Model

We defend the vault against the realistic attacker for a local credential
store:

| Threat | Mitigation |
| --- | --- |
| **Vault file stolen** (read from disk / backup / sync) | All secrets encrypted with AES-256-GCM under a key that exists **only** in memory while unlocked. |
| **Offline brute-force of master password** | Memory-hard Argon2id KDF (64 MiB, 3 iterations, 4 lanes) makes each guess expensive. |
| **Vault tampering** (flip bits, modify entries) | GCM auth tags per entry **plus** a vault-level HMAC-SHA256 integrity check. |
| **Key / nonce reuse** | Fresh random 96-bit nonce per encryption; DEK never re-derived from password. |
| **Master-password leakage at rest** | The master password is never stored; only a wrapped random DEK is on disk. |

---

## 2. Cryptographic Design

### 2.1 Key hierarchy (key-wrapping)

Inspired by the design of 1Password / Bitwarden:

```
 master password
     │  Argon2id (salt, 64 MiB, t=3, p=4)
     ▼
   KEK  (Key Encryption Key, 32 bytes)          ── only in memory, never stored
     │
     │  AES-256-GCM wrap
     ▼
  wrappedDEK ──────────────────────────────────── stored in vault file
     │
     │  AES-256-GCM (per-entry, unique nonce)
     ▼
  entry ciphertexts
```

- **KEK (Key Encryption Key)** — derived from the master password via Argon2id.
- **DEK (Data Encryption Key)** — a *random* 32-byte key generated once at vault
  creation. It is the actual encryption key for all entries.
- The DEK is **wrapped** (encrypted) under the KEK and stored as `wrappedDEK`.

**Why this matters:**
1. **Change-password is cheap.** Changing the master password only re-derives the
   KEK and re-wraps the *same* DEK — we never re-encrypt the entries.
2. **No password-derived key is reused** for bulk data, so a leak of the master
   password alone doesn't directly decrypt data without the wrapped DEK still
   needing the correct Argon2id output (defense in depth, and it keeps
   Apple/iCloud-style sync re-encryption minimal).
3. Wrong master password ⇒ GCM authentication fails on unwrap ⇒ rejected
   immediately, with no timing oracle (authenticated failure).

### 2.2 Symmetric encryption — AES-256-GCM

- **Primitive:** AES with a 256-bit key, Galois/Counter Mode (GCM).
- **Why GCM:** an **authenticated encryption (AEAD)** mode. It provides
  confidentiality *and* integrity/authenticity in one pass — tampering is
  detected on decrypt via a 128-bit authentication tag.
- **Nonces:** fresh 96-bit random nonce for every seal operation.
- **AAD (associated data):** each entry binds the entry id into the MAC, so an
  attacker cannot swap ciphertexts between entries.

### 2.3 Key derivation — Argon2id

- OWASP's **first recommendation** for password storage/KDF. Winner of the
  Password Hashing Competition.
- **Delegated to a WASM build of the reference Argon2** (`hash-wasm`), avoiding
  native-compilation fragility while keeping the reference algorithm.
- **Parameters (OWASP guidance):** 64 MiB memory, 3 iterations, 4 lanes.
- A **scrypt** fallback is implemented for FIPS-focused environments
  (N=2¹⁷, r=8, p=1), contemporaneous with Node's `crypto.scrypt` semantics.

---

## 3. Security Features

| Feature | Where |
| --- | --- |
| Master-password strength policy & entropy estimate | `src/security/policy.ts` |
| Auto-lock after inactivity (default 5 min) | `src/security/session.ts` |
| Timed clipboard copy-and-clear (anti shoulder-surfing) | `src/security/clipboard.ts` |
| CSPRNG password generator (guaranteed char classes) | `src/security/generator.ts` |
| Vault integrity HMAC (tamper detection) | `src/store/vault.ts` |
| Atomic writes (temp-file + rename, mode 0600) | `src/store/storage.ts` |
| Wrong-password rejection via authenticated unwrap | `src/store/vault.ts` |

---

## 4. Project Layout

```
src/
  crypto/
    aes.ts        AES-256-GCM seal/open (AEAD)
    kdf.ts        Argon2id + scrypt KDF
    keyring.ts    KEK/DEK wrap & unwrap
  model/
    types.ts      Vault / Entry / meta types
  store/
    vault.ts      Vault class: create, unlock, CRUD, integrity
    storage.ts    atomic read/write, serialize/parse
  security/
    policy.ts     password policy + entropy
    session.ts    inactivity auto-lock
    clipboard.ts  timed clipboard clear
    generator.ts  secure password generator
  cli/
    index.ts      CLI entry point
tests/
  vault.test.ts   unit tests (crypto, tamper, policy)
  e2e.test.ts     end-to-end CLI lifecycle
```

## 5. Usage

```bash
# create a vault (strong master password recommended)
node --import tsx src/cli/index.ts init "My Vault" "YourMasterPassword"

# generate a strong password
node --import tsx src/cli/index.ts generate 24

# add an entry
VAULTSHIELD_NEW_PASSWORD="secret123" \
  node --import tsx src/cli/index.ts add "Gmail" "user@gmail.com" "https://mail.google.com"

# list entries
node --import tsx src/cli/index.ts list

# reveal a stored password (a real app would pipe to a timed clipboard)
node --import tsx src/cli/index.ts get <entry-id>

# change master password
VAULTSHIELD_NEW_MASTER="NewMaster456" \
  node --import tsx src/cli/index.ts change-master
```

Environment variables: `VAULTSHIELD_FILE` (vault path, default
`~/.vaultshield/vault.json`), `VAULTSHIELD_MASTER`, `VAULTSHIELD_NEW_PASSWORD`,
`VAULTSHIELD_NEW_MASTER`, `VAULTSHIELD_AUTOLOCK_MS`.

## 6. Running Tests

```bash
npm test        # runs the full unit + e2e suite
```

---

## 7. What's intentionally left to a production build

This is a reference implementation of the *security core*. Production hardening
would add: secure in-memory key handling (zeroization), OS keychain-backed
unlock, a proper TTY prompt for the master password (never argv/env), encrypted
sync, and a GUI. The crypto and storage layers are designed to be reused
directly by such a front end.
