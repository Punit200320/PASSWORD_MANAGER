import { access } from "node:fs/promises";
import { writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { Vault } from "../store/vault.js";
import {
  atomicWrite,
  readVaultFile,
  serializeVault,
} from "../store/storage.js";
import { assessPassword } from "../security/policy.js";
import { generatePassword } from "../security/generator.js";
import { Session } from "../security/session.js";
import { TimedClipboard } from "../security/clipboard.js";
import type { EntryPlaintext } from "../model/types.js";

const DEFAULT_FILE = join(homedir(), ".vaultshield", "vault.json");
const AUTO_LOCK_MS = Number(process.env.VAULTSHIELD_AUTOLOCK_MS ?? 5 * 60 * 1000);

function readMasterPassword(arg?: string): string {
  if (arg) return arg;
  const env = process.env.VAULTSHIELD_MASTER;
  if (env) return env;
  // In an automated environment, fail with guidance rather than hang on a prompt.
  throw new Error(
    "No master password provided. Pass it as an argument or set VAULTSHIELD_MASTER.",
  );
}

function out(obj: unknown): void {
  process.stdout.write(typeof obj === "string" ? obj + "\n" : JSON.stringify(obj, null, 2) + "\n");
}

async function loadVault(path: string, master: string): Promise<Vault> {
  const file = await readVaultFile(path);
  return Vault.unlock(file, master);
}

async function saveVault(vault: Vault, path: string): Promise<void> {
  await atomicWrite(path, serializeVault(vault.file));
}

async function printEntry(vault: Vault, entryId: string, reveal: boolean): Promise<void> {
  const entry = vault.get(entryId);
  if (!entry) throw new Error(`Entry not found: ${entryId}`);
  if (!reveal) {
    out({ id: entry.id, label: entry.label, createdAt: entry.createdAt, updatedAt: entry.updatedAt });
    return;
  }
  const plain = vault.reveal(entry);
  out({ id: entry.id, label: entry.label, ...plain });
}

async function command(args: string[]): Promise<void> {
  const [cmd, ...rest] = args;
  const path = process.env.VAULTSHIELD_FILE ?? DEFAULT_FILE;

  switch (cmd) {
    case "init": {
      const name = rest[0] ?? "My Vault";
      const master = readMasterPassword(rest[1]);
      const check = assessPassword(master);
      if (!check.ok) {
        out({ warning: "Master password is weak", ...check });
      }
      const vault = await Vault.create(name, master);
      await atomicWrite(path, serializeVault(vault.file));
      out({ ok: true, vault: path, session: vault.sessionKey });
      return;
    }

    case "add": {
      const [title, username, url, notes] = rest;
      const password = readMasterPassword(process.env.VAULTSHIELD_NEW_PASSWORD) ?? "";
      if (!password) throw new Error("Provide the password via VAULTSHIELD_NEW_PASSWORD.");
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      const plain: EntryPlaintext = { title: title ?? "", username: username ?? "", url: url ?? "", notes: notes ?? "", password };
      const entry = vault.add(plain);
      await saveVault(vault, path);
      out({ ok: true, id: entry.id });
      return;
    }

    case "list": {
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      out(vault.list().map((e) => ({ id: e.id, label: e.label, updatedAt: e.updatedAt })));
      return;
    }

    case "get": {
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      await printEntry(vault, rest[0], true);
      return;
    }

    case "meta": {
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      out({ meta: vault.file.meta, kdf: vault.file.kdf, entries: vault.file.entries.length, session: vault.sessionKey });
      return;
    }

    case "remove": {
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      vault.remove(rest[0]);
      await saveVault(vault, path);
      out({ ok: true });
      return;
    }

    case "update": {
      const master = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const vault = await loadVault(path, master);
      const entry = vault.get(rest[0]);
      if (!entry) throw new Error(`Entry not found: ${rest[0]}`);
      const current = vault.reveal(entry);
      const plain: EntryPlaintext = {
        title: rest[1] ?? current.title,
        username: rest[2] ?? current.username,
        url: rest[3] ?? current.url,
        notes: rest[4] ?? current.notes,
        password: process.env.VAULTSHIELD_NEW_PASSWORD ?? current.password,
      };
      vault.update(entry.id, plain);
      await saveVault(vault, path);
      out({ ok: true });
      return;
    }

    case "change-master": {
      const oldMaster = readMasterPassword(process.env.VAULTSHIELD_MASTER);
      const newMaster = readMasterPassword(process.env.VAULTSHIELD_NEW_MASTER);
      const vault = await loadVault(path, oldMaster);
      await vault.changeMasterPassword(newMaster);
      await saveVault(vault, path);
      out({ ok: true });
      return;
    }

    case "generate": {
      const length = Number(rest[0] ?? 20);
      out({ password: generatePassword({ length }) });
      return;
    }

    case "assess": {
      const pwd = readMasterPassword(rest[0]);
      out({ entropyBits: pwd.length * 0, ...assessPassword(pwd) });
      return;
    }

    default:
      throw new Error(`Unknown command: ${cmd ?? ""}`);
  }
}

// Guard: ensure file exists before commands that need it (except init).
async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    out("vaultshield: init|add|list|get|remove|update|change-master|generate|assess");
    return;
  }
  const cmd = args[0];
  if (cmd !== "init" && cmd !== "generate" && cmd !== "assess") {
    const path = process.env.VAULTSHIELD_FILE ?? DEFAULT_FILE;
    try {
      await access(path);
    } catch {
      throw new Error(`No vault at ${path}. Run: vaultshield init`);
    }
  }
  await command(args);
}

main().catch((e) => {
  process.stderr.write(`Error: ${(e as Error).message}\n`);
  process.exit(1);
});
