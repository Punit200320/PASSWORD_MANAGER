import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

const exec = promisify(execFile);
const ROOT = join(import.meta.dirname, "..");
const VAULT = join(tmpdir(), `vault-e2e-${Date.now()}.json`);

async function cli(args, extraEnv = {}) {
  const env = {
    ...process.env,
    VAULTSHIELD_FILE: VAULT,
    VAULTSHIELD_MASTER: "MasterPass123!",
    ...extraEnv,
  };
  const { stdout, stderr } = await exec(
    process.execPath,
    ["--import", "tsx", "src/cli/index.ts", ...args],
    { cwd: ROOT, env },
  );
  return { stdout: stdout.trim(), stderr: stderr.trim() };
}

test("E2E: full vault lifecycle", async () => {
  await rm(VAULT, { force: true }).catch(() => {});

  // init
  let r = await cli(["init", "E2E", "MasterPass123!"]);
  assert.match(r.stdout, /"ok": true/);

  // add entry
  r = await cli(["add", "Gmail", "alice@gmail.com", "https://mail.google.com", "primary"], {
    VAULTSHIELD_NEW_PASSWORD: "S3cure!pw",
  });
  const id = JSON.parse(r.stdout).id;
  assert.ok(id);

  // list
  r = await cli(["list"]);
  assert.match(r.stdout, /Gmail/);

  // get reveals plaintext password
  r = await cli(["get", id]);
  const got = JSON.parse(r.stdout);
  assert.equal(got.password, "S3cure!pw");
  assert.equal(got.username, "alice@gmail.com");

  // remove
  r = await cli(["remove", id]);
  assert.match(r.stdout, /"ok": true/);

  // wrong master password is rejected on unlock
  await assert.rejects(() => cli(["list"], { VAULTSHIELD_MASTER: "wrongpassword" }));

  // change master password, then unlock with the new one
  r = await cli(["change-master"], { VAULTSHIELD_NEW_MASTER: "NewMaster!456" });
  assert.match(r.stdout, /"ok": true/);
  r = await cli(["list"], { VAULTSHIELD_MASTER: "NewMaster!456" });
  assert.match(r.stdout, /\[\]/);

  await rm(VAULT, { force: true }).catch(() => {});
});
