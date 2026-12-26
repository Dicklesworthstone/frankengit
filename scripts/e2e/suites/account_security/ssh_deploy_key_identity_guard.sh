#!/usr/bin/env bash
# e2e: Real-binary `fg serve-ssh` ownership-authority startup guard and deploy-key
# owner lifecycle enforcement (`frankengit-hzfk`).
#
# Drives the real prebuilt `fg` binary, real stock `git`, and real OpenSSH
# (`ssh-keygen` + `ssh`) across:
#   1. Owned repository (separate identity authority) served WITHOUT --identity-*
#      and WITHOUT --unowned-repositories: single-repo canonical, single-repo
#      deploy-keys-file, and multi-repo --repositories-file ALL refuse to start.
#   2. Owned repository WITH --identity-* (BOTH --canonical-deploy-keys AND
#      --deploy-keys-file-only): real `git push` succeeds while owner is Active,
#      then immediately refuses after `fg account set-read-only` (without server
#      restart) while `git ls-remote` (`upload-pack`) keeps working.
#   3. Single-node locally owned repository: starts without --identity-* and
#      enforces owner ReadOnly on `git push`, while `--unowned-repositories`
#      refuses at startup (`already has a canonical owner`).
#   4. Standalone unowned repository (permitted twin): refuses without
#      --unowned-repositories, and succeeds end-to-end (`git clone` + `git push`)
#      when `--unowned-repositories` is explicitly supplied.
#
# Bead: frankengit-hzfk.
# Not a cargo-test wrapper.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init ssh-deploy-key-identity-guard
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-hzfk
fge_context evidence_class "e2e_binary_ssh_deploy_key_identity_guard"
fge_context openssh_version "$(ssh -V 2>&1 | head -1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-host loopback fg serve-ssh (single-repo and --repositories-file) with real stock git and OpenSSH. Proves Option 1 fail-closed startup refusal when identity configuration is omitted for an owned repository, owner ReadOnly push refusal on canonical and file deploy keys when configured, single-node local-ownership enforcement, and the standalone --unowned-repositories permitted twin."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd HZFK-E2E-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
fge_assert_cmd HZFK-E2E-002 'node, ssh-keygen, ssh, and git are available' bash -c \
  'command -v node >/dev/null && command -v ssh-keygen >/dev/null && command -v ssh >/dev/null && command -v git >/dev/null'

WORK="$(fge_tempdir ssh-deploy-key-identity-guard)"
SUMMARY="$WORK/summary.json"
DRIVER="$WORK/driver.mjs"

cat >"$DRIVER" <<'EOF'
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK;
const SUMMARY = process.env.SUMMARY;

const TENANT = "11111111111111111111111111111111";
const ID_REPO = "99999999999999999999999999999999";
const OWNED_REPO = "22222222222222222222222222222222";
const LOCAL_REPO = "22222222222222222222222222222223";
const STANDALONE_REPO = "22222222222222222222222222222224";
const ADMIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ALICE = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeout ?? 30000,
    env: opts.env ?? process.env,
    cwd: opts.cwd,
  });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `${bin} ${args.join(" ")} failed (exit=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`
    );
  }
  return res;
}

function runFg(args, opts = {}) {
  return runCmd(FG_BIN, args, opts);
}

function parseJsonLine(text, label) {
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      return JSON.parse(trimmed);
    }
  }
  throw new Error(`No JSON object found in ${label}: ${text}`);
}

function ed25519PubHex(pubPath) {
  const parts = fs.readFileSync(pubPath, "utf8").trim().split(/\s+/);
  assert.equal(parts[0], "ssh-ed25519");
  const blob = Buffer.from(parts[1], "base64");
  assert.equal(blob.length, 51);
  return blob.subarray(blob.length - 32).toString("hex");
}

function sshEnvFor(keyPath) {
  return {
    ...process.env,
    GIT_SSH_VARIANT: "ssh",
    GIT_SSH_COMMAND: `ssh -F /dev/null -i ${keyPath} -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR`,
  };
}

function waitForListening(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(
      () => reject(new Error(`Timed out waiting for ssh_listening:\nstdout=${stdout}\nstderr=${stderr}`)),
      timeoutMs
    );
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      for (const line of stdout.split(/\r?\n/)) {
        const t = line.trim();
        if (t.startsWith("{") && t.includes('"ssh_listening"')) {
          clearTimeout(timer);
          resolve(JSON.parse(t));
        }
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`serve-ssh exited early (code=${code}, sig=${sig}):\nstdout=${stdout}\nstderr=${stderr}`));
    });
  });
}

function waitForExit(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for serve-ssh exit")), timeoutMs);
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      resolve({ code, sig });
    });
  });
}

async function withSshServer(args, stopFile, fn) {
  const child = spawn(FG_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
  try {
    const ready = await waitForListening(child);
    const port = ready.address.split(":").pop();
    return await fn(port, ready);
  } finally {
    fs.writeFileSync(stopFile, "stop\n");
    await waitForExit(child);
  }
}

function seedBareRepo(dir, marker) {
  const work = `${dir}-work`;
  fs.mkdirSync(work, { recursive: true });
  runCmd("git", ["init", "-b", "main", work]);
  runCmd("git", ["-C", work, "config", "user.name", "HZFK E2E"]);
  runCmd("git", ["-C", work, "config", "user.email", "hzfk@example.invalid"]);
  fs.writeFileSync(path.join(work, "README.md"), `${marker}\n`);
  runCmd("git", ["-C", work, "add", "README.md"]);
  runCmd("git", ["-C", work, "commit", "-m", `seed ${marker}`]);
  runCmd("git", ["clone", "--bare", work, dir]);
}

function pushNewCommit(cloneDir, url, keyPath, filename, allowFail = false) {
  fs.writeFileSync(path.join(cloneDir, filename), `payload ${filename}\n`);
  runCmd("git", ["-C", cloneDir, "add", filename]);
  runCmd("git", ["-C", cloneDir, "commit", "-m", `commit ${filename}`]);
  return runCmd("git", ["-C", cloneDir, "push", url, "HEAD:refs/heads/main"], {
    env: sshEnvFor(keyPath),
    allowFail,
  });
}

async function main() {
  const results = {};

  const hostKey = path.join(WORK, "host.key");
  fs.writeFileSync(hostKey, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", { mode: 0o600 });

  const canonicalKey = path.join(WORK, "id_canonical");
  const fileKey = path.join(WORK, "id_file");
  const localKey = path.join(WORK, "id_local");
  const standaloneKey = path.join(WORK, "id_standalone");
  for (const k of [canonicalKey, fileKey, localKey, standaloneKey]) {
    runCmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", k, "-C", path.basename(k)]);
  }
  const canonicalPubHex = ed25519PubHex(`${canonicalKey}.pub`);
  const filePubHex = ed25519PubHex(`${fileKey}.pub`);
  const localPubHex = ed25519PubHex(`${localKey}.pub`);
  const standalonePubHex = ed25519PubHex(`${standaloneKey}.pub`);

  const seedBare = path.join(WORK, "seed.git");
  seedBareRepo(seedBare, "hzfk-initial");

  const idRoot = path.join(WORK, "identity");
  const ownedRoot = path.join(WORK, "owned");
  const localRoot = path.join(WORK, "local-owned");
  const standaloneRoot = path.join(WORK, "standalone");
  for (const d of [idRoot, ownedRoot, localRoot, standaloneRoot]) {
    fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  }

  // Initialize repositories & import initial commit.
  runFg(["init", idRoot, TENANT, ID_REPO, "sha1"]);
  runFg(["init", ownedRoot, TENANT, OWNED_REPO, "sha1"]);
  runFg(["import", ownedRoot, TENANT, OWNED_REPO, ADMIN, "seed-owned", seedBare]);
  const docOut = runFg(["doctor", ownedRoot, TENANT, OWNED_REPO]).stdout;
  const incMatch = docOut.match(/repository_incarnation=([0-9a-f]{32})/);
  assert.ok(incMatch, `could not extract repository_incarnation from fg doctor:\n${docOut}`);
  const ownedInc = incMatch[1];

  runFg(["init", localRoot, TENANT, LOCAL_REPO, "sha1"]);
  runFg(["import", localRoot, TENANT, LOCAL_REPO, ADMIN, "seed-local", seedBare]);
  runFg(["init", standaloneRoot, TENANT, STANDALONE_REPO, "sha1"]);
  runFg(["import", standaloneRoot, TENANT, STANDALONE_REPO, ADMIN, "seed-standalone", seedBare]);

  // Create Alice on separate identity authority & assign ownership of OWNED_REPO.
  const acc = parseJsonLine(
    runFg([
      "account", "create", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "hzfk-create-alice",
      "--number", "1",
      "--account-principal", ALICE,
      "--external-provider", "github",
      "--external-id", "7701",
      "--login", "alice-hzfk",
    ]).stdout,
    "account create"
  );
  assert.equal(acc.committed, true);
  const assign = parseJsonLine(
    runFg([
      "account", "repo", "assign", idRoot, TENANT, ID_REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "hzfk-assign-owned",
      "--account", "1",
      "--repo-id", OWNED_REPO,
    ]).stdout,
    "assign owned"
  );
  assert.equal(assign.committed, true);

  // Register canonical write deploy key on OWNED_REPO + file deploy key for OWNED_REPO.
  const dkOwned = parseJsonLine(
    runFg([
      "deploy-key", "create", ownedRoot, TENANT, OWNED_REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "hzfk-dk-owned",
      "--number", "1",
      "--for-principal", ALICE,
      "--public-key", canonicalPubHex,
      "--scopes", "read,write",
      "--label", "owned-canonical",
    ]).stdout,
    "dk owned"
  );
  assert.equal(dkOwned.committed, true);

  const ownedKeysFile = path.join(WORK, "owned-deploy-keys.txt");
  fs.writeFileSync(ownedKeysFile, `${filePubHex} ${ALICE} read,write\n`, { mode: 0o600 });

  const reposFile = path.join(WORK, "ssh-repos.txt");
  fs.writeFileSync(
    reposFile,
    `frankengit-ssh-repositories-v1\nacme/owned.git ${ownedRoot} ${TENANT} ${OWNED_REPO} ${ownedInc} ${ownedKeysFile} read-write -\n`,
    { mode: 0o600 }
  );

  // 1. Owned repo WITHOUT --identity-* and WITHOUT --unowned-repositories MUST REFUSE TO START
  //    in single-repo canonical, single-repo file-keys, and multi-repo --repositories-file modes!
  const refCanonical = runFg(
    [
      "serve-ssh", ownedRoot, TENANT, OWNED_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--canonical-deploy-keys", "--allow-receive",
    ],
    { allowFail: true }
  );
  assert.notEqual(refCanonical.status, 0);
  assert.ok(!refCanonical.stdout.includes("ssh_listening"));
  assert.ok(refCanonical.stderr.includes("SSH ownership configuration is required"), refCanonical.stderr);
  results.owned_single_canonical_refused = true;

  const refFile = runFg(
    [
      "serve-ssh", ownedRoot, TENANT, OWNED_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--deploy-keys-file", ownedKeysFile, "--allow-receive",
    ],
    { allowFail: true }
  );
  assert.notEqual(refFile.status, 0);
  assert.ok(!refFile.stdout.includes("ssh_listening"));
  assert.ok(refFile.stderr.includes("SSH ownership configuration is required"), refFile.stderr);
  results.owned_single_file_refused = true;

  const refMulti = runFg(
    [
      "serve-ssh", "127.0.0.1:0",
      "--repositories-file", reposFile,
      "--host-key-file", hostKey,
      "--allow-receive",
    ],
    { allowFail: true }
  );
  assert.notEqual(refMulti.status, 0);
  assert.ok(!refMulti.stdout.includes("ssh_listening"));
  assert.ok(refMulti.stderr.includes("SSH ownership configuration is required"), refMulti.stderr);
  results.owned_multi_refused = true;

  // 2. Owned repo WITH --identity-* and BOTH --canonical-deploy-keys AND --deploy-keys-file:
  //    pushes succeed while Active, then BOTH canonical and file deploy keys REFUSE push
  //    immediately after `fg account set-read-only` (without restarting serve-ssh),
  //    while `git ls-remote` (upload-pack) still succeeds!
  const stopOwned = path.join(WORK, "owned.stop");
  await withSshServer(
    [
      "serve-ssh", ownedRoot, TENANT, OWNED_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--canonical-deploy-keys",
      "--deploy-keys-file", ownedKeysFile,
      "--identity-storage-root", idRoot,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--allow-receive",
      "--continuous", "--stop-file", stopOwned,
    ],
    stopOwned,
    async (port) => {
      const url = `ssh://git@127.0.0.1:${port}/${OWNED_REPO}.git`;
      const cloneDir = path.join(WORK, "clone-owned");
      runCmd("git", ["clone", url, cloneDir], { env: sshEnvFor(canonicalKey) });
      runCmd("git", ["-C", cloneDir, "config", "user.name", "Alice"]);
      runCmd("git", ["-C", cloneDir, "config", "user.email", "alice@example.invalid"]);

      // Active pushes with canonical key AND file key both succeed.
      pushNewCommit(cloneDir, url, canonicalKey, "active-canonical.txt");
      pushNewCommit(cloneDir, url, fileKey, "active-file.txt");

      // Set Alice ReadOnly on separate identity node WITHOUT restarting serve-ssh!
      runFg([
        "account", "set-read-only", idRoot, TENANT, ID_REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "hzfk-set-ro",
        "--account", "1",
        "--reason", "hzfk-readonly-check",
      ]);

      // Very next push with canonical key AND file key BOTH REFUSE!
      const roCanonical = pushNewCommit(cloneDir, url, canonicalKey, "ro-canonical.txt", true);
      assert.notEqual(roCanonical.status, 0, "canonical deploy-key push must refuse while owner ReadOnly");
      const roFile = pushNewCommit(cloneDir, url, fileKey, "ro-file.txt", true);
      assert.notEqual(roFile.status, 0, "file deploy-key push must refuse while owner ReadOnly");

      // Upload-pack reads remain permitted for both keys while ReadOnly!
      runCmd("git", ["ls-remote", url], { env: sshEnvFor(canonicalKey) });
      runCmd("git", ["ls-remote", url], { env: sshEnvFor(fileKey) });
      results.owned_with_identity_enforces_ro_canonical_and_file = true;
    }
  );

  // Also test --deploy-keys-file ONLY (NO --canonical-deploy-keys) + --identity-*!
  const stopFileOnly = path.join(WORK, "owned-file-only.stop");
  await withSshServer(
    [
      "serve-ssh", ownedRoot, TENANT, OWNED_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--deploy-keys-file", ownedKeysFile,
      "--identity-storage-root", idRoot,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--allow-receive",
      "--continuous", "--stop-file", stopFileOnly,
    ],
    stopFileOnly,
    async (port) => {
      const url = `ssh://git@127.0.0.1:${port}/${OWNED_REPO}.git`;
      const cloneDir = path.join(WORK, "clone-file-only");
      runCmd("git", ["clone", url, cloneDir], { env: sshEnvFor(fileKey) });
      runCmd("git", ["-C", cloneDir, "config", "user.name", "Alice"]);
      runCmd("git", ["-C", cloneDir, "config", "user.email", "alice@example.invalid"]);
      // Alice is still ReadOnly -> file-only deploy key push MUST STILL REFUSE!
      const roFileOnly = pushNewCommit(cloneDir, url, fileKey, "ro-file-only.txt", true);
      assert.notEqual(roFileOnly.status, 0, "file-only deploy key with --identity-* must refuse while ReadOnly");
      results.owned_file_only_with_identity_enforces_ro = true;
    }
  );

  // 3. Single-node locally owned repo: starts with itself as identity source and enforces
  //    ReadOnly, AND refuses --unowned-repositories!
  runFg([
    "account", "create", localRoot, TENANT, LOCAL_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "hzfk-local-alice",
    "--number", "1",
    "--account-principal", ALICE,
    "--external-provider", "github",
    "--external-id", "7702",
    "--login", "alice-local",
  ]);
  runFg([
    "account", "repo", "assign", localRoot, TENANT, LOCAL_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "hzfk-assign-local",
    "--account", "1",
    "--repo-id", LOCAL_REPO,
  ]);
  runFg([
    "deploy-key", "create", localRoot, TENANT, LOCAL_REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "hzfk-dk-local",
    "--number", "1",
    "--for-principal", ALICE,
    "--public-key", localPubHex,
    "--scopes", "read,write",
    "--label", "local-canonical",
  ]);
  const refLocalUnowned = runFg(
    [
      "serve-ssh", localRoot, TENANT, LOCAL_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--canonical-deploy-keys", "--unowned-repositories", "--allow-receive",
    ],
    { allowFail: true }
  );
  assert.notEqual(refLocalUnowned.status, 0);
  for (const words of [
    "SSH ownership assertion refused",
    `repository ${LOCAL_REPO} already has a canonical owner in its own authority, account 1;`,
    `--identity-storage-root ${localRoot} --identity-tenant ${TENANT} --identity-repository ${LOCAL_REPO}`,
  ]) {
    assert.ok(refLocalUnowned.stderr.includes(words), `${words}: ${refLocalUnowned.stderr}`);
  }
  results.local_owned_refuses_unowned_flag = true;

  // A route of a catalog follows the same rule, and names itself. Its key file
  // stays the only source without --canonical-deploy-keys: the key that is only
  // registered in the repository gets no access.
  const localInc = runFg(["doctor", localRoot, TENANT, LOCAL_REPO]).stdout.match(/repository_incarnation=([0-9a-f]{32})/)[1];
  const localKeysFile = path.join(WORK, "local-deploy-keys.txt");
  fs.writeFileSync(localKeysFile, `${filePubHex} ${ALICE} read\n`, { mode: 0o600 });
  const localTable = path.join(WORK, "local-repos.txt");
  fs.writeFileSync(
    localTable,
    `frankengit-ssh-repositories-v1\nacme/local.git ${localRoot} ${TENANT} ${LOCAL_REPO} ${localInc} ${localKeysFile} read-write -\n`,
    { mode: 0o600 }
  );
  const catalog = ["serve-ssh", "127.0.0.1:0", "--repositories-file", localTable, "--host-key-file", hostKey];
  const refRoute = runFg([...catalog, "--unowned-repositories"], { allowFail: true });
  assert.notEqual(refRoute.status, 0);
  for (const words of ["route acme/local.git: ", "already has a canonical owner", "--identity-storage-root"]) {
    assert.ok(refRoute.stderr.includes(words), `${words}: ${refRoute.stderr}`);
  }
  const own = ["--identity-storage-root", localRoot, "--identity-tenant", TENANT, "--identity-repository", LOCAL_REPO];
  const reads = {};
  for (const [label, extra] of [["file_only", []], ["with_canonical", ["--canonical-deploy-keys"]]]) {
    const stopRoute = path.join(WORK, `route-${label}.stop`);
    await withSshServer([...catalog, ...own, ...extra, "--continuous", "--stop-file", stopRoute], stopRoute, async (port) => {
      const url = `ssh://git@127.0.0.1:${port}/acme/local.git`;
      reads[label] = [fileKey, localKey].map((key) => runCmd("git", ["ls-remote", url], { env: sshEnvFor(key), allowFail: true }).status === 0);
    });
  }
  console.log(JSON.stringify({ route_reads_listed_and_registered_key: reads }));
  assert.deepEqual(reads, { file_only: [true, false], with_canonical: [true, true] });
  results.local_owned_route_keeps_its_key_file = true;

  const stopLocal = path.join(WORK, "local.stop");
  await withSshServer(
    [
      "serve-ssh", localRoot, TENANT, LOCAL_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--identity-storage-root", localRoot,
      "--identity-tenant", TENANT,
      "--identity-repository", LOCAL_REPO,
      "--canonical-deploy-keys", "--allow-receive",
      "--continuous", "--stop-file", stopLocal,
    ],
    stopLocal,
    async (port) => {
      const url = `ssh://git@127.0.0.1:${port}/${LOCAL_REPO}.git`;
      const cloneDir = path.join(WORK, "clone-local");
      runCmd("git", ["clone", url, cloneDir], { env: sshEnvFor(localKey) });
      runCmd("git", ["-C", cloneDir, "config", "user.name", "Alice"]);
      runCmd("git", ["-C", cloneDir, "config", "user.email", "alice@example.invalid"]);
      pushNewCommit(cloneDir, url, localKey, "local-active.txt");
      runFg([
        "account", "set-read-only", localRoot, TENANT, LOCAL_REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "hzfk-local-ro",
        "--account", "1",
        "--reason", "local-ro",
      ]);
      const roLocal = pushNewCommit(cloneDir, url, localKey, "local-ro.txt", true);
      assert.notEqual(roLocal.status, 0, "local-owned deploy-key push must refuse while ReadOnly");
      runCmd("git", ["ls-remote", url], { env: sshEnvFor(localKey) });
      results.local_owned_works_and_enforces_ro = true;
    }
  );

  // 4. Standalone unowned repository (permitted twin):
  //    - WITHOUT --unowned-repositories -> refuses to start;
  //    - WITH --unowned-repositories -> clone + push succeed over stock OpenSSH!
  const standaloneKeysFile = path.join(WORK, "standalone-keys.txt");
  fs.writeFileSync(standaloneKeysFile, `${standalonePubHex} ${ALICE} read,write\n`, { mode: 0o600 });

  const refStandalone = runFg(
    [
      "serve-ssh", standaloneRoot, TENANT, STANDALONE_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--deploy-keys-file", standaloneKeysFile, "--allow-receive",
    ],
    { allowFail: true }
  );
  assert.notEqual(refStandalone.status, 0);
  assert.ok(refStandalone.stderr.includes("SSH ownership configuration is required"), refStandalone.stderr);
  results.standalone_without_flag_refused = true;

  const stopStandalone = path.join(WORK, "standalone.stop");
  await withSshServer(
    [
      "serve-ssh", standaloneRoot, TENANT, STANDALONE_REPO, "127.0.0.1:0",
      "--host-key-file", hostKey,
      "--deploy-keys-file", standaloneKeysFile,
      "--unowned-repositories", "--allow-receive",
      "--continuous", "--stop-file", stopStandalone,
    ],
    stopStandalone,
    async (port) => {
      const url = `ssh://git@127.0.0.1:${port}/${STANDALONE_REPO}.git`;
      const cloneDir = path.join(WORK, "clone-standalone");
      runCmd("git", ["clone", url, cloneDir], { env: sshEnvFor(standaloneKey) });
      runCmd("git", ["-C", cloneDir, "config", "user.name", "Standalone"]);
      runCmd("git", ["-C", cloneDir, "config", "user.email", "standalone@example.invalid"]);
      pushNewCommit(cloneDir, url, standaloneKey, "standalone-ok.txt");
      const verifyDir = path.join(WORK, "verify-standalone");
      runCmd("git", ["clone", url, verifyDir], { env: sshEnvFor(standaloneKey) });
      assert.ok(fs.existsSync(path.join(verifyDir, "standalone-ok.txt")));
      results.standalone_unowned_permitted_twin_ok = true;
    }
  );

  fs.writeFileSync(SUMMARY, JSON.stringify(results, null, 2) + "\n");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
EOF

fge_phase action
FG_BIN="$FG_BIN" WORK="$WORK" SUMMARY="$SUMMARY" \
  fge_run_timeout 180 driver node "$DRIVER" || true
fge_assert_exit HZFK-E2E-003 0 "$FGE_LAST_EXIT" 'real fg serve-ssh identity-guard driver exited 0'
[[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"
fge_artifact "$SUMMARY"

field() {
  python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], "missing"))' "$SUMMARY" "$1"
}

fge_phase assert
fge_assert_eq HZFK-E2E-004 True "$(field owned_single_canonical_refused)" \
  'owned repo without --identity-* refuses startup with --canonical-deploy-keys'
fge_assert_eq HZFK-E2E-005 True "$(field owned_single_file_refused)" \
  'owned repo without --identity-* refuses startup with --deploy-keys-file'
fge_assert_eq HZFK-E2E-006 True "$(field owned_multi_refused)" \
  'owned repo without --identity-* refuses startup with --repositories-file'
fge_assert_eq HZFK-E2E-007 True "$(field owned_with_identity_enforces_ro_canonical_and_file)" \
  'owned repo with --identity-* allows Active pushes and refuses ReadOnly pushes on both canonical and file deploy keys'
fge_assert_eq HZFK-E2E-008 True "$(field owned_file_only_with_identity_enforces_ro)" \
  'owned repo with --identity-* and --deploy-keys-file-only enforces owner ReadOnly lifecycle'
fge_assert_eq HZFK-E2E-009 True "$(field local_owned_refuses_unowned_flag)" \
  'single-node locally owned repo refuses contradictory --unowned-repositories flag'
fge_assert_eq HZFK-E2E-010 True "$(field local_owned_works_and_enforces_ro)" \
  'single-node locally owned repo starts with itself as identity source and enforces owner ReadOnly lifecycle'
fge_assert_eq HZFK-E2E-011 True "$(field standalone_without_flag_refused)" \
  'standalone unowned repo refuses startup without explicit --unowned-repositories'
fge_assert_eq HZFK-E2E-012 True "$(field standalone_unowned_permitted_twin_ok)" \
  'standalone unowned repo with --unowned-repositories serves stock git clone and push cleanly'
fge_assert_eq HZFK-E2E-013 True "$(field local_owned_route_keeps_its_key_file)" \
  'a route of a locally owned repo names its owner, and serves only the keys of its file unless --canonical-deploy-keys is given'

fge_phase teardown
