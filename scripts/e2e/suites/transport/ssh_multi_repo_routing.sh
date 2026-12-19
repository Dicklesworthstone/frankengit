#!/usr/bin/env bash
# e2e: Real-binary multi-repository SSHv2 routing (`frankengit-ssh-repositories-v2`)
# with canonical account/organisation Ed25519 key auth, live revocation without
# restart, and strict cross-tenant isolation (`frankengit-root-doctrine-x2mv.1.3` / NB-08).
#
# Drives ONLY the real prebuilt `fg` binary, real `ssh-keygen`, real OpenSSH
# `ssh`, and real stock `git` (`clone`/`ls-remote`/`push`) — zero static
# deploy-key files (`-` in column 6), zero cargo-test wrappers, zero mocks.
#
# Topology on ONE `fg serve-ssh --repositories-file` listener:
#   - Tenant A (`id-a` canonical identity authority):
#       * `acme/core.git` (SHA-1, REPO_SHARED, owned by org account `acme`)
#       * `acme/docs.git` (SHA-256, REPO_DOCS, owned by org account `acme`)
#     Canonical Organisation `acme` members:
#       * Alice (Owner: read+write), Bob (Maintainer: read+write), Carol (Member: read-only)
#     Outsider: Dave (not in org, private repo -> uniform refusal matching absent route)
#   - Tenant B (`id-b` canonical identity authority):
#       * `beta/core.git` (SHA-1, SAME REPO_SHARED ID as Tenant A, owned by human Eve)
#
# Bead: frankengit-root-doctrine-x2mv.1.3 (NB-08).
# Not a cargo-test wrapper.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init ssh-multi-repo-routing
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.1.3
fge_context evidence_class "e2e_binary_ssh_multi_repo_routing_nb08"
fge_context openssh_version "$(ssh -V 2>&1 | head -1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-host loopback fg serve-ssh --repositories-file (frankengit-ssh-repositories-v2 with pure canonical '-' keys) using real stock git and OpenSSH across 2 tenants, 3 repositories (SHA-1 + SHA-256, shared RepositoryId across tenants), canonical org Owner/Maintainer/Member roles, outsider zero-disclosure refusal, live key/member/ReadOnly revocation without restart, and startup guards. Dynamic rename/discovery routing is intentionally deferred per frankengit-b5ph Option C."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd NB08-E2E-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
fge_assert_cmd NB08-E2E-002 'node, ssh-keygen, ssh, and git are available' bash -c \
  'command -v node >/dev/null && command -v ssh-keygen >/dev/null && command -v ssh >/dev/null && command -v git >/dev/null'

WORK="$(fge_tempdir ssh-multi-repo-routing)"
SUMMARY="$WORK/summary.json"
DRIVER="$WORK/driver.mjs"

cat >"$DRIVER" <<'EOF'
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK;
const SUMMARY = process.env.SUMMARY;

const TENANT_A = "11111111111111111111111111111111";
const TENANT_B = "22222222222222222222222222222222";
const ID_REPO_A = "90000000000000000000000000000001";
const ID_REPO_B = "90000000000000000000000000000002";
const REPO_SHARED = "55555555555555555555555555555555";
const REPO_DOCS = "66666666666666666666666666666666";
const WRONG_INC = "deadbeefdeadbeefdeadbeefdeadbeef";

const ADMIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ORG_ACME = "a1000000000000000000000000000001";
const ALICE = "a1000000000000000000000000000002";
const BOB = "a1000000000000000000000000000003";
const CAROL = "a1000000000000000000000000000004";
const DAVE = "a1000000000000000000000000000005";
const EVE = "b2000000000000000000000000000001";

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

function waitForDrainExit(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let stdout = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    const timer = setTimeout(() => reject(new Error("Timed out waiting for serve-ssh exit")), timeoutMs);
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      resolve({ code, sig, stdout });
    });
  });
}

function seedWorkRepo(dir, format, marker) {
  fs.mkdirSync(dir, { recursive: true });
  const initArgs = format === "sha256"
    ? ["init", "--object-format=sha256", "-b", "main", dir]
    : ["init", "-b", "main", dir];
  runCmd("git", initArgs);
  runCmd("git", ["-C", dir, "config", "user.name", "NB08 Seed"]);
  runCmd("git", ["-C", dir, "config", "user.email", "nb08@example.invalid"]);
  fs.writeFileSync(path.join(dir, "README.md"), `${marker}\n`);
  runCmd("git", ["-C", dir, "add", "README.md"]);
  runCmd("git", ["-C", dir, "commit", "-m", `seed ${marker}`]);
}

function commitAndPush(cloneDir, url, keyPath, filename, body, allowFail = false) {
  runCmd("git", ["-C", cloneDir, "config", "user.name", "NB08 User"]);
  runCmd("git", ["-C", cloneDir, "config", "user.email", "nb08-user@example.invalid"]);
  fs.writeFileSync(path.join(cloneDir, filename), `${body}\n`);
  runCmd("git", ["-C", cloneDir, "add", filename]);
  runCmd("git", ["-C", cloneDir, "commit", "-m", `add ${filename}`]);
  return runCmd("git", ["-C", cloneDir, "push", url, "HEAD:refs/heads/main"], {
    env: sshEnvFor(keyPath),
    allowFail,
  });
}

async function main() {
  const results = {};

  const hostKey = path.join(WORK, "host.key");
  fs.writeFileSync(
    hostKey,
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    { mode: 0o600 }
  );

  const keys = {};
  const pubHex = {};
  for (const name of ["alice", "bob", "carol", "dave", "eve"]) {
    const kp = path.join(WORK, `id_${name}`);
    runCmd("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", kp, "-C", name]);
    keys[name] = kp;
    pubHex[name] = ed25519PubHex(`${kp}.pub`);
  }

  // Seed 3 distinct source repos (SHA-1 core, SHA-256 docs, SHA-1 beta).
  const seedAcmeCore = path.join(WORK, "seed-acme-core");
  const seedAcmeDocs = path.join(WORK, "seed-acme-docs");
  const seedBetaCore = path.join(WORK, "seed-beta-core");
  seedWorkRepo(seedAcmeCore, "sha1", "acme-core-initial");
  seedWorkRepo(seedAcmeDocs, "sha256", "acme-docs-sha256-initial");
  seedWorkRepo(seedBetaCore, "sha1", "beta-core-initial");

  // Create canonical identity authorities and served repositories.
  const idARoot = path.join(WORK, "identity-a");
  const idBRoot = path.join(WORK, "identity-b");
  const acmeCoreRoot = path.join(WORK, "acme-core");
  const acmeDocsRoot = path.join(WORK, "acme-docs");
  const betaCoreRoot = path.join(WORK, "beta-core");
  for (const d of [idARoot, idBRoot, acmeCoreRoot, acmeDocsRoot, betaCoreRoot]) {
    fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  }

  runFg(["init", idARoot, TENANT_A, ID_REPO_A, "sha1"]);
  runFg(["init", idBRoot, TENANT_B, ID_REPO_B, "sha1"]);
  runFg(["init", acmeCoreRoot, TENANT_A, REPO_SHARED, "sha1"]);
  runFg(["init", acmeDocsRoot, TENANT_A, REPO_DOCS, "sha256"]);
  runFg(["init", betaCoreRoot, TENANT_B, REPO_SHARED, "sha1"]);

  const impAcmeCore = parseJsonLine(
    runFg(["import", acmeCoreRoot, TENANT_A, REPO_SHARED, ADMIN, "imp-acme-core", seedAcmeCore, "--json"]).stdout,
    "import acme-core"
  );
  const impAcmeDocs = parseJsonLine(
    runFg(["import", acmeDocsRoot, TENANT_A, REPO_DOCS, ADMIN, "imp-acme-docs", seedAcmeDocs, "--json"]).stdout,
    "import acme-docs"
  );
  const impBetaCore = parseJsonLine(
    runFg(["import", betaCoreRoot, TENANT_B, REPO_SHARED, ADMIN, "imp-beta-core", seedBetaCore, "--json"]).stdout,
    "import beta-core"
  );
  const acmeCoreInc = impAcmeCore.repository_incarnation_id;
  const acmeDocsInc = impAcmeDocs.repository_incarnation_id;
  const betaCoreInc = impBetaCore.repository_incarnation_id;
  assert.match(acmeCoreInc, /^[0-9a-f]{32}$/);
  assert.match(acmeDocsInc, /^[0-9a-f]{32}$/);
  assert.match(betaCoreInc, /^[0-9a-f]{32}$/);

  // Populate Tenant A canonical accounts, SSH keys, org `acme`, and repo ownership.
  function createAccount(root, tenant, idRepo, num, principal, kind, handle, keyName) {
    const acc = parseJsonLine(
      runFg([
        "account", "create", root, tenant, idRepo,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", `create-${tenant}-${num}`,
        "--number", String(num),
        "--account-principal", principal,
        "--kind", kind,
        "--handle", handle,
      ]).stdout,
      `account create ${handle}`
    );
    assert.equal(acc.committed, true);
    if (keyName) {
      const addKey = parseJsonLine(
        runFg([
          "account", "ssh-key", "add", root, tenant, idRepo,
          "--trusted-local", "--principal", ADMIN,
          "--idempotency-key", `add-key-${tenant}-${num}`,
          "--account", String(num),
          "--public-key", pubHex[keyName],
          "--label", `${keyName}-ed25519`,
        ]).stdout,
        `ssh-key add ${keyName}`
      );
      assert.equal(addKey.committed, true);
    }
  }

  createAccount(idARoot, TENANT_A, ID_REPO_A, 1, ORG_ACME, "organisation", "acme", null);
  createAccount(idARoot, TENANT_A, ID_REPO_A, 2, ALICE, "human", "alice", "alice");
  createAccount(idARoot, TENANT_A, ID_REPO_A, 3, BOB, "human", "bob", "bob");
  createAccount(idARoot, TENANT_A, ID_REPO_A, 4, CAROL, "human", "carol", "carol");
  createAccount(idARoot, TENANT_A, ID_REPO_A, 5, DAVE, "human", "dave", "dave");

  // Create canonical Organisation `acme` with Alice=Owner, Bob=Maintainer, Carol=Member.
  const orgCreate = parseJsonLine(
    runFg([
      "org", "create", idARoot, TENANT_A, ID_REPO_A,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "org-create-acme",
      "--number", "1",
      "--slug", "acme",
      "--display-name", "Acme Corporation",
      "--owner", ALICE,
    ]).stdout,
    "org create acme"
  );
  assert.equal(orgCreate.committed, true);
  const orgAddBob = parseJsonLine(
    runFg([
      "org", "add-member", idARoot, TENANT_A, ID_REPO_A,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "org-add-bob",
      "--number", "1",
      "--expected-version", "1",
      "--member", BOB,
      "--role", "maintainer",
    ]).stdout,
    "org add bob"
  );
  assert.equal(orgAddBob.committed, true);
  const orgAddCarol = parseJsonLine(
    runFg([
      "org", "add-member", idARoot, TENANT_A, ID_REPO_A,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "org-add-carol",
      "--number", "1",
      "--expected-version", "2",
      "--member", CAROL,
      "--role", "member",
    ]).stdout,
    "org add carol"
  );
  assert.equal(orgAddCarol.committed, true);

  // Assign both Tenant A repositories to org account #1 (`acme`).
  for (const [repoId, route] of [[REPO_SHARED, "/acme/core.git"], [REPO_DOCS, "/acme/docs.git"]]) {
    const assign = parseJsonLine(
      runFg([
        "account", "repo", "assign", idARoot, TENANT_A, ID_REPO_A,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", `assign-a-${repoId}`,
        "--account", "1",
        "--repo-id", repoId,
        "--route", route,
      ]).stdout,
      `assign ${route}`
    );
    assert.equal(assign.committed, true);
  }

  // Populate Tenant B canonical account Eve and assign REPO_SHARED (same RepositoryId as acme/core.git!).
  createAccount(idBRoot, TENANT_B, ID_REPO_B, 1, EVE, "human", "eve", "eve");
  const assignB = parseJsonLine(
    runFg([
      "account", "repo", "assign", idBRoot, TENANT_B, ID_REPO_B,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "assign-b-core",
      "--account", "1",
      "--repo-id", REPO_SHARED,
      "--route", "/beta/core.git",
    ]).stdout,
    "assign beta/core.git"
  );
  assert.equal(assignB.committed, true);

  // Check 1: Startup guards refuse cross-tenant v2 identity binding AND stale incarnation.
  const badTenantTable = path.join(WORK, "bad-tenant.table");
  fs.writeFileSync(
    badTenantTable,
    [
      "frankengit-ssh-repositories-v2",
      `beta/core.git ${betaCoreRoot} ${TENANT_B} ${REPO_SHARED} ${betaCoreInc} - read-write - ${idARoot} ${TENANT_A} ${ID_REPO_A} sha1`,
    ].join("\n") + "\n",
    { mode: 0o600 }
  );
  const badTenantRun = runFg(
    ["serve-ssh", "127.0.0.1:0", "--repositories-file", badTenantTable, "--host-key-file", hostKey, "--allow-receive"],
    { allowFail: true }
  );
  assert.notEqual(badTenantRun.status, 0);
  assert.ok(!badTenantRun.stdout.includes("ssh_listening"));
  assert.ok(badTenantRun.stderr.includes("must match route tenant"), badTenantRun.stderr);

  const badIncTable = path.join(WORK, "bad-inc.table");
  fs.writeFileSync(
    badIncTable,
    [
      "frankengit-ssh-repositories-v2",
      `acme/core.git ${acmeCoreRoot} ${TENANT_A} ${REPO_SHARED} ${WRONG_INC} - read-write - ${idARoot} ${TENANT_A} ${ID_REPO_A} sha1`,
    ].join("\n") + "\n",
    { mode: 0o600 }
  );
  const badIncRun = runFg(
    ["serve-ssh", "127.0.0.1:0", "--repositories-file", badIncTable, "--host-key-file", hostKey, "--allow-receive"],
    { allowFail: true }
  );
  assert.notEqual(badIncRun.status, 0);
  assert.ok(!badIncRun.stdout.includes("ssh_listening"));
  results.startup_guards_refused = true;

  // Build canonical v2 multi-tenant routing catalog with ZERO static deploy-key files (`-`).
  const v2Table = path.join(WORK, "ssh-repositories-v2.table");
  fs.writeFileSync(
    v2Table,
    [
      "frankengit-ssh-repositories-v2",
      `acme/core.git ${acmeCoreRoot} ${TENANT_A} ${REPO_SHARED} ${acmeCoreInc} - read-write - ${idARoot} ${TENANT_A} ${ID_REPO_A} sha1`,
      `acme/docs.git ${acmeDocsRoot} ${TENANT_A} ${REPO_DOCS} ${acmeDocsInc} - read-write - ${idARoot} ${TENANT_A} ${ID_REPO_A} sha1`,
      `beta/core.git ${betaCoreRoot} ${TENANT_B} ${REPO_SHARED} ${betaCoreInc} - read-write - ${idBRoot} ${TENANT_B} ${ID_REPO_B} sha1`,
    ].join("\n") + "\n",
    { mode: 0o600 }
  );

  const stopFile = path.join(WORK, "ssh.stop");
  const server = spawn(
    FG_BIN,
    [
      "serve-ssh", "127.0.0.1:0",
      "--repositories-file", v2Table,
      "--host-key-file", hostKey,
      "--allow-receive",
      "--continuous", "--stop-file", stopFile,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  const drainPromise = waitForDrainExit(server);
  try {
    const ready = await waitForListening(server);
    assert.equal(ready.routing, "explicit-v2");
    assert.equal(ready.repositories, 3);
    assert.equal(ready.allow_receive, true);
    results.v2_listener_ready = true;

    const port = ready.address.split(":").pop();
    const url = (route) => `ssh://git@127.0.0.1:${port}/${route}`;

    // Check 2: Org Owner (Alice) clones + pushes to BOTH acme/core.git (SHA-1) and acme/docs.git (SHA-256).
    const aliceCore = path.join(WORK, "clone-alice-core");
    runCmd("git", ["clone", url("acme/core.git"), aliceCore], { env: sshEnvFor(keys.alice) });
    assert.equal(fs.readFileSync(path.join(aliceCore, "README.md"), "utf8").trim(), "acme-core-initial");
    commitAndPush(aliceCore, url("acme/core.git"), keys.alice, "alice-core.txt", "from-alice-owner");

    const aliceDocs = path.join(WORK, "clone-alice-docs");
    runCmd("git", ["clone", url("acme/docs.git"), aliceDocs], { env: sshEnvFor(keys.alice) });
    assert.equal(fs.readFileSync(path.join(aliceDocs, "README.md"), "utf8").trim(), "acme-docs-sha256-initial");
    const docsFmt = runCmd("git", ["-C", aliceDocs, "rev-parse", "--show-object-format"]).stdout.trim();
    assert.equal(docsFmt, "sha256");
    commitAndPush(aliceDocs, url("acme/docs.git"), keys.alice, "alice-docs.txt", "sha256-owner-commit");
    results.org_owner_sha1_and_sha256_push = true;

    // Check 3: Org Maintainer (Bob) clones acme/core.git (sees Alice's commit) and pushes his own commit.
    const bobCore = path.join(WORK, "clone-bob-core");
    runCmd("git", ["clone", url("acme/core.git"), bobCore], { env: sshEnvFor(keys.bob) });
    assert.equal(fs.readFileSync(path.join(bobCore, "alice-core.txt"), "utf8").trim(), "from-alice-owner");
    commitAndPush(bobCore, url("acme/core.git"), keys.bob, "bob-maintainer.txt", "from-bob-maintainer");
    results.org_maintainer_push = true;

    // Check 4: Org Member (Carol) clones acme/core.git (PASS twin) and push is REFUSED.
    const carolCore = path.join(WORK, "clone-carol-core");
    runCmd("git", ["clone", url("acme/core.git"), carolCore], { env: sshEnvFor(keys.carol) });
    assert.equal(fs.readFileSync(path.join(carolCore, "bob-maintainer.txt"), "utf8").trim(), "from-bob-maintainer");
    const carolPush = commitAndPush(
      carolCore,
      url("acme/core.git"),
      keys.carol,
      "carol-forbidden.txt",
      "member-cannot-push",
      true
    );
    assert.notEqual(carolPush.status, 0, "org Member push must be refused");
    results.org_member_read_only_enforced = true;

    // Check 5: Outsider (Dave) on private acme/core.git gets identical refusal to absent route.
    const davePrivate = runCmd("git", ["ls-remote", url("acme/core.git")], {
      env: sshEnvFor(keys.dave),
      allowFail: true,
    });
    const daveAbsent = runCmd("git", ["ls-remote", url("acme/does-not-exist.git")], {
      env: sshEnvFor(keys.dave),
      allowFail: true,
    });
    assert.notEqual(davePrivate.status, 0);
    assert.equal(davePrivate.status, daveAbsent.status);
    assert.equal(davePrivate.stdout, "");
    assert.equal(daveAbsent.stdout, "");
    // Both must fail without leaking repo contents, tenant IDs, or private paths.
    assert.ok(!davePrivate.stderr.includes(acmeCoreRoot), davePrivate.stderr);
    assert.ok(!davePrivate.stderr.includes(TENANT_A), davePrivate.stderr);
    assert.equal(
      davePrivate.stderr.replaceAll("acme/core.git", "<ROUTE>"),
      daveAbsent.stderr.replaceAll("acme/does-not-exist.git", "<ROUTE>"),
      `private vs absent refusal diverged:\nprivate=${davePrivate.stderr}\nabsent=${daveAbsent.stderr}`
    );
    results.outsider_uniform_refusal = true;

    // Check 6: Cross-tenant isolation on IDENTICAL RepositoryId (acme/core.git vs beta/core.git).
    const eveBeta = path.join(WORK, "clone-eve-beta");
    runCmd("git", ["clone", url("beta/core.git"), eveBeta], { env: sshEnvFor(keys.eve) });
    assert.equal(fs.readFileSync(path.join(eveBeta, "README.md"), "utf8").trim(), "beta-core-initial");
    assert.ok(!fs.existsSync(path.join(eveBeta, "alice-core.txt")));
    commitAndPush(eveBeta, url("beta/core.git"), keys.eve, "eve-tenant-b.txt", "tenant-b-secret");

    const aliceOnBeta = runCmd("git", ["ls-remote", url("beta/core.git")], {
      env: sshEnvFor(keys.alice),
      allowFail: true,
    });
    const eveOnAcme = runCmd("git", ["ls-remote", url("acme/core.git")], {
      env: sshEnvFor(keys.eve),
      allowFail: true,
    });
    assert.notEqual(aliceOnBeta.status, 0, "Tenant A Alice must be refused on Tenant B beta/core.git");
    assert.notEqual(eveOnAcme.status, 0, "Tenant B Eve must be refused on Tenant A acme/core.git");
    assert.equal(aliceOnBeta.stdout, "");
    assert.equal(eveOnAcme.stdout, "");
    results.cross_tenant_same_repo_id_isolated = true;

    // Check 7: Live SSH key removal on Bob WITHOUT restarting server immediately denies Bob.
    const rmBobKey = runFg([
      "account", "ssh-key", "remove", idARoot, TENANT_A, ID_REPO_A,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "rm-bob-key-1",
      "--account", "3",
      "--key-id", "1",
      "--reason", "live rotation test",
    ]);
    assert.equal(rmBobKey.stdout.trim(), "account_command");
    const bobKeysList = parseJsonLine(
      runFg(["account", "ssh-key", "list", idARoot, TENANT_A, ID_REPO_A, "--trusted-local", "--account", "3"]).stdout,
      "bob ssh-key list after remove"
    );
    assert.equal(bobKeysList.ssh_keys[0].active, false);
    const bobAfterRevoke = runCmd("git", ["ls-remote", url("acme/core.git")], {
      env: sshEnvFor(keys.bob),
      allowFail: true,
    });
    assert.notEqual(bobAfterRevoke.status, 0, "Bob must be denied immediately after key removal");
    results.live_ssh_key_revocation = true;

    // Check 8: Live org member removal on Carol WITHOUT restarting server immediately denies Carol.
    const rmCarolOrg = parseJsonLine(
      runFg([
        "org", "remove-member", idARoot, TENANT_A, ID_REPO_A,
        "--trusted-local", "--principal", ALICE,
        "--idempotency-key", "rm-carol-org",
        "--number", "1",
        "--expected-version", "3",
        "--member", CAROL,
      ]).stdout,
      "org remove carol"
    );
    assert.equal(rmCarolOrg.committed, true);
    const carolAfterOrgRm = runCmd("git", ["ls-remote", url("acme/core.git")], {
      env: sshEnvFor(keys.carol),
      allowFail: true,
    });
    assert.notEqual(carolAfterOrgRm.status, 0, "Carol must be denied immediately after org removal");
    results.live_org_member_removal = true;

    // Check 9: Live org ReadOnly lifecycle WITHOUT restart refuses Owner push while preserving fetch,
    //          and RestoreActive re-enables Owner push immediately.
    const setRo = parseJsonLine(
      runFg([
        "account", "set-read-only", idARoot, TENANT_A, ID_REPO_A,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "acme-set-ro",
        "--account", "1",
        "--reason", "maintenance freeze",
      ]).stdout,
      "org set-read-only"
    );
    assert.equal(setRo.committed, true);
    const aliceFetchRo = runCmd("git", ["ls-remote", url("acme/core.git")], {
      env: sshEnvFor(keys.alice),
    });
    assert.ok(aliceFetchRo.stdout.includes("refs/heads/main"));
    const alicePushRo = commitAndPush(
      aliceCore,
      url("acme/core.git"),
      keys.alice,
      "alice-while-ro.txt",
      "blocked-by-readonly",
      true
    );
    assert.notEqual(alicePushRo.status, 0, "Owner push must be refused while org is ReadOnly");

    const restore = parseJsonLine(
      runFg([
        "account", "restore-active", idARoot, TENANT_A, ID_REPO_A,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "acme-restore",
        "--account", "1",
        "--reason", "maintenance complete",
      ]).stdout,
      "org restore-active"
    );
    assert.equal(restore.committed, true);
    runCmd("git", ["-C", aliceCore, "pull", "--rebase", url("acme/core.git"), "main"], {
      env: sshEnvFor(keys.alice),
    });
    runCmd("git", ["-C", aliceCore, "push", url("acme/core.git"), "HEAD:refs/heads/main"], {
      env: sshEnvFor(keys.alice),
    });
    results.live_org_readonly_and_restore = true;
  } finally {
    fs.writeFileSync(stopFile, "stop\n");
    const drained = await drainPromise;
    assert.equal(drained.code, 0, `serve-ssh drain failed: ${JSON.stringify(drained)}`);
    assert.ok(drained.stdout.includes('"ssh_drained"'), `missing ssh_drained:\n${drained.stdout}`);
    results.clean_drain = true;
  }

  // Post-drain doctor health check on all 3 repositories.
  for (const [root, tenant, repo, inc, fmt] of [
    [acmeCoreRoot, TENANT_A, REPO_SHARED, acmeCoreInc, "sha1"],
    [acmeDocsRoot, TENANT_A, REPO_DOCS, acmeDocsInc, "sha256"],
    [betaCoreRoot, TENANT_B, REPO_SHARED, betaCoreInc, "sha1"],
  ]) {
    const doc = runFg(["doctor", root, tenant, repo]).stdout;
    assert.ok(doc.includes("authenticated authority head at generation "), doc);
    assert.ok(doc.includes(`repository_incarnation=${inc}`), doc);
    assert.ok(doc.includes(`object_format=${fmt}`), doc);
  }
  results.post_drain_doctor_ok = true;

  fs.writeFileSync(SUMMARY, JSON.stringify(results, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
EOF

fge_phase action
FG_BIN="$FG_BIN" WORK="$WORK" SUMMARY="$SUMMARY" \
  fge_run_timeout 180 driver node "$DRIVER" || true
fge_assert_exit NB08-E2E-003 0 "$FGE_LAST_EXIT" 'real fg serve-ssh multi-repo NB-08 driver exited 0'
[[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"
fge_artifact "$SUMMARY"

fge_phase assert
assert_flag() {
  local id="$1" desc="$2" key="$3"
  fge_assert_cmd "$id" "$desc" node -e \
    "const s = JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')); if (s[process.argv[2]] !== true) { console.error(s); process.exit(1); }" \
    "$SUMMARY" "$key"
}

assert_flag NB08-E2E-004 "Startup guards refuse cross-tenant v2 identity and stale incarnation" startup_guards_refused
assert_flag NB08-E2E-005 "v2 multi-repo SSH listener starts with 3 canonical-only routes and zero deploy-key files" v2_listener_ready
assert_flag NB08-E2E-006 "Org Owner clones and pushes via stock git to SHA-1 acme/core.git and SHA-256 acme/docs.git" org_owner_sha1_and_sha256_push
assert_flag NB08-E2E-007 "Org Maintainer clones and pushes to acme/core.git" org_maintainer_push
assert_flag NB08-E2E-008 "Org Member clones acme/core.git (permitted twin) and push is refused" org_member_read_only_enforced
assert_flag NB08-E2E-009 "Outsider gets uniform refusal on private repo identical to absent route" outsider_uniform_refusal
assert_flag NB08-E2E-010 "Cross-tenant isolation holds across distinct tenants sharing identical RepositoryId" cross_tenant_same_repo_id_isolated
assert_flag NB08-E2E-011 "Live SSH key removal immediately denies org Maintainer without listener restart" live_ssh_key_revocation
assert_flag NB08-E2E-012 "Live org member removal immediately denies Member without listener restart" live_org_member_removal
assert_flag NB08-E2E-013 "Live org ReadOnly refuses Owner push while allowing fetch and RestoreActive restores push" live_org_readonly_and_restore
assert_flag NB08-E2E-014 "Continuous stop-file drains cleanly with ssh_drained receipt" clean_drain
assert_flag NB08-E2E-015 "Post-drain fg doctor verifies authenticated heads on all 3 repositories" post_drain_doctor_ok

fge_phase teardown
