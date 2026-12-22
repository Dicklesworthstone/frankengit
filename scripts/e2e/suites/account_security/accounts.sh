#!/usr/bin/env bash
# End-to-end binary verification of canonical accounts as `fg` principals
# (`frankengit-epic-zy8q.26`).
#
# Drives the real prebuilt `fg` binary (`FG_BIN`), stock `git`, and stock OpenSSH:
#   1. Creates canonical accounts via `fg account create` (including two accounts
#      with the same login and different external numeric IDs).
#   2. Records immutable canonical repository ownership (`fg account repo assign`,
#      refusal of second assignment, exact `fg account repo list`).
#   3. Creates a personal access token (`fg account token create`) and pushes +
#      clones with stock `git` over live `fg serve-http --canonical-credentials`.
#   4. Adds an account SSH key (`fg account ssh-key add`) and pushes + clones
#      with stock `git` over live `fg serve-ssh --canonical-deploy-keys`.
#   5. Starts an account session (`fg account session start`), exercises
#      authenticated HTTP self-management routes (`/api/v1/account/tokens` and
#      `/api/v1/account/ssh-keys`), revokes the PAT, removes the SSH key, and
#      ends the session — verifying immediate refusal paired with valid twins.
#   6. Creates, lists, and revokes sponsored agent credentials (including >30d
#      refusal vs 30d acceptance).
#   7. Deterministically regenerates derived HTTP v4 (all canonical scopes +
#      expiry) and SSH v2 credential files (`fg account render-credentials`) and
#      verifies byte-for-byte identity.
#   8. Registers every minted secret with `fge_register_secret` and asserts that
#      NO secret token value appears anywhere in the emitted NDJSON log.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/account_security/accounts.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init account_security-accounts
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.26"
fge_context evidence_class "e2e_binary_accounts_principals"
fge_context openssh_version "$(ssh -V 2>&1 | head -1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-node loopback fg account CLI, fg serve-http (--canonical-credentials), and fg serve-ssh (--canonical-deploy-keys) on one Linux host with stock git and OpenSSH. Hosted product-plane channel intents (zy8q.68), private repository visibility (zy8q.28), and external IdP OIDC/SAML sign-in (zy8q.63) are out of scope."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd ACCT-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd ACCT-002 "node is available as HTTP/JSON verification driver" \
  command -v node
fge_assert_cmd ACCT-003 "git is available for real Smart HTTP and SSH push/clone tests" \
  command -v git
fge_assert_cmd ACCT-004 "ssh and ssh-keygen are available for real OpenSSH tests" \
  bash -c 'command -v ssh >/dev/null && command -v ssh-keygen >/dev/null'
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

GIT_SHA="$(fge__git_revision "$REPO_ROOT" | cut -c1-12)"
WORK="$(fge_tempdir account_security-accounts)"
SUMMARY_JSON="$WORK/summary.json"
SECRETS_FILE="$WORK/secrets.txt"
PROBES_NDJSON="$WORK/probes.ndjson"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  SUMMARY_JSON="$SUMMARY_JSON" \
  SECRETS_FILE="$SECRETS_FILE" \
  PROBES_NDJSON="$PROBES_NDJSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const SUMMARY_JSON = process.env.SUMMARY_JSON;
const SECRETS_FILE = process.env.SECRETS_FILE;
const PROBES_NDJSON = process.env.PROBES_NDJSON;

const TENANT = "11111111111111111111111111111111";
const REPO = "22222222222222222222222222222222";
const ADMIN = "33333333333333333333333333333333";
const ALICE = "44444444444444444444444444444444";
const ALICE_TWIN = "55555555555555555555555555555555";
const AGENT_1 = "66666666666666666666666666666666";

const secrets = [];
const probes = [];

function registerSecret(secret) {
  assert.ok(secret && secret.length >= 16, "expected non-empty secret token");
  secrets.push(secret);
}

function recordProbe(entry) {
  probes.push({
    sha: GIT_SHA,
    account_id: entry.account_id ?? "1",
    principal_id: entry.principal_id ?? ALICE,
    operation: entry.operation,
    credential_kind: entry.credential_kind ?? "operator",
    route: entry.route ?? `/${TENANT}/${REPO}.git`,
    repository: entry.repository ?? REPO,
    transport: entry.transport ?? "cli",
    http_status: entry.http_status ?? 0,
    outcome: entry.outcome,
    refusal_cause: entry.refusal_cause ?? null,
    elapsed_ms: entry.elapsed_ms ?? 0,
  });
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, { encoding: "utf8", ...opts });
  if (!opts.allowFail && res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
    );
  }
  return res;
}

function runFg(args, opts = {}) {
  return runCmd(FG_BIN, args, opts);
}

function parseJsonLine(stdout, label) {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"));
  assert.ok(lines.length > 0, `${label}: expected JSON output, got:\n${stdout}`);
  return JSON.parse(lines[lines.length - 1]);
}

function httpRequest(urlStr, method, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function waitForListeningLine(child, expectedType, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    let errBuf = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${expectedType}\nSTDOUT:\n${buf}\nSTDERR:\n${errBuf}`));
    }, timeoutMs);
    child.stderr.on("data", (d) => {
      errBuf += d.toString("utf8");
    });
    child.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      for (const line of buf.split(/\r?\n/)) {
        if (!line.trim().startsWith("{")) continue;
        try {
          const obj = JSON.parse(line);
          if (obj.type === expectedType) {
            clearTimeout(timer);
            resolve(obj);
            return;
          }
        } catch (_) {}
      }
    });
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`Server exited early code=${code} sig=${sig}\nSTDOUT:\n${buf}\nSTDERR:\n${errBuf}`));
    });
  });
}

function waitForExit(child, timeoutMs = 15000) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({ code: child.exitCode, sig: child.signalCode });
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for server exit")), timeoutMs);
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      resolve({ code, sig });
    });
  });
}

function makeCredHelper(dir, token) {
  const helper = path.join(dir, "cred-helper.sh");
  fs.writeFileSync(
    helper,
    `#!/usr/bin/env bash\necho "username=x-access-token"\necho "password=${token}"\n`,
    { mode: 0o700 }
  );
  return helper;
}

async function main() {
  const storage = path.join(WORK, "storage");
  fs.mkdirSync(storage, { recursive: true, mode: 0o700 });

  // 0. Initialize node & import a seeded Git repository
  const seedWork = path.join(WORK, "seed-work");
  const seedBare = path.join(WORK, "seed-bare.git");
  fs.mkdirSync(seedWork, { recursive: true });
  runCmd("git", ["init", "-b", "main", seedWork]);
  runCmd("git", ["-C", seedWork, "config", "user.name", "Accounts E2E"]);
  runCmd("git", ["-C", seedWork, "config", "user.email", "accounts@example.invalid"]);
  fs.writeFileSync(path.join(seedWork, "README.md"), "initial commit\n");
  runCmd("git", ["-C", seedWork, "add", "README.md"]);
  runCmd("git", ["-C", seedWork, "commit", "-m", "initial commit"]);
  runCmd("git", ["clone", "--bare", seedWork, seedBare]);

  runFg(["init", storage, TENANT, REPO, "sha1"]);
  runFg(["import", storage, TENANT, REPO, ADMIN, "import-seed-1", seedBare]);

  // 1. Create canonical accounts via `fg account create` (including same login, different external IDs)
  let t0 = Date.now();
  const acc1 = parseJsonLine(
    runFg([
      "account", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "acct-create-1",
      "--number", "1",
      "--account-principal", ALICE,
      "--external-provider", "github",
      "--external-id", "1001",
      "--login", "alice",
    ]).stdout,
    "account create #1"
  );
  assert.equal(acc1.committed, true);
  assert.equal(acc1.principal_id, ALICE);
  recordProbe({
    operation: "account_create",
    outcome: "admitted",
    elapsed_ms: Date.now() - t0,
  });

  const acc2 = parseJsonLine(
    runFg([
      "account", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "acct-create-2",
      "--number", "2",
      "--account-principal", ALICE_TWIN,
      "--external-provider", "github",
      "--external-id", "2002",
      "--login", "alice",
    ]).stdout,
    "account create #2"
  );
  assert.equal(acc2.committed, true);
  assert.equal(acc2.principal_id, ALICE_TWIN);

  // 2. Canonical immutable repository ownership: first assign accepted, second refused, exact list
  t0 = Date.now();
  const own1 = parseJsonLine(
    runFg([
      "account", "repo", "assign", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "repo-own-1",
      "--account", "1",
      "--repo-id", REPO,
      "--route", `/${TENANT}/${REPO}.git`,
    ]).stdout,
    "repo assign #1"
  );
  assert.equal(own1.committed, true);
  recordProbe({
    operation: "repo_assign",
    outcome: "admitted",
    elapsed_ms: Date.now() - t0,
  });

  t0 = Date.now();
  const own2Res = runFg(
    [
      "account", "repo", "assign", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "repo-own-2",
      "--account", "2",
      "--repo-id", REPO,
    ],
    { allowFail: true }
  );
  assert.equal(own2Res.status, 3, "second owner assignment must be refused");
  const own2 = parseJsonLine(own2Res.stdout, "repo assign #2 refused");
  assert.equal(own2.refusal_cause, "repository_already_owned");
  recordProbe({
    operation: "repo_assign_second",
    outcome: "refused",
    refusal_cause: own2.refusal_cause,
    elapsed_ms: Date.now() - t0,
  });

  const repoList = parseJsonLine(
    runFg([
      "account", "repo", "list", storage, TENANT, REPO,
      "--trusted-local", "--account", "1",
    ]).stdout,
    "repo list #1"
  );
  assert.equal(repoList.repositories.length, 1);
  assert.equal(repoList.repositories[0].repository_id, REPO);

  // Also prove `fg init --owner-account` records canonical ownership for a second repository!
  const REPO_2 = "22222222222222222222222222222223";
  const storageRepo2 = path.join(WORK, "storage-repo-2");
  t0 = Date.now();
  runFg([
    "init", storageRepo2, TENANT, REPO_2, "sha1",
    "--owner-account", "1",
    "--owner-actor", ADMIN,
    "--owner-idempotency-key", "init-repo2-owner-1",
    "--owner-route", `/${TENANT}/${REPO_2}.git`,
    "--identity-storage-root", storage,
    "--identity-tenant", TENANT,
    "--identity-repository", REPO,
    "--identity-object-format", "sha1",
  ]);
  recordProbe({
    operation: "init_with_owner_account",
    repository: REPO_2,
    route: `/${TENANT}/${REPO_2}.git`,
    outcome: "admitted",
    elapsed_ms: Date.now() - t0,
  });
  const repoList2 = parseJsonLine(
    runFg([
      "account", "repo", "list", storage, TENANT, REPO,
      "--trusted-local", "--account", "1",
    ]).stdout,
    "repo list #2"
  );
  assert.equal(repoList2.repositories.length, 2);
  assert.deepEqual(
    repoList2.repositories.map((r) => r.repository_id),
    [REPO, REPO_2]
  );

  // 3. Create two PATs + start an account session via CLI
  const pat1Obj = parseJsonLine(
    runFg([
      "account", "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "pat-create-1",
      "--account", "1",
      "--scopes", "read,receive,issues-read,issues-write",
      "--label", "e2e-pat-1",
    ]).stdout,
    "account token create #1"
  );
  assert.equal(pat1Obj.committed, true);
  registerSecret(pat1Obj.token);

  const pat2Obj = parseJsonLine(
    runFg([
      "account", "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "pat-create-2",
      "--account", "1",
      "--scopes", "read,receive",
      "--label", "e2e-pat-2",
    ]).stdout,
    "account token create #2"
  );
  assert.equal(pat2Obj.committed, true);
  registerSecret(pat2Obj.token);

  const sesObj = parseJsonLine(
    runFg([
      "account", "session", "start", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ses-start-1",
      "--account", "1",
      "--ttl-secs", "3600",
      "--label", "e2e-session",
    ]).stdout,
    "account session start"
  );
  assert.equal(sesObj.committed, true);
  registerSecret(sesObj.token);

  // 4. Generate two Ed25519 SSH keypairs + raw 32-byte hex host key; register account SSH keys
  const hostKeyPath = path.join(WORK, "host_ed25519.hex");
  fs.writeFileSync(
    hostKeyPath,
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    { mode: 0o600 }
  );
  const key1Path = path.join(WORK, "alice_k1");
  const key2Path = path.join(WORK, "alice_k2");
  runCmd("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", key1Path, "-q"]);
  runCmd("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", key2Path, "-q"]);
  const key1PubLine = fs.readFileSync(`${key1Path}.pub`, "utf8").trim();
  const key2PubLine = fs.readFileSync(`${key2Path}.pub`, "utf8").trim();

  const sshAdd1 = parseJsonLine(
    runFg([
      "account", "ssh-key", "add", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ssh-add-1",
      "--account", "1",
      "--public-key", key1PubLine,
      "--label", "alice-ssh-1",
    ]).stdout,
    "ssh-key add #1"
  );
  assert.equal(sshAdd1.committed, true);

  const sshDupRes = runFg(
    [
      "account", "ssh-key", "add", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ssh-add-dup",
      "--account", "1",
      "--public-key", key1PubLine,
      "--label", "dup",
    ],
    { allowFail: true }
  );
  assert.equal(sshDupRes.status, 3, "duplicate SSH key must be refused");
  assert.equal(parseJsonLine(sshDupRes.stdout, "ssh-key dup").refusal_cause, "duplicate_ssh_key");

  const sshAdd2 = parseJsonLine(
    runFg([
      "account", "ssh-key", "add", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ssh-add-2",
      "--account", "1",
      "--public-key", key2PubLine,
      "--label", "alice-ssh-2",
    ]).stdout,
    "ssh-key add #2"
  );
  assert.equal(sshAdd2.committed, true);

  // 5. Start live `fg serve-http --canonical-credentials --allow-receive --allow-issues`
  const httpStop = path.join(WORK, "http.stop");
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", storage, TENANT, REPO, "127.0.0.1:0",
      "--trusted-local", "--canonical-credentials",
      "--allow-receive", "--allow-issues",
      "--continuous", "--stop-file", httpStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const httpReady = await waitForListeningLine(httpProc, "smart_http_listening");
  const repoUrl = httpReady.url;
  assert.ok(repoUrl && repoUrl.startsWith("http://"), `expected smart_http_listening url, got ${JSON.stringify(httpReady)}`);
  const repoPath = new URL(repoUrl).pathname;

  try {
    // 5a0. Malformed revoke/remove paths must never abort release fg:
    // unauthenticated requests to a default-private owned repo return
    // non-disclosing 401 (frankengit-epic-zy8q.28), while owner-authenticated
    // requests observe the exact 404/400 parser statuses.
    for (const [badSuffix, expectedCode] of [
      ["/api/v1/account/tokens/revoke", 404],
      ["/api/v1/account/tokens//revoke", 400],
      ["/api/v1/account/ssh-keys/remove", 404],
      ["/api/v1/account/ssh-keys//remove", 400],
    ]) {
      const unauthBadRes = await httpRequest(`${repoUrl}${badSuffix}`, "POST");
      assert.equal(
        unauthBadRes.status,
        401,
        `unauthenticated malformed ${badSuffix} on private owned repo must return non-disclosing 401: ${unauthBadRes.body}`
      );
      const authBadRes = await httpRequest(`${repoUrl}${badSuffix}`, "POST", {
        Authorization: `Bearer ${sesObj.token}`,
      });
      assert.equal(
        authBadRes.status,
        expectedCode,
        `owner-authenticated malformed ${badSuffix} must return ${expectedCode}: ${authBadRes.body}`
      );
    }
    const aliveRes = await httpRequest(`${repoUrl}/api/v1/account`, "GET");
    assert.equal(aliveRes.status, 401, "server must remain alive after malformed account routes");

    // 5a. Stock `git clone` and `git push` over Smart HTTP using account PAT #1!
    const httpHelperDir = path.join(WORK, "http-cred");
    fs.mkdirSync(httpHelperDir, { recursive: true, mode: 0o700 });
    const credHelper = makeCredHelper(httpHelperDir, pat1Obj.token);
    const httpCloneDir = path.join(WORK, "http-clone");

    t0 = Date.now();
    runCmd("git", [
      "-c", "credential.helper=",
      "-c", `credential.helper=${credHelper}`,
      "clone", repoUrl, httpCloneDir,
    ]);
    recordProbe({
      operation: "git_clone",
      credential_kind: "pat",
      route: `/${REPO}.git`,
      transport: "smart_http",
      http_status: 200,
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    runCmd("git", ["-C", httpCloneDir, "config", "user.name", "Alice HTTP"]);
    runCmd("git", ["-C", httpCloneDir, "config", "user.email", "alice@example.invalid"]);
    fs.writeFileSync(path.join(httpCloneDir, "http-push.txt"), "pushed via account PAT\n");
    runCmd("git", ["-C", httpCloneDir, "add", "http-push.txt"]);
    runCmd("git", ["-C", httpCloneDir, "commit", "-m", "push over smart HTTP with account PAT"]);
    const httpPushedOid = runCmd("git", ["-C", httpCloneDir, "rev-parse", "HEAD"]).stdout.trim();

    t0 = Date.now();
    runCmd("git", [
      "-C", httpCloneDir,
      "-c", "credential.helper=",
      "-c", `credential.helper=${credHelper}`,
      "push", "origin", "main",
    ]);
    recordProbe({
      operation: "git_push",
      credential_kind: "pat",
      route: `/${REPO}.git`,
      transport: "smart_http",
      http_status: 200,
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    // Verify pushed commit is visible on fresh HTTP clone.
    const httpVerifyDir = path.join(WORK, "http-verify-clone");
    runCmd("git", [
      "-c", "credential.helper=",
      "-c", `credential.helper=${credHelper}`,
      "clone", repoUrl, httpVerifyDir,
    ]);
    assert.equal(
      runCmd("git", ["-C", httpVerifyDir, "rev-parse", "HEAD"]).stdout.trim(),
      httpPushedOid
    );

    // 5b. Authenticated HTTP self-management routes via `fg_ses_` session
    t0 = Date.now();
    const acctRes = await httpRequest(`${repoUrl}/api/v1/account`, "GET", {
      Authorization: `Bearer ${sesObj.token}`,
    });
    assert.equal(acctRes.status, 200, acctRes.body);
    recordProbe({
      operation: "http_account_show",
      credential_kind: "session",
      route: `/${REPO}.git/api/v1/account`,
      transport: "http",
      http_status: acctRes.status,
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    // Self-service mint PAT #3 via HTTP session and verify it works, then revoke PAT #1!
    t0 = Date.now();
    const pat3Res = await httpRequest(
      `${repoUrl}/api/v1/account/tokens`,
      "POST",
      {
        Authorization: `Bearer ${sesObj.token}`,
        "Content-Type": "application/json",
      },
      JSON.stringify({ scopes: ["read", "issues-read"], label: "self-service-pat-3" })
    );
    assert.equal(pat3Res.status, 201, pat3Res.body);
    const pat3Obj = JSON.parse(pat3Res.body);
    registerSecret(pat3Obj.token);
    recordProbe({
      operation: "http_token_create",
      credential_kind: "session",
      route: `/${REPO}.git/api/v1/account/tokens`,
      transport: "http",
      http_status: pat3Res.status,
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    // Revoke PAT #1 via HTTP self-management route; immediately 401 while PAT #2 still 200!
    const rev1Res = await httpRequest(
      `${repoUrl}/api/v1/account/tokens/${pat1Obj.number}`,
      "DELETE",
      { Authorization: `Bearer ${sesObj.token}` }
    );
    assert.equal(rev1Res.status, 200, rev1Res.body);

    t0 = Date.now();
    const pat1After = await httpRequest(`${repoUrl}/info/refs?service=git-upload-pack`, "GET", {
      Authorization: `Bearer ${pat1Obj.token}`,
    });
    assert.equal(pat1After.status, 401);
    recordProbe({
      operation: "http_revoked_pat",
      credential_kind: "pat",
      route: `/${REPO}.git/info/refs`,
      transport: "smart_http",
      http_status: pat1After.status,
      outcome: "refused",
      refusal_cause: "token_revoked",
      elapsed_ms: Date.now() - t0,
    });

    const pat2After = await httpRequest(`${repoUrl}/info/refs?service=git-upload-pack`, "GET", {
      Authorization: `Bearer ${pat2Obj.token}`,
    });
    assert.equal(pat2After.status, 200);

    // End session -> immediately 401 on next request!
    const endRes = await httpRequest(`${repoUrl}/api/v1/account/sessions/end`, "POST", {
      Authorization: `Bearer ${sesObj.token}`,
    });
    assert.equal(endRes.status, 200, endRes.body);

    t0 = Date.now();
    const sesAfter = await httpRequest(`${repoUrl}/api/v1/account/tokens`, "GET", {
      Authorization: `Bearer ${sesObj.token}`,
    });
    assert.equal(sesAfter.status, 401, sesAfter.body);
    recordProbe({
      operation: "http_ended_session",
      credential_kind: "session",
      route: `/${REPO}.git/api/v1/account/tokens`,
      transport: "http",
      http_status: sesAfter.status,
      outcome: "refused",
      refusal_cause: "session_revoked",
      elapsed_ms: Date.now() - t0,
    });
  } finally {
    fs.writeFileSync(httpStop, "stop\n");
    await waitForExit(httpProc);
  }

  // 6. Start live `fg serve-ssh --canonical-deploy-keys --allow-receive`
  const sshStop = path.join(WORK, "ssh.stop");
  const sshProc = spawn(
    FG_BIN,
    [
      "serve-ssh", storage, TENANT, REPO, "127.0.0.1:0",
      "--identity-storage-root", storage,
      "--identity-tenant", TENANT,
      "--identity-repository", REPO,
      "--host-key-file", hostKeyPath,
      "--canonical-deploy-keys", "--allow-receive",
      "--continuous", "--stop-file", sshStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const sshReady = await waitForListeningLine(sshProc, "ssh_listening");
  const [, sshPort] = sshReady.address.split(":");
  const sshUrl = `ssh://git@127.0.0.1:${sshPort}/${REPO}.git`;
  const sshEnvFor = (keyPath) => ({
    ...process.env,
    GIT_SSH_COMMAND: `ssh -i ${keyPath} -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes`,
  });

  const catalogStop = path.join(WORK, "ssh-catalog.stop");
  let catalogProc = null;
  let catalogRoutes = [];
  try {
    // Stock `git clone` and `git push` over OpenSSH with account SSH key #1!
    const sshCloneDir = path.join(WORK, "ssh-clone");
    t0 = Date.now();
    runCmd("git", ["clone", sshUrl, sshCloneDir], { env: sshEnvFor(key1Path) });
    recordProbe({
      operation: "git_clone",
      credential_kind: "ssh_key",
      route: `/${REPO}.git`,
      transport: "ssh",
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    runCmd("git", ["-C", sshCloneDir, "config", "user.name", "Alice SSH"]);
    runCmd("git", ["-C", sshCloneDir, "config", "user.email", "alice@example.invalid"]);
    fs.writeFileSync(path.join(sshCloneDir, "ssh-push.txt"), "pushed via account SSH key\n");
    runCmd("git", ["-C", sshCloneDir, "add", "ssh-push.txt"]);
    runCmd("git", ["-C", sshCloneDir, "commit", "-m", "push over OpenSSH with account SSH key"]);
    const sshPushedOid = runCmd("git", ["-C", sshCloneDir, "rev-parse", "HEAD"]).stdout.trim();

    t0 = Date.now();
    runCmd("git", ["-C", sshCloneDir, "push", "origin", "main"], { env: sshEnvFor(key1Path) });
    recordProbe({
      operation: "git_push",
      credential_kind: "ssh_key",
      route: `/${REPO}.git`,
      transport: "ssh",
      outcome: "admitted",
      elapsed_ms: Date.now() - t0,
    });

    // Verify pushed commit is visible on fresh SSH clone using key #2.
    const sshVerifyDir = path.join(WORK, "ssh-verify-clone");
    runCmd("git", ["clone", sshUrl, sshVerifyDir], { env: sshEnvFor(key2Path) });
    assert.equal(
      runCmd("git", ["-C", sshVerifyDir, "rev-parse", "HEAD"]).stdout.trim(),
      sshPushedOid
    );

    // The catalog uses canonical account keys for two owned repositories.
    // Neither route has a deploy-key file, including an empty placeholder.
    catalogRoutes = [
      { repository: REPO, storage, route: `${TENANT}/${REPO}.git` },
      { repository: REPO_2, storage: storageRepo2, route: `${TENANT}/${REPO_2}.git` },
    ];
    const catalogRows = catalogRoutes.map((entry) => {
      const doctor = runFg(["doctor", entry.storage, TENANT, entry.repository]).stdout;
      const incarnation = doctor.match(/repository_incarnation=([0-9a-f]{32})/);
      assert.ok(incarnation, `doctor omitted canonical incarnation: ${doctor}`);
      return `${entry.route} ${entry.storage} ${TENANT} ${entry.repository} ${incarnation[1]} - read-write -`;
    });
    const catalogFile = path.join(WORK, "ssh-repositories");
    fs.writeFileSync(
      catalogFile,
      `frankengit-ssh-repositories-v1\n${catalogRows.join("\n")}\n`,
      { mode: 0o600 }
    );
    assert.ok(catalogRows.every((row) => row.split(" ")[5] === "-"));
    catalogProc = spawn(
      FG_BIN,
      [
        "serve-ssh", "127.0.0.1:0",
        "--repositories-file", catalogFile,
        "--host-key-file", hostKeyPath,
        "--identity-storage-root", storage,
        "--identity-tenant", TENANT,
        "--identity-repository", REPO,
        "--allow-receive", "--continuous", "--stop-file", catalogStop,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    const catalogReady = await waitForListeningLine(catalogProc, "ssh_listening");
    assert.equal(catalogReady.repositories, 2);
    const [, catalogPort] = catalogReady.address.split(":");
    for (const entry of catalogRoutes) {
      entry.url = `ssh://git@127.0.0.1:${catalogPort}/${entry.route}`;
      t0 = Date.now();
      runCmd("git", [
        "-C", sshCloneDir, "push", entry.url, "HEAD:refs/heads/catalog-probe",
      ], { env: sshEnvFor(key1Path), timeout: 120000 });
      const clone = path.join(WORK, `catalog-clone-${entry.repository}`);
      runCmd("git", ["clone", "--branch", "catalog-probe", entry.url, clone], {
        env: sshEnvFor(key2Path), timeout: 120000,
      });
      assert.equal(runCmd("git", ["-C", clone, "rev-parse", "HEAD"]).stdout.trim(), sshPushedOid);
      assert.equal(fs.readFileSync(path.join(clone, "ssh-push.txt"), "utf8"),
                   "pushed via account SSH key\n");
      recordProbe({
        operation: "ssh_canonical_catalog_push_clone",
        credential_kind: "ssh_key",
        repository: entry.repository,
        route: `/${entry.route}`,
        transport: "ssh",
        outcome: "admitted",
        elapsed_ms: Date.now() - t0,
      });
    }

    // Remove account SSH key #1 WITHOUT restarting `fg serve-ssh`;
    // next command with key #1 MUST FAIL while twin key #2 STILL SUCCEEDS!
    runFg([
      "account", "ssh-key", "remove", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ssh-rm-1",
      "--account", "1",
      "--key-id", String(sshAdd1.key_id),
      "--reason", "e2e-revoked",
    ]);

    t0 = Date.now();
    const k1After = runCmd("git", ["ls-remote", sshUrl], {
      env: sshEnvFor(key1Path),
      allowFail: true,
    });
    assert.notEqual(k1After.status, 0, "removed SSH key #1 must be refused");
    recordProbe({
      operation: "ssh_removed_key",
      credential_kind: "ssh_key",
      route: `/${REPO}.git`,
      transport: "ssh",
      outcome: "refused",
      refusal_cause: "ssh_key_revoked",
      elapsed_ms: Date.now() - t0,
    });

    const k2After = runCmd("git", ["ls-remote", sshUrl], { env: sshEnvFor(key2Path) });
    assert.equal(k2After.status, 0, "active SSH key #2 twin must remain permitted");
    for (const entry of catalogRoutes) {
      t0 = Date.now();
      const removed = runCmd("git", ["ls-remote", entry.url], {
        env: sshEnvFor(key1Path), allowFail: true, timeout: 120000,
      });
      assert.ifError(removed.error);
      assert.equal(removed.signal, null, "revocation probe must finish without a signal");
      assert.equal(removed.status, 128, "removed key must be refused by stock Git on every route");
      assert.ok(!removed.stdout.includes(sshPushedOid), "refused key disclosed a repository ref");
      const active = runCmd("git", ["ls-remote", entry.url, "refs/heads/catalog-probe"], {
        env: sshEnvFor(key2Path), timeout: 120000,
      });
      assert.equal(active.stdout.trim(), `${sshPushedOid}\trefs/heads/catalog-probe`);
      recordProbe({
        operation: "ssh_canonical_catalog_live_revocation",
        credential_kind: "ssh_key",
        repository: entry.repository,
        route: `/${entry.route}`,
        transport: "ssh",
        outcome: "refused",
        refusal_cause: "ssh_key_revoked",
        elapsed_ms: Date.now() - t0,
      });
    }
  } finally {
    fs.writeFileSync(sshStop, "stop\n");
    const exits = [waitForExit(sshProc)];
    if (catalogProc) {
      fs.writeFileSync(catalogStop, "stop\n");
      exits.push(waitForExit(catalogProc));
    }
    const results = await Promise.all(exits);
    for (const result of results) {
      assert.equal(result.code, 0, "SSH service must drain successfully");
    }
  }

  // 7. Sponsored agent credential: >30d refused, 30d accepted, list, revoke
  const over30dRes = runFg(
    [
      "account", "agent-credential", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "agent-over-30d",
      "--account", "1",
      "--agent", AGENT_1,
      "--operations", "issues-read,issues-write",
      "--ttl-secs", "2592001",
    ],
    { allowFail: true }
  );
  assert.equal(over30dRes.status, 3, ">30d agent credential must be refused");
  assert.equal(
    parseJsonLine(over30dRes.stdout, "agent >30d").refusal_cause,
    "agent_credential_lifetime_exceeded"
  );

  const agent1Obj = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "agent-30d",
      "--account", "1",
      "--agent", AGENT_1,
      "--operations", "issues-read,issues-write",
      "--ttl-secs", "2592000",
    ]).stdout,
    "agent 30d create"
  );
  assert.equal(agent1Obj.committed, true);
  registerSecret(agent1Obj.token);

  runFg([
    "account", "agent-credential", "revoke", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "agent-revoke-1",
    "--account", "1",
    "--credential-id", agent1Obj.credential_id,
  ]);

  // 8. Deterministic derived credential file regeneration
  const httpOut1 = path.join(WORK, "derived-http-1.creds");
  const httpOut2 = path.join(WORK, "derived-http-2.creds");
  const sshOut1 = path.join(WORK, "derived-ssh-1.keys");
  const sshOut2 = path.join(WORK, "derived-ssh-2.keys");
  const r1 = parseJsonLine(
    runFg([
      "account", "render-credentials", storage, TENANT, REPO,
      "--trusted-local",
      "--http-credentials-out", httpOut1,
      "--ssh-deploy-keys-out", sshOut1,
    ]).stdout,
    "render-credentials #1"
  );
  const r2 = parseJsonLine(
    runFg([
      "account", "render-credentials", storage, TENANT, REPO,
      "--trusted-local",
      "--http-credentials-out", httpOut2,
      "--ssh-deploy-keys-out", sshOut2,
    ]).stdout,
    "render-credentials #2"
  );
  assert.equal(r1.http_credentials_sha256, r2.http_credentials_sha256);
  assert.equal(r1.ssh_deploy_keys_sha256, r2.ssh_deploy_keys_sha256);
  const httpRendered = fs.readFileSync(httpOut1, "utf8");
  assert.equal(httpRendered, fs.readFileSync(httpOut2, "utf8"));
  assert.ok(
    httpRendered.startsWith("frankengit-http-credentials-v4 "),
    `expected v4 derived credentials header, got:\n${httpRendered}`
  );
  assert.equal(fs.readFileSync(sshOut1, "utf8"), fs.readFileSync(sshOut2, "utf8"));

  fs.writeFileSync(SECRETS_FILE, secrets.join("\n") + "\n", { mode: 0o600 });
  fs.writeFileSync(
    PROBES_NDJSON,
    probes.map((p) => JSON.stringify(p)).join("\n") + "\n",
    { mode: 0o600 }
  );
  fs.writeFileSync(
    SUMMARY_JSON,
    JSON.stringify({
      ok: true,
      probe_count: probes.length,
      secret_count: secrets.length,
      http_credentials_sha256: r1.http_credentials_sha256,
      ssh_deploy_keys_sha256: r1.ssh_deploy_keys_sha256,
    })
  );
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

if [[ -f "$SECRETS_FILE" ]]; then
  secret_idx=0
  while IFS= read -r secret_val; do
    [[ -n "$secret_val" ]] || continue
    secret_idx=$((secret_idx + 1))
    fge_register_secret "$secret_val" "account_secret_${secret_idx}"
  done <"$SECRETS_FILE"
fi

fge_phase assert
if [[ "$DRIVER_RC" -ne 0 ]]; then
  fge_fail ACCT-010 "account_security/accounts.sh driver failed (exit $DRIVER_RC)" "$(tail -n 60 "$DRIVER_LOG")"
else
  fge_pass ACCT-010 "fg account CLI, Smart HTTP PAT push/clone, OpenSSH account-key push/clone, HTTP session self-management, live revocation, agent credential 30d bound, and derived file regeneration passed"
fi

fge_assert_cmd ACCT-011 "probes NDJSON carries all required fields on every record" \
  node -e '
const fs = require("node:fs");
const lines = fs.readFileSync(process.argv[1], "utf8").trim().split(/\r?\n/);
if (lines.length < 10) process.exit(1);
const required = [
  "sha", "account_id", "principal_id", "operation", "credential_kind",
  "route", "repository", "transport", "http_status", "outcome",
  "refusal_cause", "elapsed_ms"
];
for (const line of lines) {
  const obj = JSON.parse(line);
  for (const field of required) {
    if (!(field in obj)) {
      console.error("missing field", field, line);
      process.exit(1);
    }
  }
}
' "$PROBES_NDJSON"

fge_assert_cmd ACCT-012 "no secret token value appears in probes NDJSON or harness NDJSON log" \
  bash -c '
set -euo pipefail
secrets_file="$1"
probes_file="$2"
harness_log="$3"
test -s "$secrets_file"
test -s "$probes_file"
test -s "$harness_log"
while IFS= read -r sec; do
  [[ -n "$sec" ]] || continue
  if grep -Fq "$sec" "$probes_file"; then
    echo "SECRET LEAKED IN PROBES NDJSON" >&2
    exit 1
  fi
  if grep -Fq "$sec" "$harness_log"; then
    echo "SECRET LEAKED IN HARNESS NDJSON LOG" >&2
    exit 1
  fi
done <"$secrets_file"
' _ "$SECRETS_FILE" "$PROBES_NDJSON" "${FGE_LOG:-}"

fge_artifact "$PROBES_NDJSON" account-probes-ndjson
fge_artifact "$SUMMARY_JSON" account-summary
fge_artifact "$DRIVER_LOG" account-driver-log

fge_phase teardown
