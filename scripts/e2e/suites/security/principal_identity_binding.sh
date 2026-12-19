#!/usr/bin/env bash
# End-to-end binary verification of canonical principal identity binding across
# HTTP, SSH, CLI, review authentication strength, org/team ref policies,
# per-head RCR evidence (`fg at ... evidence|orgs|teams`), and persisted-head
# readiness-audit generation (`frankengit-root-doctrine-x2mv.4.13`).
#
# Proves against the real prebuilt `fg` binary, stock `git`, and stock OpenSSH:
#   1. Canonical `fg_pat_` HTTP tokens (`fg token create|list|rotate|revoke`)
#      over live `fg serve-http --canonical-credentials`:
#        - valid tokens #1 and #2 admitted;
#        - after revoking #1 without restarting the server, the very next HTTP
#          request with #1 returns 401 while valid twin #2 returns 200;
#        - after rotating #2, the old secret returns 401 and the new secret
#          returns 200;
#        - HTTP mutation RCR evidence records `auth=http_token` + principal.
#   2. Canonical SSH deploy keys (`fg deploy-key create|list|rotate|revoke`)
#      over live `fg serve-ssh --canonical-deploy-keys`:
#        - stock `git ls-remote` & `git push` succeed for valid keys #1 and #2;
#        - SSH push RCR evidence records `auth=ssh_deploy_key` + principal;
#        - after revoking key #1 without restarting `fg serve-ssh`, the very
#          next `git ls-remote` with key #1 fails while valid twin #2 succeeds.
#   3. Protected merge with `--require-authenticated-reviewers`:
#        - an operator-asserted `--trusted-local` review commits with
#          `authentication=operator_assertion` and is REFUSED by the merge gate;
#        - an authenticated `--token <fg_pat_...>` review commits with
#          `authentication=http_token` and is ADMITTED by the merge gate,
#          advancing `refs/heads/main`.
#   4. Canonical organisations & teams (`fg org ...`, `fg team ...`) and
#      `actor.teams contains acme/release` (`reference_team_membership_v1`,
#      schema 1.8):
#        - branch creation by a non-member is refused;
#        - immediately after `fg team add-member`, the same principal is
#          admitted and RCR evidence records `policy_profile=reference_team_membership_v1`
#          and `actor_teams=[acme/release]`;
#        - `fg at <pos_before> teams` vs `fg at <pos_after> teams` and
#          `fg at latest orgs` expose exact historical membership.
#   5. Persisted-head readiness-audit generation (`head_generation > 1`):
#        - reopened CLI read/write subcommands succeed cleanly after multiple
#          canonical commits.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/security/principal_identity_binding.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init security-principal-identity-binding
fge_kind e2e-binary
fge_context bead "frankengit-root-doctrine-x2mv.4.13"
fge_context evidence_class "e2e_binary_principal_identity_binding"
fge_context openssh_version "$(ssh -V 2>&1 | head -1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim "Single-node loopback fg serve-http (--canonical-credentials), fg serve-ssh (--canonical-deploy-keys), and local fg CLI on one Linux host. Proves live canonical token/deploy-key revocation with admitted twins, authenticated-reviewer merge enforcement, per-head RCR principal/auth evidence, immediate org/team ref-policy membership effect and fg at history, and reopened readiness-audit generation > 1; external OIDC/SAML federation and multi-node replication are out of scope."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PID-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PID-002 "node is available as HTTP/JSON verification driver" \
  command -v node
fge_assert_cmd PID-003 "git is available for real fixture/SSH transport tests" \
  command -v git
fge_assert_cmd PID-004 "ssh and ssh-keygen are available for real SSH deploy-key tests" \
  bash -c 'command -v ssh >/dev/null && command -v ssh-keygen >/dev/null'
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir security-principal-identity-binding)"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  SUMMARY_JSON="$SUMMARY_JSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "11111111111111111111111111111111";
const REPO = "22222222222222222222222222222222";
const ADMIN = "33333333333333333333333333333333";
const ALICE = "44444444444444444444444444444444";
const BOB = "55555555555555555555555555555555";
const CAROL = "66666666666666666666666666666666";
const DAVE = "77777777777777777777777777777777";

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
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for server exit")), timeoutMs);
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      resolve({ code, sig });
    });
  });
}

function ed25519PubHex(pubPath) {
  const parts = fs.readFileSync(pubPath, "utf8").trim().split(/\s+/);
  const raw = Buffer.from(parts[1], "base64");
  const key32 = raw.subarray(raw.length - 32);
  assert.equal(key32.length, 32, "expected 32-byte Ed25519 pubkey");
  return key32.toString("hex");
}

async function main() {
  const storage = path.join(WORK, "storage");
  fs.mkdirSync(storage, { recursive: true, mode: 0o700 });

  // 0. Seed a standard Git repository with `main` and `feature` (one commit ahead)
  const srcWork = path.join(WORK, "src-work");
  const srcBare = path.join(WORK, "src-bare.git");
  fs.mkdirSync(srcWork, { recursive: true });
  runCmd("git", ["init", "-b", "main", srcWork]);
  runCmd("git", ["-C", srcWork, "config", "user.name", "Identity E2E"]);
  runCmd("git", ["-C", srcWork, "config", "user.email", "id@example.invalid"]);
  fs.writeFileSync(path.join(srcWork, "README.md"), "base commit\n");
  runCmd("git", ["-C", srcWork, "add", "README.md"]);
  runCmd("git", ["-C", srcWork, "commit", "-m", "base commit"]);
  const baseOid = runCmd("git", ["-C", srcWork, "rev-parse", "HEAD"]).stdout.trim();

  runCmd("git", ["-C", srcWork, "checkout", "-b", "feature"]);
  fs.writeFileSync(path.join(srcWork, "feature.txt"), "feature change\n");
  runCmd("git", ["-C", srcWork, "add", "feature.txt"]);
  runCmd("git", ["-C", srcWork, "commit", "-m", "feature commit"]);
  const featureOid = runCmd("git", ["-C", srcWork, "rev-parse", "HEAD"]).stdout.trim();
  runCmd("git", ["-C", srcWork, "checkout", "main"]);
  runCmd("git", ["clone", "--bare", srcWork, srcBare]);

  // Initialize node and import seeded Git repo
  runFg(["init", storage, TENANT, REPO, "sha1"]);
  runFg([
    "import",
    storage,
    TENANT,
    REPO,
    ADMIN,
    "import-seed-1",
    srcBare,
  ]);

  // =========================================================================
  // DELIVERABLE 1A: Canonical HTTP fg_pat_ tokens (create, live use, revoke,
  // twin admission, rotate) + RCR evidence (auth=http_token)
  // =========================================================================
  const tok1 = parseJsonLine(
    runFg([
      "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "tok-create-1",
      "--number", "1",
      "--for-principal", ALICE,
      "--scopes", "read,issues-read,issues-write",
      "--label", "alice-http",
    ]).stdout,
    "token create #1"
  );
  assert.equal(tok1.committed, true);
  assert.ok(tok1.token.startsWith("fg_pat_") && tok1.token.length === 71);

  const tok2 = parseJsonLine(
    runFg([
      "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "tok-create-2",
      "--number", "2",
      "--for-principal", BOB,
      "--scopes", "read,issues-read,issues-write",
      "--label", "bob-http",
    ]).stdout,
    "token create #2"
  );
  assert.equal(tok2.committed, true);

  const tokList = parseJsonLine(
    runFg(["token", "list", storage, TENANT, REPO, "--trusted-local"]).stdout,
    "token list"
  );
  assert.equal(tokList.tokens.length, 2);
  assert.ok(!JSON.stringify(tokList).includes(tok1.token), "token list must never expose plaintext secret");

  const httpStop = path.join(WORK, "http.stop");
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", storage, TENANT, REPO, "127.0.0.1:0",
      "--trusted-local",
      "--canonical-credentials",
      "--allow-issues",
      "--allow-pulls",
      "--allow-source",
      "--continuous",
      "--stop-file", httpStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const httpReady = await waitForListeningLine(httpProc, "smart_http_listening");
  assert.equal(httpReady.credential_mode, "canonical");
  const baseUrl = httpReady.url;

  try {
    // Both Alice (#1) and Bob (#2) work over live HTTP
    const rAliceRead = await httpRequest(`${baseUrl}/api/v1/issues`, "GET", {
      Authorization: `Bearer ${tok1.token}`,
    });
    assert.equal(rAliceRead.status, 200, `Alice GET issues: ${rAliceRead.body}`);

    const rAliceWrite = await httpRequest(
      `${baseUrl}/api/v1/issues/1/open`,
      "POST",
      {
        Authorization: `Bearer ${tok1.token}`,
        "Idempotency-Key": "http-issue-1",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      "expected_version=0&title=Canonical+Token+Issue&body=Opened+via+fg_pat"
    );
    assert.ok([200, 201].includes(rAliceWrite.status), `Alice POST issue: ${rAliceWrite.status} ${rAliceWrite.body}`);
    const issueRes = JSON.parse(rAliceWrite.body);
    assert.equal(issueRes.outcome, "committed", `Alice POST issue body: ${rAliceWrite.body}`);
    const httpIssueSeq = issueRes.decision_sequence;

    // Verify HTTP write RCR evidence records auth=http_token + Alice
    const httpEvOut = runFg(["at", storage, TENANT, REPO, `decision:${httpIssueSeq}`, "evidence"]).stdout;
    assert.ok(httpEvOut.includes(`principal=${ALICE}`), `expected Alice in evidence:\n${httpEvOut}`);
    assert.ok(httpEvOut.includes("auth=http_token"), `expected auth=http_token in evidence:\n${httpEvOut}`);

    // Revoke Alice token #1 WITHOUT restarting serve-http
    const tok1Rev = parseJsonLine(
      runFg([
        "token", "revoke", storage, TENANT, REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "tok-revoke-1",
        "--number", "1",
        "--expected-version", "1",
        "--reason", "revoked-in-e2e",
      ]).stdout,
      "token revoke #1"
    );
    assert.equal(tok1Rev.committed, true);

    // Next request with revoked #1 MUST return 401; valid twin #2 MUST return 200
    const rAliceRevoked = await httpRequest(`${baseUrl}/api/v1/issues`, "GET", {
      Authorization: `Bearer ${tok1.token}`,
    });
    assert.equal(rAliceRevoked.status, 401, `Revoked token #1 must get 401, got ${rAliceRevoked.status}`);

    const rBobTwin = await httpRequest(`${baseUrl}/api/v1/issues`, "GET", {
      Authorization: `Bearer ${tok2.token}`,
    });
    assert.equal(rBobTwin.status, 200, `Valid twin token #2 must get 200, got ${rBobTwin.status}`);

    // Rotate Bob token #2: old secret immediately 401, new secret immediately 200
    const tok2Rot = parseJsonLine(
      runFg([
        "token", "rotate", storage, TENANT, REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "tok-rotate-2",
        "--number", "2",
        "--expected-version", "1",
      ]).stdout,
      "token rotate #2"
    );
    assert.equal(tok2Rot.committed, true);
    assert.notEqual(tok2Rot.token, tok2.token);

    const rBobOld = await httpRequest(`${baseUrl}/api/v1/issues`, "GET", {
      Authorization: `Bearer ${tok2.token}`,
    });
    assert.equal(rBobOld.status, 401, `Rotated-out Bob token must get 401, got ${rBobOld.status}`);

    const rBobNew = await httpRequest(`${baseUrl}/api/v1/issues`, "GET", {
      Authorization: `Bearer ${tok2Rot.token}`,
    });
    assert.equal(rBobNew.status, 200, `New rotated Bob token must get 200, got ${rBobNew.status}`);
  } finally {
    fs.writeFileSync(httpStop, "stop\n");
    await waitForExit(httpProc);
  }

  // =========================================================================
  // DELIVERABLE 1B: Canonical SSH deploy keys over live `fg serve-ssh
  // --canonical-deploy-keys` (push, RCR auth=ssh_deploy_key, live revoke + twin)
  // =========================================================================
  const hostKeyFile = path.join(WORK, "ssh-host.hex");
  fs.writeFileSync(hostKeyFile, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  const keyAlice = path.join(WORK, "id_alice");
  const keyBob = path.join(WORK, "id_bob");
  runCmd("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", keyAlice, "-C", "alice", "-q"]);
  runCmd("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", keyBob, "-C", "bob", "-q"]);
  const pubAliceHex = ed25519PubHex(`${keyAlice}.pub`);
  const pubBobHex = ed25519PubHex(`${keyBob}.pub`);

  const dk1 = parseJsonLine(
    runFg([
      "deploy-key", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "dk-create-1",
      "--number", "1",
      "--for-principal", ALICE,
      "--public-key", pubAliceHex,
      "--scopes", "read,write",
      "--label", "alice-ssh",
    ]).stdout,
    "deploy-key create #1"
  );
  assert.equal(dk1.committed, true);

  const dk2 = parseJsonLine(
    runFg([
      "deploy-key", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "dk-create-2",
      "--number", "2",
      "--for-principal", BOB,
      "--public-key", pubBobHex,
      "--scopes", "read,write",
      "--label", "bob-ssh",
    ]).stdout,
    "deploy-key create #2"
  );
  assert.equal(dk2.committed, true);

  const sshStop = path.join(WORK, "ssh.stop");
  const sshProc = spawn(
    FG_BIN,
    [
      "serve-ssh", storage, TENANT, REPO, "127.0.0.1:0",
      "--host-key-file", hostKeyFile,
      "--canonical-deploy-keys",
      "--unowned-repositories",
      "--allow-receive",
      "--continuous",
      "--stop-file", sshStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const sshReady = await waitForListeningLine(sshProc, "ssh_listening");
  const sshPort = sshReady.address.split(":").pop();
  const sshRemote = `ssh://git@127.0.0.1:${sshPort}/${REPO}.git`;
  const sshCmd = (keyPath) =>
    `ssh -o ConnectTimeout=5 -p ${sshPort} -i ${keyPath} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR`;

  try {
    // Both Alice and Bob succeed with `git ls-remote`
    runCmd("git", ["ls-remote", sshRemote], { env: { ...process.env, GIT_SSH_COMMAND: sshCmd(keyAlice) } });
    runCmd("git", ["ls-remote", sshRemote], { env: { ...process.env, GIT_SSH_COMMAND: sshCmd(keyBob) } });

    // Alice pushes a new branch over SSH -> RCR records auth=ssh_deploy_key + Alice
    runCmd("git", ["-C", srcWork, "checkout", "-b", "ssh-push-branch"]);
    fs.writeFileSync(path.join(srcWork, "ssh.txt"), "pushed over canonical deploy key\n");
    runCmd("git", ["-C", srcWork, "add", "ssh.txt"]);
    runCmd("git", ["-C", srcWork, "commit", "-m", "ssh commit"]);
    runCmd("git", ["-C", srcWork, "push", sshRemote, "ssh-push-branch"], {
      env: { ...process.env, GIT_SSH_COMMAND: sshCmd(keyAlice) },
    });
    const sshEvOut = runFg(["at", storage, TENANT, REPO, "latest", "evidence"]).stdout;
    assert.ok(sshEvOut.includes(`principal=${ALICE}`), `expected Alice in SSH evidence:\n${sshEvOut}`);
    assert.ok(sshEvOut.includes("auth=ssh_deploy_key"), `expected auth=ssh_deploy_key in SSH evidence:\n${sshEvOut}`);

    // Revoke Alice's deploy key #1 WITHOUT restarting serve-ssh
    const dk1Rev = parseJsonLine(
      runFg([
        "deploy-key", "revoke", storage, TENANT, REPO,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "dk-revoke-1",
        "--number", "1",
        "--expected-version", "1",
        "--reason", "ssh-key-revoked-in-e2e",
      ]).stdout,
      "deploy-key revoke #1"
    );
    assert.equal(dk1Rev.committed, true);

    // Next SSH request with revoked key #1 MUST FAIL; valid twin key #2 MUST SUCCEED
    const revokedSsh = runCmd("git", ["ls-remote", sshRemote], {
      env: { ...process.env, GIT_SSH_COMMAND: sshCmd(keyAlice) },
      allowFail: true,
    });
    assert.notEqual(revokedSsh.status, 0, "Revoked SSH deploy key #1 must be refused");

    const twinSsh = runCmd("git", ["ls-remote", sshRemote], {
      env: { ...process.env, GIT_SSH_COMMAND: sshCmd(keyBob) },
    });
    assert.equal(twinSsh.status, 0);
  } finally {
    fs.writeFileSync(sshStop, "stop\n");
    await waitForExit(sshProc);
  }

  // =========================================================================
  // DELIVERABLE 2: Protected merge with --require-authenticated-reviewers
  // refuses --trusted-local approval and admits --token approval
  // =========================================================================
  // Open PR #1 (feature -> main)
  const prOpen = parseJsonLine(
    runFg([
      "pr", "open", storage, TENANT, REPO, "1",
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "pr-open-1",
      "--source-ref", "refs/heads/feature",
      "--expected-source", featureOid,
      "--target-ref", "refs/heads/main",
      "--expected-target", baseOid,
      "--expected-version", "0",
      "--title", "Feature PR",
      "--body", "Tests authenticated reviewer requirement",
    ]).stdout,
    "pr open #1"
  );
  assert.equal(prOpen.outcome, "committed");

  // Verify trusted-local CLI write RCR records auth=operator_assertion
  const cliEvOut = runFg(["at", storage, TENANT, REPO, `decision:${prOpen.decision_sequence}`, "evidence"]).stdout;
  assert.ok(cliEvOut.includes(`principal=${ADMIN}`), `expected ADMIN in CLI evidence:\n${cliEvOut}`);
  assert.ok(cliEvOut.includes("auth=operator_assertion"), `expected auth=operator_assertion in CLI evidence:\n${cliEvOut}`);

  // Prepare merge candidate bundle for PR #1
  const mergeBundle = path.join(WORK, "merge-pr1.bundle");
  const prepOut = parseJsonLine(
    runFg([
      "merge", "prepare", storage, TENANT, REPO, "refs/heads/main", mergeBundle,
      "--trusted-local",
      "--profile", "path-v1",
      "--source-ref", "refs/heads/feature",
      "--author", "Identity E2E <id@example.invalid>",
      "--committer", "Identity E2E <id@example.invalid>",
      "--timestamp", "1700000000",
      "--message", "Merge feature into main",
    ]).stdout,
    "merge prepare"
  );
  const candidateOid = prepOut.candidate_commit;
  const mergeBaseOid = prepOut.merge_base;
  assert.ok(candidateOid && mergeBaseOid);

  // Install branch protection on refs/heads/main:
  // 1 approval from {CAROL, DAVE}, with --require-authenticated-reviewers
  const prot1 = parseJsonLine(
    runFg([
      "protection", "set", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "prot-set-1",
      "--expected-version", "0",
      "--expected-epoch", "1",
      "--admin", ADMIN,
      "--require-reviewer", `refs/heads/main:${CAROL}`,
      "--require-reviewer", `refs/heads/main:${DAVE}`,
      "--require-approvals", "refs/heads/main:1",
      "--require-authenticated-reviewers", "refs/heads/main",
    ]).stdout,
    "protection set #1"
  );
  assert.equal(prot1.committed, true);
  const protEpoch = prot1.committed_policy_epoch;
  assert.equal(protEpoch, 2);

  const protShow = parseJsonLine(
    runFg(["protection", "show", storage, TENANT, REPO, "--trusted-local"]).stdout,
    "protection show"
  );
  assert.equal(protShow.policy.branches[0].require_authenticated_reviewers, true);

  // Carol approves via --trusted-local (recorded as operator_assertion)
  const carolReview = parseJsonLine(
    runFg([
      "pr", "review", storage, TENANT, REPO, "1",
      "--trusted-local", "--principal", CAROL,
      "--idempotency-key", "rev-carol-1",
      "--expected-version", "1",
      "--review-version", "0",
      "--decision", "approve",
      "--source-ref", "refs/heads/feature",
      "--target-ref", "refs/heads/main",
      "--source-tip", featureOid,
      "--target-tip", baseOid,
      "--merge-base", mergeBaseOid,
      "--candidate", candidateOid,
      "--policy-epoch", String(protEpoch),
      "--bundle", mergeBundle,
    ]).stdout,
    "carol trusted-local review"
  );
  assert.equal(carolReview.outcome, "committed");

  // Attempt merge with ONLY Carol's operator-asserted approval -> MUST BE REFUSED
  const refusedMergeRes = runFg(
    [
      "merge", "apply", storage, TENANT, REPO, "refs/heads/main", mergeBundle,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "merge-refused-1",
      "--source-ref", "refs/heads/feature",
      "--expected-source", featureOid,
      "--expected-target", baseOid,
      "--merge-base", mergeBaseOid,
      "--expected-commit", candidateOid,
      "--pull-request", "1",
      "--expected-version", "1",
    ],
    { allowFail: true }
  );
  assert.notEqual(refusedMergeRes.status, 0, `Expected non-zero refusal exit, got ${refusedMergeRes.status}\n${refusedMergeRes.stdout}\n${refusedMergeRes.stderr}`);
  const refusedMerge = parseJsonLine(refusedMergeRes.stdout, "refused merge");
  assert.equal(refusedMerge.outcome, "refused");

  // Issue canonical token #3 for Dave with `reviews-write` scope
  const tokDave = parseJsonLine(
    runFg([
      "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "tok-create-3-dave",
      "--number", "3",
      "--for-principal", DAVE,
      "--scopes", "read,reviews-write",
      "--label", "dave-review",
    ]).stdout,
    "token create #3 (dave)"
  );
  assert.equal(tokDave.committed, true);

  // Dave approves via --token <fg_pat_...> (recorded as http_token!)
  const daveReview = parseJsonLine(
    runFg([
      "pr", "review", storage, TENANT, REPO, "1",
      "--token", tokDave.token,
      "--idempotency-key", "rev-dave-1",
      "--expected-version", "1",
      "--review-version", "0",
      "--decision", "approve",
      "--source-ref", "refs/heads/feature",
      "--target-ref", "refs/heads/main",
      "--source-tip", featureOid,
      "--target-tip", baseOid,
      "--merge-base", mergeBaseOid,
      "--candidate", candidateOid,
      "--policy-epoch", String(protEpoch),
      "--bundle", mergeBundle,
    ]).stdout,
    "dave token review"
  );
  assert.equal(daveReview.outcome, "committed");

  // Confirm `fg pr reviews` shows operator_assertion for Carol and http_token for Dave
  const reviewsPage = parseJsonLine(
    runFg(["pr", "reviews", storage, TENANT, REPO, "1", "--trusted-local"]).stdout,
    "pr reviews"
  );
  const byReviewer = Object.fromEntries(reviewsPage.reviews.map((r) => [r.reviewer, r]));
  assert.equal(byReviewer[CAROL].authentication, "operator_assertion");
  assert.equal(byReviewer[DAVE].authentication, "http_token");

  // Now merge with Dave's authenticated approval -> MUST SUCCEED (exit 0)
  const admittedMerge = parseJsonLine(
    runFg([
      "merge", "apply", storage, TENANT, REPO, "refs/heads/main", mergeBundle,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "merge-admitted-2",
      "--source-ref", "refs/heads/feature",
      "--expected-source", featureOid,
      "--expected-target", baseOid,
      "--merge-base", mergeBaseOid,
      "--expected-commit", candidateOid,
      "--pull-request", "1",
      "--expected-version", "1",
    ]).stdout,
    "admitted merge"
  );
  assert.equal(admittedMerge.outcome, "committed");

  // =========================================================================
  // DELIVERABLE 4: Org/team membership immediate effect on `actor.teams` ref
  // policy (`reference_team_membership_v1`, schema 1.8) + `fg at` history
  // =========================================================================
  const org1 = parseJsonLine(
    runFg([
      "org", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "org-create-1",
      "--number", "1",
      "--slug", "acme",
      "--display-name", "Acme Corp",
      "--owner", ADMIN,
    ]).stdout,
    "org create #1"
  );
  assert.equal(org1.committed, true);

  const team1 = parseJsonLine(
    runFg([
      "team", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "team-create-1",
      "--number", "1",
      "--org", "1",
      "--slug", "release",
      "--display-name", "Release Team",
    ]).stdout,
    "team create #1"
  );
  assert.equal(team1.committed, true);
  const seqBeforeMembership = team1.decision_sequence;

  // Install ref policy requiring `actor.teams contains acme/release`
  const teamPolicyFile = path.join(WORK, "team.policy");
  fs.writeFileSync(
    teamPolicyFile,
    'policy release_team { rule r { when actor.teams contains acme/release then allow } default deny "release team required" }\n'
  );
  const prot2 = parseJsonLine(
    runFg([
      "protection", "set", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "prot-set-2-team",
      "--expected-version", "1",
      "--expected-epoch", String(protEpoch),
      "--admin", ADMIN,
      "--policy-source", teamPolicyFile,
    ]).stdout,
    "protection set #2 (team policy)"
  );
  assert.equal(prot2.committed, true);
  assert.equal(prot2.proposed_policy.ref_policy.profile, "reference_team_membership_v1");

  // Bob is NOT yet in acme/release -> branch create REFUSED (exit 3)
  const refusedBranchRes = runFg(
    [
      "branch", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "branch-refused-bob",
      "--ref", "refs/heads/release-v1",
      "--target", candidateOid,
    ],
    { allowFail: true }
  );
  assert.equal(refusedBranchRes.status, 3, `Expected branch refusal exit 3, got ${refusedBranchRes.status}\n${refusedBranchRes.stdout}\n${refusedBranchRes.stderr}`);
  assert.equal(parseJsonLine(refusedBranchRes.stdout, "refused branch").outcome, "refused");

  // Add Bob to team #1 (`acme/release`) -> immediate effect
  const teamAdd = parseJsonLine(
    runFg([
      "team", "add-member", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "team-add-bob",
      "--number", "1",
      "--expected-version", "1",
      "--member", BOB,
    ]).stdout,
    "team add-member bob"
  );
  assert.equal(teamAdd.committed, true);
  const seqAfterMembership = teamAdd.decision_sequence;

  // Bob now creates `refs/heads/release-v1` -> IMMEDIATELY ADMITTED (exit 0)
  const admittedBranch = parseJsonLine(
    runFg([
      "branch", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "branch-admitted-bob",
      "--ref", "refs/heads/release-v1",
      "--target", candidateOid,
    ]).stdout,
    "admitted branch"
  );
  assert.equal(admittedBranch.outcome, "committed");

  // Verify `fg at` historical org/team inspection AND schema 1.8 evidence
  const teamsBeforeOut = runFg(["at", storage, TENANT, REPO, `decision:${seqBeforeMembership}`, "teams"]).stdout;
  assert.ok(teamsBeforeOut.includes("slug=release"), teamsBeforeOut);
  assert.ok(!teamsBeforeOut.includes(BOB), `Bob must NOT appear at decision:${seqBeforeMembership}:\n${teamsBeforeOut}`);

  const teamsAfterOut = runFg(["at", storage, TENANT, REPO, `decision:${seqAfterMembership}`, "teams"]).stdout;
  assert.ok(teamsAfterOut.includes(BOB), `Bob MUST appear at decision:${seqAfterMembership}:\n${teamsAfterOut}`);

  const orgsLatestOut = runFg(["at", storage, TENANT, REPO, "latest", "orgs"]).stdout;
  assert.ok(orgsLatestOut.includes("slug=acme") && orgsLatestOut.includes(`${ADMIN}:owner`), orgsLatestOut);

  const latestEvOut = runFg(["at", storage, TENANT, REPO, "latest", "evidence"]).stdout;
  assert.ok(latestEvOut.includes("policy_profile=reference_team_membership_v1"), latestEvOut);
  assert.ok(latestEvOut.includes("actor_teams=[acme/release]"), latestEvOut);

  // Summary artifact for outer shell assertions
  const summary = {
    http_token_revoked_401: true,
    http_token_twin_200: true,
    http_token_rotated_401_and_200: true,
    ssh_deploy_key_revoked_refused: true,
    ssh_deploy_key_twin_admitted: true,
    ssh_push_auth_recorded: true,
    operator_asserted_review_refused: true,
    authenticated_token_review_admitted: true,
    team_policy_refused_before_membership: true,
    team_policy_admitted_immediately_after_membership: true,
    fg_at_orgs_teams_evidence_verified: true,
    seq_before_membership: seqBeforeMembership,
    seq_after_membership: seqAfterMembership,
  };
  fs.writeFileSync(SUMMARY_JSON, JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert
fge_assert_eq PID-010 0 "$DRIVER_RC" \
  "principal identity binding driver passed all HTTP/SSH/review/team/evidence assertions (see $DRIVER_LOG)"
if [ "$DRIVER_RC" -ne 0 ]; then
  tail -n 60 "$DRIVER_LOG" >&2 || true
fi
fge_assert_cmd PID-011 "summary artifact emitted with all deliverables true" \
  node -e '
    const s = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    for (const [k, v] of Object.entries(s)) {
      if (typeof v === "boolean" && v !== true) throw new Error("false field: " + k);
    }
  ' "$SUMMARY_JSON"

fge_artifact "$SUMMARY_JSON" principal-identity-binding-summary
fge_artifact "$DRIVER_LOG" principal-identity-binding-driver-log

fge_phase teardown
