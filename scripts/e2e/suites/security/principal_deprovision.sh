#!/usr/bin/env bash
# End-to-end real-binary verification of single-operation principal
# deprovisioning fan-out, external-subject 1:1 link table, typed containment
# failure, idempotent receipt replay, and membership-only reactivation
# (`frankengit-epic-zy8q.69`).
#
# Drives the real prebuilt `fg` binary, real stock `git`, real OpenSSH
# (`ssh-keygen` + `ssh`), live `fg serve-http --repositories-file`, and live
# `fg serve-ssh --canonical-deploy-keys --deploy-keys-file`.
#
# Emits structured NDJSON probe rows with every required log field:
#   sha, principal, credential_kind, credential_id_digest, stage, receipt_id,
#   revoked_at, first_refused_at, outcome, refusal_cause, elapsed_ms
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/security/principal_deprovision.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init security-principal-deprovision
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.69"
fge_context evidence_class "e2e_binary_principal_deprovision"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Single-node loopback fg principal CLI, fg serve-http (--repositories-file + --identity-storage-root), and fg serve-ssh (--canonical-deploy-keys + --deploy-keys-file) with real stock git and OpenSSH on one Linux host. Verifies canonical 1:1 external-subject link table, single-operation deprovision fan-out across every credential & membership kind (including planted orphan canonical and file-only credentials), immediate refusal on the very next HTTP/SSH/agent request paired with an unaffected control principal, idempotent receipt replay, typed containment failure on unwritable derived file, and membership-only reactivation. External SCIM/OIDC/SAML sidecars belong to frankengit-epic-zy8q.63 and frankengit-epic-zy8q.64."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PD-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PD-002 "node is available as E2E orchestration driver" \
  command -v node
fge_assert_cmd PD-003 "git is available for stock git ls-remote over HTTP and SSH" \
  command -v git
fge_assert_cmd PD-004 "ssh and ssh-keygen are available for OpenSSH verification" \
  bash -c 'command -v ssh >/dev/null && command -v ssh-keygen >/dev/null'
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir security-principal-deprovision)"
PROBES_NDJSON="$WORK/probes.ndjson"
SUMMARY_JSON="$WORK/summary.json"
DRIVER_LOG="$WORK/driver.log"
GIT_SHA="$(fge__git_revision "$REPO_ROOT")"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  PROBES_NDJSON="$PROBES_NDJSON" \
  SUMMARY_JSON="$SUMMARY_JSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const PROBES_NDJSON = process.env.PROBES_NDJSON;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "19191919191919191919191919191919";
const REPO = "29292929292929292929292929292929";
const ADMIN = "31313131313131313131313131313131";
const ALICE = "41414141414141414141414141414141";
const BOB = "42424242424242424242424242424242";
const CAROL = "43434343434343434343434343434343";
const AGENT_ALICE = "51515151515151515151515151515151";
const AGENT_BOB = "52525252525252525252525252525252";
const ROUTE = "/acme/repo.git";

const probeRows = [];
function logProbe(row) {
  const full = {
    sha: GIT_SHA,
    principal: row.principal,
    credential_kind: row.credential_kind,
    credential_id_digest: row.credential_id_digest,
    stage: row.stage,
    receipt_id: row.receipt_id ?? null,
    revoked_at: row.revoked_at ?? null,
    first_refused_at: row.first_refused_at ?? null,
    outcome: row.outcome,
    refusal_cause: row.refusal_cause ?? null,
    elapsed_ms: row.elapsed_ms,
  };
  probeRows.push(full);
  fs.appendFileSync(PROBES_NDJSON, JSON.stringify(full) + "\n");
}

function sha256Hex(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0", ...(opts.env || {}) },
    ...opts,
  });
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

function parseJsonLine(text, label) {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("{"));
  assert.ok(lines.length > 0, `${label}: expected JSON line, got:\n${text}`);
  return JSON.parse(lines[lines.length - 1]);
}

function extractEd25519Hex(pubLine) {
  const parts = pubLine.trim().split(/\s+/);
  assert.equal(parts[0], "ssh-ed25519", `expected ssh-ed25519 key, got ${pubLine}`);
  const blob = Buffer.from(parts[1], "base64");
  assert.equal(blob.length, 51, `unexpected ssh-ed25519 blob len=${blob.length}`);
  return blob.subarray(blob.length - 32).toString("hex");
}

function makeEd25519Keypair(name) {
  const privPath = path.join(WORK, name);
  runCmd("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", privPath, "-q"]);
  const pubLine = fs.readFileSync(`${privPath}.pub`, "utf8").trim();
  const rawHex = extractEd25519Hex(pubLine);
  const digest = sha256Hex(Buffer.from(rawHex, "hex"));
  return { privPath, pubLine, rawHex, digest };
}

function rawHttp({ port, method, target, bearer }) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const lines = [
      `${method} ${target} HTTP/1.1`,
      `Host: 127.0.0.1:${port}`,
      ...(bearer ? [`Authorization: Bearer ${bearer}`] : []),
      "Content-Length: 0",
      "Connection: close",
    ];
    const reqBuf = Buffer.from(lines.join("\r\n") + "\r\n\r\n", "utf8");
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => sock.write(reqBuf));
    const chunks = [];
    sock.setTimeout(15000);
    sock.on("data", (c) => chunks.push(c));
    sock.on("end", () => {
      const raw = Buffer.concat(chunks);
      const elapsed_ms = Date.now() - started;
      const sep = raw.indexOf("\r\n\r\n");
      const head = (sep >= 0 ? raw.subarray(0, sep) : raw).toString("utf8");
      const body = (sep >= 0 ? raw.subarray(sep + 4) : Buffer.alloc(0)).toString("utf8");
      const status = Number.parseInt((head.split("\r\n")[0] || "").split(" ")[1] || "0", 10) || 0;
      resolve({ status, body, elapsed_ms });
    });
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error(`HTTP timeout on ${method} ${target}`));
    });
    sock.on("error", reject);
  });
}

function waitForListening(child, expectedType, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    let outBuf = "";
    let errBuf = "";
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${expectedType}\nOUT:\n${outBuf}\nERR:\n${errBuf}`));
    }, timeoutMs);
    const scan = () => {
      for (const line of (outBuf + "\n" + errBuf).split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const obj = JSON.parse(trimmed);
          if (obj.type === expectedType) {
            clearTimeout(timer);
            resolve(obj);
            return;
          }
        } catch (_) {}
      }
    };
    child.stdout.on("data", (d) => {
      outBuf += d.toString("utf8");
      scan();
    });
    child.stderr.on("data", (d) => {
      errBuf += d.toString("utf8");
      scan();
    });
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`Server exited early code=${code} sig=${sig}\nOUT:\n${outBuf}\nERR:\n${errBuf}`));
    });
  });
}

function waitForExit(child, label, timeoutMs = 15000) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({ code: child.exitCode, sig: child.signalCode });
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try { child.kill("SIGTERM"); } catch (_) {}
      reject(new Error(`Timed out waiting for ${label} exit`));
    }, timeoutMs);
    child.on("exit", (code, sig) => {
      clearTimeout(timer);
      resolve({ code, sig });
    });
  });
}

function sshEnvFor(keyPath) {
  return {
    ...process.env,
    GIT_SSH_COMMAND: `ssh -i ${keyPath} -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes`,
  };
}

function gitHttpLsRemote(port, bearer) {
  const started = Date.now();
  const helper = path.join(WORK, `cred-${crypto.randomBytes(6).toString("hex")}.sh`);
  fs.writeFileSync(
    helper,
    `#!/usr/bin/env bash\necho "username=x-access-token"\necho "password=${bearer}"\n`,
    { mode: 0o700 }
  );
  const res = runCmd(
    "git",
    ["-c", `credential.helper=${helper}`, "ls-remote", `http://127.0.0.1:${port}${ROUTE}`],
    { allowFail: true }
  );
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, elapsed_ms: Date.now() - started };
}

function gitSshLsRemote(sshPort, keyPath) {
  const started = Date.now();
  const res = runCmd(
    "git",
    ["ls-remote", `ssh://git@127.0.0.1:${sshPort}/${REPO}.git`],
    { env: sshEnvFor(keyPath), allowFail: true }
  );
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, elapsed_ms: Date.now() - started };
}

async function main() {
  const storage = path.join(WORK, "storage");
  fs.mkdirSync(storage, { recursive: true, mode: 0o700 });

  // 0. Seed a real Git commit and import it into `fg`.
  const seedWork = path.join(WORK, "seed-work");
  const seedBare = path.join(WORK, "seed-bare.git");
  fs.mkdirSync(seedWork, { recursive: true });
  runCmd("git", ["init", "-b", "main", seedWork]);
  runCmd("git", ["-C", seedWork, "config", "user.name", "Deprov E2E"]);
  runCmd("git", ["-C", seedWork, "config", "user.email", "deprov@example.invalid"]);
  fs.writeFileSync(path.join(seedWork, "README.md"), "principal deprovision e2e seed\n");
  runCmd("git", ["-C", seedWork, "add", "README.md"]);
  runCmd("git", ["-C", seedWork, "commit", "-m", "initial seed"]);
  runCmd("git", ["clone", "--bare", seedWork, seedBare]);

  runFg(["init", storage, TENANT, REPO, "sha1"]);
  runFg(["import", storage, TENANT, REPO, ADMIN, "import-seed-1", seedBare]);
  const docOut = runFg(["doctor", storage, TENANT, REPO]).stdout;
  const incMatch = docOut.match(/repository_incarnation=([0-9a-f]{32})/);
  assert.ok(incMatch, `could not extract repository_incarnation from fg doctor:\n${docOut}`);
  const incarnation = incMatch[1];

  // 1. Canonical 1:1 External-Subject Link Table checks via `fg principal link|resolve-subject|unlink`.
  const issuer = "https://idp.example.test/realms/acme";
  let t0 = Date.now();
  const linkAlice = parseJsonLine(
    runFg([
      "principal", "link", storage, TENANT, REPO, ALICE,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ext-link-alice-1",
      "--issuer", issuer, "--subject", "sub-alice-001", "--json",
    ]).stdout,
    "principal link alice"
  );
  assert.equal(linkAlice.principal, ALICE);
  logProbe({
    principal: ALICE,
    credential_kind: "external_subject_link",
    credential_id_digest: sha256Hex(`${issuer}|sub-alice-001`),
    stage: "link_table",
    outcome: "admitted",
    elapsed_ms: Date.now() - t0,
  });

  const resolvedAlice = parseJsonLine(
    runFg([
      "principal", "resolve-subject", storage, TENANT, REPO,
      "--trusted-local", "--issuer", issuer, "--subject", "sub-alice-001", "--json",
    ]).stdout,
    "resolve-subject alice"
  );
  assert.equal(resolvedAlice.found, true);
  assert.equal(resolvedAlice.principal, ALICE);

  // Second subject claiming already-linked ALICE -> refused (exit 3, principal_already_linked).
  t0 = Date.now();
  const dupPrincipalRes = runFg(
    [
      "principal", "link", storage, TENANT, REPO, ALICE,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ext-link-alice-dup",
      "--issuer", issuer, "--subject", "sub-alice-002", "--json",
    ],
    { allowFail: true }
  );
  assert.equal(dupPrincipalRes.status, 3, "duplicate principal link must refuse with exit 3");
  const dupPrincipalErr = parseJsonLine(dupPrincipalRes.stderr, "dup principal link");
  assert.equal(dupPrincipalErr.refusal_cause, "principal_already_linked");
  logProbe({
    principal: ALICE,
    credential_kind: "external_subject_link",
    credential_id_digest: sha256Hex(`${issuer}|sub-alice-002`),
    stage: "link_table_conflict",
    outcome: "refused",
    refusal_cause: dupPrincipalErr.refusal_cause,
    elapsed_ms: Date.now() - t0,
  });

  // Already-linked subject claiming BOB -> refused (exit 3, subject_already_linked).
  t0 = Date.now();
  const dupSubRes = runFg(
    [
      "principal", "link", storage, TENANT, REPO, BOB,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ext-link-bob-steal",
      "--issuer", issuer, "--subject", "sub-alice-001", "--json",
    ],
    { allowFail: true }
  );
  assert.equal(dupSubRes.status, 3, "duplicate subject link must refuse with exit 3");
  const dupSubErr = parseJsonLine(dupSubRes.stderr, "dup subject link");
  assert.equal(dupSubErr.refusal_cause, "subject_already_linked");
  logProbe({
    principal: BOB,
    credential_kind: "external_subject_link",
    credential_id_digest: sha256Hex(`${issuer}|sub-alice-001`),
    stage: "link_table_conflict",
    outcome: "refused",
    refusal_cause: dupSubErr.refusal_cause,
    elapsed_ms: Date.now() - t0,
  });

  // Explicit unlink + fresh re-link succeeds.
  runFg([
    "principal", "unlink", storage, TENANT, REPO, ALICE,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "ext-unlink-alice-1",
    "--reason", "e2e rotation", "--json",
  ]);
  const resolvedAfterUnlink = parseJsonLine(
    runFg([
      "principal", "resolve-subject", storage, TENANT, REPO,
      "--trusted-local", "--issuer", issuer, "--subject", "sub-alice-001", "--json",
    ]).stdout,
    "resolve-subject after unlink"
  );
  assert.equal(resolvedAfterUnlink.found, false);
  runFg([
    "principal", "link", storage, TENANT, REPO, ALICE,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "ext-link-alice-relinked",
    "--issuer", issuer, "--subject", "sub-alice-v2", "--json",
  ]);

  // 2. Provision accounts, repository privacy + collaborators, org, team, and EVERY credential kind for ALICE & BOB.
  for (const [num, principal, handle] of [
    ["1", ADMIN, "admin"],
    ["2", ALICE, "alice"],
    ["3", BOB, "bob"],
  ]) {
    runFg([
      "account", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", `acct-create-${num}`,
      "--number", num,
      "--account-principal", principal,
      "--handle", handle,
    ]);
  }
  runFg([
    "account", "repo", "assign", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "repo-own-1",
    "--account", "1", "--repo-id", REPO, "--route", ROUTE,
  ]);
  runFg([
    "account", "repo", "set-visibility", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "repo-vis-private",
    "--repo-id", REPO, "--visibility", "private",
  ]);
  runFg([
    "account", "repo", "grant-collaborator", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "collab-alice",
    "--repo-id", REPO, "--account", "2", "--permission", "write",
  ]);
  runFg([
    "account", "repo", "grant-collaborator", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "collab-bob",
    "--repo-id", REPO, "--account", "3", "--permission", "write",
  ]);

  // Org #1 + Team #1 containing both ALICE and BOB.
  runFg([
    "org", "create", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "org-1-create",
    "--number", "1", "--slug", "acme", "--display-name", "Acme",
    "--owner", ADMIN,
  ]);
  runFg([
    "org", "add-member", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "org-1-alice",
    "--number", "1", "--expected-version", "1",
    "--member", ALICE, "--role", "member",
  ]);
  runFg([
    "org", "add-member", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "org-1-bob",
    "--number", "1", "--expected-version", "2",
    "--member", BOB, "--role", "member",
  ]);
  runFg([
    "team", "create", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "team-1-create",
    "--number", "1", "--org", "1", "--slug", "core", "--display-name", "Core",
    "--member", ALICE, "--member", BOB,
  ]);

  // Sessions
  const aliceSes = parseJsonLine(
    runFg([
      "account", "session", "start", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ses-alice", "--account", "2", "--ttl-secs", "3600", "--label", "alice-ses",
    ]).stdout,
    "alice session"
  );
  const bobSes = parseJsonLine(
    runFg([
      "account", "session", "start", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "ses-bob", "--account", "3", "--ttl-secs", "3600", "--label", "bob-ses",
    ]).stdout,
    "bob session"
  );

  // Account PATs
  const alicePat = parseJsonLine(
    runFg([
      "account", "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "pat-alice", "--account", "2", "--number", "1",
      "--scopes", "read,receive,issues-read", "--label", "alice-pat",
    ]).stdout,
    "alice pat"
  );
  const bobPat = parseJsonLine(
    runFg([
      "account", "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "pat-bob", "--account", "3", "--number", "2",
      "--scopes", "read,receive,issues-read", "--label", "bob-pat",
    ]).stdout,
    "bob pat"
  );

  // Standalone / orphan canonical PATs (numbers 50 & 51)
  const aliceOrphanPat = parseJsonLine(
    runFg([
      "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "orphan-pat-alice", "--number", "50",
      "--for-principal", ALICE, "--scopes", "read", "--label", "orphan-alice-pat",
    ]).stdout,
    "orphan pat alice"
  );
  const bobOrphanPat = parseJsonLine(
    runFg([
      "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "orphan-pat-bob", "--number", "51",
      "--for-principal", BOB, "--scopes", "read", "--label", "orphan-bob-pat",
    ]).stdout,
    "orphan pat bob"
  );

  // Sponsored Agent Credentials (signed by sponsor account principal)
  const aliceAgent = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ALICE,
      "--idempotency-key", "agent-alice", "--account", "2",
      "--agent", AGENT_ALICE, "--operations", "issues-read,issues-write,source-read", "--ttl-secs", "3600",
    ]).stdout,
    "alice agent cred"
  );
  const bobAgent = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", BOB,
      "--idempotency-key", "agent-bob", "--account", "3",
      "--agent", AGENT_BOB, "--operations", "issues-read,issues-write,source-read", "--ttl-secs", "3600",
    ]).stdout,
    "bob agent cred"
  );

  // Real OpenSSH Ed25519 keys for Account SSH, Orphan Canonical Deploy Key, and Planted File-Only SSH Key.
  const aliceAcctSsh = makeEd25519Keypair("alice_acct_ssh");
  const bobAcctSsh = makeEd25519Keypair("bob_acct_ssh");
  const aliceOrphanDk = makeEd25519Keypair("alice_orphan_dk");
  const bobOrphanDk = makeEd25519Keypair("bob_orphan_dk");
  const aliceFileSsh = makeEd25519Keypair("alice_file_ssh");
  const bobFileSsh = makeEd25519Keypair("bob_file_ssh");

  runFg([
    "account", "ssh-key", "add", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "ssh-alice", "--account", "2",
    "--public-key", aliceAcctSsh.pubLine, "--label", "alice-ssh",
  ]);
  runFg([
    "account", "ssh-key", "add", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "ssh-bob", "--account", "3",
    "--public-key", bobAcctSsh.pubLine, "--label", "bob-ssh",
  ]);
  runFg([
    "deploy-key", "create", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "dk-orphan-alice", "--number", "60",
    "--for-principal", ALICE, "--public-key", aliceOrphanDk.rawHex,
    "--scopes", "read,write", "--label", "orphan-alice-dk",
  ]);
  runFg([
    "deploy-key", "create", storage, TENANT, REPO,
    "--trusted-local", "--principal", ADMIN,
    "--idempotency-key", "dk-orphan-bob", "--number", "61",
    "--for-principal", BOB, "--public-key", bobOrphanDk.rawHex,
    "--scopes", "read,write", "--label", "orphan-bob-dk",
  ]);

  // Planted orphan file-only HTTP tokens and SSH deploy keys!
  const aliceFileHttpTok = "a9".repeat(32);
  const bobFileHttpTok = "b9".repeat(32);
  const httpCredsPath = path.join(WORK, "http.creds");
  fs.writeFileSync(
    httpCredsPath,
    [
      `frankengit-http-credentials-v4 ${TENANT} ${REPO} ${incarnation}`,
      `${sha256Hex(aliceFileHttpTok)} ${ALICE} read all token never`,
      `${sha256Hex(bobFileHttpTok)} ${BOB} read all token never`,
      "",
    ].join("\n"),
    { mode: 0o600 }
  );
  const sshKeysPath = path.join(WORK, "ssh.keys");
  fs.writeFileSync(
    sshKeysPath,
    [
      "frankengit-ssh-deploy-keys-v2",
      `${aliceFileSsh.rawHex} ${ALICE} read,write all`,
      `${bobFileSsh.rawHex} ${BOB} read,write all`,
      "",
    ].join("\n"),
    { mode: 0o600 }
  );
  const catalogPath = path.join(WORK, "http.catalog");
  fs.writeFileSync(
    catalogPath,
    [
      "frankengit-http-repositories-v1",
      `${ROUTE} ${storage} ${TENANT} ${REPO} ${incarnation} ${httpCredsPath} receive,issues,outcomes,pulls,source -`,
      "",
    ].join("\n"),
    { mode: 0o600 }
  );

  const hostKeyPath = path.join(WORK, "host_ed25519.hex");
  fs.writeFileSync(
    hostKeyPath,
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    { mode: 0o600 }
  );

  // 3. Start LIVE `fg serve-http --repositories-file` AND LIVE `fg serve-ssh --canonical-deploy-keys --deploy-keys-file`.
  const httpStop = path.join(WORK, "http.stop");
  const sshStop = path.join(WORK, "ssh.stop");
  const httpProc = spawn(
    FG_BIN,
    [
      "serve-http", "127.0.0.1:0",
      "--trusted-local",
      "--repositories-file", catalogPath,
      "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
      "--identity-storage-root", storage,
      "--identity-tenant", TENANT,
      "--identity-repository", REPO,
      "--continuous", "--stop-file", httpStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  const sshProc = spawn(
    FG_BIN,
    [
      "serve-ssh", storage, TENANT, REPO, "127.0.0.1:0",
      "--identity-storage-root", storage,
      "--identity-tenant", TENANT,
      "--identity-repository", REPO,
      "--host-key-file", hostKeyPath,
      "--canonical-deploy-keys",
      "--deploy-keys-file", sshKeysPath,
      "--allow-receive",
      "--continuous", "--stop-file", sshStop,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  try {
    const httpReady = await waitForListening(httpProc, "smart_http_listening");
    const httpPort = Number.parseInt(httpReady.address.split(":")[1], 10);
    const sshReady = await waitForListening(sshProc, "ssh_listening");
    const sshPort = Number.parseInt(sshReady.address.split(":")[1], 10);

    // Helper: probe all credential kinds for one principal at a given stage.
    async function probeAll(principal, creds, stage, receiptMeta, expectAdmitted) {
      const checkHttp = async (kind, digest, target, token) => {
        const res = await rawHttp({ port: httpPort, method: "GET", target, bearer: token });
        const nowUnix = Math.floor(Date.now() / 1000);
        if (expectAdmitted) {
          assert.equal(res.status, 200, `${stage} ${principal} ${kind}: expected 200 got ${res.status}: ${res.body}`);
          logProbe({
            principal,
            credential_kind: kind,
            credential_id_digest: digest,
            stage,
            receipt_id: receiptMeta?.receipt_id ?? null,
            revoked_at: receiptMeta?.revoked_at ?? null,
            first_refused_at: null,
            outcome: "admitted",
            elapsed_ms: res.elapsed_ms,
          });
        } else {
          assert.equal(res.status, 401, `${stage} ${principal} ${kind}: expected 401 got ${res.status}: ${res.body}`);
          logProbe({
            principal,
            credential_kind: kind,
            credential_id_digest: digest,
            stage,
            receipt_id: receiptMeta?.receipt_id ?? null,
            revoked_at: receiptMeta?.revoked_at ?? null,
            first_refused_at: nowUnix,
            outcome: "refused",
            refusal_cause: "http_401_unauthorized",
            elapsed_ms: res.elapsed_ms,
          });
        }
      };

      await checkHttp("account_session", sha256Hex(creds.session), `${ROUTE}/api/v1/account/tokens`, creds.session);
      await checkHttp("personal_access_token", sha256Hex(creds.pat), `${ROUTE}/info/refs?service=git-upload-pack`, creds.pat);
      await checkHttp("orphan_personal_access_token", sha256Hex(creds.orphanPat), `${ROUTE}/info/refs?service=git-upload-pack`, creds.orphanPat);
      await checkHttp("agent_credential", creds.agentId, `${ROUTE}/api/v1/issues`, creds.agentTok);
      await checkHttp("http_file_token", sha256Hex(creds.fileHttpTok), `${ROUTE}/info/refs?service=git-upload-pack`, creds.fileHttpTok);

      // Stock `git ls-remote` over HTTP with account PAT
      const gitHttp = gitHttpLsRemote(httpPort, creds.pat);
      const nowGitHttp = Math.floor(Date.now() / 1000);
      if (expectAdmitted) {
        assert.equal(gitHttp.status, 0, `${stage} ${principal} git-http must succeed: ${gitHttp.stderr}`);
        logProbe({
          principal,
          credential_kind: "git_http_pat",
          credential_id_digest: sha256Hex(creds.pat),
          stage,
          receipt_id: receiptMeta?.receipt_id ?? null,
          revoked_at: receiptMeta?.revoked_at ?? null,
          outcome: "admitted",
          elapsed_ms: gitHttp.elapsed_ms,
        });
      } else {
        assert.notEqual(gitHttp.status, 0, `${stage} ${principal} git-http must fail`);
        logProbe({
          principal,
          credential_kind: "git_http_pat",
          credential_id_digest: sha256Hex(creds.pat),
          stage,
          receipt_id: receiptMeta?.receipt_id ?? null,
          revoked_at: receiptMeta?.revoked_at ?? null,
          first_refused_at: nowGitHttp,
          outcome: "refused",
          refusal_cause: "git_http_auth_refused",
          elapsed_ms: gitHttp.elapsed_ms,
        });
      }

      // Stock `git ls-remote` over real OpenSSH for Account SSH key, Orphan Canonical Deploy Key, and Planted File SSH Key.
      for (const [kind, kp] of [
        ["account_ssh_key", creds.acctSsh],
        ["canonical_deploy_key", creds.orphanDk],
        ["ssh_file_deploy_key", creds.fileSsh],
      ]) {
        const sshRes = gitSshLsRemote(sshPort, kp.privPath);
        const nowSsh = Math.floor(Date.now() / 1000);
        if (expectAdmitted) {
          assert.equal(sshRes.status, 0, `${stage} ${principal} ${kind} over OpenSSH must succeed: ${sshRes.stderr}`);
          logProbe({
            principal,
            credential_kind: kind,
            credential_id_digest: kp.digest,
            stage,
            receipt_id: receiptMeta?.receipt_id ?? null,
            revoked_at: receiptMeta?.revoked_at ?? null,
            outcome: "admitted",
            elapsed_ms: sshRes.elapsed_ms,
          });
        } else {
          assert.notEqual(sshRes.status, 0, `${stage} ${principal} ${kind} over OpenSSH must fail`);
          logProbe({
            principal,
            credential_kind: kind,
            credential_id_digest: kp.digest,
            stage,
            receipt_id: receiptMeta?.receipt_id ?? null,
            revoked_at: receiptMeta?.revoked_at ?? null,
            first_refused_at: nowSsh,
            outcome: "refused",
            refusal_cause: "ssh_key_refused",
            elapsed_ms: sshRes.elapsed_ms,
          });
        }
      }
    }

    const aliceCreds = {
      session: aliceSes.token,
      pat: alicePat.token,
      orphanPat: aliceOrphanPat.token,
      agentId: aliceAgent.credential_id,
      agentTok: aliceAgent.token,
      fileHttpTok: aliceFileHttpTok,
      acctSsh: aliceAcctSsh,
      orphanDk: aliceOrphanDk,
      fileSsh: aliceFileSsh,
    };
    const bobCreds = {
      session: bobSes.token,
      pat: bobPat.token,
      orphanPat: bobOrphanPat.token,
      agentId: bobAgent.credential_id,
      agentTok: bobAgent.token,
      fileHttpTok: bobFileHttpTok,
      acctSsh: bobAcctSsh,
      orphanDk: bobOrphanDk,
      fileSsh: bobFileSsh,
    };

    // STAGE A: Before deprovision — EVERY Alice & Bob credential works live!
    await probeAll(ALICE, aliceCreds, "before_deprovision", null, true);
    await probeAll(BOB, bobCreds, "before_deprovision", null, true);

    // STAGE B: Single-operation `fg principal deprovision` on ALICE (WITHOUT restarting serve-http or serve-ssh!)
    t0 = Date.now();
    const deprovOut = runFg([
      "principal", "deprovision", storage, TENANT, REPO, ALICE,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", "deprov-alice-e2e-1",
      "--repositories-file", catalogPath,
      "--ssh-deploy-keys-file", sshKeysPath,
      "--reason", "e2e offboarding",
      "--json",
    ]).stdout;
    const receipt = parseJsonLine(deprovOut, "principal deprovision");
    assert.equal(receipt.complete, true);
    assert.equal(receipt.outcome, "revoked");
    assert.equal(receipt.idempotent_replay, false);
    assert.equal(receipt.containment_failures.length, 0);
    const revokedKinds = new Set(receipt.revoked_credentials.map((r) => r.kind));
    for (const k of [
      "account_session",
      "account_ssh_key",
      "personal_access_token",
      "canonical_deploy_key",
      "agent_credential",
      "repository_collaborator",
      "team_membership",
      "organisation_membership",
      "http_file_token",
      "ssh_file_deploy_key",
    ]) {
      assert.ok(revokedKinds.has(k), `receipt missing revoked kind ${k}: ${JSON.stringify(receipt)}`);
    }
    const receiptMeta = { receipt_id: receipt.receipt_id, revoked_at: receipt.recorded_at };
    logProbe({
      principal: ALICE,
      credential_kind: "deprovision_operation",
      credential_id_digest: sha256Hex(receipt.receipt_id),
      stage: "deprovision",
      receipt_id: receipt.receipt_id,
      revoked_at: receipt.recorded_at,
      outcome: "revoked",
      elapsed_ms: Date.now() - t0,
    });

    // STAGE C: Immediately on the VERY NEXT REQUEST — EVERY Alice credential REFUSED, EVERY Bob credential PERMITTED!
    await probeAll(ALICE, aliceCreds, "after_deprovision", receiptMeta, false);
    await probeAll(BOB, bobCreds, "after_deprovision", receiptMeta, true);

    // STAGE D1: A deprovisioned principal gets no new token until it is reactivated.
    const createPat = (key, account) => [
      "account", "token", "create", storage, TENANT, REPO,
      "--trusted-local", "--principal", ADMIN,
      "--idempotency-key", key,
      "--account", account, "--number", "99",
      "--scopes", "read", "--label", "post-deprov-check",
    ];
    t0 = Date.now();
    const refusedPat = runFg(createPat("post-deprov-pat-alice", "2"), { allowFail: true });
    assert.equal(refusedPat.status, 3, `a deprovisioned principal must get no new token, got exit ${refusedPat.status}: ${refusedPat.stderr}`);
    const patRefusal = parseJsonLine(refusedPat.stdout, "refused post-deprovision token");
    assert.equal(patRefusal.type, "account_refusal");
    assert.equal(patRefusal.refusal_cause, "invalid_lifecycle_transition");
    logProbe({
      principal: ALICE,
      credential_kind: "personal_access_token",
      credential_id_digest: sha256Hex("post-deprov-pat-alice"),
      stage: "issue_after_deprovision",
      receipt_id: receipt.receipt_id,
      revoked_at: receipt.recorded_at,
      outcome: "refused",
      refusal_cause: patRefusal.refusal_cause,
      elapsed_ms: Date.now() - t0,
    });

    // STAGE D2: The same command succeeds for active Bob. An idempotent rerun with the
    // same `--idempotency-key` returns the original receipt and revokes nothing new.
    const freshPostPat = parseJsonLine(
      runFg(createPat("post-deprov-pat-bob", "3")).stdout,
      "token #99 issued to an active principal after the deprovisioning"
    );
    t0 = Date.now();
    const replay = parseJsonLine(
      runFg([
        "principal", "deprovision", storage, TENANT, REPO, ALICE,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "deprov-alice-e2e-1",
        "--repositories-file", catalogPath,
        "--ssh-deploy-keys-file", sshKeysPath,
        "--reason", "e2e offboarding",
        "--json",
      ]).stdout,
      "idempotent replay"
    );
    assert.equal(replay.idempotent_replay, true);
    assert.equal(replay.receipt_id, receipt.receipt_id);
    assert.deepEqual(replay.revoked_credentials, receipt.revoked_credentials);
    // Verify post-deprovision PAT #99 is STILL active in `fg token list`!
    const tokListText = runFg(["token", "list", storage, TENANT, REPO, "--trusted-local"]).stdout;
    assert.ok(
      tokListText.includes(`"number":99`) && tokListText.includes(`"state":"active"`),
      `idempotent rerun must NOT revoke post-deprovision PAT #99:\n${tokListText}`
    );
    logProbe({
      principal: ALICE,
      credential_kind: "idempotent_replay",
      credential_id_digest: sha256Hex(freshPostPat.token),
      stage: "idempotent_rerun",
      receipt_id: replay.receipt_id,
      revoked_at: replay.recorded_at,
      outcome: "replayed_verbatim",
      elapsed_ms: Date.now() - t0,
    });

    // STAGE E: Containment failure (both root-proof symlink refusal and, when non-root,
    // unwritable 0o500 directory refusal -> exit 4, naming still-live credential!).
    const lockedDir = path.join(WORK, "locked-creds");
    fs.mkdirSync(lockedDir, { mode: 0o700 });
    const lockedFile = path.join(lockedDir, "carol.creds");
    const symlinkFile = path.join(WORK, "carol.symlink.creds");
    const carolPlantedTok = "c8".repeat(32);
    const carolPlantedDigest = sha256Hex(carolPlantedTok);
    fs.writeFileSync(
      lockedFile,
      `frankengit-http-credentials-v4 ${TENANT} ${REPO} ${incarnation}\n${carolPlantedDigest} ${CAROL} read all token never\n`,
      { mode: 0o600 }
    );
    fs.symlinkSync(lockedFile, symlinkFile);

    // Root-proof symlink containment failure check (works as root or non-root).
    t0 = Date.now();
    const symFailRes = runFg(
      [
        "principal", "deprovision", storage, TENANT, REPO, CAROL,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "deprov-carol-symlink-1",
        "--http-credentials-file", symlinkFile,
        "--json",
      ],
      { allowFail: true }
    );
    assert.equal(symFailRes.status, 4, `symlink containment failure must exit 4, got ${symFailRes.status}: ${symFailRes.stdout} ${symFailRes.stderr}`);
    const symFailRcpt = parseJsonLine(symFailRes.stdout, "symlink containment failure receipt");
    assert.equal(symFailRcpt.complete, false);
    assert.equal(symFailRcpt.outcome, "containment_failure");
    assert.ok(
      symFailRcpt.containment_failures.some(
        (f) => f.kind === "http_file_token" && f.location === `file:${symlinkFile}`
      ),
      `symlink containment failure must name symlinked file: ${JSON.stringify(symFailRcpt)}`
    );
    logProbe({
      principal: CAROL,
      credential_kind: "http_file_token",
      credential_id_digest: carolPlantedDigest,
      stage: "containment_failure_symlink",
      receipt_id: symFailRcpt.receipt_id,
      revoked_at: symFailRcpt.recorded_at,
      outcome: "containment_failure",
      refusal_cause: "containment_failure",
      elapsed_ms: Date.now() - t0,
    });

    // When non-root (DAC enforced), also prove unwritable 0o500 directory names exact planted digest.
    const isRoot = typeof process.geteuid === "function" && process.geteuid() === 0;
    if (!isRoot) {
      fs.chmodSync(lockedDir, 0o500);
      try {
        t0 = Date.now();
        const failRes = runFg(
          [
            "principal", "deprovision", storage, TENANT, REPO, CAROL,
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "deprov-carol-locked-1",
            "--http-credentials-file", lockedFile,
            "--json",
          ],
          { allowFail: true }
        );
        assert.equal(failRes.status, 4, `containment failure must exit 4, got ${failRes.status}: ${failRes.stdout} ${failRes.stderr}`);
        const failRcpt = parseJsonLine(failRes.stdout, "containment failure receipt");
        assert.equal(failRcpt.complete, false);
        assert.equal(failRcpt.outcome, "containment_failure");
        assert.ok(
          failRcpt.containment_failures.some(
            (f) => f.kind === "http_file_token" && f.id_digest === carolPlantedDigest
          ),
          `containment failure must name still-live carol token digest: ${JSON.stringify(failRcpt)}`
        );
        logProbe({
          principal: CAROL,
          credential_kind: "http_file_token",
          credential_id_digest: carolPlantedDigest,
          stage: "containment_failure",
          receipt_id: failRcpt.receipt_id,
          revoked_at: failRcpt.recorded_at,
          outcome: "containment_failure",
          refusal_cause: "containment_failure",
          elapsed_ms: Date.now() - t0,
        });
      } finally {
        fs.chmodSync(lockedDir, 0o700);
      }
    }
    // Retry Carol with fresh key against regular writable file -> succeeds completely!
    const carolOk = parseJsonLine(
      runFg([
        "principal", "deprovision", storage, TENANT, REPO, CAROL,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "deprov-carol-unlocked-2",
        "--http-credentials-file", lockedFile,
        "--json",
      ]).stdout,
      "carol retry after unlock"
    );
    assert.equal(carolOk.complete, true);

    // STAGE F: Membership-only reactivation restores Org #1 & Team #1 ONLY; EVERY revoked Alice credential STILL refuses!
    t0 = Date.now();
    const reactRcpt = parseJsonLine(
      runFg([
        "principal", "reactivate", storage, TENANT, REPO, ALICE,
        "--trusted-local", "--principal", ADMIN,
        "--idempotency-key", "react-alice-e2e-1",
        "--reason", "rehired",
        "--json",
      ]).stdout,
      "principal reactivate"
    );
    assert.equal(reactRcpt.credentials_restored, 0);
    assert.equal(reactRcpt.restored_organisations.length, 1);
    assert.equal(reactRcpt.restored_teams.length, 1);
    const orgListText = runFg(["org", "list", storage, TENANT, REPO, "--trusted-local"]).stdout;
    assert.ok(orgListText.includes(ALICE), `org #1 membership must be restored for Alice:\n${orgListText}`);
    const teamListText = runFg(["team", "list", storage, TENANT, REPO, "--trusted-local"]).stdout;
    assert.ok(teamListText.includes(ALICE), `team #1 membership must be restored for Alice:\n${teamListText}`);
    logProbe({
      principal: ALICE,
      credential_kind: "membership_reactivation",
      credential_id_digest: sha256Hex("org:1+team:1"),
      stage: "after_reactivation",
      receipt_id: receipt.receipt_id,
      revoked_at: receipt.recorded_at,
      outcome: "memberships_restored_credentials_zero",
      elapsed_ms: Date.now() - t0,
    });

    // Re-probe EVERY previously revoked Alice credential: ALL STILL REFUSE!
    await probeAll(ALICE, aliceCreds, "after_reactivation", receiptMeta, false);

    // Verify `fg principal status` reflects active status + 1 deprovision receipt + 1 reactivation + external link.
    const statusObj = parseJsonLine(
      runFg(["principal", "status", storage, TENANT, REPO, ALICE, "--trusted-local", "--json"]).stdout,
      "principal status"
    );
    assert.equal(statusObj.status, "active");
    assert.equal(statusObj.receipt_count, 1);
    assert.equal(statusObj.reactivation_count, 1);
    assert.equal(statusObj.external_subject_link.subject, "sub-alice-v2");

    fs.writeFileSync(
      SUMMARY_JSON,
      JSON.stringify(
        {
          sha: GIT_SHA,
          bead: "frankengit-epic-zy8q.69",
          probe_count: probeRows.length,
          receipt_id: receipt.receipt_id,
          revoked_count: receipt.revoked_credentials.length,
          revoked_kinds: Array.from(revokedKinds).sort(),
          idempotent_replay_verified: true,
          containment_failure_verified: true,
          membership_only_reactivation_verified: true,
          external_subject_link_verified: true,
        },
        null,
        2
      ) + "\n"
    );
  } finally {
    try { fs.writeFileSync(httpStop, "stop\n"); } catch (_) {}
    try { fs.writeFileSync(sshStop, "stop\n"); } catch (_) {}
    await Promise.allSettled([
      waitForExit(httpProc, "httpProc"),
      waitForExit(sshProc, "sshProc"),
    ]);
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert
fge_assert_cmd PD-005 "principal deprovision E2E driver exited cleanly" \
  test "$DRIVER_RC" -eq 0
if test "$DRIVER_RC" -ne 0; then
  tail -n 80 "$DRIVER_LOG" >&2 || true
fi

fge_assert_cmd PD-006 "summary JSON proves every acceptance criterion" \
  node -e '
    const fs = require("node:fs");
    const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!s.idempotent_replay_verified || !s.containment_failure_verified || !s.membership_only_reactivation_verified || !s.external_subject_link_verified) process.exit(1);
    if (s.revoked_count < 10) process.exit(2);
  ' "$SUMMARY_JSON"

fge_assert_cmd PD-007 "every NDJSON probe row contains all 11 required zy8q.69 fields" \
  node -e '
    const fs = require("node:fs");
    const required = [
      "sha", "principal", "credential_kind", "credential_id_digest",
      "stage", "receipt_id", "revoked_at", "first_refused_at",
      "outcome", "refusal_cause", "elapsed_ms"
    ];
    const lines = fs.readFileSync(process.argv[1], "utf8").trim().split("\n");
    if (lines.length < 30) process.exit(1);
    for (const line of lines) {
      const obj = JSON.parse(line);
      for (const k of required) {
        if (!Object.prototype.hasOwnProperty.call(obj, k)) {
          console.error("missing field:", k, obj);
          process.exit(2);
        }
      }
    }
  ' "$PROBES_NDJSON"

cp "$PROBES_NDJSON" "$FGE_ARTIFACT_DIR/probes.ndjson"
cp "$SUMMARY_JSON" "$FGE_ARTIFACT_DIR/summary.json"
cp "$DRIVER_LOG" "$FGE_ARTIFACT_DIR/driver.log"
fge_artifact "$FGE_ARTIFACT_DIR/probes.ndjson" ndjson
fge_artifact "$FGE_ARTIFACT_DIR/summary.json" json
fge_artifact "$FGE_ARTIFACT_DIR/driver.log" log
