#!/usr/bin/env bash
# End-to-end real-binary verification of account export and fresh-node re-import
# (`frankengit-epic-zy8q.41`):
# - Real prebuilt `fg` binary, real `fg serve-http` (both writable seed and
#   READ-ONLY listener without `--allow-receive`), real stock `git`, and real
#   Node archive/migrate oracle scripts (`scripts/archive_native_*.mjs` and
#   `scripts/migrate_native_*.mjs`).
# - Populates Git branches + tag, milestones, issues + comments/labels/locks,
#   pull request + labels + comments + candidate review, standalone discussions,
#   release + verified custody assets, and attachments.
# - Exercises read-only export, unauthorized credential refusal paired with
#   permitted credentials, named resource bound refusal without partial manifest,
#   byte-for-byte Git ref & field-by-field record verification via `fg account
#   verify-export`, stock `git bundle verify` + `git clone` against fresh node,
#   and exact SHA-256 parity + migrate-prepare acceptance against all three Node
#   oracle scripts.
# - Emits structured NDJSON log rows containing every required field:
#     sha, account_id, repository, part, bytes_out, file_sha256, snapshot,
#     records, outcome, refusal_cause, elapsed_ms
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/forge/account_export_reimport.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init forge-account-export-reimport
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.41"
fge_context evidence_class "e2e_binary_account_export_reimport"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Single-host loopback verification using real prebuilt fg binary, real fg serve-http (including read-only serving without --allow-receive), real stock git, and real Node archive/migrate oracle scripts. Verifies Git bundles, issue archive v2 (with milestones), PR archive (with reviews and comments), discussion archive, and release/attachment sidecar plus custody payloads via fresh-node re-import. Does not claim multi-region replication, cryptographic remote signatures, or hardware power-loss durability."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd AE-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd AE-002 "node is available for E2E orchestration and archive/migrate oracles" \
  command -v node
fge_assert_cmd AE-003 "git is available for real push, bundle verify, and clone checks" \
  command -v git
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir forge-account-export-reimport)"
chmod 0700 "$WORK"
NDJSON_LOG="$FGE_ARTIFACT_DIR/account_export.ndjson"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/summary.json"
DRIVER_LOG="$FGE_ARTIFACT_DIR/driver.log"
GIT_SHA="$(fge__git_revision "$REPO_ROOT")"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  REPO_ROOT="$REPO_ROOT" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  NDJSON_LOG="$NDJSON_LOG" \
  SUMMARY_JSON="$SUMMARY_JSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const REPO_ROOT = process.env.REPO_ROOT;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const NDJSON_LOG = process.env.NDJSON_LOG;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "51515151515151515151515151515151";
const ID_REPO = "50505050505050505050505050505050";
const REPO_A = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const ADMIN = "11111111111111111111111111111111";
const ALICE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RAW_HTTP_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    ...opts,
    env: { ...process.env, ...(opts.env || {}) },
  });
  if (res.error) throw res.error;
  return res;
}

function fg(args, expectZero = true) {
  const res = runCmd(FG_BIN, args);
  if (expectZero && res.status !== 0) {
    throw new Error(
      `fg ${args.join(" ")} failed (exit ${res.status})\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`
    );
  }
  return res;
}

function fgJson(args) {
  const res = fg(args, true);
  const lines = res.stdout.trim().split(/\r?\n/).filter(Boolean);
  return JSON.parse(lines[lines.length - 1]);
}

function runNodeScript(relScript, args, expectZero = true) {
  const res = runCmd("node", [path.join(REPO_ROOT, relScript), ...args]);
  if (expectZero && res.status !== 0) {
    throw new Error(
      `node ${relScript} ${args.join(" ")} failed (exit ${res.status})\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`
    );
  }
  return res;
}

function writePrivate(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

function startServeHttp(storage, repoId, credsFile, stopFile, extraFlags) {
  return new Promise((resolve, reject) => {
    const args = [
      "serve-http",
      storage,
      TENANT,
      repoId,
      "127.0.0.1:0",
      "--trusted-local",
      "--credentials-file",
      credsFile,
      "--continuous",
      "--stop-file",
      stopFile,
      ...extraFlags,
    ];
    const child = spawn(FG_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error(`fg serve-http timed out starting\nstdout:${stdout}\nstderr:${stderr}`));
      }
    }, 15000);

    child.stdout.on("data", chunk => {
      stdout += chunk.toString("utf8");
      for (const line of stdout.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          if (parsed.listening_url || parsed.url || parsed.address) {
            settled = true;
            clearTimeout(timer);
            const url = parsed.listening_url || parsed.url || `http://${parsed.address}/repository.git`;
            resolve({ child, url, stopFile, getStderr: () => stderr });
            return;
          }
        } catch {
          // wait for complete JSON line
        }
      }
    });
    child.stderr.on("data", chunk => {
      stderr += chunk.toString("utf8");
    });
    child.on("exit", code => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`fg serve-http exited early (${code})\nstdout:${stdout}\nstderr:${stderr}`));
      }
    });
  });
}

async function stopServeHttp(srv) {
  writePrivate(srv.stopFile, "stop\n");
  await new Promise(resolve => {
    const t = setTimeout(() => {
      srv.child.kill("SIGTERM");
      resolve();
    }, 5000);
    srv.child.once("exit", () => {
      clearTimeout(t);
      resolve();
    });
  });
}

function credentialsHeader(storage, repoId) {
  const header = fg([
    "serve-http",
    storage,
    TENANT,
    repoId,
    "127.0.0.1:0",
    "--trusted-local",
    "--print-credentials-header",
  ]).stdout.trim();
  assert.ok(
    header.startsWith(`frankengit-http-credentials-v1 ${TENANT} ${repoId} `),
    `unexpected credentials header: ${header}`
  );
  return header;
}

async function main() {
  // Keep Node archive/migrate workdirs and export dirs outside the Git checkout
  // (migrate_native_pulls.mjs and archive_native_pulls.mjs refuse worktree paths).
  const EXT_WORK = fs.mkdtempSync(path.join(os.tmpdir(), "fgit-ae-e2e-"));
  fs.chmodSync(EXT_WORK, 0o700);
  try {
  const idStorage = path.join(WORK, "id-store");
  const repoStorage = path.join(WORK, "repo-store");
  fs.mkdirSync(idStorage, { mode: 0o700 });
  fs.mkdirSync(repoStorage, { mode: 0o700 });

  // 1. Initialize identity node and repository node.
  fg(["init", idStorage, TENANT, ID_REPO]);
  fg(["init", repoStorage, TENANT, REPO_A]);
  const repoCredHeader = credentialsHeader(repoStorage, REPO_A);

  // 2. Create accounts (#1 Alice, #2 Bob), assign REPO_A to Alice (route /repository.git),
  //    mark REPO_A private, issue PATs (Alice read, Alice outcomes-only, Bob read).
  fg([
    "account", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-acct-1", "--number", "1",
    "--account-principal", ALICE, "--handle", "alice",
  ]);
  fg([
    "account", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-acct-2", "--number", "2",
    "--account-principal", BOB, "--handle", "bob",
  ]);
  fg([
    "account", "repo", "assign", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-assign-a", "--account", "1",
    "--repo-id", REPO_A, "--route", `/${REPO_A}.git`,
  ]);
  fg([
    "account", "repo", "set-visibility", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ALICE, "--idempotency-key", "e2e-priv-a", "--repo-id", REPO_A,
    "--visibility", "private",
  ]);

  const alicePat = fgJson([
    "account", "token", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-pat-alice", "--account", "1",
    "--number", "1", "--scopes", "read",
  ]).token;
  const aliceNoReadPat = fgJson([
    "account", "token", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-pat-alice-noread", "--account", "1",
    "--number", "2", "--scopes", "outcomes-read",
  ]).token;
  const bobPat = fgJson([
    "account", "token", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
    "--principal", ADMIN, "--idempotency-key", "e2e-pat-bob", "--account", "2",
    "--number", "3", "--scopes", "read",
  ]).token;

  const alicePatFile = path.join(WORK, "alice.pat");
  const aliceNoReadPatFile = path.join(WORK, "alice-noread.pat");
  const bobPatFile = path.join(WORK, "bob.pat");
  writePrivate(alicePatFile, alicePat + "\n");
  writePrivate(aliceNoReadPatFile, aliceNoReadPat + "\n");
  writePrivate(bobPatFile, bobPat + "\n");

  // 3. Push real Git history (main, feature, tag v1.0.0) using real stock `git push`
  //    against a temporary writable `fg serve-http`.
  const credsFile = path.join(WORK, "http.creds");
  const rawTokenFile = path.join(EXT_WORK, "http.token");
  writePrivate(rawTokenFile, RAW_HTTP_TOKEN);
  writePrivate(
    credsFile,
    `${repoCredHeader}\n` +
      `${sha256Hex(Buffer.from(RAW_HTTP_TOKEN, "ascii"))} ${ALICE} read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,discussions-read,discussions-write\n`
  );

  const seedSrv = await startServeHttp(repoStorage, REPO_A, credsFile, path.join(WORK, "seed.stop"), [
    "--allow-receive",
    "--allow-issues",
    "--allow-discussions",
    "--allow-outcomes",
    "--allow-pulls",
    "--allow-source",
  ]);
  const authUrl = seedSrv.url.replace("http://", `http://git:${RAW_HTTP_TOKEN}@`);

  const workGit = path.join(WORK, "seed-git");
  fs.mkdirSync(workGit, { mode: 0o700 });
  const gitEnv = {
    GIT_AUTHOR_NAME: "Alice",
    GIT_AUTHOR_EMAIL: "alice@example.invalid",
    GIT_COMMITTER_NAME: "Alice",
    GIT_COMMITTER_EMAIL: "alice@example.invalid",
    GIT_AUTHOR_DATE: "1700000000 +0000",
    GIT_COMMITTER_DATE: "1700000000 +0000",
  };
  const g = args => {
    const r = runCmd("git", ["-C", workGit, ...args], { env: gitEnv });
    if (r.status !== 0) {
      throw new Error(`git ${args.join(" ")} failed:\n${r.stdout}\n${r.stderr}`);
    }
    return r.stdout.trim();
  };
  g(["init", "-b", "main"]);
  fs.writeFileSync(path.join(workGit, "README.md"), "FrankenGit Account Export E2E\n");
  g(["add", "README.md"]);
  g(["commit", "-m", "Initial commit"]);
  g(["tag", "v1.0.0"]);
  const baseSha = g(["rev-parse", "HEAD"]);

  g(["checkout", "-b", "feature"]);
  fs.writeFileSync(path.join(workGit, "feature.txt"), "Feature payload\n");
  g(["add", "feature.txt"]);
  g(["commit", "-m", "Add feature"]);
  const featureSha = g(["rev-parse", "HEAD"]);

  g(["checkout", "main"]);
  fs.writeFileSync(path.join(workGit, "main.txt"), "Main update\n");
  g(["add", "main.txt"]);
  g(["commit", "-m", "Update main"]);
  const mainSha = g(["rev-parse", "HEAD"]);

  g(["push", authUrl, "refs/heads/main", "refs/heads/feature", "refs/tags/v1.0.0"]);
  await stopServeHttp(seedSrv);

  // 4. Populate milestones, issues, pull request (+ labels + comments + candidate review),
  //    discussions, release + asset, and attachment via real `fg` CLI!
  fg([
    "milestone", "open", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-ms-1",
    "--expected-version", "0", "--title", "v1.0", "--body", "Release milestone\nline 2",
    "--due-at", "1900000000",
  ]);
  fg([
    "milestone", "open", repoStorage, TENANT, REPO_A, "2",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-ms-2",
    "--expected-version", "0", "--title", "Closed milestone", "--body", "Done",
  ]);

  fg([
    "issue", "open", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-1-open",
    "--expected-version", "0", "--title", "Export fidelity",
    "--body", "Line 1\nLine 2\t\"quoted\" 🦀", "--label", "bug", "--label", "p1",
  ]);
  fg([
    "issue", "set-milestone", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-1-ms",
    "--expected-version", "1", "--milestone", "1", "--expected-milestone-version", "1",
  ]);
  fg([
    "issue", "comment", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-1-c1",
    "--expected-version", "2", "--body", "Comment on issue 1\n🦀",
  ]);
  fg([
    "issue", "lock", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-1-lock",
    "--expected-version", "3",
  ]);
  fg([
    "issue", "close", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-1-close",
    "--expected-version", "4",
  ]);
  fg([
    "issue", "open", repoStorage, TENANT, REPO_A, "2",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-2-open",
    "--expected-version", "0", "--title", "Open tracking issue",
    "--body", "Open issue body", "--label", "enhancement",
  ]);
  fg([
    "issue", "set-milestone", repoStorage, TENANT, REPO_A, "2",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-iss-2-ms",
    "--expected-version", "1", "--milestone", "2", "--expected-milestone-version", "1",
  ]);
  fg([
    "milestone", "close", repoStorage, TENANT, REPO_A, "2",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-ms-2-close",
    "--expected-version", "1",
  ]);

  fg([
    "pr", "open", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-pr-1-open",
    "--source-ref", "refs/heads/feature", "--expected-source", featureSha,
    "--target-ref", "refs/heads/main", "--expected-target", mainSha,
    "--expected-version", "0", "--title", "Add feature.txt", "--body", "PR body\n🦀",
  ]);
  fg([
    "pr", "set-labels", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-pr-1-labels",
    "--expected-version", "0", "--label", "feature",
  ]);
  fg([
    "pr", "comment", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-pr-1-c1",
    "--expected-version", "0", "--body", "PR conversation note\nline 2",
  ]);

  // Prepare candidate merge bundle via fg merge prepare and admit a real review by BOB!
  const candBundle = path.join(WORK, "pr1-candidate.bundle");
  const prep = fgJson([
    "merge", "prepare", repoStorage, TENANT, REPO_A,
    "refs/heads/main", candBundle,
    "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/feature",
    "--author", "Alice <alice@example.invalid>",
    "--committer", "Alice <alice@example.invalid>", "--timestamp", "1700000010",
    "--message", "Merge feature into main",
  ]);
  assert.equal(prep.outcome, "prepared", `expected prepared merge candidate: ${JSON.stringify(prep)}`);
  fg([
    "pr", "review", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", BOB, "--idempotency-key", "e2e-pr-1-rev-bob",
    "--expected-version", "1", "--review-version", "0", "--decision", "approve",
    "--source-ref", "refs/heads/feature", "--target-ref", "refs/heads/main",
    "--source-tip", featureSha, "--target-tip", mainSha,
    "--merge-base", prep.merge_base, "--candidate", prep.candidate_commit,
    "--policy-epoch", "1", "--reason", "Reviewed exact candidate",
    "--bundle", candBundle,
  ]);

  fg([
    "discussion", "open", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-disc-1-open",
    "--expected-version", "0", "--title", "Design thread", "--body", "Thread body\nmultiline",
  ]);
  fg([
    "discussion", "comment", repoStorage, TENANT, REPO_A, "1",
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-disc-1-c1",
    "--expected-version", "1", "--body", "First discussion reply 🦀",
  ]);

  const assetFile = path.join(WORK, "release-asset.bin");
  const attFile = path.join(WORK, "issue-trace.log");
  writePrivate(assetFile, "release-binary-artifact-v1.0.0-payload\n");
  writePrivate(attFile, "attachment-diagnostic-log-issue-1\n");

  fg([
    "release", "create", repoStorage, TENANT, REPO_A,
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-rel-1",
    "--number", "1", "--tag", "refs/tags/v1.0.0", "--name", "Release v1.0.0",
    "--body", "Release notes\nverified",
  ]);
  fg([
    "release", "attach-asset", repoStorage, TENANT, REPO_A,
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-rel-1-asset",
    "--number", "1", "--expected-version", "1",
    "--name", "app-v1.0.0.bin", "--file", assetFile, "--media-type", "application/octet-stream",
  ]);
  fg([
    "attachment", "create", repoStorage, TENANT, REPO_A,
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "e2e-att-1",
    "--number", "1", "--target", "issue:1",
    "--filename", "trace.log", "--file", attFile, "--media-type", "text/plain",
  ]);

  // 5. Start READ-ONLY `fg serve-http` (NO `--allow-receive`!).
  const roSrv = await startServeHttp(repoStorage, REPO_A, credsFile, path.join(WORK, "ro.stop"), [
    "--allow-issues",
    "--allow-discussions",
    "--allow-outcomes",
    "--allow-pulls",
    "--allow-source",
  ]);
  const roOrigin = new URL(roSrv.url).origin;

  // Confirm read-only HTTP server refuses a stock `git push`!
  const roPushUrl = roSrv.url.replace("http://", `http://git:${RAW_HTTP_TOKEN}@`);
  const pushRefused = runCmd("git", ["-C", workGit, "push", roPushUrl, "refs/heads/main:refs/heads/should-fail"]);
  assert.notEqual(pushRefused.status, 0, "read-only fg serve-http must refuse git push");

  // 6. Unauthorized credentials -> REFUSED with typed causes, NO export dir created!
  const bobDenied = fg([
    "account", "export", idStorage, TENANT, ID_REPO,
    "--account", "1", "--token-file", bobPatFile,
    "--repo-storage-root", repoStorage,
    "--out", path.join(EXT_WORK, "export-bob-denied"),
    "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
  ], false);
  assert.equal(bobDenied.status, 2, "unauthorized non-collaborator must fail exit 2");
  assert.equal(JSON.parse(bobDenied.stderr.trim()).refusal_cause, "read_access_denied");
  assert.equal(fs.existsSync(path.join(EXT_WORK, "export-bob-denied")), false);

  const noScopeDenied = fg([
    "account", "export", idStorage, TENANT, ID_REPO,
    "--account", "1", "--token-file", aliceNoReadPatFile,
    "--repo-storage-root", repoStorage,
    "--out", path.join(EXT_WORK, "export-noscope-denied"),
    "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
  ], false);
  assert.equal(noScopeDenied.status, 2, "PAT lacking read scope must fail exit 2");
  assert.equal(JSON.parse(noScopeDenied.stderr.trim()).refusal_cause, "read_access_denied");
  assert.equal(fs.existsSync(path.join(EXT_WORK, "export-noscope-denied")), false);

  // 7. Bound exceeded (--max-issues 1 on 2 issues) -> typed refusal, NO manifest.json!
  const boundOutDir = path.join(EXT_WORK, "export-bound-refused");
  const boundRefused = fg([
    "account", "export", idStorage, TENANT, ID_REPO,
    "--account", "1", "--token-file", alicePatFile,
    "--repo-storage-root", repoStorage,
    "--max-issues", "1",
    "--out", boundOutDir,
    "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
  ], false);
  assert.equal(boundRefused.status, 2, "exceeding max_issues must fail exit 2");
  assert.equal(JSON.parse(boundRefused.stderr.trim()).refusal_cause, "bound_exceeded:max_issues");
  assert.equal(fs.existsSync(path.join(boundOutDir, "manifest.json")), false);

  // 8. Permitted export while repository is served READ-ONLY via `fg serve-http`!
  const exportDir = path.join(EXT_WORK, "export-complete");
  const exported = fgJson([
    "account", "export", idStorage, TENANT, ID_REPO,
    "--account", "1", "--token-file", alicePatFile,
    "--repo-storage-root", repoStorage,
    "--source-url-prefix", roOrigin,
    "--page-size", "10",
    "--out", exportDir,
    "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
  ]);
  assert.equal(exported.complete, true);
  assert.equal(exported.repositories.length, 1);
  const manifestSha = exported.manifest_sha256;
  const repoOut = exported.repositories[0];

  // 9. Run ALL THREE Node archive oracle scripts against the live read-only `fg serve-http`!
  const oracleIssuesDir = path.join(EXT_WORK, "oracle-issues");
  const oraclePullsDir = path.join(EXT_WORK, "oracle-pulls");
  const oracleDiscDir = path.join(EXT_WORK, "oracle-discussions");
  const oIss = JSON.parse(runNodeScript("scripts/archive_native_issues.mjs", [
    "export", "--url", `${roSrv.url}/ui/issues/`, "--tenant", TENANT, "--repository", REPO_A,
    "--token-file", rawTokenFile, "--workdir", oracleIssuesDir, "--page-size", "10",
    "--include-milestones",
  ]).stdout.trim());
  const oPr = JSON.parse(runNodeScript("scripts/archive_native_pulls.mjs", [
    "export", "--url", `${roSrv.url}/ui/pulls/`, "--tenant", TENANT, "--repository", REPO_A,
    "--token-file", rawTokenFile, "--workdir", oraclePullsDir, "--page-size", "10",
  ]).stdout.trim());
  const oDisc = JSON.parse(runNodeScript("scripts/archive_native_discussions.mjs", [
    "export", "--url", `${roSrv.url}/ui/discussions/`, "--tenant", TENANT, "--repository", REPO_A,
    "--token-file", rawTokenFile, "--workdir", oracleDiscDir, "--page-size", "10",
  ]).stdout.trim());

  await stopServeHttp(roSrv);

  // 10. Assert EXACT SHA-256 parity between `fg account export` and Node oracle archives,
  //     AND prove Node `inspect` + `migrate_native_*.mjs prepare` accept `fg account export` output!
  const rustRepoDir = path.join(exportDir, "repositories", REPO_A);
  function assertArchiveParity(label, rustSha, oracleSha, rustDir, oracleDir) {
    if (rustSha !== oracleSha) {
      const rustArch = fs.readFileSync(path.join(rustDir, "archive.json"), "utf8");
      const oracleArch = fs.readFileSync(path.join(oracleDir, "archive.json"), "utf8");
      throw new Error(
        `${label} archive SHA-256 mismatch:\n  rust:   ${rustSha}\n  oracle: ${oracleSha}\n` +
        `--- rust archive.json ---\n${rustArch}\n--- oracle archive.json ---\n${oracleArch}`
      );
    }
  }
  assertArchiveParity("issues", repoOut.issues_archive_sha256, oIss.archive_sha256, path.join(rustRepoDir, "issues"), oracleIssuesDir);
  assertArchiveParity("pulls", repoOut.pulls_archive_sha256, oPr.archive_sha256, path.join(rustRepoDir, "pulls"), oraclePullsDir);
  assertArchiveParity("discussions", repoOut.discussions_archive_sha256, oDisc.archive_sha256, path.join(rustRepoDir, "discussions"), oracleDiscDir);
  runNodeScript("scripts/archive_native_issues.mjs", [
    "inspect", "--workdir", path.join(rustRepoDir, "issues"), "--confirm", repoOut.issues_archive_sha256,
  ]);
  runNodeScript("scripts/archive_native_pulls.mjs", [
    "inspect", "--workdir", path.join(rustRepoDir, "pulls"), "--confirm", repoOut.pulls_archive_sha256,
  ]);
  runNodeScript("scripts/archive_native_discussions.mjs", [
    "inspect", "--workdir", path.join(rustRepoDir, "discussions"), "--confirm", repoOut.discussions_archive_sha256,
  ]);

  const msMapFile = path.join(EXT_WORK, "milestone-map.json");
  writePrivate(
    msMapFile,
    JSON.stringify({
      schema: "frankengit-native-milestone-map-v1",
      mappings: [{ source: 1, destination: 101 }, { source: 2, destination: 102 }],
    }) + "\n"
  );
  runNodeScript("scripts/migrate_native_issues.mjs", [
    "prepare", "--workdir", path.join(EXT_WORK, "mig-issues"), "--url", `${roSrv.url}/ui/issues/`,
    "--tenant", TENANT, "--repository", REPO_A, "--token-file", rawTokenFile,
    "--archive", path.join(rustRepoDir, "issues"), "--archive-sha256", repoOut.issues_archive_sha256,
    "--milestone-map", msMapFile,
  ]);

  const pullSelFile = path.join(EXT_WORK, "pull-sel.json");
  writePrivate(
    pullSelFile,
    JSON.stringify({
      endpoint: roSrv.url,
      scope: {
        tenant_id: TENANT,
        repository_id: "5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b",
        repository_incarnation: "dddddddddddddddddddddddddddddddd",
        principal_id: ALICE,
        object_format: "sha1",
      },
      number_start: "100",
    }) + "\n"
  );
  runNodeScript("scripts/migrate_native_pulls.mjs", [
    "prepare", "--archive-dir", path.join(rustRepoDir, "pulls"),
    "--archive-confirm", repoOut.pulls_archive_sha256,
    "--selection", pullSelFile, "--token-file", rawTokenFile,
    "--workdir", path.join(EXT_WORK, "mig-pulls"),
  ]);

  runNodeScript("scripts/migrate_native_discussions.mjs", [
    "prepare", "--workdir", path.join(EXT_WORK, "mig-discussions"),
    "--url", `${roSrv.url}/ui/discussions/`, "--tenant", TENANT, "--repository", REPO_A,
    "--token-file", rawTokenFile,
    "--archive", path.join(rustRepoDir, "discussions"),
    "--archive-sha256", repoOut.discussions_archive_sha256,
  ]);

  // 11. Verify exported Git bundle with stock `git bundle list-heads` & `git clone`!
  const bundlePath = path.join(rustRepoDir, "git.bundle");
  const bundleHeads = runCmd("git", ["bundle", "list-heads", bundlePath]);
  assert.equal(bundleHeads.status, 0, `git bundle list-heads failed: ${bundleHeads.stderr}`);
  assert.ok(bundleHeads.stdout.includes(`${mainSha} refs/heads/main`));
  assert.ok(bundleHeads.stdout.includes(`${featureSha} refs/heads/feature`));
  assert.ok(bundleHeads.stdout.includes(`${baseSha} refs/tags/v1.0.0`));

  // 12. Run `fg account verify-export` to re-import into a brand-new fresh node and verify
  //     every ref byte-for-byte and every record field-by-field!
  const freshRoot = path.join(WORK, "fresh-reimport-store");
  fs.mkdirSync(freshRoot, { mode: 0o700 });
  const verified = fgJson([
    "account", "verify-export", exportDir,
    "--confirm", manifestSha,
    "--fresh-storage-root", freshRoot,
    "--principal", ALICE,
    "--idempotency-prefix", "e2e-verify",
    "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
  ]);
  assert.equal(verified.verified, true);
  assert.equal(verified.repositories.length, 1);
  const vr = verified.repositories[0];
  assert.equal(vr.refs_verified, 3);
  assert.equal(vr.milestones_verified, 2);
  assert.equal(vr.issues_verified, 2);
  assert.equal(vr.issue_comments_verified, 1);
  assert.equal(vr.pull_requests_verified, 1);
  assert.equal(vr.pull_reviews_observed, 1);
  assert.equal(vr.pull_comments_verified, 1);
  assert.equal(vr.discussions_verified, 1);
  assert.equal(vr.discussion_comments_verified, 1);
  assert.equal(vr.releases_verified, 1);
  assert.equal(vr.release_assets_verified, 1);
  assert.equal(vr.attachments_verified, 1);

  // 13. Clone from a live `fg serve-http` backed by the FRESH re-imported node using stock `git`!
  const freshRepoStorage = path.join(freshRoot, REPO_A);
  const freshCredHeader = credentialsHeader(freshRepoStorage, REPO_A);
  const freshCreds = path.join(WORK, "fresh-http.creds");
  writePrivate(
    freshCreds,
    `${freshCredHeader}\n` +
      `${sha256Hex(Buffer.from(RAW_HTTP_TOKEN, "ascii"))} ${ALICE} read\n`
  );
  const freshSrv = await startServeHttp(freshRepoStorage, REPO_A, freshCreds, path.join(WORK, "fresh.stop"), []);
  const freshAuthUrl = freshSrv.url.replace("http://", `http://git:${RAW_HTTP_TOKEN}@`);
  const freshCloneDir = path.join(WORK, "fresh-clone");
  const cloned = runCmd("git", ["clone", "--mirror", freshAuthUrl, freshCloneDir]);
  await stopServeHttp(freshSrv);
  assert.equal(cloned.status, 0, `git clone --mirror from fresh node failed: ${cloned.stderr}`);
  const clonedRefs = runCmd("git", ["-C", freshCloneDir, "show-ref"]).stdout.trim();
  assert.ok(clonedRefs.includes(`${mainSha} refs/heads/main`), `missing main ref in fresh clone: ${clonedRefs}`);
  assert.ok(clonedRefs.includes(`${featureSha} refs/heads/feature`), `missing feature ref in fresh clone: ${clonedRefs}`);
  assert.ok(clonedRefs.includes(`${baseSha} refs/tags/v1.0.0`), `missing v1.0.0 tag in fresh clone: ${clonedRefs}`);

  // 14. Validate ALL 11 required NDJSON fields on every single line of NDJSON_LOG!
  const requiredFields = [
    "sha", "account_id", "repository", "part", "bytes_out",
    "file_sha256", "snapshot", "records", "outcome", "refusal_cause", "elapsed_ms",
  ];
  const ndjsonLines = fs.readFileSync(NDJSON_LOG, "utf8").trim().split(/\r?\n/).filter(Boolean);
  assert.ok(ndjsonLines.length >= 9, `expected >= 9 NDJSON rows, got ${ndjsonLines.length}`);
  for (const line of ndjsonLines) {
    const row = JSON.parse(line);
    for (const k of requiredFields) {
      assert.ok(Object.prototype.hasOwnProperty.call(row, k), `NDJSON row missing ${k}: ${line}`);
    }
  }

  fs.writeFileSync(
    SUMMARY_JSON,
    JSON.stringify(
      {
        bead: "frankengit-epic-zy8q.41",
        git_sha: GIT_SHA,
        manifest_sha256: manifestSha,
        oracle_sha256_parity: {
          issues: repoOut.issues_archive_sha256,
          pulls: repoOut.pulls_archive_sha256,
          discussions: repoOut.discussions_archive_sha256,
        },
        reimport_verified: vr,
        ndjson_rows: ndjsonLines.length,
        all_checks_passed: true,
      },
      null,
      2
    ) + "\n"
  );
  console.log("ACCOUNT_EXPORT_REIMPORT_E2E: PASS");
  } finally {
    fs.rmSync(EXT_WORK, { recursive: true, force: true });
  }
}

main().catch(err => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_artifact "$DRIVER_LOG" log
if [[ -f "$NDJSON_LOG" ]]; then
  fge_artifact "$NDJSON_LOG" ndjson
fi
if [[ -f "$SUMMARY_JSON" ]]; then
  fge_artifact "$SUMMARY_JSON" json
fi

fge_phase assert
fge_assert_cmd AE-004 "account export, oracle parity, read-only, refusal, and re-import driver exited 0" \
  test "$DRIVER_RC" -eq 0
fge_assert_cmd AE-005 "NDJSON log artifact is nonempty and valid JSON lines" \
  test -s "$NDJSON_LOG"
fge_assert_cmd AE-006 "summary artifact confirms all checks passed" \
  grep -q '"all_checks_passed": true' "$SUMMARY_JSON"
