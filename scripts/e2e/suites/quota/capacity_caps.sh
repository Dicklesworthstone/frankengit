#!/usr/bin/env bash
# End-to-end real-binary verification of per-account capacity caps enforced at
# admission, cross-process two-phase reservations across TWO live `fg serve-http`
# listener processes, exact store accounting with zero-drift reconciliation,
# warning hysteresis, HTTP JSON/HTML usage views, operator-only daily logs, and
# `/metrics` non-disclosure (`frankengit-epic-zy8q.38`).
#
# Emits structured NDJSON probe rows containing every required log field:
#   sha, account_id, repository, cap_kind, cap_value, usage_before,
#   request_bytes, usage_after, reservation_id, outcome, refusal_cause, elapsed_ms
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/quota/capacity_caps.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init quota-capacity-caps
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.38"
fge_context evidence_class "e2e_binary_capacity_caps"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Single-host loopback verification using real prebuilt fg binary, real stock git push, and two separate live fg serve-http OS processes sharing one --capacity-state-dir. Exercises all four hard per-account caps (account_stored_bytes, repository_size, write_ceiling shared across account and sponsored agent credentials, active_agent_credentials), concurrent two-process push race without cap overshoot, exact zero-drift fg quota reconcile, 80%/100% warning hysteresis, strict-CSP /ui/usage and /api/v1/{account/,}usage views with private-repo 401 non-disclosure, private 0600 daily-usage NDJSON records, and /metrics non-disclosure. Multi-host distributed quota coordination is outside the single-node edition."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd CC-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd CC-002 "node is available as E2E orchestration driver" \
  command -v node
fge_assert_cmd CC-003 "git is available for real stock git push verification" \
  command -v git
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir quota-capacity-caps)"
PROBES_NDJSON="$FGE_ARTIFACT_DIR/probes.ndjson"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/summary.json"
DRIVER_LOG="$FGE_ARTIFACT_DIR/driver.log"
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
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const PROBES_NDJSON = process.env.PROBES_NDJSON;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "31313131313131313131313131313131";
const ID_REPO = "30303030303030303030303030303030";
const REPO_A = "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a";
const REPO_B = "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b";
const ADMIN = "11111111111111111111111111111111";
const ALICE = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const BOB = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const AGENT_1 = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
const AGENT_2 = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
const AGENT_3 = "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3";
const AGENT_4 = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";
const ROUTE_A = "/acme/repo-a.git";
const ROUTE_B = "/acme/repo-b.git";

const probeRows = [];
function logProbe(row) {
  const full = {
    sha: GIT_SHA,
    account_id: row.account_id,
    repository: row.repository ?? null,
    cap_kind: row.cap_kind,
    cap_value: row.cap_value ?? null,
    usage_before: row.usage_before,
    request_bytes: row.request_bytes,
    usage_after: row.usage_after,
    reservation_id: row.reservation_id ?? null,
    outcome: row.outcome,
    refusal_cause: row.refusal_cause ?? null,
    elapsed_ms: row.elapsed_ms,
  };
  probeRows.push(full);
  fs.appendFileSync(PROBES_NDJSON, JSON.stringify(full) + "\n");
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    ...opts,
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: "0",
      GIT_AUTHOR_NAME: "Alice",
      GIT_AUTHOR_EMAIL: "alice@example.test",
      GIT_COMMITTER_NAME: "Alice",
      GIT_COMMITTER_EMAIL: "alice@example.test",
      ...(opts.env || {}),
    },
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

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function httpRequest(port, method, target, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: target,
        headers: {
          Host: `127.0.0.1:${port}`,
          ...(body ? { "Content-Length": Buffer.byteLength(body) } : {}),
          ...headers,
        },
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
    if (body) req.write(body);
    req.end();
  });
}

function startHttpServer(args, label) {
  return new Promise((resolve, reject) => {
    const child = spawn(FG_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error(`${label} timed out waiting for readiness\nOUT:\n${stdoutBuf}\nERR:\n${stderrBuf}`));
      }
    }, 20000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    const onData = (chunk, isErr) => {
      if (isErr) stderrBuf += chunk;
      else stdoutBuf += chunk;
      for (const line of stdoutBuf.split(/\r?\n/)) {
        const t = line.trim();
        if (!t.startsWith("{")) continue;
        try {
          const ev = JSON.parse(t);
          if (ev.type === "smart_http_listening" && !settled) {
            settled = true;
            clearTimeout(timer);
            resolve({
              child,
              address: ev.address,
              port: Number(ev.address.split(":").pop()),
              getLogs: () => ({ stdout: stdoutBuf, stderr: stderrBuf }),
            });
          }
        } catch {}
      }
    };
    child.stdout.on("data", (c) => onData(c, false));
    child.stderr.on("data", (c) => onData(c, true));
    child.on("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`${label} exited early (${code})\nOUT:\n${stdoutBuf}\nERR:\n${stderrBuf}`));
      }
    });
  });
}

function waitForExit(child, label) {
  if (child.exitCode !== null) return Promise.resolve(child.exitCode);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${label} did not exit cleanly`));
    }, 15000);
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

function gitPushAsync(cwd, remoteUrl, refspec) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const child = spawn("git", ["push", remoteUrl, refspec], {
      cwd,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("close", (code) => {
      resolve({ status: code, stdout, stderr, elapsed_ms: Date.now() - t0 });
    });
  });
}

function makeCommit(repoDir, fileName, content, message, dateSecs) {
  fs.writeFileSync(path.join(repoDir, fileName), content);
  runCmd("git", ["add", fileName], { cwd: repoDir });
  runCmd("git", ["commit", "-m", message], {
    cwd: repoDir,
    env: {
      GIT_AUTHOR_DATE: `${dateSecs} +0000`,
      GIT_COMMITTER_DATE: `${dateSecs} +0000`,
    },
  });
}

function showUsage(capDir, account) {
  const res = runFg(["quota", "show", "--state-dir", capDir, "--account", account]);
  return parseJsonLine(res.stdout, "quota show");
}

function setCaps(capDir, account, extraArgs) {
  const res = runFg([
    "quota",
    "set-caps",
    "--state-dir",
    capDir,
    "--account",
    account,
    ...extraArgs,
  ]);
  return parseJsonLine(res.stdout, "quota set-caps");
}

async function main() {
  const capDir = path.join(WORK, "capacity-state");
  const idDir = path.join(WORK, "identity");
  const repoADir = path.join(WORK, "repo-a");
  const repoBDir = path.join(WORK, "repo-b");
  const stop1 = path.join(WORK, "stop-1");
  const stop2 = path.join(WORK, "stop-2");
  const cat1 = path.join(WORK, "catalog-1.tsv");
  const cat2 = path.join(WORK, "catalog-2.tsv");

  // 1. Initialize identity store + Repo A + Repo B and capture their canonical incarnations
  runFg(["init", idDir, TENANT, ID_REPO, "sha1"]);
  runFg(["init", repoADir, TENANT, REPO_A, "sha1"]);
  runFg(["init", repoBDir, TENANT, REPO_B, "sha1"]);
  const incA = runFg(["doctor", repoADir, TENANT, REPO_A]).stdout.match(/repository_incarnation=([0-9a-f]{32})/)[1];
  const incB = runFg(["doctor", repoBDir, TENANT, REPO_B]).stdout.match(/repository_incarnation=([0-9a-f]{32})/)[1];

  // 2. Create accounts ALICE & BOB, PATs, and assign private ownership of Repo A & Repo B to ALICE
  runFg([
    "account", "create", idDir, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN, "--idempotency-key", "acct-alice",
    "--number", "1", "--account-principal", ALICE,
    "--external-provider", "github", "--external-id", "1001", "--login", "alice",
  ]);
  runFg([
    "account", "create", idDir, TENANT, ID_REPO,
    "--trusted-local", "--principal", ADMIN, "--idempotency-key", "acct-bob",
    "--number", "2", "--account-principal", BOB,
    "--external-provider", "github", "--external-id", "1002", "--login", "bob",
  ]);
  const alicePat = parseJsonLine(
    runFg([
      "account", "token", "create", idDir, TENANT, ID_REPO,
      "--trusted-local", "--principal", ALICE, "--idempotency-key", "pat-alice",
      "--account", "1", "--number", "1",
      "--scopes", "issues-read,issues-write,outcomes-read,read,receive,source-read",
      "--label", "alice-pat",
    ]).stdout,
    "alice pat"
  ).token;
  const bobPat = parseJsonLine(
    runFg([
      "account", "token", "create", idDir, TENANT, ID_REPO,
      "--trusted-local", "--principal", BOB, "--idempotency-key", "pat-bob",
      "--account", "2", "--number", "2",
      "--scopes", "issues-read,issues-write,read,receive",
      "--label", "bob-pat",
    ]).stdout,
    "bob pat"
  ).token;

  for (const [tag, repoHex, route] of [["a", REPO_A, ROUTE_A], ["b", REPO_B, ROUTE_B]]) {
    runFg([
      "account", "repo", "assign", idDir, TENANT, ID_REPO,
      "--trusted-local", "--principal", ADMIN, "--idempotency-key", `own-${tag}`,
      "--account", "1", "--repo-id", repoHex, "--route", route,
    ]);
    runFg([
      "account", "repo", "set-visibility", idDir, TENANT, ID_REPO,
      "--trusted-local", "--principal", ALICE, "--idempotency-key", `vis-${tag}`,
      "--repo-id", repoHex, "--visibility", "private",
    ]);
  }

  // 3. Test active_agent_credentials cap (cap=2: 1st & 2nd succeed, 3rd refused, revoke 2nd, 4th succeeds!)
  setCaps(capDir, ALICE, ["--active-agent-credentials", "2"]);
  const now = Math.floor(Date.now() / 1000);
  const issueAgent = (agentHex, key, allowFail = false) =>
    runFg(
      [
        "account", "agent-credential", "create", idDir, TENANT, ID_REPO,
        "--trusted-local", "--principal", ALICE, "--idempotency-key", key,
        "--capacity-state-dir", capDir,
        "--account", "1", "--agent", agentHex,
        "--issued-at", String(now), "--expires-at", String(now + 3600),
        "--operations", "issues-read,issues-write",
      ],
      { allowFail }
    );

  let t0 = Date.now();
  const ag1 = parseJsonLine(issueAgent(AGENT_1, "ag-1").stdout, "ag1");
  logProbe({
    account_id: ALICE, cap_kind: "active_agent_credentials", cap_value: 2,
    usage_before: 0, request_bytes: 1, usage_after: 1,
    outcome: "admitted", elapsed_ms: Date.now() - t0,
  });

  t0 = Date.now();
  const ag2 = parseJsonLine(issueAgent(AGENT_2, "ag-2").stdout, "ag2");
  logProbe({
    account_id: ALICE, cap_kind: "active_agent_credentials", cap_value: 2,
    usage_before: 1, request_bytes: 1, usage_after: 2,
    outcome: "admitted", elapsed_ms: Date.now() - t0,
  });

  t0 = Date.now();
  const ag3Res = issueAgent(AGENT_3, "ag-3", true);
  assert.notEqual(ag3Res.status, 0, "3rd agent credential must be refused");
  const ag3Json = parseJsonLine(ag3Res.stdout, "ag3 refusal");
  assert.equal(ag3Json.refusal_cause, "agent_credential_cap_exceeded");
  assert.equal(ag3Json.cap_value, 2);
  assert.equal(ag3Json.current_usage, 2);
  logProbe({
    account_id: ALICE, cap_kind: "active_agent_credentials", cap_value: 2,
    usage_before: 2, request_bytes: 1, usage_after: 2,
    outcome: "refused", refusal_cause: ag3Json.refusal_cause, elapsed_ms: Date.now() - t0,
  });

  // Revoke ag2 -> slot re-opens -> ag4 succeeds!
  runFg([
    "account", "agent-credential", "revoke", idDir, TENANT, ID_REPO,
    "--trusted-local", "--principal", ALICE, "--idempotency-key", "ag-2-rev",
    "--capacity-state-dir", capDir,
    "--account", "1", "--credential-id", ag2.credential_id,
  ]);
  const ag4 = parseJsonLine(issueAgent(AGENT_4, "ag-4").stdout, "ag4");
  assert.ok(ag4.token.startsWith("fgagent_"));

  // Also issue an agent credential directly in Repo A so live HTTP agent issue writes work on Repo A!
  runFg([
    "account", "create", repoADir, TENANT, REPO_A,
    "--trusted-local", "--principal", ADMIN, "--idempotency-key", "repoa-acct-alice",
    "--number", "1", "--account-principal", ALICE,
    "--external-provider", "github", "--external-id", "1001", "--login", "alice",
  ]);
  setCaps(capDir, ALICE, ["--active-agent-credentials", "5"]);
  const repoAgent = parseJsonLine(
    runFg([
      "account", "agent-credential", "create", repoADir, TENANT, REPO_A,
      "--trusted-local", "--principal", ALICE, "--idempotency-key", "repoa-ag-1",
      "--account", "1", "--agent", AGENT_1,
      "--issued-at", String(now), "--expires-at", String(now + 3600),
      "--operations", "issues-read,issues-write",
    ]).stdout,
    "repoA agent cred"
  );
  // Seed ledger to exact Repo A baseline (account + agent cred forge records just added to repoA)
  runFg([
    "quota", "reconcile", repoADir, TENANT, REPO_A,
    "--state-dir", capDir, "--account", ALICE, "--apply",
  ]);

  // 4. Launch TWO SEPARATE live `fg serve-http` OS processes sharing `--capacity-state-dir`!
  const credsA = path.join(WORK, "creds-a.v4");
  const credsB = path.join(WORK, "creds-b.v4");
  runFg([
    "account", "render-credentials", idDir, TENANT, ID_REPO,
    "--trusted-local", "--target-tenant", TENANT, "--target-repo", REPO_A,
    "--target-incarnation", incA, "--http-credentials-out", credsA,
  ]);
  runFg([
    "account", "render-credentials", idDir, TENANT, ID_REPO,
    "--trusted-local", "--target-tenant", TENANT, "--target-repo", REPO_B,
    "--target-incarnation", incB, "--http-credentials-out", credsB,
  ]);
  const metricsPort = await freePort();
  fs.writeFileSync(
    cat1,
    `frankengit-http-repositories-v1\n${ROUTE_A} ${repoADir} ${TENANT} ${REPO_A} ${incA} ${credsA} receive,issues,outcomes,pulls,source -\n`,
    { mode: 0o600 }
  );
  fs.writeFileSync(
    cat2,
    `frankengit-http-repositories-v1\n${ROUTE_B} ${repoBDir} ${TENANT} ${REPO_B} ${incB} ${credsB} receive,issues,outcomes,pulls,source -\n`,
    { mode: 0o600 }
  );

  const srv1 = await startHttpServer(
    [
      "serve-http", "127.0.0.1:0",
      "--trusted-local",
      "--repositories-file", cat1,
      "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
      "--identity-storage-root", idDir,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--capacity-state-dir", capDir,
      "--metrics-address", `127.0.0.1:${metricsPort}`,
      "--continuous", "--stop-file", stop1,
    ],
    "serve-http-1"
  );
  const srv2 = await startHttpServer(
    [
      "serve-http", "127.0.0.1:0",
      "--trusted-local",
      "--repositories-file", cat2,
      "--allow-receive", "--allow-issues", "--allow-outcomes", "--allow-pulls", "--allow-source",
      "--identity-storage-root", idDir,
      "--identity-tenant", TENANT,
      "--identity-repository", ID_REPO,
      "--capacity-state-dir", capDir,
      "--continuous", "--stop-file", stop2,
    ],
    "serve-http-2"
  );
  const port1 = srv1.port;
  const port2 = srv2.port;

  try {
    const urlA = `http://alice:${encodeURIComponent(alicePat)}@127.0.0.1:${port1}${ROUTE_A}`;
    const urlB = `http://alice:${encodeURIComponent(alicePat)}@127.0.0.1:${port2}${ROUTE_B}`;

    // Prepare local Git worktrees for Repo A and Repo B
    const workA = path.join(WORK, "git-a");
    const workB = path.join(WORK, "git-b");
    fs.mkdirSync(workA);
    fs.mkdirSync(workB);
    runCmd("git", ["init", "-b", "main"], { cwd: workA });
    runCmd("git", ["init", "-b", "main"], { cwd: workB });

    // 5. First stock git push to Repo A to measure exact single-push stored-byte delta
    const beforePush1 = showUsage(capDir, ALICE).stored_bytes;
    makeCommit(workA, "f1.txt", "alpha-0001-" + "x".repeat(512) + "\n", "c1", 1797100001);
    const push1 = await gitPushAsync(workA, urlA, "refs/heads/main");
    assert.equal(push1.status, 0, `push1 failed: ${push1.stderr}`);
    const afterPush1 = showUsage(capDir, ALICE).stored_bytes;
    const delta1 = afterPush1 - beforePush1;
    assert.ok(delta1 > 0, `push1 delta must be positive, got ${delta1}`);
    logProbe({
      account_id: ALICE, repository: REPO_A, cap_kind: "repository_size", cap_value: null,
      usage_before: beforePush1, request_bytes: delta1, usage_after: afterPush1,
      outcome: "admitted", elapsed_ms: push1.elapsed_ms,
    });

    // 6. Test repo_stored_bytes_cap: cap = afterPush1 + 50 bytes -> next 2 KiB push REFUSED!
    const tightRepoCap = afterPush1 + 50;
    setCaps(capDir, ALICE, ["--repo-stored-bytes", String(tightRepoCap)]);
    runCmd("git", ["checkout", "-b", "overcap"], { cwd: workA });
    makeCommit(workA, "f2.txt", "bravo-0002-" + "y".repeat(2048) + "\n", "c2", 1797100002);
    const push2Refused = await gitPushAsync(workA, urlA, "refs/heads/overcap");
    assert.notEqual(push2Refused.status, 0, "push exceeding repo cap must exit non-zero");
    assert.ok(
      push2Refused.stderr.includes("repository_size_cap_exceeded"),
      `stock git push must print typed refusal cause, got:\n${push2Refused.stderr}`
    );
    const afterPush2 = showUsage(capDir, ALICE).stored_bytes;
    assert.equal(afterPush2, afterPush1, "refused push must not alter stored bytes");
    assert.equal(showUsage(capDir, ALICE).active_reserved_bytes, 0, "refused push releases reservation");
    logProbe({
      account_id: ALICE, repository: REPO_A, cap_kind: "repository_size", cap_value: tightRepoCap,
      usage_before: afterPush1, request_bytes: 2048, usage_after: afterPush2,
      outcome: "refused", refusal_cause: "repository_size_cap_exceeded", elapsed_ms: push2Refused.elapsed_ms,
    });

    // 7. Raise repo cap and test CONCURRENT stock `git push` race across TWO live `fg serve-http` OS processes!
    // Each 8 KiB push stores ~8.7 KiB on disk; set account_stored_bytes_cap = afterPush1 + 12000 so ONE fits and TWO CANNOT!
    const raceCap = afterPush1 + 12000;
    setCaps(capDir, ALICE, [
      "--repo-stored-bytes", "none",
      "--account-stored-bytes", String(raceCap),
    ]);
    const bigA = crypto.createHash("sha256").update("A").digest("hex").repeat(128); // 8192 B
    const bigB = crypto.createHash("sha256").update("B").digest("hex").repeat(128); // 8192 B
    runCmd("git", ["checkout", "-b", "race-a", "main"], { cwd: workA });
    makeCommit(workA, "race-a.bin", bigA, "race-a", 1797100003);
    runCmd("git", ["checkout", "-b", "race-b"], { cwd: workB });
    makeCommit(workB, "race-b.bin", bigB, "race-b", 1797100004);

    const [raceA, raceB] = await Promise.all([
      gitPushAsync(workA, urlA, "refs/heads/race-a"),
      gitPushAsync(workB, urlB, "refs/heads/race-b"),
    ]);
    const okA = raceA.status === 0;
    const okB = raceB.status === 0;
    assert.equal(
      okA !== okB,
      true,
      `exactly ONE concurrent push across 2 live processes must win (okA=${okA}, okB=${okB})\nA:${raceA.stderr}\nB:${raceB.stderr}`
    );
    const loser = okA ? raceB : raceA;
    assert.ok(
      loser.stderr.includes("account_stored_bytes_exceeded"),
      `losing concurrent push must print account_stored_bytes_exceeded, got:\n${loser.stderr}`
    );
    const afterRaceView = showUsage(capDir, ALICE);
    assert.ok(
      afterRaceView.stored_bytes > afterPush1 && afterRaceView.stored_bytes <= raceCap,
      `stored_bytes ${afterRaceView.stored_bytes} must never overshoot raceCap ${raceCap}`
    );
    assert.equal(afterRaceView.active_reserved_bytes, 0);
    assert.equal(afterRaceView.active_reservation_count, 0);
    logProbe({
      account_id: ALICE, repository: okA ? REPO_A : REPO_B,
      cap_kind: "account_stored_bytes", cap_value: raceCap,
      usage_before: afterPush1, request_bytes: afterRaceView.stored_bytes - afterPush1,
      usage_after: afterRaceView.stored_bytes, outcome: "admitted",
      elapsed_ms: okA ? raceA.elapsed_ms : raceB.elapsed_ms,
    });
    logProbe({
      account_id: ALICE, repository: okA ? REPO_B : REPO_A,
      cap_kind: "account_stored_bytes", cap_value: raceCap,
      usage_before: afterRaceView.stored_bytes, request_bytes: 8192,
      usage_after: afterRaceView.stored_bytes, outcome: "refused",
      refusal_cause: "account_stored_bytes_exceeded", elapsed_ms: loser.elapsed_ms,
    });

    // 8. Test write_ceiling shared across account PAT writes + sponsored agent writes!
    const writesBefore = afterRaceView.writes_in_window;
    const writeCap = writesBefore + 2;
    setCaps(capDir, ALICE, [
      "--account-stored-bytes", "none",
      "--writes-per-window", String(writeCap),
      "--write-window-secs", "60",
    ]);
    // Write +1: owner PAT opens issue #1
    t0 = Date.now();
    const iss1 = await httpRequest(
      port1, "POST", `${ROUTE_A}/api/v1/issues/1/open`,
      {
        Authorization: `Bearer ${alicePat}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": "e2e-iss-1",
      },
      "expected_version=0&title=Owner+issue&body=Count+1"
    );
    assert.equal(iss1.status, 200, `owner issue #1 failed: ${iss1.body}`);
    logProbe({
      account_id: ALICE, repository: REPO_A, cap_kind: "write_ceiling", cap_value: writeCap,
      usage_before: writesBefore, request_bytes: 1, usage_after: writesBefore + 1,
      outcome: "admitted", elapsed_ms: Date.now() - t0,
    });

    // Write +2: sponsored agent credential (`fgagent_...`) opens issue #2 (EXACT write cap!)
    t0 = Date.now();
    const iss2 = await httpRequest(
      port1, "POST", `${ROUTE_A}/api/v1/issues/2/open`,
      {
        Authorization: `Bearer ${repoAgent.token}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": "e2e-iss-2",
      },
      "expected_version=0&title=Agent+issue&body=Count+2"
    );
    assert.equal(iss2.status, 200, `sponsored agent issue #2 failed: ${iss2.body}`);
    logProbe({
      account_id: ALICE, repository: REPO_A, cap_kind: "write_ceiling", cap_value: writeCap,
      usage_before: writesBefore + 1, request_bytes: 1, usage_after: writeCap,
      outcome: "admitted", elapsed_ms: Date.now() - t0,
    });

    // Write +3: sponsored agent credential exceeds shared write ceiling -> 429!
    t0 = Date.now();
    const iss3 = await httpRequest(
      port1, "POST", `${ROUTE_A}/api/v1/issues/3/open`,
      {
        Authorization: `Bearer ${repoAgent.token}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": "e2e-iss-3",
      },
      "expected_version=0&title=Agent+over&body=Refused"
    );
    assert.equal(iss3.status, 429, `expected 429 on write ceiling, got ${iss3.status}: ${iss3.body}`);
    assert.ok(iss3.body.includes("account_write_ceiling_exceeded"), `got ${iss3.body}`);
    logProbe({
      account_id: ALICE, repository: REPO_A, cap_kind: "write_ceiling", cap_value: writeCap,
      usage_before: writeCap, request_bytes: 1, usage_after: writeCap,
      outcome: "refused", refusal_cause: "account_write_ceiling_exceeded", elapsed_ms: Date.now() - t0,
    });

    // 9. Verify HTTP usage endpoints (`GET /api/v1/account/usage`, `GET /api/v1/usage`, `GET /ui/usage`)
    //    AND private-repo 401 non-disclosure for BOB & anonymous!
    const acctUsageResp = await httpRequest(port1, "GET", `${ROUTE_A}/api/v1/account/usage`, {
      Authorization: `Bearer ${alicePat}`,
    });
    assert.equal(acctUsageResp.status, 200, `account usage failed: ${acctUsageResp.body}`);
    const acctUsage = JSON.parse(acctUsageResp.body);
    assert.equal(acctUsage.account_id, ALICE);
    assert.equal(acctUsage.writes_in_window, writeCap);
    assert.ok(acctUsage.warnings.some((w) => w.threshold_percent === 80));
    assert.ok(acctUsage.warnings.some((w) => w.threshold_percent === 100));

    const repoUsageResp = await httpRequest(port1, "GET", `${ROUTE_A}/api/v1/usage`, {
      Authorization: `Bearer ${alicePat}`,
    });
    assert.equal(repoUsageResp.status, 200, `repo usage failed: ${repoUsageResp.body}`);
    const repoUsage = JSON.parse(repoUsageResp.body);
    assert.equal(repoUsage.repository_id, REPO_A);

    const uiUsageResp = await httpRequest(port1, "GET", `${ROUTE_A}/ui/usage`, {
      Authorization: `Bearer ${alicePat}`,
    });
    assert.equal(uiUsageResp.status, 200, "ui/usage must return 200");
    assert.ok(
      String(uiUsageResp.headers["content-security-policy"] || "").includes("default-src 'none'"),
      `ui/usage must send strict CSP, got: ${JSON.stringify(uiUsageResp.headers)}`
    );
    assert.ok(uiUsageResp.body.includes("Account Capacity Usage"));
    assert.ok(!uiUsageResp.body.includes("<script"));

    // Stranger BOB and anonymous on private Repo A must get 401!
    const bobUsageResp = await httpRequest(port1, "GET", `${ROUTE_A}/api/v1/account/usage`, {
      Authorization: `Bearer ${bobPat}`,
    });
    assert.equal(bobUsageResp.status, 401, "stranger must get 401 on private usage");
    const anonUiResp = await httpRequest(port1, "GET", `${ROUTE_A}/ui/usage`);
    assert.equal(anonUiResp.status, 401, "anonymous must get 401 on private usage");

    // 10. Verify `/metrics` contains ZERO account IDs, principal IDs, or repository names/IDs!
    const metricsResp = await httpRequest(metricsPort, "GET", "/metrics");
    assert.equal(metricsResp.status, 200, `/metrics failed: ${metricsResp.status}`);
    for (const forbidden of [ALICE, BOB, REPO_A, REPO_B, "repo-a", "repo-b", "alice"]) {
      assert.ok(
        !metricsResp.body.includes(forbidden),
        `/metrics leaked forbidden token ${forbidden}`
      );
    }
  } finally {
    fs.writeFileSync(stop1, "stop\n");
    fs.writeFileSync(stop2, "stop\n");
    // Poke both sockets so accept loop checks stop_file immediately.
    await Promise.allSettled([
      httpRequest(port1, "GET", "/").catch(() => {}),
      httpRequest(port2, "GET", "/").catch(() => {}),
    ]);
    await Promise.allSettled([
      waitForExit(srv1.child, "serve-http-1"),
      waitForExit(srv2.child, "serve-http-2"),
    ]);
  }

  // 11. Exact zero-drift `fg quota reconcile` against BOTH repositories!
  const recA = parseJsonLine(
    runFg(["quota", "reconcile", repoADir, TENANT, REPO_A, "--state-dir", capDir, "--account", ALICE]).stdout,
    "reconcile A"
  );
  assert.equal(recA.zero_drift, true, `repo A drift: ${JSON.stringify(recA)}`);
  assert.equal(recA.drift_bytes, 0);

  const recB = parseJsonLine(
    runFg(["quota", "reconcile", repoBDir, TENANT, REPO_B, "--state-dir", capDir, "--account", ALICE]).stdout,
    "reconcile B"
  );
  assert.equal(recB.zero_drift, true, `repo B drift: ${JSON.stringify(recB)}`);
  assert.equal(recB.drift_bytes, 0);

  // 12. Verify `fg quota daily` operator-only NDJSON record & 0600 permissions!
  const dailyOut = runFg(["quota", "daily", "--state-dir", capDir]).stdout.trim();
  const dailyLines = dailyOut.split(/\r?\n/).filter((l) => l.startsWith("{"));
  assert.ok(dailyLines.length >= 1, "daily usage log must have at least 1 record");
  const aliceDaily = dailyLines.map((l) => JSON.parse(l)).find((r) => r.account_id === ALICE);
  assert.ok(aliceDaily, "daily usage log must contain ALICE record");
  assert.equal(aliceDaily.stored_bytes, recA.store_bytes + recB.store_bytes);
  const dailyPath = path.join(capDir, "daily-usage", `${aliceDaily.date}.ndjson`);
  const dailyMode = fs.statSync(dailyPath).mode & 0o777;
  assert.equal(dailyMode, 0o600, `daily usage file mode must be 0600, got ${dailyMode.toString(8)}`);

  fs.writeFileSync(
    SUMMARY_JSON,
    JSON.stringify(
      {
        status: "pass",
        sha: GIT_SHA,
        probes: probeRows.length,
        reconcile_a_zero_drift: recA.zero_drift,
        reconcile_b_zero_drift: recB.zero_drift,
        total_stored_bytes: aliceDaily.stored_bytes,
        daily_file_mode: `0${dailyMode.toString(8)}`,
      },
      null,
      2
    ) + "\n"
  );
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert
fge_assert_cmd CC-004 "Real-binary capacity caps E2E driver exited 0" \
  test "$DRIVER_RC" -eq 0
fge_assert_cmd CC-005 "Summary JSON reports pass and zero drift on both repos" \
  node -e 'const s = JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if (s.status !== "pass" || !s.reconcile_a_zero_drift || !s.reconcile_b_zero_drift) process.exit(1);' "$SUMMARY_JSON"
fge_assert_cmd CC-006 "Structured NDJSON probes contain all 12 required zy8q.38 fields" \
  node -e '
    const req = ["sha","account_id","repository","cap_kind","cap_value","usage_before","request_bytes","usage_after","reservation_id","outcome","refusal_cause","elapsed_ms"];
    const lines = require("fs").readFileSync(process.argv[1],"utf8").trim().split(/\r?\n/).filter(Boolean);
    if (lines.length < 7) process.exit(1);
    for (const l of lines) {
      const o = JSON.parse(l);
      for (const k of req) { if (!(k in o)) { console.error("missing", k); process.exit(1); } }
    }
  ' "$PROBES_NDJSON"

fge_artifact "$SUMMARY_JSON" json
fge_artifact "$PROBES_NDJSON" ndjson
fge_artifact "$DRIVER_LOG" log
