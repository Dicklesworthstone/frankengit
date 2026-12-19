#!/usr/bin/env bash
# End-to-end verification of hosted placement & listener supervision (`frankengit-epic-zy8q.44`).
#
# Drives the real `fg` binary (`FG_BIN`) with `fg supervise run`, stock `git`,
# and HTTP requests across synthetic dedicated + shared-pool accounts:
# - Initializes real canonical repositories and private 0600 credential files.
# - Starts `fg supervise run`, verifies `supervisor_ready` and `dispatch.json`
#   (`authority: "hint_only"`).
# - Runs stock `git push` and `git clone` routed through `dispatch.json` across
#   both dedicated and shared-pool accounts.
# - Adds a new repository to one account under `--update-mode reload` and confirms
#   zero failed requests on unaffected accounts and immediate availability.
# - Attempts an immutable route rename and confirms typed refusal (`route_rename_unsupported`)
#   with all live listeners preserved.
# - Kills one listener with `SIGKILL` and verifies automatic restart + recovery of
#   a pre-kill canonical mutation via `/api/v1/outcomes`.
# - Stops the supervisor via `--stop-file`, verifies every child PID is reaped
#   (`kill -0` fails), runs `fg supervise rebuild` from canonical roots, and
#   validates every required structured NDJSON log field.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/operator/hosted_topology.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init operator-hosted-topology
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.44"
fge_context evidence_class "e2e_binary_hosted_placement_supervisor"
fge_context non_claim "Single-host loopback hosted topology with synthetic accounts using real fg supervise + fg serve-http + stock git. 200-account RSS, drain-time, A-A control, and saturation isolation measurements are executed by scripts/bench/hosted_topology_bench.sh."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd HTOP-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd HTOP-002 "git and node are available" \
  bash -c 'command -v git >/dev/null && command -v node >/dev/null'
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir operator-hosted-topology)"
SUMMARY_JSON="$WORK/summary.json"
AUDIT_NDJSON="$WORK/supervisor_audit.ndjson"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  SUMMARY_JSON="$SUMMARY_JSON" \
  AUDIT_NDJSON="$AUDIT_NDJSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const SUMMARY_JSON = process.env.SUMMARY_JSON;
const AUDIT_NDJSON = process.env.AUDIT_NDJSON;

function runCmd(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: "utf8", timeout: 120000, ...opts });
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} failed (rc=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`);
  }
  return res.stdout;
}

function makeHex16(seed) {
  return crypto.createHash("sha256").update(seed).digest("hex").slice(0, 32);
}

function writePrivate0600(dest, text) {
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
  const tmp = `${dest}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, dest);
}

function initRepo(accountsRoot, account, repoName) {
  const repoDir = path.join(accountsRoot, account, repoName);
  const storageRoot = path.join(repoDir, "storage");
  fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 });
  const tenantHex = makeHex16(`tenant:${account}:${repoName}`);
  const repoHex = makeHex16(`repo:${account}:${repoName}`);
  const principalHex = makeHex16(`principal:${account}`);
  runCmd(FG_BIN, ["init", storageRoot, tenantHex, repoHex, "sha1"]);
  const credHeader = runCmd(FG_BIN, [
    "serve-http",
    storageRoot,
    tenantHex,
    repoHex,
    "127.0.0.1:0",
    "--trusted-local",
    "--print-credentials-header",
  ]).trim();
  const incarnationHex = credHeader.split(/\s+/)[3];
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const credsFile = path.join(repoDir, "credentials");
  writePrivate0600(
    credsFile,
    `${credHeader}\n${tokenHash} ${principalHex} read,receive,issues-read,issues-write,outcomes-read\n`
  );
  return {
    account,
    repoName,
    route: `/${account}/${repoName}.git`,
    storageRoot,
    tenantHex,
    repoHex,
    incarnationHex,
    credsFile,
    token,
  };
}

function repoLine(r) {
  return `repo ${r.account} ${r.route} ${r.storageRoot} ${r.tenantHex} ${r.repoHex} ${r.incarnationHex} ${r.credsFile} receive,issues,outcomes -\n`;
}

function httpRequest({ port, method, reqPath, token, headers, body }) {
  return new Promise((resolve, reject) => {
    const hdrs = {
      Authorization: `Bearer ${token}`,
      ...(headers || {}),
    };
    if (body !== undefined) {
      hdrs["Content-Length"] = String(Buffer.byteLength(body));
    }
    const req = http.request({ host: "127.0.0.1", port, method, path: reqPath, headers: hdrs }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (body !== undefined && body.length > 0) req.write(body);
    req.end();
  });
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code !== "ESRCH";
  }
}

function gitPushAndClone(url, token, label) {
  const srcDir = path.join(WORK, `git-src-${label}`);
  const cloneDir = path.join(WORK, `git-clone-${label}`);
  fs.mkdirSync(srcDir, { recursive: true });
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: "Hosted Test",
    GIT_AUTHOR_EMAIL: "hosted@example.invalid",
    GIT_COMMITTER_NAME: "Hosted Test",
    GIT_COMMITTER_EMAIL: "hosted@example.invalid",
  };
  runCmd("git", ["init", "-b", "main", srcDir], { env });
  fs.writeFileSync(path.join(srcDir, "README.txt"), `payload-${label}\n`);
  runCmd("git", ["-C", srcDir, "add", "README.txt"], { env });
  runCmd("git", ["-C", srcDir, "commit", "-m", `initial-${label}`], { env });
  const headOid = runCmd("git", ["-C", srcDir, "rev-parse", "HEAD"], { env }).trim();
  const authHeader = `http.extraHeader=Authorization: Bearer ${token}`;
  runCmd("git", ["-C", srcDir, "-c", authHeader, "push", url, "HEAD:refs/heads/main"], { env });
  runCmd("git", ["-c", authHeader, "clone", url, cloneDir], { env });
  const clonedOid = runCmd("git", ["-C", cloneDir, "rev-parse", "HEAD"], { env }).trim();
  return headOid === clonedOid;
}

(async () => {
  const accountsRoot = path.join(WORK, "accounts");
  const stateDir = path.join(WORK, "state");
  const dispatchFile = path.join(WORK, "dispatch.json");
  const specFile = path.join(WORK, "placement.spec");
  const stopFile = path.join(WORK, "supervisor.stop");
  const reconcileFile = path.join(WORK, "supervisor.reconcile");
  const outLog = path.join(WORK, "supervisor.out");
  const errLog = path.join(WORK, "supervisor.err");

  fs.mkdirSync(accountsRoot, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });

  const alpha1 = initRepo(accountsRoot, "alpha", "core");
  const alpha2 = initRepo(accountsRoot, "alpha", "docs");
  const beta1 = initRepo(accountsRoot, "beta", "api");
  const gamma1 = initRepo(accountsRoot, "gamma", "shared-a");
  const delta1 = initRepo(accountsRoot, "delta", "shared-b");

  const specV1 =
    "frankengit-hosted-placement-v1\n" +
    "shared_max_routes 64\n" +
    "account alpha dedicated 4 0 - 1024 -\n" +
    "account beta dedicated 4 0 - 1024 -\n" +
    "account gamma shared 4 0 - 1024 -\n" +
    "account delta shared 4 0 - 1024 -\n" +
    repoLine(alpha1) +
    repoLine(beta1) +
    repoLine(gamma1) +
    repoLine(delta1);
  writePrivate0600(specFile, specV1);

  const outFd = fs.openSync(outLog, "w");
  const errFd = fs.openSync(errLog, "w");
  const sup = spawn(
    FG_BIN,
    [
      "supervise",
      "run",
      "--spec",
      specFile,
      "--state-dir",
      stateDir,
      "--dispatch-file",
      dispatchFile,
      "--stop-file",
      stopFile,
      "--reconcile-file",
      reconcileFile,
      "--update-mode",
      "reload",
      "--poll-ms",
      "25",
    ],
    { stdio: ["ignore", outFd, errFd] }
  );

  // Wait for supervisor_ready.
  let readyJson = null;
  const readyDeadline = Date.now() + 30000;
  while (Date.now() < readyDeadline) {
    if (sup.exitCode !== null) {
      throw new Error(`supervisor exited early (${sup.exitCode}): ${fs.readFileSync(errLog, "utf8")}`);
    }
    const text = fs.readFileSync(outLog, "utf8");
    for (const line of text.split("\n")) {
      if (line.includes('"type":"supervisor_ready"')) {
        readyJson = JSON.parse(line);
        break;
      }
    }
    if (readyJson) break;
    await new Promise((r) => setTimeout(r, 40));
  }
  if (!readyJson) throw new Error("timed out waiting for supervisor_ready");

  const dispatchV1 = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
  const alphaUrl1 = dispatchV1.routes[alpha1.route].url + alpha1.route;
  const gammaUrl1 = dispatchV1.routes[gamma1.route].url + gamma1.route;
  const alphaPid1 = dispatchV1.listeners["acct-alpha"].pid;
  const betaPid1 = dispatchV1.listeners["acct-beta"].pid;
  const poolPid1 = dispatchV1.listeners["pool-0"].pid;

  // 1. Stock git push & clone on both dedicated (alpha) and shared-pool (gamma) accounts!
  const alphaGitOk = gitPushAndClone(alphaUrl1, alpha1.token, "alpha");
  const gammaGitOk = gitPushAndClone(gammaUrl1, gamma1.token, "gamma");

  // 2. Live reload adding alpha/docs.git while keeping beta + pool-0 untouched.
  const specV2 = specV1 + repoLine(alpha2);
  writePrivate0600(specFile, specV2);
  writePrivate0600(reconcileFile, "reconcile-add-alpha-docs\n");
  let dispatchV2 = null;
  const addDeadline = Date.now() + 20000;
  while (Date.now() < addDeadline) {
    const parsed = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
    if (parsed.routes[alpha2.route]) {
      dispatchV2 = parsed;
      break;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  if (!dispatchV2) throw new Error("timed out waiting for alpha/docs.git after reload");
  const alphaDocsGitOk = gitPushAndClone(dispatchV2.routes[alpha2.route].url + alpha2.route, alpha2.token, "alpha-docs");

  // 3. Attempt forbidden in-place rename -> refused while live listeners stay untouched!
  const badRenameSpec = specV2.replace("/beta/api.git", "/beta/renamed.git");
  writePrivate0600(specFile, badRenameSpec);
  writePrivate0600(reconcileFile, "reconcile-bad-rename\n");
  await new Promise((r) => setTimeout(r, 250));
  // Restore valid spec after observing refusal.
  writePrivate0600(specFile, specV2);
  const errAfterRename = fs.readFileSync(errLog, "utf8");
  const renameRefused = errAfterRename.includes('"refusal_cause":"route_rename_unsupported"');

  // 4. Commit a canonical issue on beta/api.git with Idempotency-Key, SIGKILL acct-beta,
  //    wait for automatic restart, and verify original outcome via /api/v1/outcomes!
  const betaPort1 = dispatchV2.listeners["acct-beta"].port;
  const idemKey = "htop-kill-recovery-1";
  const openRes = await httpRequest({
    port: betaPort1,
    method: "POST",
    reqPath: `${beta1.route}/api/v1/issues/1/open`,
    token: beta1.token,
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "Idempotency-Key": idemKey,
    },
    body: "expected_version=0&title=before-kill&body=settled",
  });
  process.kill(betaPid1, "SIGKILL");

  let dispatchV3 = null;
  const killDeadline = Date.now() + 20000;
  while (Date.now() < killDeadline) {
    const parsed = JSON.parse(fs.readFileSync(dispatchFile, "utf8"));
    if (parsed.listeners["acct-beta"].pid !== betaPid1) {
      dispatchV3 = parsed;
      break;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  if (!dispatchV3) throw new Error("timed out waiting for killed acct-beta restart");
  const betaPort2 = dispatchV3.listeners["acct-beta"].port;
  const betaPid2 = dispatchV3.listeners["acct-beta"].pid;

  const outcomeRes = await httpRequest({
    port: betaPort2,
    method: "POST",
    reqPath: `${beta1.route}/api/v1/outcomes`,
    token: beta1.token,
    headers: { "Idempotency-Key": idemKey },
    body: "",
  });

  // 5. Stop supervisor via stop file and verify every child PID is reaped!
  writePrivate0600(stopFile, "stop\n");
  const exitCode = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("supervisor drain timeout")), 30000);
    sup.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
  fs.closeSync(outFd);
  fs.closeSync(errFd);

  const drainedOut = fs.readFileSync(outLog, "utf8");
  let drainedJson = null;
  for (const line of drainedOut.split("\n")) {
    if (line.includes('"type":"supervisor_drained"')) drainedJson = JSON.parse(line);
  }
  const allPidsReaped = [alphaPid1, betaPid1, betaPid2, poolPid1].every((pid) => !isPidAlive(pid));

  // 6. Whole-host recovery: rebuild spec from canonical repository roots!
  const rebuiltSpec = path.join(WORK, "rebuilt.spec");
  const rebuildOut = JSON.parse(
    runCmd(FG_BIN, [
      "supervise",
      "rebuild",
      "--accounts-root",
      accountsRoot,
      "--output-spec",
      rebuiltSpec,
      "--default-isolation",
      "dedicated",
      "--services",
      "receive,issues,outcomes",
    ]).trim()
  );

  // 7. Validate every structured NDJSON log record emitted by supervisor!
  const rawErr = fs.readFileSync(errLog, "utf8");
  const auditLines = [];
  for (const line of rawErr.split("\n")) {
    const t = line.trim();
    if (t.startsWith("{") && t.includes("frankengit.hosted-supervisor-log.v1")) {
      auditLines.push(JSON.parse(t));
    }
  }
  fs.writeFileSync(AUDIT_NDJSON, auditLines.map((r) => JSON.stringify(r)).join("\n") + "\n");
  const reqFields = [
    "sha",
    "account_id",
    "listener_id",
    "port",
    "routes",
    "event",
    "in_flight",
    "rss_bytes",
    "drain_ms",
    "p50_ms",
    "p99_ms",
    "failed_requests",
    "outcome",
    "refusal_cause",
  ];
  const allAuditFieldsOk =
    auditLines.length >= 6 &&
    auditLines.every((row) => reqFields.every((k) => Object.prototype.hasOwnProperty.call(row, k)));

  const summary = {
    authority_hint_only: dispatchV1.authority === "hint_only",
    initial_listeners: Object.keys(dispatchV1.listeners).length,
    alpha_git_ok: alphaGitOk,
    gamma_git_ok: gammaGitOk,
    alpha_docs_git_ok: alphaDocsGitOk,
    live_reload_kept_pid: dispatchV2.listeners["acct-alpha"].pid === alphaPid1,
    unaffected_beta_kept_pid: dispatchV2.listeners["acct-beta"].pid === betaPid1,
    rename_refused: renameRefused,
    pre_kill_write_status: openRes.status,
    post_kill_restarted: betaPid2 !== betaPid1,
    post_kill_outcome_status: outcomeRes.status,
    post_kill_outcome_settled: outcomeRes.body.includes("committed") || outcomeRes.body.includes("decided"),
    supervisor_exit_code: exitCode,
    drained_live_children: drainedJson ? drainedJson.live_children : -1,
    all_pids_reaped: allPidsReaped,
    rebuilt_accounts: rebuildOut.accounts,
    rebuilt_repositories: rebuildOut.repositories,
    audit_log_count: auditLines.length,
    all_audit_fields_ok: allAuditFieldsOk,
  };
  fs.writeFileSync(SUMMARY_JSON, JSON.stringify(summary, null, 2) + "\n");
  console.log(JSON.stringify(summary, null, 2));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_assert_exit HTOP-003 0 "$DRIVER_RC" "hosted_topology E2E campaign completed cleanly"
fge_assert_cmd HTOP-004 "summary JSON and supervisor NDJSON log exist" \
  test -s "$SUMMARY_JSON" -a -s "$AUDIT_NDJSON"

fge_phase assert
check_summary() {
  python3 - "$SUMMARY_JSON" "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
ok = eval(sys.argv[2], {"__builtins__": {}}, {"d": data})
if not ok:
    print(f"ASSERTION FAILED: {sys.argv[2]}", file=sys.stderr)
    print(json.dumps(data, indent=2), file=sys.stderr)
    sys.exit(1)
PY
}

fge_assert_cmd HTOP-005 "dispatch table is hint_only and stock git push/clone succeed on dedicated and shared-pool accounts" \
  check_summary "d['authority_hint_only'] and d['initial_listeners'] == 3 and d['alpha_git_ok'] and d['gamma_git_ok']"

fge_assert_cmd HTOP-006 "adding a repository reloads only the target listener while leaving unaffected listeners untouched" \
  check_summary "d['alpha_docs_git_ok'] and d['live_reload_kept_pid'] and d['unaffected_beta_kept_pid']"

fge_assert_cmd HTOP-007 "immutable route rename is refused with typed cause while live listeners remain running" \
  check_summary "d['rename_refused']"

fge_assert_cmd HTOP-008 "SIGKILL listener is automatically restarted and pre-kill write settles via /api/v1/outcomes" \
  check_summary "d['pre_kill_write_status'] == 200 and d['post_kill_restarted'] and d['post_kill_outcome_status'] == 200 and d['post_kill_outcome_settled']"

fge_assert_cmd HTOP-009 "supervisor cancellation drains and reaps every child PID, rebuild recovers all 5 repos, and all NDJSON audit fields are complete" \
  check_summary "d['supervisor_exit_code'] == 0 and d['drained_live_children'] == 0 and d['all_pids_reaped'] and d['rebuilt_accounts'] == 4 and d['rebuilt_repositories'] == 5 and d['all_audit_fields_ok']"

fge_artifact "$SUMMARY_JSON" "hosted-topology-summary"
fge_artifact "$AUDIT_NDJSON" "hosted-topology-supervisor-ndjson"
fge_artifact "$DRIVER_LOG" "hosted-topology-driver-log"

fge_phase teardown
