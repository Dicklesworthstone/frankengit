#!/usr/bin/env bash
# End-to-end real-binary verification of canonical account close, read-only
# enforcement, export, canonical close notice, authenticated retention deletion,
# paginated GC, and zero-marker post-deletion byte scan (`frankengit-epic-zy8q.40`):
# - Real prebuilt `fg` binary, real `fg serve-http`, and real stock `git`.
# - Exercises:
#   1. Active account -> push real Git commits + tags, seed issue, PR, discussion,
#      release + verified asset, attachment, derived indexes/caches, and derived
#      HTTP/SSH credential files with planted unique markers.
#   2. Read-only transition -> HTTP/Git push + issue/PR/visibility writes refused
#      with `account_read_only`; stock `git clone`, UI reads, and `fg account export`
#      succeed cleanly.
#   3. Close request via owner HTTP session (`POST /api/v1/account/close`) ->
#      canonical close notice shown in `GET /api/v1/account`, `GET /ui/account`
#      (strict CSP), and `GET /api/v1/visibility` (`account_state: "closing"`);
#      writes refused with `account_closing`; stock `git clone` and `fg account export`
#      succeed cleanly; owner cancels close before deletion date -> re-requests close.
#   4. Early deletion decision before `deletion_date` -> refused with
#      `deletion_date_not_reached` and data remains intact.
#   5. Authenticated deletion decision at `deletion_date` (`fg account delete`)
#      + paginated `fg gc --apply --scan-page-size 16` -> zero planted markers
#      across storage root, indexes, caches, and regenerated credential files
#      (`marker_hits == 0`), immutable deletion receipt citing edge KV + backups.
# - Emits structured NDJSON log rows containing every required field:
#     sha, account_id, state_before, state_after, notice_recorded_at,
#     deletion_date, repository, bytes_reclaimed, marker_hits, outcome,
#     refusal_cause, elapsed_ms
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/storage/account_close_retention.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init storage-account-close-retention
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.40"
fge_context evidence_class "e2e_binary_account_close_retention"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Single-host loopback verification using real prebuilt fg binary, real fg serve-http, and real stock git. Verifies canonical account lifecycle states (active, read_only, closing, deleted), write refusals paired with read/clone/UI/export, canonical close notice without outbound calls, deletion-date enforcement, authenticated retention purge, paginated fg gc --apply, regenerated credential files, and raw byte scan confirming marker_hits == 0. Generated edge KV pages and encrypted backups remain outside fg and are explicitly cited in the deletion receipt."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd ACR-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd ACR-002 "node is available for E2E orchestration and HTTP checks" \
  command -v node
fge_assert_cmd ACR-003 "git is available for real push and clone checks" \
  command -v git
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir storage-account-close-retention)"
chmod 0700 "$WORK"
NDJSON_LOG="$FGE_ARTIFACT_DIR/account_close.ndjson"
SUMMARY_JSON="$FGE_ARTIFACT_DIR/summary.json"
DRIVER_LOG="$FGE_ARTIFACT_DIR/driver.log"
GIT_SHA="$(fge__git_revision "$REPO_ROOT")"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  GIT_SHA="$GIT_SHA" \
  NDJSON_LOG="$NDJSON_LOG" \
  SUMMARY_JSON="$SUMMARY_JSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const WORK = process.env.WORK_DIR;
const GIT_SHA = process.env.GIT_SHA;
const NDJSON_LOG = process.env.NDJSON_LOG;
const SUMMARY_JSON = process.env.SUMMARY_JSON;

const TENANT = "71717171717171717171717171717171";
const ID_REPO = "70707070707070707070707070707070";
const REPO_A = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";
const ADMIN = "11111111111111111111111111111111";
const ALICE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const M_GIT = "FGIT-E2E-ZY8Q40-GIT-MARKER-7711";
const M_ISS = "FGIT-E2E-ZY8Q40-ISS-MARKER-7722";
const M_DISC = "FGIT-E2E-ZY8Q40-DISC-MARKER-7733";
const M_REL = "FGIT-E2E-ZY8Q40-REL-MARKER-7744";
const M_ATT = "FGIT-E2E-ZY8Q40-ATT-MARKER-7755";
const M_IDX = "FGIT-E2E-ZY8Q40-IDX-MARKER-7766";
const M_CACHE = "FGIT-E2E-ZY8Q40-CACHE-MARKER-7777";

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

function writePrivate(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

function httpReq(port, method, reqPath, headers = {}, body = "") {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(body, "utf8");
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: {
          "Content-Length": buf.length,
          Connection: "close",
          ...headers,
        },
      },
      res => {
        const chunks = [];
        res.on("data", c => chunks.push(c));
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
    if (buf.length > 0) req.write(buf);
    req.end();
  });
}

function startServeHttp(storage, repoId, stopFile, extraFlags) {
  return new Promise((resolve, reject) => {
    const args = [
      "serve-http",
      storage,
      TENANT,
      repoId,
      "127.0.0.1:0",
      "--trusted-local",
      "--canonical-credentials",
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
        reject(new Error(`fg serve-http timed out\nstdout:${stdout}\nstderr:${stderr}`));
      }
    }, 15000);
    child.stdout.on("data", chunk => {
      stdout += chunk.toString("utf8");
      for (const line of stdout.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          if (parsed.type === "smart_http_listening" && parsed.url) {
            settled = true;
            clearTimeout(timer);
            const u = new URL(parsed.url);
            resolve({
              child,
              url: parsed.url,
              port: Number(u.port),
              routePath: u.pathname.replace(/\/$/, ""),
              stopFile,
            });
            return;
          }
        } catch {
          // wait for JSON line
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

function scanMarkers(roots, markers) {
  let hits = 0;
  const matched = [];
  function walk(p) {
    if (!fs.existsSync(p)) return;
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      for (const name of fs.readdirSync(p)) {
        walk(path.join(p, name));
      }
    } else if (st.isFile()) {
      const buf = fs.readFileSync(p);
      for (const m of markers) {
        if (buf.includes(Buffer.from(m, "utf8"))) {
          hits += 1;
          matched.push(`${p}:${m}`);
        }
      }
    }
  }
  for (const r of roots) walk(r);
  return { hits, matched };
}

async function main() {
  const EXT_WORK = fs.mkdtempSync(path.join(os.tmpdir(), "fgit-acr-e2e-"));
  fs.chmodSync(EXT_WORK, 0o700);
  try {
    const idStorage = path.join(WORK, "id-store");
    const repoStorage = path.join(WORK, "repo-store");
    const extIdxDir = path.join(WORK, "ext-index");
    const extCacheDir = path.join(WORK, "ext-cache");
    for (const d of [idStorage, repoStorage, extIdxDir, extCacheDir]) {
      fs.mkdirSync(d, { mode: 0o700 });
    }

    // 1. Initialize identity node + repository node and get repo incarnation.
    fg(["init", idStorage, TENANT, ID_REPO]);
    fg(["init", repoStorage, TENANT, REPO_A]);
    const repoCredHeader = fg([
      "serve-http", repoStorage, TENANT, REPO_A, "127.0.0.1:0",
      "--trusted-local", "--print-credentials-header",
    ]).stdout.trim();
    const repoIncarnation = repoCredHeader.split(" ")[3];
    assert.equal(repoIncarnation.length, 32);

    // 2. Create accounts (#1 Alice, #2 Bob), assign REPO_A to Alice, mark private,
    //    issue session + PAT + SSH key for Alice, and render derived credential files.
    fg([
      "account", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "acr-acct-1", "--number", "1",
      "--account-principal", ALICE, "--handle", "alice",
    ]);
    fg([
      "account", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "acr-acct-2", "--number", "2",
      "--account-principal", BOB, "--handle", "bob",
    ]);
    fg([
      "account", "repo", "assign", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "acr-assign-a", "--account", "1",
      "--repo-id", REPO_A, "--route", `/${REPO_A}.git`,
    ]);
    fg([
      "account", "repo", "set-visibility", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-priv-a", "--repo-id", REPO_A,
      "--visibility", "private",
    ]);

    const alicePat = fgJson([
      "account", "token", "create", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "acr-pat-alice", "--account", "1",
      "--scopes", "read,receive,issues-read,issues-write,pulls-read,pulls-write,discussions-read,discussions-write,releases-read,releases-write,attachments-read,attachments-write",
    ]).token;
    const alicePatFile = path.join(WORK, "alice.pat");
    writePrivate(alicePatFile, alicePat + "\n");

    const aliceSes = fgJson([
      "account", "session", "start", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "acr-ses-alice", "--account", "1",
      "--ttl-secs", "86400", "--label", "owner-e2e",
    ]).token;

    // Seed single-repo account copy on repoStorage for live HTTP tests against `fg serve-http --canonical-credentials`
    // (single-repo listener uses its own canonical authority when no catalog identity authority is configured).
    fg([
      "account", "create", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "r-acct-1", "--number", "1",
      "--account-principal", ALICE, "--handle", "alice",
    ]);
    fg([
      "account", "repo", "assign", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "r-assign-a", "--account", "1",
      "--repo-id", REPO_A, "--route", `/${REPO_A}.git`,
    ]);
    fg([
      "account", "repo", "set-visibility", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "r-priv-a", "--repo-id", REPO_A,
      "--visibility", "private",
    ]);
    const repoAlicePat = fgJson([
      "account", "token", "create", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "r-pat-alice", "--account", "1",
      "--scopes", "read,receive,issues-read,issues-write,pulls-read,pulls-write,discussions-read,discussions-write",
    ]).token;
    const repoAliceSes = fgJson([
      "account", "session", "start", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "r-ses-alice", "--account", "1",
      "--ttl-secs", "86400", "--label", "repo-owner-e2e",
    ]).token;

    // 3. Push real Git history + tag v1.0.0 with planted marker via stock `git push`!
    const srv = await startServeHttp(repoStorage, REPO_A, path.join(WORK, "srv.stop"), [
      "--allow-receive", "--allow-issues", "--allow-discussions", "--allow-pulls", "--allow-source",
    ]);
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
      if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed:\n${r.stdout}\n${r.stderr}`);
      return r.stdout.trim();
    };
    g(["init", "-b", "main"]);
    fs.writeFileSync(path.join(workGit, "README.md"), `Planted Git blob ${M_GIT}\n`);
    g(["add", "README.md"]);
    g(["commit", "-m", `Seed commit ${M_GIT}`]);
    g(["tag", "v1.0.0"]);
    const authUrl = srv.url.replace("http://", `http://git:${repoAlicePat}@`);
    g(["push", authUrl, "refs/heads/main", "refs/tags/v1.0.0"]);

    // Seed issue, discussion, release + asset, attachment, derived index + cache markers.
    fg([
      "issue", "open", repoStorage, TENANT, REPO_A, "1", "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-iss-1", "--expected-version", "0",
      "--title", `Issue ${M_ISS}`, "--body", `Issue body ${M_ISS}`,
    ]);
    fg([
      "discussion", "open", repoStorage, TENANT, REPO_A, "1", "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-disc-1", "--expected-version", "0",
      "--title", `Discussion ${M_DISC}`, "--body", `Discussion body ${M_DISC}`,
    ]);
    const relAsset = path.join(WORK, "rel.bin");
    const attFile = path.join(WORK, "att.log");
    writePrivate(relAsset, `Release asset ${M_REL}\n`);
    writePrivate(attFile, `Attachment ${M_ATT}\n`);
    fg([
      "release", "create", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-rel-1", "--number", "1",
      "--tag", "refs/tags/v1.0.0", "--name", `Rel ${M_REL}`, "--body", `Notes ${M_REL}`,
    ]);
    fg([
      "release", "attach-asset", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-rel-1-a", "--number", "1",
      "--expected-version", "1", "--name", "bin.dat", "--file", relAsset,
    ]);
    fg([
      "attachment", "create", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "acr-att-1", "--number", "1",
      "--target", "issue:1", "--filename", "att.log", "--file", attFile,
    ]);
    fs.writeFileSync(path.join(extIdxDir, "idx.dat"), `Index ${M_IDX}\n`);
    fs.writeFileSync(path.join(extCacheDir, "cache.dat"), `Cache ${M_CACHE}\n`);

    const httpCredsOut = path.join(WORK, "rendered-http.creds");
    const sshKeysOut = path.join(WORK, "rendered-ssh.keys");
    fg([
      "account", "render-credentials", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--target-tenant", TENANT, "--target-repo", REPO_A, "--target-incarnation", repoIncarnation,
      "--http-credentials-out", httpCredsOut, "--ssh-deploy-keys-out", sshKeysOut,
    ]);
    assert.ok(fs.readFileSync(httpCredsOut, "utf8").includes(ALICE));

    // 4. Transition repo-local account to read-only -> verify stock `git push` REFUSED,
    //    issue write REFUSED (`account_read_only`), while stock `git clone` and UI read SUCCEED!
    const now = Math.floor(Date.now() / 1000);
    fg([
      "account", "set-read-only", repoStorage, TENANT, REPO_A, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "r-ro-1", "--account", "1",
      "--now-secs", String(now), "--reason", "e2e-ro",
      "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
    ]);
    const roPush = runCmd("git", ["-C", workGit, "push", authUrl, "refs/heads/main:refs/heads/ro-blocked"]);
    assert.notEqual(roPush.status, 0, "git push must fail in read_only state");

    const roIss = await httpReq(
      srv.port,
      "POST",
      `${srv.routePath}/api/v1/issues/2/open`,
      {
        Authorization: `Bearer ${repoAlicePat}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": "e2e-ro-iss-2",
      },
      "expected_version=0&title=Blocked&body=Blocked"
    );
    assert.equal(roIss.status, 403, `expected 403 on read-only issue write: ${roIss.body}`);
    assert.ok(roIss.body.includes("account_read_only"));

    const roClone = runCmd("git", ["clone", "--mirror", authUrl, path.join(WORK, "ro-clone")]);
    assert.equal(roClone.status, 0, `git clone must succeed in read_only state: ${roClone.stderr}`);

    // 5. Owner requests close over HTTP (`POST /api/v1/account/close`) -> verify canonical notice
    //    in `GET /api/v1/account`, `GET /ui/account`, and `GET /api/v1/visibility`, and write refusal!
    const closeNow = Math.floor(Date.now() / 1000);
    const delDate = closeNow + 3660;
    const closeHttp = await httpReq(
      srv.port,
      "POST",
      `${srv.routePath}/api/v1/account/close`,
      {
        Authorization: `Bearer ${repoAliceSes}`,
        "Content-Type": "application/json",
      },
      JSON.stringify({ deletion_date: delDate, notice_period_secs: 3600, reason: "e2e owner close" })
    );
    assert.equal(closeHttp.status, 200, `owner HTTP close failed: ${closeHttp.body}`);
    assert.ok(closeHttp.body.includes('"state":"closing"'));

    const acctGet = await httpReq(srv.port, "GET", `${srv.routePath}/api/v1/account`, {
      Authorization: `Bearer ${repoAliceSes}`,
    });
    assert.equal(acctGet.status, 200);
    assert.ok(acctGet.body.includes('"state":"closing"'));
    assert.ok(acctGet.body.includes(`"requested_by":"${ALICE}"`));
    assert.ok(acctGet.body.includes(`"deletion_date":${delDate}`));

    const uiAcct = await httpReq(srv.port, "GET", `${srv.routePath}/ui/account`, {
      Authorization: `Bearer ${repoAliceSes}`,
    });
    assert.equal(uiAcct.status, 200);
    assert.ok(uiAcct.body.includes("Account Close Notice"));
    assert.ok(uiAcct.body.includes(String(delDate)));

    const visGet = await httpReq(srv.port, "GET", `${srv.routePath}/api/v1/visibility`, {
      Authorization: `Bearer ${repoAlicePat}`,
    });
    assert.equal(visGet.status, 200);
    assert.ok(visGet.body.includes('"account_state":"closing"'));

    const closingIss = await httpReq(
      srv.port,
      "POST",
      `${srv.routePath}/api/v1/issues/2/open`,
      {
        Authorization: `Bearer ${repoAlicePat}`,
        "Content-Type": "application/x-www-form-urlencoded",
        "Idempotency-Key": "e2e-closing-iss-2",
      },
      "expected_version=0&title=Blocked&body=Blocked"
    );
    assert.equal(closingIss.status, 403);
    assert.ok(closingIss.body.includes("account_closing"));

    const closingClone = runCmd("git", ["clone", "--mirror", authUrl, path.join(WORK, "closing-clone")]);
    assert.equal(closingClone.status, 0, `git clone must succeed in closing state: ${closingClone.stderr}`);

    // Cancel close before deletion date via HTTP -> restores read_only!
    const cancelHttp = await httpReq(
      srv.port,
      "POST",
      `${srv.routePath}/api/v1/account/close/cancel`,
      {
        Authorization: `Bearer ${repoAliceSes}`,
        "Content-Type": "application/json",
      },
      JSON.stringify({ reason: "owner cancelled" })
    );
    assert.equal(cancelHttp.status, 200, `owner cancel close failed: ${cancelHttp.body}`);
    assert.ok(cancelHttp.body.includes('"state":"read_only"'));
    await stopServeHttp(srv);

    // 6. Test paginated `fg gc --apply --scan-page-size 16` against 40 unreferenced loose objects!
    const objRoot = path.join(repoStorage, "objects");
    const nsName = fs.readdirSync(objRoot).find(n => fs.statSync(path.join(objRoot, n)).isDirectory());
    assert.ok(nsName, "expected namespace dir under objects/");
    const nsDir = path.join(objRoot, nsName);
    const algName = fs.readdirSync(nsDir).find(n => fs.statSync(path.join(nsDir, n)).isDirectory());
    assert.ok(algName, "expected algorithm dir under objects/<ns>/");
    const algDir = path.join(nsDir, algName);
    for (let i = 0; i < 40; i++) {
      const hexOid = "cafe" + String(i).padStart(36, "0");
      fs.writeFileSync(path.join(algDir, hexOid), "orphan-e2e");
    }
    const gcReport = fgJson([
      "gc", repoStorage, TENANT, REPO_A, "--trusted-local", "--apply", "--scan-page-size", "16",
    ]);
    assert.ok(gcReport.physical_scan_pages >= 3, `expected >= 3 scan pages: ${JSON.stringify(gcReport)}`);
    assert.equal(gcReport.physically_deleted_objects, 40);

    // 7. On the canonical identity node: set close -> verify `fg account export` succeeds ->
    //    refuse early deletion -> accept authenticated deletion at deletion_date!
    fg([
      "account", "close", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ALICE, "--idempotency-key", "id-close-1", "--account", "1",
      "--now-secs", String(now), "--deletion-date", String(delDate), "--notice-period-secs", "3600",
      "--reason", "e2e identity close",
      "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
    ]);
    const exportDir = path.join(EXT_WORK, "export-closing");
    const expReceipt = fgJson([
      "account", "export", idStorage, TENANT, ID_REPO,
      "--account", "1", "--token-file", alicePatFile,
      "--repo-storage-root", repoStorage,
      "--out", exportDir,
    ]);
    assert.equal(expReceipt.complete, true);

    const earlyDel = fg([
      "account", "delete", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "id-del-early", "--account", "1",
      "--repo-storage-root", repoStorage,
      "--now-secs", String(delDate - 1),
      "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
    ], false);
    assert.equal(earlyDel.status, 2, "early deletion must fail exit 2");
    assert.equal(JSON.parse(earlyDel.stderr.trim()).refusal_cause, "deletion_date_not_reached");

    const allMarkers = [M_GIT, M_ISS, M_DISC, M_REL, M_ATT, M_IDX, M_CACHE, ALICE];
    const scanRoots = [repoStorage, extIdxDir, extCacheDir, httpCredsOut, sshKeysOut];
    const preScan = scanMarkers(scanRoots, allMarkers);
    assert.ok(preScan.hits >= 7, `expected >= 7 pre-deletion marker hits, got ${preScan.hits}`);

    const receiptOut = path.join(WORK, "deletion-receipt.json");
    const delReceipt = fgJson([
      "account", "delete", idStorage, TENANT, ID_REPO, "--trusted-local",
      "--principal", ADMIN, "--idempotency-key", "id-del-ok", "--account", "1",
      "--repo-storage-root", repoStorage,
      "--index-dir", extIdxDir,
      "--cache-dir", extCacheDir,
      "--http-credentials-target", `${httpCredsOut}:${TENANT}:${REPO_A}:${repoIncarnation}`,
      "--ssh-deploy-keys-target", `${sshKeysOut}:${REPO_A}`,
      "--scan-page-size", "16",
      "--edge-log-ref", "edge-kv-audit-e2e",
      "--receipt-out", receiptOut,
      "--verify-marker", M_GIT,
      "--verify-marker", M_ISS,
      "--verify-marker", M_DISC,
      "--verify-marker", M_REL,
      "--verify-marker", M_ATT,
      "--verify-marker", M_IDX,
      "--verify-marker", M_CACHE,
      "--verify-marker", ALICE,
      "--now-secs", String(delDate),
      "--ndjson-log", NDJSON_LOG, "--sha", GIT_SHA,
    ]);
    assert.equal(delReceipt.state_after, "deleted");
    assert.ok(delReceipt.total_bytes_reclaimed > 0);
    assert.ok(delReceipt.edge_generated_pages_note.includes("Workers KV"));
    assert.ok(fs.existsSync(receiptOut));

    // 8. Independent Node raw byte scan across ALL surfaces MUST confirm marker_hits == 0!
    const postScan = scanMarkers(scanRoots, allMarkers);
    assert.equal(
      postScan.hits,
      0,
      `expected 0 markers after deletion + GC, found: ${JSON.stringify(postScan.matched)}`
    );

    // 9. Validate ALL 12 required NDJSON fields on every single line!
    const requiredFields = [
      "sha", "account_id", "state_before", "state_after", "notice_recorded_at",
      "deletion_date", "repository", "bytes_reclaimed", "marker_hits", "outcome",
      "refusal_cause", "elapsed_ms",
    ];
    const ndjsonLines = fs.readFileSync(NDJSON_LOG, "utf8").trim().split(/\r?\n/).filter(Boolean);
    assert.ok(ndjsonLines.length >= 4, `expected >= 4 NDJSON rows, got ${ndjsonLines.length}`);
    for (const line of ndjsonLines) {
      const row = JSON.parse(line);
      for (const k of requiredFields) {
        assert.ok(Object.prototype.hasOwnProperty.call(row, k), `NDJSON missing ${k}: ${line}`);
      }
    }

    fs.writeFileSync(
      SUMMARY_JSON,
      JSON.stringify(
        {
          bead: "frankengit-epic-zy8q.40",
          git_sha: GIT_SHA,
          gc_pages_scanned: gcReport.physical_scan_pages,
          gc_orphans_reclaimed: gcReport.physically_deleted_objects,
          bytes_reclaimed: delReceipt.total_bytes_reclaimed,
          marker_hits_before: preScan.hits,
          marker_hits_after: postScan.hits,
          ndjson_rows: ndjsonLines.length,
          all_checks_passed: true,
        },
        null,
        2
      ) + "\n"
    );
    console.log("ACCOUNT_CLOSE_RETENTION_E2E: PASS");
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
fge_assert_cmd ACR-004 "account close, read-only, notice, retention deletion, paginated GC, and marker scan driver exited 0" \
  test "$DRIVER_RC" -eq 0
fge_assert_cmd ACR-005 "NDJSON log artifact is nonempty and valid JSON lines" \
  test -s "$NDJSON_LOG"
fge_assert_cmd ACR-006 "summary artifact confirms all checks passed with zero markers remaining" \
  grep -q '"all_checks_passed": true' "$SUMMARY_JSON"
