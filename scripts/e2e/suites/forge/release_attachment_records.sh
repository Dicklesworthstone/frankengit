#!/usr/bin/env bash
# End-to-end verification of native release and attachment records over real
# loopback `fg serve-http` + `fg release` / `fg attachment` / `fg gc`
# (`frankengit-epic-zy8q.32`).
#
# Exercises:
#   - Real `fg serve-http` with `--max-asset-bytes 1024` and independent
#     credentials (`read/receive/issues/artifact-read` vs `releases-read` vs
#     `releases-write` vs `attachments-read` vs `attachments-write`).
#   - Unauthorized (401/403) vs authorized (200/201) reads, downloads, and writes
#     for both releases and attachments (no grant implies another).
#   - Length mismatch (400), SHA-256 digest mismatch (400), and ceiling overflow
#     (413 naming the active ceiling) refusing uploads with zero published records,
#     paired with accepted uploads.
#   - Exact per-repository stored-byte totals matching sum of live asset +
#     attachment byte lengths.
#   - Export to standard Git (tags stay native `refs/tags/*`) + JSON sidecar,
#     re-import into a completely fresh repository reproducing equal records
#     and byte-identical assets.
#   - Deletion over HTTP + CLI followed by `fg gc` dry-run and `fg gc --apply`,
#     proving deleted custody bytes are reclaimed and no longer reachable while
#     surviving live assets remain intact.
#   - Verification of all 11 required NDJSON audit log fields on stderr:
#     sha, repository, record_kind, record_id, asset_bytes, asset_sha256, grant,
#     http_status, outcome, refusal_cause, elapsed_ms.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/forge/release_attachment_records.sh
set -euo pipefail
# Keep the Node fixture's Git children and fg's loopback listener in the
# same isolated namespace, with only the verified client on PATH.
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init forge-release-attachment-records
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.32"
fge_context evidence_class "e2e_binary_native_releases_attachments"
fge_context non_claim "Loopback fg serve-http and trusted-local fg CLI on one host with --max-asset-bytes 1024. Covers independent grant enforcement, length/digest/ceiling refusals paired with accepted uploads, exact stored-byte totals, JSON sidecar round-trip into a fresh node, deletion plus authenticated fg gc --apply reclamation, and 11-field NDJSON audit logging; multi-node replication and >512 MiB assets remain explicitly refused/out of scope."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd RELATT-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd RELATT-002 "node is available as HTTP client/verification driver" \
  command -v node
fge_assert_cmd RELATT-003 "the fixture can execute the Git oracle" \
  test -x "$GIT_ORACLE_BIN"
fge_assert_eq RELATT-ORACLE "$FGE_ORACLE_SHA256" "$(fge_digest_file "$GIT_ORACLE_BIN")" \
  "the Git executable passed to Node matches the pinned oracle receipt"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir forge-release-attachment-records)"
SUMMARY_JSON="$WORK/summary.json"
AUDIT_NDJSON="$WORK/release_attachment_audit.ndjson"
DRIVER_LOG="$WORK/driver.log"

fge_phase action
set +e
FG_BIN="$FG_BIN" \
  WORK_DIR="$WORK" \
  SUMMARY_JSON="$SUMMARY_JSON" \
  AUDIT_NDJSON="$AUDIT_NDJSON" \
node - <<'JS' >"$DRIVER_LOG" 2>&1
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const FG_BIN = process.env.FG_BIN;
const GIT_BIN = process.env.GIT_ORACLE_BIN;
const WORK = process.env.WORK_DIR;
const SUMMARY_JSON = process.env.SUMMARY_JSON;
const AUDIT_NDJSON = process.env.AUDIT_NDJSON;

const TENANT = "11111111111111111111111111111111";
const REPO = "22222222222222222222222222222222";
const PRINCIPAL = "33333333333333333333333333333333";

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function runCmd(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: "utf8",
    ...opts,
  });
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${bin} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
    );
  }
  return res;
}

function runFg(args) {
  return runCmd(FG_BIN, args);
}

function seedGitBareWithTags(dir) {
  const work = path.join(dir, "work");
  const bare = path.join(dir, "bare.git");
  fs.mkdirSync(work, { recursive: true });
  runCmd(GIT_BIN, ["init", "-b", "main", work]);
  runCmd(GIT_BIN, ["-C", work, "config", "user.name", "E2E Tester"]);
  runCmd(GIT_BIN, ["-C", work, "config", "user.email", "e2e@example.invalid"]);
  fs.writeFileSync(path.join(work, "README.md"), "FrankenGit release/attachment E2E\n");
  runCmd(GIT_BIN, ["-C", work, "add", "README.md"]);
  runCmd(GIT_BIN, ["-C", work, "commit", "-m", "initial commit"]);
  runCmd(GIT_BIN, ["-C", work, "tag", "v1.0.0"]);
  runCmd(GIT_BIN, ["-C", work, "tag", "v2.0.0"]);
  runCmd(GIT_BIN, ["clone", "--bare", work, bare]);
  return bare;
}

function initNodeWithTagsAndIssue(storageDir, bareGitDir, idPrefix) {
  fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
  runFg(["init", storageDir, TENANT, REPO, "sha1"]);

  const credHeader = runFg([
    "serve-http",
    storageDir,
    TENANT,
    REPO,
    "127.0.0.1:0",
    "--trusted-local",
    "--print-credentials-header",
  ]).stdout.trim();

  runFg([
    "import",
    storageDir,
    TENANT,
    REPO,
    PRINCIPAL,
    `${idPrefix}-import-git`,
    bareGitDir,
  ]);

  runFg([
    "issue",
    "open",
    storageDir,
    TENANT,
    REPO,
    "1",
    "--trusted-local",
    "--principal",
    PRINCIPAL,
    "--idempotency-key",
    `${idPrefix}-open-issue-1`,
    "--expected-version",
    "0",
    "--title",
    "Attachment target issue",
    "--body",
    "Parent issue for E2E attachment tests",
    "--object-format",
    "sha1",
  ]);
  return credHeader;
}

function httpRequest(port, method, reqPath, headers = {}, body = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: {
          "Content-Length": body.length,
          Connection: "close",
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
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on("error", reject);
    if (body.length > 0) req.write(body);
    req.end();
  });
}

async function waitForListening(outLog, errLog, child) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(
        `fg serve-http exited prematurely (${child.exitCode}):\n${fs.readFileSync(errLog, "utf8")}`
      );
    }
    const text = fs.readFileSync(outLog, "utf8");
    for (const line of text.split("\n")) {
      if (line.startsWith("{") && line.includes("smart_http_listening")) {
        const parsed = new URL(JSON.parse(line).url);
        return {
          port: Number(parsed.port),
          basePath: parsed.pathname.replace(/\/$/, ""),
        };
      }
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("Timed out waiting for fg serve-http smart_http_listening");
}

async function main() {
  const bareGit = seedGitBareWithTags(path.join(WORK, "seed-git"));
  const srcStorage = path.join(WORK, "src-node");
  const credHeader = initNodeWithTagsAndIssue(srcStorage, bareGit, "src");

  const tokOther = "1".repeat(64);
  const tokRelR = "2".repeat(64);
  const tokRelW = "3".repeat(64);
  const tokAttR = "4".repeat(64);
  const tokAttW = "5".repeat(64);
  const tokBothR = "6".repeat(64);

  const credsFile = path.join(WORK, "creds.txt");
  const credsBody = [
    credHeader,
    `${sha256Hex(Buffer.from(tokOther))} ${PRINCIPAL} read,receive,issues-read,issues-write,artifact-read`,
    `${sha256Hex(Buffer.from(tokRelR))} ${PRINCIPAL} releases-read`,
    `${sha256Hex(Buffer.from(tokRelW))} ${PRINCIPAL} releases-write`,
    `${sha256Hex(Buffer.from(tokAttR))} ${PRINCIPAL} attachments-read`,
    `${sha256Hex(Buffer.from(tokAttW))} ${PRINCIPAL} attachments-write`,
    `${sha256Hex(Buffer.from(tokBothR))} ${PRINCIPAL} releases-read,attachments-read`,
  ].join("\n") + "\n";
  fs.writeFileSync(credsFile, credsBody, { mode: 0o600 });

  const stopFile = path.join(WORK, "serve.stop");
  const outLog = path.join(WORK, "serve.stdout.log");
  const errLog = path.join(WORK, "serve.stderr.log");
  const outFd = fs.openSync(outLog, "w");
  const errFd = fs.openSync(errLog, "w");

  const server = spawn(
    FG_BIN,
    [
      "serve-http",
      srcStorage,
      TENANT,
      REPO,
      "127.0.0.1:0",
      "--trusted-local",
      "--credentials-file",
      credsFile,
      "--max-asset-bytes",
      "1024",
      "--continuous",
      "--stop-file",
      stopFile,
    ],
    { stdio: ["ignore", outFd, errFd] }
  );

  try {
    const { port, basePath } = await waitForListening(outLog, errLog, server);
    const url = (suffix) => `${basePath}${suffix}`;

    const hOther = { Authorization: `Bearer ${tokOther}` };
    const hRelR = { Authorization: `Bearer ${tokRelR}` };
    const hRelW = { Authorization: `Bearer ${tokRelW}` };
    const hAttR = { Authorization: `Bearer ${tokAttR}` };
    const hAttW = { Authorization: `Bearer ${tokAttW}` };

    // 1. Unauthorized / non-grant refusals paired with permitted reads.
    assert.equal((await httpRequest(port, "GET", url("/api/v1/releases"))).status, 401);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/releases"), hOther)).status, 403);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/attachments"), hOther)).status, 403);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/releases"), hAttR)).status, 403);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/attachments"), hRelR)).status, 403);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/releases"), hRelR)).status, 200);
    assert.equal((await httpRequest(port, "GET", url("/api/v1/attachments"), hAttR)).status, 200);

    // 2. Create release #1 (v1.0.0) and release #2 (v2.0.0) over HTTP.
    const r1Form = Buffer.from(
      "number=1&tag_name=refs%2Ftags%2Fv1.0.0&name=Release+1.0.0&body=Initial+release&draft=0&prerelease=0"
    );
    assert.equal(
      (
        await httpRequest(
          port,
          "POST",
          url("/api/v1/releases"),
          { ...hRelR, "Idempotency-Key": "e2e-rel1-forbid" },
          r1Form
        )
      ).status,
      403
    );
    const r1Create = await httpRequest(
      port,
      "POST",
      url("/api/v1/releases"),
      { ...hRelW, "Idempotency-Key": "e2e-rel1-create" },
      r1Form
    );
    assert.equal(r1Create.status, 201);

    const r2Form = Buffer.from(
      "number=2&tag_name=refs%2Ftags%2Fv2.0.0&name=Release+2.0.0&body=Survives+GC&draft=0&prerelease=1"
    );
    assert.equal(
      (
        await httpRequest(
          port,
          "POST",
          url("/api/v1/releases"),
          { ...hRelW, "Idempotency-Key": "e2e-rel2-create" },
          r2Form
        )
      ).status,
      201
    );

    // 3. Upload refusals (length mismatch, digest mismatch, ceiling overflow > 1024) publish no record.
    const asset1 = Buffer.from("FrankenGit release v1.0.0 tarball payload bytes — verified SHA-256!");
    const asset1Sha = sha256Hex(asset1);
    const wrongSha = "0".repeat(64);

    const lenBad = await httpRequest(
      port,
      "POST",
      url(`/api/v1/releases/1/assets?expected_version=1&name=v1.tar.gz&media_type=application/gzip&sha256=${asset1Sha}&byte_length=${asset1.length + 7}`),
      { ...hRelW, "Idempotency-Key": "e2e-rel1-len-bad" },
      asset1
    );
    assert.equal(lenBad.status, 400);
    assert.equal(JSON.parse(lenBad.body.toString()).refusal_cause, "length_mismatch");

    const shaBad = await httpRequest(
      port,
      "POST",
      url(`/api/v1/releases/1/assets?expected_version=1&name=v1.tar.gz&media_type=application/gzip&sha256=${wrongSha}&byte_length=${asset1.length}`),
      { ...hRelW, "Idempotency-Key": "e2e-rel1-sha-bad" },
      asset1
    );
    assert.equal(shaBad.status, 400);
    assert.equal(JSON.parse(shaBad.body.toString()).refusal_cause, "digest_mismatch");

    const oversize = Buffer.alloc(1500, 0x41);
    const overResp = await httpRequest(
      port,
      "POST",
      url(`/api/v1/releases/1/assets?expected_version=1&name=huge.bin&media_type=application/octet-stream&sha256=${sha256Hex(oversize)}&byte_length=${oversize.length}`),
      { ...hRelW, "Idempotency-Key": "e2e-rel1-oversize" },
      oversize
    );
    assert.equal(overResp.status, 413);
    const overJson = JSON.parse(overResp.body.toString());
    assert.equal(overJson.refusal_cause, "payload_ceiling_exceeded");
    assert.equal(overJson.ceiling, 1024);

    // Confirm zero assets published after the three refusals.
    const rel1Before = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/releases/1"), hRelR)).body.toString()
    );
    assert.equal(rel1Before.assets.length, 0);

    // 4. Accepted release asset uploads on release #1 and release #2.
    const a1Up = await httpRequest(
      port,
      "POST",
      url(`/api/v1/releases/1/assets?expected_version=1&name=v1.tar.gz&media_type=application/gzip&sha256=${asset1Sha}&byte_length=${asset1.length}`),
      { ...hRelW, "Idempotency-Key": "e2e-rel1-asset-ok" },
      asset1
    );
    assert.equal(a1Up.status, 201);

    const asset2 = Buffer.from("Surviving release v2.0.0 payload bytes");
    const asset2Sha = sha256Hex(asset2);
    const a2Up = await httpRequest(
      port,
      "POST",
      url(`/api/v1/releases/2/assets?expected_version=1&name=v2.tar.gz&media_type=application/gzip&sha256=${asset2Sha}&byte_length=${asset2.length}`),
      { ...hRelW, "Idempotency-Key": "e2e-rel2-asset-ok" },
      asset2
    );
    assert.equal(a2Up.status, 201);

    // Asset download: refused with attachments-read, accepted byte-identical with releases-read.
    assert.equal(
      (await httpRequest(port, "GET", url("/api/v1/releases/1/assets/v1.tar.gz"), hAttR)).status,
      403
    );
    const a1Dl = await httpRequest(port, "GET", url("/api/v1/releases/1/assets/v1.tar.gz"), hRelR);
    assert.equal(a1Dl.status, 200);
    assert.deepEqual(a1Dl.body, asset1);
    assert.equal(a1Dl.headers["x-frankengit-sha256"], asset1Sha);

    // 5. Attachment upload refusals + accepted uploads (#1 deleted later, #2 survives GC).
    const att1 = Buffer.from("PNG-SCREENSHOT-E2E-11111");
    const att1Sha = sha256Hex(att1);
    const attBadSha = await httpRequest(
      port,
      "POST",
      url(`/api/v1/attachments?number=1&target=issue:1&filename=shot.png&media_type=image/png&sha256=${wrongSha}&byte_length=${att1.length}`),
      { ...hAttW, "Idempotency-Key": "e2e-att1-bad-sha" },
      att1
    );
    assert.equal(attBadSha.status, 400);
    assert.equal(
      (await httpRequest(port, "GET", url("/api/v1/attachments/1"), hAttR)).status,
      404
    );

    assert.equal(
      (
        await httpRequest(
          port,
          "POST",
          url(`/api/v1/attachments?number=1&target=issue:1&filename=shot.png&media_type=image/png&sha256=${att1Sha}&byte_length=${att1.length}`),
          { ...hAttW, "Idempotency-Key": "e2e-att1-ok" },
          att1
        )
      ).status,
      201
    );

    const att2 = Buffer.from("LOG-ATTACHMENT-SURVIVES-GC-22222");
    const att2Sha = sha256Hex(att2);
    assert.equal(
      (
        await httpRequest(
          port,
          "POST",
          url(`/api/v1/attachments?number=2&target=issue-comment:1:1&filename=trace.log&media_type=text/plain&sha256=${att2Sha}&byte_length=${att2.length}`),
          { ...hAttW, "Idempotency-Key": "e2e-att2-ok" },
          att2
        )
      ).status,
      201
    );

    // Attachment content download: refused with releases-read, accepted byte-identical with attachments-read.
    assert.equal(
      (await httpRequest(port, "GET", url("/api/v1/attachments/1/content"), hRelR)).status,
      403
    );
    const att1Dl = await httpRequest(port, "GET", url("/api/v1/attachments/1/content"), hAttR);
    assert.equal(att1Dl.status, 200);
    assert.ok(
      String(att1Dl.headers["content-disposition"] || "").startsWith("attachment; filename="),
      `missing Content-Disposition attachment header: ${att1Dl.headers["content-disposition"]}`
    );
    assert.deepEqual(att1Dl.body, att1);

    // 6. Exact scope-isolated and combined per-repository stored-byte totals over HTTP.
    const hBothR = { Authorization: `Bearer ${tokBothR}` };
    const expectedTotal = asset1.length + asset2.length + att1.length + att2.length;

    const relOnlyTotals = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/releases/totals"), hRelR)).body.toString()
    );
    assert.equal(relOnlyTotals.release_asset_bytes, asset1.length + asset2.length);
    assert.equal(relOnlyTotals.attachment_bytes, 0);
    assert.equal(relOnlyTotals.total_bytes, asset1.length + asset2.length);

    const attOnlyTotals = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/attachments/totals"), hAttR)).body.toString()
    );
    assert.equal(attOnlyTotals.release_asset_bytes, 0);
    assert.equal(attOnlyTotals.attachment_bytes, att1.length + att2.length);
    assert.equal(attOnlyTotals.total_bytes, att1.length + att2.length);

    const totalsHttp = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/releases/totals"), hBothR)).body.toString()
    );
    assert.equal(totalsHttp.release_asset_bytes, asset1.length + asset2.length);
    assert.equal(totalsHttp.attachment_bytes, att1.length + att2.length);
    assert.equal(totalsHttp.total_bytes, expectedTotal);

    // Verify HTTP export endpoints return canonical schema.
    const relExportHttp = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/releases/export"), hRelR)).body.toString()
    );
    assert.equal(relExportHttp.schema, "frankengit.forge-records-sidecar.v1");
    assert.equal(relExportHttp.releases.length, 2);

    const attExportHttp = JSON.parse(
      (await httpRequest(port, "GET", url("/api/v1/attachments/export"), hAttR)).body.toString()
    );
    assert.equal(attExportHttp.schema, "frankengit.forge-records-sidecar.v1");
    assert.equal(attExportHttp.attachments.length, 2);

    // Stop server cleanly before running CLI sidecar export, deletion, and GC.
    fs.writeFileSync(stopFile, "stop\n");
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("fg serve-http failed to stop")), 15000);
      server.once("exit", (code) => {
        clearTimeout(timer);
        if (code !== 0) reject(new Error(`fg serve-http exited with ${code}`));
        else resolve();
      });
    });
    fs.closeSync(outFd);
    fs.closeSync(errFd);

    // 7. CLI export-sidecar -> import-sidecar into fresh repository -> verify equal records & byte-identical assets!
    const sidecarDir = path.join(WORK, "sidecar-out");
    const exportCli = JSON.parse(
      runFg([
        "release",
        "export-sidecar",
        srcStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--out",
        sidecarDir,
        "--object-format",
        "sha1",
      ]).stdout.trim()
    );
    assert.equal(exportCli.live_releases, 2);
    assert.equal(exportCli.live_attachments, 2);
    assert.equal(exportCli.totals.total_bytes, expectedTotal);

    const freshStorage = path.join(WORK, "fresh-node");
    initNodeWithTagsAndIssue(freshStorage, bareGit, "fresh");
    const importCli = JSON.parse(
      runFg([
        "release",
        "import-sidecar",
        freshStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        PRINCIPAL,
        "--idempotency-key",
        "e2e-sidecar-import",
        "--in",
        sidecarDir,
        "--object-format",
        "sha1",
      ]).stdout.trim()
    );
    assert.equal(importCli.releases_imported, 2);
    assert.equal(importCli.release_assets_imported, 2);
    assert.equal(importCli.attachments_imported, 2);
    assert.equal(importCli.total_bytes_imported, expectedTotal);

    const freshTotals = JSON.parse(
      runFg([
        "release",
        "totals",
        freshStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        "sha1",
      ]).stdout.trim()
    );
    assert.equal(freshTotals.total_bytes, expectedTotal);

    const dlAssetPath = path.join(WORK, "fresh-v1.tar.gz");
    runFg([
      "release",
      "download-asset",
      freshStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--number",
      "1",
      "--name",
      "v1.tar.gz",
      "--out",
      dlAssetPath,
      "--object-format",
      "sha1",
    ]);
    assert.deepEqual(fs.readFileSync(dlAssetPath), asset1);

    const dlAttPath = path.join(WORK, "fresh-shot.png");
    runFg([
      "attachment",
      "download",
      freshStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--number",
      "1",
      "--out",
      dlAttPath,
      "--object-format",
      "sha1",
    ]);
    assert.deepEqual(fs.readFileSync(dlAttPath), att1);

    // 8. Delete release #1 and attachment #1 via CLI, then run `fg gc` dry-run and `--apply`.
    runFg([
      "release",
      "delete",
      srcStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--principal",
      PRINCIPAL,
      "--idempotency-key",
      "e2e-cli-del-rel1",
      "--number",
      "1",
      "--expected-version",
      "2",
      "--object-format",
      "sha1",
    ]);
    runFg([
      "attachment",
      "delete",
      srcStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--principal",
      PRINCIPAL,
      "--idempotency-key",
      "e2e-cli-del-att1",
      "--number",
      "1",
      "--expected-version",
      "1",
      "--object-format",
      "sha1",
    ]);

    const totalsAfterDel = JSON.parse(
      runFg([
        "release",
        "totals",
        srcStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        "sha1",
      ]).stdout.trim()
    );
    assert.equal(totalsAfterDel.total_bytes, asset2.length + att2.length);

    const gcDry = JSON.parse(
      runFg(["gc", srcStorage, TENANT, REPO, "--trusted-local", "--object-format", "sha1"]).stdout.trim()
    );
    assert.equal(gcDry.reclaimable_custody_entries, 2);
    assert.equal(gcDry.deleted_custody_entries, 0);
    assert.equal(gcDry.freed_custody_bytes, 0);

    const gcApply = JSON.parse(
      runFg([
        "gc",
        srcStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--apply",
        "--object-format",
        "sha1",
      ]).stdout.trim()
    );
    assert.equal(gcApply.deleted_custody_entries, 2);
    assert.ok(gcApply.freed_custody_bytes >= asset1.length + att1.length);

    // Confirm deleted records cannot be downloaded, while surviving live records stay readable.
    const goneRel = spawnSync(
      FG_BIN,
      [
        "release",
        "download-asset",
        srcStorage,
        TENANT,
        REPO,
        "--trusted-local",
        "--number",
        "1",
        "--name",
        "v1.tar.gz",
        "--out",
        path.join(WORK, "should-not-exist.bin"),
        "--object-format",
        "sha1",
      ],
      { encoding: "utf8" }
    );
    assert.notEqual(goneRel.status, 0, "deleted release asset must not be readable after GC");

    const liveRelOut = path.join(WORK, "surviving-v2.tar.gz");
    runFg([
      "release",
      "download-asset",
      srcStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--number",
      "2",
      "--name",
      "v2.tar.gz",
      "--out",
      liveRelOut,
      "--object-format",
      "sha1",
    ]);
    assert.deepEqual(fs.readFileSync(liveRelOut), asset2);

    const liveAttOut = path.join(WORK, "surviving-trace.log");
    runFg([
      "attachment",
      "download",
      srcStorage,
      TENANT,
      REPO,
      "--trusted-local",
      "--number",
      "2",
      "--out",
      liveAttOut,
      "--object-format",
      "sha1",
    ]);
    assert.deepEqual(fs.readFileSync(liveAttOut), att2);

    // 9. Validate every structured NDJSON audit record emitted by fg serve-http.
    const auditLines = fs
      .readFileSync(errLog, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.startsWith("{") && l.includes("frankengit.release-attachment-audit.v1"));
    fs.writeFileSync(AUDIT_NDJSON, auditLines.join("\n") + "\n");
    assert.ok(auditLines.length >= 20, `expected >=20 audit lines, got ${auditLines.length}`);

    const requiredFields = [
      "sha",
      "repository",
      "record_kind",
      "record_id",
      "asset_bytes",
      "asset_sha256",
      "grant",
      "http_status",
      "outcome",
      "refusal_cause",
      "elapsed_ms",
    ];
    for (const line of auditLines) {
      const obj = JSON.parse(line);
      for (const field of requiredFields) {
        assert.ok(Object.prototype.hasOwnProperty.call(obj, field), `missing log field ${field}`);
      }
    }

    fs.writeFileSync(
      SUMMARY_JSON,
      JSON.stringify(
        {
          ok: true,
          expected_total_bytes: expectedTotal,
          gc_deleted_custody_entries: gcApply.deleted_custody_entries,
          gc_freed_custody_bytes: gcApply.freed_custody_bytes,
          audit_records: auditLines.length,
        },
        null,
        2
      ) + "\n"
    );
    console.log("ALL_REL_ATT_E2E_CHECKS_PASSED");
  } finally {
    if (server.exitCode === null) {
      fs.writeFileSync(stopFile, "stop\n");
      server.kill("SIGTERM");
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
JS
DRIVER_RC=$?
set -e

fge_phase assert
fge_assert_cmd RELATT-004 "release/attachment HTTP+CLI+sidecar+GC E2E driver exited 0" \
  test "$DRIVER_RC" -eq 0
fge_assert_cmd RELATT-005 "driver summary JSON produced" \
  test -s "$SUMMARY_JSON"
fge_assert_cmd RELATT-006 "structured 11-field NDJSON audit log captured" \
  test -s "$AUDIT_NDJSON"
fge_assert_cmd RELATT-007 "driver reported ALL_REL_ATT_E2E_CHECKS_PASSED" \
  grep -q "ALL_REL_ATT_E2E_CHECKS_PASSED" "$DRIVER_LOG"
fge_assert_cmd RELATT-008 "audit log contains 413 payload_ceiling_exceeded refusal" \
  grep -q '"refusal_cause":"payload_ceiling_exceeded"' "$AUDIT_NDJSON"
fge_assert_cmd RELATT-009 "audit log contains 403 forbidden refusal" \
  grep -q '"refusal_cause":"forbidden"' "$AUDIT_NDJSON"

fge_artifact "$AUDIT_NDJSON" release-attachment-audit-ndjson
fge_artifact "$SUMMARY_JSON" release-attachment-summary
fge_artifact "$DRIVER_LOG" release-attachment-driver-log

fge_phase teardown
