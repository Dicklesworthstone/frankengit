#!/usr/bin/env bash
# End-to-end verification of the signed, replay-protected inbound plane channel
# over loopback `fg serve-http` (`frankengit-epic-zy8q.25`).
#
# Starts a real `fg serve-http` binary (`FG_BIN`) with `--plane-keys-file` and
# `--plane-staging-root`, generates fresh Ed25519 keypairs via `node:crypto`,
# sends accepted and refused messages over loopback HTTP, verifies revocation
# takes effect immediately, recovers the committed outcome via `/api/v1/outcomes`,
# restarts the listener and confirms cross-restart replay refusal, and validates
# every structured NDJSON log record (confirming assertion bodies are never logged).
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/security/plane_channel.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init security-plane-channel
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.25"
fge_context evidence_class "e2e_binary_plane_channel_security"
fge_context non_claim "Loopback fg serve-http with fresh Node Ed25519 keys on one host. Covers cross-implementation Ed25519 DSSE signing, typed HTTP refusals, staged-file digest verification, live revoke_agent_credential effect, outcome recovery, cross-restart replay refusal, and NDJSON audit log completeness; concurrent multi-key/shared-key races and mid-publish crash injection are covered in fgit-node integration tests."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd PLANE-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PLANE-002 "node is available for Ed25519 key generation and DSSE signing" \
  command -v node
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"

WORK="$(fge_tempdir security-plane-channel)"
SUMMARY_JSON="$WORK/summary.json"
AUDIT_NDJSON="$WORK/plane_channel_audit.ndjson"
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

const TENANT = "11111111111111111111111111111111";
const REPO = "22222222222222222222222222222222";
const SPONSOR = "33333333333333333333333333333333";
const AGENT = "44444444444444444444444444444444";
const PAYLOAD_TYPE = "application/vnd.frankengit.plane-message.v1";

function runFg(args) {
  const res = spawnSync(FG_BIN, args, { encoding: "utf8", timeout: 120000 });
  if (res.status !== 0) {
    throw new Error(`fg ${args.join(" ")} failed (rc=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`);
  }
  return res.stdout;
}

function genEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPub = spki.subarray(spki.length - 32);
  return { privateKey, pubHex: rawPub.toString("hex") };
}

function encodeCanonicalMessage(msg) {
  const parts = [];
  parts.push(Buffer.from("FGPLN001", "ascii"));
  const ver = Buffer.alloc(4);
  ver.writeUInt32BE(1, 0);
  parts.push(ver);
  parts.push(Buffer.from(msg.tenantHex, "hex"));
  parts.push(Buffer.from(msg.repoHex, "hex"));
  const keyBuf = Buffer.from(msg.keyId, "utf8");
  const keyLen = Buffer.alloc(2);
  keyLen.writeUInt16BE(keyBuf.length, 0);
  parts.push(keyLen, keyBuf);
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(msg.sequence), 0);
  parts.push(seqBuf);
  const issBuf = Buffer.alloc(8);
  issBuf.writeBigUInt64BE(BigInt(msg.issuedAt), 0);
  parts.push(issBuf);
  const expBuf = Buffer.alloc(8);
  expBuf.writeBigUInt64BE(BigInt(msg.expiresAt), 0);
  parts.push(expBuf);
  const kindBuf = Buffer.from(msg.intentKind, "utf8");
  const kindLen = Buffer.alloc(2);
  kindLen.writeUInt16BE(kindBuf.length, 0);
  parts.push(kindLen, kindBuf);
  const bodyLen = Buffer.alloc(4);
  bodyLen.writeUInt32BE(msg.intentBody.length, 0);
  parts.push(bodyLen, msg.intentBody);
  if (msg.stagedFile) {
    parts.push(Buffer.from([1]));
    const pBuf = Buffer.from(msg.stagedFile.relPath, "utf8");
    const pLen = Buffer.alloc(2);
    pLen.writeUInt16BE(pBuf.length, 0);
    const lBuf = Buffer.alloc(8);
    lBuf.writeBigUInt64BE(BigInt(msg.stagedFile.length), 0);
    parts.push(pLen, pBuf, lBuf, msg.stagedFile.sha256);
  } else {
    parts.push(Buffer.from([0]));
  }
  return Buffer.concat(parts);
}

function signFrame(msg, privateKey) {
  const canonical = encodeCanonicalMessage(msg);
  const prefix = Buffer.from(`DSSEv1 ${PAYLOAD_TYPE.length} ${PAYLOAD_TYPE} ${canonical.length} `, "ascii");
  const pae = Buffer.concat([prefix, canonical]);
  const sig = crypto.sign(null, pae, privateKey);
  return Buffer.concat([sig, canonical]);
}

function encodeRevokeBody(actorHex, credIdHex, expectedVersion) {
  const ver = Buffer.alloc(8);
  ver.writeBigUInt64BE(BigInt(expectedVersion), 0);
  return Buffer.concat([Buffer.from(actorHex, "hex"), Buffer.from(credIdHex, "hex"), ver]);
}

function httpRequest({ host, port, method, reqPath, headers, body }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host, port, method, path: reqPath, headers: headers || {} },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
        });
      }
    );
    req.on("error", reject);
    if (body && body.length > 0) req.write(body);
    req.end();
  });
}

async function startServer(storageRoot, credFile, keysFile, stagingRoot, label) {
  const stopFile = path.join(WORK, `${label}.stop`);
  const outLog = path.join(WORK, `${label}.out`);
  const errLog = path.join(WORK, `${label}.err`);
  const outFd = fs.openSync(outLog, "w");
  const errFd = fs.openSync(errLog, "w");
  const child = spawn(
    FG_BIN,
    [
      "serve-http",
      storageRoot,
      TENANT,
      REPO,
      "127.0.0.1:0",
      "--trusted-local",
      "--credentials-file",
      credFile,
      "--allow-issues",
      "--allow-outcomes",
      "--plane-keys-file",
      keysFile,
      "--plane-staging-root",
      stagingRoot,
      "--continuous",
      "--stop-file",
      stopFile,
    ],
    { stdio: ["ignore", outFd, errFd] }
  );

  const deadline = Date.now() + 60000;
  let listenUrl = null;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`serve-http (${label}) exited early (${child.exitCode}): ${fs.readFileSync(errLog, "utf8")}`);
    }
    const text = fs.readFileSync(outLog, "utf8");
    for (const line of text.split("\n")) {
      if (line.startsWith("{") && line.includes("smart_http_listening")) {
        listenUrl = JSON.parse(line).url;
        break;
      }
    }
    if (listenUrl) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  if (!listenUrl) {
    child.kill("SIGKILL");
    throw new Error(`serve-http (${label}) timed out waiting for readiness`);
  }
  const parsed = new URL(listenUrl);
  return {
    child,
    stopFile,
    outLog,
    errLog,
    host: parsed.hostname,
    port: Number(parsed.port),
    basePath: parsed.pathname.replace(/\/$/, ""),
    async stop() {
      fs.writeFileSync(stopFile, "stop\n");
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`drain timeout for ${label}`)), 60000);
        child.once("exit", (code) => {
          clearTimeout(timer);
          if (code !== 0) reject(new Error(`serve-http (${label}) exited ${code}`));
          else resolve();
        });
      });
      fs.closeSync(outFd);
      fs.closeSync(errFd);
    },
  };
}

(async () => {
  const storageRoot = path.join(WORK, "node");
  const stagingRoot = path.join(WORK, "staging");
  fs.mkdirSync(storageRoot, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });

  runFg(["init", storageRoot, TENANT, REPO, "sha1"]);

  // Prepare operator credentials file for issues + outcomes checks.
  const credHeader = runFg([
    "serve-http",
    storageRoot,
    TENANT,
    REPO,
    "127.0.0.1:0",
    "--trusted-local",
    "--print-credentials-header",
  ]).trim();
  const incarnationHex = credHeader.split(/\s+/)[3];
  const opToken = crypto.randomBytes(32).toString("hex");
  const opTokenSha = crypto.createHash("sha256").update(opToken, "utf8").digest("hex");
  const credFile = path.join(WORK, "credentials");
  fs.writeFileSync(credFile, `${credHeader}\n${opTokenSha} ${SPONSOR} read,issues-read,outcomes-read\n`, { mode: 0o600 });

  // Issue one canonical sponsored agent credential through the real CLI.
  const tokenFile = path.join(WORK, "agent.token");
  const genOut = JSON.parse(runFg(["agent-credential", "generate-token", "--output", tokenFile]));
  const agentToken = fs.readFileSync(tokenFile, "utf8").trim();
  const credIdHex = genOut.credential_id;
  const nowSec = Math.floor(Date.now() / 1000);
  runFg([
    "agent-credential",
    "issue",
    storageRoot,
    TENANT,
    REPO,
    "--trusted-local",
    "--incarnation",
    incarnationHex,
    "--principal",
    SPONSOR,
    "--idempotency-key",
    "plane-e2e-issue-1",
    "--token-file",
    tokenFile,
    "--agent",
    AGENT,
    "--sponsor-kind",
    "human",
    "--operations",
    "issues-read",
    "--issued-at",
    String(nowSec - 60),
    "--expires-at",
    String(nowSec + 3600),
  ]);

  // Generate fresh Ed25519 keys for worker-a, worker-b, and signin-only.
  const keyA = genEd25519();
  const keyB = genEd25519();
  const keyNoRevoke = genEd25519();
  const keysFile = path.join(WORK, "plane.keys");
  fs.writeFileSync(
    keysFile,
    [
      `frankengit-plane-keys-v1 ${TENANT} ${REPO}`,
      `worker-a ${keyA.pubHex} ${nowSec - 3600} ${nowSec + 3600} revoke_agent_credential`,
      `worker-b ${keyB.pubHex} ${nowSec - 3600} ${nowSec + 3600} revoke_agent_credential`,
      `signin-only ${keyNoRevoke.pubHex} ${nowSec - 3600} ${nowSec + 3600} none`,
      "",
    ].join("\n"),
    { mode: 0o600 }
  );

  // Stage one local file under stagingRoot.
  const stagedPayload = Buffer.from("plane-channel-e2e-staged-file-contents\n", "utf8");
  fs.writeFileSync(path.join(stagingRoot, "manifest.bin"), stagedPayload);
  const stagedSha = crypto.createHash("sha256").update(stagedPayload).digest();

  const srv1 = await startServer(storageRoot, credFile, keysFile, stagingRoot, "srv1");
  const planePath = `${srv1.basePath}/api/v1/plane/intent`;
  const issuesPath = `${srv1.basePath}/api/v1/issues`;
  const outcomesPath = `${srv1.basePath}/api/v1/outcomes`;

  const revokeBody = encodeRevokeBody(SPONSOR, credIdHex, 1);

  async function postPlane(frame) {
    return httpRequest({
      host: srv1.host,
      port: srv1.port,
      method: "POST",
      reqPath: planePath,
      headers: {
        "Content-Type": PAYLOAD_TYPE,
        "Content-Length": String(frame.length),
      },
      body: frame,
    });
  }

  // 1. Agent credential works BEFORE revocation.
  const beforeAuth = await httpRequest({
    host: srv1.host,
    port: srv1.port,
    method: "GET",
    reqPath: issuesPath,
    headers: { Authorization: `Bearer ${agentToken}` },
  });

  const baseMsg = () => ({
    tenantHex: TENANT,
    repoHex: REPO,
    keyId: "worker-a",
    sequence: 2,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 120,
    intentKind: "revoke_agent_credential",
    intentBody: revokeBody,
    stagedFile: { relPath: "manifest.bin", length: stagedPayload.length, sha256: stagedSha },
  });

  // 2. Refused cases over live HTTP.
  const goodFrame = signFrame(baseMsg(), keyA.privateKey);
  const forgedFrame = Buffer.from(goodFrame);
  forgedFrame[0] ^= 0x01;
  const rForged = await postPlane(forgedFrame);

  const rUnknownKey = await postPlane(signFrame({ ...baseMsg(), keyId: "ghost-key" }, keyA.privateKey));
  const rWrongKey = await postPlane(signFrame(baseMsg(), keyB.privateKey));
  const rExpired = await postPlane(
    signFrame({ ...baseMsg(), issuedAt: nowSec - 200, expiresAt: nowSec - 10 }, keyA.privateKey)
  );
  const rNotYet = await postPlane(
    signFrame({ ...baseMsg(), issuedAt: nowSec + 120, expiresAt: nowSec + 240 }, keyA.privateKey)
  );
  const rUngranted = await postPlane(
    signFrame({ ...baseMsg(), keyId: "signin-only" }, keyNoRevoke.privateKey)
  );
  const badSha = Buffer.from(stagedSha);
  badSha[0] ^= 0xff;
  const rBadStaged = await postPlane(
    signFrame(
      { ...baseMsg(), stagedFile: { relPath: "manifest.bin", length: stagedPayload.length, sha256: badSha } },
      keyA.privateKey
    )
  );
  const rOversized = await postPlane(Buffer.alloc(4200, 0xaa));

  // 3. Accepted revoke_agent_credential over HTTP (seq = 2).
  const rAccepted = await postPlane(goodFrame);
  const acceptedJson = JSON.parse(rAccepted.body);

  // 4. Agent credential FAILS immediately on next request.
  const afterAuth = await httpRequest({
    host: srv1.host,
    port: srv1.port,
    method: "GET",
    reqPath: issuesPath,
    headers: { Authorization: `Bearer ${agentToken}` },
  });

  // 5. Outcome recovery by derived Idempotency-Key via ordinary `/api/v1/outcomes`.
  const rOutcome = await httpRequest({
    host: srv1.host,
    port: srv1.port,
    method: "POST",
    reqPath: outcomesPath,
    headers: {
      Authorization: `Bearer ${opToken}`,
      "Idempotency-Key": acceptedJson.idempotency_key,
      "Content-Length": "0",
    },
  });

  // 6. Replay (seq = 2) and reorder (seq = 1 < 2) refused.
  const rReplay = await postPlane(goodFrame);
  const rReorder = await postPlane(signFrame({ ...baseMsg(), sequence: 1 }, keyA.privateKey));

  await srv1.stop();

  // 7. Restart listener and confirm replay of last accepted message stays refused across restart!
  const srv2 = await startServer(storageRoot, credFile, keysFile, stagingRoot, "srv2");
  const rRestartReplay = await httpRequest({
    host: srv2.host,
    port: srv2.port,
    method: "POST",
    reqPath: `${srv2.basePath}/api/v1/plane/intent`,
    headers: {
      "Content-Type": PAYLOAD_TYPE,
      "Content-Length": String(goodFrame.length),
    },
    body: goodFrame,
  });
  await srv2.stop();

  // Collect and inspect all NDJSON plane audit logs emitted on stderr across both runs.
  const rawErr = fs.readFileSync(srv1.errLog, "utf8") + "\n" + fs.readFileSync(srv2.errLog, "utf8");
  const auditLines = [];
  for (const line of rawErr.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.startsWith("{") && trimmed.includes("frankengit.plane-channel-log.v1")) {
      auditLines.push(JSON.parse(trimmed));
    }
  }
  fs.writeFileSync(AUDIT_NDJSON, auditLines.map((l) => JSON.stringify(l)).join("\n") + "\n");

  const requiredAuditFields = [
    "sha",
    "key_id",
    "sequence",
    "intent_kind",
    "message_sha256",
    "staged_bytes",
    "outcome",
    "refusal_cause",
    "elapsed_ms",
  ];
  const allAuditFieldsOk =
    auditLines.length >= 12 &&
    auditLines.every((row) => requiredAuditFields.every((k) => Object.prototype.hasOwnProperty.call(row, k)));
  const secretsLeaked = rawErr.includes(agentToken) || rawErr.includes(credIdHex);

  const summary = {
    before_auth_status: beforeAuth.status,
    after_auth_status: afterAuth.status,
    forged: { status: rForged.status, cause: JSON.parse(rForged.body).refusal_cause },
    unknown_key: { status: rUnknownKey.status, cause: JSON.parse(rUnknownKey.body).refusal_cause },
    wrong_key: { status: rWrongKey.status, cause: JSON.parse(rWrongKey.body).refusal_cause },
    expired: { status: rExpired.status, cause: JSON.parse(rExpired.body).refusal_cause },
    not_yet_valid: { status: rNotYet.status, cause: JSON.parse(rNotYet.body).refusal_cause },
    ungranted: { status: rUngranted.status, cause: JSON.parse(rUngranted.body).refusal_cause },
    bad_staged: { status: rBadStaged.status, cause: JSON.parse(rBadStaged.body).refusal_cause },
    oversized: { status: rOversized.status, cause: JSON.parse(rOversized.body).refusal_cause },
    accepted: { status: rAccepted.status, body: acceptedJson },
    outcome_recovery: { status: rOutcome.status, contains_tx: rOutcome.body.includes(acceptedJson.tx_id) },
    replay: { status: rReplay.status, cause: JSON.parse(rReplay.body).refusal_cause },
    reorder: { status: rReorder.status, cause: JSON.parse(rReorder.body).refusal_cause },
    restart_replay: { status: rRestartReplay.status, cause: JSON.parse(rRestartReplay.body).refusal_cause },
    audit_log_count: auditLines.length,
    all_audit_fields_ok: allAuditFieldsOk,
    secrets_leaked: secretsLeaked,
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

fge_assert_exit PLANE-003 0 "$DRIVER_RC" "plane_channel HTTP campaign completed cleanly"
fge_assert_cmd PLANE-004 "summary JSON and audit NDJSON exist" \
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

fge_assert_cmd PLANE-005 "forged, unknown-key, wrong-key, expired, not-yet-valid, ungranted, bad-staged, and oversized messages are refused with distinct typed causes" \
  check_summary "d['forged']['cause'] == 'bad_signature' and d['unknown_key']['cause'] == 'unknown_key' and d['wrong_key']['cause'] == 'wrong_key' and d['expired']['cause'] == 'expired' and d['not_yet_valid']['cause'] == 'not_yet_valid' and d['ungranted']['cause'] == 'intent_kind_not_granted' and d['bad_staged']['cause'] == 'staged_digest_mismatch' and d['oversized']['cause'] == 'oversized_body'"

fge_assert_cmd PLANE-006 "valid revoke_agent_credential succeeds over HTTP and immediately invalidates the agent credential" \
  check_summary "d['before_auth_status'] == 200 and d['accepted']['status'] == 200 and d['accepted']['body']['outcome'] == 'accepted' and d['after_auth_status'] in (401, 403)"

fge_assert_cmd PLANE-007 "accepted intent outcome is recoverable via ordinary /api/v1/outcomes using the derived Idempotency-Key" \
  check_summary "d['outcome_recovery']['status'] == 200 and d['outcome_recovery']['contains_tx'] is True"

fge_assert_cmd PLANE-008 "replayed and reordered messages are refused before and after listener restart" \
  check_summary "d['replay']['status'] == 409 and d['replay']['cause'] == 'replayed' and d['reorder']['status'] == 409 and d['reorder']['cause'] == 'reordered' and d['restart_replay']['status'] == 409 and d['restart_replay']['cause'] == 'replayed'"

fge_assert_cmd PLANE-009 "NDJSON audit log carries all required fields for every message and never leaks assertion/credential secrets" \
  check_summary "d['all_audit_fields_ok'] is True and d['secrets_leaked'] is False"

fge_artifact "$AUDIT_NDJSON" plane-channel-audit-ndjson
fge_artifact "$SUMMARY_JSON" plane-channel-summary
fge_artifact "$DRIVER_LOG" plane-channel-driver-log

fge_phase teardown
